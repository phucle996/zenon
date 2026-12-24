use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use zenon_core::{
    AutoIdKind, BatchPartitionPlan, ColDef, ColType, DbId, MAX_BATCH_WORKERS, NamespaceId,
    SECTOR_SIZE, TableId, TableSchema, TabletId, TxId, Value, ZenonError, compute_batch_slice_asm,
    encode_key_into, encode_tuple_into, route_core_by_bytes_asm, route_core_by_key_asm,
};
use zenon_sim::{SimRng, SimulatedEnv};
use zenon_storage::{ColdPaxPage, ColdPaxTablet, HotSealRow, PaxColumn, RowVersionMeta};
use zenon_wal::{PartitionedWalCluster, ShardWriteItem, WalConfig, recover_partitioned_hlc};
use zenon_worker::{
    PreEncodedPutRow, TxManager, parallel_encode_write_shards, parallel_map_pages,
    partition_indices_by_key,
};

fn test_wal_cfg() -> WalConfig {
    WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 16,
        batch_buf_size: SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    }
}

fn col_def(name: &str, col_type: ColType, nullable: bool) -> ColDef {
    ColDef {
        name: name.into(),
        col_type,
        nullable,
        fixed_offset: 0,
        var_slot: 0,
        auto_id: AutoIdKind::None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct AggAcc {
    count: u64,
    sum_i128: i128,
    sum_f64: f64,
    min_i64: i64,
    max_i64: i64,
    min_f64: f64,
    max_f64: f64,
    has_val: bool,
}

impl Default for AggAcc {
    fn default() -> Self {
        Self {
            count: 0,
            sum_i128: 0,
            sum_f64: 0.0,
            min_i64: i64::MAX,
            max_i64: i64::MIN,
            min_f64: f64::INFINITY,
            max_f64: f64::NEG_INFINITY,
            has_val: false,
        }
    }
}

impl AggAcc {
    fn add(&mut self, vi: i64, vf: f64) {
        self.count += 1;
        self.sum_i128 += i128::from(vi);
        self.sum_f64 += vf;
        if !self.has_val {
            self.min_i64 = vi;
            self.max_i64 = vi;
            self.min_f64 = vf;
            self.max_f64 = vf;
            self.has_val = true;
        } else {
            self.min_i64 = self.min_i64.min(vi);
            self.max_i64 = self.max_i64.max(vi);
            self.min_f64 = self.min_f64.min(vf);
            self.max_f64 = self.max_f64.max(vf);
        }
    }

    fn merge(&mut self, other: &Self) {
        if other.count == 0 && !other.has_val {
            return;
        }
        self.count += other.count;
        self.sum_i128 += other.sum_i128;
        self.sum_f64 += other.sum_f64;
        if other.has_val {
            if !self.has_val {
                self.min_i64 = other.min_i64;
                self.max_i64 = other.max_i64;
                self.min_f64 = other.min_f64;
                self.max_f64 = other.max_f64;
                self.has_val = true;
            } else {
                self.min_i64 = self.min_i64.min(other.min_i64);
                self.max_i64 = self.max_i64.max(other.max_i64);
                self.min_f64 = self.min_f64.min(other.min_f64);
                self.max_f64 = self.max_f64.max(other.max_f64);
            }
        }
    }

    fn bit_eq(&self, other: &Self) -> bool {
        self.count == other.count
            && self.sum_i128 == other.sum_i128
            && self.sum_f64.to_bits() == other.sum_f64.to_bits()
            && self.min_i64 == other.min_i64
            && self.max_i64 == other.max_i64
            && self.min_f64.to_bits() == other.min_f64.to_bits()
            && self.max_f64.to_bits() == other.max_f64.to_bits()
            && self.has_val == other.has_val
    }
}

fn agg_cold_pages(pages: &[ColdPaxPage], min_vi: i64) -> BTreeMap<Option<i64>, AggAcc> {
    let mut groups: BTreeMap<Option<i64>, AggAcc> = BTreeMap::new();
    for page in pages {
        let PaxColumn::I64 {
            values: grp_vals, ..
        } = &page.columns[1]
        else {
            panic!("expected I64 grp column");
        };
        let PaxColumn::I64 {
            values: vi_vals, ..
        } = &page.columns[2]
        else {
            panic!("expected I64 val column");
        };
        let PaxColumn::F64 {
            values: vf_vals, ..
        } = &page.columns[3]
        else {
            panic!("expected F64 val column");
        };
        for r in 0..page.row_count {
            if page.columns[2].is_null(r) || page.columns[3].is_null(r) {
                continue;
            }
            let vi = vi_vals[r];
            if vi < min_vi {
                continue;
            }
            let g_key = if page.columns[1].is_null(r) {
                None
            } else {
                Some(grp_vals[r])
            };
            groups.entry(g_key).or_default().add(vi, vf_vals[r]);
        }
    }
    groups
}

#[test]
fn route_core_10k() {
    let mut rng = SimRng::new(0x5A50_3135_0000_0001);
    let core_choices = [0u64, 1, 2, 3, 4, 5, 6, 7, 8, 12, 13, 16, 24, 31, 48, 64];

    for _ in 0..10_000 {
        let table_id = (rng.next_u64() & 0xFFFF) as u32;
        let key_hash = rng.next_u64();
        let num_cores = core_choices[(rng.next_u64() as usize) % core_choices.len()];

        let c_a = route_core_by_key_asm(table_id, key_hash, num_cores);
        let c_b = route_core_by_key_asm(table_id, key_hash, num_cores);
        assert_eq!(c_a, c_b);

        let key_bytes = key_hash.to_le_bytes();
        let b_a = route_core_by_bytes_asm(table_id, &key_bytes, num_cores);
        let b_b = route_core_by_bytes_asm(table_id, &key_bytes, num_cores);
        assert_eq!(b_a, b_b);

        if num_cores <= 1 {
            assert_eq!(c_a, 0);
            assert_eq!(b_a, 0);
        } else {
            assert!(c_a < num_cores);
            assert!(b_a < num_cores);
        }
    }

    for num_cores in [7usize, 12usize] {
        let samples = 4_800u64;
        let expected = (samples as f64) / (num_cores as f64);
        let mut counts = vec![0u64; num_cores];
        for i in 0..samples {
            let key = i.to_le_bytes();
            let c = route_core_by_bytes_asm(15, &key, num_cores as u64) as usize;
            counts[c] += 1;
        }
        for &cnt in &counts {
            let ratio = (cnt as f64) / expected;
            assert!(
                (0.75..=1.25).contains(&ratio),
                "core spread ratio={ratio:.3} for num_cores={num_cores}"
            );
        }
    }

    let worker_counts = [0usize, 1, 2, 3, 4, 7, 8, 12, 16, 64, 128];
    let mut totals: Vec<usize> = (0..=130).collect();
    totals.extend_from_slice(&[511, 1000, 4096]);
    let mut plans_checked = 0usize;

    for &total in &totals {
        for &workers in &worker_counts {
            let plan = BatchPartitionPlan::build(total, workers);
            let slices = plan.active_slices();
            let expected_active = total.min(workers.min(MAX_BATCH_WORKERS));
            assert_eq!(slices.len(), expected_active);

            if expected_active == 0 {
                assert!(slices.is_empty());
            } else {
                let mut cursor = 0usize;
                let mut min_len = usize::MAX;
                let mut max_len = 0usize;
                for (i, s) in slices.iter().enumerate() {
                    assert_eq!(s.worker_idx as usize, i);
                    assert_eq!(s.start, cursor);
                    assert!(s.len > 0);
                    assert_eq!(
                        compute_batch_slice_asm(total, expected_active, i),
                        (s.start, s.len)
                    );
                    cursor += s.len;
                    min_len = min_len.min(s.len);
                    max_len = max_len.max(s.len);
                }
                assert_eq!(cursor, total);
                assert!(max_len - min_len <= 1);
            }
            plans_checked += 1;
        }
    }

    println!("[phase15_route_slice] routed_checks=10000 partition_plans_checked={plans_checked}");
}

#[test]
fn wal_multicore_crash_dst() {
    const SEEDS: u64 = 200;
    const NUM_CORES: usize = 4;

    let cfg = test_wal_cfg();
    let mut total_committed_records = 0usize;
    let mut total_discarded_uncommitted = 0usize;
    let mut total_torn_tails = 0usize;

    for seed in 0..SEEDS {
        let mut rng = SimRng::new(0x5A50_5731_0000_0000 ^ seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let dir = PathBuf::from(format!("/sim/p15_wal_s{seed}"));

        let mut cluster = PartitionedWalCluster::open(&dir, NUM_CORES, cfg, |c| {
            Ok(SimulatedEnv::new(seed * 16 + c as u64 + 1))
        })
        .unwrap();

        let mut expected_committed: Vec<(u64, usize, u64, Vec<u8>)> = Vec::new();
        let mut discarded_tx_ids: HashSet<TxId> = HashSet::new();
        let mut next_tx = 1u64;
        let ops = 6 + ((rng.next_u64() as usize) % 8);

        for op_idx in 0..ops {
            let hlc_ts = 100 + (rng.next_u64() % 500);
            match op_idx % 4 {
                0 => {
                    let core_idx = (rng.next_u64() as usize) % NUM_CORES;
                    let tx_id = TxId(next_tx);
                    next_tx += 1;
                    let payload = format!("s{seed}_single_{op_idx}").into_bytes();
                    cluster
                        .append_and_sync_shard(
                            core_idx,
                            TabletId(1 + core_idx as u64),
                            tx_id,
                            hlc_ts,
                            &payload,
                        )
                        .unwrap();
                    expected_committed.push((hlc_ts, core_idx, tx_id.0, payload));
                }
                1 => {
                    let batch_len = 2 + ((rng.next_u64() as usize) % 5);
                    let mut items = Vec::with_capacity(batch_len);
                    for j in 0..batch_len {
                        let core_idx = (rng.next_u64() as usize) % NUM_CORES;
                        let tx_id = TxId(next_tx);
                        next_tx += 1;
                        let ts = 100 + (rng.next_u64() % 500);
                        let payload = format!("s{seed}_par_{op_idx}_{j}").into_bytes();
                        expected_committed.push((ts, core_idx, tx_id.0, payload.clone()));
                        items.push(ShardWriteItem {
                            core_idx,
                            tablet_id: TabletId(10 + core_idx as u64),
                            tx_id,
                            hlc_ts: ts,
                            payload,
                        });
                    }
                    cluster.commit_parallel_batch(&items).unwrap();
                }
                2 => {
                    let tx_id = TxId(next_tx);
                    next_tx += 1;
                    let c_a = (rng.next_u64() as usize) % NUM_CORES;
                    let c_b = (c_a + 1 + ((rng.next_u64() as usize) % (NUM_CORES - 1))) % NUM_CORES;
                    let p_a = format!("s{seed}_atomic_{op_idx}_a").into_bytes();
                    let p_b = format!("s{seed}_atomic_{op_idx}_b").into_bytes();
                    let items = vec![
                        ShardWriteItem {
                            core_idx: c_a,
                            tablet_id: TabletId(20 + c_a as u64),
                            tx_id,
                            hlc_ts,
                            payload: p_a.clone(),
                        },
                        ShardWriteItem {
                            core_idx: c_b,
                            tablet_id: TabletId(20 + c_b as u64),
                            tx_id,
                            hlc_ts,
                            payload: p_b.clone(),
                        },
                    ];
                    cluster
                        .commit_atomic_multi_shard(tx_id, hlc_ts, &items)
                        .unwrap();
                    expected_committed.push((hlc_ts, c_a, tx_id.0, p_a));
                    expected_committed.push((hlc_ts, c_b, tx_id.0, p_b));
                }
                _ => {
                    let tx_id = TxId(next_tx);
                    next_tx += 1;
                    let c_a = (rng.next_u64() as usize) % NUM_CORES;
                    let c_b = (c_a + 1) % NUM_CORES;
                    let items = vec![
                        ShardWriteItem {
                            core_idx: c_a,
                            tablet_id: TabletId(30 + c_a as u64),
                            tx_id,
                            hlc_ts,
                            payload: format!("s{seed}_uncommitted_{op_idx}_a").into_bytes(),
                        },
                        ShardWriteItem {
                            core_idx: c_b,
                            tablet_id: TabletId(30 + c_b as u64),
                            tx_id,
                            hlc_ts,
                            payload: format!("s{seed}_uncommitted_{op_idx}_b").into_bytes(),
                        },
                    ];
                    cluster.prepare_multi_shard(tx_id, hlc_ts, &items).unwrap();
                    discarded_tx_ids.insert(tx_id);
                    total_discarded_uncommitted += 1;
                }
            }
        }

        let mut envs = cluster.into_envs();
        for (c, env) in envs.iter_mut().enumerate() {
            let shard_dir = dir.join(format!("wal_core_{c:02}"));
            let mut active_seg = None;
            for seg_id in (1..=8u64).rev() {
                let candidate = shard_dir.join(format!("wal-{seg_id:016x}.seg"));
                if let Some(dlen) = env.durable_file_len(&candidate) {
                    active_seg = Some((candidate, dlen));
                    break;
                }
            }
            if rng.next_u64().is_multiple_of(2)
                && let Some((seg_path, durable_len)) = active_seg
                && durable_len + (SECTOR_SIZE as u64) <= cfg.segment_size
            {
                env.crash_with_torn_sector(&seg_path, durable_len);
                total_torn_tails += 1;
            } else {
                env.crash_power_loss();
            }
        }

        let mut env_iter = envs.into_iter();
        let recovered = recover_partitioned_hlc(&dir, NUM_CORES, cfg, |_| {
            Ok(env_iter.next().expect("shard env"))
        })
        .unwrap();

        for w in recovered.windows(2) {
            assert!(
                (w[0].hlc_ts, w[0].core_idx, w[0].lsn) <= (w[1].hlc_ts, w[1].core_idx, w[1].lsn)
            );
        }
        for rec in &recovered {
            assert!(!discarded_tx_ids.contains(&rec.tx_id));
        }

        expected_committed.sort_by_key(|a| (a.0, a.1, a.2));
        let mut observed: Vec<(u64, usize, u64, Vec<u8>)> = recovered
            .iter()
            .map(|r| (r.hlc_ts, r.core_idx, r.tx_id.0, r.payload.clone()))
            .collect();
        observed.sort_by_key(|a| (a.0, a.1, a.2));
        assert_eq!(observed, expected_committed);
        total_committed_records += recovered.len();
    }

    assert!(total_torn_tails > 0);
    assert!(total_discarded_uncommitted > 0);
    println!(
        "[phase15_wal_crash_dst] seeds={SEEDS} committed_recovered={total_committed_records} discarded_uncommitted={total_discarded_uncommitted} torn_tails={total_torn_tails}"
    );
}

#[test]
fn parallel_pax_oracle_dst() {
    const SEEDS: u64 = 150;

    let agg_schema = TableSchema::new(
        TableId(50),
        NamespaceId(1),
        DbId(1),
        "metrics".into(),
        vec![
            col_def("id", ColType::Int64, false),
            col_def("grp", ColType::Int64, true),
            col_def("vi", ColType::Int64, true),
            col_def("vf", ColType::Float64, true),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 1,
            pure_range: true,
        },
    );

    let write_schema = TableSchema::new(
        TableId(51),
        NamespaceId(1),
        DbId(1),
        "accounts".into(),
        vec![
            col_def("id", ColType::Int64, false),
            col_def("bal", ColType::Int64, false),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 4,
            pure_range: false,
        },
    );

    let mut rng = SimRng::new(0x5A50_4158_0000_0015);
    let mut total_pages_reduced = 0usize;
    let mut total_batch_rows_committed = 0usize;
    let mut dup_batches_rejected = 0usize;
    let mut conflict_batches_rolled_back = 0usize;

    for seed in 0..SEEDS {
        let num_pages = 4 + ((rng.next_u64() as usize) % 9);
        let mut cold_pages: Vec<ColdPaxPage> = Vec::with_capacity(num_pages);
        let mut next_pk = 1i64;

        for p_idx in 0..num_pages {
            let rows_in_page = 16 + ((rng.next_u64() as usize) % 33);
            let mut raw_rows: Vec<(Vec<u8>, RowVersionMeta, Vec<u8>)> =
                Vec::with_capacity(rows_in_page);
            for _ in 0..rows_in_page {
                let pk = next_pk;
                next_pk += 1;
                let mut pk_bytes = Vec::with_capacity(9);
                encode_key_into(&[Value::Int64(pk)], &mut pk_bytes);

                let grp = if rng.next_u64().is_multiple_of(8) {
                    Value::Null
                } else {
                    Value::Int64((rng.next_u64() % 12) as i64)
                };
                let vi = if rng.next_u64().is_multiple_of(10) {
                    Value::Null
                } else {
                    Value::Int64(((rng.next_u64() % 200) as i64) - 50)
                };
                let vf = if rng.next_u64().is_multiple_of(10) {
                    Value::Null
                } else {
                    let dyadic = ((rng.next_u64() % 400) as i64 - 100) as f64 * 0.25;
                    Value::Float64(dyadic)
                };

                let mut payload = Vec::new();
                encode_tuple_into(&agg_schema, &[Value::Int64(pk), grp, vi, vf], &mut payload)
                    .unwrap();
                raw_rows.push((
                    pk_bytes,
                    RowVersionMeta {
                        tx_id: TxId(1),
                        undo_ptr: 0,
                        flags: zenon_core::RowMetaFlags::LIVE,
                        intent_tx: TxId(0),
                    },
                    payload,
                ));
            }
            let refs: Vec<HotSealRow<'_>> = raw_rows
                .iter()
                .map(|(k, m, p)| HotSealRow {
                    key: k,
                    meta: *m,
                    payload: p,
                })
                .collect();
            let tablet = ColdPaxTablet::seal_from_hot(
                TabletId(1 + p_idx as u64),
                &agg_schema,
                &refs,
                TxId(2),
                Vec::new(),
                Vec::new(),
            )
            .unwrap();
            cold_pages.extend(tablet.pages.iter().cloned());
        }

        let min_vi = ((rng.next_u64() % 80) as i64) - 20;
        let oracle = agg_cold_pages(&cold_pages, min_vi);

        for workers in [2usize, 4, 7] {
            let partials =
                parallel_map_pages(&cold_pages, workers, |slice| agg_cold_pages(slice, min_vi));
            let mut merged: BTreeMap<Option<i64>, AggAcc> = BTreeMap::new();
            for part in partials {
                for (g_key, acc) in part {
                    merged.entry(g_key).or_default().merge(&acc);
                }
            }
            assert_eq!(merged.len(), oracle.len());
            for (k, o_acc) in &oracle {
                let m_acc = merged.get(k).unwrap();
                assert!(m_acc.bit_eq(o_acc), "parallel agg mismatch on seed {seed}");
            }
        }
        total_pages_reduced += cold_pages.len();

        let num_cores = 2 + ((rng.next_u64() as usize) % 7);
        let batch_rows = 80 + ((rng.next_u64() as usize) % 64);
        let inject_dup = seed.is_multiple_of(2);

        let mut rows: Vec<Vec<Value>> = Vec::with_capacity(batch_rows);
        let mut encoded_pks: Vec<Vec<u8>> = Vec::with_capacity(batch_rows);
        for i in 0..batch_rows {
            let pk_val = if inject_dup && i == batch_rows - 1 {
                let dup_src = (rng.next_u64() as usize) % (batch_rows - 1);
                match rows[dup_src][0] {
                    Value::Int64(v) => v,
                    _ => unreachable!(),
                }
            } else {
                (seed as i64) * 1_000 + (i as i64) + 1
            };
            let mut pk_bytes = Vec::with_capacity(9);
            encode_key_into(&[Value::Int64(pk_val)], &mut pk_bytes);
            encoded_pks.push(pk_bytes);
            rows.push(vec![Value::Int64(pk_val), Value::Int64(pk_val * 10)]);
        }

        let shards = partition_indices_by_key(write_schema.id, &encoded_pks, num_cores);
        if inject_dup {
            let last_pk = &encoded_pks[batch_rows - 1];
            let dup_shards: HashSet<usize> = shards
                .iter()
                .enumerate()
                .filter(|(_, idxs)| idxs.iter().any(|&idx| encoded_pks[idx] == *last_pk))
                .map(|(c, _)| c)
                .collect();
            assert_eq!(dup_shards.len(), 1);
        }

        let encoded = parallel_encode_write_shards(&shards, &rows, |_core, indices, all_rows| {
            let mut seen: HashSet<&[u8]> = HashSet::with_capacity(indices.len());
            let mut out = Vec::with_capacity(indices.len());
            for &idx in indices {
                let pk = &encoded_pks[idx];
                if !seen.insert(pk.as_slice()) {
                    return Err(ZenonError::DuplicateKey("intra-shard dup pk".into()));
                }
                let mut tuple_bytes = Vec::with_capacity(32);
                encode_tuple_into(&write_schema, &all_rows[idx], &mut tuple_bytes)?;
                out.push(PreEncodedPutRow {
                    part_bytes: pk.clone(),
                    pk_bytes: pk.clone(),
                    row: all_rows[idx].clone(),
                    tuple_bytes,
                });
            }
            Ok(out)
        });

        if inject_dup {
            assert!(matches!(encoded, Err(ZenonError::DuplicateKey(_))));
            dup_batches_rejected += 1;
        } else {
            let preencoded: Vec<PreEncodedPutRow> =
                encoded.unwrap().into_iter().flatten().collect();
            assert_eq!(preencoded.len(), batch_rows);

            let wal_dir = PathBuf::from(format!("/sim/p15_batch_write_s{seed}"));
            let mut tx_mgr =
                TxManager::open(SimulatedEnv::new(seed + 777), &wal_dir, test_wal_cfg()).unwrap();
            tx_mgr.create_table(write_schema.clone()).unwrap();

            let tx1 = tx_mgr.begin_tx();
            tx_mgr
                .tx_put_preencoded_batch(tx1, write_schema.id, preencoded.clone())
                .unwrap();
            tx_mgr.commit_tx(tx1).unwrap();
            total_batch_rows_committed += batch_rows;

            let new_pk_val = (seed as i64) * 1_000 + 999;
            let mut new_pk_bytes = Vec::with_capacity(9);
            encode_key_into(&[Value::Int64(new_pk_val)], &mut new_pk_bytes);
            let new_row = vec![Value::Int64(new_pk_val), Value::Int64(42)];
            let mut new_tuple = Vec::new();
            encode_tuple_into(&write_schema, &new_row, &mut new_tuple).unwrap();

            let conflict_batch = vec![
                PreEncodedPutRow {
                    part_bytes: new_pk_bytes.clone(),
                    pk_bytes: new_pk_bytes,
                    row: new_row,
                    tuple_bytes: new_tuple,
                },
                preencoded[0].clone(),
            ];
            let tx2 = tx_mgr.begin_tx();
            let res = tx_mgr.tx_put_preencoded_batch(tx2, write_schema.id, conflict_batch);
            assert!(matches!(res, Err(ZenonError::DuplicateKey(_))));
            tx_mgr.abort_tx(tx2).unwrap();

            let tx3 = tx_mgr.begin_tx();
            assert_eq!(
                tx_mgr
                    .tx_get(tx3, write_schema.id, &[Value::Int64(new_pk_val)])
                    .unwrap(),
                None
            );
            assert!(
                tx_mgr
                    .tx_get(tx3, write_schema.id, &[preencoded[0].row[0].clone()])
                    .unwrap()
                    .is_some()
            );
            tx_mgr.commit_tx(tx3).unwrap();
            conflict_batches_rolled_back += 1;
        }
    }

    println!(
        "[phase15_parallel_oracle_dst] seeds={SEEDS} pages_reduced={total_pages_reduced} batch_rows_committed={total_batch_rows_committed} dup_rejected={dup_batches_rejected} conflicts_rolled_back={conflict_batches_rolled_back}"
    );
}
