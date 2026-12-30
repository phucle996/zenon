use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use zenon_core::{
    ColDef, ColType, CoreClock, CoreId, DbId, Lsn, RaftTerm, SECTOR_SIZE, TableId, TableSchema,
    TabletId, TenantId, TxId, Value, ZenonError, configure_logistics_thread, encode_key_into,
    encode_tuple_into,
};
use zenon_server::{LaneBinding, LogisticsTask, create_lane_pair};
use zenon_sim::{SimRng, SimulatedEnv};
use zenon_storage::{
    ColdDeltaOverlay, ColdPaxTablet, HotSealRow, PaxDiskStore, RowVersionMeta, Snapshot, TableStore,
};
use zenon_wal::{CoreWal, WalConfig, WalRecord, WalRecordKind};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("zenon_phase8_dst_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dst_schema(table_id: TableId) -> TableSchema {
    TableSchema::new(
        table_id,
        TenantId(1),
        DbId(1),
        "ledger".into(),
        vec![
            ColDef::new("id", ColType::Int64, false),
            ColDef::new("qty", ColType::Int32, true),
            ColDef::new("score", ColType::Float64, true),
            ColDef::new("flag", ColType::Bool, true),
            ColDef::new("note", ColType::Text, true),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 1,
            pure_range: true,
        },
    )
}

#[derive(Clone)]
enum WalOpKind {
    Put { pk_id: i64, payload: Vec<u8> },
    Delete { pk_id: i64 },
}

#[derive(Clone)]
struct WalOp {
    lsn: u64,
    tx_id: TxId,
    kind: WalOpKind,
}

fn key_i64(id: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    encode_key_into(&[Value::Int64(id)], &mut out);
    out
}

fn make_row_payload(schema: &TableSchema, id: i64, rng: &mut SimRng, seq: u64) -> Vec<u8> {
    let row = vec![
        Value::Int64(id),
        if rng.range(7) == 0 {
            Value::Null
        } else {
            Value::Int32((rng.range(10_000) as i32) - 5_000)
        },
        if rng.range(9) == 0 {
            Value::Null
        } else {
            Value::Float64((rng.range(20_000) as f64) * 0.125 - 100.0)
        },
        if rng.range(11) == 0 {
            Value::Null
        } else {
            Value::Bool(rng.range(2) == 0)
        },
        if rng.range(6) == 0 {
            Value::Null
        } else {
            Value::Text(format!("v{seq}_k{id}"))
        },
    ];
    let mut out = Vec::with_capacity(64);
    encode_tuple_into(schema, &row, &mut out).unwrap();
    out
}

fn apply_op(store: &mut TableStore, op: &WalOp) {
    match &op.kind {
        WalOpKind::Put { pk_id, payload } => {
            let pk = key_i64(*pk_id);
            store
                .put(&pk, pk.clone(), payload.clone(), op.tx_id)
                .unwrap();
        }
        WalOpKind::Delete { pk_id } => {
            let pk = key_i64(*pk_id);
            store.delete(&pk, &pk, op.tx_id).unwrap();
        }
    }
}

fn seal_current_table_store(
    schema: &TableSchema,
    store: &TableStore,
    tablet_id: TabletId,
    read_ts: TxId,
) -> Arc<ColdPaxTablet> {
    let snap = Snapshot {
        read_ts,
        active_txs: Vec::new(),
    };
    let mut rows: Vec<(Vec<u8>, RowVersionMeta, Vec<u8>)> = Vec::new();
    for id in 0..48i64 {
        let pk = key_i64(id);
        if let Some(payload) = store.get_visible(&pk, &pk, &snap).unwrap() {
            rows.push((
                pk,
                RowVersionMeta {
                    tx_id: read_ts,
                    undo_ptr: 0,
                    flags: zenon_core::RowMetaFlags::LIVE,
                    intent_tx: TxId(0),
                },
                payload,
            ));
        }
    }
    let refs: Vec<HotSealRow<'_>> = rows
        .iter()
        .map(|(k, m, p)| HotSealRow {
            key: k,
            meta: *m,
            payload: p,
        })
        .collect();
    ColdPaxTablet::seal_from_hot(
        tablet_id,
        schema,
        &refs,
        TxId(read_ts.0 + 1),
        Vec::new(),
        Vec::new(),
    )
    .unwrap()
}

fn rebuild_from_cold_plus_tail(
    schema: &TableSchema,
    cold: ColdPaxTablet,
    checkpoint_lsn: Lsn,
    wal_log: &[WalOp],
) -> TableStore {
    let mut store = TableStore::new(schema.clone(), 16);
    let tid = store.buckets[0].ranges[0].tablet_id;
    let total = cold.total_rows;
    let tablet = store.tablet_mut(tid).unwrap();
    tablet.cold = Some(Arc::new(cold));
    tablet.delta = ColdDeltaOverlay::new(total);
    for op in wal_log {
        if op.lsn > checkpoint_lsn.0 {
            apply_op(&mut store, op);
        }
    }
    store
}

fn rebuild_full_wal(schema: &TableSchema, wal_log: &[WalOp]) -> TableStore {
    let mut store = TableStore::new(schema.clone(), 16);
    for op in wal_log {
        apply_op(&mut store, op);
    }
    store
}

fn assert_stores_bit_identical(a: &TableStore, b: &TableStore, read_ts: TxId, ctx: &str) {
    let snap = Snapshot {
        read_ts,
        active_txs: Vec::new(),
    };
    for id in 0..48i64 {
        let pk = key_i64(id);
        let va = a.get_visible(&pk, &pk, &snap).unwrap();
        let vb = b.get_visible(&pk, &pk, &snap).unwrap();
        assert_eq!(va, vb, "bit mismatch on key {id} ({ctx})");
    }
}

fn manifest_slot_file(dir: &Path, manifest_gen: u64) -> PathBuf {
    if manifest_gen.is_multiple_of(2) {
        dir.join("manifest_a.bin")
    } else {
        dir.join("manifest_b.bin")
    }
}

fn pax_file(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("pax_{id:016x}.pax"))
}

#[test]
fn pax_checkpoint_dst() {
    let table_id = TableId(11);
    let schema = dst_schema(table_id);
    let root_tmp = TempDirGuard::new("theorem15");

    let mut total_checkpoints = 0usize;
    let mut total_torn_manifest_recoveries = 0usize;
    let mut total_orphan_gcs = 0usize;
    let mut total_corrupt_pax_detections = 0usize;
    let mut total_double_corrupt_rejects = 0usize;
    let mut total_wal_slots_reclaimed = 0usize;

    for seed in 1..=200u64 {
        let mut rng = SimRng::new(seed ^ 0x5A08_CA5E);
        let seed_dir = root_tmp.0.join(format!("s{seed}"));
        std::fs::create_dir_all(&seed_dir).unwrap();

        let mut disk = PaxDiskStore::open(&seed_dir).unwrap();
        assert_eq!(disk.active_manifest().manifest_gen, 0);
        assert_eq!(disk.checkpoint_lsn(), Lsn(0));

        let mut live_store = TableStore::new(schema.clone(), 16);
        let tablet_id = live_store.buckets[0].ranges[0].tablet_id;
        let mut wal_log: Vec<WalOp> = Vec::new();
        let mut cur_lsn = 0u64;
        let mut cur_tx = 1u64;
        let wal_cfg = WalConfig {
            segment_size: (SECTOR_SIZE as u64) * 2,
            batch_buf_size: SECTOR_SIZE * 2,
            gc_live_ratio_threshold: 0.5,
        };
        let mut core_wal = CoreWal::open(
            SimulatedEnv::new(seed ^ 0x5A08_AA11),
            PathBuf::from(format!("/sim/pax_wal_{seed}")),
            wal_cfg,
        )
        .unwrap();

        for gen_step in 1..=6u64 {
            let pre_ops = 4 + rng.range(6);
            for _ in 0..pre_ops {
                cur_lsn += 1;
                cur_tx += 1;
                let pk_id = rng.range(48) as i64;
                let kind = if rng.range(100) < 75 {
                    WalOpKind::Put {
                        pk_id,
                        payload: make_row_payload(&schema, pk_id, &mut rng, cur_lsn),
                    }
                } else {
                    WalOpKind::Delete { pk_id }
                };
                let op = WalOp {
                    lsn: cur_lsn,
                    tx_id: TxId(cur_tx),
                    kind,
                };
                apply_op(&mut live_store, &op);
                let wal_rec = WalRecord {
                    kind: WalRecordKind::Put,
                    tablet_id,
                    raft_term: RaftTerm(1),
                    tablet_lsn: Lsn(cur_lsn),
                    tx_id: TxId(cur_tx),
                    payload: vec![(cur_lsn & 0xFF) as u8; 512],
                };
                core_wal.append_record(&wal_rec);
                wal_log.push(op);
            }
            core_wal.flush_group_commit(true).unwrap();

            let prev_manifest = disk.active_manifest().clone();
            let prev_pax_backup: Vec<(u64, Vec<u8>)> = prev_manifest
                .entries
                .iter()
                .map(|e| {
                    let data = std::fs::read(pax_file(&seed_dir, e.pax_file_id)).unwrap();
                    (e.pax_file_id, data)
                })
                .collect();

            let ckpt_lsn = Lsn(cur_lsn);
            let cold = seal_current_table_store(&schema, &live_store, tablet_id, TxId(cur_tx));
            let new_manifest = disk
                .commit_checkpoint(&[(table_id, &cold)], ckpt_lsn)
                .unwrap();
            assert_eq!(new_manifest.manifest_gen, prev_manifest.manifest_gen + 1);
            assert_eq!(new_manifest.checkpoint_lsn, ckpt_lsn);
            assert!(manifest_slot_file(&seed_dir, new_manifest.manifest_gen).exists());
            for entry in &new_manifest.entries {
                let p = pax_file(&seed_dir, entry.pax_file_id);
                assert!(p.exists());
                assert_eq!(
                    std::fs::metadata(&p).unwrap().len() % (SECTOR_SIZE as u64),
                    0
                );
            }
            total_checkpoints += 1;

            let reclaimed = core_wal.gc_before(&[(tablet_id, ckpt_lsn)]).unwrap();
            assert!(core_wal.get_location(tablet_id, ckpt_lsn).is_none());
            total_wal_slots_reclaimed += reclaimed;

            let tail_ops = 2 + rng.range(5);
            for _ in 0..tail_ops {
                cur_lsn += 1;
                cur_tx += 1;
                let pk_id = rng.range(48) as i64;
                let kind = if rng.range(100) < 70 {
                    WalOpKind::Put {
                        pk_id,
                        payload: make_row_payload(&schema, pk_id, &mut rng, cur_lsn),
                    }
                } else {
                    WalOpKind::Delete { pk_id }
                };
                let op = WalOp {
                    lsn: cur_lsn,
                    tx_id: TxId(cur_tx),
                    kind,
                };
                apply_op(&mut live_store, &op);
                let wal_rec = WalRecord {
                    kind: WalRecordKind::Put,
                    tablet_id,
                    raft_term: RaftTerm(1),
                    tablet_lsn: Lsn(cur_lsn),
                    tx_id: TxId(cur_tx),
                    payload: vec![(cur_lsn & 0xFF) as u8; 512],
                };
                core_wal.append_record(&wal_rec);
                wal_log.push(op);
            }
            core_wal.flush_group_commit(true).unwrap();

            let oracle = rebuild_full_wal(&schema, &wal_log);
            let final_read_ts = TxId(cur_tx + 10);

            let scenario = rng.range(100);
            if gen_step >= 2 && scenario < 40 {
                for (fid, bytes) in &prev_pax_backup {
                    std::fs::write(pax_file(&seed_dir, *fid), bytes).unwrap();
                }
                let new_slot_path = manifest_slot_file(&seed_dir, new_manifest.manifest_gen);
                let intact_new_manifest = std::fs::read(&new_slot_path).unwrap();
                match rng.range(3) {
                    0 => {
                        let cut = rng.range(intact_new_manifest.len());
                        std::fs::write(&new_slot_path, &intact_new_manifest[..cut]).unwrap();
                    }
                    1 => {
                        let mut flipped = intact_new_manifest.clone();
                        let pos = rng.range(flipped.len());
                        flipped[pos] ^= 1u8 << rng.range(8);
                        std::fs::write(&new_slot_path, &flipped).unwrap();
                    }
                    _ => {
                        std::fs::write(&new_slot_path, vec![0xAAu8; 64]).unwrap();
                    }
                }

                let reopened = PaxDiskStore::open(&seed_dir).unwrap();
                assert_eq!(reopened.active_manifest(), &prev_manifest);
                for entry in &new_manifest.entries {
                    assert!(
                        !pax_file(&seed_dir, entry.pax_file_id).exists(),
                        "unreferenced post-crash pax file must be GC'd"
                    );
                }
                let (rec_lsn, rec_tablets) = reopened.load_all_tablets().unwrap();
                assert_eq!(rec_lsn, prev_manifest.checkpoint_lsn);
                assert_eq!(rec_tablets.len(), 1);
                let recovered = rebuild_from_cold_plus_tail(
                    &schema,
                    rec_tablets.into_iter().next().unwrap().1,
                    rec_lsn,
                    &wal_log,
                );
                assert_stores_bit_identical(&recovered, &oracle, final_read_ts, "torn-manifest");
                total_torn_manifest_recoveries += 1;

                disk = reopened;
            } else if scenario < 70 {
                let max_ref_id = new_manifest
                    .entries
                    .iter()
                    .map(|e| e.pax_file_id)
                    .max()
                    .unwrap_or(0);
                let orphan_id = max_ref_id + 10_000 + gen_step;
                let orphan_path = pax_file(&seed_dir, orphan_id);
                std::fs::write(&orphan_path, b"partial-crash-orphan").unwrap();

                let reopened = PaxDiskStore::open(&seed_dir).unwrap();
                assert!(!orphan_path.exists());
                assert_eq!(reopened.active_manifest(), &new_manifest);
                let (rec_lsn, rec_tablets) = reopened.load_all_tablets().unwrap();
                assert_eq!(rec_lsn, new_manifest.checkpoint_lsn);
                assert_eq!(rec_tablets.len(), 1);
                let recovered = rebuild_from_cold_plus_tail(
                    &schema,
                    rec_tablets.into_iter().next().unwrap().1,
                    rec_lsn,
                    &wal_log,
                );
                assert_stores_bit_identical(&recovered, &oracle, final_read_ts, "orphan-gc");
                total_orphan_gcs += 1;
                disk = reopened;
            } else {
                let entry = &new_manifest.entries[0];
                let p = pax_file(&seed_dir, entry.pax_file_id);
                let original = std::fs::read(&p).unwrap();
                if rng.range(2) == 0 {
                    let mut bad = original.clone();
                    let flip_pos = rng.range(entry.file_bytes as usize);
                    bad[flip_pos] ^= 1u8 << rng.range(8);
                    std::fs::write(&p, &bad).unwrap();
                } else {
                    let cut = rng.range(entry.file_bytes as usize);
                    std::fs::write(&p, &original[..cut]).unwrap();
                }
                assert!(matches!(
                    disk.load_all_tablets(),
                    Err(ZenonError::Corruption(_))
                ));
                total_corrupt_pax_detections += 1;

                std::fs::write(&p, &original).unwrap();
                let (rec_lsn, rec_tablets) = disk.load_all_tablets().unwrap();
                let recovered = rebuild_from_cold_plus_tail(
                    &schema,
                    rec_tablets.into_iter().next().unwrap().1,
                    rec_lsn,
                    &wal_log,
                );
                assert_stores_bit_identical(&recovered, &oracle, final_read_ts, "post-restore");
            }

            if gen_step == 6 && seed.is_multiple_of(20) {
                let ma_path = seed_dir.join("manifest_a.bin");
                let mb_path = seed_dir.join("manifest_b.bin");
                if ma_path.exists() && mb_path.exists() {
                    let orig_a = std::fs::read(&ma_path).unwrap();
                    let orig_b = std::fs::read(&mb_path).unwrap();
                    let mut bad_a = orig_a.clone();
                    let mut bad_b = orig_b.clone();
                    bad_a[0] ^= 0xFF;
                    bad_b[0] ^= 0xFF;
                    std::fs::write(&ma_path, &bad_a).unwrap();
                    std::fs::write(&mb_path, &bad_b).unwrap();
                    assert!(matches!(
                        PaxDiskStore::open(&seed_dir),
                        Err(ZenonError::Corruption(_))
                    ));
                    std::fs::write(&ma_path, &orig_a).unwrap();
                    std::fs::write(&mb_path, &orig_b).unwrap();
                    total_double_corrupt_rejects += 1;
                }
            }
        }

        let _ = std::fs::remove_dir_all(&seed_dir);
    }

    assert_eq!(total_checkpoints, 1200);
    assert!(total_torn_manifest_recoveries >= 250);
    assert!(total_orphan_gcs >= 200);
    assert!(total_corrupt_pax_detections >= 200);
    assert!(total_double_corrupt_rejects >= 5);
    assert!(total_wal_slots_reclaimed >= 200);

    let mut prev_coarse = CoreClock::coarse_ns();
    let mut prev_now = CoreClock::now_ns();
    let mut prev_rdtscp = CoreClock::rdtscp_raw();
    let prev_wall_ms = CoreClock::wall_ms();
    let prev_wall_us = CoreClock::wall_us();
    assert!(prev_coarse >= 1 && prev_now > 0 && prev_rdtscp > 0);
    assert!(prev_wall_ms > 0 && prev_wall_us >= prev_wall_ms * 1_000);
    for _ in 0..1_000 {
        let c = CoreClock::coarse_ns();
        let n = CoreClock::now_ns();
        let r = CoreClock::rdtscp_raw();
        assert!(c >= prev_coarse);
        assert!(n >= prev_now);
        assert!(r >= prev_rdtscp);
        prev_coarse = c;
        prev_now = n;
        prev_rdtscp = r;
    }

    let binding = LaneBinding {
        lane_id: 0,
        frontline_core: CoreId(0),
        logistics_core: CoreId(0),
    };
    let (tx, rx) = create_lane_pair(binding, 16);
    for i in 1..=16u64 {
        assert!(tx.dispatch(LogisticsTask::ReclaimWalSlots {
            checkpoint_lsn: Lsn(i * 10),
        }));
    }
    assert_eq!(tx.pending_tasks(), 16);
    assert!(!tx.dispatch(LogisticsTask::ReloadTlsFromFiles));

    let mut drained = Vec::new();
    assert_eq!(rx.drain_into(&mut drained, 8), 8);
    assert_eq!(tx.pending_tasks(), 8);
    for i in 1..=8u64 {
        assert!(tx.dispatch(LogisticsTask::SealTabletToColdPax {
            table_id,
            tablet_id: TabletId(i),
            checkpoint_lsn: Lsn(160 + i),
        }));
    }
    assert!(!tx.dispatch(LogisticsTask::Shutdown));
    assert_eq!(rx.drain_into(&mut drained, 32), 16);
    assert_eq!(drained.len(), 24);
    assert!(rx.try_recv().is_none());

    let (tx2, rx2) = create_lane_pair(binding, 64);
    let log_thread = thread::spawn(move || {
        let _ = configure_logistics_thread(binding.logistics_core);
        let mut seen = BTreeSet::new();
        loop {
            match rx2.try_recv() {
                Some(LogisticsTask::ReclaimWalSlots { checkpoint_lsn }) => {
                    seen.insert(checkpoint_lsn.0);
                }
                Some(LogisticsTask::Shutdown) => break,
                Some(_) => {}
                None => thread::yield_now(),
            }
        }
        seen
    });

    for i in 1..=200u64 {
        while !tx2.dispatch(LogisticsTask::ReclaimWalSlots {
            checkpoint_lsn: Lsn(i),
        }) {
            thread::yield_now();
        }
    }
    while !tx2.dispatch(LogisticsTask::Shutdown) {
        thread::yield_now();
    }
    let seen = log_thread.join().unwrap();
    assert_eq!(seen.len(), 200);
    assert_eq!(*seen.first().unwrap(), 1);
    assert_eq!(*seen.last().unwrap(), 200);
}
