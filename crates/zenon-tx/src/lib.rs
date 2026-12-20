pub mod coordinator;
pub mod hlc;
pub mod rollup;
pub mod tx_table;

pub use coordinator::{MaintenanceReport, TxManager};
pub use hlc::{
    HLC_LOGICAL_BITS, HLC_LOGICAL_MASK, HLC_PHYSICAL_MASK, HlcClock, hlc_logical, hlc_physical_ms,
    pack_hlc,
};
pub use rollup::{RollupDef, RollupStore};
pub use tx_table::{ParticipantKey, TxState, TxTable};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::thread;

    use zenon_core::{
        ColDef, ColType, DbId, IndexDef, IndexId, IndexKind, Lsn, RaftTerm, SECTOR_SIZE, TableId,
        TableSchema, TabletId, TenantId, TxId, Value, ZenonError, encode_key_into,
    };
    use zenon_env::{Clock, Rng};
    use zenon_sim::SimulatedEnv;
    use zenon_wal::{WalConfig, WalRecord, WalRecordKind};

    use crate::coordinator::encode_wal_intent_payload;

    use super::*;

    fn test_wal_cfg() -> WalConfig {
        WalConfig {
            segment_size: (SECTOR_SIZE as u64) * 16,
            batch_buf_size: SECTOR_SIZE * 4,
            gc_live_ratio_threshold: 0.5,
        }
    }

    fn kv_schema(id: u32, name: &str, buckets: u16, pure_range: bool) -> TableSchema {
        let cols = vec![
            ColDef {
                name: "id".into(),
                col_type: ColType::Int64,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "val".into(),
                col_type: ColType::Int64,
                nullable: true,
                fixed_offset: 0,
                var_slot: 0,
            },
        ];
        TableSchema::new(
            TableId(id),
            TenantId(1),
            DbId(1),
            name.into(),
            cols,
            vec![0],
            vec![0],
            buckets,
            pure_range,
        )
    }

    fn account_schema(id: u32, buckets: u16) -> TableSchema {
        let cols = vec![
            ColDef {
                name: "id".into(),
                col_type: ColType::Int64,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "tenant".into(),
                col_type: ColType::Int64,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "email".into(),
                col_type: ColType::Text,
                nullable: true,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "balance".into(),
                col_type: ColType::Int64,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
        ];
        TableSchema::new(
            TableId(id),
            TenantId(1),
            DbId(1),
            "accounts".into(),
            cols,
            vec![0],
            vec![0],
            buckets,
            false,
        )
    }

    #[test]
    fn hlc_monotonic() {
        let clock = Arc::new(HlcClock::new(1_000));
        let mut prev = clock.next_ts(1_000);
        assert_eq!(hlc_physical_ms(prev), 1_000);
        assert_eq!(hlc_logical(prev), 1);

        for _ in 0..16 {
            let ts = clock.next_ts(500);
            assert!(ts > prev);
            assert_eq!(hlc_physical_ms(ts), 1_000);
            prev = ts;
        }

        let jumped = clock.next_ts(2_000);
        assert!(jumped > prev);
        assert_eq!(hlc_physical_ms(jumped), 2_000);
        assert_eq!(hlc_logical(jumped), 0);

        let remote = pack_hlc(5_000, 42);
        let obs = clock.observe_remote(remote, 2_000);
        assert!(obs > remote);
        assert_eq!(hlc_physical_ms(obs), 5_000);
        assert_eq!(hlc_logical(obs), 43);

        let near_wrap = pack_hlc(6_000, u16::MAX);
        let wrapped = clock.observe_remote(near_wrap, 2_000);
        assert!(wrapped > near_wrap);
        assert_eq!(hlc_physical_ms(wrapped), 6_001);
        assert_eq!(hlc_logical(wrapped), 0);

        let mut handles = Vec::new();
        for _ in 0..4 {
            let c = Arc::clone(&clock);
            handles.push(thread::spawn(move || {
                let mut local = Vec::with_capacity(256);
                let mut last = TxId(0);
                for i in 0..256u64 {
                    let t = c.next_ts(6_000 + (i / 16));
                    assert!(t > last);
                    last = t;
                    local.push(t);
                }
                local
            }));
        }
        let mut all = Vec::new();
        for h in handles {
            all.extend(h.join().unwrap());
        }
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 4 * 256);
    }

    #[test]
    fn single_tablet_fast_path() {
        let env = SimulatedEnv::new(11);
        let dir = PathBuf::from("/sim/tx_single");
        let mut mgr = TxManager::open(env, &dir, test_wal_cfg()).unwrap();
        mgr.create_table(kv_schema(1, "items", 1, true)).unwrap();

        let tx1 = mgr.begin_tx();
        for i in 1..=20i64 {
            mgr.tx_put(tx1, TableId(1), vec![Value::Int64(i), Value::Int64(i * 10)])
                .unwrap();
        }
        assert_eq!(
            mgr.tx_get(tx1, TableId(1), &[Value::Int64(5)]).unwrap(),
            Some(vec![Value::Int64(5), Value::Int64(50)])
        );
        mgr.commit_tx(tx1).unwrap();
        assert_eq!(mgr.single_tablet_commits(), 1);
        assert_eq!(mgr.parallel_2pc_commits(), 0);

        let tx2 = mgr.begin_tx();
        assert!(mgr.tx_delete(tx2, TableId(1), &[Value::Int64(20)]).unwrap());
        mgr.tx_put(tx2, TableId(1), vec![Value::Int64(1), Value::Int64(100)])
            .unwrap();
        mgr.commit_tx(tx2).unwrap();
        assert_eq!(mgr.single_tablet_commits(), 2);
        assert_eq!(mgr.parallel_2pc_commits(), 0);

        assert_eq!(mgr.seal_cold_tablets(TableId(1)).unwrap(), 1);

        let tx3 = mgr.begin_tx();
        let agg = mgr.tx_pre_aggregates(tx3, TableId(1), 1).unwrap();
        assert_eq!(agg.row_count, 19);
        assert_eq!(agg.min_i64, 20);
        assert_eq!(agg.max_i64, 190);
        let expected_sum: i128 = 100 + (2..=19i128).map(|i| i * 10).sum::<i128>();
        assert_eq!(agg.sum_i128, expected_sum);

        let scanned = mgr.tx_scan_table(tx3, TableId(1)).unwrap();
        assert_eq!(scanned.len(), 19);
        mgr.commit_tx(tx3).unwrap();

        let snap = mgr.capture_snapshot();
        assert_eq!(snap.tables.len(), 1);
        let _report = mgr.run_shadow_maintenance().unwrap();
    }

    #[test]
    fn parallel_commits_2pc_multi_table() {
        let env = SimulatedEnv::new(22);
        let dir = PathBuf::from("/sim/tx_2pc");
        let mut mgr = TxManager::open(env, &dir, test_wal_cfg()).unwrap();
        mgr.create_table(kv_schema(1, "t1", 4, false)).unwrap();
        mgr.create_table(kv_schema(2, "t2", 4, false)).unwrap();

        let init = mgr.begin_tx();
        mgr.tx_put(init, TableId(1), vec![Value::Int64(1), Value::Int64(100)])
            .unwrap();
        mgr.tx_put(init, TableId(2), vec![Value::Int64(1), Value::Int64(200)])
            .unwrap();
        mgr.commit_tx(init).unwrap();
        assert_eq!(mgr.parallel_2pc_commits(), 1);

        let reader_before = mgr.begin_tx();

        let writer = mgr.begin_tx();
        mgr.tx_put(writer, TableId(1), vec![Value::Int64(1), Value::Int64(75)])
            .unwrap();
        mgr.tx_put(writer, TableId(2), vec![Value::Int64(1), Value::Int64(225)])
            .unwrap();
        let stage_ts = mgr.stage_tx(writer).unwrap();
        assert!(matches!(
            mgr.tx_table().status(writer),
            Some(TxState::Staging { commit_ts, .. }) if *commit_ts == stage_ts
        ));

        assert_eq!(
            mgr.tx_get(reader_before, TableId(1), &[Value::Int64(1)])
                .unwrap(),
            Some(vec![Value::Int64(1), Value::Int64(100)])
        );
        assert_eq!(
            mgr.tx_get(reader_before, TableId(2), &[Value::Int64(1)])
                .unwrap(),
            Some(vec![Value::Int64(1), Value::Int64(200)])
        );

        let reader_after = mgr.begin_tx();
        assert_eq!(
            mgr.tx_get(reader_after, TableId(1), &[Value::Int64(1)])
                .unwrap(),
            Some(vec![Value::Int64(1), Value::Int64(75)])
        );
        assert_eq!(
            mgr.tx_get(reader_after, TableId(2), &[Value::Int64(1)])
                .unwrap(),
            Some(vec![Value::Int64(1), Value::Int64(225)])
        );
        assert_eq!(
            mgr.tx_scan_table(reader_after, TableId(1)).unwrap().len(),
            1
        );

        mgr.resolve_staged_tx(writer).unwrap();
        assert_eq!(
            mgr.tx_table().status(writer),
            Some(&TxState::Committed(stage_ts))
        );
        mgr.commit_tx(reader_before).unwrap();
        mgr.commit_tx(reader_after).unwrap();

        let abort_w = mgr.begin_tx();
        mgr.tx_put(
            abort_w,
            TableId(1),
            vec![Value::Int64(1), Value::Int64(999)],
        )
        .unwrap();
        mgr.tx_put(
            abort_w,
            TableId(2),
            vec![Value::Int64(1), Value::Int64(999)],
        )
        .unwrap();
        mgr.stage_tx(abort_w).unwrap();
        mgr.abort_tx(abort_w).unwrap();

        let verify = mgr.begin_tx();
        assert_eq!(
            mgr.tx_get(verify, TableId(1), &[Value::Int64(1)]).unwrap(),
            Some(vec![Value::Int64(1), Value::Int64(75)])
        );
        assert_eq!(
            mgr.tx_get(verify, TableId(2), &[Value::Int64(1)]).unwrap(),
            Some(vec![Value::Int64(1), Value::Int64(225)])
        );
        mgr.commit_tx(verify).unwrap();
    }

    #[test]
    fn hermitage_snapshot_isolation() {
        let env = SimulatedEnv::new(33);
        let dir = PathBuf::from("/sim/tx_hermitage");
        let mut mgr = TxManager::open(env, &dir, test_wal_cfg()).unwrap();
        mgr.create_table(kv_schema(1, "test", 4, false)).unwrap();

        let seed = mgr.begin_tx();
        mgr.tx_put(seed, TableId(1), vec![Value::Int64(1), Value::Int64(10)])
            .unwrap();
        mgr.tx_put(seed, TableId(1), vec![Value::Int64(2), Value::Int64(20)])
            .unwrap();
        mgr.commit_tx(seed).unwrap();

        let t1 = mgr.begin_tx();
        let t2 = mgr.begin_tx();
        mgr.tx_put(t1, TableId(1), vec![Value::Int64(1), Value::Int64(11)])
            .unwrap();
        mgr.tx_put(t2, TableId(1), vec![Value::Int64(1), Value::Int64(12)])
            .unwrap();
        mgr.tx_put(t1, TableId(1), vec![Value::Int64(2), Value::Int64(11)])
            .unwrap();
        mgr.commit_tx(t1).unwrap();
        let g0_res = mgr.tx_put(t2, TableId(1), vec![Value::Int64(2), Value::Int64(12)]);
        assert!(matches!(g0_res, Err(ZenonError::TxConflict(_))));
        assert!(matches!(mgr.commit_tx(t2), Err(ZenonError::TxConflict(_))));
        let chk = mgr.begin_tx();
        assert_eq!(
            mgr.tx_get(chk, TableId(1), &[Value::Int64(1)]).unwrap(),
            Some(vec![Value::Int64(1), Value::Int64(11)])
        );
        assert_eq!(
            mgr.tx_get(chk, TableId(1), &[Value::Int64(2)]).unwrap(),
            Some(vec![Value::Int64(2), Value::Int64(11)])
        );
        mgr.commit_tx(chk).unwrap();

        let g1a_w = mgr.begin_tx();
        let g1a_r = mgr.begin_tx();
        mgr.tx_put(g1a_w, TableId(1), vec![Value::Int64(1), Value::Int64(101)])
            .unwrap();
        assert_eq!(
            mgr.tx_get(g1a_r, TableId(1), &[Value::Int64(1)]).unwrap(),
            Some(vec![Value::Int64(1), Value::Int64(11)])
        );
        mgr.abort_tx(g1a_w).unwrap();
        assert_eq!(
            mgr.tx_get(g1a_r, TableId(1), &[Value::Int64(1)]).unwrap(),
            Some(vec![Value::Int64(1), Value::Int64(11)])
        );
        mgr.commit_tx(g1a_r).unwrap();

        let g1b_w = mgr.begin_tx();
        let g1b_r = mgr.begin_tx();
        mgr.tx_put(g1b_w, TableId(1), vec![Value::Int64(1), Value::Int64(101)])
            .unwrap();
        assert_eq!(
            mgr.tx_get(g1b_r, TableId(1), &[Value::Int64(1)]).unwrap(),
            Some(vec![Value::Int64(1), Value::Int64(11)])
        );
        mgr.tx_put(g1b_w, TableId(1), vec![Value::Int64(1), Value::Int64(102)])
            .unwrap();
        mgr.commit_tx(g1b_w).unwrap();
        assert_eq!(
            mgr.tx_get(g1b_r, TableId(1), &[Value::Int64(1)]).unwrap(),
            Some(vec![Value::Int64(1), Value::Int64(11)])
        );
        mgr.commit_tx(g1b_r).unwrap();

        let g1c_1 = mgr.begin_tx();
        let g1c_2 = mgr.begin_tx();
        mgr.tx_put(g1c_1, TableId(1), vec![Value::Int64(1), Value::Int64(201)])
            .unwrap();
        mgr.tx_put(g1c_2, TableId(1), vec![Value::Int64(2), Value::Int64(202)])
            .unwrap();
        assert_eq!(
            mgr.tx_get(g1c_1, TableId(1), &[Value::Int64(2)]).unwrap(),
            Some(vec![Value::Int64(2), Value::Int64(11)])
        );
        assert_eq!(
            mgr.tx_get(g1c_2, TableId(1), &[Value::Int64(1)]).unwrap(),
            Some(vec![Value::Int64(1), Value::Int64(102)])
        );
        mgr.commit_tx(g1c_1).unwrap();
        mgr.commit_tx(g1c_2).unwrap();

        let p4_1 = mgr.begin_tx();
        let p4_2 = mgr.begin_tx();
        let v1 = mgr
            .tx_get(p4_1, TableId(1), &[Value::Int64(1)])
            .unwrap()
            .unwrap()[1]
            .as_i64()
            .unwrap();
        let v2 = mgr
            .tx_get(p4_2, TableId(1), &[Value::Int64(1)])
            .unwrap()
            .unwrap()[1]
            .as_i64()
            .unwrap();
        mgr.tx_put(
            p4_1,
            TableId(1),
            vec![Value::Int64(1), Value::Int64(v1 + 1)],
        )
        .unwrap();
        mgr.tx_put(
            p4_2,
            TableId(1),
            vec![Value::Int64(1), Value::Int64(v2 + 1)],
        )
        .unwrap();
        mgr.commit_tx(p4_1).unwrap();
        assert!(matches!(
            mgr.commit_tx(p4_2),
            Err(ZenonError::TxConflict(_))
        ));

        let rr_r = mgr.begin_tx();
        let first = mgr.tx_get(rr_r, TableId(1), &[Value::Int64(1)]).unwrap();
        let rr_w = mgr.begin_tx();
        mgr.tx_put(rr_w, TableId(1), vec![Value::Int64(1), Value::Int64(500)])
            .unwrap();
        mgr.commit_tx(rr_w).unwrap();
        let second = mgr.tx_get(rr_r, TableId(1), &[Value::Int64(1)]).unwrap();
        assert_eq!(first, second);
        mgr.commit_tx(rr_r).unwrap();

        let reset = mgr.begin_tx();
        mgr.tx_put(reset, TableId(1), vec![Value::Int64(1), Value::Int64(60)])
            .unwrap();
        mgr.tx_put(reset, TableId(1), vec![Value::Int64(2), Value::Int64(40)])
            .unwrap();
        mgr.commit_tx(reset).unwrap();

        let skew_r = mgr.begin_tx();
        let rx = mgr
            .tx_get(skew_r, TableId(1), &[Value::Int64(1)])
            .unwrap()
            .unwrap()[1]
            .as_i64()
            .unwrap();
        let skew_w = mgr.begin_tx();
        mgr.tx_put(skew_w, TableId(1), vec![Value::Int64(1), Value::Int64(50)])
            .unwrap();
        mgr.tx_put(skew_w, TableId(1), vec![Value::Int64(2), Value::Int64(50)])
            .unwrap();
        mgr.commit_tx(skew_w).unwrap();
        let ry = mgr
            .tx_get(skew_r, TableId(1), &[Value::Int64(2)])
            .unwrap()
            .unwrap()[1]
            .as_i64()
            .unwrap();
        assert_eq!(rx + ry, 100);
        assert_eq!((rx, ry), (60, 40));
        mgr.commit_tx(skew_r).unwrap();
    }

    #[test]
    fn hybrid_global_and_local_unique_index() {
        let env = SimulatedEnv::new(44);
        let dir = PathBuf::from("/sim/tx_hybrid_idx");
        let mut mgr = TxManager::open(env, &dir, test_wal_cfg()).unwrap();
        mgr.create_table(account_schema(1, 4)).unwrap();

        let local_idx = IndexDef {
            id: IndexId(1),
            name: "idx_tenant_local".into(),
            table_id: TableId(1),
            cols: vec![1],
            unique: false,
            kind: IndexKind::Local,
        };
        mgr.create_index(local_idx).unwrap();

        let t0 = mgr.begin_tx();
        mgr.tx_put(
            t0,
            TableId(1),
            vec![
                Value::Int64(1),
                Value::Int64(10),
                Value::Text("alice@zenon.db".into()),
                Value::Int64(100),
            ],
        )
        .unwrap();
        mgr.commit_tx(t0).unwrap();
        assert_eq!(mgr.single_tablet_commits(), 1);
        assert_eq!(mgr.parallel_2pc_commits(), 0);

        let global_unique = IndexDef {
            id: IndexId(2),
            name: "idx_email_global_uniq".into(),
            table_id: TableId(1),
            cols: vec![2],
            unique: true,
            kind: IndexKind::Global,
        };
        mgr.create_index(global_unique).unwrap();

        let t1 = mgr.begin_tx();
        let dup = mgr.tx_put(
            t1,
            TableId(1),
            vec![
                Value::Int64(2),
                Value::Int64(10),
                Value::Text("alice@zenon.db".into()),
                Value::Int64(50),
            ],
        );
        assert!(matches!(dup, Err(ZenonError::DuplicateKey(_))));

        mgr.tx_put(
            t1,
            TableId(1),
            vec![
                Value::Int64(2),
                Value::Int64(10),
                Value::Text("bob@zenon.db".into()),
                Value::Int64(200),
            ],
        )
        .unwrap();
        mgr.tx_put(
            t1,
            TableId(1),
            vec![
                Value::Int64(3),
                Value::Int64(20),
                Value::Null,
                Value::Int64(300),
            ],
        )
        .unwrap();
        mgr.tx_put(
            t1,
            TableId(1),
            vec![
                Value::Int64(4),
                Value::Int64(20),
                Value::Null,
                Value::Int64(400),
            ],
        )
        .unwrap();
        mgr.commit_tx(t1).unwrap();
        assert_eq!(mgr.parallel_2pc_commits(), 1);

        let t2 = mgr.begin_tx();
        let by_email = mgr
            .tx_lookup_index(
                t2,
                TableId(1),
                IndexId(2),
                &[Value::Text("bob@zenon.db".into())],
            )
            .unwrap();
        assert_eq!(by_email.len(), 1);
        assert_eq!(by_email[0][0], Value::Int64(2));

        let by_tenant = mgr
            .tx_lookup_index(t2, TableId(1), IndexId(1), &[Value::Int64(10)])
            .unwrap();
        assert_eq!(by_tenant.len(), 2);

        mgr.tx_put(
            t2,
            TableId(1),
            vec![
                Value::Int64(2),
                Value::Int64(10),
                Value::Text("bob2@zenon.db".into()),
                Value::Int64(250),
            ],
        )
        .unwrap();
        mgr.commit_tx(t2).unwrap();

        let t3 = mgr.begin_tx();
        assert!(
            mgr.tx_lookup_index(
                t3,
                TableId(1),
                IndexId(2),
                &[Value::Text("bob@zenon.db".into())],
            )
            .unwrap()
            .is_empty()
        );
        let updated = mgr
            .tx_lookup_index(
                t3,
                TableId(1),
                IndexId(2),
                &[Value::Text("bob2@zenon.db".into())],
            )
            .unwrap();
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0][3], Value::Int64(250));
        mgr.commit_tx(t3).unwrap();
    }

    #[test]
    fn incremental_rollup_consistency() {
        let env = SimulatedEnv::new(55);
        let dir = PathBuf::from("/sim/tx_rollup");
        let mut mgr = TxManager::open(env, &dir, test_wal_cfg()).unwrap();

        let cols = vec![
            ColDef {
                name: "id".into(),
                col_type: ColType::Int64,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "dept".into(),
                col_type: ColType::Text,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "amount".into(),
                col_type: ColType::Int64,
                nullable: true,
                fixed_offset: 0,
                var_slot: 0,
            },
        ];
        mgr.create_table(TableSchema::new(
            TableId(1),
            TenantId(1),
            DbId(1),
            "sales".into(),
            cols,
            vec![0],
            vec![0],
            4,
            false,
        ))
        .unwrap();

        mgr.create_rollup(RollupDef {
            name: "sales_by_dept".into(),
            table_id: TableId(1),
            group_cols: vec![1],
            agg_col: Some(2),
        })
        .unwrap();

        let tx1 = mgr.begin_tx();
        mgr.tx_put(
            tx1,
            TableId(1),
            vec![
                Value::Int64(1),
                Value::Text("eng".into()),
                Value::Int64(100),
            ],
        )
        .unwrap();
        mgr.tx_put(
            tx1,
            TableId(1),
            vec![
                Value::Int64(2),
                Value::Text("eng".into()),
                Value::Int64(500),
            ],
        )
        .unwrap();
        mgr.tx_put(
            tx1,
            TableId(1),
            vec![Value::Int64(3), Value::Text("eng".into()), Value::Null],
        )
        .unwrap();
        mgr.tx_put(
            tx1,
            TableId(1),
            vec![
                Value::Int64(4),
                Value::Text("ops".into()),
                Value::Int64(250),
            ],
        )
        .unwrap();
        mgr.commit_tx(tx1).unwrap();

        let tx_abort = mgr.begin_tx();
        mgr.tx_put(
            tx_abort,
            TableId(1),
            vec![
                Value::Int64(5),
                Value::Text("ops".into()),
                Value::Int64(9999),
            ],
        )
        .unwrap();
        mgr.abort_tx(tx_abort).unwrap();

        let tx2 = mgr.begin_tx();
        mgr.tx_put(
            tx2,
            TableId(1),
            vec![
                Value::Int64(2),
                Value::Text("eng".into()),
                Value::Int64(300),
            ],
        )
        .unwrap();
        assert!(mgr.tx_delete(tx2, TableId(1), &[Value::Int64(4)]).unwrap());
        mgr.commit_tx(tx2).unwrap();

        let groups = mgr.query_rollup("sales_by_dept").unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].0, vec![Value::Text("eng".into())]);
        let agg = groups[0].1;
        assert_eq!(agg.row_count, 3);
        assert_eq!(agg.null_count, 1);
        assert_eq!(agg.sum_i128, 400);
        assert_eq!(agg.min_i64, 100);
        assert_eq!(agg.max_i64, 300);
    }

    #[test]
    fn dst_parallel_commits_crash_recovery() {
        let base_schema = || {
            let mut s = account_schema(1, 4);
            s.indexes.push(IndexDef {
                id: IndexId(1),
                name: "idx_email_uniq".into(),
                table_id: TableId(1),
                cols: vec![2],
                unique: true,
                kind: IndexKind::Global,
            });
            s.indexes.push(IndexDef {
                id: IndexId(2),
                name: "idx_tenant_local".into(),
                table_id: TableId(1),
                cols: vec![1],
                unique: false,
                kind: IndexKind::Local,
            });
            s
        };

        for seed in 1..=24u64 {
            let dir = PathBuf::from(format!("/sim/dst_2pc_{seed}"));
            let cfg = test_wal_cfg();
            let env = SimulatedEnv::new(seed * 97 + 13);
            let mut mgr = TxManager::open(env, &dir, cfg).unwrap();
            mgr.create_table(base_schema()).unwrap();

            let mut oracle: BTreeMap<i64, (i64, String, i64)> = BTreeMap::new();
            let init_tx = mgr.begin_tx();
            for id in 1..=12i64 {
                let tenant = (id % 3) + 1;
                let email = format!("u{id}_0@zenon.io");
                let bal = 1_000i64;
                mgr.tx_put(
                    init_tx,
                    TableId(1),
                    vec![
                        Value::Int64(id),
                        Value::Int64(tenant),
                        Value::Text(email.clone()),
                        Value::Int64(bal),
                    ],
                )
                .unwrap();
                oracle.insert(id, (tenant, email, bal));
            }
            mgr.commit_tx(init_tx).unwrap();

            for step in 1..=20u64 {
                let r = mgr.wal_mut().env_mut().next_u64();
                let a = (r % 12) as i64 + 1;
                let b = ((r / 13) % 12) as i64 + 1;
                let b = if a == b { (a % 12) + 1 } else { b };
                let delta = ((r / 29) % 50) as i64 + 1;
                let action = (r / 7) % 5;

                match action {
                    0..=2 => {
                        let tx = mgr.begin_tx();
                        let (ta, _, ba) = oracle[&a].clone();
                        let (tb, _, bb) = oracle[&b].clone();
                        let ea = format!("u{a}_{step}@zenon.io");
                        let eb = format!("u{b}_{step}@zenon.io");
                        mgr.tx_put(
                            tx,
                            TableId(1),
                            vec![
                                Value::Int64(a),
                                Value::Int64(ta),
                                Value::Text(ea.clone()),
                                Value::Int64(ba - delta),
                            ],
                        )
                        .unwrap();
                        mgr.tx_put(
                            tx,
                            TableId(1),
                            vec![
                                Value::Int64(b),
                                Value::Int64(tb),
                                Value::Text(eb.clone()),
                                Value::Int64(bb + delta),
                            ],
                        )
                        .unwrap();

                        if action == 2 {
                            mgr.stage_tx(tx).unwrap();
                            oracle.insert(a, (ta, ea, ba - delta));
                            oracle.insert(b, (tb, eb, bb + delta));

                            let mut sim = mgr.into_env();
                            sim.crash_power_loss();
                            mgr = TxManager::recover(sim, &dir, cfg, vec![base_schema()]).unwrap();
                        } else {
                            mgr.commit_tx(tx).unwrap();
                            oracle.insert(a, (ta, ea, ba - delta));
                            oracle.insert(b, (tb, eb, bb + delta));
                        }
                    }
                    3 => {
                        let fake_tx = mgr.hlc().next_ts(mgr.wal().env().wall_unix_us() / 1_000);
                        let mut pk = Vec::new();
                        encode_key_into(&[Value::Int64(a)], &mut pk);
                        let p = ParticipantKey {
                            table_id: TableId(1),
                            index_id: None,
                            tablet_id: TabletId(1),
                            key: pk.clone(),
                        };
                        let payload = encode_wal_intent_payload(
                            &p,
                            TxId(fake_tx.0 + 1),
                            &pk,
                            Some(b"incomplete-intent"),
                        );
                        mgr.wal_mut().append_record(&WalRecord {
                            kind: WalRecordKind::TxPrepare,
                            tablet_id: TabletId(1),
                            raft_term: RaftTerm(0),
                            tablet_lsn: Lsn(0),
                            tx_id: fake_tx,
                            payload,
                        });
                        let flush_sync = (r & 1) == 0;
                        mgr.wal_mut().flush_group_commit(flush_sync).unwrap();
                        let seg_path = mgr.wal().active_segment_path().to_path_buf();
                        let off = mgr.wal().active_offset();

                        let mut sim = mgr.into_env();
                        if flush_sync {
                            sim.crash_power_loss();
                        } else {
                            sim.crash_with_torn_sector(
                                &seg_path,
                                off.saturating_sub(SECTOR_SIZE as u64),
                            );
                        }
                        mgr = TxManager::recover(sim, &dir, cfg, vec![base_schema()]).unwrap();
                    }
                    _ => {
                        let tx = mgr.begin_tx();
                        let (ta, _, ba) = oracle[&a].clone();
                        mgr.tx_put(
                            tx,
                            TableId(1),
                            vec![
                                Value::Int64(a),
                                Value::Int64(ta),
                                Value::Text(format!("aborted_{step}@zenon.io")),
                                Value::Int64(ba + 777),
                            ],
                        )
                        .unwrap();
                        mgr.abort_tx(tx).unwrap();
                    }
                }
            }

            let mut sim = mgr.into_env();
            sim.crash_power_loss();
            let mut recovered = TxManager::recover(sim, &dir, cfg, vec![base_schema()]).unwrap();

            let rtx = recovered.begin_tx();
            let scanned = recovered.tx_scan_table(rtx, TableId(1)).unwrap();
            assert_eq!(
                scanned.len(),
                oracle.len(),
                "seed {seed} row count mismatch"
            );

            let mut total_balance = 0i64;
            for (&id, (exp_tenant, exp_email, exp_bal)) in &oracle {
                let row = recovered
                    .tx_get(rtx, TableId(1), &[Value::Int64(id)])
                    .unwrap()
                    .unwrap_or_else(|| panic!("seed {seed} missing row {id}"));
                assert_eq!(row[1], Value::Int64(*exp_tenant));
                assert_eq!(row[2], Value::Text(exp_email.clone()));
                assert_eq!(row[3], Value::Int64(*exp_bal));
                total_balance += *exp_bal;

                let g_rows = recovered
                    .tx_lookup_index(
                        rtx,
                        TableId(1),
                        IndexId(1),
                        &[Value::Text(exp_email.clone())],
                    )
                    .unwrap();
                assert_eq!(
                    g_rows.len(),
                    1,
                    "seed {seed} global index mismatch for id {id}"
                );
                assert_eq!(g_rows[0], row);
            }
            assert_eq!(
                total_balance, 12_000,
                "seed {seed} balance conservation broken"
            );

            for tenant in 1..=3i64 {
                let l_rows = recovered
                    .tx_lookup_index(rtx, TableId(1), IndexId(2), &[Value::Int64(tenant)])
                    .unwrap();
                let expected_cnt = oracle.values().filter(|(t, _, _)| *t == tenant).count();
                assert_eq!(
                    l_rows.len(),
                    expected_cnt,
                    "seed {seed} local index mismatch for tenant {tenant}"
                );
            }
            recovered.commit_tx(rtx).unwrap();
        }
    }
}
