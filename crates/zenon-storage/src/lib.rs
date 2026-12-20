pub mod btree;
pub mod buffer_pool;
pub mod page;
pub mod pax;
pub mod snapshot;
pub mod tablet;
pub mod undo;

pub use btree::{HotBTree, HotRowEntry};
pub use buffer_pool::{BufferPool, FrameMeta};
pub use page::{
    PAGE_FLAG_ALL_VISIBLE, PAGE_HEADER_SIZE, PAGE_MAGIC, PAGE_PAYLOAD_MAX, PAGE_VERSION,
    PageHeader, PageKind, seal_checksum, verify_checksum,
};
pub use pax::{
    ColdDeltaOverlay, ColdPaxPage, ColdPaxTablet, HotSealRow, LOCAL_REPACK_DEAD_THRESHOLD,
    PAX_PAGE_ROWS, PaxColumn, hash_bytes_u64,
};
pub use snapshot::{CowSnapshotManifest, TableSnapshotEntry, TabletSnapshotEntry};
pub use tablet::{
    BucketRangeTable, COALESCE_FILL_THRESHOLD, DEFAULT_MAX_TABLET_PAGES, DecodedWalDelete,
    DecodedWalPut, PRE_SPLIT_FILL_THRESHOLD, RangeEntry, TableStore, Tablet,
    decode_wal_delete_payload, decode_wal_put_payload, encode_wal_delete_payload,
    encode_wal_put_payload,
};
pub use undo::{RowVersionMeta, Snapshot, UNDO_PTR_NONE, UndoLog, UndoRecord};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use zenon_core::{
        BucketId, ColDef, ColType, DbId, Lsn, PAGE_SIZE, PageId, SECTOR_SIZE, TableId, TableSchema,
        TabletId, TenantId, TxId, Value, encode_key_into, encode_tuple_into,
    };
    use zenon_sim::SimulatedEnv;
    use zenon_wal::{CoreWal, WalConfig};

    use super::*;

    fn test_schema(bucket_count: u16, pure_range: bool) -> TableSchema {
        let cols = vec![
            ColDef {
                name: "id".into(),
                col_type: ColType::Int64,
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
            ColDef {
                name: "score".into(),
                col_type: ColType::Float64,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "tag".into(),
                col_type: ColType::Text,
                nullable: true,
                fixed_offset: 0,
                var_slot: 0,
            },
        ];
        TableSchema::new(
            TableId(1),
            TenantId(1),
            DbId(1),
            "orders".into(),
            cols,
            vec![0],
            vec![0],
            bucket_count,
            pure_range,
        )
    }

    fn key_i64(v: i64) -> Vec<u8> {
        let mut out = Vec::with_capacity(9);
        encode_key_into(&[Value::Int64(v)], &mut out);
        out
    }

    fn row_bytes(
        schema: &TableSchema,
        id: i64,
        amount: Option<i64>,
        score: f64,
        tag: &str,
    ) -> Vec<u8> {
        let row = vec![
            Value::Int64(id),
            amount.map_or(Value::Null, Value::Int64),
            Value::Float64(score),
            Value::Text(tag.to_string()),
        ];
        let mut out = Vec::new();
        encode_tuple_into(schema, &row, &mut out).unwrap();
        out
    }

    #[test]
    fn page_crc32c() {
        let mut page = [0u8; PAGE_SIZE];
        let hdr = PageHeader::new(
            PageId(7),
            TabletId(3),
            PageKind::ColdPaxLeaf,
            Lsn(99),
            128,
            32,
            PAGE_FLAG_ALL_VISIBLE,
        );
        hdr.write_to(&mut page);
        page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + 32].fill(0xAB);

        let crc = seal_checksum(&mut page);
        let verified = verify_checksum(&page).unwrap();
        assert_eq!(verified.crc32c, crc);
        assert_eq!(verified.page_id, PageId(7));
        assert_eq!(verified.tablet_id, TabletId(3));
        assert_eq!(verified.page_kind, PageKind::ColdPaxLeaf);
        assert!(verified.is_all_visible());

        page[PAGE_HEADER_SIZE + 10] ^= 0x01;
        assert!(verify_checksum(&page).is_err());
    }

    #[test]
    fn buffer_pool_runway_and_eviction() {
        let mut pool = BufferPool::new(20).unwrap();
        assert_eq!(pool.free_ratio(), 1.0);
        assert!(!pool.needs_shadow_flush());

        for i in 1..=19u64 {
            let f = pool
                .allocate_frame(PageId(i), TabletId(1), Lsn(i * 10))
                .unwrap();
            pool.frame_bytes_mut(f)[0] = i as u8;
            pool.unpin(f, true, Some(Lsn(i * 10)));
        }
        assert!(pool.free_ratio() < 0.10);
        assert!(pool.needs_shadow_flush());

        let dirty = pool.collect_dirty_frames(5);
        assert_eq!(dirty.len(), 5);
        assert_eq!(pool.frame_meta(dirty[0]).lsn, Lsn(10));
        for f in dirty {
            pool.mark_flushed(f);
        }
        assert!(!pool.needs_shadow_flush());
        assert!(pool.free_ratio() >= 0.10);

        let f20 = pool
            .allocate_frame(PageId(20), TabletId(1), Lsn(200))
            .unwrap();
        pool.unpin(f20, false, None);

        let f21 = pool
            .allocate_frame(PageId(21), TabletId(1), Lsn(210))
            .unwrap();
        pool.unpin(f21, false, None);
        assert!(pool.fetch_page(PageId(21)).is_some());
    }

    #[test]
    fn btree_mvcc_and_intents() {
        let mut tree = HotBTree::new();
        let mut undo = UndoLog::new();
        let k1 = key_i64(1);

        tree.put_version(k1.clone(), b"v1".to_vec(), TxId(10), &mut undo)
            .unwrap();
        tree.put_version(k1.clone(), b"v2".to_vec(), TxId(20), &mut undo)
            .unwrap();
        tree.delete_version(&k1, TxId(30), &mut undo).unwrap();

        let snap_early = Snapshot {
            read_ts: TxId(15),
            active_txs: vec![],
        };
        let snap_mid = Snapshot {
            read_ts: TxId(25),
            active_txs: vec![],
        };
        let snap_active = Snapshot {
            read_ts: TxId(25),
            active_txs: vec![TxId(20)],
        };
        let snap_late = Snapshot {
            read_ts: TxId(35),
            active_txs: vec![],
        };

        assert_eq!(
            tree.get_visible(&k1, &snap_early, &undo),
            Some(b"v1".as_slice())
        );
        assert_eq!(
            tree.get_visible(&k1, &snap_mid, &undo),
            Some(b"v2".as_slice())
        );
        assert_eq!(
            tree.get_visible(&k1, &snap_active, &undo),
            Some(b"v1".as_slice())
        );
        assert_eq!(tree.get_visible(&k1, &snap_late, &undo), None);

        let k2 = key_i64(2);
        tree.put_version(k2.clone(), b"base".to_vec(), TxId(10), &mut undo)
            .unwrap();
        tree.write_intent(k2.clone(), Some(b"pending".to_vec()), TxId(40), &mut undo)
            .unwrap();
        assert!(
            tree.write_intent(k2.clone(), Some(b"conflict".to_vec()), TxId(41), &mut undo)
                .is_err()
        );
        let snap_45 = Snapshot {
            read_ts: TxId(45),
            active_txs: vec![],
        };
        assert_eq!(
            tree.get_visible(&k2, &snap_45, &undo),
            Some(b"base".as_slice())
        );

        assert!(tree.resolve_intent_abort(&k2, TxId(40), &undo).unwrap());
        assert_eq!(
            tree.get_visible(&k2, &snap_45, &undo),
            Some(b"base".as_slice())
        );

        tree.write_intent(k2.clone(), Some(b"committed".to_vec()), TxId(42), &mut undo)
            .unwrap();
        assert!(tree.resolve_intent_commit(&k2, TxId(42)).unwrap());
        assert_eq!(
            tree.get_visible(&k2, &snap_45, &undo),
            Some(b"committed".as_slice())
        );

        let gc = undo.gc_before(TxId(25));
        assert!(gc >= 1);
    }

    #[test]
    fn auto_split_disjoint_ranges() {
        let schema = test_schema(1, true);
        let mut store = TableStore::new(schema.clone(), 2);
        let big_tag = "x".repeat(400);

        for i in 0..80i64 {
            let pk = key_i64(i);
            let payload = row_bytes(&schema, i, Some(i * 10), i as f64, &big_tag);
            store.put(&pk, pk.clone(), payload, TxId(1)).unwrap();
        }

        let initial_tid = store.buckets[0].ranges[0].tablet_id;
        let split = store.check_and_split(initial_tid).unwrap();
        let (left_id, right_id, split_key) = split.expect("expected pre-split");
        assert_ne!(left_id, right_id);
        assert_eq!(store.buckets[0].ranges.len(), 2);
        assert_eq!(store.buckets[0].ranges[0].max_key, split_key);
        assert_eq!(store.buckets[0].ranges[1].min_key, split_key);

        let snap = Snapshot {
            read_ts: TxId(10),
            active_txs: vec![],
        };
        for i in 0..80i64 {
            let pk = key_i64(i);
            let routed = store.route_tablet(&pk, &pk);
            if pk < split_key {
                assert_eq!(routed, left_id);
            } else {
                assert_eq!(routed, right_id);
            }
            assert!(store.get_visible(&pk, &pk, &snap).unwrap().is_some());
        }
    }

    #[test]
    fn cold_pax_pre_aggregates_and_disk_codec() {
        let schema = test_schema(4, false);
        let mut owned = Vec::new();
        for i in 1..=50i64 {
            let pk = key_i64(i);
            let amount = if i % 10 == 0 { None } else { Some(i * 100) };
            let payload = row_bytes(&schema, i, amount, i as f64 * 1.5, "ok");
            owned.push((
                pk,
                RowVersionMeta {
                    tx_id: TxId(5),
                    undo_ptr: 0,
                    deleted: false,
                    intent_tx: TxId(0),
                },
                payload,
            ));
        }
        let refs: Vec<HotSealRow<'_>> = owned
            .iter()
            .map(|(k, m, p)| HotSealRow {
                key: k,
                meta: *m,
                payload: p,
            })
            .collect();

        let cold = ColdPaxTablet::seal_from_hot(
            TabletId(10),
            &schema,
            &refs,
            TxId(10),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();

        assert_eq!(cold.total_rows, 50);
        assert!(cold.all_visible);
        assert_eq!(cold.pages.len(), 1);
        assert!(cold.pages[0].all_visible);
        assert!(cold.pages[0].row_tx_ids.is_empty());

        let zm_id = &cold.pages[0].zone_maps[0];
        assert!(zm_id.may_match_eq_i64(25));
        assert!(!zm_id.may_match_eq_i64(99));
        assert!(cold.pages[0].bloom_filters[0].may_contain_u64(25));
        assert!(cold.find_row_by_key(&key_i64(25)).is_some());
        assert!(cold.find_row_by_key(&key_i64(999)).is_none());

        let agg_amt = &cold.tablet_pre_aggregates[1];
        assert_eq!(agg_amt.row_count, 50);
        assert_eq!(agg_amt.null_count, 5);
        assert_eq!(agg_amt.min_i64, 100);
        assert_eq!(agg_amt.max_i64, 4900);
        let expected_sum: i128 = (1..=50i64)
            .filter(|i| i % 10 != 0)
            .map(|i| (i * 100) as i128)
            .sum();
        assert_eq!(agg_amt.sum_i128, expected_sum);

        let disk_page = cold.pages[0].encode_page(TabletId(10), Lsn(77)).unwrap();
        let (hdr, decoded) = ColdPaxPage::decode_page(&disk_page).unwrap();
        assert!(hdr.is_all_visible());
        assert_eq!(decoded, cold.pages[0]);
    }

    #[test]
    fn cold_delete_bitmap_and_local_repack() {
        let schema = test_schema(1, true);
        let mut store = TableStore::new(schema.clone(), 16);
        for i in 1..=20i64 {
            let pk = key_i64(i);
            let payload = row_bytes(&schema, i, Some(i), i as f64, "cold");
            store.put(&pk, pk.clone(), payload, TxId(2)).unwrap();
        }
        let tid = store.buckets[0].ranges[0].tablet_id;
        store.seal_tablet(tid, TxId(10)).unwrap();

        for i in 1..=5i64 {
            store.delete(&key_i64(i), &key_i64(i), TxId(12)).unwrap();
        }
        let pk6 = key_i64(6);
        let updated6 = row_bytes(&schema, 6, Some(6000), 6.0, "mutated");
        store
            .put(&pk6, pk6.clone(), updated6.clone(), TxId(13))
            .unwrap();

        let snap_old = Snapshot {
            read_ts: TxId(10),
            active_txs: vec![],
        };
        let snap_new = Snapshot {
            read_ts: TxId(20),
            active_txs: vec![],
        };
        assert!(
            store
                .get_visible(&key_i64(1), &key_i64(1), &snap_old)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_visible(&key_i64(1), &key_i64(1), &snap_new)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store.get_visible(&pk6, &pk6, &snap_new).unwrap(),
            Some(updated6)
        );

        let tablet = store.tablet_mut(tid).unwrap();
        assert!(tablet.delta.dead_ratio() > 0.20);
        assert!(tablet.delta.needs_local_repack());

        let repacked = tablet.repack_cold(&schema, TxId(20)).unwrap().unwrap();
        assert_eq!(repacked.total_rows, 15);
        assert!(repacked.all_visible);
        assert_eq!(tablet.delta.dead_count(), 0);
        assert!(!tablet.delta.needs_local_repack());
        assert!(repacked.find_row_by_key(&key_i64(1)).is_none());
        assert!(repacked.find_row_by_key(&pk6).is_some());
    }

    #[test]
    fn adjacent_coalesce_under_15_pct() {
        let schema = test_schema(1, true);
        let mut store = TableStore::new(schema.clone(), 2);
        let big_tag = "z".repeat(400);
        for i in 0..80i64 {
            let pk = key_i64(i);
            let payload = row_bytes(&schema, i, Some(i), i as f64, &big_tag);
            store.put(&pk, pk.clone(), payload, TxId(1)).unwrap();
        }
        let tid = store.buckets[0].ranges[0].tablet_id;
        let (left_id, right_id, _) = store.check_and_split(tid).unwrap().unwrap();
        assert_eq!(store.buckets[0].ranges.len(), 2);

        store.tablet_mut(left_id).unwrap().max_pages = 20;
        store.tablet_mut(right_id).unwrap().max_pages = 20;
        assert!(store.tablet(left_id).unwrap().fill_ratio() < 0.15);
        assert!(store.tablet(right_id).unwrap().fill_ratio() < 0.15);

        let merged = store.coalesce_adjacent(BucketId(0), TxId(10)).unwrap();
        assert_eq!(merged, Some((left_id, right_id)));
        assert_eq!(store.buckets[0].ranges.len(), 1);
        assert!(store.buckets[0].ranges[0].max_key.is_empty());
        assert_eq!(store.tablet_count(), 1);

        let snap = Snapshot {
            read_ts: TxId(10),
            active_txs: vec![],
        };
        assert!(
            store
                .get_visible(&key_i64(0), &key_i64(0), &snap)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_visible(&key_i64(79), &key_i64(79), &snap)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn cow_snapshot_and_wal_recovery() {
        let schema = test_schema(4, false);
        let env = SimulatedEnv::new(42);
        let dir = PathBuf::from("/sim/storage_wal");
        let cfg = WalConfig {
            segment_size: (SECTOR_SIZE as u64) * 8,
            batch_buf_size: SECTOR_SIZE * 4,
            gc_live_ratio_threshold: 0.5,
        };
        let mut wal = CoreWal::open(env, &dir, cfg).unwrap();
        let mut store = TableStore::new(schema.clone(), 16);

        for i in 1..=12i64 {
            let pk = key_i64(i);
            let payload = row_bytes(&schema, i, Some(i * 10), i as f64, "wal");
            store
                .put_with_wal(&mut wal, &pk, pk.clone(), payload, TxId(i as u64), true)
                .unwrap();
        }
        store
            .delete_with_wal(&mut wal, &key_i64(3), &key_i64(3), TxId(20), true)
            .unwrap();

        let tablet_ids: Vec<TabletId> = store.tablets_iter().map(|t| t.id).collect();
        for tid in &tablet_ids {
            store.seal_tablet(*tid, TxId(100)).unwrap();
        }

        let manifest = CowSnapshotManifest::capture(1, 1_000_000, TxId(100), &[&store]);
        let json = manifest.to_json().unwrap();
        let roundtrip = CowSnapshotManifest::from_json(&json).unwrap();
        assert_eq!(roundtrip.snapshot_id, 1);
        assert_eq!(roundtrip.tables.len(), 1);

        let branched = manifest.branch_table_store(schema.id, 16).unwrap();
        for tid in &tablet_ids {
            let orig_arc = store.tablet(*tid).unwrap().cold.as_ref().unwrap();
            let branch_arc = branched.tablet(*tid).unwrap().cold.as_ref().unwrap();
            assert!(Arc::ptr_eq(orig_arc, branch_arc));
        }

        let env = wal.close().unwrap();
        let (_wal2, recovered, applied) =
            TableStore::recover_from_wal(env, &dir, cfg, schema, 16).unwrap();
        assert_eq!(applied, 13);
        let snap = Snapshot {
            read_ts: TxId(100),
            active_txs: vec![],
        };
        assert!(
            recovered
                .get_visible(&key_i64(1), &key_i64(1), &snap)
                .unwrap()
                .is_some()
        );
        assert!(
            recovered
                .get_visible(&key_i64(3), &key_i64(3), &snap)
                .unwrap()
                .is_none()
        );
    }
}
