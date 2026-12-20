pub mod btree;
pub mod buffer_pool;
pub mod namespace;
pub mod page;
pub mod pax;
pub mod pax_store;
pub mod snapshot;
pub mod tablet;
pub mod undo;

pub use btree::{HotBTree, HotRowEntry};
pub use buffer_pool::{BufferPool, FrameMeta};
pub use namespace::{
    ActiveNamespaceSlot, DEFAULT_NS_ID, LocalSnapshotInfo, NS_REGISTRY_MAGIC, NS_REGISTRY_VERSION,
    NamespaceLifecycleManager, NamespaceMeta, NamespaceQuota, NamespaceRegistry, NamespaceState,
    SYSTEM_NS_ID, check_quota_ram_asm, decode_registry_bin, encode_registry_bin, namespace_dir,
    namespace_fanout_bucket_asm,
};
pub use page::{
    PAGE_FLAG_ALL_VISIBLE, PAGE_HEADER_SIZE, PAGE_MAGIC, PAGE_PAYLOAD_MAX, PAGE_VERSION,
    PageHeader, PageKind, seal_checksum, verify_checksum,
};
pub use pax::{
    ColdDeltaOverlay, ColdPaxPage, ColdPaxTablet, HotSealRow, LOCAL_REPACK_DEAD_THRESHOLD,
    PAX_PAGE_ROWS, PaxColumn, hash_bytes_u64,
};
pub use pax_store::{
    MANIFEST_MAGIC, MANIFEST_VERSION, PAX_FILE_MAGIC, PAX_FILE_VERSION, PaxDiskStore, PaxManifest,
    PaxManifestEntry, decode_cold_pax_tablet, decode_manifest, encode_cold_pax_tablet,
    encode_manifest,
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

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "zenon_pax_store_{label}_{}_{seq}",
                std::process::id()
            ));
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

    fn all_types_schema(table_id: TableId) -> TableSchema {
        let cols = vec![
            ColDef {
                name: "id".into(),
                col_type: ColType::Int64,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "qty".into(),
                col_type: ColType::Int32,
                nullable: true,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "price".into(),
                col_type: ColType::Float64,
                nullable: true,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "active".into(),
                col_type: ColType::Bool,
                nullable: true,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "payload".into(),
                col_type: ColType::Bytes,
                nullable: true,
                fixed_offset: 0,
                var_slot: 0,
            },
        ];
        TableSchema::new(
            table_id,
            TenantId(1),
            DbId(1),
            "items".into(),
            cols,
            vec![0],
            vec![0],
            1,
            true,
        )
    }

    fn seal_all_types_tablet(
        schema: &TableSchema,
        tablet_id: TabletId,
        start_id: i64,
        count: usize,
        min_active_tx: TxId,
    ) -> Arc<ColdPaxTablet> {
        let mut owned = Vec::with_capacity(count);
        for offset in 0..count {
            let id = start_id + offset as i64;
            let pk = key_i64(id);
            let row = vec![
                Value::Int64(id),
                if offset % 7 == 0 {
                    Value::Null
                } else {
                    Value::Int32((id % 10_000) as i32 - 500)
                },
                if offset % 11 == 0 {
                    Value::Null
                } else {
                    Value::Float64(id as f64 * 0.25 - 12.5)
                },
                if offset % 13 == 0 {
                    Value::Null
                } else {
                    Value::Bool(offset % 2 == 0)
                },
                if offset % 5 == 0 {
                    Value::Null
                } else {
                    Value::Bytes(format!("blob-{id}").into_bytes())
                },
            ];
            let mut payload = Vec::with_capacity(64);
            encode_tuple_into(schema, &row, &mut payload).unwrap();
            owned.push((
                pk,
                RowVersionMeta {
                    tx_id: TxId(10 + (offset as u64 % 5)),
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
        ColdPaxTablet::seal_from_hot(
            tablet_id,
            schema,
            &refs,
            min_active_tx,
            key_i64(start_id),
            key_i64(start_id + count as i64),
        )
        .unwrap()
    }

    #[test]
    fn pax_tablet_codec_roundtrip() {
        let table_id = TableId(42);
        let schema = all_types_schema(table_id);

        for min_active_tx in [TxId(100), TxId(12)] {
            let cold = seal_all_types_tablet(&schema, TabletId(9), 1, 1200, min_active_tx);
            assert_eq!(cold.pages.len(), 2);
            let encoded = encode_cold_pax_tablet(&cold, table_id).unwrap();
            let (dec_table, dec_tablet) = decode_cold_pax_tablet(&encoded).unwrap();
            assert_eq!(dec_table, table_id);
            assert_eq!(dec_tablet, *cold);

            let mut bad_magic = encoded.clone();
            bad_magic[0] ^= 0xFF;
            assert!(matches!(
                decode_cold_pax_tablet(&bad_magic),
                Err(zenon_core::ZenonError::Corruption(_))
            ));

            let mut bad_ver = encoded.clone();
            bad_ver[4] = PAX_FILE_VERSION + 1;
            assert!(matches!(
                decode_cold_pax_tablet(&bad_ver),
                Err(zenon_core::ZenonError::Corruption(_))
            ));

            assert!(matches!(
                decode_cold_pax_tablet(&encoded[..encoded.len() - 1]),
                Err(zenon_core::ZenonError::Corruption(_))
            ));
            assert!(matches!(
                decode_cold_pax_tablet(&encoded[..16]),
                Err(zenon_core::ZenonError::Corruption(_))
            ));

            for flip_pos in [12, encoded.len() / 2, encoded.len() - 1] {
                let mut flipped = encoded.clone();
                flipped[flip_pos] ^= 0x01;
                assert!(matches!(
                    decode_cold_pax_tablet(&flipped),
                    Err(zenon_core::ZenonError::Corruption(_))
                ));
            }
        }

        let manifest = PaxManifest {
            manifest_gen: 7,
            checkpoint_lsn: Lsn(9001),
            entries: vec![PaxManifestEntry {
                table_id,
                tablet_id: TabletId(9),
                pax_file_id: 3,
                file_bytes: 12_345,
                row_count: 1200,
                file_crc32c: 0xDEAD_BEEF,
            }],
        };
        let raw_m = encode_manifest(&manifest);
        assert_eq!(decode_manifest(&raw_m).unwrap(), manifest);
        let mut flipped_m = raw_m.clone();
        flipped_m[raw_m.len() / 2] ^= 0x04;
        assert!(matches!(
            decode_manifest(&flipped_m),
            Err(zenon_core::ZenonError::Corruption(_))
        ));
    }

    #[test]
    fn pax_store_multi_gen_and_gc() {
        let dir = TempDirGuard::new("multi_gen");
        let table_id = TableId(7);
        let schema = all_types_schema(table_id);

        let mut store = PaxDiskStore::open(&dir.0).unwrap();
        assert_eq!(store.active_manifest().manifest_gen, 0);
        assert_eq!(store.checkpoint_lsn(), Lsn(0));

        let t1 = seal_all_types_tablet(&schema, TabletId(1), 0, 100, TxId(50));
        let m1 = store
            .commit_checkpoint(&[(table_id, &t1)], Lsn(100))
            .unwrap();
        assert_eq!(m1.manifest_gen, 1);
        assert!(dir.0.join("manifest_b.bin").exists());
        let f1 = m1.entries[0].pax_file_id;
        assert!(dir.0.join(format!("pax_{f1:016x}.pax")).exists());
        assert_eq!(
            std::fs::metadata(dir.0.join(format!("pax_{f1:016x}.pax")))
                .unwrap()
                .len()
                % SECTOR_SIZE as u64,
            0
        );

        let t2 = seal_all_types_tablet(&schema, TabletId(1), 0, 150, TxId(50));
        let m2 = store
            .commit_checkpoint(&[(table_id, &t2)], Lsn(200))
            .unwrap();
        assert_eq!(m2.manifest_gen, 2);
        assert!(dir.0.join("manifest_a.bin").exists());
        assert!(!dir.0.join(format!("pax_{f1:016x}.pax")).exists());
        let f2 = m2.entries[0].pax_file_id;
        assert!(dir.0.join(format!("pax_{f2:016x}.pax")).exists());

        let t3 = seal_all_types_tablet(&schema, TabletId(2), 500, 120, TxId(50));
        let m3 = store
            .commit_checkpoint(&[(table_id, &t2), (table_id, &t3)], Lsn(300))
            .unwrap();
        assert_eq!(m3.manifest_gen, 3);
        assert!(!dir.0.join(format!("pax_{f2:016x}.pax")).exists());

        let orphan = dir.0.join("pax_0000000000000099.pax");
        std::fs::write(&orphan, b"orphan").unwrap();

        let mut reopened = PaxDiskStore::open(&dir.0).unwrap();
        assert!(!orphan.exists());
        assert_eq!(reopened.active_manifest(), &m3);
        let (lsn, loaded) = reopened.load_all_tablets().unwrap();
        assert_eq!(lsn, Lsn(300));
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0], (table_id, (*t2).clone()));
        assert_eq!(loaded[1], (table_id, (*t3).clone()));

        let m4 = reopened
            .commit_checkpoint(&[(table_id, &t3)], Lsn(400))
            .unwrap();
        assert_eq!(m4.manifest_gen, 4);
        assert!(m4.entries[0].pax_file_id > 0x99);
    }

    #[test]
    fn pax_store_torn_manifest_fallback() {
        let dir = TempDirGuard::new("torn");
        let table_id = TableId(3);
        let schema = all_types_schema(table_id);

        let mut store = PaxDiskStore::open(&dir.0).unwrap();
        let t1 = seal_all_types_tablet(&schema, TabletId(11), 0, 80, TxId(50));
        let t2 = seal_all_types_tablet(&schema, TabletId(12), 1000, 90, TxId(50));
        store
            .commit_checkpoint(&[(table_id, &t1)], Lsn(100))
            .unwrap();
        let m2 = store
            .commit_checkpoint(&[(table_id, &t1), (table_id, &t2)], Lsn(200))
            .unwrap();
        assert_eq!(m2.manifest_gen, 2);

        let fake_gen3 = PaxManifest {
            manifest_gen: 3,
            checkpoint_lsn: Lsn(300),
            entries: vec![PaxManifestEntry {
                table_id,
                tablet_id: TabletId(99),
                pax_file_id: 0xAA,
                file_bytes: 512,
                row_count: 10,
                file_crc32c: 1234,
            }],
        };
        let mut torn = encode_manifest(&fake_gen3);
        let orphan = dir.0.join("pax_00000000000000aa.pax");
        std::fs::write(&orphan, b"partial-pax").unwrap();

        std::fs::write(dir.0.join("manifest_b.bin"), &torn[..torn.len() / 2]).unwrap();
        let recovered = PaxDiskStore::open(&dir.0).unwrap();
        assert!(!orphan.exists());
        assert_eq!(recovered.active_manifest().manifest_gen, 2);
        assert_eq!(recovered.checkpoint_lsn(), Lsn(200));
        let (lsn, tablets) = recovered.load_all_tablets().unwrap();
        assert_eq!(lsn, Lsn(200));
        assert_eq!(
            tablets,
            vec![(table_id, (*t1).clone()), (table_id, (*t2).clone())]
        );

        let last = torn.len() - 1;
        torn[last] ^= 0x01;
        std::fs::write(dir.0.join("manifest_b.bin"), &torn).unwrap();
        let recovered2 = PaxDiskStore::open(&dir.0).unwrap();
        assert_eq!(recovered2.active_manifest().manifest_gen, 2);
        let (lsn2, tablets2) = recovered2.load_all_tablets().unwrap();
        assert_eq!(lsn2, Lsn(200));
        assert_eq!(
            tablets2,
            vec![(table_id, (*t1).clone()), (table_id, (*t2).clone())]
        );
    }

    #[test]
    fn pax_store_instant_boot_20k_rows() {
        let dir = TempDirGuard::new("boot20k");
        let table_id = TableId(9);
        let schema = all_types_schema(table_id);

        let tablets: Vec<Arc<ColdPaxTablet>> = (0..4usize)
            .map(|i| {
                seal_all_types_tablet(
                    &schema,
                    TabletId((i + 1) as u64),
                    (i as i64) * 5_000,
                    5_000,
                    TxId(100),
                )
            })
            .collect();
        let refs: Vec<(TableId, &ColdPaxTablet)> =
            tablets.iter().map(|t| (table_id, t.as_ref())).collect();

        let mut store = PaxDiskStore::open(&dir.0).unwrap();
        store.commit_checkpoint(&refs, Lsn(20_000)).unwrap();

        let t0 = std::time::Instant::now();
        let reopened = PaxDiskStore::open(&dir.0).unwrap();
        let (lsn, loaded) = reopened.load_all_tablets().unwrap();
        let elapsed = t0.elapsed();

        assert_eq!(lsn, Lsn(20_000));
        assert_eq!(loaded.len(), 4);
        let total_rows: usize = loaded.iter().map(|(_, t)| t.total_rows).sum();
        assert_eq!(total_rows, 20_000);
        for (i, (tid, tab)) in loaded.iter().enumerate() {
            assert_eq!(*tid, table_id);
            assert_eq!(tab, tablets[i].as_ref());
        }
        assert!(
            elapsed.as_millis() < 20,
            "instant boot reload took {:?} (limit 20 ms)",
            elapsed
        );
    }

    #[test]
    fn namespace_hex_fanout_and_registry_codec() {
        let dir = TempDirGuard::new("ns_codec");
        assert_eq!(namespace_fanout_bucket_asm(0x0001_AB34), (0xAB, 0x34));
        assert_eq!(namespace_fanout_bucket_asm(SYSTEM_NS_ID), (0x00, 0x00));
        assert_eq!(
            namespace_dir(&dir.0, 0x0001_AB34),
            dir.0.join("namespaces/ab/34/ns_0001ab34")
        );

        let mut reg = NamespaceRegistry::open(&dir.0, 4).unwrap();
        assert_eq!(reg.count(), 2);
        assert_eq!(reg.get_by_id(SYSTEM_NS_ID).unwrap().name, "system");
        assert_eq!(
            reg.get_by_id(SYSTEM_NS_ID).unwrap().state,
            NamespaceState::Active
        );
        assert_eq!(reg.get_by_id(DEFAULT_NS_ID).unwrap().name, "default");
        assert_eq!(
            reg.get_by_id(DEFAULT_NS_ID).unwrap().state,
            NamespaceState::Dormant
        );

        assert!(matches!(
            reg.create_namespace("system", None, NamespaceQuota::default(), 10),
            Err(zenon_core::ZenonError::InvalidArg(_))
        ));
        assert!(matches!(
            reg.create_namespace(
                "reserved",
                Some(SYSTEM_NS_ID),
                NamespaceQuota::default(),
                10
            ),
            Err(zenon_core::ZenonError::InvalidArg(_))
        ));
        assert!(matches!(
            reg.drop_namespace("system"),
            Err(zenon_core::ZenonError::InvalidArg(_))
        ));

        let a = reg
            .create_namespace("tenant_a", None, NamespaceQuota::default(), 100)
            .unwrap();
        assert!(matches!(
            reg.create_namespace("tenant_a", None, NamespaceQuota::default(), 110),
            Err(zenon_core::ZenonError::DuplicateKey(_))
        ));
        assert!(matches!(
            reg.create_namespace("dup_id", Some(a.ns_id), NamespaceQuota::default(), 110),
            Err(zenon_core::ZenonError::DuplicateKey(_))
        ));
        let b = reg
            .create_namespace("tenant_b", Some(0x1234), NamespaceQuota::default(), 200)
            .unwrap();
        assert_eq!(a.state, NamespaceState::Dormant);
        assert_eq!(b.ns_id, 0x1234);
        assert!(matches!(
            reg.create_namespace("tenant_c", None, NamespaceQuota::default(), 300),
            Err(zenon_core::ZenonError::QuotaExceeded(_))
        ));

        let all = reg.list_all();
        let encoded = encode_registry_bin(&all);
        assert_eq!(decode_registry_bin(&encoded).unwrap(), all);

        let mut flipped = encoded.clone();
        flipped[encoded.len() / 2] ^= 0x01;
        assert!(matches!(
            decode_registry_bin(&flipped),
            Err(zenon_core::ZenonError::Corruption(_))
        ));

        let reopened = NamespaceRegistry::open(&dir.0, 4).unwrap();
        assert_eq!(reopened.count(), 4);
        assert_eq!(reopened.get_by_name("tenant_b").unwrap().ns_id, 0x1234);
        assert_eq!(
            reopened.get_by_name("tenant_b").unwrap().state,
            NamespaceState::Dormant
        );
    }

    #[test]
    fn namespace_lazy_mount_hibernate_and_hardlink_snapshot() {
        use std::os::unix::fs::MetadataExt;

        let dir = TempDirGuard::new("ns_lifecycle");
        let mut mgr = NamespaceLifecycleManager::open(&dir.0, 16, 2).unwrap();
        let meta = mgr
            .registry
            .create_namespace("acme", Some(0x020A), NamespaceQuota::default(), 10)
            .unwrap();
        let ns_id = meta.ns_id;
        assert_eq!(mgr.active_count(), 0);
        assert!(!mgr.is_active(ns_id));

        let table_id = TableId(5);
        let schema = all_types_schema(table_id);
        let tablet = seal_all_types_tablet(&schema, TabletId(1), 1, 200, TxId(50));

        let slot = mgr.activate_lazy(ns_id, 100).unwrap();
        assert_eq!(slot.ns_id, ns_id);
        let manifest = slot
            .pax_store
            .commit_checkpoint(&[(table_id, &tablet)], Lsn(500))
            .unwrap();
        slot.disk_bytes = manifest.entries.iter().map(|e| e.file_bytes).sum();
        assert_eq!(mgr.active_count(), 1);

        let t0 = std::time::Instant::now();
        let snap_dir = mgr.create_hardlink_snapshot(ns_id, "snap_v1", 120).unwrap();
        let snap_elapsed = t0.elapsed();
        assert!(snap_dir.join("manifest.bin").exists());
        let pax_id = manifest.entries[0].pax_file_id;
        let live_pax = namespace_dir(&dir.0, ns_id)
            .join("pax")
            .join(format!("pax_{pax_id:016x}.pax"));
        let snap_pax = snap_dir.join(format!("pax_{pax_id:016x}.pax"));
        assert_eq!(
            std::fs::metadata(&live_pax).unwrap().ino(),
            std::fs::metadata(&snap_pax).unwrap().ino()
        );
        assert!(
            snap_elapsed.as_millis() < 50,
            "hardlink snapshot took {snap_elapsed:?}"
        );

        let candidates = mgr.collect_hibernation_candidates(500, 300);
        assert_eq!(candidates, vec![ns_id]);

        let persisted_bytes = mgr
            .hibernate_namespace(ns_id, &[(table_id, &tablet)], Lsn(600), 500)
            .unwrap();
        assert!(persisted_bytes > 0);
        assert_eq!(mgr.active_count(), 0);
        assert!(!mgr.is_active(ns_id));
        assert_eq!(
            mgr.registry.get_by_id(ns_id).unwrap().state,
            NamespaceState::Dormant
        );
        assert_eq!(
            mgr.registry.get_by_id(ns_id).unwrap().pax_disk_bytes,
            persisted_bytes
        );

        let reactivated = mgr.activate_lazy(ns_id, 600).unwrap();
        let (lsn, loaded) = reactivated.pax_store.load_all_tablets().unwrap();
        assert_eq!(lsn, Lsn(600));
        assert_eq!(loaded, vec![(table_id, (*tablet).clone())]);

        let dropped_id = mgr.drop_namespace("acme").unwrap();
        assert_eq!(dropped_id, ns_id);
        assert_eq!(mgr.active_count(), 0);
        assert!(!namespace_dir(&dir.0, ns_id).exists());
        assert!(mgr.registry.get_by_id(ns_id).is_none());

        let n1 = mgr
            .registry
            .create_namespace("lru_1", None, NamespaceQuota::default(), 1)
            .unwrap()
            .ns_id;
        let n2 = mgr
            .registry
            .create_namespace("lru_2", None, NamespaceQuota::default(), 1)
            .unwrap()
            .ns_id;
        let n3 = mgr
            .registry
            .create_namespace("lru_3", None, NamespaceQuota::default(), 1)
            .unwrap()
            .ns_id;
        mgr.activate_lazy(n1, 1000).unwrap();
        mgr.activate_lazy(n2, 1010).unwrap();
        mgr.activate_lazy(n3, 1020).unwrap();
        assert_eq!(mgr.collect_hibernation_candidates(1025, 10_000), vec![n1]);
    }

    #[test]
    fn namespace_quota_isolation_no_noisy_neighbor() {
        let dir = TempDirGuard::new("ns_quota");
        let mut mgr = NamespaceLifecycleManager::open(&dir.0, 16, 4).unwrap();

        let tight = NamespaceQuota {
            max_ram_bytes: 1024,
            max_disk_bytes: 4096,
            max_conns: 4,
            _pad: 0,
            max_wal_bytes_per_sec: 1024,
        };
        let ns_a = mgr
            .registry
            .create_namespace("noisy_a", None, tight, 1)
            .unwrap()
            .ns_id;
        let ns_b = mgr
            .registry
            .create_namespace("clean_b", None, NamespaceQuota::default(), 1)
            .unwrap()
            .ns_id;

        mgr.activate_lazy(ns_a, 10).unwrap();
        mgr.activate_lazy(ns_b, 10).unwrap();
        mgr.record_ram_usage(ns_a, 900);
        mgr.record_ram_usage(ns_b, 900);

        assert!(check_quota_ram_asm(900, 124, 1024));
        assert!(!check_quota_ram_asm(900, 125, 1024));
        assert!(!check_quota_ram_asm(u64::MAX, 1, 1024));

        assert!(mgr.check_ram_quota(ns_a, 124).is_ok());
        assert!(matches!(
            mgr.check_ram_quota(ns_a, 125),
            Err(zenon_core::ZenonError::QuotaExceeded(_))
        ));
        assert!(matches!(
            mgr.check_disk_quota(ns_a, 5000),
            Err(zenon_core::ZenonError::QuotaExceeded(_))
        ));

        assert!(mgr.check_ram_quota(ns_b, 128 * 1024 * 1024).is_ok());
        assert!(mgr.check_disk_quota(ns_b, 1024 * 1024 * 1024).is_ok());
    }

    #[test]
    fn namespace_scale_100k_registry_boot() {
        let dir = TempDirGuard::new("ns_100k");
        let ns_root = dir.0.join("namespaces");
        std::fs::create_dir_all(&ns_root).unwrap();

        let mut entries = Vec::with_capacity(100_000);
        entries.push(NamespaceMeta {
            ns_id: SYSTEM_NS_ID,
            name: "system".into(),
            state: NamespaceState::Active,
            quota: NamespaceQuota::default(),
            created_at_ms: 0,
            pax_disk_bytes: 0,
            last_active_ms: 0,
        });
        for i in 1..100_000u32 {
            entries.push(NamespaceMeta {
                ns_id: i,
                name: format!("ns_{i}"),
                state: NamespaceState::Active,
                quota: NamespaceQuota::default(),
                created_at_ms: i as u64,
                pax_disk_bytes: (i as u64) * 64,
                last_active_ms: 0,
            });
        }

        let encoded = encode_registry_bin(&entries);
        std::fs::write(ns_root.join("registry.bin"), &encoded).unwrap();

        let t0 = std::time::Instant::now();
        let reg = NamespaceRegistry::open(&dir.0, 200_000).unwrap();
        let elapsed = t0.elapsed();

        assert_eq!(reg.count(), 100_000);
        assert_eq!(
            reg.get_by_id(SYSTEM_NS_ID).unwrap().state,
            NamespaceState::Active
        );
        assert_eq!(
            reg.get_by_id(99_999).unwrap().state,
            NamespaceState::Dormant
        );
        assert_eq!(reg.get_by_name("ns_54321").unwrap().ns_id, 54_321);

        let mgr = NamespaceLifecycleManager::from_registry(reg, 1024);
        assert_eq!(mgr.active_count(), 0);
        assert!(!namespace_dir(&dir.0, 54_321).exists());
        assert!(
            elapsed.as_millis() < 150,
            "100k namespace registry boot took {:?} (limit 150 ms)",
            elapsed
        );
    }

    #[test]
    fn namespace_snapshot_rollback_clone_and_drop() {
        use std::os::unix::fs::MetadataExt;

        let dir = TempDirGuard::new("ns_snap_ops");
        let mut mgr = NamespaceLifecycleManager::open(&dir.0, 16, 4).unwrap();
        let src_id = mgr
            .registry
            .create_namespace("orders_prod", None, NamespaceQuota::default(), 10)
            .unwrap()
            .ns_id;

        assert!(mgr.list_snapshots(src_id).unwrap().is_empty());

        let table_id = TableId(5);
        let schema = all_types_schema(table_id);
        let t_v1 = seal_all_types_tablet(&schema, TabletId(1), 1, 100, TxId(50));
        let t_v2 = seal_all_types_tablet(&schema, TabletId(1), 1, 250, TxId(80));

        let m1 = mgr
            .activate_lazy(src_id, 20)
            .unwrap()
            .pax_store
            .commit_checkpoint(&[(table_id, &t_v1)], Lsn(100))
            .unwrap();
        let v1_bytes: u64 = m1.entries.iter().map(|e| e.file_bytes).sum();
        let v1_pax_id = m1.entries[0].pax_file_id;
        mgr.create_hardlink_snapshot(src_id, "snap_v1", 25).unwrap();

        let m2 = mgr
            .activate_lazy(src_id, 30)
            .unwrap()
            .pax_store
            .commit_checkpoint(&[(table_id, &t_v2)], Lsn(200))
            .unwrap();
        let v2_bytes: u64 = m2.entries.iter().map(|e| e.file_bytes).sum();
        let v2_pax_id = m2.entries[0].pax_file_id;
        mgr.create_hardlink_snapshot(src_id, "snap_v2", 35).unwrap();

        let listed = mgr.list_snapshots(src_id).unwrap();
        assert_eq!(
            listed,
            vec![
                LocalSnapshotInfo {
                    name: "snap_v1".into(),
                    manifest_gen: m1.manifest_gen,
                    pax_file_count: 1,
                    total_bytes: v1_bytes,
                },
                LocalSnapshotInfo {
                    name: "snap_v2".into(),
                    manifest_gen: m2.manifest_gen,
                    pax_file_count: 1,
                    total_bytes: v2_bytes,
                },
            ]
        );

        let t0 = std::time::Instant::now();
        let clone_id = mgr
            .clone_from_snapshot(src_id, "snap_v1", "orders_clone", 40)
            .unwrap();
        assert!(t0.elapsed().as_millis() < 50);
        assert_eq!(
            mgr.registry.get_by_id(clone_id).unwrap().pax_disk_bytes,
            v1_bytes
        );

        let snap_v1_pax = namespace_dir(&dir.0, src_id)
            .join("snapshots/snap_v1")
            .join(format!("pax_{v1_pax_id:016x}.pax"));
        let clone_pax = namespace_dir(&dir.0, clone_id)
            .join("pax")
            .join(format!("pax_{v1_pax_id:016x}.pax"));
        assert_eq!(
            std::fs::metadata(&snap_v1_pax).unwrap().ino(),
            std::fs::metadata(&clone_pax).unwrap().ino()
        );

        let t_v3 = seal_all_types_tablet(&schema, TabletId(1), 1, 400, TxId(120));
        mgr.hibernate_namespace(src_id, &[(table_id, &t_v3)], Lsn(300), 50)
            .unwrap();
        let (clone_lsn, clone_tablets) = mgr
            .activate_lazy(clone_id, 55)
            .unwrap()
            .pax_store
            .load_all_tablets()
            .unwrap();
        assert_eq!(clone_lsn, Lsn(100));
        assert_eq!(clone_tablets, vec![(table_id, (*t_v1).clone())]);

        let restored_gen = mgr.rollback_to_snapshot(src_id, "snap_v1", 60).unwrap();
        assert_eq!(restored_gen, m1.manifest_gen);
        assert_eq!(
            mgr.registry.get_by_id(src_id).unwrap().pax_disk_bytes,
            v1_bytes
        );
        assert!(
            !namespace_dir(&dir.0, src_id)
                .join("pax")
                .join(format!("pax_{v2_pax_id:016x}.pax"))
                .exists()
        );
        let (rb_lsn, rb_tablets) = mgr
            .active_slot(src_id)
            .unwrap()
            .pax_store
            .load_all_tablets()
            .unwrap();
        assert_eq!(rb_lsn, Lsn(100));
        assert_eq!(rb_tablets, vec![(table_id, (*t_v1).clone())]);

        assert!(matches!(
            mgr.drop_snapshot(src_id, "../escape"),
            Err(zenon_core::ZenonError::InvalidArg(_))
        ));
        mgr.drop_snapshot(src_id, "snap_v1").unwrap();
        assert_eq!(
            mgr.list_snapshots(src_id).unwrap(),
            vec![LocalSnapshotInfo {
                name: "snap_v2".into(),
                manifest_gen: m2.manifest_gen,
                pax_file_count: 1,
                total_bytes: v2_bytes,
            }]
        );
        assert!(
            mgr.active_slot(src_id)
                .unwrap()
                .pax_store
                .load_all_tablets()
                .is_ok()
        );
        assert!(
            mgr.active_slot(clone_id)
                .unwrap()
                .pax_store
                .load_all_tablets()
                .is_ok()
        );
    }
}
