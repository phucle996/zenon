pub mod format;
pub mod linux_io;
pub mod ring;
pub mod wal;

pub use format::{
    BATCH_HEADER_SIZE, BatchHeader, RECORD_ALIGN, RECORD_HEADER_SIZE, WAL_BATCH_MAGIC,
    WAL_RECORD_MAGIC, WAL_VERSION, WalRecord, WalRecordKind, decode_record, encode_record_into,
    encoded_record_len,
};
pub use linux_io::{BlockIoPath, LinuxCoreRing, LinuxIoUringEnv, LinuxKernelEnv, LinuxPosixEnv};
pub use ring as ring_wal;
pub use ring::{
    CHUNK_FLAG_CONT, CHUNK_FLAG_FIRST, CHUNK_FLAG_LAST, InOrderCommitBarrier, MAX_WAL_CHUNK_BYTES,
    MAX_WAL_READERS, PART_WAL_ENV_MAGIC, PART_WAL_TAG_COMMIT, PART_WAL_TAG_PREPARE,
    PART_WAL_TAG_SINGLE, PartitionedWalCluster, PendingTxHandle, PerCoreRingWal,
    PerCoreRingWalConfig, PreparedMultiShardBatch, RING_FIXED_SLOTS, RING_SECTOR_HEADER_SIZE,
    RING_SECTOR_MAGIC, RING_SECTOR_PAYLOAD_CAP, RING_SLOT_BUF_BYTES, RecoveredCoreWal,
    RecoveredPartitionedRecord, RecoveredSlot, RingRecordKind, RingSlotPool, RingWalSlotState,
    SEC_FLAG_BATCH_END, SEC_FLAG_BATCH_START, SEC_FLAG_HAS_CHUNK, SEC_FLAG_HAS_TRUNCATE,
    SavedWalReaderCheckpoint, ShardWriteItem, TX_FLAG_ABORTED, TX_FLAG_DURABLE, TxDurabilityBits,
    WalChangeOp, WalChangeRecord, WalPollOutcome, WalReaderId, WalReaderKind, WalReaderPolicy,
    WalReaderSpec, WalRingBroker, batch_encoded_sectors, encode_batch_into_sectors,
    encode_oversized_as_chunks, nt_sfence, recover_multi_core_hlc_ordered, recover_partitioned_hlc,
    recover_ring_slot_bytes, recover_ring_slots, recover_ring_wal_dir, recover_ring_wal_multi_core,
    stream_sector_nt, stream_sector_regular,
};
pub use wal::{CoreWal, WalConfig, WalLocation};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use zenon_core::{Lsn, RaftTerm, SECTOR_SIZE, TabletId, TxId};
    use zenon_sim::SimulatedEnv;

    use super::*;

    fn sample_record(tablet: u64, lsn: u64, kind: WalRecordKind, payload: Vec<u8>) -> WalRecord {
        WalRecord {
            kind,
            tablet_id: TabletId(tablet),
            raft_term: RaftTerm(3),
            tablet_lsn: Lsn(lsn),
            tx_id: TxId(lsn * 10),
            payload,
        }
    }

    #[test]
    fn record_format() {
        let rec = sample_record(7, 42, WalRecordKind::TxCommit, b"zenon-payload".to_vec());
        let stride = encoded_record_len(rec.payload.len());
        assert_eq!(stride % RECORD_ALIGN, 0);

        let mut buf = vec![0u8; stride];
        let written = encode_record_into(&mut buf, &rec, rec.tablet_lsn);
        assert_eq!(written, stride);

        let (decoded, consumed) = decode_record(&buf).unwrap();
        assert_eq!(consumed, stride);
        assert_eq!(decoded, rec);

        buf[RECORD_HEADER_SIZE] ^= 0x01;
        assert!(decode_record(&buf).is_err());
    }

    #[test]
    fn rollover_and_gc() {
        let env = SimulatedEnv::new(7);
        let dir = PathBuf::from("/sim/wal_rollover_gc");
        let cfg = WalConfig {
            segment_size: (SECTOR_SIZE as u64) * 5,
            batch_buf_size: SECTOR_SIZE * 4,
            gc_live_ratio_threshold: 0.5,
        };
        let mut wal = CoreWal::open(env, &dir, cfg).unwrap();

        for i in 1..=4u64 {
            let tid = if i == 4 { 2 } else { 1 };
            let rec = sample_record(tid, i, WalRecordKind::Put, vec![i as u8; 3000]);
            wal.append_record(&rec);
            wal.flush_group_commit(true).unwrap();
        }
        assert_eq!(wal.active_offset(), (SECTOR_SIZE as u64) * 4);
        assert!(wal.has_prealloc_segment());

        let seg_before = wal.active_segment_id();
        for i in 5..=7u64 {
            let rec = sample_record(1, i, WalRecordKind::Put, vec![i as u8; 3000]);
            wal.append_record(&rec);
            wal.flush_group_commit(true).unwrap();
        }
        assert!(wal.active_segment_id() > seg_before);
        assert!(wal.sealed_segment_count() >= 1);

        let reclaimed = wal.gc_before(&[(TabletId(1), Lsn(3))]).unwrap();
        assert!(reclaimed >= 1);

        let env = wal.close().unwrap();
        let (mut recovered_wal, recovered) = CoreWal::recover(env, &dir, cfg).unwrap();
        assert!(
            recovered
                .iter()
                .any(|r| r.tablet_id == TabletId(2) && r.tablet_lsn == Lsn(4))
        );
        let t2 = recovered_wal
            .read_tablet_range(TabletId(2), Lsn(1), Lsn(10))
            .unwrap();
        assert_eq!(t2.len(), 1);
        assert_eq!(t2[0].tablet_lsn, Lsn(4));
        assert_eq!(t2[0].payload, vec![4u8; 3000]);
    }

    #[test]
    fn linux_direct_wal() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test_wal_linux");
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = WalConfig {
            segment_size: 32 * 1024,
            batch_buf_size: 16 * 1024,
            gc_live_ratio_threshold: 0.5,
        };

        let env = LinuxKernelEnv::new(99).unwrap();
        let mut wal = CoreWal::open(env, &dir, cfg).unwrap();

        let mut expected = Vec::new();
        for i in 1..=12u64 {
            let tablet = (i % 2) + 1;
            let rec = sample_record(tablet, i, WalRecordKind::Put, vec![(i as u8) ^ 0x5A; 2048]);
            let lsn = wal.append_record(&rec);
            assert_eq!(lsn, Lsn(i));
            expected.push(rec);
            if i % 2 == 0 {
                wal.flush_group_commit(true).unwrap();
            }
        }
        assert!(wal.sealed_segment_count() >= 1);

        let r1 = wal.read_tablet_range(TabletId(1), Lsn(1), Lsn(12)).unwrap();
        assert_eq!(r1.len(), 6);

        let env = wal.close().unwrap();
        let (mut wal2, recovered) = CoreWal::recover(env, &dir, cfg).unwrap();
        assert_eq!(recovered, expected);

        let reclaimed = wal2
            .gc_before(&[(TabletId(1), Lsn(10)), (TabletId(2), Lsn(10))])
            .unwrap();
        assert!(reclaimed >= 1);

        let tail = wal2
            .read_tablet_range(TabletId(1), Lsn(11), Lsn(12))
            .unwrap();
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].tablet_lsn, Lsn(12));

        let _ = wal2.close().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zero_unlink_recycle_and_prezero_recovery() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test_wal_zero_unlink_recycle");
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = WalConfig {
            segment_size: (SECTOR_SIZE as u64) * 4,
            batch_buf_size: SECTOR_SIZE * 2,
            gc_live_ratio_threshold: 0.5,
        };

        let env = LinuxKernelEnv::new(101).unwrap();
        let wal = CoreWal::open(env, &dir, cfg).unwrap();
        let first_path = wal.active_segment_path().to_path_buf();
        assert_eq!(
            std::fs::metadata(&first_path).unwrap().len(),
            cfg.segment_size
        );
        let env = wal.close().unwrap();

        let (mut wal, recovered_empty) = CoreWal::recover(env, &dir, cfg).unwrap();
        assert!(recovered_empty.is_empty());
        assert_eq!(wal.active_offset(), 0);

        for i in 1..=4u64 {
            let rec = sample_record(1, i, WalRecordKind::Put, vec![i as u8; 3000]);
            wal.append_record(&rec);
            wal.flush_group_commit(true).unwrap();
        }
        let rec5 = sample_record(1, 5, WalRecordKind::Put, vec![5u8; 3000]);
        wal.append_record(&rec5);
        wal.flush_group_commit(true).unwrap();
        assert_eq!(wal.sealed_segment_count(), 1);

        let reclaimed = wal.gc_before(&[(TabletId(1), Lsn(4))]).unwrap();
        assert_eq!(reclaimed, 1);
        assert!(first_path.exists());
        assert_eq!(wal.recycled_slot_count(), 1);

        for i in 6..=8u64 {
            let rec = sample_record(1, i, WalRecordKind::Put, vec![i as u8; 3000]);
            wal.append_record(&rec);
            wal.flush_group_commit(true).unwrap();
        }
        assert_eq!(wal.recycled_slot_count(), 0);
        assert!(wal.has_prealloc_segment());

        let rec9 = sample_record(1, 9, WalRecordKind::Put, vec![0x99; 3000]);
        wal.append_record(&rec9);
        wal.flush_group_commit(true).unwrap();
        assert_eq!(wal.active_segment_path(), first_path.as_path());
        assert_eq!(wal.active_offset(), SECTOR_SIZE as u64);

        let env = wal.close().unwrap();
        let (wal2, recovered) = CoreWal::recover(env, &dir, cfg).unwrap();
        let lsns: Vec<u64> = recovered.iter().map(|r| r.tablet_lsn.0).collect();
        assert_eq!(lsns, vec![5, 6, 7, 8, 9]);
        assert_eq!(wal2.active_segment_path(), first_path.as_path());
        assert_eq!(wal2.active_offset(), SECTOR_SIZE as u64);

        let _ = wal2.close().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_ring_broker_pins() {
        use zenon_core::{BucketId, NamespaceId, TableId};

        let broker = WalRingBroker::new(64, 0);
        let crit = broker
            .register_reader(WalReaderSpec {
                name: "replica-1".into(),
                kind: WalReaderKind::Replication,
                policy: WalReaderPolicy::Critical,
                ns_filter: None,
                start_after_lsn: 0,
                durable: true,
            })
            .unwrap();
        let cdc_ns2 = broker
            .register_reader(WalReaderSpec {
                name: "cdc:ns2".into(),
                kind: WalReaderKind::CdcSink,
                policy: WalReaderPolicy::Evictable {
                    max_lag_entries: 16,
                },
                ns_filter: Some(NamespaceId(2)),
                start_after_lsn: 0,
                durable: true,
            })
            .unwrap();

        let make_rec = |lsn: u64, ns: u32, op: WalChangeOp| {
            let mut r = WalChangeRecord {
                lsn: Lsn(lsn),
                hlc_ts: lsn * 100,
                ns_id: NamespaceId(ns),
                table_id: TableId(7),
                bucket_id: BucketId(1),
                op,
                producer_len: 0,
                producer: [0u8; 32],
                pk: lsn.to_le_bytes().to_vec(),
                before: (op != WalChangeOp::Insert).then(|| vec![0xAA]),
                after: (op != WalChangeOp::Delete).then(|| vec![0xBB]),
            };
            r.set_producer(b"api-1");
            r
        };

        broker.publish_batch([
            make_rec(1, 2, WalChangeOp::Insert),
            make_rec(2, 3, WalChangeOp::Update),
            make_rec(3, 2, WalChangeOp::Delete),
        ]);
        assert_eq!(broker.pin_mask_for_lsn(3), crit.bit() | cdc_ns2.bit());
        assert_eq!(broker.reclaimable_lsn(10), 0);

        let mut pool = RingSlotPool::new(4).unwrap();
        pool.record_active_progress(1, 3);
        let _ = pool.acquire_next_slot().unwrap();
        assert_eq!(
            pool.reclaim_with_pins(10, |lsn| broker.pin_mask_for_lsn(lsn)),
            0
        );

        let mut out = Vec::new();
        assert_eq!(
            broker.poll_batch(cdc_ns2, 16, &mut out),
            WalPollOutcome::Records {
                count: 2,
                last_lsn: 3
            }
        );
        assert_eq!(out[0].op, WalChangeOp::Insert);
        assert_eq!(out[0].before, None);
        assert_eq!(out[0].after.as_deref(), Some(&[0xBB][..]));
        assert_eq!(out[1].op, WalChangeOp::Delete);
        assert_eq!(out[1].before.as_deref(), Some(&[0xAA][..]));
        assert_eq!(out[1].after, None);
        broker.ack(cdc_ns2, 3);
        assert_eq!(broker.pin_mask_for_lsn(3), crit.bit());

        broker.ack(crit, 3);
        assert_eq!(broker.pin_mask_for_lsn(3), 0);
        assert_eq!(
            pool.reclaim_with_pins(10, |lsn| broker.pin_mask_for_lsn(lsn)),
            1
        );

        broker.publish_batch((4..=40).map(|i| make_rec(i, 2, WalChangeOp::Insert)));
        assert!(broker.reader_evictions(cdc_ns2) >= 1);
        assert_eq!(broker.reader_evictions(crit), 0);
        assert!(matches!(
            broker.poll_batch(cdc_ns2, 8, &mut out),
            WalPollOutcome::GapDetected {
                missed_from_lsn: 4,
                ..
            }
        ));

        let ckpt_path =
            std::env::temp_dir().join(format!("zenon_wal_broker_ckpt_{}.ckpt", std::process::id()));
        broker.save_checkpoints(&ckpt_path).unwrap();
        let loaded = WalRingBroker::load_checkpoints(&ckpt_path).unwrap();
        assert_eq!(loaded.len(), 2);
        let _ = std::fs::remove_file(&ckpt_path);
    }
}
