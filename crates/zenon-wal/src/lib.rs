pub mod format;
pub mod wal;

pub use format::{
    BATCH_HEADER_SIZE, BatchHeader, RECORD_ALIGN, RECORD_HEADER_SIZE, WAL_BATCH_MAGIC,
    WAL_RECORD_MAGIC, WAL_VERSION, WalRecord, WalRecordKind, decode_record, encode_record_into,
    encoded_record_len,
};
pub use wal::{CoreWal, WalConfig, WalLocation};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use zenon_core::{Lsn, RaftTerm, SECTOR_SIZE, TabletId, TxId};
    use zenon_env::LinuxKernelEnv;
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
}
