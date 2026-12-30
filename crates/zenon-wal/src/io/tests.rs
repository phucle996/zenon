use zenon_core::{AlignedBuf, Lsn, RaftTerm, SECTOR_SIZE, StorageEnv, TabletId, TxId};

use super::{BlockIoPath, LinuxIoUringEnv, LinuxKernelEnv, LinuxPosixEnv};
use crate::{CoreWal, WalConfig, WalRecord, WalRecordKind};

fn verify_block_io<E: StorageEnv>(mut env: E, tag: &str) {
    let dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../target/{tag}"));
    env.create_dir_all(&dir).unwrap();
    let file_path = dir.join("probe.dat");
    let _ = std::fs::remove_file(&file_path);

    let fid = env.open_direct(&file_path, 64 * 1024).unwrap();
    assert_eq!(env.file_len(fid).unwrap(), 64 * 1024);

    let mut wbuf = AlignedBuf::new_zeroed(4096, SECTOR_SIZE);
    wbuf[..5].copy_from_slice(b"ZENON");
    env.write_at(fid, 0, &wbuf, 4096).unwrap();
    env.fdatasync(fid).unwrap();

    env.write_batch_and_sync(fid, &[(4096, b"RWF_DSYNC_NT")])
        .unwrap();

    let mut rbuf = AlignedBuf::new_zeroed(4096, SECTOR_SIZE);
    let n = env.read_at(fid, 0, &mut rbuf).unwrap();
    assert_eq!(n, 4096);
    assert_eq!(&rbuf[..5], b"ZENON");

    let n2 = env.read_at(fid, 4096, &mut rbuf).unwrap();
    assert_eq!(n2, 4096);
    assert_eq!(&rbuf[..12], b"RWF_DSYNC_NT");
    assert!(rbuf[12..4096].iter().all(|&b| b == 0));

    env.close(fid).unwrap();
    env.unlink(&file_path).unwrap();
}

fn verify_core_wal_roundtrip<E: StorageEnv>(env: E, tag: &str) {
    let dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../target/{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg = WalConfig {
        segment_size: 32 * 1024,
        batch_buf_size: 16 * 1024,
        gc_live_ratio_threshold: 0.5,
    };
    let mut wal = CoreWal::open(env, &dir, cfg).unwrap();
    let mut expected = Vec::new();
    for i in 1..=6u64 {
        let rec = WalRecord {
            kind: WalRecordKind::Put,
            tablet_id: TabletId(1),
            raft_term: RaftTerm(2),
            tablet_lsn: Lsn(i),
            tx_id: TxId(i * 10),
            payload: vec![(i as u8) ^ 0xA5; 1024],
        };
        wal.append_record(&rec);
        expected.push(rec);
        if i % 2 == 0 {
            wal.flush_group_commit(true).unwrap();
        }
    }
    let env = wal.close().unwrap();
    let (wal2, recovered) = CoreWal::recover(env, &dir, cfg).unwrap();
    assert_eq!(recovered, expected);
    let _ = wal2.close().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Verifies O_DIRECT aligned write/read and RWF_DSYNC/fsync on both io_uring and POSIX backends.
#[test]
fn block_io_uring_posix() {
    let uring_env = LinuxIoUringEnv::new(42).unwrap();
    assert_eq!(uring_env.io_path(), BlockIoPath::IoUringDirect);
    verify_block_io(uring_env, "test_wal_block_io_uring");

    let posix_env = LinuxPosixEnv::new(42).unwrap();
    assert_eq!(posix_env.io_path(), BlockIoPath::PosixFallback);
    verify_block_io(posix_env, "test_wal_block_io_posix");
}

/// Verifies CoreWal group commit and recovery parity across io_uring and POSIX backends.
#[test]
fn core_wal_io_parity() {
    let uring_env = LinuxKernelEnv::new(77).unwrap();
    assert_eq!(uring_env.io_path(), BlockIoPath::IoUringDirect);
    verify_core_wal_roundtrip(uring_env, "test_wal_recovery_uring");

    let posix_env = LinuxKernelEnv::new_posix_fallback(77).unwrap();
    assert_eq!(posix_env.io_path(), BlockIoPath::PosixFallback);
    verify_core_wal_roundtrip(posix_env, "test_wal_recovery_posix");
}
