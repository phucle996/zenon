use std::path::PathBuf;

use zenon_core::{Lsn, SECTOR_SIZE, TableId, TabletId, TxId};
use zenon_sim::SimulatedEnv;

use crate::{LinuxKernelEnv, WalConfig};

use super::{PartitionedWalCluster, ShardWriteItem, recover_partitioned_hlc};

fn test_cfg() -> WalConfig {
    WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 8,
        batch_buf_size: SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    }
}

/// Verifies parallel multi-shard commit, 2PC atomic commit/abort, and deterministic HLC recovery across power loss.
#[test]
fn partitioned_hlc_recovery() {
    let dir = PathBuf::from("/sim/partitioned_wal_4core");
    let cfg = test_cfg();
    let num_cores = 4usize;

    let mut cluster = PartitionedWalCluster::open(&dir, num_cores, cfg, |c| {
        Ok(SimulatedEnv::new(100 + c as u64))
    })
    .unwrap();
    assert_eq!(cluster.num_cores(), num_cores);

    let routed = cluster.route_core(TableId(7), b"user:42");
    assert!(routed < num_cores);
    assert_eq!(routed, cluster.route_core(TableId(7), b"user:42"));

    let single_lsn = cluster
        .append_and_sync_shard(2, TabletId(10), TxId(1), 50, b"single-c2")
        .unwrap();
    assert_eq!(single_lsn, Lsn(1));

    let batch = vec![
        ShardWriteItem {
            core_idx: 3,
            tablet_id: TabletId(11),
            tx_id: TxId(2),
            hlc_ts: 30,
            payload: b"batch-c3-t30".to_vec(),
        },
        ShardWriteItem {
            core_idx: 0,
            tablet_id: TabletId(12),
            tx_id: TxId(3),
            hlc_ts: 40,
            payload: b"batch-c0-t40".to_vec(),
        },
        ShardWriteItem {
            core_idx: 1,
            tablet_id: TabletId(13),
            tx_id: TxId(4),
            hlc_ts: 20,
            payload: b"batch-c1-t20".to_vec(),
        },
        ShardWriteItem {
            core_idx: 2,
            tablet_id: TabletId(14),
            tx_id: TxId(5),
            hlc_ts: 40,
            payload: b"batch-c2-t40".to_vec(),
        },
    ];
    let batch_lsns = cluster.commit_parallel_batch(&batch).unwrap();
    assert_eq!(batch_lsns.len(), 4);
    assert_eq!(batch_lsns[0].0, 3);
    assert_eq!(batch_lsns[1].0, 0);
    assert_eq!(batch_lsns[2].0, 1);
    assert_eq!(batch_lsns[3].0, 2);

    let atomic_items = vec![
        ShardWriteItem {
            core_idx: 1,
            tablet_id: TabletId(21),
            tx_id: TxId(100),
            hlc_ts: 60,
            payload: b"atomic-ok-c1".to_vec(),
        },
        ShardWriteItem {
            core_idx: 3,
            tablet_id: TabletId(23),
            tx_id: TxId(100),
            hlc_ts: 60,
            payload: b"atomic-ok-c3".to_vec(),
        },
    ];
    let atomic_lsns = cluster
        .commit_atomic_multi_shard(TxId(100), 60, &atomic_items)
        .unwrap();
    assert_eq!(atomic_lsns.len(), 2);

    let incomplete_items = vec![
        ShardWriteItem {
            core_idx: 0,
            tablet_id: TabletId(30),
            tx_id: TxId(200),
            hlc_ts: 70,
            payload: b"atomic-torn-c0".to_vec(),
        },
        ShardWriteItem {
            core_idx: 2,
            tablet_id: TabletId(32),
            tx_id: TxId(200),
            hlc_ts: 70,
            payload: b"atomic-torn-c2".to_vec(),
        },
    ];
    let prepared = cluster
        .prepare_multi_shard(TxId(200), 70, &incomplete_items)
        .unwrap();
    assert_eq!(prepared.expected_shards, 2);

    assert_eq!(cluster.total_commits(), 7);
    assert!(cluster.total_barriers() >= 10);

    let mut envs = cluster.into_envs();
    for env in &mut envs {
        env.crash_power_loss();
    }
    let mut env_iter = envs.into_iter();
    let recovered = recover_partitioned_hlc(&dir, num_cores, cfg, |_| {
        Ok(env_iter.next().expect("shard env"))
    })
    .unwrap();

    let observed: Vec<(u64, usize, u64, &[u8])> = recovered
        .iter()
        .map(|r| (r.hlc_ts, r.core_idx, r.tx_id.0, r.payload.as_slice()))
        .collect();
    assert_eq!(
        observed,
        vec![
            (20, 1, 4, b"batch-c1-t20".as_slice()),
            (30, 3, 2, b"batch-c3-t30".as_slice()),
            (40, 0, 3, b"batch-c0-t40".as_slice()),
            (40, 2, 5, b"batch-c2-t40".as_slice()),
            (50, 2, 1, b"single-c2".as_slice()),
            (60, 1, 100, b"atomic-ok-c1".as_slice()),
            (60, 3, 100, b"atomic-ok-c3".as_slice()),
        ]
    );
    assert!(recovered.iter().all(|r| r.tx_id != TxId(200)));
}

/// Verifies N-core parallel WAL batch commit and HLC-ordered recovery on real Linux direct I/O.
#[test]
fn partitioned_linux_batch() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test_partitioned_wal_linux");
    let _ = std::fs::remove_dir_all(&dir);
    let cfg = test_cfg();
    let num_cores = 4usize;

    let mut cluster = PartitionedWalCluster::open(&dir, num_cores, cfg, |c| {
        LinuxKernelEnv::new(500 + c as u64)
    })
    .unwrap();

    let items: Vec<ShardWriteItem> = (0..num_cores)
        .map(|c| ShardWriteItem {
            core_idx: c,
            tablet_id: TabletId(1 + c as u64),
            tx_id: TxId(10 + c as u64),
            hlc_ts: 100 - c as u64,
            payload: format!("linux-core-{c}").into_bytes(),
        })
        .collect();
    let lsns = cluster.commit_parallel_batch(&items).unwrap();
    assert_eq!(lsns.len(), num_cores);

    let _ = cluster.close().unwrap();

    let recovered = recover_partitioned_hlc(&dir, num_cores, cfg, |c| {
        LinuxKernelEnv::new(600 + c as u64)
    })
    .unwrap();
    assert_eq!(recovered.len(), num_cores);
    let hlc_order: Vec<(u64, usize)> =
        recovered.iter().map(|r| (r.hlc_ts, r.core_idx)).collect();
    assert_eq!(hlc_order, vec![(97, 3), (98, 2), (99, 1), (100, 0)]);

    let _ = std::fs::remove_dir_all(&dir);
}
