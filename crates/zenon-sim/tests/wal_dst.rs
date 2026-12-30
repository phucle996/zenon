use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use zenon_core::{
    BucketId, Lsn, NamespaceId, RaftTerm, SECTOR_SIZE, TableId, TabletId, TxId, ZenonError,
};
use zenon_sim::{SimulatedEnv, WalDstConfig, run_wal_dst};
use zenon_wal::{
    CoreWal, LinuxKernelEnv, PartitionedWalCluster, ShardWriteItem, WalChangeOp, WalChangeRecord,
    WalConfig, WalPollOutcome, WalReaderKind, WalReaderPolicy, WalReaderSpec, WalRecord,
    WalRecordKind, WalRingBroker, recover_partitioned_hlc,
};

struct SplitRng(u64);

impl SplitRng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0xA076_1D64_78BD_642F)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

/// Verifies CoreWal crash durability, torn-sector prefix recovery, GC survivor rewrite, and flat tablet index across 128 DST seeds.
#[test]
fn wal_recovery_dst() {
    let cfg = WalDstConfig {
        steps: 140,
        tablet_count: 4,
        segment_size: 32 * 1024,
        gc_live_ratio_threshold: 0.5,
    };

    for seed in 1000..1128u64 {
        let rep = run_wal_dst(seed, cfg).unwrap_or_else(|e| panic!("seed {seed} failed: {e}"));
        assert!(rep.records_appended > 0);
    }
}

/// Verifies PartitionedWalCluster parallel batch commits, 2PC atomic commit/abort, and deterministic HLC recovery under power loss.
#[test]
fn wal_cluster_dst() {
    let cfg = WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 8,
        batch_buf_size: SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    };

    for seed in 0..32u64 {
        let mut rng = SplitRng::new(seed ^ 0x5A01_C105);
        let num_cores = 2 + rng.range(4);
        let dir = PathBuf::from(format!("/sim/wal_cluster_dst_{seed}"));

        let mut cluster = PartitionedWalCluster::open(&dir, num_cores, cfg, |c| {
            Ok(SimulatedEnv::new(seed * 31 + c as u64 + 1))
        })
        .unwrap();

        let mut expected_committed: BTreeMap<(u64, usize, u64), Vec<u8>> = BTreeMap::new();
        let mut aborted_txs: BTreeSet<u64> = BTreeSet::new();
        let mut next_tx = 1u64;
        let mut hlc = 100u64;

        for _ in 0..12 {
            let mode = rng.range(3);
            if mode == 0 {
                let batch_len = 1 + rng.range(6);
                let mut items = Vec::with_capacity(batch_len);
                for _ in 0..batch_len {
                    let core_idx = rng.range(num_cores);
                    let tx_id = next_tx;
                    next_tx += 1;
                    hlc += 1 + (rng.next_u64() % 5);
                    let payload = vec![(tx_id & 0xFF) as u8; 32 + rng.range(128)];
                    expected_committed.insert((hlc, core_idx, tx_id), payload.clone());
                    items.push(ShardWriteItem {
                        core_idx,
                        tablet_id: TabletId(1 + core_idx as u64),
                        tx_id: TxId(tx_id),
                        hlc_ts: hlc,
                        payload,
                    });
                }
                let lsns = cluster.commit_parallel_batch(&items).unwrap();
                assert_eq!(lsns.len(), items.len());
            } else if mode == 1 {
                let tx_id = next_tx;
                next_tx += 1;
                hlc += 7;
                let mut items = Vec::new();
                for core_idx in 0..num_cores {
                    if rng.range(2) == 0 || items.is_empty() {
                        let payload = format!("atomic-{tx_id}-c{core_idx}").into_bytes();
                        expected_committed.insert((hlc, core_idx, tx_id), payload.clone());
                        items.push(ShardWriteItem {
                            core_idx,
                            tablet_id: TabletId(100 + core_idx as u64),
                            tx_id: TxId(tx_id),
                            hlc_ts: hlc,
                            payload,
                        });
                    }
                }
                let lsns = cluster
                    .commit_atomic_multi_shard(TxId(tx_id), hlc, &items)
                    .unwrap();
                assert_eq!(lsns.len(), items.len());
            } else {
                let tx_id = next_tx;
                next_tx += 1;
                hlc += 5;
                aborted_txs.insert(tx_id);
                let items: Vec<ShardWriteItem> = (0..num_cores.min(2))
                    .map(|core_idx| ShardWriteItem {
                        core_idx,
                        tablet_id: TabletId(200 + core_idx as u64),
                        tx_id: TxId(tx_id),
                        hlc_ts: hlc,
                        payload: b"uncommitted-prepare".to_vec(),
                    })
                    .collect();
                let _ = cluster
                    .prepare_multi_shard(TxId(tx_id), hlc, &items)
                    .unwrap();
            }
        }

        let mut envs = cluster.into_envs();
        for env in &mut envs {
            env.crash_power_loss();
        }
        let mut iter = envs.into_iter();
        let recovered =
            recover_partitioned_hlc(&dir, num_cores, cfg, |_| Ok(iter.next().unwrap())).unwrap();

        assert_eq!(recovered.len(), expected_committed.len());
        for (got, ((exp_hlc, exp_core, exp_tx), exp_payload)) in
            recovered.iter().zip(expected_committed.iter())
        {
            assert!(!aborted_txs.contains(&got.tx_id.0));
            assert_eq!(got.hlc_ts, *exp_hlc);
            assert_eq!(got.core_idx, *exp_core);
            assert_eq!(got.tx_id.0, *exp_tx);
            assert_eq!(&got.payload, exp_payload);
        }
    }
}

/// Verifies WalRingBroker pin safety, evictable lag gap detection, CoreWal GC gating, and durable WRC1 checkpoint tamper rejection.
#[test]
fn wal_broker_dst() {
    let broker = WalRingBroker::new(64, 0);
    let crit = broker
        .register_reader(WalReaderSpec {
            name: "replica-core".into(),
            kind: WalReaderKind::Replication,
            policy: WalReaderPolicy::Critical,
            ns_filter: None,
            start_after_lsn: 0,
            durable: true,
        })
        .unwrap();
    let cdc = broker
        .register_reader(WalReaderSpec {
            name: "cdc-ns1".into(),
            kind: WalReaderKind::CdcSink,
            policy: WalReaderPolicy::Evictable {
                max_lag_entries: 16,
            },
            ns_filter: Some(NamespaceId(1)),
            start_after_lsn: 0,
            durable: true,
        })
        .unwrap();

    let env = SimulatedEnv::new(404);
    let dir = PathBuf::from("/sim/wal_broker_dst");
    let cfg = WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 3,
        batch_buf_size: SECTOR_SIZE * 2,
        gc_live_ratio_threshold: 0.5,
    };
    let mut wal = CoreWal::open(env, &dir, cfg).unwrap();

    for lsn in 1..=12u64 {
        let rec = WalRecord {
            kind: WalRecordKind::Put,
            tablet_id: TabletId(1),
            raft_term: RaftTerm(1),
            tablet_lsn: Lsn(lsn),
            tx_id: TxId(lsn),
            payload: vec![lsn as u8; 2500],
        };
        wal.append_record(&rec);
        wal.flush_group_commit(true).unwrap();

        let mut ch = WalChangeRecord {
            lsn: Lsn(lsn),
            hlc_ts: lsn * 10,
            ns_id: NamespaceId(if lsn % 2 == 0 { 2 } else { 1 }),
            table_id: TableId(1),
            bucket_id: BucketId(0),
            op: WalChangeOp::Insert,
            producer_len: 0,
            producer: [0u8; 32],
            pk: lsn.to_le_bytes().to_vec(),
            before: None,
            after: Some(vec![lsn as u8]),
        };
        ch.set_producer(b"dst");
        broker.publish_batch([ch]);
    }

    assert_eq!(broker.reclaimable_lsn(10), 0);
    assert_eq!(
        wal.gc_before(&[(TabletId(1), Lsn(broker.reclaimable_lsn(10)))])
            .unwrap(),
        0
    );

    let mut out = Vec::new();
    let outcome = broker.poll_batch(cdc, 32, &mut out);
    assert_eq!(
        outcome,
        WalPollOutcome::Records {
            count: 6,
            last_lsn: 12
        }
    );
    broker.ack(cdc, 12);
    broker.ack(crit, 10);
    assert_eq!(broker.reclaimable_lsn(10), 10);
    assert!(
        wal.gc_before(&[(TabletId(1), Lsn(broker.reclaimable_lsn(10)))])
            .unwrap()
            >= 1
    );

    broker.publish_batch((13..=80).map(|lsn| WalChangeRecord {
        lsn: Lsn(lsn),
        hlc_ts: lsn * 10,
        ns_id: NamespaceId(1),
        table_id: TableId(1),
        bucket_id: BucketId(0),
        op: WalChangeOp::Update,
        producer_len: 0,
        producer: [0u8; 32],
        pk: lsn.to_le_bytes().to_vec(),
        before: Some(vec![0]),
        after: Some(vec![1]),
    }));
    assert!(broker.reader_evictions(cdc) >= 1);
    assert_eq!(broker.reader_evictions(crit), 0);
    assert!(matches!(
        broker.poll_batch(cdc, 8, &mut out),
        WalPollOutcome::GapDetected {
            missed_from_lsn: 13,
            ..
        }
    ));

    let ckpt_path = std::env::temp_dir().join(format!(
        "zenon_wal_broker_dst_{}.ckpt",
        std::process::id()
    ));
    broker.save_checkpoints(&ckpt_path).unwrap();
    let loaded = WalRingBroker::load_checkpoints(&ckpt_path).unwrap();
    assert_eq!(loaded.len(), 2);

    let mut tampered = std::fs::read(&ckpt_path).unwrap();
    tampered[6] ^= 0xFF;
    std::fs::write(&ckpt_path, &tampered).unwrap();
    assert!(matches!(
        WalRingBroker::load_checkpoints(&ckpt_path),
        Err(ZenonError::Corruption(_))
    ));
    let _ = std::fs::remove_file(&ckpt_path);
}

/// Verifies CoreWal rollover, zero-unlink recycle, and recovery parity on real Linux io_uring and POSIX direct I/O.
#[test]
fn wal_linux_io_dst() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test_wal_linux_io_dst");
    let _ = std::fs::remove_dir_all(&dir);
    let cfg = WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 4,
        batch_buf_size: SECTOR_SIZE * 2,
        gc_live_ratio_threshold: 0.5,
    };

    for (idx, use_posix) in [false, true].into_iter().enumerate() {
        let sub = dir.join(format!("backend_{idx}"));
        let env = if use_posix {
            LinuxKernelEnv::new_posix_fallback(900 + idx as u64).unwrap()
        } else {
            LinuxKernelEnv::new(900 + idx as u64).unwrap()
        };
        let mut wal = CoreWal::open(env, &sub, cfg).unwrap();
        let mut expected = Vec::new();

        for i in 1..=14u64 {
            let rec = WalRecord {
                kind: WalRecordKind::Put,
                tablet_id: TabletId(1 + (i % 2)),
                raft_term: RaftTerm(1),
                tablet_lsn: Lsn(i),
                tx_id: TxId(i),
                payload: vec![(i as u8) ^ 0x5A; 2048],
            };
            wal.append_record(&rec);
            wal.flush_group_commit(true).unwrap();
            expected.push(rec);
        }

        let reclaimed = wal
            .gc_before(&[(TabletId(1), Lsn(6)), (TabletId(2), Lsn(6))])
            .unwrap();
        assert!(reclaimed >= 1);

        let env = wal.close().unwrap();
        let (wal2, recovered) = CoreWal::recover(env, &sub, cfg).unwrap();
        let expected_live: Vec<WalRecord> = expected
            .into_iter()
            .filter(|r| r.tablet_lsn.0 > 6)
            .collect();
        for exp in &expected_live {
            assert!(recovered.contains(exp));
        }
        let _ = wal2.close().unwrap();
    }

    let _ = std::fs::remove_dir_all(&dir);
}
