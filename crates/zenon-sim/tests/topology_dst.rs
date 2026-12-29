use std::collections::{BTreeMap, BTreeSet};

use zenon_core::{
    BucketId, ColDef, ColType, CoreId, DbId, Lsn, RaftTerm, TableId, TableSchema, TabletId,
    TenantId, TxId, Value, encode_key_into, encode_tuple_into,
};
use zenon_sim::{
    ClusterChaosConfig, ElleTxRecord, SimNetworkConfig, SimRng, SimulatedCluster,
    check_elle_snapshot_isolation, run_quorum_chaos_seed,
};
use zenon_storage::{ColdPaxTablet, HotSealRow, RowVersionMeta};
use zenon_topology::{
    ConfChangeOp, EntryPayload, FailureDomain, META_TABLET_ID, MetaCommand, MetaState, NodeId,
    NodeInfo, PlacementDriver, RaftConfig, RebalanceStep, ReplicaDesc, ReplicaRole, TopologyEpoch,
    TopologyMode, TopologySnapshot, TopologyWatch,
};
use zenon_worker::HlcClock;

fn mk_replica(node: u32, role: ReplicaRole) -> ReplicaDesc {
    ReplicaDesc {
        node_id: NodeId(node),
        core_id: CoreId(0),
        role,
    }
}

fn mk_node(id: u32, zone: &str, rack: &str, alive: bool) -> NodeInfo {
    NodeInfo {
        id: NodeId(id),
        client_addr: format!("10.0.0.{id}:5432"),
        peer_addr: format!("10.0.0.{id}:9432"),
        domain: FailureDomain {
            region: "us-east-1".into(),
            zone: zone.into(),
            rack: rack.into(),
        },
        alive,
    }
}

#[test]
fn topology_quorum_500() {
    let cfg = ClusterChaosConfig::default();
    let mut total_proposals = 0usize;
    let mut total_commits = 0usize;
    let mut total_asym = 0usize;
    let mut total_sym = 0usize;
    let mut total_crashes = 0usize;
    let mut total_restarts = 0usize;
    let mut total_lease_ticks = 0usize;

    for seed in 1..=500u64 {
        let rep = run_quorum_chaos_seed(seed, cfg)
            .unwrap_or_else(|e| panic!("quorum chaos seed {seed} violated invariant: {e}"));
        total_proposals += rep.proposals_submitted;
        total_commits += rep.commits_observed;
        total_asym += rep.asymmetric_partitions;
        total_sym += rep.symmetric_partitions;
        total_crashes += rep.node_crashes;
        total_restarts += rep.node_restarts;
        total_lease_ticks += rep.valid_lease_ticks;
    }

    assert!(total_proposals > 0);
    assert!(total_commits > 0);
    assert!(total_asym > 0);
    assert!(total_sym > 0);
    assert!(total_crashes > 0);
    assert!(total_restarts > 0);
    assert!(total_lease_ticks > 0);

    let raft_cfg = RaftConfig::default();
    let net_cfg = SimNetworkConfig {
        drop_rate_bps: 0,
        min_delay_ns: 1_000_000,
        max_delay_ns: 4_000_000,
    };
    let mut failover = SimulatedCluster::new(9001, 3, raft_cfg, net_cfg, 5_000_000, 100).unwrap();
    let reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::HotStandby),
        mk_replica(3, ReplicaRole::Voter),
    ];
    let tid = TabletId(9);
    failover
        .register_tablet_all(tid, TopologyMode::Quorum, reps, Some(NodeId(1)))
        .unwrap();
    failover
        .propose_on(NodeId(1), tid, b"before-kill".to_vec())
        .unwrap();
    for _ in 0..8 {
        failover.tick(10_000_000).unwrap();
    }
    let term_before = failover
        .node(NodeId(2))
        .unwrap()
        .core
        .tablet(tid)
        .unwrap()
        .current_term;

    let kill_at = failover.sim_now_ns();
    failover.crash_node(NodeId(1)).unwrap();

    let mut elected_leader = None;
    let mut elected_at = 0u64;
    for _ in 0..40 {
        failover.tick(10_000_000).unwrap();
        if let Some(lid) = failover.leader_of(tid) {
            elected_leader = Some(lid);
            elected_at = failover.sim_now_ns();
            break;
        }
    }
    assert_eq!(elected_leader, Some(NodeId(2)));
    let new_term = failover
        .node(NodeId(2))
        .unwrap()
        .core
        .tablet(tid)
        .unwrap()
        .current_term;
    assert_eq!(new_term, RaftTerm(term_before.0 + 1));
    assert!(
        elected_at - kill_at <= raft_cfg.standby_election_timeout_ns + 50_000_000,
        "hot standby failover took {} ns",
        elected_at - kill_at
    );
}

#[test]
fn topology_raft_rebalance() {
    let raft_cfg = RaftConfig::default();
    let net_cfg = SimNetworkConfig {
        drop_rate_bps: 0,
        min_delay_ns: 1_000_000,
        max_delay_ns: 5_000_000,
    };
    let mut cluster = SimulatedCluster::new(777, 4, raft_cfg, net_cfg, 10_000_000, 100).unwrap();

    let meta_reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::HotStandby),
        mk_replica(3, ReplicaRole::Voter),
    ];
    cluster
        .register_tablet_all(
            META_TABLET_ID,
            TopologyMode::Quorum,
            meta_reps.clone(),
            Some(NodeId(1)),
        )
        .unwrap();

    let data_tid = TabletId(50);
    cluster
        .register_tablet_all(
            data_tid,
            TopologyMode::Quorum,
            meta_reps.clone(),
            Some(NodeId(1)),
        )
        .unwrap();

    let mut learner_reps = meta_reps.clone();
    learner_reps.push(mk_replica(4, ReplicaRole::Learner));
    cluster
        .register_tablet_on(
            NodeId(4),
            data_tid,
            TopologyMode::Quorum,
            learner_reps,
            Some(NodeId(1)),
        )
        .unwrap();

    let mut meta_states: BTreeMap<NodeId, (MetaState, TopologyWatch)> = BTreeMap::new();
    for id in 1..=3u32 {
        let nid = NodeId(id);
        let init_snap = TopologySnapshot::build(
            TopologyEpoch(0),
            TopologyMode::Quorum,
            nid,
            Vec::new(),
            Vec::new(),
        );
        meta_states.insert(
            nid,
            (
                MetaState::new(nid, TopologyMode::Quorum),
                TopologyWatch::new(init_snap),
            ),
        );
    }

    let cmds = vec![
        MetaCommand::RegisterNode(mk_node(1, "az-a", "r1", true)),
        MetaCommand::RegisterNode(mk_node(2, "az-b", "r1", true)),
        MetaCommand::RegisterNode(mk_node(3, "az-c", "r1", true)),
        MetaCommand::RegisterNode(mk_node(4, "az-a", "r2", true)),
        MetaCommand::CreateTablet {
            tablet_id: data_tid,
            table_id: TableId(1),
            bucket_id: BucketId(0),
            min_key: Vec::new(),
            max_key: Vec::new(),
            mode: TopologyMode::Quorum,
            replicas: meta_reps.clone(),
            leader: Some(NodeId(1)),
            hot_standby: Some(NodeId(2)),
        },
    ];

    for cmd in &cmds {
        let bytes = serde_json::to_vec(cmd).unwrap();
        cluster
            .propose_on(NodeId(1), META_TABLET_ID, bytes)
            .unwrap();
    }

    let mut last_epochs: BTreeMap<NodeId, TopologyEpoch> =
        (1..=3).map(|i| (NodeId(i), TopologyEpoch(0))).collect();

    for _ in 0..12 {
        cluster.tick(15_000_000).unwrap();
        for id in 1..=3u32 {
            let nid = NodeId(id);
            let applied_entries: Vec<zenon_topology::LogEntry> = cluster
                .node(nid)
                .unwrap()
                .applied_log
                .iter()
                .filter(|&(&(t, _), _)| t == META_TABLET_ID)
                .map(|(_, e)| e.clone())
                .collect();
            let (ms, watch) = meta_states.get_mut(&nid).unwrap();
            let mut latest = None;
            for entry in applied_entries {
                if entry.index <= ms.last_applied {
                    continue;
                }
                ms.last_applied = entry.index;
                if let EntryPayload::Data(bytes) = entry.payload {
                    let cmd: MetaCommand = serde_json::from_slice(&bytes).unwrap();
                    latest = Some(ms.apply(cmd).unwrap());
                }
            }
            if let Some(snap) = latest {
                watch.publish(snap);
            }
            let prev = last_epochs[&nid];
            if let Some(updated) = watch.poll_since(prev) {
                assert!(updated.epoch > prev);
                last_epochs.insert(nid, updated.epoch);
            }
        }
    }

    for id in 1..=3u32 {
        let nid = NodeId(id);
        assert_eq!(meta_states[&nid].1.epoch(), TopologyEpoch(5));
    }

    let snap = meta_states[&NodeId(1)].1.current();
    let topo = snap.tablet(data_tid).unwrap().clone();
    let plan =
        PlacementDriver::plan_move_replica(&topo, NodeId(1), mk_replica(4, ReplicaRole::Learner))
            .unwrap();
    assert_eq!(plan.steps.len(), 5);
    assert!(matches!(plan.steps[0], RebalanceStep::AddLearner { .. }));
    assert!(matches!(plan.steps[1], RebalanceStep::WaitSnapshot { .. }));
    assert!(matches!(plan.steps[2], RebalanceStep::PromoteVoter { .. }));
    assert!(matches!(
        plan.steps[3],
        RebalanceStep::TransferLeader {
            target: NodeId(2),
            ..
        }
    ));
    assert!(matches!(
        plan.steps[4],
        RebalanceStep::RemoveVoter {
            target: NodeId(1),
            ..
        }
    ));

    cluster
        .propose_on(NodeId(1), data_tid, b"pre-rebalance-row".to_vec())
        .unwrap();
    for _ in 0..8 {
        cluster.tick(15_000_000).unwrap();
    }

    let schema = TableSchema::new(
        TableId(1),
        TenantId(1),
        DbId(1),
        "rebal".into(),
        vec![ColDef::new("id", ColType::Int64, false)],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 1,
            pure_range: true,
        },
    );
    let mut pk = Vec::new();
    encode_key_into(&[Value::Int64(99)], &mut pk);
    let mut row = Vec::new();
    encode_tuple_into(&schema, &[Value::Int64(99)], &mut row).unwrap();
    let cold = ColdPaxTablet::seal_from_hot(
        data_tid,
        &schema,
        &[HotSealRow {
            key: &pk,
            meta: RowVersionMeta {
                tx_id: TxId(1),
                undo_ptr: 0,
                flags: zenon_core::RowMetaFlags::LIVE,
                intent_tx: TxId(0),
            },
            payload: &row,
        }],
        TxId(10),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();

    for step in plan.steps {
        match step {
            RebalanceStep::AddLearner { tablet_id, replica } => {
                let lid = cluster.leader_of(tablet_id).unwrap();
                let now = cluster.sim_now_ns();
                let node = cluster.node_mut(lid).unwrap();
                let clk = node.clock_ns(now);
                node.core
                    .propose_conf_change(tablet_id, ConfChangeOp::AddLearner(replica), clk)
                    .unwrap();
                cluster.flush_all_outboxes().unwrap();
                for _ in 0..10 {
                    cluster.tick(15_000_000).unwrap();
                }
            }
            RebalanceStep::WaitSnapshot { tablet_id, target } => {
                let lid = cluster.leader_of(tablet_id).unwrap();
                let (snap_lsn, snap_term) = {
                    let g = cluster.node(lid).unwrap().core.tablet(tablet_id).unwrap();
                    (g.last_log_index(), g.current_term)
                };
                cluster
                    .node_mut(lid)
                    .unwrap()
                    .core
                    .send_cold_pax_snapshot(
                        tablet_id,
                        target,
                        snap_lsn,
                        snap_term,
                        &cold.pages,
                        b"cold-delta".to_vec(),
                    )
                    .unwrap();
                cluster.flush_all_outboxes().unwrap();
                for _ in 0..8 {
                    cluster.tick(15_000_000).unwrap();
                }
                let installed = cluster
                    .node_mut(target)
                    .unwrap()
                    .core
                    .drain_installed_snapshots();
                assert_eq!(installed.len(), 1);
                assert_eq!(installed[0].pax_pages.len(), cold.pages.len());
                assert_eq!(installed[0].hot_delta_bytes, b"cold-delta");
            }
            RebalanceStep::PromoteVoter { tablet_id, target } => {
                let lid = cluster.leader_of(tablet_id).unwrap();
                let now = cluster.sim_now_ns();
                let node = cluster.node_mut(lid).unwrap();
                let clk = node.clock_ns(now);
                node.core
                    .propose_conf_change(tablet_id, ConfChangeOp::PromoteVoter(target), clk)
                    .unwrap();
                cluster.flush_all_outboxes().unwrap();
                for _ in 0..12 {
                    cluster.tick(15_000_000).unwrap();
                }
                let voters = cluster
                    .node(lid)
                    .unwrap()
                    .core
                    .tablet(tablet_id)
                    .unwrap()
                    .voters
                    .len();
                assert_eq!(voters, 4);
            }
            RebalanceStep::TransferLeader { tablet_id, target } => {
                let lid = cluster.leader_of(tablet_id).unwrap();
                let now = cluster.sim_now_ns();
                let node = cluster.node_mut(lid).unwrap();
                let clk = node.clock_ns(now);
                node.core
                    .propose_conf_change(tablet_id, ConfChangeOp::TransferLeader(target), clk)
                    .unwrap();
                cluster.flush_all_outboxes().unwrap();
                for _ in 0..12 {
                    cluster.tick(15_000_000).unwrap();
                }
                assert_eq!(cluster.leader_of(tablet_id), Some(target));
            }
            RebalanceStep::RemoveVoter { tablet_id, target } => {
                let lid = cluster.leader_of(tablet_id).unwrap();
                let now = cluster.sim_now_ns();
                let node = cluster.node_mut(lid).unwrap();
                let clk = node.clock_ns(now);
                node.core
                    .propose_conf_change(tablet_id, ConfChangeOp::RemoveReplica(target), clk)
                    .unwrap();
                cluster.flush_all_outboxes().unwrap();
                for _ in 0..12 {
                    cluster.tick(15_000_000).unwrap();
                }
                let g = cluster.node(lid).unwrap().core.tablet(tablet_id).unwrap();
                assert_eq!(g.voters.len(), 3);
                assert!(!g.voters.iter().any(|r| r.node_id == target));
            }
        }
    }

    let final_leader = cluster.leader_of(data_tid).unwrap();
    assert_eq!(final_leader, NodeId(2));
    cluster
        .propose_on(final_leader, data_tid, b"post-rebalance-row".to_vec())
        .unwrap();
    for _ in 0..10 {
        cluster.tick(15_000_000).unwrap();
    }
    let meta_update = MetaCommand::AdvanceLeader {
        tablet_id: data_tid,
        leader: Some(final_leader),
        hot_standby: Some(NodeId(3)),
        lease_deadline_ns: cluster.sim_now_ns() + 100_000_000,
    };
    let meta_leader = cluster.leader_of(META_TABLET_ID).unwrap();
    cluster
        .propose_on(
            meta_leader,
            META_TABLET_ID,
            serde_json::to_vec(&meta_update).unwrap(),
        )
        .unwrap();
    for _ in 0..10 {
        cluster.tick(15_000_000).unwrap();
    }
    for id in 1..=3u32 {
        let nid = NodeId(id);
        let applied: Vec<zenon_topology::LogEntry> = cluster
            .node(nid)
            .unwrap()
            .applied_log
            .iter()
            .filter(|&(&(t, _), _)| t == META_TABLET_ID)
            .map(|(_, e)| e.clone())
            .collect();
        let (ms, watch) = meta_states.get_mut(&nid).unwrap();
        let mut latest = None;
        for e in applied {
            if e.index <= ms.last_applied {
                continue;
            }
            ms.last_applied = e.index;
            if let EntryPayload::Data(bytes) = e.payload {
                let cmd: MetaCommand = serde_json::from_slice(&bytes).unwrap();
                latest = Some(ms.apply(cmd).unwrap());
            }
        }
        if let Some(snap) = latest {
            watch.publish(snap);
        }
        assert_eq!(watch.epoch(), TopologyEpoch(6));
        assert_eq!(
            watch.current().tablet(data_tid).unwrap().leader,
            Some(NodeId(2))
        );
    }
}

#[test]
fn topology_elle_si() {
    let raft_cfg = RaftConfig::default();
    let net_cfg = SimNetworkConfig {
        drop_rate_bps: 0,
        min_delay_ns: 1_000_000,
        max_delay_ns: 6_000_000,
    };
    let mut async_cluster =
        SimulatedCluster::new(4242, 2, raft_cfg, net_cfg, 10_000_000, 100).unwrap();
    let async_tid = TabletId(200);
    let async_reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::Learner),
    ];
    async_cluster
        .register_tablet_all(
            async_tid,
            TopologyMode::LocalAsync,
            async_reps,
            Some(NodeId(1)),
        )
        .unwrap();

    async_cluster.net.block_link(NodeId(1), NodeId(2));
    async_cluster.net.block_link(NodeId(2), NodeId(1));

    for i in 1..=16u64 {
        let (_, lsn) = async_cluster
            .propose_on(NodeId(1), async_tid, format!("async-w{i}").into_bytes())
            .unwrap();
        assert_eq!(lsn, Lsn(i));
        let commit = async_cluster
            .node(NodeId(1))
            .unwrap()
            .core
            .tablet(async_tid)
            .unwrap()
            .commit_index;
        assert_eq!(commit, Lsn(i));
    }
    assert_eq!(
        async_cluster
            .node(NodeId(2))
            .unwrap()
            .core
            .tablet(async_tid)
            .unwrap()
            .commit_index,
        Lsn(0)
    );

    async_cluster.net.heal_all();
    for _ in 0..20 {
        async_cluster.tick(20_000_000).unwrap();
    }

    assert_eq!(
        async_cluster
            .node(NodeId(2))
            .unwrap()
            .core
            .tablet(async_tid)
            .unwrap()
            .commit_index,
        Lsn(16)
    );
    let now = async_cluster.sim_now_ns();
    let learner = async_cluster.node(NodeId(2)).unwrap();
    assert!(
        learner
            .core
            .is_within_staleness(async_tid, learner.clock_ns(now), 200_000_000)
    );
    for i in 1..=16u64 {
        let e1 = &async_cluster.node(NodeId(1)).unwrap().applied_log[&(async_tid, Lsn(i))];
        let e2 = &async_cluster.node(NodeId(2)).unwrap().applied_log[&(async_tid, Lsn(i))];
        assert_eq!(e1, e2);
    }

    let mut qcluster = SimulatedCluster::new(8080, 3, raft_cfg, net_cfg, 15_000_000, 150).unwrap();
    let qreps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::HotStandby),
        mk_replica(3, ReplicaRole::Voter),
    ];
    let tablets = [TabletId(10), TabletId(11), TabletId(12)];
    for &t in &tablets {
        qcluster
            .register_tablet_all(t, TopologyMode::Quorum, qreps.clone(), Some(NodeId(1)))
            .unwrap();
    }
    for _ in 0..8 {
        qcluster.tick(15_000_000).unwrap();
    }

    let clocks = [
        HlcClock::new(1_700_000_000_000),
        HlcClock::new(1_700_000_000_005),
        HlcClock::new(1_700_000_000_010),
    ];
    let mut mvcc: BTreeMap<u32, Vec<(TxId, Vec<u64>)>> = BTreeMap::new();
    for k in 0..6u32 {
        mvcc.insert(k, vec![(TxId(0), Vec::new())]);
    }
    let mut history: Vec<ElleTxRecord> = Vec::new();
    let mut rng = SimRng::new(8080);
    let mut next_val = 1u64;

    struct ActiveTx {
        tx_id: u64,
        node_idx: usize,
        start_ts: TxId,
        reads: Vec<(u32, Vec<u64>)>,
        appends: Vec<(u32, u64)>,
    }

    let mut active: Vec<ActiveTx> = Vec::new();
    let mut next_tx_id = 1u64;

    for step in 0..120u64 {
        let wall_ms = 1_700_000_000_000 + step * 5;
        qcluster.tick(15_000_000).unwrap();

        if active.len() < 4 && (step < 100) {
            let node_idx = rng.range(3);
            let start_ts = clocks[node_idx].next_ts(wall_ms);
            let tx_id = next_tx_id;
            next_tx_id += 1;

            let mut reads = Vec::new();
            let mut appends = Vec::new();
            let op_count = 2 + rng.range(2);
            let mut touched = BTreeSet::new();
            for _ in 0..op_count {
                let key = rng.range(6) as u32;
                if !touched.insert(key) {
                    continue;
                }
                let versions = &mvcc[&key];
                let visible = versions
                    .iter()
                    .rev()
                    .find(|(cts, _)| *cts <= start_ts)
                    .map(|(_, list)| list.clone())
                    .unwrap_or_default();
                reads.push((key, visible));
                if rng.range(100) < 65 {
                    let val = next_val;
                    next_val += 1;
                    appends.push((key, val));
                }
            }
            active.push(ActiveTx {
                tx_id,
                node_idx,
                start_ts,
                reads,
                appends,
            });
        }

        if !active.is_empty() && (step >= 100 || rng.range(100) < 55) {
            let idx = rng.range(active.len());
            let tx = active.remove(idx);

            let mut conflict = false;
            for &(k, _) in &tx.appends {
                let latest_ts = mvcc[&k].last().map(|(ts, _)| *ts).unwrap_or(TxId(0));
                if latest_ts > tx.start_ts {
                    conflict = true;
                    break;
                }
            }

            if conflict {
                history.push(ElleTxRecord {
                    tx_id: tx.tx_id,
                    committed: false,
                    reads: tx.reads,
                    appends: tx.appends,
                });
                continue;
            }

            let commit_ts = clocks[tx.node_idx].next_ts(wall_ms);
            for (i, clk) in clocks.iter().enumerate() {
                if i != tx.node_idx {
                    clk.observe_remote(commit_ts, wall_ms);
                }
            }

            for &(k, v) in &tx.appends {
                let tid = tablets[(k as usize) % tablets.len()];
                let payload = format!("tx{}:k{k}:v{v}:ts{}", tx.tx_id, commit_ts.0).into_bytes();
                qcluster.propose_on_leader(tid, payload).unwrap();
            }
            for _ in 0..4 {
                qcluster.tick(10_000_000).unwrap();
            }

            for &(k, v) in &tx.appends {
                let versions = mvcc.get_mut(&k).unwrap();
                let mut next_list = versions.last().map(|(_, l)| l.clone()).unwrap_or_default();
                next_list.push(v);
                versions.push((commit_ts, next_list));
            }
            history.push(ElleTxRecord {
                tx_id: tx.tx_id,
                committed: true,
                reads: tx.reads,
                appends: tx.appends,
            });
        }
    }

    for k in 0..6u32 {
        let final_obs = mvcc[&k].last().map(|(_, l)| l.clone()).unwrap_or_default();
        history.push(ElleTxRecord {
            tx_id: next_tx_id,
            committed: true,
            reads: vec![(k, final_obs)],
            appends: Vec::new(),
        });
        next_tx_id += 1;
    }

    let committed_cnt = history.iter().filter(|t| t.committed).count();
    let aborted_cnt = history.iter().filter(|t| !t.committed).count();
    assert!(committed_cnt > 20);
    assert!(aborted_cnt > 0);
    check_elle_snapshot_isolation(&history).unwrap();

    let bad_g_single = vec![
        ElleTxRecord {
            tx_id: 1,
            committed: true,
            reads: vec![(0, vec![]), (1, vec![2])],
            appends: vec![],
        },
        ElleTxRecord {
            tx_id: 2,
            committed: true,
            reads: vec![(0, vec![]), (1, vec![])],
            appends: vec![(0, 1), (1, 2)],
        },
        ElleTxRecord {
            tx_id: 3,
            committed: true,
            reads: vec![(0, vec![1]), (1, vec![2])],
            appends: vec![],
        },
    ];
    assert!(check_elle_snapshot_isolation(&bad_g_single).is_err());
}

/// Guards Raft WAL durability against Fsyncgate (2018): when fdatasync returns EIO,
/// persisted_* markers stay dirty, outbox frames are never emitted, and retry recovers cleanly.
#[test]
fn raft_fsync_fail_gate() {
    let wal_cfg = zenon_wal::WalConfig {
        segment_size: (zenon_core::SECTOR_SIZE as u64) * 32,
        batch_buf_size: zenon_core::SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    };
    let dir = std::path::PathBuf::from("/sim/raft_fsync_gate");
    let env = zenon_sim::SimulatedEnv::new(0xF51C_6A7E);
    let mut wal = zenon_wal::CoreWal::open(env, &dir, wal_cfg).unwrap();

    let cfg = RaftConfig::default();
    let mut core = zenon_topology::MultiRaftCore::new(NodeId(1), cfg).unwrap();
    let reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::Voter),
        mk_replica(3, ReplicaRole::Voter),
    ];
    let tid = TabletId(1);
    core.register_tablet(tid, TopologyMode::Quorum, reps.clone(), Some(NodeId(1)), 1_000)
        .unwrap();
    let _ = core.persist_and_drain_outbox(&mut wal, true).unwrap();
    let persisted_before = core.tablet(tid).unwrap().persisted_index;

    let (_term, prop_lsn) = core
        .propose(tid, b"must-not-leak-on-eio".to_vec(), 2_000)
        .unwrap();
    assert!(prop_lsn > persisted_before);

    wal.env_mut().inject_sync_errors(1);
    let err = core.persist_and_drain_outbox(&mut wal, true);
    assert!(err.is_err(), "injected fdatasync EIO must fail persist_and_drain_outbox");
    assert_eq!(
        core.tablet(tid).unwrap().persisted_index,
        persisted_before,
        "persisted_index must not advance when fdatasync fails"
    );

    let drained = core.persist_and_drain_outbox(&mut wal, true).unwrap();
    assert!(
        !drained.is_empty(),
        "queued outbox frames must survive failed sync and flush once disk recovers"
    );
    assert_eq!(core.tablet(tid).unwrap().persisted_index, prop_lsn);

    let mut env_after = wal.into_env();
    env_after.crash_power_loss();
    let (mut rec_wal, _) = zenon_wal::CoreWal::recover(env_after, &dir, wal_cfg).unwrap();
    let mut rec_core = zenon_topology::MultiRaftCore::new(NodeId(1), cfg).unwrap();
    rec_core
        .register_tablet(tid, TopologyMode::Quorum, reps, None, 3_000)
        .unwrap();
    rec_core.recover_raft_state(&mut rec_wal).unwrap();
    assert_eq!(
        rec_core.tablet(tid).unwrap().last_log_index(),
        prop_lsn,
        "recovered Raft log must contain retried durable entry"
    );
}
