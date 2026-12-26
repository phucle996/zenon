use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use hashbrown::HashMap;
use zenon_core::{
    BucketId, ColDef, ColType, CoreId, DbId, Lsn, PAGE_SIZE, RaftTerm, SECTOR_SIZE, TableId,
    TableSchema, TabletId, TenantId, TxId, Value, encode_key_into, encode_tuple_into,
};
use zenon_sim::SimulatedEnv;
use zenon_storage::{ColdPaxTablet, HotSealRow, RowVersionMeta};
use zenon_wal::{CoreWal, WalConfig};

use super::*;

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

fn pump_cluster(nodes: &mut [MultiRaftCore], now_ns: u64, blocked: &[NodeId]) -> usize {
    let mut total = 0usize;
    for _ in 0..32 {
        let mut batch: Vec<(NodeId, OutboundMsg)> = Vec::new();
        for n in nodes.iter_mut() {
            let from = n.local_node;
            for msg in n.drain_outbox() {
                batch.push((from, msg));
            }
        }
        if batch.is_empty() {
            break;
        }
        for (from, out) in batch {
            if blocked.contains(&from) || blocked.contains(&out.to) {
                continue;
            }
            if let Some(dst) = nodes.iter_mut().find(|n| n.local_node == out.to) {
                dst.step(now_ns, from, out.msg);
                total += 1;
            }
        }
    }
    total
}

#[test]
fn standalone_zero_rtt() {
    let mut core = MultiRaftCore::new(NodeId(1), RaftConfig::default()).unwrap();
    let mut net = NoopLocalNet;
    let reps = vec![mk_replica(1, ReplicaRole::Voter)];
    core.register_tablet(
        META_TABLET_ID,
        TopologyMode::Standalone,
        reps.clone(),
        Some(NodeId(1)),
        1_000,
    )
    .unwrap();
    core.register_tablet(
        TabletId(10),
        TopologyMode::Standalone,
        reps.clone(),
        Some(NodeId(1)),
        1_000,
    )
    .unwrap();

    let (term, idx) = core
        .propose(TabletId(10), b"put-k1".to_vec(), 2_000)
        .unwrap();
    assert_eq!(term, RaftTerm(1));
    assert_eq!(idx, Lsn(1));
    assert!(core.drain_outbox().is_empty());
    assert_eq!(core.tablet(TabletId(10)).unwrap().commit_index, Lsn(1));
    assert!(core.is_lease_valid(TabletId(10), 999_999_999));

    let watch = TopologyWatch::new(TopologySnapshot::standalone(
        NodeId(1),
        "127.0.0.1:5432".into(),
        "127.0.0.1:9432".into(),
    ));
    let mut meta = MetaState::new(NodeId(1), TopologyMode::Standalone);
    let init_epoch = watch.epoch();
    assert!(watch.poll_since(init_epoch).is_none());

    MetaState::propose_command(
        &mut core,
        &MetaCommand::RegisterNode(mk_node(1, "az-a", "r1", true)),
        3_000,
    )
    .unwrap();
    MetaState::propose_command(
        &mut core,
        &MetaCommand::CreateTablet {
            tablet_id: TabletId(10),
            table_id: TableId(1),
            bucket_id: BucketId(0),
            min_key: Vec::new(),
            max_key: Vec::new(),
            mode: TopologyMode::Standalone,
            replicas: reps.clone(),
            leader: Some(NodeId(1)),
            hot_standby: None,
        },
        3_100,
    )
    .unwrap();
    MetaState::propose_command(
        &mut core,
        &MetaCommand::SplitTablet {
            source_tablet: TabletId(10),
            new_tablet: TabletId(11),
            split_key: b"m".to_vec(),
            new_replicas: reps.clone(),
            new_leader: Some(NodeId(1)),
            new_hot_standby: None,
        },
        3_200,
    )
    .unwrap();

    let applied = meta.apply_committed_meta_raft(&mut core, &watch).unwrap();
    assert_eq!(applied, 3);
    let snap = watch.poll_since(init_epoch).expect("updated snapshot");
    assert_eq!(snap.epoch, TopologyEpoch(3));
    assert_eq!(
        snap.route_key(TableId(1), BucketId(0), b"alpha")
            .unwrap()
            .tablet_id,
        TabletId(10)
    );
    assert_eq!(
        snap.route_key(TableId(1), BucketId(0), b"m")
            .unwrap()
            .tablet_id,
        TabletId(11)
    );
    assert_eq!(
        snap.route_key(TableId(1), BucketId(0), b"zeta")
            .unwrap()
            .tablet_id,
        TabletId(11)
    );

    MetaState::propose_command(
        &mut core,
        &MetaCommand::CoalesceTablets {
            left_tablet: TabletId(10),
            right_tablet: TabletId(11),
        },
        3_300,
    )
    .unwrap();
    meta.apply_committed_meta_raft(&mut core, &watch).unwrap();
    let coalesced = watch.current();
    assert_eq!(
        coalesced
            .route_key(TableId(1), BucketId(0), b"zeta")
            .unwrap()
            .tablet_id,
        TabletId(10)
    );

    net.send_to(NodeId(1), b"noop").unwrap();
    let mut incoming = Vec::new();
    assert_eq!(net.poll_incoming(&mut incoming).unwrap(), 0);

    let env = SimulatedEnv::new(11);
    let dir = PathBuf::from("/sim/topo_wal");
    let wal_cfg = WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 8,
        batch_buf_size: SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    };
    let mut wal = CoreWal::open(env, &dir, wal_cfg).unwrap();
    let persisted = core.persist_ready_entries(&mut wal, true).unwrap();
    assert!(persisted >= 5);
    let env = wal.close().unwrap();

    let (mut wal2, _) = CoreWal::recover(env, &dir, wal_cfg).unwrap();
    let mut recovered = MultiRaftCore::new(NodeId(1), RaftConfig::default()).unwrap();
    recovered
        .register_tablet(
            TabletId(10),
            TopologyMode::Standalone,
            reps,
            Some(NodeId(1)),
            4_000,
        )
        .unwrap();
    let count = recovered.recover_raft_state(&mut wal2).unwrap();
    assert_eq!(count, 1);
    assert_eq!(
        recovered.tablet(TabletId(10)).unwrap().last_log_index(),
        Lsn(1)
    );
}

#[test]
fn raft_3node_quorum() {
    let cfg = RaftConfig::default();
    let reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::HotStandby),
        mk_replica(3, ReplicaRole::Voter),
    ];
    let mut nodes: Vec<MultiRaftCore> = (1..=3)
        .map(|id| {
            let mut c = MultiRaftCore::new(NodeId(id), cfg).unwrap();
            c.register_tablet(TabletId(1), TopologyMode::Quorum, reps.clone(), None, 0)
                .unwrap();
            c
        })
        .collect();

    let t_elect = cfg.standby_election_timeout_ns + 1;
    for n in &mut nodes {
        n.tick(t_elect);
    }
    pump_cluster(&mut nodes, t_elect, &[]);

    let leaders: Vec<NodeId> = nodes
        .iter()
        .filter(|n| n.tablet(TabletId(1)).unwrap().role == RaftRole::Leader)
        .map(|n| n.local_node)
        .collect();
    assert_eq!(leaders, vec![NodeId(2)]);

    let leader_idx = 1usize;
    let (_, lsn1) = nodes[leader_idx]
        .propose(TabletId(1), b"row-1".to_vec(), t_elect + 1_000)
        .unwrap();
    let (_, lsn2) = nodes[leader_idx]
        .propose(TabletId(1), b"row-2".to_vec(), t_elect + 2_000)
        .unwrap();
    assert_eq!(lsn2.0, lsn1.0 + 1);

    pump_cluster(&mut nodes, t_elect + 3_000, &[]);
    nodes[leader_idx].tick(t_elect + cfg.heartbeat_interval_ns + 5_000);
    pump_cluster(&mut nodes, t_elect + cfg.heartbeat_interval_ns + 6_000, &[]);

    for n in &mut nodes {
        assert_eq!(n.tablet(TabletId(1)).unwrap().commit_index, lsn2);
        let committed = n.drain_committed(TabletId(1));
        let data: Vec<&[u8]> = committed
            .iter()
            .filter_map(|e| match &e.payload {
                EntryPayload::Data(b) => Some(b.as_slice()),
                _ => None,
            })
            .collect();
        assert_eq!(data, vec![b"row-1".as_slice(), b"row-2".as_slice()]);
    }
}

#[test]
fn raft_failover() {
    let cfg = RaftConfig::default();
    let reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::HotStandby),
        mk_replica(3, ReplicaRole::Voter),
    ];
    let mut nodes: Vec<MultiRaftCore> = (1..=3)
        .map(|id| {
            let mut c = MultiRaftCore::new(NodeId(id), cfg).unwrap();
            c.register_tablet(
                TabletId(7),
                TopologyMode::Quorum,
                reps.clone(),
                Some(NodeId(1)),
                1_000,
            )
            .unwrap();
            c
        })
        .collect();

    nodes[0]
        .propose(TabletId(7), b"tx-1".to_vec(), 2_000)
        .unwrap();
    pump_cluster(&mut nodes, 3_000, &[]);
    assert_eq!(nodes[0].tablet(TabletId(7)).unwrap().commit_index, Lsn(1));

    let term_before = nodes[1].tablet(TabletId(7)).unwrap().current_term;
    let t_failover = 3_000 + cfg.standby_election_timeout_ns;
    nodes[1].tick(t_failover);
    nodes[2].tick(t_failover);
    assert_eq!(
        nodes[2].tablet(TabletId(7)).unwrap().role,
        RaftRole::Follower
    );

    pump_cluster(&mut nodes, t_failover + 1_000, &[NodeId(1)]);

    assert_eq!(nodes[1].tablet(TabletId(7)).unwrap().role, RaftRole::Leader);
    assert_eq!(
        nodes[1].tablet(TabletId(7)).unwrap().current_term,
        RaftTerm(term_before.0 + 1)
    );
    assert_eq!(
        nodes[2].tablet(TabletId(7)).unwrap().leader_id,
        Some(NodeId(2))
    );

    let cluster_nodes = vec![
        mk_node(1, "az-a", "r1", false),
        mk_node(2, "az-b", "r1", true),
        mk_node(3, "az-c", "r1", true),
        mk_node(4, "az-a", "r2", true),
    ];
    let picked =
        PlacementDriver::select_replicas(&cluster_nodes, 3, CoreId(0), &HashMap::new()).unwrap();
    assert_eq!(picked.len(), 3);
    assert_eq!(picked[1].role, ReplicaRole::HotStandby);

    let topo = TabletTopology {
        tablet_id: TabletId(7),
        table_id: TableId(1),
        bucket_id: BucketId(0),
        min_key: Vec::new(),
        max_key: Vec::new(),
        mode: TopologyMode::Quorum,
        leader: Some(NodeId(2)),
        hot_standby: None,
        replicas: picked,
        lease_deadline_ns: 0,
        epoch: TopologyEpoch(1),
    };
    let next_hs = PlacementDriver::elect_hot_standby(
        &topo,
        &cluster_nodes,
        &[(NodeId(3), Lsn(50)), (NodeId(4), Lsn(40))],
    );
    assert_eq!(next_hs, Some(NodeId(3)));
}

#[test]
fn prevote_term_guard() {
    let cfg = RaftConfig::default();
    let reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::HotStandby),
        mk_replica(3, ReplicaRole::Voter),
    ];
    let mut nodes: Vec<MultiRaftCore> = (1..=3)
        .map(|id| {
            let mut c = MultiRaftCore::new(NodeId(id), cfg).unwrap();
            c.register_tablet(
                TabletId(2),
                TopologyMode::Quorum,
                reps.clone(),
                Some(NodeId(1)),
                1_000,
            )
            .unwrap();
            c
        })
        .collect();

    nodes[0]
        .propose(TabletId(2), b"init".to_vec(), 2_000)
        .unwrap();
    pump_cluster(&mut nodes, 3_000, &[]);
    let initial_term = nodes[0].tablet(TabletId(2)).unwrap().current_term;

    let mut now = 3_000u64;
    for _ in 0..8 {
        now += cfg.heartbeat_interval_ns;
        for n in &mut nodes {
            n.tick(now);
        }
        pump_cluster(&mut nodes, now, &[NodeId(3)]);
    }

    assert_eq!(
        nodes[2].tablet(TabletId(2)).unwrap().role,
        RaftRole::PreCandidate
    );
    assert_eq!(
        nodes[2].tablet(TabletId(2)).unwrap().current_term,
        initial_term
    );

    nodes[0]
        .propose(TabletId(2), b"during-partition".to_vec(), now + 1_000)
        .unwrap();
    pump_cluster(&mut nodes, now + 2_000, &[NodeId(3)]);

    now += cfg.heartbeat_interval_ns;
    for n in &mut nodes {
        n.tick(now);
    }
    pump_cluster(&mut nodes, now + 1_000, &[]);

    assert_eq!(nodes[0].tablet(TabletId(2)).unwrap().role, RaftRole::Leader);
    assert_eq!(
        nodes[0].tablet(TabletId(2)).unwrap().current_term,
        initial_term
    );
    assert_eq!(
        nodes[2].tablet(TabletId(2)).unwrap().role,
        RaftRole::Follower
    );
    assert_eq!(
        nodes[2].tablet(TabletId(2)).unwrap().commit_index,
        nodes[0].tablet(TabletId(2)).unwrap().commit_index
    );
}

#[test]
fn coalesced_heartbeats() {
    let cfg = RaftConfig {
        quiescent_idle_ticks: 3,
        ..RaftConfig::default()
    };
    let reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::HotStandby),
        mk_replica(3, ReplicaRole::Voter),
    ];
    let mut nodes: Vec<MultiRaftCore> = (1..=3)
        .map(|id| {
            let mut c = MultiRaftCore::new(NodeId(id), cfg).unwrap();
            for tid in 1..=4u64 {
                c.register_tablet(
                    TabletId(tid),
                    TopologyMode::Quorum,
                    reps.clone(),
                    Some(NodeId(1)),
                    1_000,
                )
                .unwrap();
            }
            c
        })
        .collect();

    let mut now = 1_000 + cfg.heartbeat_interval_ns;
    nodes[0].tick(now);
    let first_out = nodes[0].drain_outbox();
    assert_eq!(first_out.len(), 2);
    for msg in &first_out {
        match &msg.msg {
            RaftMessage::CoalescedHeartbeat(hb) => assert_eq!(hb.entries.len(), 4),
            other => panic!("expected coalesced heartbeat, got {:?}", other),
        }
    }
    for out in first_out {
        let dst = nodes.iter_mut().find(|n| n.local_node == out.to).unwrap();
        dst.step(now, NodeId(1), out.msg);
    }
    pump_cluster(&mut nodes, now + 100, &[]);

    for _ in 0..cfg.quiescent_idle_ticks {
        now += cfg.heartbeat_interval_ns;
        for n in &mut nodes {
            n.tick(now);
        }
        pump_cluster(&mut nodes, now + 100, &[]);
    }

    for tid in 1..=4u64 {
        assert_eq!(
            nodes[0].tablet(TabletId(tid)).unwrap().activity,
            ActivityState::Quiescent
        );
        assert_eq!(
            nodes[1].tablet(TabletId(tid)).unwrap().activity,
            ActivityState::Quiescent
        );
    }

    now += cfg.heartbeat_interval_ns * 4;
    for n in &mut nodes {
        n.tick(now);
        assert!(n.drain_outbox().is_empty());
    }

    nodes[0]
        .propose(TabletId(2), b"wake-me".to_vec(), now + 1_000)
        .unwrap();
    pump_cluster(&mut nodes, now + 2_000, &[]);
    assert_eq!(
        nodes[0].tablet(TabletId(2)).unwrap().activity,
        ActivityState::Active
    );
    assert_eq!(
        nodes[0].tablet(TabletId(1)).unwrap().activity,
        ActivityState::Quiescent
    );
    assert_eq!(
        nodes[1].tablet(TabletId(2)).unwrap().last_log_index(),
        Lsn(1)
    );
}

#[test]
fn lease_read_learner() {
    let cfg = RaftConfig::default();
    let reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::HotStandby),
        mk_replica(3, ReplicaRole::Voter),
    ];
    let mut qnodes: Vec<MultiRaftCore> = (1..=3)
        .map(|id| {
            let mut c = MultiRaftCore::new(NodeId(id), cfg).unwrap();
            c.register_tablet(
                TabletId(100),
                TopologyMode::Quorum,
                reps.clone(),
                Some(NodeId(1)),
                10_000,
            )
            .unwrap();
            c
        })
        .collect();

    qnodes[0]
        .propose(TabletId(100), b"v1".to_vec(), 20_000)
        .unwrap();
    pump_cluster(&mut qnodes, 21_000, &[]);

    assert!(qnodes[0].is_lease_valid(TabletId(100), 25_000));
    assert_eq!(
        qnodes[0]
            .request_read_index(TabletId(100), 1, 25_000)
            .unwrap(),
        Some(Lsn(1))
    );
    assert!(qnodes[0].drain_outbox().is_empty());

    assert_eq!(
        qnodes[1]
            .request_read_index(TabletId(100), 2, 26_000)
            .unwrap(),
        None
    );
    pump_cluster(&mut qnodes, 27_000, &[]);
    let reads = qnodes[1].drain_completed_reads();
    assert_eq!(reads.len(), 1);
    assert!(reads[0].ok);
    assert_eq!(reads[0].read_index, Lsn(1));

    let expired_t = 20_000 + cfg.lease_duration_ns + 50_000_000;
    assert!(!qnodes[0].is_lease_valid(TabletId(100), expired_t));

    let async_reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::Learner),
    ];
    let mut async_nodes: Vec<MultiRaftCore> = (1..=2)
        .map(|id| {
            let mut c = MultiRaftCore::new(NodeId(id), cfg).unwrap();
            c.register_tablet(
                TabletId(200),
                TopologyMode::LocalAsync,
                async_reps.clone(),
                Some(NodeId(1)),
                10_000,
            )
            .unwrap();
            c
        })
        .collect();

    let (_, lsn) = async_nodes[0]
        .propose(TabletId(200), b"edge-fast".to_vec(), 15_000)
        .unwrap();
    assert_eq!(lsn, Lsn(1));
    assert_eq!(
        async_nodes[0].tablet(TabletId(200)).unwrap().commit_index,
        Lsn(1)
    );
    pump_cluster(&mut async_nodes, 16_000, &[]);
    assert_eq!(
        async_nodes[1].tablet(TabletId(200)).unwrap().commit_index,
        Lsn(1)
    );
    assert!(async_nodes[1].is_within_staleness(TabletId(200), 20_000, 10_000));
    assert!(!async_nodes[1].is_within_staleness(TabletId(200), 50_000, 10_000));
}

#[test]
fn joint_consensus_snap() {
    let cfg = RaftConfig::default();
    let reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::HotStandby),
        mk_replica(3, ReplicaRole::Voter),
    ];
    let topo = TabletTopology {
        tablet_id: TabletId(50),
        table_id: TableId(1),
        bucket_id: BucketId(0),
        min_key: Vec::new(),
        max_key: Vec::new(),
        mode: TopologyMode::Quorum,
        leader: Some(NodeId(1)),
        hot_standby: Some(NodeId(2)),
        replicas: reps.clone(),
        lease_deadline_ns: 0,
        epoch: TopologyEpoch(1),
    };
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

    let mut nodes: Vec<MultiRaftCore> = (1..=3)
        .map(|id| {
            let mut c = MultiRaftCore::new(NodeId(id), cfg).unwrap();
            c.register_tablet(
                TabletId(50),
                TopologyMode::Quorum,
                reps.clone(),
                Some(NodeId(1)),
                1_000,
            )
            .unwrap();
            c
        })
        .collect();
    let mut learner_reps = reps.clone();
    learner_reps.push(mk_replica(4, ReplicaRole::Learner));
    let mut node4 = MultiRaftCore::new(NodeId(4), cfg).unwrap();
    node4
        .register_tablet(
            TabletId(50),
            TopologyMode::Quorum,
            learner_reps,
            Some(NodeId(1)),
            1_000,
        )
        .unwrap();
    nodes.push(node4);

    nodes[0]
        .propose_conf_change(
            TabletId(50),
            ConfChangeOp::AddLearner(mk_replica(4, ReplicaRole::Learner)),
            2_000,
        )
        .unwrap();
    pump_cluster(&mut nodes, 3_000, &[]);

    let schema = TableSchema::new(
        TableId(1),
        TenantId(1),
        DbId(1),
        "t".into(),
        vec![ColDef::new("id", ColType::Int64, false)],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 1,
            pure_range: true,
        },
    );
    let mut pk = Vec::new();
    encode_key_into(&[Value::Int64(42)], &mut pk);
    let mut row = Vec::new();
    encode_tuple_into(&schema, &[Value::Int64(42)], &mut row).unwrap();
    let cold = ColdPaxTablet::seal_from_hot(
        TabletId(50),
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

    let snap_lsn = nodes[0].tablet(TabletId(50)).unwrap().last_log_index();
    let snap_term = nodes[0].tablet(TabletId(50)).unwrap().current_term;
    nodes[0]
        .send_cold_pax_snapshot(
            TabletId(50),
            NodeId(4),
            snap_lsn,
            snap_term,
            &cold.pages,
            b"delta-overlay".to_vec(),
        )
        .unwrap();
    pump_cluster(&mut nodes, 4_000, &[]);

    let installed = nodes[3].drain_installed_snapshots();
    assert_eq!(installed.len(), 1);
    assert_eq!(installed[0].pax_pages.len(), cold.pages.len());
    assert_eq!(installed[0].hot_delta_bytes, b"delta-overlay");
    assert_eq!(
        nodes[3].tablet(TabletId(50)).unwrap().snapshot_index,
        snap_lsn
    );

    nodes[0]
        .propose_conf_change(TabletId(50), ConfChangeOp::PromoteVoter(NodeId(4)), 5_000)
        .unwrap();
    pump_cluster(&mut nodes, 6_000, &[]);
    assert_eq!(nodes[0].tablet(TabletId(50)).unwrap().voters.len(), 4);
    assert!(
        nodes[0]
            .tablet(TabletId(50))
            .unwrap()
            .joint_old_voters
            .is_none()
    );

    nodes[0]
        .propose_conf_change(TabletId(50), ConfChangeOp::TransferLeader(NodeId(2)), 7_000)
        .unwrap();
    pump_cluster(&mut nodes, 8_000, &[]);
    assert_eq!(
        nodes[1].tablet(TabletId(50)).unwrap().role,
        RaftRole::Leader
    );
    assert_eq!(
        nodes[0].tablet(TabletId(50)).unwrap().role,
        RaftRole::Follower
    );

    nodes[1]
        .propose_conf_change(TabletId(50), ConfChangeOp::RemoveReplica(NodeId(1)), 9_000)
        .unwrap();
    pump_cluster(&mut nodes, 10_000, &[]);
    assert_eq!(nodes[1].tablet(TabletId(50)).unwrap().voters.len(), 3);
    assert!(
        !nodes[1]
            .tablet(TabletId(50))
            .unwrap()
            .voters
            .iter()
            .any(|r| r.node_id == NodeId(1))
    );
}

#[test]
fn peer_mesh_crc32c() {
    let mut frame = Vec::new();
    encode_peer_frame(PeerMsgType::RaftMsg, NodeId(1), b"raft-ping", &mut frame).unwrap();
    assert_eq!(frame.len(), PEER_FRAME_HEADER_SIZE + 9);
    let (hdr, payload, consumed) = decode_peer_frame(&frame).unwrap();
    assert_eq!(consumed, frame.len());
    assert_eq!(hdr.msg_type, PeerMsgType::RaftMsg);
    assert_eq!(hdr.from_node, NodeId(1));
    assert_eq!(payload, b"raft-ping");

    let mut corrupted = frame.clone();
    corrupted[PEER_FRAME_HEADER_SIZE] ^= 0xFF;
    assert!(decode_peer_frame(&corrupted).is_err());

    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let auth_ok = PreSharedKeyAuth::new(b"zenon-cluster-secret-v1".to_vec()).unwrap();
    let auth_bad = PreSharedKeyAuth::new(b"wrong-secret".to_vec()).unwrap();

    let mut mesh_a = LinuxPeerMesh::new(NodeId(1), loopback, auth_ok.clone(), 1).unwrap();
    let mut mesh_b = LinuxPeerMesh::new(NodeId(2), loopback, auth_ok, 2).unwrap();
    let mut mesh_rogue = LinuxPeerMesh::new(NodeId(9), loopback, auth_bad, 3).unwrap();

    mesh_a.register_peer(NodeId(2), mesh_b.local_addr());
    mesh_b.register_peer(NodeId(1), mesh_a.local_addr());
    mesh_rogue.register_peer(NodeId(2), mesh_b.local_addr());

    mesh_a.send_to(NodeId(2), &frame).unwrap();

    let big_payload = vec![0x5Au8; PAGE_SIZE * 2];
    let mut big_frame = Vec::new();
    encode_peer_frame(
        PeerMsgType::ColdPaxSnapshot,
        NodeId(1),
        &big_payload,
        &mut big_frame,
    )
    .unwrap();
    mesh_a.send_to(NodeId(2), &big_frame).unwrap();

    let mut rogue_frame = Vec::new();
    encode_peer_frame(PeerMsgType::RaftMsg, NodeId(9), b"evil", &mut rogue_frame).unwrap();
    mesh_rogue.send_to(NodeId(2), &rogue_frame).unwrap();

    let mut received = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while received.len() < 2 && Instant::now() < deadline {
        mesh_b.poll_incoming(&mut received).unwrap();
        if received.len() < 2 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    assert_eq!(received.len(), 2);
    assert_eq!(received[0].0, NodeId(1));
    assert_eq!(received[1].0, NodeId(1));

    let (h0, p0, _) = decode_peer_frame(&received[0].1).unwrap();
    assert_eq!(h0.msg_type, PeerMsgType::RaftMsg);
    assert_eq!(p0, b"raft-ping");

    let (h1, p1, _) = decode_peer_frame(&received[1].1).unwrap();
    assert_eq!(h1.msg_type, PeerMsgType::ColdPaxSnapshot);
    assert_eq!(p1, big_payload.as_slice());

    std::thread::sleep(Duration::from_millis(20));
    mesh_b.poll_incoming(&mut received).unwrap();
    assert_eq!(received.len(), 2);
}

#[test]
fn peer_mesh_mtls_revoke() {
    use std::sync::Arc;
    use zenon_core::bootstrap_probe;
    use zenon_tls::{ALPN_ZENON_PEER, ClientAuthMode, TlsEngine, TlsPemBundle, pki_gen};

    let enable_ktls = bootstrap_probe()
        .map(|p| p.kernel.ktls_available)
        .unwrap_or(false);
    let ca = pki_gen::generate_ca("zenon-mesh-ca").unwrap();
    let node1 = pki_gen::issue_leaf(
        &ca,
        1001,
        "node-1",
        &["node-1.zenon.internal", "localhost"],
        &["spiffe://zenon/node/1"],
        true,
    )
    .unwrap();
    let node2 = pki_gen::issue_leaf(
        &ca,
        1002,
        "node-2",
        &["node-2.zenon.internal", "localhost"],
        &["spiffe://zenon/node/2"],
        true,
    )
    .unwrap();
    let rogue99 = pki_gen::issue_leaf(
        &ca,
        1099,
        "node-99",
        &["node-99.zenon.internal", "localhost"],
        &["spiffe://zenon/node/99"],
        true,
    )
    .unwrap();

    let mk_engine = |leaf: &pki_gen::GeneratedLeaf| {
        Arc::new(
            TlsEngine::from_pem(
                &TlsPemBundle {
                    cert_pem: leaf.cert_pem.clone(),
                    key_pem: leaf.key_pem.clone(),
                    client_ca_pem: Some(ca.cert_pem.clone()),
                    peer_ca_pem: Some(ca.cert_pem.clone()),
                },
                ClientAuthMode::MtlsCertIdentity,
                vec![ALPN_ZENON_PEER.to_vec()],
                enable_ktls,
            )
            .unwrap(),
        )
    };

    let tls1 = mk_engine(&node1);
    let tls2 = mk_engine(&node2);
    let tls_rogue = mk_engine(&rogue99);

    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut mesh1 =
        LinuxPeerMesh::new_with_tls(NodeId(1), loopback, AllowAllAuth, 11, Some(tls1)).unwrap();
    let mut mesh2 = LinuxPeerMesh::new_with_tls(
        NodeId(2),
        loopback,
        AllowAllAuth,
        12,
        Some(Arc::clone(&tls2)),
    )
    .unwrap();
    let mut mesh_rogue =
        LinuxPeerMesh::new_with_tls(NodeId(1), loopback, AllowAllAuth, 13, Some(tls_rogue))
            .unwrap();

    mesh1.register_peer(NodeId(2), mesh2.local_addr());
    mesh2.register_peer(NodeId(1), mesh1.local_addr());
    mesh_rogue.register_peer(NodeId(2), mesh2.local_addr());

    let mut frame = Vec::new();
    encode_peer_frame(PeerMsgType::RaftMsg, NodeId(1), b"mtls-raft", &mut frame).unwrap();
    mesh1.send_to(NodeId(2), &frame).unwrap();

    let mut rogue_frame = Vec::new();
    encode_peer_frame(
        PeerMsgType::RaftMsg,
        NodeId(1),
        b"spoofed",
        &mut rogue_frame,
    )
    .unwrap();
    let _ = mesh_rogue.send_to(NodeId(2), &rogue_frame);

    let mut recv2 = Vec::new();
    let mut recv1 = Vec::new();
    let mut recv_r = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while recv2.is_empty() && Instant::now() < deadline {
        let _ = mesh1.poll_incoming(&mut recv1);
        let _ = mesh_rogue.poll_incoming(&mut recv_r);
        mesh2.poll_incoming(&mut recv2).unwrap();
        if recv2.is_empty() {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    assert_eq!(recv2.len(), 1);
    assert_eq!(recv2[0].0, NodeId(1));
    let (hdr, payload, _) = decode_peer_frame(&recv2[0].1).unwrap();
    assert_eq!(hdr.from_node, NodeId(1));
    assert_eq!(payload, b"mtls-raft");

    let mut bad_from = Vec::new();
    encode_peer_frame(PeerMsgType::RaftMsg, NodeId(3), b"bad-node", &mut bad_from).unwrap();
    let _ = mesh1.send_to(NodeId(2), &bad_from);
    for _ in 0..10 {
        let _ = mesh1.poll_incoming(&mut recv1);
        mesh2.poll_incoming(&mut recv2).unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(recv2.len(), 1);

    mesh1.register_peer(NodeId(2), mesh2.local_addr());
    let mut frame2 = Vec::new();
    encode_peer_frame(
        PeerMsgType::RaftMsg,
        NodeId(1),
        b"before-revoke",
        &mut frame2,
    )
    .unwrap();
    mesh1.send_to(NodeId(2), &frame2).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while recv2.len() < 2 && Instant::now() < deadline {
        let _ = mesh1.poll_incoming(&mut recv1);
        mesh2.poll_incoming(&mut recv2).unwrap();
        if recv2.len() < 2 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    assert_eq!(recv2.len(), 2);

    tls2.revoke_serial(node1.serial);
    let mut frame3 = Vec::new();
    encode_peer_frame(
        PeerMsgType::RaftMsg,
        NodeId(1),
        b"after-revoke",
        &mut frame3,
    )
    .unwrap();
    let _ = mesh1.send_to(NodeId(2), &frame3);
    for _ in 0..15 {
        let _ = mesh1.poll_incoming(&mut recv1);
        mesh2.poll_incoming(&mut recv2).unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(recv2.len(), 2);
}

#[test]
fn meta_raft_identity_op() {
    let cfg = RaftConfig::default();
    let reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::HotStandby),
        mk_replica(3, ReplicaRole::Voter),
    ];
    let mut nodes: Vec<MultiRaftCore> = (1..=3)
        .map(|id| {
            let mut c = MultiRaftCore::new(NodeId(id), cfg).unwrap();
            c.register_tablet(
                META_TABLET_ID,
                TopologyMode::Quorum,
                reps.clone(),
                Some(NodeId(1)),
                1_000,
            )
            .unwrap();
            c
        })
        .collect();

    let op1 = b"create-role:admin".to_vec();
    let op2 = b"create-user:alice".to_vec();
    MetaState::propose_command(&mut nodes[0], &MetaCommand::IdentityOp(op1.clone()), 2_000)
        .unwrap();
    MetaState::propose_command(&mut nodes[0], &MetaCommand::IdentityOp(op2.clone()), 2_100)
        .unwrap();

    pump_cluster(&mut nodes, 3_000, &[]);
    nodes[0].tick(3_000 + cfg.heartbeat_interval_ns);
    pump_cluster(&mut nodes, 3_000 + cfg.heartbeat_interval_ns + 100, &[]);

    for node in &mut nodes {
        let watch = TopologyWatch::new(TopologySnapshot::standalone(
            node.local_node,
            "127.0.0.1:5432".into(),
            "127.0.0.1:9432".into(),
        ));
        let mut meta = MetaState::new(node.local_node, TopologyMode::Quorum);
        let applied = meta.apply_committed_meta_raft(node, &watch).unwrap();
        assert_eq!(applied, 2);
        assert_eq!(meta.epoch, TopologyEpoch(2));
        assert_eq!(watch.epoch(), TopologyEpoch(2));
        assert_eq!(meta.drain_identity_ops(), vec![op1.clone(), op2.clone()]);
        assert!(meta.drain_identity_ops().is_empty());
    }
}

#[test]
fn prevote_livelock_prevented_when_surviving_peers_start_together() {
    let cfg = RaftConfig::default();
    let reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::Voter),
        mk_replica(3, ReplicaRole::Voter),
    ];
    let mut nodes: Vec<MultiRaftCore> = (1..=3)
        .map(|id| {
            let mut c = MultiRaftCore::new(NodeId(id), cfg).unwrap();
            c.register_tablet(
                TabletId(20),
                TopologyMode::Quorum,
                reps.clone(),
                Some(NodeId(1)),
                1_000,
            )
            .unwrap();
            c
        })
        .collect();

    // Node 1 leads briefly and sends a heartbeat so followers record leader contact.
    nodes[0].tick(1_000 + cfg.heartbeat_interval_ns);
    pump_cluster(&mut nodes, 1_000 + cfg.heartbeat_interval_ns + 100, &[]);

    // Isolate node 1 (simulating SIGKILL / power loss) and trigger election timeout on
    // both surviving followers within `< standby_election_timeout_ns` of each other.
    let t_dead = 1_000
        + cfg.heartbeat_interval_ns
        + cfg.election_timeout_ns
        + cfg.heartbeat_interval_ns
        + 10_000;
    nodes[1].tick(t_dead);
    nodes[2].tick(t_dead + 1_000_000);
    assert_eq!(
        nodes[1].tablet(TabletId(20)).unwrap().role,
        RaftRole::PreCandidate
    );
    assert_eq!(
        nodes[2].tablet(TabletId(20)).unwrap().role,
        RaftRole::PreCandidate
    );

    // Survivors must grant each other's PreVote and advance out of PreCandidate
    // (before the fix, both rejected each other forever as PreCandidates).
    pump_cluster(&mut nodes, t_dead + 2_000_000, &[NodeId(1)]);
    assert!(
        nodes[1..]
            .iter()
            .all(|n| n.tablet(TabletId(20)).unwrap().role != RaftRole::PreCandidate),
        "survivors remained stuck in PreCandidate livelock"
    );

    // If round 1 split-voted, the next jittered election tick elects a single leader.
    let mut leaders: Vec<NodeId> = nodes[1..]
        .iter()
        .filter(|n| n.tablet(TabletId(20)).unwrap().role == RaftRole::Leader)
        .map(|n| n.local_node)
        .collect();
    let mut now = t_dead + 2_000_000;
    for _ in 0..4 {
        if leaders.len() == 1 {
            break;
        }
        now += cfg.election_timeout_ns;
        nodes[1].tick(now);
        pump_cluster(&mut nodes, now + 100_000, &[NodeId(1)]);
        leaders = nodes[1..]
            .iter()
            .filter(|n| n.tablet(TabletId(20)).unwrap().role == RaftRole::Leader)
            .map(|n| n.local_node)
            .collect();
    }
    assert_eq!(
        leaders.len(),
        1,
        "expected exactly 1 surviving leader, got {leaders:?}"
    );
}

#[test]
fn peer_mesh_async_connect_does_not_block() {
    // Bind and immediately drop a listener to guarantee an unreachable/closed port.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = probe.local_addr().unwrap();
    drop(probe);

    let mut mesh =
        LinuxPeerMesh::new(NodeId(1), "127.0.0.1:0".parse().unwrap(), AllowAllAuth, 42).unwrap();
    mesh.register_peer(NodeId(2), dead_addr);

    let mut frame = Vec::new();
    encode_peer_frame(PeerMsgType::RaftMsg, NodeId(1), b"ping", &mut frame).unwrap();

    let start = Instant::now();
    let _ = mesh.send_to(NodeId(2), &frame);
    let _ = mesh.send_to(NodeId(2), &frame);
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "send_to blocked for {:?} on unreachable peer",
        start.elapsed()
    );
}

#[test]
fn rdma_imm_and_handshake_codec() {
    for slot in [0u8, 1, 7, 15] {
        for msg in [2u8, 5, 6, 7] {
            for flags in [0u8, RDMA_IMM_FLAG_CREDIT_RETURN] {
                for len in [0u32, 64, 4096, 262_144] {
                    let packed = pack_rdma_imm_asm(slot, msg, flags, len);
                    assert_eq!(unpack_rdma_imm_asm(packed), (slot, msg, flags, len));
                }
            }
        }
    }
    let hs = RdmaHandshake {
        rx_ring_addr: 0x0000_7f12_3456_0000,
        rx_rkey: 0xDEAD_BEEF,
        qpn: 0x0001_0203,
        psn: 0x00AB_CDEF,
        slot_bytes: RDMA_SLOT_BYTES as u32,
        gid: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 192, 168, 122, 10],
        lid: 7,
        slot_count: RDMA_RING_SLOTS as u16,
        mtu: 4,
        gid_index: 1,
        flags: 0,
    };
    let mut raw = [0u8; RDMA_HANDSHAKE_SIZE];
    hs.encode(&mut raw);
    assert_eq!(RdmaHandshake::decode(&raw).unwrap(), hs);
}

#[test]
fn live_sync_three_phase_pipelined_mesh() {
    let mut m1 =
        LinuxPeerMesh::new(NodeId(1), "127.0.0.1:0".parse().unwrap(), AllowAllAuth, 1).unwrap();
    let mut m2 =
        LinuxPeerMesh::new(NodeId(2), "127.0.0.1:0".parse().unwrap(), AllowAllAuth, 2).unwrap();
    let a1 = m1.local_addr();
    let a2 = m2.local_addr();
    m1.register_peer(NodeId(2), a2);
    m2.register_peer(NodeId(1), a1);

    let pax_data: Vec<u8> = (0..(600 * 1024)).map(|i| (i * 31 % 251) as u8).collect();
    let hot_data: Vec<u8> = (0..(120 * 1024)).map(|i| (i * 17 % 239) as u8).collect();
    let cfg = LiveSyncConfig {
        chunk_payload_bytes: 32 * 1024,
        window_slots: 8,
        cutover_max_lag_records: 4,
        skip_sw_crc_on_hw: false,
    };
    let mut sender = LiveSyncSender::new(
        LiveSyncDesc {
            sync_id: 77,
            ns_id: zenon_core::NamespaceId(3),
            tablet_id: TabletId(42),
            target_node: NodeId(2),
            base_lsn: Lsn(100),
        },
        pax_data.clone(),
        hot_data.clone(),
        cfg,
    )
    .unwrap();

    let recv_thread = std::thread::spawn(move || {
        let mut receiver =
            LiveSyncReceiver::new(77, zenon_core::NamespaceId(3), TabletId(42), NodeId(1), 8);
        let mut in2 = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            in2.clear();
            let _ = m2.poll_incoming(&mut in2);
            for (_, raw) in in2.drain(..) {
                if let Ok((hdr, payload, _)) = decode_peer_frame(&raw)
                    && hdr.msg_type == PeerMsgType::SyncChunk
                {
                    let _ = receiver.on_chunk(NodeId(2), payload, |to, f| m2.send_to(to, f));
                }
            }
            let _ = receiver.flush_pending_credit(NodeId(2), |to, f| m2.send_to(to, f));
            if receiver.is_complete_and_flushed() {
                break;
            }
            if let Some(done) = receiver.take_completed() {
                let flush_until = Instant::now() + Duration::from_millis(200);
                while !receiver.is_complete_and_flushed() && Instant::now() < flush_until {
                    let _ = receiver.flush_pending_credit(NodeId(2), |to, f| m2.send_to(to, f));
                    std::thread::sleep(Duration::from_millis(1));
                }
                return Some(done);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        receiver.take_completed()
    });

    let mut fed_deltas = false;
    let mut in1 = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !sender.is_done() && Instant::now() < deadline {
        let _ = sender.step_send(NodeId(1), |to, frame| m1.send_to(to, frame));
        if !fed_deltas && sender.stats().chunks_sent >= 4 {
            fed_deltas = true;
            for idx in 101u64..=110 {
                sender.feed_wal_delta(Lsn(idx), format!("delta-{idx}").into_bytes());
            }
        }
        in1.clear();
        let _ = m1.poll_incoming(&mut in1);
        for (_, raw) in in1.drain(..) {
            if let Ok((hdr, payload, _)) = decode_peer_frame(&raw)
                && hdr.msg_type == PeerMsgType::SyncCredit
                && let Ok(c) = decode_sync_credit(payload)
            {
                sender.on_credit(c).unwrap();
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    assert!(sender.is_done(), "live sync did not complete before deadline");
    let done = recv_thread
        .join()
        .unwrap()
        .expect("completed sync from receiver thread");
    assert_eq!(done.sync_id, 77);
    assert_eq!(done.ns_id, zenon_core::NamespaceId(3));
    assert_eq!(done.tablet_id, TabletId(42));
    assert_eq!(done.base_lsn, Lsn(100));
    assert_eq!(done.final_lsn, Lsn(110));
    assert_eq!(done.pax_bytes, pax_data);
    assert_eq!(done.hot_bytes, hot_data);
    assert_eq!(done.wal_deltas.len(), 10);
    assert_eq!(done.wal_deltas[0].lsn, Lsn(101));
    assert_eq!(done.wal_deltas[9].payload, b"delta-110");
}

#[test]
fn auto_heal_health_and_state_machine() {
    let cfg = RaftConfig::default();
    let tid = TabletId(50);
    let reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::Voter),
        mk_replica(3, ReplicaRole::Voter),
    ];
    let mut nodes: Vec<MultiRaftCore> = (1..=3)
        .map(|id| {
            let mut c = MultiRaftCore::new(NodeId(id), cfg).unwrap();
            c.register_tablet(tid, TopologyMode::Quorum, reps.clone(), Some(NodeId(1)), 1_000)
                .unwrap();
            c
        })
        .collect();
    let mut spare = MultiRaftCore::new(NodeId(4), cfg).unwrap();

    nodes[0].propose(tid, b"row1".to_vec(), 2_000).unwrap();
    pump_cluster(&mut nodes, 3_000, &[]);
    assert_eq!(nodes[0].tablet(tid).unwrap().commit_index, Lsn(1));

    let mut health = PeerHealthTable::new();
    for id in 2..=4 {
        health.register_peer(NodeId(id), 1_000);
        health.record_contact(NodeId(id), 2_000);
    }
    health.record_contact(NodeId(2), 5_000);
    health.record_contact(NodeId(4), 5_000);
    assert_eq!(health.scan_dead(6_000, 3_000), 1);
    assert!(!health.is_alive(NodeId(3)));
    assert!(health.is_seen_alive(NodeId(4)));

    let cluster_nodes: Vec<NodeInfo> = (1..=4)
        .map(|id| NodeInfo {
            id: NodeId(id),
            client_addr: format!("127.0.0.1:{}", 5430 + id),
            peer_addr: format!("127.0.0.1:{}", 7430 + id),
            domain: FailureDomain {
                region: "r1".into(),
                zone: format!("z{id}"),
                rack: String::new(),
            },
            alive: id != 3,
        })
        .collect();

    let mut driver = AutoHealDriver::new();
    let action = driver
        .plan_repair(NodeId(1), nodes[0].tablet(tid).unwrap(), 3, &health, &cluster_nodes)
        .expect("should plan repair");
    assert_eq!(
        action,
        AutoHealAction::StartLiveSync {
            tablet_id: tid,
            dead_node: NodeId(3),
            target_node: NodeId(4),
        }
    );

    driver.register_sync_job(1, tid, NodeId(3), NodeId(4), 6_000);
    let snap_lsn = nodes[0].tablet(tid).unwrap().commit_index;
    let snap_term = nodes[0].tablet(tid).unwrap().current_term;
    spare.register_synced_replica(
        SyncedReplicaSpec {
            tablet_id: tid,
            mode: TopologyMode::Quorum,
            replicas: reps.clone(),
            snapshot_index: snap_lsn,
            snapshot_term: snap_term,
            leader_id: NodeId(1),
        },
        6_500,
    );
    nodes.push(spare);

    let add_action = driver.on_sync_completed(1, snap_lsn).expect("add learner");
    let AutoHealAction::ProposeConfChange { op, synced_lsn, .. } = add_action else {
        panic!("expected ProposeConfChange");
    };
    let (_, idx) = nodes[0].propose_conf_change(tid, op, 7_000).unwrap();
    if let Some(lsn) = synced_lsn {
        nodes[0].set_peer_sync_progress(tid, NodeId(4), lsn);
    }
    driver.record_stage_index(tid, idx);
    pump_cluster(&mut nodes, 7_500, &[NodeId(3)]);

    let promote = driver
        .advance_job(nodes[0].tablet(tid).unwrap(), &health, 8_000)
        .expect("promote voter");
    let AutoHealAction::ProposeConfChange { op, .. } = promote else {
        panic!("expected PromoteVoter");
    };
    let (_, idx) = nodes[0].propose_conf_change(tid, op, 8_000).unwrap();
    driver.record_stage_index(tid, idx);
    pump_cluster(&mut nodes, 8_500, &[NodeId(3)]);

    let remove = driver
        .advance_job(nodes[0].tablet(tid).unwrap(), &health, 9_000)
        .expect("remove dead");
    let AutoHealAction::ProposeConfChange { op, .. } = remove else {
        panic!("expected RemoveReplica");
    };
    let (_, idx) = nodes[0].propose_conf_change(tid, op, 9_000).unwrap();
    driver.record_stage_index(tid, idx);
    pump_cluster(&mut nodes, 9_500, &[NodeId(3)]);

    let done = driver
        .advance_job(nodes[0].tablet(tid).unwrap(), &health, 10_000)
        .expect("completed");
    assert_eq!(
        done,
        AutoHealAction::Completed {
            tablet_id: tid,
            dead_node: NodeId(3),
            target_node: NodeId(4),
        }
    );
    assert_eq!(driver.completed_migrations(), 1);
    let voter_ids: Vec<u32> = nodes[0]
        .tablet(tid)
        .unwrap()
        .voters
        .iter()
        .map(|v| v.node_id.0)
        .collect();
    assert_eq!(voter_ids, vec![1, 2, 4]);
}

#[test]
fn propose_deferred_coalesces_append_entries() {
    let cfg = RaftConfig::default();
    let tid = TabletId(51);
    let reps = vec![
        mk_replica(1, ReplicaRole::Voter),
        mk_replica(2, ReplicaRole::Voter),
        mk_replica(3, ReplicaRole::Voter),
    ];
    let mut nodes: Vec<MultiRaftCore> = (1..=3)
        .map(|id| {
            let mut c = MultiRaftCore::new(NodeId(id), cfg).unwrap();
            c.register_tablet(tid, TopologyMode::Quorum, reps.clone(), Some(NodeId(1)), 1_000)
                .unwrap();
            c
        })
        .collect();

    for i in 1..=8u8 {
        nodes[0].propose_deferred(tid, vec![i], 2_000).unwrap();
    }
    assert!(nodes[0].drain_outbox().is_empty());

    nodes[0].flush_replication(tid, 2_000);
    let msgs = nodes[0].drain_outbox();
    assert_eq!(msgs.len(), 2);
    for m in &msgs {
        match &m.msg {
            RaftMessage::AppendEntries { entries, .. } => assert_eq!(entries.len(), 8),
            other => panic!("expected AppendEntries, got {other:?}"),
        }
    }
    for m in msgs {
        let target = nodes.iter_mut().find(|n| n.local_node == m.to).unwrap();
        target.step(2_100, NodeId(1), m.msg);
    }
    pump_cluster(&mut nodes, 2_200, &[]);
    assert_eq!(nodes[0].tablet(tid).unwrap().commit_index, Lsn(8));
    nodes[0].tick(2_200 + cfg.heartbeat_interval_ns);
    pump_cluster(&mut nodes, 2_300 + cfg.heartbeat_interval_ns, &[]);
    assert_eq!(nodes[1].tablet(tid).unwrap().commit_index, Lsn(8));
    assert_eq!(nodes[2].tablet(tid).unwrap().commit_index, Lsn(8));
}

#[test]
fn linux_peer_mesh_large_frame_delivery() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut a = LinuxPeerMesh::new(NodeId(1), bind, AllowAllAuth, 1).unwrap();
    let mut b = LinuxPeerMesh::new(NodeId(2), bind, AllowAllAuth, 2).unwrap();
    let addr_a = a.local_addr();
    let addr_b = b.local_addr();
    a.register_peer(NodeId(2), addr_b);
    b.register_peer(NodeId(1), addr_a);

    let mut frame = Vec::new();
    for size in [64usize, 4096, 8192, 65536, 262144, 1_048_576] {
        let payload = vec![0x5Au8; size];
        encode_peer_frame(PeerMsgType::RaftMsg, NodeId(1), &payload, &mut frame).unwrap();
        let mut sent = false;
        for _ in 0..50 {
            let mut dummy = Vec::new();
            let _ = b.poll_incoming(&mut dummy);
            match a.send_to(NodeId(2), &frame) {
                Ok(()) => {
                    sent = true;
                    break;
                }
                Err(zenon_core::ZenonError::Io(ref e))
                    if e.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => panic!("send_to failed for payload size={size}: {e:?}"),
            }
        }
        assert!(sent, "failed to send payload size={size}");

        let mut received = Vec::new();
        let mut dummy_a = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while received.is_empty() && std::time::Instant::now() < deadline {
            let _ = a.poll_incoming(&mut dummy_a);
            let _ = b.poll_incoming(&mut received);
            if received.is_empty() {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
        assert_eq!(received.len(), 1, "expected 1 frame for size={size}");
        let (from, raw) = &received[0];
        assert_eq!(*from, NodeId(1));
        let (hdr, dec_payload, _) = decode_peer_frame(raw).unwrap();
        assert_eq!(hdr.msg_type, PeerMsgType::RaftMsg);
        assert_eq!(dec_payload.len(), size);
        assert_eq!(dec_payload, payload.as_slice());
    }
}
