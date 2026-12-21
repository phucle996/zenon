mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use zenon_server::{
    AuthMode, FailureDomain, NodeId, PeerSpec, ReplicaRole, ServerConfig, TopologyMode, ZenonServer,
};

use common::{
    Znw1Client, fetch_metrics_json, fetch_topology, http_request, reserve_ports, test_wal_config,
    wait_for_rows, wait_until,
};

#[test]
fn e2e_3node_quorum_replication_and_leader_failover() {
    let base_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test_zenond_e2e/quorum_3node");
    let _ = std::fs::remove_dir_all(&base_dir);

    let ports = reserve_ports(9);
    let client_addrs: [SocketAddr; 3] = [
        format!("127.0.0.1:{}", ports[0]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[1]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[2]).parse().unwrap(),
    ];
    let peer_addrs: [SocketAddr; 3] = [
        format!("127.0.0.1:{}", ports[3]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[4]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[5]).parse().unwrap(),
    ];
    let admin_addrs: [SocketAddr; 3] = [
        format!("127.0.0.1:{}", ports[6]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[7]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[8]).parse().unwrap(),
    ];

    let roles = [
        ReplicaRole::Voter,
        ReplicaRole::HotStandby,
        ReplicaRole::Voter,
    ];
    let zones = ["az-a", "az-b", "az-c"];
    let peers: Vec<PeerSpec> = (0..3)
        .map(|i| PeerSpec {
            node_id: NodeId((i + 1) as u32),
            peer_addr: peer_addrs[i],
            client_addr: client_addrs[i],
            role: roles[i],
            domain: FailureDomain {
                region: "us-east-1".into(),
                zone: zones[i].into(),
                rack: format!("r{}", i + 1),
            },
        })
        .collect();

    let psk = b"zenon-cluster-psk-m23".to_vec();
    let mut servers: Vec<Option<ZenonServer>> = (0..3)
        .map(|i| {
            let cfg = ServerConfig {
                listen_addr: client_addrs[i],
                data_dir: base_dir.join(format!("node_{}", i + 1)),
                cores: 1,
                auth: AuthMode::Trust,
                admin_addr: Some(admin_addrs[i]),
                wal_config: test_wal_config(),
                max_slab_conns: 64,
                seal_threshold: 100_000,
                shadow_interval: Duration::from_secs(30),
                topology_mode: TopologyMode::Quorum,
                node_id: NodeId((i + 1) as u32),
                peer_listen_addr: Some(peer_addrs[i]),
                peers: peers.clone(),
                peer_psk: Some(psk.clone()),
                max_staleness_ms: 5000,
                ..ServerConfig::default()
            };
            Some(ZenonServer::start(cfg).unwrap())
        })
        .collect();

    let mut initial_leader_idx = 0usize;
    let mut initial_hot_standby_id = 0u64;
    let elected = wait_until(Duration::from_secs(5), || {
        let mut leader_idxs = Vec::new();
        let mut hs_id = None;
        for (i, addr) in admin_addrs.iter().enumerate() {
            let topo = fetch_topology(*addr);
            if topo["raft_role"] == "Leader" {
                leader_idxs.push(i);
                hs_id = topo["hot_standby"].as_u64();
            }
        }
        if leader_idxs.len() == 1
            && let Some(hs) = hs_id
            && hs != (leader_idxs[0] as u64 + 1)
        {
            initial_leader_idx = leader_idxs[0];
            initial_hot_standby_id = hs;
            return true;
        }
        false
    });
    assert!(
        elected,
        "cluster did not elect 1 leader + distinct hot_standby"
    );
    assert_eq!(initial_leader_idx, 1);

    let topo_leader = fetch_topology(admin_addrs[initial_leader_idx]);
    assert_eq!(topo_leader["mode"], "Quorum");
    assert_eq!(topo_leader["raft_role"], "Leader");
    assert_eq!(topo_leader["hot_standby"], initial_hot_standby_id);

    let mut leader_client = Znw1Client::connect_trust(client_addrs[initial_leader_idx]);
    let ddl = leader_client.query(
        "CREATE TABLE accounts (id BIGINT PRIMARY KEY, name TEXT NOT NULL, balance BIGINT NOT NULL)",
    );
    assert!(ddl.is_ok(), "{:?}", ddl.error_msg);

    let ins = leader_client
        .query("INSERT INTO accounts VALUES (1, 'alice', 100), (2, 'bob', 200), (3, 'carol', 300)");
    assert!(ins.is_ok(), "{:?}", ins.error_msg);
    assert_eq!(ins.tag, "INSERT 0 3");

    let upd = leader_client.query("UPDATE accounts SET balance = 250 WHERE id = 2");
    assert!(upd.is_ok(), "{:?}", upd.error_msg);
    assert_eq!(upd.tag, "UPDATE 1");
    leader_client.close();

    let expected_initial = vec![
        vec![Some("1".into()), Some("alice".into()), Some("100".into())],
        vec![Some("2".into()), Some("bob".into()), Some("250".into())],
        vec![Some("3".into()), Some("carol".into()), Some("300".into())],
    ];
    for &addr in &client_addrs {
        wait_for_rows(
            addr,
            "SELECT id, name, balance FROM accounts ORDER BY id",
            &expected_initial,
            Duration::from_secs(3),
        );
    }

    let follower_idx = (0..3).find(|&i| i != initial_leader_idx).unwrap();
    let mut follower_client = Znw1Client::connect_trust(client_addrs[follower_idx]);
    let fwd_ins = follower_client.query("INSERT INTO accounts VALUES (4, 'dave', 400)");
    assert!(fwd_ins.is_ok(), "{:?}", fwd_ins.error_msg);
    assert_eq!(fwd_ins.tag, "INSERT 0 1");
    let fwd_upd = follower_client.query("UPDATE accounts SET balance = 400 WHERE id = 4");
    assert!(fwd_upd.is_ok(), "{:?}", fwd_upd.error_msg);
    assert_eq!(fwd_upd.tag, "UPDATE 1");
    follower_client.close();

    let fwd_metrics = fetch_metrics_json(admin_addrs[follower_idx]);
    assert_eq!(fwd_metrics["worker_guard_pages"], true);
    assert!(
        fwd_metrics["pool_stats"]["misses"].as_u64().unwrap_or(0) >= 1,
        "{fwd_metrics}"
    );
    assert!(
        fwd_metrics["pool_stats"]["hits"].as_u64().unwrap_or(0) >= 1,
        "{fwd_metrics}"
    );

    let expected_after_fwd = vec![
        vec![Some("1".into()), Some("alice".into()), Some("100".into())],
        vec![Some("2".into()), Some("bob".into()), Some("250".into())],
        vec![Some("3".into()), Some("carol".into()), Some("300".into())],
        vec![Some("4".into()), Some("dave".into()), Some("400".into())],
    ];
    for &addr in &client_addrs {
        wait_for_rows(
            addr,
            "SELECT id, name, balance FROM accounts ORDER BY id",
            &expected_after_fwd,
            Duration::from_secs(3),
        );
    }

    let (xfer_status, xfer_body) =
        http_request(admin_addrs[initial_leader_idx], "POST", "/transfer-leader");
    assert_eq!(xfer_status, 200, "transfer-leader failed: {xfer_body}");

    let expected_after_xfer_leader = (initial_hot_standby_id - 1) as usize;
    let mut active_leader_idx = expected_after_xfer_leader;
    let mut active_hs_id = 0u64;
    let transferred = wait_until(Duration::from_secs(5), || {
        let topo = fetch_topology(admin_addrs[expected_after_xfer_leader]);
        if topo["raft_role"] == "Leader"
            && let Some(hs) = topo["hot_standby"].as_u64()
            && hs != (expected_after_xfer_leader as u64 + 1)
        {
            active_leader_idx = expected_after_xfer_leader;
            active_hs_id = hs;
            return true;
        }
        false
    });
    assert!(
        transferred,
        "leader transfer to hot_standby did not complete"
    );

    let drained_on_transfer = wait_until(Duration::from_secs(2), || {
        let m = fetch_metrics_json(admin_addrs[follower_idx]);
        m["pool_stats"]["evictions"].as_u64().unwrap_or(0) >= 1
            && m["pool_stats"]["idle_conns"].as_u64().unwrap_or(1) == 0
    });
    assert!(
        drained_on_transfer,
        "follower forward pool did not proactively drain stale leader connection on transfer"
    );

    let killed_idx = active_leader_idx;
    servers[killed_idx].take().unwrap().shutdown();

    let preferred_next_leader = (active_hs_id - 1) as usize;
    let mut failover_leader_idx = 0usize;
    let failed_over = wait_until(Duration::from_secs(5), || {
        let mut winners = Vec::new();
        for (i, srv) in servers.iter().enumerate() {
            if srv.is_none() {
                continue;
            }
            let topo = fetch_topology(admin_addrs[i]);
            if topo["raft_role"] == "Leader" {
                winners.push(i);
            }
        }
        if winners.len() == 1 {
            failover_leader_idx = winners[0];
            return true;
        }
        false
    });
    assert!(failed_over, "surviving quorum did not elect a new leader");
    assert_eq!(failover_leader_idx, preferred_next_leader);

    let mut new_leader_client = Znw1Client::connect_trust(client_addrs[failover_leader_idx]);
    let post_ins = new_leader_client.query("INSERT INTO accounts VALUES (5, 'eve', 500)");
    assert!(post_ins.is_ok(), "{:?}", post_ins.error_msg);
    assert_eq!(post_ins.tag, "INSERT 0 1");
    new_leader_client.close();

    let expected_final = vec![
        vec![Some("1".into()), Some("alice".into()), Some("100".into())],
        vec![Some("2".into()), Some("bob".into()), Some("250".into())],
        vec![Some("3".into()), Some("carol".into()), Some("300".into())],
        vec![Some("4".into()), Some("dave".into()), Some("400".into())],
        vec![Some("5".into()), Some("eve".into()), Some("500".into())],
    ];
    for (i, srv) in servers.iter().enumerate() {
        if srv.is_some() {
            wait_for_rows(
                client_addrs[i],
                "SELECT id, name, balance FROM accounts ORDER BY id",
                &expected_final,
                Duration::from_secs(3),
            );
        }
    }

    for srv in servers.into_iter().flatten() {
        srv.shutdown();
    }
    let _ = std::fs::remove_dir_all(&base_dir);
}

#[test]
fn e2e_local_async_primary_and_learner_replica() {
    let base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test_zenond_e2e/local_async_2node");
    let _ = std::fs::remove_dir_all(&base_dir);

    let ports = reserve_ports(6);
    let client_addrs: [SocketAddr; 2] = [
        format!("127.0.0.1:{}", ports[0]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[1]).parse().unwrap(),
    ];
    let peer_addrs: [SocketAddr; 2] = [
        format!("127.0.0.1:{}", ports[2]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[3]).parse().unwrap(),
    ];
    let admin_addrs: [SocketAddr; 2] = [
        format!("127.0.0.1:{}", ports[4]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[5]).parse().unwrap(),
    ];

    let peers = vec![
        PeerSpec {
            node_id: NodeId(1),
            peer_addr: peer_addrs[0],
            client_addr: client_addrs[0],
            role: ReplicaRole::Voter,
            domain: FailureDomain {
                region: "us-east-1".into(),
                zone: "az-a".into(),
                rack: "r1".into(),
            },
        },
        PeerSpec {
            node_id: NodeId(2),
            peer_addr: peer_addrs[1],
            client_addr: client_addrs[1],
            role: ReplicaRole::Learner,
            domain: FailureDomain {
                region: "eu-west-1".into(),
                zone: "az-a".into(),
                rack: "r1".into(),
            },
        },
    ];

    let psk = b"zenon-async-psk".to_vec();
    let primary = ZenonServer::start(ServerConfig {
        listen_addr: client_addrs[0],
        data_dir: base_dir.join("primary"),
        cores: 1,
        auth: AuthMode::Trust,
        admin_addr: Some(admin_addrs[0]),
        wal_config: test_wal_config(),
        max_slab_conns: 64,
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        topology_mode: TopologyMode::LocalAsync,
        node_id: NodeId(1),
        peer_listen_addr: Some(peer_addrs[0]),
        peers: peers.clone(),
        peer_psk: Some(psk.clone()),
        max_staleness_ms: 5000,
        ..ServerConfig::default()
    })
    .unwrap();

    let learner = ZenonServer::start(ServerConfig {
        listen_addr: client_addrs[1],
        data_dir: base_dir.join("learner"),
        cores: 1,
        auth: AuthMode::Trust,
        admin_addr: Some(admin_addrs[1]),
        wal_config: test_wal_config(),
        max_slab_conns: 64,
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        topology_mode: TopologyMode::LocalAsync,
        node_id: NodeId(2),
        peer_listen_addr: Some(peer_addrs[1]),
        peers,
        peer_psk: Some(psk),
        max_staleness_ms: 5000,
        ..ServerConfig::default()
    })
    .unwrap();

    let p_topo = fetch_topology(admin_addrs[0]);
    assert_eq!(p_topo["mode"], "LocalAsync");
    assert_eq!(p_topo["raft_role"], "Leader");

    let l_topo = fetch_topology(admin_addrs[1]);
    assert_eq!(l_topo["mode"], "LocalAsync");
    assert_eq!(l_topo["raft_role"], "Follower");

    let mut p_client = Znw1Client::connect_trust(client_addrs[0]);
    assert!(
        p_client
            .query("CREATE TABLE events (id BIGINT PRIMARY KEY, payload TEXT NOT NULL)")
            .is_ok()
    );
    assert!(
        p_client
            .query("INSERT INTO events VALUES (1, 'boot'), (2, 'ready')")
            .is_ok()
    );
    assert!(
        p_client
            .query("UPDATE events SET payload = 'running' WHERE id = 2")
            .is_ok()
    );
    p_client.close();

    let expected_1 = vec![
        vec![Some("1".into()), Some("boot".into())],
        vec![Some("2".into()), Some("running".into())],
    ];
    wait_for_rows(
        client_addrs[1],
        "SELECT id, payload FROM events ORDER BY id",
        &expected_1,
        Duration::from_secs(3),
    );

    let mut l_client = Znw1Client::connect_trust(client_addrs[1]);
    let fwd = l_client.query("INSERT INTO events VALUES (3, 'from_learner')");
    assert!(fwd.is_ok(), "{:?}", fwd.error_msg);
    l_client.close();

    let expected_2 = vec![
        vec![Some("1".into()), Some("boot".into())],
        vec![Some("2".into()), Some("running".into())],
        vec![Some("3".into()), Some("from_learner".into())],
    ];
    wait_for_rows(
        client_addrs[1],
        "SELECT id, payload FROM events ORDER BY id",
        &expected_2,
        Duration::from_secs(3),
    );

    learner.shutdown();
    primary.shutdown();
    let _ = std::fs::remove_dir_all(&base_dir);
}
