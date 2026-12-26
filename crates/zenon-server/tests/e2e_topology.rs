mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use zenon_server::{
    AuthMode, FailureDomain, NodeId, PeerSpec, ReplicaRole, ServerConfig, TopologyMode, ZenonServer,
};
use zenon_transport::native::WireValue;

use common::{
    Znw1Client, fetch_metrics_json, fetch_topology, http_request, reserve_ports, test_wal_config,
    wait_for_rows, wait_until,
};

#[test]
fn cluster_quorum_failover() {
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
fn local_async_learner() {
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

#[test]
fn quorum_bigserial_consistent_after_rollback_and_failover() {
    let base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test_zenond_e2e/quorum_bigserial");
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
    let peers: Vec<PeerSpec> = (0..3)
        .map(|i| PeerSpec {
            node_id: NodeId((i + 1) as u32),
            peer_addr: peer_addrs[i],
            client_addr: client_addrs[i],
            role: roles[i],
            domain: FailureDomain::default(),
        })
        .collect();

    let psk = b"zenon-cluster-bigserial-test".to_vec();
    let mut servers: Vec<Option<ZenonServer>> = (0..3)
        .map(|i| {
            Some(
                ZenonServer::start(ServerConfig {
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
                })
                .unwrap(),
            )
        })
        .collect();

    let mut leader_idx = 0usize;
    assert!(wait_until(Duration::from_secs(5), || {
        for (i, addr) in admin_addrs.iter().enumerate() {
            if fetch_topology(*addr)["raft_role"] == "Leader" {
                leader_idx = i;
                return true;
            }
        }
        false
    }));

    let mut c = Znw1Client::connect_trust(client_addrs[leader_idx]);
    assert!(
        c.query("CREATE TABLE k8s_events (rev BIGSERIAL PRIMARY KEY, k TEXT NOT NULL)")
            .is_ok()
    );
    assert!(
        c.query("CREATE TABLE k8s_kv (k TEXT PRIMARY KEY, mod_rev BIGINT NOT NULL)")
            .is_ok()
    );

    // Commit rev=1
    let tx1 = c.begin_tx().unwrap();
    let r1 = c.query_tx(tx1, "INSERT INTO k8s_events (k) VALUES ('a') RETURNING rev");
    assert_eq!(r1.rows[0][0], WireValue::Int64(1));
    assert!(
        c.query_tx(tx1, "INSERT INTO k8s_kv (k, mod_rev) VALUES ('a', 1)")
            .is_ok()
    );
    c.commit_tx(tx1).unwrap();

    // Roll back a tx that consumes rev=2 on the leader only.
    let tx_rb = c.begin_tx().unwrap();
    let r_rb = c.query_tx(
        tx_rb,
        "INSERT INTO k8s_events (k) VALUES ('aborted') RETURNING rev",
    );
    assert_eq!(r_rb.rows[0][0], WireValue::Int64(2));
    c.rollback_tx(tx_rb).unwrap();

    // Commit rev=3: followers MUST also persist rev=3 (not 2!).
    let tx2 = c.begin_tx().unwrap();
    let r2 = c.query_tx(tx2, "INSERT INTO k8s_events (k) VALUES ('b') RETURNING rev");
    assert_eq!(r2.rows[0][0], WireValue::Int64(3));
    assert!(
        c.query_tx(tx2, "UPDATE k8s_kv SET mod_rev = 3 WHERE k = 'a'")
            .is_ok()
    );
    c.commit_tx(tx2).unwrap();

    // Roll back rev=4, then verify AUTOCOMMIT INSERT gets rev=5 on leader AND all followers.
    let tx_rb2 = c.begin_tx().unwrap();
    let r_rb2 = c.query_tx(
        tx_rb2,
        "INSERT INTO k8s_events (k) VALUES ('aborted2') RETURNING rev",
    );
    assert_eq!(r_rb2.rows[0][0], WireValue::Int64(4));
    c.rollback_tx(tx_rb2).unwrap();

    let r_auto = c.query("INSERT INTO k8s_events (k) VALUES ('auto_b') RETURNING rev");
    assert_eq!(r_auto.rows[0][0], WireValue::Int64(5));

    // Non-deterministic auto-IDs (SNOWFLAKE, UUID7, ULID) MUST match bit-for-bit on all nodes.
    assert!(
        c.query(
            "CREATE TABLE auto_ids (id BIGSERIAL PRIMARY KEY, sf SNOWFLAKE, u7 UUID7, ul ULID, tag TEXT NOT NULL)"
        )
        .is_ok()
    );
    assert!(
        c.query("INSERT INTO auto_ids (tag) VALUES ('row1'), ('row2')")
            .is_ok()
    );
    let leader_auto = c.query("SELECT id, sf, u7, ul, tag FROM auto_ids ORDER BY id ASC");
    assert_eq!(leader_auto.rows.len(), 2);
    c.close();

    let expected_events = vec![
        vec![Some("1".into()), Some("a".into())],
        vec![Some("3".into()), Some("b".into())],
        vec![Some("5".into()), Some("auto_b".into())],
    ];
    for &addr in &client_addrs {
        wait_for_rows(
            addr,
            "SELECT rev, k FROM k8s_events ORDER BY rev ASC",
            &expected_events,
            Duration::from_secs(3),
        );
        assert!(
            wait_until(Duration::from_secs(3), || {
                let mut fc = Znw1Client::connect_trust(addr);
                let f_auto = fc.query("SELECT id, sf, u7, ul, tag FROM auto_ids ORDER BY id ASC");
                fc.close();
                f_auto.is_ok() && f_auto.rows == leader_auto.rows
            }),
            "auto-IDs (SNOWFLAKE/UUID7/ULID) must match bit-for-bit on replica {addr}"
        );
    }

    // Stop leader; surviving new leader MUST allocate rev >= 6 (never regress!).
    servers[leader_idx].take().unwrap().shutdown();
    let mut new_leader_idx = 0usize;
    assert!(wait_until(Duration::from_secs(5), || {
        for (i, addr) in admin_addrs.iter().enumerate() {
            if i != leader_idx && fetch_topology(*addr)["raft_role"] == "Leader" {
                new_leader_idx = i;
                return true;
            }
        }
        false
    }));

    let mut nc = Znw1Client::connect_trust(client_addrs[new_leader_idx]);
    let tx3 = nc.begin_tx().unwrap();
    let r3 = nc.query_tx(tx3, "INSERT INTO k8s_events (k) VALUES ('c') RETURNING rev");
    assert!(r3.is_ok(), "{:?}", r3.error_msg);
    let WireValue::Int64(rev3) = r3.rows[0][0] else {
        panic!("expected Int64 rev, got {:?}", r3.rows[0][0]);
    };
    assert!(
        rev3 >= 6,
        "expected monotonic BIGSERIAL rev >= 6 after rollback & failover, got {rev3}"
    );
    nc.commit_tx(tx3).unwrap();
    nc.close();

    for srv in servers.into_iter().flatten() {
        srv.shutdown();
    }
    let _ = std::fs::remove_dir_all(&base_dir);
}

#[test]
fn auto_heal_failover_migration() {
    let base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test_zenond_e2e/auto_heal_4node");
    let _ = std::fs::remove_dir_all(&base_dir);

    let ports = reserve_ports(12);
    let client_addrs: [SocketAddr; 4] = [
        format!("127.0.0.1:{}", ports[0]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[1]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[2]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[3]).parse().unwrap(),
    ];
    let peer_addrs: [SocketAddr; 4] = [
        format!("127.0.0.1:{}", ports[4]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[5]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[6]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[7]).parse().unwrap(),
    ];
    let admin_addrs: [SocketAddr; 4] = [
        format!("127.0.0.1:{}", ports[8]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[9]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[10]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[11]).parse().unwrap(),
    ];

    let roles = [
        ReplicaRole::Voter,
        ReplicaRole::Voter,
        ReplicaRole::Voter,
        ReplicaRole::Spare,
    ];
    let zones = ["az-a", "az-b", "az-c", "az-d"];
    let peers: Vec<PeerSpec> = (0..4)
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

    let mut servers: Vec<Option<ZenonServer>> = (0..4)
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
                max_staleness_ms: 5000,
                dead_node_timeout_ms: 800,
                ..ServerConfig::default()
            };
            Some(ZenonServer::start(cfg).unwrap())
        })
        .collect();

    let mut leader_idx = 0usize;
    assert!(
        wait_until(Duration::from_secs(5), || {
            for (i, addr) in admin_addrs.iter().enumerate().take(3) {
                if fetch_topology(*addr)["raft_role"] == "Leader" {
                    leader_idx = i;
                    return true;
                }
            }
            false
        }),
        "3-voter quorum did not elect a leader"
    );

    let mut lc = Znw1Client::connect_trust(client_addrs[leader_idx]);
    assert!(
        lc.query("CREATE TABLE orders (id BIGINT PRIMARY KEY, tag TEXT NOT NULL)")
            .is_ok()
    );
    for i in 1..=25 {
        let r = lc.query(&format!("INSERT INTO orders VALUES ({i}, 'pre-{i}')"));
        assert!(r.is_ok(), "pre-kill insert {i} failed: {:?}", r.error_msg);
    }

    let dead_idx = (0..3).find(|&i| i != leader_idx).unwrap();
    servers[dead_idx].take().unwrap().shutdown();

    for i in 26..=40 {
        let r = lc.query(&format!("INSERT INTO orders VALUES ({i}, 'during-{i}')"));
        assert!(
            r.is_ok(),
            "concurrent insert {i} during outage failed: {:?}",
            r.error_msg
        );
    }

    let healed = wait_until(Duration::from_secs(10), || {
        let m = fetch_metrics_json(admin_addrs[leader_idx]);
        m["auto_heal_migrations"].as_u64().unwrap_or(0) >= 1
            && m["live_voters"].as_u64().unwrap_or(0) == 3
    });
    assert!(
        healed,
        "auto-heal did not complete migration to spare node 4; metrics={}",
        fetch_metrics_json(admin_addrs[leader_idx])
    );

    for i in 41..=45 {
        let r = lc.query(&format!("INSERT INTO orders VALUES ({i}, 'post-{i}')"));
        assert!(r.is_ok(), "post-heal insert {i} failed: {:?}", r.error_msg);
    }
    lc.close();

    wait_for_rows(
        client_addrs[3],
        "SELECT COUNT(*) FROM orders",
        &[vec![Some("45".into())]],
        Duration::from_secs(5),
    );
    let topo_n4 = fetch_topology(admin_addrs[3]);
    assert_eq!(topo_n4["raft_role"], "Follower");

    for srv in servers.into_iter().flatten() {
        srv.shutdown();
    }
    let _ = std::fs::remove_dir_all(&base_dir);
}
