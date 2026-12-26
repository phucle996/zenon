use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use zenon_client::{ClientConfig, WireValue, ZenonConn, ZenonPool};
use zenon_core::{NamespaceId, TableId, encode_shard_tablet_id};
use zenon_server::{
    AuthMode, FailureDomain, NodeId, PeerSpec, RaftConfig, ReplicaRole, ServerConfig, TopologyMode,
    ZenonServer,
};

fn pick_free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "zenon_e2e_mr_{tag}_{}_{}",
        std::process::id(),
        zenon_core::CoreClock::now_ns()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut pred: F) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    false
}

fn start_3node_cluster(tag: &str, writer_cores: usize) -> (Vec<ZenonServer>, Vec<PathBuf>) {
    let mut client_addrs = Vec::new();
    let mut peer_addrs = Vec::new();
    for _ in 0..3 {
        client_addrs.push(SocketAddr::from(([127, 0, 0, 1], pick_free_port())));
        peer_addrs.push(SocketAddr::from(([127, 0, 0, 1], pick_free_port())));
    }
    let peers: Vec<PeerSpec> = (0..3)
        .map(|i| PeerSpec {
            node_id: NodeId((i + 1) as u32),
            peer_addr: peer_addrs[i],
            client_addr: client_addrs[i],
            role: ReplicaRole::Voter,
            domain: FailureDomain {
                region: "r1".into(),
                zone: format!("az-{}", i + 1),
                rack: format!("rack-{}", i + 1),
            },
        })
        .collect();

    let mut dirs = Vec::new();
    let mut servers = Vec::new();
    for i in 0..3 {
        let dir = temp_dir(&format!("{tag}_n{}", i + 1));
        let cfg = ServerConfig {
            listen_addr: client_addrs[i],
            data_dir: dir.clone(),
            cores: 2,
            writer_cores,
            default_ns_shards: 4,
            default_ns_replicas: 3,
            auth: AuthMode::Trust,
            topology_mode: TopologyMode::Quorum,
            node_id: NodeId((i + 1) as u32),
            peer_listen_addr: Some(peer_addrs[i]),
            peers: peers.clone(),
            raft_config: RaftConfig {
                heartbeat_interval_ns: 30_000_000,
                standby_election_timeout_ns: 120_000_000,
                election_timeout_ns: 220_000_000,
                lease_duration_ns: 90_000_000,
                max_clock_skew_ns: 5_000_000,
                quiescent_idle_ticks: 0,
                max_inflight_msgs: 64,
            },
            shadow_interval: Duration::from_secs(30),
            ..ServerConfig::default()
        };
        dirs.push(dir);
        servers.push(ZenonServer::start(cfg).unwrap());
    }
    assert!(wait_until(Duration::from_secs(8), || {
        servers.iter().any(|s| {
            let snap = s.topology_snapshot();
            snap.tablet(zenon_server::DATA_TABLET_ID)
                .and_then(|t| t.leader)
                .is_some()
        })
    }));
    (servers, dirs)
}

#[test]
fn multiraft_namespace_sharding_fetch_metadata_2pc_and_idempotent_failover() {
    let (mut servers, dirs) = start_3node_cluster("mr_full", 2);
    assert_eq!(servers[0].writer_core_count(), 2);

    let seed_list = servers
        .iter()
        .map(|s| s.listen_addr().to_string())
        .collect::<Vec<_>>()
        .join(",");

    let pool = ZenonPool::connect(ClientConfig {
        addr: seed_list.clone(),
        ns_name: "default".into(),
        user: "zenon".into(),
        producer_id: "prod-mr-test".into(),
        ..ClientConfig::default()
    })
    .unwrap();

    let meta = pool.fetch_metadata().unwrap();
    assert_eq!(meta.ns_id, 1);
    assert_eq!(meta.shards_count, 4);
    assert_eq!(meta.replicas, 3);
    assert_eq!(meta.nodes.len(), 3);
    assert_eq!(meta.shards.len(), 4);
    let distinct_leaders: std::collections::HashSet<u32> =
        meta.shards.iter().map(|s| s.leader_node).collect();
    assert_eq!(distinct_leaders.len(), 3);

    assert!(servers[0].coordinate_intra_node_2pc(
        9001,
        NamespaceId::DEFAULT,
        TableId(1),
        &[
            encode_shard_tablet_id(NamespaceId::DEFAULT, 0),
            encode_shard_tablet_id(NamespaceId::DEFAULT, 1),
        ],
    ));

    let sys_leader_addr = servers
        .iter()
        .find(|s| {
            s.topology_snapshot()
                .tablet(zenon_server::DATA_TABLET_ID)
                .and_then(|t| t.leader)
                == Some(s.topology_snapshot().local_node)
        })
        .map(|s| s.listen_addr().to_string())
        .unwrap_or_else(|| servers[0].listen_addr().to_string());
    let mut sys_conn = ZenonConn::connect(&ClientConfig {
        addr: sys_leader_addr,
        ns_name: "system".into(),
        user: "zenon".into(),
        producer_id: "sys-admin".into(),
        ..ClientConfig::default()
    })
    .unwrap();
    sys_conn
        .query("CREATE NAMESPACE shop REPLICAS 3 SHARDS 6")
        .unwrap();
    sys_conn
        .query("ALTER NAMESPACE shop SET REPLICAS 1")
        .unwrap();
    assert!(
        sys_conn
            .query("ALTER NAMESPACE shop SET REPLICAS 2")
            .is_err()
    );
    sys_conn
        .query("ALTER NAMESPACE shop SET REPLICAS 3")
        .unwrap();

    pool.query("CREATE TABLE orders (id BIGSERIAL PRIMARY KEY, amount INT)")
        .unwrap();
    pool.query("CREATE BOX order_events MODE QUEUE").unwrap();
    assert!(wait_until(Duration::from_secs(3), || {
        pool.fetch_metadata().is_ok_and(|meta2| {
            meta2
                .tables
                .iter()
                .any(|t| t.name == "orders" && t.part_key_is_single_i64)
                && meta2.boxes.iter().any(|b| b.name == "order_events")
        })
    }));

    let mut idemp_conn = ZenonConn::connect(&ClientConfig {
        addr: seed_list.clone(),
        ns_name: "default".into(),
        user: "zenon".into(),
        producer_id: "idemp-writer-1".into(),
        ..ClientConfig::default()
    })
    .unwrap();
    let r1 = idemp_conn
        .query_idempotent("INSERT INTO orders (amount) VALUES (100)", 42)
        .unwrap();
    assert_eq!(r1.rows_affected, 1);
    let r2 = idemp_conn
        .query_idempotent("INSERT INTO orders (amount) VALUES (100)", 42)
        .unwrap();
    assert_eq!(r2.rows_affected, 1);

    let cnt_res = pool.query("SELECT COUNT(*) FROM orders").unwrap();
    assert_eq!(cnt_res.rows[0][0], WireValue::Int64(1));

    let leader_idx = servers
        .iter()
        .position(|s| {
            s.topology_snapshot()
                .tablet(zenon_server::DATA_TABLET_ID)
                .and_then(|t| t.leader)
                == Some(s.topology_snapshot().local_node)
        })
        .unwrap();
    let dead = servers.remove(leader_idx);
    dead.shutdown();

    assert!(wait_until(Duration::from_secs(8), || {
        servers.iter().any(|s| {
            s.topology_snapshot()
                .tablet(zenon_server::DATA_TABLET_ID)
                .and_then(|t| t.leader)
                == Some(s.topology_snapshot().local_node)
        })
    }));

    let surviving_seeds = servers
        .iter()
        .map(|s| s.listen_addr().to_string())
        .collect::<Vec<_>>()
        .join(",");
    let mut after_failover_conn = ZenonConn::connect(&ClientConfig {
        addr: surviving_seeds,
        ns_name: "default".into(),
        user: "zenon".into(),
        producer_id: "idemp-writer-1".into(),
        ..ClientConfig::default()
    })
    .unwrap();
    let r3 = after_failover_conn
        .query_idempotent("INSERT INTO orders (amount) VALUES (100)", 42)
        .unwrap();
    assert_eq!(r3.rows_affected, 1);

    let cnt_after_retry = after_failover_conn
        .query("SELECT COUNT(*) FROM orders")
        .unwrap();
    assert_eq!(cnt_after_retry.rows[0][0], WireValue::Int64(1));

    let _ = pool.query_idempotent("INSERT INTO orders (amount) VALUES (200)");
    assert!(wait_until(Duration::from_secs(5), || {
        after_failover_conn
            .query("SELECT COUNT(*) FROM orders")
            .ok()
            .and_then(|q| q.rows.first().and_then(|r| r.first()).cloned())
            == Some(WireValue::Int64(2))
    }));

    let src_idx = servers
        .iter()
        .position(|s| {
            s.topology_snapshot()
                .tablet(zenon_server::DATA_TABLET_ID)
                .and_then(|t| t.leader)
                == Some(s.topology_snapshot().local_node)
        })
        .unwrap();
    let dst_idx = 1 - src_idx;
    let dst_node = servers[dst_idx].topology_snapshot().local_node;
    let pax_blob: Vec<u8> = (0..(512 * 1024)).map(|i| ((i * 19) % 251) as u8).collect();
    let hot_blob: Vec<u8> = (0..(64 * 1024)).map(|i| ((i * 13) % 239) as u8).collect();
    let sync_id = servers[src_idx]
        .start_live_sync(
            NamespaceId::DEFAULT,
            zenon_server::DATA_TABLET_ID,
            dst_node,
            zenon_core::Lsn(1),
            pax_blob.clone(),
            hot_blob.clone(),
        )
        .unwrap();
    let _ = after_failover_conn.query("INSERT INTO orders (amount) VALUES (300)");
    let mut synced = None;
    let sync_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < sync_deadline {
        let done = servers[dst_idx].drain_completed_live_syncs().unwrap();
        if let Some(item) = done.into_iter().find(|d| d.sync_id == sync_id) {
            synced = Some(item);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let synced = synced.expect("target node must complete live sync");
    assert_eq!(synced.pax_bytes, pax_blob);
    assert_eq!(synced.hot_bytes, hot_blob);

    for s in servers {
        s.shutdown();
    }
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}
