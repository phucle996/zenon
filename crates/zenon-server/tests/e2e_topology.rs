use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value as JsonValue;
use zenon_core::SECTOR_SIZE;
use zenon_server::{
    AuthMode, FailureDomain, NodeId, PeerSpec, ReplicaRole, ServerConfig, TopologyMode, ZenonServer,
};
use zenon_wal::WalConfig;
use zenon_wire::{PROTOCOL_V3_0, SSL_REQUEST_CODE, TenantLimits};

struct PgReply {
    rows: Vec<Vec<Option<Vec<u8>>>>,
    tags: Vec<String>,
    error_sqlstate: Option<String>,
    error_msg: Option<String>,
}

impl PgReply {
    fn text_rows(&self) -> Vec<Vec<Option<String>>> {
        self.rows
            .iter()
            .map(|r| {
                r.iter()
                    .map(|c| c.as_ref().map(|b| String::from_utf8_lossy(b).into_owned()))
                    .collect()
            })
            .collect()
    }
}

struct PgClient {
    stream: TcpStream,
}

impl PgClient {
    fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        let _ = stream.set_nodelay(true);
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut client = Self { stream };

        let mut ssl = Vec::with_capacity(8);
        ssl.extend_from_slice(&8i32.to_be_bytes());
        ssl.extend_from_slice(&SSL_REQUEST_CODE.to_be_bytes());
        client.stream.write_all(&ssl).unwrap();
        let mut byte = [0u8; 1];
        client.stream.read_exact(&mut byte).unwrap();
        assert_eq!(byte[0], b'N');

        let mut body = Vec::new();
        body.extend_from_slice(&PROTOCOL_V3_0.to_be_bytes());
        body.extend_from_slice(b"user\0zenon\0database\0zenon\0\0");
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&((4 + body.len()) as i32).to_be_bytes());
        frame.extend_from_slice(&body);
        client.stream.write_all(&frame).unwrap();

        loop {
            let (tag, payload) = client.read_msg();
            if tag == b'E' {
                panic!("startup error: {}", extract_err_field(&payload, b'M'));
            }
            if tag == b'Z' {
                break;
            }
        }
        client
    }

    fn read_msg(&mut self) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 5];
        self.stream.read_exact(&mut hdr).unwrap();
        let tag = hdr[0];
        let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len - 4];
        if !body.is_empty() {
            self.stream.read_exact(&mut body).unwrap();
        }
        (tag, body)
    }

    fn query(&mut self, sql: &str) -> PgReply {
        let mut out = Vec::with_capacity(6 + sql.len());
        out.push(b'Q');
        out.extend_from_slice(&((5 + sql.len()) as i32).to_be_bytes());
        out.extend_from_slice(sql.as_bytes());
        out.push(0);
        self.stream.write_all(&out).unwrap();

        let mut reply = PgReply {
            rows: Vec::new(),
            tags: Vec::new(),
            error_sqlstate: None,
            error_msg: None,
        };
        loop {
            let (tag, body) = self.read_msg();
            match tag {
                b'D' => {
                    let count = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut pos = 2;
                    let mut cols = Vec::with_capacity(count);
                    for _ in 0..count {
                        let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                        pos += 4;
                        if len < 0 {
                            cols.push(None);
                        } else {
                            let end = pos + len as usize;
                            cols.push(Some(body[pos..end].to_vec()));
                            pos = end;
                        }
                    }
                    reply.rows.push(cols);
                }
                b'C' => {
                    let s = std::str::from_utf8(body.strip_suffix(&[0]).unwrap_or(&body))
                        .unwrap()
                        .to_owned();
                    reply.tags.push(s);
                }
                b'E' => {
                    reply.error_sqlstate = Some(extract_err_field(&body, b'C'));
                    reply.error_msg = Some(extract_err_field(&body, b'M'));
                }
                b'Z' => return reply,
                _ => {}
            }
        }
    }

    fn terminate(mut self) {
        let _ = self.stream.write_all(&[b'X', 0, 0, 0, 4]);
    }
}

fn extract_err_field(body: &[u8], code: u8) -> String {
    let mut pos = 0;
    while pos < body.len() && body[pos] != 0 {
        let ftype = body[pos];
        pos += 1;
        let start = pos;
        while pos < body.len() && body[pos] != 0 {
            pos += 1;
        }
        if ftype == code {
            return String::from_utf8_lossy(&body[start..pos]).into_owned();
        }
        pos += 1;
    }
    String::new()
}

fn http_request(addr: SocketAddr, method: &str, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, body.to_owned())
}

fn fetch_topology(admin_addr: SocketAddr) -> JsonValue {
    let (status, body) = http_request(admin_addr, "GET", "/topology");
    assert_eq!(status, 200, "GET /topology failed: {body}");
    serde_json::from_str(&body).unwrap()
}

fn fetch_metrics(admin_addr: SocketAddr) -> JsonValue {
    let (status, body) = http_request(admin_addr, "GET", "/metrics");
    assert_eq!(status, 200, "GET /metrics failed: {body}");
    serde_json::from_str(&body).unwrap()
}

fn reserve_ports(count: usize) -> Vec<u16> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    listeners
        .iter()
        .map(|l| l.local_addr().unwrap().port())
        .collect()
}

fn test_wal_config() -> WalConfig {
    WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 32,
        batch_buf_size: SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    }
}

fn wait_until<F>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    pred()
}

fn wait_for_rows(addr: SocketAddr, sql: &str, expected: &[Vec<Option<String>>], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    let mut last = Vec::new();
    while Instant::now() < deadline {
        let mut client = PgClient::connect(addr);
        let reply = client.query(sql);
        client.terminate();
        if reply.error_sqlstate.is_none() {
            let rows = reply.text_rows();
            if rows == expected {
                return;
            }
            last = rows;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("rows did not converge on {addr}: got {last:?}, expected {expected:?}");
}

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
                tenant_limits: TenantLimits::default(),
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

    let mut leader_client = PgClient::connect(client_addrs[initial_leader_idx]);
    let ddl = leader_client.query(
        "CREATE TABLE accounts (id BIGINT PRIMARY KEY, name TEXT NOT NULL, balance BIGINT NOT NULL)",
    );
    assert!(ddl.error_sqlstate.is_none(), "{:?}", ddl.error_msg);

    let ins = leader_client
        .query("INSERT INTO accounts VALUES (1, 'alice', 100), (2, 'bob', 200), (3, 'carol', 300)");
    assert!(ins.error_sqlstate.is_none(), "{:?}", ins.error_msg);
    assert_eq!(ins.tags, vec!["INSERT 0 3"]);

    let upd = leader_client.query("UPDATE accounts SET balance = 250 WHERE id = 2");
    assert!(upd.error_sqlstate.is_none(), "{:?}", upd.error_msg);
    assert_eq!(upd.tags, vec!["UPDATE 1"]);
    leader_client.terminate();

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
    let mut follower_client = PgClient::connect(client_addrs[follower_idx]);
    let fwd_ins = follower_client.query("INSERT INTO accounts VALUES (4, 'dave', 400)");
    assert!(fwd_ins.error_sqlstate.is_none(), "{:?}", fwd_ins.error_msg);
    assert_eq!(fwd_ins.tags, vec!["INSERT 0 1"]);
    let fwd_upd = follower_client.query("UPDATE accounts SET balance = 400 WHERE id = 4");
    assert!(fwd_upd.error_sqlstate.is_none(), "{:?}", fwd_upd.error_msg);
    assert_eq!(fwd_upd.tags, vec!["UPDATE 1"]);
    follower_client.terminate();

    let fwd_metrics = fetch_metrics(admin_addrs[follower_idx]);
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
        let m = fetch_metrics(admin_addrs[follower_idx]);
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

    let mut new_leader_client = PgClient::connect(client_addrs[failover_leader_idx]);
    let post_ins = new_leader_client.query("INSERT INTO accounts VALUES (5, 'eve', 500)");
    assert!(
        post_ins.error_sqlstate.is_none(),
        "{:?}",
        post_ins.error_msg
    );
    assert_eq!(post_ins.tags, vec!["INSERT 0 1"]);
    new_leader_client.terminate();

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
        tenant_limits: TenantLimits::default(),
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
        tenant_limits: TenantLimits::default(),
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

    let mut p_client = PgClient::connect(client_addrs[0]);
    assert!(
        p_client
            .query("CREATE TABLE events (id BIGINT PRIMARY KEY, payload TEXT NOT NULL)")
            .error_sqlstate
            .is_none()
    );
    assert!(
        p_client
            .query("INSERT INTO events VALUES (1, 'boot'), (2, 'ready')")
            .error_sqlstate
            .is_none()
    );
    assert!(
        p_client
            .query("UPDATE events SET payload = 'running' WHERE id = 2")
            .error_sqlstate
            .is_none()
    );
    p_client.terminate();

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

    let mut l_client = PgClient::connect(client_addrs[1]);
    let fwd = l_client.query("INSERT INTO events VALUES (3, 'from_learner')");
    assert!(fwd.error_sqlstate.is_none(), "{:?}", fwd.error_msg);
    l_client.terminate();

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
