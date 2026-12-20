use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value as JsonValue;
use zenon_core::SECTOR_SIZE;
use zenon_server::{
    AuthMode, FailureDomain, NodeId, PeerSpec, ReplicaRole, ServerConfig, TopologyMode, ZenonServer,
};
use zenon_transport::{
    ChunkTransport, L4ReqOp, SockChunkLink, encode_l4_auth_payload, encode_l4_req,
};
use zenon_wal::WalConfig;
use zenon_wire::{PROTOCOL_V3_0, SSL_REQUEST_CODE, ScramClient, TenantLimits};

struct PgReply {
    columns: Vec<String>,
    rows: Vec<Vec<Option<String>>>,
    tags: Vec<String>,
    error_severity: Option<String>,
    error_sqlstate: Option<String>,
    error_msg: Option<String>,
    closed: bool,
}

struct PgScramClient {
    stream: TcpStream,
}

impl PgScramClient {
    fn connect(
        addr: SocketAddr,
        user: &str,
        password: &str,
    ) -> std::result::Result<Self, (String, String)> {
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
        body.extend_from_slice(b"user\0");
        body.extend_from_slice(user.as_bytes());
        body.push(0);
        body.extend_from_slice(b"database\0zenon\0\0");
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&((4 + body.len()) as i32).to_be_bytes());
        frame.extend_from_slice(&body);
        client.stream.write_all(&frame).unwrap();

        let mut scram: Option<ScramClient> = None;

        loop {
            let Some((tag, payload)) = client.try_read_msg() else {
                return Err(("08006".into(), "connection closed during auth".into()));
            };
            match tag {
                b'R' => {
                    let code = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                    match code {
                        0 => {}
                        10 => {
                            let (c, init_payload) = ScramClient::start(password).unwrap();
                            scram = Some(c);
                            client.write_msg(b'p', &init_payload);
                        }
                        11 => {
                            let srv_first = std::str::from_utf8(&payload[4..]).unwrap();
                            let final_payload = scram
                                .as_mut()
                                .unwrap()
                                .handle_server_first(srv_first)
                                .unwrap();
                            client.write_msg(b'p', &final_payload);
                        }
                        12 => {
                            let srv_final = std::str::from_utf8(&payload[4..]).unwrap();
                            scram
                                .as_ref()
                                .unwrap()
                                .verify_server_final(srv_final)
                                .unwrap();
                        }
                        other => panic!("unexpected auth code {other}"),
                    }
                }
                b'E' => {
                    let code = extract_err_field(&payload, b'C');
                    let msg = extract_err_field(&payload, b'M');
                    return Err((code, msg));
                }
                b'Z' => return Ok(client),
                _ => {}
            }
        }
    }

    fn write_msg(&mut self, tag: u8, payload: &[u8]) {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(tag);
        out.extend_from_slice(&((4 + payload.len()) as i32).to_be_bytes());
        out.extend_from_slice(payload);
        self.stream.write_all(&out).unwrap();
    }

    fn try_read_msg(&mut self) -> Option<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 5];
        if self.stream.read_exact(&mut hdr).is_err() {
            return None;
        }
        let tag = hdr[0];
        let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len - 4];
        if !body.is_empty() && self.stream.read_exact(&mut body).is_err() {
            return None;
        }
        Some((tag, body))
    }

    fn query(&mut self, sql: &str) -> PgReply {
        let mut payload = Vec::with_capacity(sql.len() + 1);
        payload.extend_from_slice(sql.as_bytes());
        payload.push(0);
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(b'Q');
        out.extend_from_slice(&((4 + payload.len()) as i32).to_be_bytes());
        out.extend_from_slice(&payload);
        if self.stream.write_all(&out).is_err() {
            return PgReply {
                columns: Vec::new(),
                rows: Vec::new(),
                tags: Vec::new(),
                error_severity: None,
                error_sqlstate: None,
                error_msg: None,
                closed: true,
            };
        }

        let mut reply = PgReply {
            columns: Vec::new(),
            rows: Vec::new(),
            tags: Vec::new(),
            error_severity: None,
            error_sqlstate: None,
            error_msg: None,
            closed: false,
        };
        loop {
            let Some((tag, body)) = self.try_read_msg() else {
                reply.closed = true;
                return reply;
            };
            match tag {
                b'T' => {
                    let count = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut pos = 2usize;
                    for _ in 0..count {
                        let start = pos;
                        while pos < body.len() && body[pos] != 0 {
                            pos += 1;
                        }
                        reply
                            .columns
                            .push(String::from_utf8_lossy(&body[start..pos]).into_owned());
                        pos += 1 + 18;
                    }
                }
                b'D' => {
                    let count = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut pos = 2usize;
                    let mut cols = Vec::with_capacity(count);
                    for _ in 0..count {
                        let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                        pos += 4;
                        if len < 0 {
                            cols.push(None);
                        } else {
                            let end = pos + len as usize;
                            cols.push(Some(String::from_utf8_lossy(&body[pos..end]).into_owned()));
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
                    reply.error_severity = Some(extract_err_field(&body, b'S'));
                    reply.error_sqlstate = Some(extract_err_field(&body, b'C'));
                    reply.error_msg = Some(extract_err_field(&body, b'M'));
                    if reply.error_severity.as_deref() == Some("FATAL") {
                        reply.closed = true;
                        return reply;
                    }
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

fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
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

fn temp_data_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("zenon_id_{tag}_{}_{}", std::process::id(), nanos));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_wal_config() -> WalConfig {
    WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 32,
        batch_buf_size: SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    }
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

fn l4_roundtrip(
    link: &mut SockChunkLink,
    req_id: u32,
    op: L4ReqOp,
    payload: &[u8],
) -> (zenon_worker::ChunkHeader, Vec<u8>) {
    let mut req_buf = vec![0u8; zenon_worker::CHUNK_SLOT_BYTES];
    let n = encode_l4_req(req_id, 0, 1, op, payload, &mut req_buf).unwrap();
    link.send_l4_req(&req_buf[..n]).unwrap();

    let mut resp_slot = vec![0u8; zenon_worker::CHUNK_SLOT_BYTES];
    let (hdr, frame_len) = link.recv_chunk_frame(&mut resp_slot).unwrap();
    assert_eq!(hdr.req_id, req_id);
    (
        hdr,
        resp_slot[zenon_worker::CHUNK_HEADER_SIZE..frame_len].to_vec(),
    )
}

#[test]
fn e2e_pgv3_identity_scram_hierarchy_and_live_revocation() {
    let data_dir = temp_data_dir("pgv3_rbac");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        admin_addr: Some("127.0.0.1:0".parse().unwrap()),
        data_dir: data_dir.clone(),
        cores: 1,
        auth: AuthMode::Identity {
            root_password: "root_secret".into(),
        },
        wal_config: test_wal_config(),
        tenant_limits: TenantLimits::default(),
        max_slab_conns: 64,
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg.clone()).unwrap();
    let addr = server.listen_addr();
    let admin_addr = server.admin_addr().unwrap();

    let (st, ep_body) = http_get(admin_addr, "/identity/epoch");
    assert_eq!(st, 200);
    assert!(!ep_body.contains("role_level"));
    assert!(!ep_body.contains("root_secret"));
    let ep_json: JsonValue = serde_json::from_str(&ep_body).unwrap();
    assert_eq!(ep_json["epoch"].as_u64(), Some(1));
    assert_eq!(ep_json["users"].as_u64(), Some(1));
    assert_eq!(ep_json["global_roles"].as_u64(), Some(1));

    let mut root = PgScramClient::connect(addr, "root", "root_secret").unwrap();
    let r = root.query("CREATE TABLE items (id BIGINT PRIMARY KEY, val BIGINT)");
    assert!(
        r.error_sqlstate.is_none(),
        "create table err: {:?}",
        r.error_msg
    );

    let r = root.query(
        "CREATE GLOBAL ROLE admin_a WITH PERMISSIONS CREATE_ROLE, DROP_ROLE, CREATE_USER, DROP_USER, GRANT_PERM, REVOKE_PERM, SELECT, INSERT",
    );
    assert!(r.error_sqlstate.is_none(), "{:?}", r.error_msg);
    let r = root.query(
        "CREATE GLOBAL ROLE admin_b WITH PERMISSIONS CREATE_ROLE, DROP_ROLE, CREATE_USER, DROP_USER, GRANT_PERM, REVOKE_PERM, SELECT, INSERT",
    );
    assert!(r.error_sqlstate.is_none(), "{:?}", r.error_msg);
    let r = root.query("CREATE USER alice PASSWORD 'alice_pw' ROLE GLOBAL admin_a");
    assert!(r.error_sqlstate.is_none(), "{:?}", r.error_msg);
    let r = root.query("CREATE USER bob PASSWORD 'bob_pw' ROLE GLOBAL admin_b");
    assert!(r.error_sqlstate.is_none(), "{:?}", r.error_msg);

    let mut alice = PgScramClient::connect(addr, "alice", "alice_pw").unwrap();

    let roles_res = alice.query("SHOW ROLES");
    assert!(roles_res.error_sqlstate.is_none());
    assert!(
        !roles_res
            .columns
            .iter()
            .any(|c| c.eq_ignore_ascii_case("role_level"))
    );
    assert!(
        roles_res.rows.is_empty(),
        "alice must not see root or peers: {:?}",
        roles_res.rows
    );

    let users_res = alice.query("SHOW USERS");
    assert!(users_res.error_sqlstate.is_none());
    assert!(
        !users_res
            .columns
            .iter()
            .any(|c| c.eq_ignore_ascii_case("role_level") || c.eq_ignore_ascii_case("scram"))
    );
    assert!(
        users_res.rows.is_empty(),
        "alice must not see root or bob: {:?}",
        users_res.rows
    );

    for denied_sql in [
        "DROP ROLE admin_b",
        "GRANT SELECT TO ROLE admin_b",
        "DROP USER bob",
        "DROP USER root",
        "DROP ROLE root",
    ] {
        let res = alice.query(denied_sql);
        assert_eq!(
            res.error_sqlstate.as_deref(),
            Some("42P01"),
            "expected NotFound for `{denied_sql}`, got {:?} / {:?}",
            res.error_sqlstate,
            res.error_msg
        );
    }

    for rank_sql in [
        "CREATE ROLE cloned LEVEL 65534 WITH PERMISSIONS SELECT",
        "CREATE ROLE super_clone LEVEL 65535 WITH PERMISSIONS SELECT",
    ] {
        let res = alice.query(rank_sql);
        assert_eq!(
            res.error_sqlstate.as_deref(),
            Some("42501"),
            "expected rank violation for `{rank_sql}`, got {:?} / {:?}",
            res.error_sqlstate,
            res.error_msg
        );
    }

    let esc = alice.query("CREATE ROLE escalated WITH PERMISSIONS DROP_TABLE");
    assert_eq!(esc.error_sqlstate.as_deref(), Some("42501"));

    let r = alice.query("CREATE GLOBAL ROLE reader WITH PERMISSIONS SELECT");
    assert!(r.error_sqlstate.is_none(), "{:?}", r.error_msg);
    let r = alice.query("CREATE USER charlie PASSWORD 'charlie_pw' ROLE GLOBAL reader");
    assert!(r.error_sqlstate.is_none(), "{:?}", r.error_msg);

    let alice_roles = alice.query("SHOW ROLES");
    assert_eq!(alice_roles.rows.len(), 1);
    assert_eq!(alice_roles.rows[0][3].as_deref(), Some("reader"));

    let mut charlie = PgScramClient::connect(addr, "charlie", "charlie_pw").unwrap();
    let sel = charlie.query("SELECT * FROM items");
    assert!(sel.error_sqlstate.is_none(), "{:?}", sel.error_msg);

    let ins_denied = charlie.query("INSERT INTO items (id, val) VALUES (1, 100)");
    assert_eq!(ins_denied.error_sqlstate.as_deref(), Some("42501"));

    let r = alice.query("GRANT INSERT ON TABLE items TO ROLE reader");
    assert!(r.error_sqlstate.is_none(), "{:?}", r.error_msg);

    let ins_ok = charlie.query("INSERT INTO items (id, val) VALUES (1, 100)");
    assert!(ins_ok.error_sqlstate.is_none(), "{:?}", ins_ok.error_msg);

    let r = alice.query("REVOKE INSERT ON TABLE items FROM ROLE reader");
    assert!(r.error_sqlstate.is_none(), "{:?}", r.error_msg);

    let ins_revoked = charlie.query("INSERT INTO items (id, val) VALUES (2, 200)");
    assert_eq!(ins_revoked.error_sqlstate.as_deref(), Some("42501"));

    let r = alice.query("DROP USER charlie");
    assert!(r.error_sqlstate.is_none(), "{:?}", r.error_msg);

    let kicked = charlie.query("SELECT * FROM items");
    assert!(kicked.closed, "expected dropped user session to close");
    assert_eq!(kicked.error_sqlstate.as_deref(), Some("28P01"));
    assert!(
        kicked
            .error_msg
            .as_deref()
            .unwrap_or("")
            .contains("session revoked")
    );

    let mut saw_rate_limit = false;
    for _ in 0..8 {
        let err = PgScramClient::connect(addr, "alice", "wrong_pw")
            .err()
            .unwrap();
        assert_eq!(err.0, "28P01");
        if err.1.contains("rate limited") {
            saw_rate_limit = true;
            break;
        }
    }
    assert!(
        saw_rate_limit,
        "expected preemptive auth rate limiter to trigger"
    );

    alice.terminate();
    root.terminate();
    server.shutdown();

    let raw_bin = std::fs::read(data_dir.join("identity.bin")).unwrap();
    for secret in ["root_secret", "alice_pw", "bob_pw", "charlie_pw"] {
        assert!(
            !raw_bin
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "plaintext secret leaked in identity.bin"
        );
    }

    let restarted = ZenonServer::start(cfg).unwrap();
    let restart_addr = restarted.listen_addr();
    let mut alice2 = PgScramClient::connect(restart_addr, "alice", "alice_pw").unwrap();
    let rows = alice2.query("SELECT id, val FROM items");
    assert!(rows.error_sqlstate.is_none());
    assert_eq!(rows.rows, vec![vec![Some("1".into()), Some("100".into())]]);
    assert!(PgScramClient::connect(restart_addr, "charlie", "charlie_pw").is_err());

    alice2.terminate();
    restarted.shutdown();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn e2e_l4_binary_auth_and_revocation() {
    let data_dir = temp_data_dir("l4_rbac");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        l4_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        data_dir: data_dir.clone(),
        cores: 1,
        auth: AuthMode::Identity {
            root_password: "root_secret".into(),
        },
        wal_config: test_wal_config(),
        tenant_limits: TenantLimits::default(),
        max_slab_conns: 64,
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let pg_addr = server.listen_addr();
    let l4_addr = server.l4_listen_addr().unwrap();

    let mut root = PgScramClient::connect(pg_addr, "root", "root_secret").unwrap();
    assert!(
        root.query("CREATE TABLE metrics_t (id BIGINT PRIMARY KEY, val BIGINT NOT NULL)")
            .error_sqlstate
            .is_none()
    );
    assert!(
        root.query("INSERT INTO metrics_t (id, val) VALUES (1, 10)")
            .error_sqlstate
            .is_none()
    );
    assert!(
        root.query("CREATE GLOBAL ROLE l4_reader WITH PERMISSIONS SELECT")
            .error_sqlstate
            .is_none()
    );
    assert!(
        root.query("CREATE USER l4_user PASSWORD 'l4_pass' ROLE GLOBAL l4_reader")
            .error_sqlstate
            .is_none()
    );

    let mut link = SockChunkLink::connect(l4_addr, 2_000).unwrap();

    let mut pt_req = Vec::new();
    pt_req.extend_from_slice(&(b"metrics_t".len() as u16).to_le_bytes());
    pt_req.extend_from_slice(b"metrics_t");
    pt_req.extend_from_slice(&1i64.to_le_bytes());

    let (hdr, body) = l4_roundtrip(&mut link, 1, L4ReqOp::PointLookupI64, &pt_req);
    assert_ne!(hdr.flags & zenon_worker::CHUNK_FLAG_EOS_ABORT, 0);
    assert!(String::from_utf8_lossy(&body).contains("authentication required"));

    let mut auth_buf = Vec::new();
    encode_l4_auth_payload("l4_user", "wrong_pass", &mut auth_buf);
    let (hdr, _) = l4_roundtrip(&mut link, 2, L4ReqOp::AuthPassword, &auth_buf);
    assert_ne!(hdr.flags & zenon_worker::CHUNK_FLAG_EOS_ABORT, 0);

    auth_buf.clear();
    encode_l4_auth_payload("l4_user", "l4_pass", &mut auth_buf);
    let (hdr, body) = l4_roundtrip(&mut link, 3, L4ReqOp::AuthPassword, &auth_buf);
    assert_ne!(hdr.flags & zenon_worker::CHUNK_FLAG_EOS_OK, 0);
    assert_eq!(body, b"OK");

    let (hdr, pt_body) = l4_roundtrip(&mut link, 4, L4ReqOp::PointLookupI64, &pt_req);
    assert_ne!(hdr.flags & zenon_worker::CHUNK_FLAG_EOS_OK, 0);
    assert_eq!(pt_body[0], 1);

    let mut upd_req = Vec::new();
    upd_req.extend_from_slice(&(b"metrics_t".len() as u16).to_le_bytes());
    upd_req.extend_from_slice(b"metrics_t");
    upd_req.extend_from_slice(&1i64.to_le_bytes());
    upd_req.extend_from_slice(&5i64.to_le_bytes());
    let (hdr, body) = l4_roundtrip(&mut link, 5, L4ReqOp::UpdateI64, &upd_req);
    assert_ne!(hdr.flags & zenon_worker::CHUNK_FLAG_EOS_ABORT, 0);
    assert!(String::from_utf8_lossy(&body).contains("permission denied"));

    assert!(root.query("DROP USER l4_user").error_sqlstate.is_none());

    let (hdr, body) = l4_roundtrip(&mut link, 6, L4ReqOp::PointLookupI64, &pt_req);
    assert_ne!(hdr.flags & zenon_worker::CHUNK_FLAG_EOS_ABORT, 0);
    assert!(String::from_utf8_lossy(&body).contains("session revoked"));

    root.terminate();
    server.shutdown();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn e2e_cluster_3node_identity_meta_raft_and_revocation() {
    let base_dir = temp_data_dir("cluster_3node");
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

    let psk = b"zenon-phase5-cluster-psk".to_vec();
    let servers: Vec<ZenonServer> = (0..3)
        .map(|i| {
            let cfg = ServerConfig {
                listen_addr: client_addrs[i],
                data_dir: base_dir.join(format!("node_{}", i + 1)),
                cores: 1,
                auth: AuthMode::Identity {
                    root_password: "cluster_root".into(),
                },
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
            ZenonServer::start(cfg).unwrap()
        })
        .collect();

    let mut leader_idx = 0usize;
    let elected = wait_until(Duration::from_secs(6), || {
        let mut leaders = Vec::new();
        for (i, addr) in admin_addrs.iter().enumerate() {
            let (st, body) = http_get(*addr, "/topology");
            if st == 200
                && let Ok(v) = serde_json::from_str::<JsonValue>(&body)
                && v["raft_role"] == "Leader"
            {
                leaders.push(i);
            }
        }
        if leaders.len() == 1 {
            leader_idx = leaders[0];
            true
        } else {
            false
        }
    });
    assert!(elected, "3-node quorum cluster failed to elect leader");
    let follower_idx = (leader_idx + 1) % 3;

    let mut root =
        PgScramClient::connect(client_addrs[leader_idx], "root", "cluster_root").unwrap();
    assert!(
        root.query("CREATE TABLE edge_items (id BIGINT PRIMARY KEY, val BIGINT)")
            .error_sqlstate
            .is_none()
    );
    assert!(
        root.query("INSERT INTO edge_items (id, val) VALUES (7, 77)")
            .error_sqlstate
            .is_none()
    );
    let r = root.query("CREATE GLOBAL ROLE edge_reader WITH PERMISSIONS SELECT");
    assert!(r.error_sqlstate.is_none(), "{:?}", r.error_msg);
    let r = root.query("CREATE USER dave PASSWORD 'dave_pw' ROLE GLOBAL edge_reader");
    assert!(r.error_sqlstate.is_none(), "{:?}", r.error_msg);

    let (_, leader_ep_body) = http_get(admin_addrs[leader_idx], "/identity/epoch");
    let leader_ep: JsonValue = serde_json::from_str(&leader_ep_body).unwrap();
    let target_epoch = leader_ep["epoch"].as_u64().unwrap();
    assert!(target_epoch >= 3);

    let replicated = wait_until(Duration::from_secs(5), || {
        let (st, body) = http_get(admin_addrs[follower_idx], "/identity/epoch");
        if st != 200 {
            return false;
        }
        assert!(!body.contains("role_level"));
        assert!(!body.contains("cluster_root"));
        let v: JsonValue = serde_json::from_str(&body).unwrap();
        v["epoch"].as_u64() == Some(target_epoch)
            && v["users"].as_u64() == Some(2)
            && v["global_roles"].as_u64() == Some(2)
    });
    assert!(
        replicated,
        "Meta-Raft identity epoch did not replicate to follower"
    );

    let mut dave = PgScramClient::connect(client_addrs[follower_idx], "dave", "dave_pw").unwrap();
    let data_ready = wait_until(Duration::from_secs(5), || {
        let res = dave.query("SELECT id, val FROM edge_items");
        res.error_sqlstate.is_none() && res.rows == vec![vec![Some("7".into()), Some("77".into())]]
    });
    assert!(
        data_ready,
        "dave SELECT on follower did not observe replicated row"
    );

    let ins_denied = dave.query("INSERT INTO edge_items (id, val) VALUES (8, 88)");
    assert_eq!(ins_denied.error_sqlstate.as_deref(), Some("42501"));

    let r = root.query("DROP USER dave");
    assert!(r.error_sqlstate.is_none(), "{:?}", r.error_msg);

    let (_, drop_ep_body) = http_get(admin_addrs[leader_idx], "/identity/epoch");
    let drop_epoch = serde_json::from_str::<JsonValue>(&drop_ep_body).unwrap()["epoch"]
        .as_u64()
        .unwrap();
    assert!(drop_epoch > target_epoch);

    let drop_replicated = wait_until(Duration::from_secs(5), || {
        let (st, body) = http_get(admin_addrs[follower_idx], "/identity/epoch");
        if st != 200 {
            return false;
        }
        serde_json::from_str::<JsonValue>(&body).unwrap()["epoch"].as_u64() == Some(drop_epoch)
    });
    assert!(drop_replicated, "DROP USER did not replicate to follower");

    let kicked = dave.query("SELECT id, val FROM edge_items");
    assert!(kicked.closed, "dave session on follower must be kicked");
    assert_eq!(kicked.error_sqlstate.as_deref(), Some("28P01"));
    assert!(
        kicked
            .error_msg
            .as_deref()
            .unwrap_or("")
            .contains("session revoked")
    );

    root.terminate();
    for s in servers {
        s.shutdown();
    }
    let _ = std::fs::remove_dir_all(&base_dir);
}
