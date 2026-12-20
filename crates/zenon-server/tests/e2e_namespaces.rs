use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value as JsonValue;
use zenon_core::{NamespaceId, SECTOR_SIZE};
use zenon_server::{AuthMode, NamespaceQuota, ServerConfig, ZenonServer};
use zenon_storage::namespace_dir;
use zenon_transport::{CtlOp, CtlStatus, UdsClient};
use zenon_wal::WalConfig;
use zenon_wire::{PROTOCOL_V3_0, SSL_REQUEST_CODE, ScramClient, TenantLimits};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct PgReply {
    columns: Vec<String>,
    rows: Vec<Vec<Option<String>>>,
    tags: Vec<String>,
    error_severity: Option<String>,
    error_sqlstate: Option<String>,
    error_msg: Option<String>,
    closed: bool,
}

struct PgClient {
    stream: TcpStream,
}

impl PgClient {
    fn connect(
        addr: SocketAddr,
        user: &str,
        password: &str,
        database: &str,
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
        body.extend_from_slice(b"database\0");
        body.extend_from_slice(database.as_bytes());
        body.push(0);
        body.push(0);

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

fn temp_data_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "zenon_ns_{tag}_{}_{}_{}",
        std::process::id(),
        seq,
        nanos
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_wal_config() -> WalConfig {
    WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 32,
        batch_buf_size: SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    }
}

#[test]
fn ns_hard_isolation_and_quota() {
    let data_dir = temp_data_dir("iso_quota");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.clone(),
        cores: 1,
        auth: AuthMode::Trust,
        wal_config: test_wal_config(),
        tenant_limits: TenantLimits::default(),
        max_slab_conns: 64,
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let addr = server.listen_addr();

    let mut cli = PgClient::connect(addr, "zenon", "", "zenon").unwrap();
    assert!(
        cli.query("CREATE NAMESPACE ns_alpha")
            .error_sqlstate
            .is_none()
    );
    assert!(
        cli.query("CREATE NAMESPACE ns_beta")
            .error_sqlstate
            .is_none()
    );

    assert!(cli.query("USE NAMESPACE ns_alpha").error_sqlstate.is_none());
    assert!(
        cli.query("CREATE TABLE orders (id BIGINT PRIMARY KEY, note TEXT)")
            .error_sqlstate
            .is_none()
    );
    assert!(
        cli.query("INSERT INTO orders (id, note) VALUES (1, 'alpha-one'), (2, 'alpha-two')")
            .error_sqlstate
            .is_none()
    );

    assert!(cli.query("USE NAMESPACE ns_beta").error_sqlstate.is_none());
    assert!(
        cli.query("CREATE TABLE orders (id BIGINT PRIMARY KEY, note TEXT)")
            .error_sqlstate
            .is_none()
    );
    assert!(
        cli.query("INSERT INTO orders (id, note) VALUES (1, 'beta-only')")
            .error_sqlstate
            .is_none()
    );

    let beta_rows = cli.query("SELECT id, note FROM orders ORDER BY id");
    assert!(beta_rows.error_sqlstate.is_none());
    assert_eq!(
        beta_rows.rows,
        vec![vec![Some("1".into()), Some("beta-only".into())]]
    );

    assert!(cli.query("USE NAMESPACE ns_alpha").error_sqlstate.is_none());
    let alpha_rows = cli.query("SELECT id, note FROM orders ORDER BY id");
    assert!(alpha_rows.error_sqlstate.is_none());
    assert_eq!(
        alpha_rows.rows,
        vec![
            vec![Some("1".into()), Some("alpha-one".into())],
            vec![Some("2".into()), Some("alpha-two".into())],
        ]
    );

    let ns_list = server.list_namespaces().unwrap();
    let alpha_id = ns_list.iter().find(|n| n.name == "ns_alpha").unwrap().ns_id;
    let beta_id = ns_list.iter().find(|n| n.name == "ns_beta").unwrap().ns_id;
    assert_ne!(alpha_id, beta_id);
    assert!(namespace_dir(&data_dir, alpha_id).join("pax").is_dir());
    assert!(namespace_dir(&data_dir, beta_id).join("pax").is_dir());

    let alpha_ram = ns_list
        .iter()
        .find(|n| n.name == "ns_alpha")
        .unwrap()
        .ram_bytes;
    server
        .set_namespace_quota(
            NamespaceId(alpha_id),
            NamespaceQuota {
                max_ram_bytes: alpha_ram + 32,
                ..NamespaceQuota::default()
            },
        )
        .unwrap();

    let quota_err = cli.query("INSERT INTO orders (id, note) VALUES (3, 'overflow-payload-xyz')");
    assert_eq!(quota_err.error_sqlstate.as_deref(), Some("53300"));
    assert!(
        quota_err
            .error_msg
            .as_deref()
            .unwrap_or("")
            .contains("quota exceeded")
    );

    assert!(cli.query("USE NAMESPACE ns_beta").error_sqlstate.is_none());
    let beta_ok = cli.query("INSERT INTO orders (id, note) VALUES (2, 'beta-unaffected')");
    assert!(
        beta_ok.error_sqlstate.is_none(),
        "beta must be unaffected by alpha quota: {:?}",
        beta_ok.error_msg
    );
    let beta_after = cli.query("SELECT id, note FROM orders ORDER BY id");
    assert_eq!(beta_after.rows.len(), 2);

    cli.terminate();
    server.shutdown();
    let _ = fs::remove_dir_all(&data_dir);
}

#[test]
fn ns_uniform_user_binding_and_switch() {
    let data_dir = temp_data_dir("uniform_rbac");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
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
    let addr = server.listen_addr();

    let mut root = PgClient::connect(addr, "root", "root_secret", "zenon").unwrap();
    for sql in [
        "CREATE NAMESPACE ns_alpha",
        "CREATE NAMESPACE ns_beta",
        "CREATE NAMESPACE ns_gamma",
        "USE NAMESPACE ns_alpha",
        "CREATE TABLE orders (id BIGINT PRIMARY KEY, val BIGINT)",
        "INSERT INTO orders (id, val) VALUES (10, 100)",
        "USE NAMESPACE ns_beta",
        "CREATE TABLE orders (id BIGINT PRIMARY KEY, val BIGINT)",
        "INSERT INTO orders (id, val) VALUES (20, 200)",
    ] {
        let r = root.query(sql);
        assert!(r.error_sqlstate.is_none(), "{sql} -> {:?}", r.error_msg);
    }

    let ns_list = server.list_namespaces().unwrap();
    let alpha_id = ns_list.iter().find(|n| n.name == "ns_alpha").unwrap().ns_id;
    let beta_id = ns_list.iter().find(|n| n.name == "ns_beta").unwrap().ns_id;

    for sql in [
        format!(
            "CREATE NAMESPACE {alpha_id} ROLE alpha_admin LEVEL 200 WITH PERMISSIONS SELECT, INSERT, CREATE_TABLE"
        ),
        format!("CREATE NAMESPACE {alpha_id} ROLE alpha_ro LEVEL 50 WITH PERMISSIONS SELECT"),
        format!("CREATE NAMESPACE {beta_id} ROLE beta_ro LEVEL 50 WITH PERMISSIONS SELECT"),
        "CREATE GLOBAL ROLE sys_auditor LEVEL 100 WITH PERMISSIONS SELECT".into(),
        format!("CREATE USER alice PASSWORD 'alice_pw' ROLE NAMESPACE {alpha_id} alpha_admin"),
        "GRANT NAMESPACE ns_beta ROLE beta_ro TO USER alice".into(),
        "USE NAMESPACE system".into(),
        "CREATE USER sys_only PASSWORD 'sys_pw' ROLE GLOBAL sys_auditor".into(),
    ] {
        let r = root.query(&sql);
        assert!(r.error_sqlstate.is_none(), "{sql} -> {:?}", r.error_msg);
    }

    let mut alice = PgClient::connect(addr, "alice", "alice_pw", "ns_alpha").unwrap();
    assert!(
        alice
            .query("INSERT INTO orders (id, val) VALUES (11, 110)")
            .error_sqlstate
            .is_none()
    );
    let a_sel = alice.query("SELECT id, val FROM orders ORDER BY id");
    assert_eq!(
        a_sel.rows,
        vec![
            vec![Some("10".into()), Some("100".into())],
            vec![Some("11".into()), Some("110".into())],
        ]
    );

    let show_ns = alice.query("SHOW NAMESPACES");
    assert!(show_ns.error_sqlstate.is_none());
    let visible_names: Vec<&str> = show_ns
        .rows
        .iter()
        .filter_map(|r| r[1].as_deref())
        .collect();
    assert_eq!(visible_names, vec!["ns_alpha", "ns_beta"]);

    let gamma_denied = alice.query("USE NAMESPACE ns_gamma");
    assert_eq!(gamma_denied.error_sqlstate.as_deref(), Some("42P01"));
    let sys_denied = alice.query("SELECT * FROM system.namespaces");
    assert_eq!(sys_denied.error_sqlstate.as_deref(), Some("42P01"));

    assert!(
        alice
            .query("USE NAMESPACE ns_beta")
            .error_sqlstate
            .is_none()
    );
    let b_sel = alice.query("SELECT id, val FROM orders");
    assert!(b_sel.error_sqlstate.is_none());
    assert_eq!(
        b_sel.rows,
        vec![vec![Some("20".into()), Some("200".into())]]
    );
    let b_ins = alice.query("INSERT INTO orders (id, val) VALUES (21, 210)");
    assert_eq!(b_ins.error_sqlstate.as_deref(), Some("42501"));

    assert!(PgClient::connect(addr, "sys_only", "sys_pw", "ns_alpha").is_err());
    let mut sys_only = PgClient::connect(addr, "sys_only", "sys_pw", "system").unwrap();
    let s_ns = sys_only.query("SELECT * FROM system.namespaces");
    assert!(s_ns.error_sqlstate.is_none(), "{:?}", s_ns.error_msg);
    assert!(s_ns.rows.len() >= 5);
    let s_hw = sys_only.query("SELECT * FROM system.hardware");
    assert!(s_hw.error_sqlstate.is_none(), "{:?}", s_hw.error_msg);
    assert_eq!(s_hw.rows.len(), 1);
    let s_roles = sys_only.query("SELECT * FROM system.roles");
    assert!(s_roles.error_sqlstate.is_none(), "{:?}", s_roles.error_msg);
    assert!(
        !s_roles
            .columns
            .iter()
            .any(|c| c.eq_ignore_ascii_case("role_level"))
    );
    let s_users = sys_only.query("SELECT * FROM system.users");
    assert!(s_users.error_sqlstate.is_none(), "{:?}", s_users.error_msg);
    assert!(
        !s_users
            .columns
            .iter()
            .any(|c| c.eq_ignore_ascii_case("role_level") || c.eq_ignore_ascii_case("scram"))
    );
    let s_wal = sys_only.query("SELECT * FROM system.wal");
    assert!(s_wal.error_sqlstate.is_none());
    let s_nodes = sys_only.query("SELECT * FROM system.nodes");
    assert!(s_nodes.error_sqlstate.is_none());

    let no_fallback = sys_only.query("USE NAMESPACE ns_alpha");
    assert_eq!(no_fallback.error_sqlstate.as_deref(), Some("42P01"));

    assert!(
        root.query("GRANT NAMESPACE ns_alpha ROLE alpha_ro TO USER sys_only")
            .error_sqlstate
            .is_none()
    );
    assert!(
        sys_only
            .query("USE NAMESPACE ns_alpha")
            .error_sqlstate
            .is_none()
    );
    assert_eq!(sys_only.query("SELECT id FROM orders").rows.len(), 2);

    assert!(
        root.query("GRANT NAMESPACE system ROLE sys_auditor TO USER alice")
            .error_sqlstate
            .is_none()
    );
    let alice_sys_ns = alice.query("SELECT * FROM system.namespaces");
    assert!(
        alice_sys_ns.error_sqlstate.is_none(),
        "{:?}",
        alice_sys_ns.error_msg
    );
    let alice_sys_hw = alice.query("SELECT * FROM system.hardware");
    assert!(alice_sys_hw.error_sqlstate.is_none());
    let alice_sys_roles = alice.query("SELECT * FROM system.roles");
    assert!(alice_sys_roles.error_sqlstate.is_none());
    assert!(
        !alice_sys_roles
            .columns
            .iter()
            .any(|c| c.eq_ignore_ascii_case("role_level"))
    );

    assert!(
        root.query("REVOKE NAMESPACE ns_beta FROM USER alice")
            .error_sqlstate
            .is_none()
    );
    let kicked = alice.query("SELECT * FROM orders");
    assert!(kicked.closed);
    assert_eq!(kicked.error_sqlstate.as_deref(), Some("28P01"));
    assert!(PgClient::connect(addr, "alice", "alice_pw", "ns_beta").is_err());

    let mut alice2 = PgClient::connect(addr, "alice", "alice_pw", "ns_alpha").unwrap();
    assert_eq!(
        alice2
            .query("USE NAMESPACE ns_beta")
            .error_sqlstate
            .as_deref(),
        Some("42P01")
    );

    alice2.terminate();
    sys_only.terminate();
    root.terminate();
    server.shutdown();
    let _ = fs::remove_dir_all(&data_dir);
}

#[test]
fn ns_hibernate_hardlink_drop_and_uds_ctl() {
    let data_dir = temp_data_dir("hib_snap_uds");
    let uds_path = data_dir.join("zenond.sock");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        uds_socket: Some(uds_path.clone()),
        data_dir: data_dir.clone(),
        cores: 1,
        auth: AuthMode::Trust,
        wal_config: test_wal_config(),
        tenant_limits: TenantLimits::default(),
        max_slab_conns: 64,
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let addr = server.listen_addr();

    let mut cli = PgClient::connect(addr, "zenon", "", "zenon").unwrap();
    assert!(
        cli.query("CREATE NAMESPACE ns_alpha")
            .error_sqlstate
            .is_none()
    );
    assert!(cli.query("USE NAMESPACE ns_alpha").error_sqlstate.is_none());
    assert!(
        cli.query("CREATE TABLE events (id BIGINT PRIMARY KEY, payload TEXT)")
            .error_sqlstate
            .is_none()
    );
    assert!(
        cli.query(
            "INSERT INTO events (id, payload) VALUES (1, 'evt-1'), (2, 'evt-2'), (3, 'evt-3')"
        )
        .error_sqlstate
        .is_none()
    );

    let ns_list = server.list_namespaces().unwrap();
    let alpha_id = ns_list.iter().find(|n| n.name == "ns_alpha").unwrap().ns_id;
    let alpha_dir = namespace_dir(&data_dir, alpha_id);

    let t0 = Instant::now();
    let snap_dir = server
        .snapshot_namespace_hardlink(NamespaceId(alpha_id), "snap_v1")
        .unwrap();
    let snap_elapsed = t0.elapsed();
    assert!(
        snap_elapsed < Duration::from_millis(500),
        "hardlink snapshot took {snap_elapsed:?}"
    );
    assert!(snap_dir.join("manifest.bin").is_file());

    let pax_dir = alpha_dir.join("pax");
    let mut hardlink_checked = false;
    for entry in fs::read_dir(&snap_dir).unwrap() {
        let entry = entry.unwrap();
        let fname = entry.file_name();
        let name = fname.to_string_lossy();
        if name.ends_with(".pax") {
            let snap_ino = fs::metadata(entry.path()).unwrap().ino();
            let src_ino = fs::metadata(pax_dir.join(&*name)).unwrap().ino();
            assert_eq!(snap_ino, src_ino, "snapshot pax file must be a hardlink");
            hardlink_checked = true;
        }
    }
    assert!(
        hardlink_checked,
        "expected at least one hardlinked .pax file"
    );

    let disk_bytes = server.hibernate_namespace(NamespaceId(alpha_id)).unwrap();
    assert!(disk_bytes > 0);

    let mut uds = UdsClient::connect(&uds_path).unwrap();
    let (status, body) = uds.request(CtlOp::Namespaces, &[]).unwrap();
    assert_eq!(status, CtlStatus::Ok);
    let parsed: JsonValue = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["total_count"].as_u64(), Some(3));
    let alpha_entry = parsed["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"].as_str() == Some("ns_alpha"))
        .unwrap();
    assert_eq!(alpha_entry["state"].as_str(), Some("Dormant"));
    assert_eq!(alpha_entry["ram_bytes"].as_u64(), Some(0));
    assert!(alpha_entry["pax_disk_bytes"].as_u64().unwrap() > 0);

    let reloaded = cli.query("SELECT id, payload FROM events ORDER BY id");
    assert!(
        reloaded.error_sqlstate.is_none(),
        "{:?}",
        reloaded.error_msg
    );
    assert_eq!(
        reloaded.rows,
        vec![
            vec![Some("1".into()), Some("evt-1".into())],
            vec![Some("2".into()), Some("evt-2".into())],
            vec![Some("3".into()), Some("evt-3".into())],
        ]
    );

    let (status2, body2) = uds.request(CtlOp::Namespaces, &[]).unwrap();
    assert_eq!(status2, CtlStatus::Ok);
    let parsed2: JsonValue = serde_json::from_slice(&body2).unwrap();
    let alpha_after = parsed2["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"].as_str() == Some("ns_alpha"))
        .unwrap();
    assert_eq!(alpha_after["state"].as_str(), Some("Active"));
    assert!(alpha_after["ram_bytes"].as_u64().unwrap() > 0);

    assert!(cli.query("USE NAMESPACE default").error_sqlstate.is_none());
    let drop_res = cli.query("DROP NAMESPACE ns_alpha");
    assert!(
        drop_res.error_sqlstate.is_none(),
        "{:?}",
        drop_res.error_msg
    );
    assert!(
        !alpha_dir.exists(),
        "expected hex namespace directory {} to be removed on DROP NAMESPACE",
        alpha_dir.display()
    );

    let (status3, body3) = uds.request(CtlOp::Namespaces, &[]).unwrap();
    assert_eq!(status3, CtlStatus::Ok);
    let parsed3: JsonValue = serde_json::from_slice(&body3).unwrap();
    assert_eq!(parsed3["total_count"].as_u64(), Some(2));
    assert!(
        !parsed3["namespaces"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"].as_str() == Some("ns_alpha"))
    );

    cli.terminate();
    server.shutdown();
    let _ = fs::remove_dir_all(&data_dir);
}
