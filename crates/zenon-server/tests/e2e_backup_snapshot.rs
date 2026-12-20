use std::collections::HashMap;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value as JsonValue;
use zenon_backup::{LocalFsTarget, RestoreRequest, run_parallel_restore};
use zenon_core::SECTOR_SIZE;
use zenon_server::{AuthMode, ServerConfig, ZenonServer};
use zenon_transport::{CtlOp, CtlStatus, UdsClient};
use zenon_wal::WalConfig;
use zenon_wire::{PROTOCOL_V3_0, SSL_REQUEST_CODE, ScramClient, TenantLimits};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct PgReply {
    columns: Vec<String>,
    rows: Vec<Vec<Option<String>>>,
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
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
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
                error_severity: None,
                error_sqlstate: None,
                error_msg: None,
                closed: true,
            };
        }

        let mut reply = PgReply {
            columns: Vec::new(),
            rows: Vec::new(),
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

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "zenon_p11_{tag}_{}_{}_{}",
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

fn assert_ok(reply: &PgReply, sql: &str) {
    assert!(
        reply.error_sqlstate.is_none() && !reply.closed,
        "{sql} failed: sqlstate={:?} msg={:?}",
        reply.error_sqlstate,
        reply.error_msg
    );
}

#[test]
fn e2e_local_cow_snapshot_rollback_and_clone() {
    let data_dir = temp_dir("cow_snap");
    let uds_path = data_dir.join("zenond.sock");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        uds_socket: Some(uds_path.clone()),
        data_dir: data_dir.clone(),
        cores: 2,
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

    for sql in [
        "CREATE NAMESPACE ns_alpha",
        "CREATE NAMESPACE ns_beta",
        "USE NAMESPACE ns_alpha",
        "CREATE TABLE items (id BIGINT PRIMARY KEY, label TEXT)",
        "INSERT INTO items (id, label) VALUES (1, 'v1-one'), (2, 'v1-two')",
        "USE NAMESPACE ns_beta",
        "CREATE TABLE ledger (id BIGINT PRIMARY KEY, amount BIGINT)",
        "INSERT INTO ledger (id, amount) VALUES (10, 500), (20, 900)",
        "USE NAMESPACE ns_alpha",
        "SNAPSHOT NAMESPACE ns_alpha AS pre_mig",
    ] {
        assert_ok(&cli.query(sql), sql);
    }

    for sql in [
        "INSERT INTO items (id, label) VALUES (3, 'bad-three'), (4, 'bad-four')",
        "UPDATE items SET label = 'corrupted' WHERE id = 1",
    ] {
        assert_ok(&cli.query(sql), sql);
    }
    assert_eq!(
        cli.query("SELECT id, label FROM items ORDER BY id")
            .rows
            .len(),
        4
    );

    let show = cli.query("SHOW SNAPSHOTS ON ns_alpha");
    assert_ok(&show, "SHOW SNAPSHOTS ON ns_alpha");
    assert_eq!(show.rows.len(), 1);
    assert_eq!(show.rows[0][0].as_deref(), Some("ns_alpha"));
    assert_eq!(show.rows[0][1].as_deref(), Some("pre_mig"));

    assert_ok(
        &cli.query("ROLLBACK NAMESPACE ns_alpha TO pre_mig"),
        "ROLLBACK NAMESPACE ns_alpha TO pre_mig",
    );
    let after_rb = cli.query("SELECT id, label FROM items ORDER BY id");
    assert_ok(&after_rb, "SELECT after rollback");
    assert_eq!(
        after_rb.rows,
        vec![
            vec![Some("1".into()), Some("v1-one".into())],
            vec![Some("2".into()), Some("v1-two".into())],
        ]
    );

    assert_ok(&cli.query("USE NAMESPACE ns_beta"), "USE NAMESPACE ns_beta");
    let beta_rows = cli.query("SELECT id, amount FROM ledger ORDER BY id");
    assert_ok(&beta_rows, "SELECT ns_beta");
    assert_eq!(
        beta_rows.rows,
        vec![
            vec![Some("10".into()), Some("500".into())],
            vec![Some("20".into()), Some("900".into())],
        ]
    );

    assert_ok(
        &cli.query("CLONE NAMESPACE ns_alpha FROM pre_mig AS ns_staging"),
        "CLONE NAMESPACE",
    );
    assert_ok(
        &cli.query("USE NAMESPACE ns_staging"),
        "USE NAMESPACE ns_staging",
    );
    let stage_initial = cli.query("SELECT id, label FROM items ORDER BY id");
    assert_ok(&stage_initial, "SELECT ns_staging initial");
    assert_eq!(
        stage_initial.rows,
        vec![
            vec![Some("1".into()), Some("v1-one".into())],
            vec![Some("2".into()), Some("v1-two".into())],
        ]
    );

    assert_ok(
        &cli.query("INSERT INTO items (id, label) VALUES (99, 'staging-only')"),
        "INSERT ns_staging",
    );
    assert_eq!(
        cli.query("SELECT id, label FROM items ORDER BY id")
            .rows
            .len(),
        3
    );

    assert_ok(
        &cli.query("USE NAMESPACE ns_alpha"),
        "USE NAMESPACE ns_alpha",
    );
    let alpha_still_clean = cli.query("SELECT id, label FROM items ORDER BY id");
    assert_ok(&alpha_still_clean, "SELECT ns_alpha after clone mutation");
    assert_eq!(
        alpha_still_clean.rows,
        vec![
            vec![Some("1".into()), Some("v1-one".into())],
            vec![Some("2".into()), Some("v1-two".into())],
        ]
    );

    assert_ok(
        &cli.query("DROP SNAPSHOT pre_mig ON ns_alpha"),
        "DROP SNAPSHOT",
    );
    let show_after_drop = cli.query("SHOW SNAPSHOTS ON ns_alpha");
    assert_ok(&show_after_drop, "SHOW SNAPSHOTS after drop");
    assert!(show_after_drop.rows.is_empty());

    assert_eq!(
        cli.query("SELECT id, label FROM items ORDER BY id")
            .rows
            .len(),
        2
    );
    assert_ok(
        &cli.query("USE NAMESPACE ns_staging"),
        "USE ns_staging after snap drop",
    );
    assert_eq!(
        cli.query("SELECT id, label FROM items ORDER BY id")
            .rows
            .len(),
        3
    );

    let mut ctl = UdsClient::connect(&uds_path).unwrap();
    let (st, body) = ctl
        .request(
            CtlOp::NamespaceSnapshot,
            br#"{"action":"create","namespace":"ns_alpha","snapshot":"uds_snap"}"#,
        )
        .unwrap();
    assert_eq!(st, CtlStatus::Ok, "{}", String::from_utf8_lossy(&body));
    let (st, list_body) = ctl
        .request(
            CtlOp::NamespaceSnapshot,
            br#"{"action":"list","namespace":"ns_alpha"}"#,
        )
        .unwrap();
    assert_eq!(st, CtlStatus::Ok);
    let list_json: JsonValue = serde_json::from_slice(&list_body).unwrap();
    assert_eq!(list_json["snapshots"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["snapshots"][0]["name"], "uds_snap");

    cli.terminate();
    server.shutdown();
    let _ = fs::remove_dir_all(&data_dir);
}

#[test]
fn e2e_ns0_backup_profile_rbac_chunked_zbk_and_offline_dr_restore() {
    let orig_dir = temp_dir("dr_orig");
    let backup_dir = temp_dir("dr_bk");
    let restored_dir = temp_dir("dr_restored");
    let uds_path = orig_dir.join("zenond.sock");
    let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let key_bytes: [u8; 32] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef,
    ];

    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        uds_socket: Some(uds_path.clone()),
        data_dir: orig_dir.clone(),
        cores: 2,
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
        "USE NAMESPACE ns_alpha",
        "CREATE TABLE orders (id BIGINT PRIMARY KEY, customer TEXT, total BIGINT)",
        "INSERT INTO orders (id, customer, total) VALUES (1, 'acme', 1000), (2, 'globex', 2500)",
        "USE NAMESPACE ns_beta",
        "CREATE TABLE events (id BIGINT PRIMARY KEY, kind TEXT)",
        "INSERT INTO events (id, kind) VALUES (100, 'login'), (200, 'checkout')",
    ] {
        assert_ok(&root.query(sql), sql);
    }

    let ns_list = server.list_namespaces().unwrap();
    let alpha_id = ns_list.iter().find(|n| n.name == "ns_alpha").unwrap().ns_id;

    for sql in [
        format!(
            "CREATE NAMESPACE {alpha_id} ROLE alpha_rw LEVEL 100 WITH PERMISSIONS SELECT, INSERT"
        ),
        format!("CREATE USER bob PASSWORD 'bob_pw' ROLE NAMESPACE {alpha_id} alpha_rw"),
        "CREATE GLOBAL ROLE backup_ops LEVEL 150 WITH PERMISSIONS BACKUP_ADMIN".into(),
        "USE NAMESPACE system".into(),
        "CREATE USER ops PASSWORD 'ops_pw' ROLE GLOBAL backup_ops".into(),
    ] {
        assert_ok(&root.query(&sql), &sql);
    }

    let mut bob = PgClient::connect(addr, "bob", "bob_pw", "ns_alpha").unwrap();
    let bob_create = bob.query(&format!(
        "CREATE BACKUP PROFILE rogue TARGET '{}' KEY '{key_hex}'",
        backup_dir.display()
    ));
    assert_eq!(bob_create.error_sqlstate.as_deref(), Some("42501"));
    let bob_view = bob.query("SELECT * FROM system.backup_profiles");
    assert_eq!(bob_view.error_sqlstate.as_deref(), Some("42P01"));
    bob.terminate();

    let mut ops = PgClient::connect(addr, "ops", "ops_pw", "system").unwrap();
    let create_sql = format!(
        "CREATE BACKUP PROFILE nightly TARGET '{}' KEY '{key_hex}' PITR ON TIMEOUT 5000",
        backup_dir.display()
    );
    assert_ok(&ops.query(&create_sql), &create_sql);

    let view = ops.query("SELECT * FROM system.backup_profiles");
    assert_ok(&view, "SELECT * FROM system.backup_profiles");
    assert_eq!(view.rows.len(), 1);
    assert_eq!(view.rows[0][0].as_deref(), Some("nightly"));
    assert_eq!(view.rows[0][1].as_deref(), Some("local_fs"));
    assert_eq!(view.rows[0][3].as_deref(), Some("t"));
    assert_eq!(view.rows[0][4].as_deref(), Some("t"));
    assert_eq!(view.rows[0][5].as_deref(), Some("5000"));
    for cell in view.rows[0].iter().flatten() {
        assert!(!cell.contains(key_hex));
    }
    ops.terminate();

    let mut ctl = UdsClient::connect(&uds_path).unwrap();
    let (st, bk_body) = ctl
        .request(CtlOp::Backup, br#"{"profile":"nightly"}"#)
        .unwrap();
    assert_eq!(st, CtlStatus::Ok, "{}", String::from_utf8_lossy(&bk_body));
    let bk_json: JsonValue = serde_json::from_slice(&bk_body).unwrap();
    let archive_name = bk_json["archive_name"].as_str().unwrap().to_owned();
    assert!(archive_name.ends_with(".zbk"));
    assert!(bk_json["total_chunks"].as_u64().unwrap() >= 4);
    assert!(backup_dir.join(&archive_name).is_file());

    let verify_req = serde_json::json!({
        "profile": "nightly",
        "archive": archive_name,
    })
    .to_string();
    let (vst, vbody) = ctl
        .request(CtlOp::BackupVerify, verify_req.as_bytes())
        .unwrap();
    assert_eq!(vst, CtlStatus::Ok, "{}", String::from_utf8_lossy(&vbody));
    let vjson: JsonValue = serde_json::from_slice(&vbody).unwrap();
    assert_eq!(vjson["master_sha256_hex"], bk_json["master_sha256_hex"]);

    let mut tampered = fs::read(backup_dir.join(&archive_name)).unwrap();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    fs::write(backup_dir.join("tampered.zbk"), &tampered).unwrap();
    let (tst, _) = ctl
        .request(
            CtlOp::BackupVerify,
            br#"{"profile":"nightly","archive":"tampered.zbk"}"#,
        )
        .unwrap();
    assert_ne!(tst, CtlStatus::Ok);

    let (status_st, status_body) = ctl.request(CtlOp::Status, b"").unwrap();
    assert_eq!(status_st, CtlStatus::Ok);
    let status_json: JsonValue = serde_json::from_slice(&status_body).unwrap();
    assert!(status_json.get("pitr_archived_segments").is_some());
    assert!(status_json.get("pitr_archive_gaps").is_some());

    root.terminate();
    server.shutdown();
    fs::remove_dir_all(&orig_dir).unwrap();
    assert!(!orig_dir.exists());

    let target = LocalFsTarget::new(backup_dir.clone());
    let restore_rep = run_parallel_restore(
        &RestoreRequest {
            archive_name,
            base_archive: None,
            target_data_dir: restored_dir.clone(),
            namespace_filter: None,
            aead_key: Some(key_bytes),
            worker_threads: 2,
            pitr_to_tx: None,
            pitr_to_ts_ms: None,
        },
        &target,
    )
    .unwrap();
    assert!(restore_rep.restored_files >= 5);

    let restored_cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: restored_dir.clone(),
        cores: 2,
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
    let restored_srv = ZenonServer::start(restored_cfg).unwrap();
    let r_addr = restored_srv.listen_addr();

    let mut bob_restored = PgClient::connect(r_addr, "bob", "bob_pw", "ns_alpha").unwrap();
    let alpha_res = bob_restored.query("SELECT id, customer, total FROM orders ORDER BY id");
    assert_ok(&alpha_res, "bob SELECT ns_alpha after DR");
    assert_eq!(
        alpha_res.rows,
        vec![
            vec![Some("1".into()), Some("acme".into()), Some("1000".into())],
            vec![Some("2".into()), Some("globex".into()), Some("2500".into())],
        ]
    );
    bob_restored.terminate();

    let mut root_restored = PgClient::connect(r_addr, "root", "root_secret", "ns_beta").unwrap();
    let beta_res = root_restored.query("SELECT id, kind FROM events ORDER BY id");
    assert_ok(&beta_res, "root SELECT ns_beta after DR");
    assert_eq!(
        beta_res.rows,
        vec![
            vec![Some("100".into()), Some("login".into())],
            vec![Some("200".into()), Some("checkout".into())],
        ]
    );
    root_restored.terminate();

    let mut ops_restored = PgClient::connect(r_addr, "ops", "ops_pw", "system").unwrap();
    let bp_restored = ops_restored.query("SELECT name, encrypted FROM system.backup_profiles");
    assert_ok(&bp_restored, "ops SELECT backup_profiles after DR");
    assert_eq!(
        bp_restored.rows,
        vec![vec![Some("nightly".into()), Some("t".into())]]
    );
    ops_restored.terminate();

    restored_srv.shutdown();
    let _ = fs::remove_dir_all(&backup_dir);
    let _ = fs::remove_dir_all(&restored_dir);
}

#[derive(Default)]
struct MockS3State {
    objects: HashMap<String, Vec<u8>>,
    uploads: HashMap<String, (String, HashMap<usize, Vec<u8>>)>,
    sigv4_seen: usize,
    create_mpu_calls: usize,
    upload_part_calls: usize,
    complete_mpu_calls: usize,
    range_get_calls: usize,
    full_get_calls: usize,
}

fn spawn_mock_s3() -> (
    String,
    Arc<Mutex<MockS3State>>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let state = Arc::new(Mutex::new(MockS3State::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let st_clone = Arc::clone(&state);
    let stop_clone = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let st = Arc::clone(&st_clone);
                    thread::spawn(move || {
                        handle_mock_s3_conn(&mut stream, &st);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });
    (addr, state, stop, handle)
}

fn handle_mock_s3_conn(stream: &mut TcpStream, state: &Arc<Mutex<MockS3State>>) {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let Ok(n) = stream.read(&mut tmp) else {
            return;
        };
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let head = String::from_utf8_lossy(&raw[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = raw[header_end..].to_vec();
    if body.len() < content_len {
        let have = body.len();
        body.resize(content_len, 0);
        let _ = stream.read_exact(&mut body[have..content_len]);
    }

    let (path, query_str) = target.split_once('?').unwrap_or((target, ""));
    let mut query = HashMap::new();
    for pair in query_str.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        query.insert(k.to_string(), v.to_string());
    }

    let mut guard = state.lock().unwrap();
    if headers
        .get("authorization")
        .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256 "))
    {
        guard.sigv4_seen += 1;
    }

    let (status, resp_headers, resp_body): (&str, Vec<(&str, String)>, Vec<u8>) = match method {
        "POST" if query.contains_key("uploads") => {
            guard.create_mpu_calls += 1;
            let uid = format!("uid-{}", guard.create_mpu_calls);
            guard
                .uploads
                .insert(uid.clone(), (path.to_string(), HashMap::new()));
            (
                "200 OK",
                vec![],
                format!(
                    "<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>"
                )
                .into_bytes(),
            )
        }
        "PUT" if query.contains_key("uploadId") => {
            guard.upload_part_calls += 1;
            let uid = query.get("uploadId").unwrap();
            let pnum: usize = query.get("partNumber").unwrap().parse().unwrap();
            if let Some((_, map)) = guard.uploads.get_mut(uid) {
                map.insert(pnum, body);
            }
            let etag = format!("\"etag-{pnum}\"");
            ("200 OK", vec![("ETag", etag)], Vec::new())
        }
        "POST" if query.contains_key("uploadId") => {
            guard.complete_mpu_calls += 1;
            let uid = query.get("uploadId").unwrap();
            if let Some((obj_path, map)) = guard.uploads.remove(uid) {
                let mut pnums: Vec<usize> = map.keys().copied().collect();
                pnums.sort();
                let mut assembled = Vec::new();
                for p in pnums {
                    assembled.extend_from_slice(&map[&p]);
                }
                guard.objects.insert(obj_path, assembled);
            }
            (
                "200 OK",
                vec![],
                b"<CompleteMultipartUploadResult/>".to_vec(),
            )
        }
        "PUT" => {
            guard.objects.insert(path.to_string(), body);
            ("200 OK", vec![], Vec::new())
        }
        "HEAD" => match guard.objects.get(path) {
            Some(obj) => (
                "200 OK",
                vec![("Content-Length", obj.len().to_string())],
                Vec::new(),
            ),
            None => ("404 Not Found", vec![], Vec::new()),
        },
        "GET" => match guard.objects.get(path).cloned() {
            Some(obj) => {
                if let Some(range) = headers.get("range") {
                    guard.range_get_calls += 1;
                    let spec = range.strip_prefix("bytes=").unwrap();
                    let (s, e) = spec.split_once('-').unwrap();
                    let start: usize = s.parse().unwrap();
                    let end: usize = e.parse().unwrap();
                    ("206 Partial Content", vec![], obj[start..=end].to_vec())
                } else {
                    guard.full_get_calls += 1;
                    ("200 OK", vec![], obj)
                }
            }
            None => ("404 Not Found", vec![], Vec::new()),
        },
        _ => ("400 Bad Request", vec![], Vec::new()),
    };
    drop(guard);

    let mut resp = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
    let has_cl = resp_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    if !has_cl {
        resp.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
    }
    for (k, v) in resp_headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    let _ = stream.write_all(resp.as_bytes());
    if !resp_body.is_empty() {
        let _ = stream.write_all(&resp_body);
    }
    let _ = stream.flush();
}

#[test]
fn e2e_s3_multipart_backup_and_online_selective_ns_restore() {
    let data_dir = temp_dir("s3_online");
    let uds_path = data_dir.join("zenond.sock");
    let (s3_addr, s3_state, s3_stop, s3_handle) = spawn_mock_s3();
    let key_hex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        uds_socket: Some(uds_path.clone()),
        data_dir: data_dir.clone(),
        cores: 2,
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
        "USE NAMESPACE ns_alpha",
        "CREATE TABLE accounts (id BIGINT PRIMARY KEY, name TEXT, balance BIGINT)",
        "INSERT INTO accounts (id, name, balance) VALUES (1, 'alice', 4200), (2, 'charlie', 8800)",
        "USE NAMESPACE ns_beta",
        "CREATE TABLE metrics (id BIGINT PRIMARY KEY, val BIGINT)",
        "INSERT INTO metrics (id, val) VALUES (1, 10), (2, 20)",
        "USE NAMESPACE system",
    ] {
        assert_ok(&root.query(sql), sql);
    }

    let create_s3_sql = format!(
        "CREATE BACKUP PROFILE s3_prod TARGET 'http://{s3_addr}/zenon-bucket/prod' KEY '{key_hex}' S3_ACCESS 'ak' S3_SECRET 'sk' S3_REGION 'us-east-1'"
    );
    assert_ok(&root.query(&create_s3_sql), &create_s3_sql);

    let bp_view =
        root.query("SELECT name, target_kind, target_summary FROM system.backup_profiles");
    assert_ok(&bp_view, "SELECT s3_prod profile");
    assert_eq!(bp_view.rows[0][0].as_deref(), Some("s3_prod"));
    assert_eq!(bp_view.rows[0][1].as_deref(), Some("s3"));
    assert!(!bp_view.rows[0][2].as_deref().unwrap().contains("sk"));

    let mut ctl = UdsClient::connect(&uds_path).unwrap();
    let (st, bk_body) = ctl
        .request(CtlOp::Backup, br#"{"profile":"s3_prod"}"#)
        .unwrap();
    assert_eq!(st, CtlStatus::Ok, "{}", String::from_utf8_lossy(&bk_body));
    let bk_json: JsonValue = serde_json::from_slice(&bk_body).unwrap();
    let archive_name = bk_json["archive_name"].as_str().unwrap().to_owned();

    {
        let st_guard = s3_state.lock().unwrap();
        assert_eq!(st_guard.create_mpu_calls, 1);
        assert!(st_guard.upload_part_calls >= 1);
        assert_eq!(st_guard.complete_mpu_calls, 1);
        assert!(st_guard.sigv4_seen >= 3);
        assert_eq!(st_guard.objects.len(), 1);
    }

    let mut beta_cli = PgClient::connect(addr, "root", "root_secret", "ns_beta").unwrap();
    assert_ok(
        &root.query("DROP NAMESPACE ns_alpha"),
        "DROP NAMESPACE ns_alpha",
    );
    assert!(
        root.query("USE NAMESPACE ns_alpha")
            .error_sqlstate
            .is_some()
    );

    assert_ok(
        &beta_cli.query("INSERT INTO metrics (id, val) VALUES (3, 30)"),
        "live ns_beta write while ns_alpha dropped",
    );
    assert_eq!(
        beta_cli
            .query("SELECT id, val FROM metrics ORDER BY id")
            .rows
            .len(),
        3
    );

    let restore_req = serde_json::json!({
        "profile": "s3_prod",
        "archive": archive_name,
        "namespace": "ns_alpha",
    })
    .to_string();
    let (rst, rbody) = ctl
        .request(CtlOp::RestoreNamespace, restore_req.as_bytes())
        .unwrap();
    assert_eq!(rst, CtlStatus::Ok, "{}", String::from_utf8_lossy(&rbody));
    let rjson: JsonValue = serde_json::from_slice(&rbody).unwrap();
    assert_eq!(rjson["namespace"], "ns_alpha");
    assert!(rjson["restored_chunks"].as_u64().unwrap() >= 2);

    assert_ok(
        &root.query("USE NAMESPACE ns_alpha"),
        "USE restored ns_alpha",
    );
    let restored_alpha = root.query("SELECT id, name, balance FROM accounts ORDER BY id");
    assert_ok(&restored_alpha, "SELECT restored ns_alpha");
    assert_eq!(
        restored_alpha.rows,
        vec![
            vec![Some("1".into()), Some("alice".into()), Some("4200".into())],
            vec![
                Some("2".into()),
                Some("charlie".into()),
                Some("8800".into()),
            ],
        ]
    );

    assert_ok(
        &beta_cli.query("INSERT INTO metrics (id, val) VALUES (4, 40)"),
        "live ns_beta write after selective restore",
    );
    let beta_final = beta_cli.query("SELECT id, val FROM metrics ORDER BY id");
    assert_ok(&beta_final, "SELECT ns_beta final");
    assert_eq!(
        beta_final.rows,
        vec![
            vec![Some("1".into()), Some("10".into())],
            vec![Some("2".into()), Some("20".into())],
            vec![Some("3".into()), Some("30".into())],
            vec![Some("4".into()), Some("40".into())],
        ]
    );

    {
        let st_guard = s3_state.lock().unwrap();
        assert_eq!(st_guard.full_get_calls, 0);
        assert!(st_guard.range_get_calls >= 4);
    }

    beta_cli.terminate();
    root.terminate();
    server.shutdown();
    s3_stop.store(true, Ordering::Relaxed);
    s3_handle.join().unwrap();
    let _ = fs::remove_dir_all(&data_dir);
}
