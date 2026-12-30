use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value as JsonValue;
use zenon_transport::{CtlOp, CtlStatus, UdsListener, read_ctl_frame, write_ctl_frame};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "zenonctl_e2e_{tag}_{}_{}_{}",
        std::process::id(),
        seq,
        nanos
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn zenonctl_bin() -> &'static str {
    env!("CARGO_BIN_EXE_zenonctl")
}

fn spawn_mock_ctl_server(listener: UdsListener, stop: Arc<AtomicBool>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut req_payload = Vec::new();
        let mut scratch = Vec::new();
        while !stop.load(Ordering::Acquire) {
            match listener.accept_verified() {
                Ok(Some((mut stream, _cred))) => {
                    while let Ok(hdr) = read_ctl_frame(&mut stream, &mut req_payload) {
                        let (status, body) = match hdr.op {
                            CtlOp::Ping => (CtlStatus::Ok, b"pong".to_vec()),
                            CtlOp::Status => (
                                CtlStatus::Ok,
                                b"{\"status\":\"ok\",\"node_id\":7,\"cores\":2}".to_vec(),
                            ),
                            CtlOp::Snapshot => {
                                let name = String::from_utf8_lossy(&req_payload);
                                if name == "fail_snap" {
                                    (
                                        CtlStatus::InvalidArg,
                                        b"{\"error\":\"bad snapshot\"}".to_vec(),
                                    )
                                } else {
                                    (
                                        CtlStatus::Ok,
                                        format!("{{\"snapshot\":\"{name}\"}}").into_bytes(),
                                    )
                                }
                            }
                            CtlOp::TransferLeader => {
                                let target = String::from_utf8_lossy(&req_payload);
                                (
                                    CtlStatus::Ok,
                                    format!(
                                        "{{\"status\":\"transfer_initiated\",\"target\":{target}}}"
                                    )
                                    .into_bytes(),
                                )
                            }
                            CtlOp::TlsReload => (
                                CtlStatus::Ok,
                                b"{\"reloaded\":true,\"l4_tls_epoch\":3}".to_vec(),
                            ),
                            CtlOp::TlsRevoke => {
                                let hex = String::from_utf8_lossy(&req_payload);
                                (
                                    CtlStatus::Ok,
                                    format!("{{\"revoked\":\"{hex}\",\"tls_epoch\":4}}")
                                        .into_bytes(),
                                )
                            }
                            CtlOp::Shutdown => {
                                (CtlStatus::Ok, b"{\"shutting_down\":true}".to_vec())
                            }
                            other => (
                                CtlStatus::Ok,
                                format!("{{\"op\":\"{}\"}}", other.as_str()).into_bytes(),
                            ),
                        };
                        if write_ctl_frame(&mut stream, hdr.op, status, &body, &mut scratch)
                            .is_err()
                        {
                            break;
                        }
                    }
                }
                Ok(None) => thread::sleep(Duration::from_millis(5)),
                Err(_) => continue,
            }
        }
    })
}

/// Proves `zenonctl config validate` validates valid TOML against hardware SOT and reports line-accurate errors on unknown keys.
#[test]
fn zenonctl_config_validate() {
    let dir = temp_dir("cfg_validate");
    let valid_path = dir.join("valid.toml");
    let invalid_path = dir.join("invalid.toml");

    fs::write(
        &valid_path,
        "[node]\nnode_id = 4\n[transport]\nlisten = \"127.0.0.1:5432\"\n",
    )
    .unwrap();
    let ok_out = Command::new(zenonctl_bin())
        .args(["config", "validate", valid_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(stdout.starts_with("OK "));
    assert!(stdout.contains("node_id=4"));
    assert!(stdout.contains("listen=127.0.0.1:5432"));

    fs::write(&invalid_path, "[node]\nunknown_key = 123\n").unwrap();
    let err_out = Command::new(zenonctl_bin())
        .args(["config", "validate", invalid_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(err_out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&err_out.stderr);
    assert!(stderr.contains("zenon.toml:2:"), "got stderr: {stderr}");

    let _ = fs::remove_dir_all(&dir);
}

/// Proves one-shot UDS control commands and piped `attach` REPL frames round-trip with accurate exit codes.
#[test]
fn zenonctl_oneshot_and_repl_attach() {
    let dir = temp_dir("oneshot_repl");
    let sock_path = dir.join("zenond.sock");
    let listener = UdsListener::bind(&sock_path).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let server = spawn_mock_ctl_server(listener, Arc::clone(&stop));

    let sock_str = sock_path.to_str().unwrap();

    let ping = Command::new(zenonctl_bin())
        .args(["--socket", sock_str, "ping"])
        .output()
        .unwrap();
    assert!(ping.status.success());
    assert_eq!(String::from_utf8_lossy(&ping.stdout).trim(), "pong");

    let status = Command::new(zenonctl_bin())
        .args(["--socket", sock_str, "status"])
        .output()
        .unwrap();
    assert!(status.status.success());
    let status_json: JsonValue = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status_json["node_id"], 7);

    let xfer = Command::new(zenonctl_bin())
        .args(["--socket", sock_str, "transfer-leader", "2"])
        .output()
        .unwrap();
    assert!(xfer.status.success());
    let xfer_json: JsonValue = serde_json::from_slice(&xfer.stdout).unwrap();
    assert_eq!(xfer_json["target"], 2);

    let revoke = Command::new(zenonctl_bin())
        .args(["--socket", sock_str, "tls", "revoke", "01020304"])
        .output()
        .unwrap();
    assert!(revoke.status.success());
    let revoke_json: JsonValue = serde_json::from_slice(&revoke.stdout).unwrap();
    assert_eq!(revoke_json["revoked"], "01020304");

    let fail_snap = Command::new(zenonctl_bin())
        .args(["--socket", sock_str, "snapshot", "fail_snap"])
        .output()
        .unwrap();
    assert_eq!(fail_snap.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&fail_snap.stderr).contains("invalid-arg"));

    let mut child = Command::new(zenonctl_bin())
        .args(["attach", sock_str])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(
                b"ping\nstatus\nsnapshot repl_snap\ntls reload\ntls revoke aabbcc\nhelp\nquit\n",
            )
            .unwrap();
    }
    let repl_out = child.wait_with_output().unwrap();
    assert!(
        repl_out.status.success(),
        "repl stderr: {}",
        String::from_utf8_lossy(&repl_out.stderr)
    );
    let lines: Vec<&str> = std::str::from_utf8(&repl_out.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(lines[0], "pong");
    let st_line: JsonValue = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(st_line["status"], "ok");
    let snap_line: JsonValue = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(snap_line["snapshot"], "repl_snap");
    let reload_line: JsonValue = serde_json::from_str(lines[3]).unwrap();
    assert_eq!(reload_line["reloaded"], true);
    let rev_line: JsonValue = serde_json::from_str(lines[4]).unwrap();
    assert_eq!(rev_line["revoked"], "aabbcc");
    assert!(lines[5].contains("Commands:"));

    stop.store(true, Ordering::Release);
    server.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `zenonctl connect` executes ZNW1 SQL, `/c` namespace switch, `/dt`, `/d`, transactions, and transactional `/notify`.
#[test]
fn zenonctl_connect_sql_and_stream() {
    let dir = temp_dir("connect_sql");
    let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    drop(sock);

    let cfg = zenon_server::ServerConfig {
        listen_addr: addr,
        data_dir: dir.join("data"),
        cores: 1,
        auth: zenon_server::AuthMode::Identity {
            root_password: "ctl_root_pw".into(),
        },
        ..zenon_server::ServerConfig::default()
    };
    let srv = zenon_server::ZenonServer::start(cfg).unwrap();

    let sys_uri = format!("zenon://root:ctl_root_pw@{addr}/system");
    let owner_perms =
        "SELECT, INSERT, UPDATE, DELETE, CREATE_TABLE, DROP_TABLE, WATCH, LISTEN, NOTIFY";
    for sql in [
        format!("CREATE ROLE demo_owner_role LEVEL 10 WITH PERMISSIONS {owner_perms}"),
        "CREATE USER demo_owner PASSWORD 'demo_pw' ROLE demo_owner_role".into(),
        "CREATE NAMESPACE demo OWNER demo_owner".into(),
    ] {
        let out = Command::new(zenonctl_bin())
            .args(["connect", &sys_uri, "-c", &sql])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "seed '{sql}' stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let uri = format!("zenon://demo_owner:demo_pw@{addr}/demo");
    let oneshot = Command::new(zenonctl_bin())
        .args([
            "connect",
            &uri,
            "-c",
            "CREATE TABLE items (id BIGINT PRIMARY KEY, name TEXT)",
        ])
        .output()
        .unwrap();
    assert!(
        oneshot.status.success(),
        "oneshot stderr: {}",
        String::from_utf8_lossy(&oneshot.stderr)
    );

    let mut shell = Command::new(zenonctl_bin())
        .args(["connect", &sys_uri])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = shell.stdin.take().unwrap();
        stdin
            .write_all(
                b"/c demo demo_owner demo_pw\n\
                  INSERT INTO items VALUES (1, 'alpha');\n\
                  /dt\n\
                  /d items\n\
                  SELECT id, name FROM items;\n\
                  BEGIN\n\
                  /notify jobs hello_ctl\n\
                  COMMIT\n\
                  /q\n",
            )
            .unwrap();
    }
    let out = shell.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "shell stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("items"), "stdout: {stdout}");
    assert!(stdout.contains("primary_key"), "stdout: {stdout}");
    assert!(stdout.contains("alpha"), "stdout: {stdout}");
    assert!(stdout.contains("NOTIFY STAGED"), "stdout: {stdout}");
    assert!(stdout.contains("COMMIT"), "stdout: {stdout}");

    srv.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
