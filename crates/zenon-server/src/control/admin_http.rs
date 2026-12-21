use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use zenon_core::{BootstrapHardwareProfile, ZenonError};
use zenon_identity::IdentityEngine;
use zenon_topology::{NodeId, TopologyWatch};

use crate::engine::wal_writer::{EngineCmd, WriterWake};
use crate::server::POLL_TIMEOUT_MS;
use crate::topology_runtime::{LocalRaftView, format_topology_json};

pub(crate) struct AdminHttpCtx {
    pub(crate) listener: TcpListener,
    pub(crate) pg_addr: SocketAddr,
    pub(crate) hardware: &'static BootstrapHardwareProfile,
    pub(crate) shutdown: Arc<AtomicBool>,
    pub(crate) cmd_tx: mpsc::Sender<EngineCmd>,
    pub(crate) writer_wake: Arc<WriterWake>,
    pub(crate) topology_watch: TopologyWatch,
    pub(crate) local_raft_view: Arc<LocalRaftView>,
    pub(crate) identity: Arc<IdentityEngine>,
}

pub(crate) fn run_admin_http(ctx: AdminHttpCtx) {
    let AdminHttpCtx {
        listener,
        pg_addr,
        hardware,
        shutdown,
        cmd_tx,
        writer_wake,
        topology_watch,
        local_raft_view,
        identity,
    } = ctx;
    let fd = listener.as_raw_fd();
    while !shutdown.load(Ordering::Acquire) {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd points to a single valid pollfd struct.
        let rc = unsafe { libc::poll(&mut pfd, 1, POLL_TIMEOUT_MS) };
        if rc <= 0 {
            continue;
        }
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let Ok((mut stream, _)) = listener.accept() else {
            continue;
        };
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

        let mut req_buf = [0u8; 2048];
        let Ok(n) = stream.read(&mut req_buf) else {
            continue;
        };
        if n == 0 {
            continue;
        }
        let req_str = String::from_utf8_lossy(&req_buf[..n]);
        let mut line = req_str.lines().next().unwrap_or("").split_whitespace();
        let method = line.next().unwrap_or("");
        let path = line.next().unwrap_or("");

        let (status, body) = match (method, path) {
            ("GET", "/health") => (
                "200 OK",
                format!("{{\"status\":\"ok\",\"listen\":\"{pg_addr}\"}}"),
            ),
            ("GET", "/hardware") => (
                "200 OK",
                serde_json::to_string(hardware).unwrap_or_else(|_| "{}".into()),
            ),
            ("GET", "/topology") => (
                "200 OK",
                format_topology_json(&topology_watch, &local_raft_view),
            ),
            ("GET", "/identity/epoch") => {
                let snap = identity.snapshot_guard();
                (
                    "200 OK",
                    format!(
                        "{{\"epoch\":{},\"users\":{},\"global_roles\":{}}}",
                        snap.epoch,
                        snap.active_user_count(),
                        snap.active_global_role_count(),
                    ),
                )
            }
            ("POST", "/transfer-leader") => {
                let target = req_str
                    .split_once("\r\n\r\n")
                    .and_then(|(_, b)| serde_json::from_str::<serde_json::Value>(b.trim()).ok())
                    .and_then(|v| v.get("target").and_then(|t| t.as_u64()))
                    .map(|id| NodeId(id as u32));
                let (tx, rx) = mpsc::sync_channel(1);
                if cmd_tx
                    .send(EngineCmd::TransferLeader { target, reply: tx })
                    .is_ok()
                {
                    writer_wake.notify_always();
                    match rx.recv_timeout(Duration::from_secs(5)) {
                        Ok(Ok(dst)) => (
                            "200 OK",
                            format!("{{\"status\":\"transfer_initiated\",\"target\":{}}}", dst.0),
                        ),
                        Ok(Err(ZenonError::TxConflict(msg))) => {
                            ("409 Conflict", format!("{{\"error\":\"{msg}\"}}"))
                        }
                        Ok(Err(e)) => ("400 Bad Request", format!("{{\"error\":\"{e}\"}}")),
                        Err(_) => (
                            "503 Service Unavailable",
                            "{\"error\":\"unavailable\"}".into(),
                        ),
                    }
                } else {
                    (
                        "503 Service Unavailable",
                        "{\"error\":\"unavailable\"}".into(),
                    )
                }
            }
            ("GET", "/metrics") => {
                let (tx, rx) = mpsc::sync_channel(1);
                if cmd_tx.send(EngineCmd::GetStats(tx)).is_ok() {
                    writer_wake.notify_always();
                    if let Ok(stats) = rx.recv_timeout(Duration::from_secs(2)) {
                        let json = serde_json::to_string(&stats).unwrap_or_else(|_| "{}".into());
                        ("200 OK", json)
                    } else {
                        (
                            "503 Service Unavailable",
                            "{\"error\":\"unavailable\"}".into(),
                        )
                    }
                } else {
                    (
                        "503 Service Unavailable",
                        "{\"error\":\"unavailable\"}".into(),
                    )
                }
            }
            ("POST", "/seal") => {
                let (tx, rx) = mpsc::sync_channel(1);
                if cmd_tx.send(EngineCmd::SealAll(tx)).is_ok() {
                    writer_wake.notify_always();
                    if let Ok(Ok(sealed)) = rx.recv_timeout(Duration::from_secs(5)) {
                        ("200 OK", format!("{{\"sealed_tablets\":{sealed}}}"))
                    } else {
                        (
                            "500 Internal Server Error",
                            "{\"error\":\"seal failed\"}".into(),
                        )
                    }
                } else {
                    (
                        "500 Internal Server Error",
                        "{\"error\":\"seal failed\"}".into(),
                    )
                }
            }
            ("POST", "/snapshot") => {
                let (tx, rx) = mpsc::sync_channel(1);
                if cmd_tx
                    .send(EngineCmd::CaptureSnapshot {
                        name: "admin_snapshot".into(),
                        reply: tx,
                    })
                    .is_ok()
                {
                    writer_wake.notify_always();
                    if let Ok(Ok(manifest)) = rx.recv_timeout(Duration::from_secs(5)) {
                        (
                            "200 OK",
                            format!(
                                "{{\"snapshot_id\":{},\"tables\":{}}}",
                                manifest.snapshot_id,
                                manifest.tables.len()
                            ),
                        )
                    } else {
                        (
                            "500 Internal Server Error",
                            "{\"error\":\"snapshot failed\"}".into(),
                        )
                    }
                } else {
                    (
                        "500 Internal Server Error",
                        "{\"error\":\"snapshot failed\"}".into(),
                    )
                }
            }
            _ => ("404 Not Found", "{\"error\":\"not found\"}".into()),
        };

        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    }
}
