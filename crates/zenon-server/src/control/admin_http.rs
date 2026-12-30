use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use zenon_core::{BootstrapHardwareProfile, ZenonError};
use zenon_identity::IdentityEngine;
use zenon_raft::{NodeId, TopologyWatch};

use crate::cluster::{LocalRaftView, format_topology_json};
use crate::runtime::server::POLL_TIMEOUT_MS;
use crate::runtime::writer::{EngineCmd, WriterWake};

const MAX_ADMIN_HTTP_REQ_BYTES: usize = 64 * 1024;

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

fn json_err(msg: &str) -> String {
    serde_json::json!({ "error": msg }).to_string()
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if buf.len() >= MAX_ADMIN_HTTP_REQ_BYTES {
            return None;
        }
        let max_read = (MAX_ADMIN_HTTP_REQ_BYTES - buf.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..max_read]).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let header_str = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = header_str.lines();
    let mut req_line = lines.next()?.split_whitespace();
    let method = req_line.next()?.to_owned();
    let path = req_line.next()?.to_owned();

    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse::<usize>().ok()?;
            break;
        }
    }
    let body_start = header_end + 4;
    let total_needed = body_start.checked_add(content_len)?;
    if total_needed > MAX_ADMIN_HTTP_REQ_BYTES {
        return None;
    }
    while buf.len() < total_needed {
        let max_read = (total_needed - buf.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..max_read]).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Some((method, path, buf[body_start..total_needed].to_vec()))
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

        let Some((method, path, body_bytes)) = read_http_request(&mut stream) else {
            continue;
        };

        let (status, body) = match (method.as_str(), path.as_str()) {
            ("GET", "/health") => (
                "200 OK",
                serde_json::json!({
                    "status": "ok",
                    "listen": pg_addr.to_string(),
                })
                .to_string(),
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
                    serde_json::json!({
                        "epoch": snap.epoch,
                        "users": snap.active_user_count(),
                        "global_roles": snap.active_role_count(0),
                    })
                    .to_string(),
                )
            }
            ("POST", "/transfer-leader") => {
                let parsed_target: std::result::Result<Option<NodeId>, &'static str> =
                    if body_bytes.iter().all(u8::is_ascii_whitespace) {
                        Ok(None)
                    } else {
                        match serde_json::from_slice::<serde_json::Value>(&body_bytes) {
                            Ok(v) => match v.get("target") {
                                None | Some(serde_json::Value::Null) => Ok(None),
                                Some(t) => match t.as_u64() {
                                    Some(id) if id > 0 && id <= u64::from(u32::MAX) => {
                                        Ok(Some(NodeId(id as u32)))
                                    }
                                    _ => Err("target must be an integer in 1..=u32::MAX"),
                                },
                            },
                            Err(_) => Err("invalid JSON body"),
                        }
                    };
                match parsed_target {
                    Err(msg) => ("400 Bad Request", json_err(msg)),
                    Ok(target) => {
                        match crate::runtime::writer::call_writer_timeout(
                            &cmd_tx,
                            &writer_wake,
                            Duration::from_secs(5),
                            |reply| EngineCmd::TransferLeader { target, reply },
                        ) {
                            Some(Ok(dst)) => (
                                "200 OK",
                                serde_json::json!({
                                    "status": "transfer_initiated",
                                    "target": dst.0,
                                })
                                .to_string(),
                            ),
                            Some(Err(ZenonError::TxConflict(msg))) => {
                                ("409 Conflict", json_err(&msg))
                            }
                            Some(Err(e)) => ("400 Bad Request", json_err(&e.to_string())),
                            None => ("503 Service Unavailable", json_err("unavailable")),
                        }
                    }
                }
            }
            ("GET", "/metrics") => {
                if let Some(stats) = crate::runtime::writer::call_writer_timeout(
                    &cmd_tx,
                    &writer_wake,
                    Duration::from_secs(2),
                    EngineCmd::GetStats,
                ) {
                    let json = serde_json::to_string(&stats).unwrap_or_else(|_| "{}".into());
                    ("200 OK", json)
                } else {
                    ("503 Service Unavailable", json_err("unavailable"))
                }
            }
            ("POST", "/seal") => {
                if let Some(Ok(sealed)) = crate::runtime::writer::call_writer_timeout(
                    &cmd_tx,
                    &writer_wake,
                    Duration::from_secs(5),
                    EngineCmd::SealAll,
                ) {
                    (
                        "200 OK",
                        serde_json::json!({ "sealed_tablets": sealed }).to_string(),
                    )
                } else {
                    ("500 Internal Server Error", json_err("seal failed"))
                }
            }
            ("POST", "/snapshot") => {
                if let Some(Ok(manifest)) = crate::runtime::writer::call_writer_timeout(
                    &cmd_tx,
                    &writer_wake,
                    Duration::from_secs(5),
                    |reply| EngineCmd::CaptureSnapshot {
                        name: "admin_snapshot".into(),
                        reply,
                    },
                ) {
                    (
                        "200 OK",
                        serde_json::json!({
                            "snapshot_id": manifest.snapshot_id,
                            "tables": manifest.tables.len(),
                        })
                        .to_string(),
                    )
                } else {
                    ("500 Internal Server Error", json_err("snapshot failed"))
                }
            }
            _ => ("404 Not Found", json_err("not found")),
        };

        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    }
}
