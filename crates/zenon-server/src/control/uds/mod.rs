mod ops;

use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use zenon_backup::BackupProfileRegistry;
use zenon_core::{BootstrapHardwareProfile, NamespaceId, Result, ZenonError};
use zenon_identity::IdentityEngine;
use zenon_observability::ObservabilityRuntime;
use zenon_pool::ZenonPoolManager;
use zenon_tls::{CertSerial, TlsEngine};
use zenon_topology::{NodeId, TopologyMode, TopologyWatch};
use zenon_transport::{CtlOp, CtlStatus, UdsListener};

use crate::runtime::logistics::max_tls_epoch;
use crate::runtime::server::AdminStats;
use crate::runtime::snapshot_bus::SnapshotPublisher;
use crate::runtime::writer::{EngineCmd, WriterWake};
use crate::topology_runtime::{LocalRaftView, NativeForwardConn, format_topology_json};
use zenon_engine::ReadSnapshot;

use ops::{
    handle_uds_backup, handle_uds_backup_verify, handle_uds_namespace_snapshot,
    handle_uds_restore_namespace,
};

pub(crate) struct UdsCtlServer {
    pub(crate) listener: UdsListener,
    pub(crate) conns: Vec<UnixStream>,
    pub(crate) req_buf: Vec<u8>,
    pub(crate) resp_scratch: Vec<u8>,
    pub(crate) node_id: NodeId,
    pub(crate) topology_mode: TopologyMode,
    pub(crate) cores: usize,
    pub(crate) data_dir: PathBuf,
    pub(crate) hardware: &'static BootstrapHardwareProfile,
    pub(crate) topology_watch: TopologyWatch,
    pub(crate) local_raft_view: Arc<LocalRaftView>,
    pub(crate) identity: Arc<IdentityEngine>,
    pub(crate) read_snapshot: Arc<SnapshotPublisher>,
    pub(crate) backup_profiles: Arc<Mutex<BackupProfileRegistry>>,
    pub(crate) pitr_archived_segments: Arc<AtomicU64>,
    pub(crate) pitr_archive_gaps: Arc<AtomicU64>,
    pub(crate) client_tls: Option<Arc<TlsEngine>>,
    pub(crate) peer_tls: Option<Arc<TlsEngine>>,
    pub(crate) observability: Arc<ObservabilityRuntime>,
}

pub(crate) fn query_admin_stats(
    cmd_tx: &mpsc::Sender<EngineCmd>,
    writer_wake: &WriterWake,
) -> Option<AdminStats> {
    let (tx, rx) = mpsc::sync_channel(1);
    if cmd_tx.send(EngineCmd::GetStats(tx)).is_err() {
        return None;
    }
    writer_wake.notify_always();
    rx.recv_timeout(Duration::from_secs(2)).ok()
}

fn parse_cert_serial_hex(raw: &str) -> Result<CertSerial> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let mut digits = [0u8; 40];
    let mut dlen = 0usize;
    for b in hex.bytes() {
        if b == b':' {
            continue;
        }
        let nibble = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => {
                return Err(ZenonError::InvalidArg(format!(
                    "invalid hex digit in certificate serial '{trimmed}'"
                )));
            }
        };
        if dlen >= digits.len() {
            return Err(ZenonError::InvalidArg(
                "certificate serial exceeds 20 bytes".into(),
            ));
        }
        digits[dlen] = nibble;
        dlen += 1;
    }
    if dlen == 0 {
        return Err(ZenonError::InvalidArg(
            "certificate serial must not be empty".into(),
        ));
    }
    let mut bytes = [0u8; 20];
    let mut blen = 0usize;
    let mut pos = 0usize;
    if dlen % 2 == 1 {
        bytes[0] = digits[0];
        blen = 1;
        pos = 1;
    }
    while pos < dlen {
        bytes[blen] = (digits[pos] << 4) | digits[pos + 1];
        blen += 1;
        pos += 2;
    }
    CertSerial::from_slice(&bytes[..blen])
}

fn ctl_error_json(msg: &str) -> Vec<u8> {
    serde_json::json!({ "error": msg }).to_string().into_bytes()
}

fn map_zenon_err_to_ctl(err: ZenonError) -> (CtlStatus, Vec<u8>, bool) {
    let status = match err {
        ZenonError::InvalidArg(_) | ZenonError::InvalidSql(_) | ZenonError::DuplicateKey(_) => {
            CtlStatus::InvalidArg
        }
        ZenonError::AuthFailed(_) => CtlStatus::Unauthorized,
        ZenonError::NotFound(_) => CtlStatus::NotFound,
        _ => CtlStatus::InternalError,
    };
    (status, ctl_error_json(&err.to_string()), false)
}

fn resolve_ctl_ns_id(snap: &ReadSnapshot, name_or_id: &str) -> Result<NamespaceId> {
    if let Some(id) = snap.ns_id_by_name(name_or_id) {
        return Ok(NamespaceId(id));
    }
    if let Ok(id) = name_or_id.parse::<u32>()
        && snap.namespaces.iter().any(|n| n.ns_id == id)
    {
        return Ok(NamespaceId(id));
    }
    Err(ZenonError::NotFound(format!(
        "namespace '{name_or_id}' not found"
    )))
}

pub(crate) fn handle_uds_ctl_op(
    op: CtlOp,
    payload: &[u8],
    ctl: &UdsCtlServer,
    cmd_tx: &mpsc::Sender<EngineCmd>,
    writer_wake: &WriterWake,
    forward_pool: &ZenonPoolManager<NativeForwardConn>,
    shutdown: &AtomicBool,
) -> (CtlStatus, Vec<u8>, bool) {
    match op {
        CtlOp::Ping => (CtlStatus::Ok, b"pong".to_vec(), false),
        CtlOp::Status => {
            let Some(stats) = query_admin_stats(cmd_tx, writer_wake) else {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("writer stats unavailable"),
                    false,
                );
            };
            let topo_mode = match ctl.topology_mode {
                TopologyMode::Standalone => "standalone",
                TopologyMode::Quorum => "quorum",
                TopologyMode::LocalAsync => "local_async",
            };
            let tls_epoch = max_tls_epoch(ctl.client_tls.as_deref(), ctl.peer_tls.as_deref());
            let identity_epoch = ctl.identity.snapshot_guard().epoch;
            let body = serde_json::json!({
                "status": "ok",
                "node_id": ctl.node_id.0,
                "topology_mode": topo_mode,
                "cores": ctl.cores,
                "pax_manifest_gen": stats.pax_manifest_gen,
                "boot_recovery_ms": stats.boot_recovery_ms,
                "tls_epoch": tls_epoch,
                "identity_epoch": identity_epoch,
                "pitr_archived_segments": ctl.pitr_archived_segments.load(Ordering::Acquire),
                "pitr_archive_gaps": ctl.pitr_archive_gaps.load(Ordering::Acquire),
            })
            .to_string()
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        CtlOp::Hardware => match serde_json::to_vec(ctl.hardware) {
            Ok(bytes) => (CtlStatus::Ok, bytes, false),
            Err(e) => (
                CtlStatus::InternalError,
                ctl_error_json(&e.to_string()),
                false,
            ),
        },
        CtlOp::Metrics => {
            let Some(stats) = query_admin_stats(cmd_tx, writer_wake) else {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("writer stats unavailable"),
                    false,
                );
            };
            match serde_json::to_vec(&stats) {
                Ok(bytes) => (CtlStatus::Ok, bytes, false),
                Err(e) => (
                    CtlStatus::InternalError,
                    ctl_error_json(&e.to_string()),
                    false,
                ),
            }
        }
        CtlOp::Topology => (
            CtlStatus::Ok,
            format_topology_json(&ctl.topology_watch, &ctl.local_raft_view).into_bytes(),
            false,
        ),
        CtlOp::IdentityEpoch => {
            let snap = ctl.identity.snapshot_guard();
            let body = format!(
                "{{\"epoch\":{},\"users\":{},\"global_roles\":{}}}",
                snap.epoch,
                snap.active_user_count(),
                snap.active_role_count(0),
            )
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        CtlOp::WalStats => {
            let Some(stats) = query_admin_stats(cmd_tx, writer_wake) else {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("writer stats unavailable"),
                    false,
                );
            };
            let body = serde_json::json!({
                "wal_reclaimed_segments": stats.wal_reclaimed_segments,
                "wal_preconverted_slots": stats.wal_preconverted_slots,
                "pax_checkpoint_lsn": stats.pax_checkpoint_lsn,
                "pax_manifest_gen": stats.pax_manifest_gen,
                "pitr_archived_segments": ctl.pitr_archived_segments.load(Ordering::Acquire),
                "pitr_archive_gaps": ctl.pitr_archive_gaps.load(Ordering::Acquire),
            })
            .to_string()
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        CtlOp::Seal => {
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx.send(EngineCmd::SealAll(tx)).is_err() {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("seal dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(sealed_tablets)) => {
                    let (manifest_gen, lsn) = query_admin_stats(cmd_tx, writer_wake)
                        .map_or((0, 0), |s| (s.pax_manifest_gen, s.pax_checkpoint_lsn));
                    let body = serde_json::json!({
                        "sealed_tablets": sealed_tablets,
                        "pax_manifest_gen": manifest_gen,
                        "pax_checkpoint_lsn": lsn,
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Ok(Err(e)) => (
                    CtlStatus::InternalError,
                    ctl_error_json(&e.to_string()),
                    false,
                ),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("seal timed out"),
                    false,
                ),
            }
        }
        CtlOp::Snapshot => {
            let Ok(name_raw) = std::str::from_utf8(payload) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("snapshot name must be valid UTF-8"),
                    false,
                );
            };
            let name = name_raw.trim();
            if name.is_empty() {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("snapshot name must not be empty"),
                    false,
                );
            }
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx
                .send(EngineCmd::CaptureSnapshot {
                    name: name.to_string(),
                    reply: tx,
                })
                .is_err()
            {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(manifest)) => match serde_json::to_vec(&manifest) {
                    Ok(bytes) => (CtlStatus::Ok, bytes, false),
                    Err(e) => (
                        CtlStatus::InternalError,
                        ctl_error_json(&e.to_string()),
                        false,
                    ),
                },
                Ok(Err(e)) => (
                    CtlStatus::InternalError,
                    ctl_error_json(&e.to_string()),
                    false,
                ),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot timed out"),
                    false,
                ),
            }
        }
        CtlOp::TransferLeader => {
            let Ok(raw) = std::str::from_utf8(payload) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("target node_id must be valid UTF-8"),
                    false,
                );
            };
            let trimmed = raw.trim();
            let target = if trimmed.is_empty() {
                None
            } else {
                match trimmed.parse::<u32>() {
                    Ok(id) if id > 0 => Some(NodeId(id)),
                    _ => {
                        return (
                            CtlStatus::InvalidArg,
                            ctl_error_json("invalid target node_id"),
                            false,
                        );
                    }
                }
            };
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx
                .send(EngineCmd::TransferLeader { target, reply: tx })
                .is_err()
            {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("transfer-leader dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(dst)) => {
                    let body = serde_json::json!({
                        "status": "transfer_initiated",
                        "target": dst.0,
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Ok(Err(ZenonError::InvalidArg(msg))) => {
                    (CtlStatus::InvalidArg, ctl_error_json(&msg), false)
                }
                Ok(Err(e)) => (
                    CtlStatus::InternalError,
                    ctl_error_json(&e.to_string()),
                    false,
                ),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("transfer-leader timed out"),
                    false,
                ),
            }
        }
        CtlOp::TlsReload => {
            let mut engines: Vec<&Arc<TlsEngine>> = Vec::with_capacity(2);
            for eng in [ctl.client_tls.as_ref(), ctl.peer_tls.as_ref()]
                .into_iter()
                .flatten()
            {
                if !engines.iter().any(|e| Arc::ptr_eq(e, eng)) {
                    engines.push(eng);
                }
            }
            if engines.is_empty() {
                return (
                    CtlStatus::Unsupported,
                    ctl_error_json("no TLS engines configured"),
                    false,
                );
            }
            for eng in engines {
                if let Err(e) = eng.reload_from_files() {
                    return (
                        CtlStatus::InternalError,
                        ctl_error_json(&e.to_string()),
                        false,
                    );
                }
            }
            let body = serde_json::json!({
                "reloaded": true,
                "client_tls_epoch": ctl.client_tls.as_deref().map_or(0, TlsEngine::epoch),
                "peer_tls_epoch": ctl.peer_tls.as_deref().map_or(0, TlsEngine::epoch),
            })
            .to_string()
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        CtlOp::TlsRevoke => {
            let Ok(raw) = std::str::from_utf8(payload) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("certificate serial must be valid UTF-8"),
                    false,
                );
            };
            let serial = match parse_cert_serial_hex(raw) {
                Ok(s) => s,
                Err(e) => {
                    return (CtlStatus::InvalidArg, ctl_error_json(&e.to_string()), false);
                }
            };
            let mut engines: Vec<&Arc<TlsEngine>> = Vec::with_capacity(2);
            for eng in [ctl.client_tls.as_ref(), ctl.peer_tls.as_ref()]
                .into_iter()
                .flatten()
            {
                if !engines.iter().any(|e| Arc::ptr_eq(e, eng)) {
                    engines.push(eng);
                }
            }
            if engines.is_empty() {
                return (
                    CtlStatus::Unsupported,
                    ctl_error_json("no TLS engines configured"),
                    false,
                );
            }
            for eng in engines {
                eng.revoke_serial(serial);
            }
            let _ = forward_pool.core().poison_matching(|_| true);
            let tls_epoch = max_tls_epoch(ctl.client_tls.as_deref(), ctl.peer_tls.as_deref());
            let body = serde_json::json!({
                "revoked": serial.to_hex(),
                "tls_epoch": tls_epoch,
            })
            .to_string()
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        CtlOp::Namespaces => {
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx.send(EngineCmd::ListNamespaces(tx)).is_err() {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("namespaces dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(2)) {
                Ok(namespaces) => {
                    let active_count = namespaces.iter().filter(|n| n.state == "Active").count();
                    let total_count = namespaces.len();
                    let body = serde_json::json!({
                        "active_count": active_count,
                        "total_count": total_count,
                        "namespaces": namespaces,
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("namespaces query timed out"),
                    false,
                ),
            }
        }
        CtlOp::Backup => handle_uds_backup(payload, ctl, cmd_tx, writer_wake),
        CtlOp::BackupVerify => handle_uds_backup_verify(payload, ctl),
        CtlOp::NamespaceSnapshot => {
            handle_uds_namespace_snapshot(payload, ctl, cmd_tx, writer_wake)
        }
        CtlOp::RestoreNamespace => handle_uds_restore_namespace(payload, ctl, cmd_tx, writer_wake),
        CtlOp::SlowLog => (
            CtlStatus::Ok,
            ctl.observability.slowlog.to_json().into_bytes(),
            false,
        ),
        CtlOp::Shutdown => {
            shutdown.store(true, Ordering::Release);
            writer_wake.notify_always();
            (CtlStatus::Ok, b"{\"shutting_down\":true}".to_vec(), true)
        }
    }
}
