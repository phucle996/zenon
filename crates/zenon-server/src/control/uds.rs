use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use arc_swap::ArcSwap;
use serde::Deserialize;
use zenon_backup::{
    BackupProfileRegistry, BackupRequest, RestoreRequest, TargetBackend, run_parallel_backup,
    run_parallel_restore, verify_backup,
};
use zenon_core::{BootstrapHardwareProfile, CoreClock, NamespaceId, Result, ZenonError};
use zenon_identity::IdentityEngine;
use zenon_pool::ZenonPoolManager;
use zenon_storage::{NamespaceQuota, decode_registry_bin, namespace_dir};
use zenon_tls::{CertSerial, TlsEngine};
use zenon_topology::{NodeId, TopologyMode, TopologyWatch};
use zenon_transport::{CtlOp, CtlStatus, UdsListener};

use crate::engine::ReadSnapshot;
use crate::engine::wal_writer::{EngineCmd, WriterWake};
use crate::logistics::max_tls_epoch;
use crate::server::AdminStats;
use crate::topology_runtime::{LocalRaftView, PgForwardConn, format_topology_json};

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
    pub(crate) read_snapshot: Arc<ArcSwap<ReadSnapshot>>,
    pub(crate) backup_profiles: Arc<Mutex<BackupProfileRegistry>>,
    pub(crate) pitr_archived_segments: Arc<AtomicU64>,
    pub(crate) pitr_archive_gaps: Arc<AtomicU64>,
    pub(crate) l4_tls: Option<Arc<TlsEngine>>,
    pub(crate) peer_tls: Option<Arc<TlsEngine>>,
    pub(crate) pg_tls: Option<Arc<TlsEngine>>,
}

#[derive(Deserialize)]
struct BackupCtlReq {
    profile: String,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    base_archive: Option<String>,
}

#[derive(Deserialize)]
struct BackupVerifyCtlReq {
    profile: String,
    archive: String,
}

#[derive(Deserialize)]
struct NamespaceSnapshotCtlReq {
    action: String,
    namespace: String,
    #[serde(default)]
    snapshot: Option<String>,
    #[serde(default)]
    target_namespace: Option<String>,
}

#[derive(Deserialize)]
struct RestoreNamespaceCtlReq {
    profile: String,
    archive: String,
    namespace: String,
    #[serde(default)]
    base_archive: Option<String>,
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

pub(crate) fn handle_uds_ctl_op(
    op: CtlOp,
    payload: &[u8],
    ctl: &UdsCtlServer,
    cmd_tx: &mpsc::Sender<EngineCmd>,
    writer_wake: &WriterWake,
    forward_pool: &ZenonPoolManager<PgForwardConn>,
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
            let tls_epoch = max_tls_epoch(
                ctl.l4_tls.as_deref(),
                ctl.peer_tls.as_deref(),
                ctl.pg_tls.as_deref(),
            );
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
                snap.active_global_role_count(),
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
            let mut engines: Vec<&Arc<TlsEngine>> = Vec::with_capacity(3);
            for eng in [
                ctl.l4_tls.as_ref(),
                ctl.peer_tls.as_ref(),
                ctl.pg_tls.as_ref(),
            ]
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
                "l4_tls_epoch": ctl.l4_tls.as_deref().map_or(0, TlsEngine::epoch),
                "peer_tls_epoch": ctl.peer_tls.as_deref().map_or(0, TlsEngine::epoch),
                "pg_tls_epoch": ctl.pg_tls.as_deref().map_or(0, TlsEngine::epoch),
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
            let mut engines: Vec<&Arc<TlsEngine>> = Vec::with_capacity(3);
            for eng in [
                ctl.l4_tls.as_ref(),
                ctl.peer_tls.as_ref(),
                ctl.pg_tls.as_ref(),
            ]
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
            let tls_epoch = max_tls_epoch(
                ctl.l4_tls.as_deref(),
                ctl.peer_tls.as_deref(),
                ctl.pg_tls.as_deref(),
            );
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
        CtlOp::Shutdown => {
            shutdown.store(true, Ordering::Release);
            writer_wake.notify_always();
            (CtlStatus::Ok, b"{\"shutting_down\":true}".to_vec(), true)
        }
    }
}

fn next_backup_id() -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed) & 0xfff;
    (CoreClock::wall_ms() << 12) | seq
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

fn handle_uds_backup(
    payload: &[u8],
    ctl: &UdsCtlServer,
    cmd_tx: &mpsc::Sender<EngineCmd>,
    writer_wake: &WriterWake,
) -> (CtlStatus, Vec<u8>, bool) {
    let req: BackupCtlReq = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => {
            return (
                CtlStatus::InvalidArg,
                ctl_error_json(&format!("invalid backup request JSON: {e}")),
                false,
            );
        }
    };
    let profile = {
        let reg = ctl
            .backup_profiles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reg.get(&req.profile.to_ascii_lowercase()).cloned()
    };
    let Some(profile) = profile else {
        return (
            CtlStatus::NotFound,
            ctl_error_json(&format!("backup profile '{}' not found", req.profile)),
            false,
        );
    };

    let ns_filter = match req.namespace.as_deref() {
        Some(ns_name) => {
            let snap = ctl.read_snapshot.load();
            match resolve_ctl_ns_id(&snap, ns_name) {
                Ok(id) => Some(id),
                Err(e) => return map_zenon_err_to_ctl(e),
            }
        }
        None => None,
    };

    let backup_id = next_backup_id();
    let (tx, rx) = mpsc::sync_channel(1);
    if cmd_tx
        .send(EngineCmd::PrepareBackupSnapshot {
            backup_id,
            namespace_filter: ns_filter,
            reply: tx,
        })
        .is_err()
    {
        return (
            CtlStatus::InternalError,
            ctl_error_json("backup snapshot dispatch failed"),
            false,
        );
    }
    writer_wake.notify_always();
    let view = match rx.recv_timeout(Duration::from_secs(30)) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return map_zenon_err_to_ctl(e),
        Err(_) => {
            return (
                CtlStatus::InternalError,
                ctl_error_json("backup snapshot preparation timed out"),
                false,
            );
        }
    };

    let target = TargetBackend::from_kind(&profile.target, ctl.cores);
    let backup_res = run_parallel_backup(
        &BackupRequest {
            data_dir: view.view_dir.clone(),
            backup_id,
            base_archive: req.base_archive,
            namespace_filter: view.namespace_filter,
            worker_threads: ctl.cores,
            zstd_level: profile.zstd_level,
            chunk_size_bytes: profile.chunk_size_bytes,
            aead_key: profile.aead_key,
            checkpoint_lsn: view.checkpoint_lsn,
        },
        &target,
    );

    let _ = std::fs::remove_dir_all(&view.view_dir);
    let _ = cmd_tx.send(EngineCmd::CleanupBackupSnapshots {
        snap_name: view.snap_name,
        ns_ids: view.snapshotted_ns_ids,
    });
    writer_wake.notify_always();

    match backup_res {
        Ok(report) => {
            let body = serde_json::json!({
                "backup_id": report.backup_id,
                "archive_name": report.archive_name,
                "total_chunks": report.total_chunks,
                "reused_chunks": report.reused_chunks,
                "raw_bytes": report.raw_bytes,
                "archive_bytes": report.archive_bytes,
                "elapsed_ms": report.elapsed_ms,
                "worker_threads": report.worker_threads,
                "master_sha256_hex": report.master_sha256_hex,
            })
            .to_string()
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        Err(e) => map_zenon_err_to_ctl(e),
    }
}

fn handle_uds_backup_verify(payload: &[u8], ctl: &UdsCtlServer) -> (CtlStatus, Vec<u8>, bool) {
    let req: BackupVerifyCtlReq = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => {
            return (
                CtlStatus::InvalidArg,
                ctl_error_json(&format!("invalid backup-verify request JSON: {e}")),
                false,
            );
        }
    };
    let profile = {
        let reg = ctl
            .backup_profiles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reg.get(&req.profile.to_ascii_lowercase()).cloned()
    };
    let Some(profile) = profile else {
        return (
            CtlStatus::NotFound,
            ctl_error_json(&format!("backup profile '{}' not found", req.profile)),
            false,
        );
    };

    let target = TargetBackend::from_kind(&profile.target, ctl.cores);
    match verify_backup(&req.archive, profile.aead_key, &target, ctl.cores) {
        Ok(report) => {
            let body = serde_json::json!({
                "archive_name": report.archive_name,
                "backup_id": report.backup_id,
                "chunk_count": report.chunk_count,
                "verified_chunks": report.verified_chunks,
                "reused_chunks": report.reused_chunks,
                "total_raw_bytes": report.total_raw_bytes,
                "master_sha256_hex": report.master_sha256_hex,
            })
            .to_string()
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        Err(e) => map_zenon_err_to_ctl(e),
    }
}

fn handle_uds_namespace_snapshot(
    payload: &[u8],
    ctl: &UdsCtlServer,
    cmd_tx: &mpsc::Sender<EngineCmd>,
    writer_wake: &WriterWake,
) -> (CtlStatus, Vec<u8>, bool) {
    let req: NamespaceSnapshotCtlReq = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => {
            return (
                CtlStatus::InvalidArg,
                ctl_error_json(&format!("invalid namespace-snapshot request JSON: {e}")),
                false,
            );
        }
    };
    let snap = ctl.read_snapshot.load();
    let ns_id = match resolve_ctl_ns_id(&snap, &req.namespace) {
        Ok(id) => id,
        Err(e) => return map_zenon_err_to_ctl(e),
    };

    match req.action.as_str() {
        "create" => {
            let Some(snap_name) = req.snapshot.filter(|s| !s.is_empty()) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("snapshot name is required for action 'create'"),
                    false,
                );
            };
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx
                .send(EngineCmd::SnapshotNamespaceHardlink {
                    ns_id,
                    name: snap_name.clone(),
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
            match rx.recv_timeout(Duration::from_secs(10)) {
                Ok(Ok(path)) => {
                    let body = serde_json::json!({
                        "action": "create",
                        "namespace": req.namespace,
                        "ns_id": ns_id.0,
                        "snapshot": snap_name,
                        "path": path.display().to_string(),
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Ok(Err(e)) => map_zenon_err_to_ctl(e),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot create timed out"),
                    false,
                ),
            }
        }
        "list" => {
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx
                .send(EngineCmd::ListNamespaceSnapshots { ns_id, reply: tx })
                .is_err()
            {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot list dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(snaps)) => {
                    let list: Vec<serde_json::Value> = snaps
                        .into_iter()
                        .map(|s| {
                            serde_json::json!({
                                "name": s.name,
                                "manifest_gen": s.manifest_gen,
                                "pax_file_count": s.pax_file_count,
                                "total_bytes": s.total_bytes,
                            })
                        })
                        .collect();
                    let body = serde_json::json!({
                        "action": "list",
                        "namespace": req.namespace,
                        "ns_id": ns_id.0,
                        "snapshots": list,
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Ok(Err(e)) => map_zenon_err_to_ctl(e),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot list timed out"),
                    false,
                ),
            }
        }
        "rollback" => {
            let Some(snap_name) = req.snapshot.filter(|s| !s.is_empty()) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("snapshot name is required for action 'rollback'"),
                    false,
                );
            };
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx
                .send(EngineCmd::RollbackNamespaceSnapshot {
                    ns_id,
                    name: snap_name.clone(),
                    reply: tx,
                })
                .is_err()
            {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot rollback dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(10)) {
                Ok(Ok(manifest_gen)) => {
                    let body = serde_json::json!({
                        "action": "rollback",
                        "namespace": req.namespace,
                        "ns_id": ns_id.0,
                        "snapshot": snap_name,
                        "manifest_gen": manifest_gen,
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Ok(Err(e)) => map_zenon_err_to_ctl(e),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot rollback timed out"),
                    false,
                ),
            }
        }
        "clone" => {
            let Some(snap_name) = req.snapshot.filter(|s| !s.is_empty()) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("snapshot name is required for action 'clone'"),
                    false,
                );
            };
            let Some(dst_ns) = req.target_namespace.filter(|s| !s.is_empty()) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("target_namespace is required for action 'clone'"),
                    false,
                );
            };
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx
                .send(EngineCmd::CloneNamespaceSnapshot {
                    src_ns_id: ns_id,
                    snap_name: snap_name.clone(),
                    dst_ns_name: dst_ns.clone(),
                    reply: tx,
                })
                .is_err()
            {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot clone dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(10)) {
                Ok(Ok(dst_ns_id)) => {
                    let body = serde_json::json!({
                        "action": "clone",
                        "namespace": req.namespace,
                        "snapshot": snap_name,
                        "target_namespace": dst_ns,
                        "target_ns_id": dst_ns_id.0,
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Ok(Err(e)) => map_zenon_err_to_ctl(e),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot clone timed out"),
                    false,
                ),
            }
        }
        "drop" => {
            let Some(snap_name) = req.snapshot.filter(|s| !s.is_empty()) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("snapshot name is required for action 'drop'"),
                    false,
                );
            };
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx
                .send(EngineCmd::DropNamespaceSnapshot {
                    ns_id,
                    name: snap_name.clone(),
                    reply: tx,
                })
                .is_err()
            {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot drop dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(())) => {
                    let body = serde_json::json!({
                        "action": "drop",
                        "namespace": req.namespace,
                        "ns_id": ns_id.0,
                        "snapshot": snap_name,
                        "dropped": true,
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Ok(Err(e)) => map_zenon_err_to_ctl(e),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot drop timed out"),
                    false,
                ),
            }
        }
        other => (
            CtlStatus::InvalidArg,
            ctl_error_json(&format!(
                "invalid snapshot action '{other}' (expected create|list|rollback|clone|drop)"
            )),
            false,
        ),
    }
}

fn handle_uds_restore_namespace(
    payload: &[u8],
    ctl: &UdsCtlServer,
    cmd_tx: &mpsc::Sender<EngineCmd>,
    writer_wake: &WriterWake,
) -> (CtlStatus, Vec<u8>, bool) {
    let req: RestoreNamespaceCtlReq = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => {
            return (
                CtlStatus::InvalidArg,
                ctl_error_json(&format!("invalid restore-namespace request JSON: {e}")),
                false,
            );
        }
    };
    let profile = {
        let reg = ctl
            .backup_profiles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reg.get(&req.profile.to_ascii_lowercase()).cloned()
    };
    let Some(profile) = profile else {
        return (
            CtlStatus::NotFound,
            ctl_error_json(&format!("backup profile '{}' not found", req.profile)),
            false,
        );
    };

    let target = TargetBackend::from_kind(&profile.target, ctl.cores);
    let stage_id = next_backup_id();
    let stage_root = ctl
        .data_dir
        .join(format!(".online_ns_restore_{stage_id:016x}"));
    let meta_stage = stage_root.join("sys_meta");
    let ns_stage = stage_root.join("ns_data");
    if let Err(e) = std::fs::create_dir_all(&meta_stage) {
        return map_zenon_err_to_ctl(ZenonError::Io(e));
    }

    let resolve_res: Result<(u32, String, NamespaceQuota)> = (|| {
        let _ = run_parallel_restore(
            &RestoreRequest {
                archive_name: req.archive.clone(),
                base_archive: req.base_archive.clone(),
                target_data_dir: meta_stage.clone(),
                namespace_filter: Some(NamespaceId::SYSTEM),
                aead_key: profile.aead_key,
                worker_threads: ctl.cores,
                pitr_to_tx: None,
                pitr_to_ts_ms: None,
            },
            &target,
        )?;
        let reg_path = meta_stage.join("namespaces/registry.bin");
        if reg_path.is_file() {
            let entries = decode_registry_bin(&std::fs::read(&reg_path)?)?;
            let lower = req.namespace.to_ascii_lowercase();
            if let Some(meta) = entries.iter().find(|m| m.name.eq_ignore_ascii_case(&lower)) {
                return Ok((meta.ns_id, meta.name.clone(), meta.quota));
            }
            if let Ok(parsed_id) = req.namespace.parse::<u32>()
                && let Some(meta) = entries.iter().find(|m| m.ns_id == parsed_id)
            {
                return Ok((meta.ns_id, meta.name.clone(), meta.quota));
            }
        }
        let snap = ctl.read_snapshot.load();
        if let Ok(live_id) = resolve_ctl_ns_id(&snap, &req.namespace) {
            return Ok((
                live_id.0,
                req.namespace.to_ascii_lowercase(),
                NamespaceQuota::default(),
            ));
        }
        Err(ZenonError::NotFound(format!(
            "namespace '{}' not found in archive '{}'",
            req.namespace, req.archive
        )))
    })();

    let (archived_ns_id, resolved_name, quota) = match resolve_res {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&stage_root);
            return map_zenon_err_to_ctl(e);
        }
    };

    let restore_res = run_parallel_restore(
        &RestoreRequest {
            archive_name: req.archive.clone(),
            base_archive: req.base_archive,
            target_data_dir: ns_stage.clone(),
            namespace_filter: Some(NamespaceId(archived_ns_id)),
            aead_key: profile.aead_key,
            worker_threads: ctl.cores,
            pitr_to_tx: None,
            pitr_to_ts_ms: None,
        },
        &target,
    );
    let report = match restore_res {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&stage_root);
            return map_zenon_err_to_ctl(e);
        }
    };

    let staged_ns_dir = namespace_dir(&ns_stage, archived_ns_id);
    let (tx, rx) = mpsc::sync_channel(1);
    if cmd_tx
        .send(EngineCmd::MountRestoredNamespace {
            ns_name: resolved_name.clone(),
            archived_ns_id,
            quota,
            staged_ns_dir,
            reply: tx,
        })
        .is_err()
    {
        let _ = std::fs::remove_dir_all(&stage_root);
        return (
            CtlStatus::InternalError,
            ctl_error_json("restore-namespace mount dispatch failed"),
            false,
        );
    }
    writer_wake.notify_always();
    let mount_res = rx.recv_timeout(Duration::from_secs(30));
    let _ = std::fs::remove_dir_all(&stage_root);

    match mount_res {
        Ok(Ok(mounted_ns_id)) => {
            let body = serde_json::json!({
                "archive_name": report.archive_name,
                "namespace": resolved_name,
                "ns_id": mounted_ns_id.0,
                "restored_files": report.restored_files,
                "restored_chunks": report.restored_chunks,
                "bytes_written": report.bytes_written,
                "elapsed_ms": report.elapsed_ms,
            })
            .to_string()
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        Ok(Err(e)) => map_zenon_err_to_ctl(e),
        Err(_) => (
            CtlStatus::InternalError,
            ctl_error_json("restore-namespace mount timed out"),
            false,
        ),
    }
}
