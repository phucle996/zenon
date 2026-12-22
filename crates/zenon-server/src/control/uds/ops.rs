use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use serde::Deserialize;
use zenon_backup::{
    BackupRequest, RestoreRequest, TargetBackend, run_parallel_backup, run_parallel_restore,
    verify_backup,
};
use zenon_core::{CoreClock, NamespaceId, Result, ZenonError};
use zenon_identity::ActorContext;
use zenon_storage::{NamespaceQuota, decode_registry_bin, namespace_dir};
use zenon_transport::CtlStatus;

use crate::engine::wal_writer::{EngineCmd, WriterWake};

use super::{UdsCtlServer, ctl_error_json, map_zenon_err_to_ctl, resolve_ctl_ns_id};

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
    #[serde(default)]
    owner: Option<String>,
}

fn next_backup_id() -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed) & 0xfff;
    (CoreClock::wall_ms() << 12) | seq
}

pub(super) fn handle_uds_backup(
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

pub(super) fn handle_uds_backup_verify(
    payload: &[u8],
    ctl: &UdsCtlServer,
) -> (CtlStatus, Vec<u8>, bool) {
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

pub(super) fn handle_uds_namespace_snapshot(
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

pub(super) fn handle_uds_restore_namespace(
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
    if let Some(owner) = req.owner.as_deref()
        && let Err(e) = ctl
            .identity
            .validate_transfer_namespace_owner(&ActorContext::root(), owner)
    {
        return map_zenon_err_to_ctl(e);
    }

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
            if let Some(owner) = req.owner.as_deref()
                && let Err(e) = ctl.identity.transfer_namespace_owner(
                    &ActorContext::root(),
                    owner,
                    mounted_ns_id.0,
                )
            {
                return map_zenon_err_to_ctl(e);
            }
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
