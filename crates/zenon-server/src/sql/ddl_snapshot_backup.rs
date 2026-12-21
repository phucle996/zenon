use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use zenon_backup::{
    BackupProfile, BackupProfileRegistry, BackupTargetKind, DEFAULT_ARCHIVE_MAX_RAM_BYTES,
    DEFAULT_ARCHIVE_TIMEOUT_MS, DEFAULT_CHUNK_SIZE_BYTES, RedactedBackupProfile,
};
use zenon_core::{ColType, CoreClock, LinuxKernelEnv, NamespaceId, Result, Value, ZenonError};
use zenon_identity::{ActorContext, IdentityEngine, PermMask, RoleId, UserId};
use zenon_planner::{OutputCol, Statement};
use zenon_pool::ZenonPoolManager;
use zenon_storage::SYSTEM_NS_ID;
use zenon_worker::ExecResult;

use crate::engine::ZenonEngine;
use crate::sql::ddl_rbac::rbac_ok_result;
use crate::topology_runtime::NativeForwardConn;

fn parse_hex_32(hex: &str) -> Result<[u8; 32]> {
    let trimmed = hex.trim();
    let raw = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if raw.len() != 64 {
        return Err(ZenonError::InvalidArg(
            "AEAD key must be exactly 64 hex characters (32 bytes)".into(),
        ));
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

#[inline]
fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ZenonError::InvalidArg(
            "invalid hex character in key".into(),
        )),
    }
}

fn parse_backup_target_uri(
    uri: &str,
    s3_access: Option<&str>,
    s3_secret: Option<&str>,
    s3_region: Option<&str>,
) -> Result<BackupTargetKind> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err(ZenonError::InvalidArg(
            "backup target URI must not be empty".into(),
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("file://") {
        if rest.is_empty() {
            return Err(ZenonError::InvalidArg(
                "file:// backup target path is empty".into(),
            ));
        }
        return Ok(BackupTargetKind::LocalFs {
            path: rest.to_owned(),
        });
    }
    let s3_parsed = if let Some(rest) = trimmed.strip_prefix("s3://") {
        Some((rest, true))
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        Some((rest, true))
    } else {
        trimmed.strip_prefix("http://").map(|rest| (rest, false))
    };
    if let Some((rest, use_tls)) = s3_parsed {
        let (endpoint, path_part) = rest.split_once('/').ok_or_else(|| {
            ZenonError::InvalidArg(
                "S3 target URI requires <host[:port]>/<bucket>[/<prefix>]".into(),
            )
        })?;
        if endpoint.is_empty() {
            return Err(ZenonError::InvalidArg(
                "S3 target URI missing endpoint host".into(),
            ));
        }
        let (bucket, prefix_raw) = path_part.split_once('/').unwrap_or((path_part, ""));
        if bucket.is_empty() {
            return Err(ZenonError::InvalidArg(
                "S3 target URI missing bucket name".into(),
            ));
        }
        let access_key = s3_access
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ZenonError::InvalidArg("S3 backup target requires S3_ACCESS".into()))?;
        let secret_key = s3_secret
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ZenonError::InvalidArg("S3 backup target requires S3_SECRET".into()))?;
        let region = s3_region.filter(|s| !s.is_empty()).unwrap_or("us-east-1");
        return Ok(BackupTargetKind::S3 {
            endpoint: endpoint.to_owned(),
            bucket: bucket.to_owned(),
            prefix: prefix_raw.trim_matches('/').to_owned(),
            region: region.to_owned(),
            access_key: access_key.to_owned(),
            secret_key: secret_key.to_owned(),
            use_tls,
        });
    }
    if trimmed.contains("://") {
        return Err(ZenonError::InvalidArg(format!(
            "unsupported backup target scheme in '{trimmed}'"
        )));
    }
    Ok(BackupTargetKind::LocalFs {
        path: trimmed.to_owned(),
    })
}

fn check_snapshot_ns_access(
    identity: &IdentityEngine,
    auth_is_identity: bool,
    session_ns: NamespaceId,
    actor: &ActorContext,
    target_ns_id: u32,
    require_write: bool,
) -> Result<()> {
    if !auth_is_identity {
        return Ok(());
    }
    let id_snap = identity.snapshot_guard();
    let target_cache = id_snap
        .resolve_session_for_namespace(actor.user_id, target_ns_id)
        .map_err(|_| ZenonError::NotFound("namespace not found".into()))?;
    if !require_write {
        return Ok(());
    }
    if session_ns.0 == target_ns_id || session_ns.is_system() {
        let ok = target_cache.base_mask.contains_all(PermMask::CREATE_TABLE)
            || target_cache.base_mask.contains_all(PermMask::SYSTEM_ADMIN);
        if ok {
            return Ok(());
        }
    }
    Err(ZenonError::AuthFailed("permission denied".into()))
}

fn check_backup_profile_admin(
    identity: &IdentityEngine,
    auth_is_identity: bool,
    session_ns: NamespaceId,
    actor: &ActorContext,
) -> Result<()> {
    if !auth_is_identity {
        return Ok(());
    }
    if !session_ns.is_system() {
        return Err(ZenonError::AuthFailed(
            "backup profiles require system namespace".into(),
        ));
    }
    let id_snap = identity.snapshot_guard();
    let sys_cache = id_snap
        .resolve_session_for_namespace(actor.user_id, SYSTEM_NS_ID)
        .map_err(|_| ZenonError::AuthFailed("permission denied".into()))?;
    if !sys_cache.base_mask.contains_all(PermMask::BACKUP_ADMIN)
        && !sys_cache.base_mask.contains_all(PermMask::SYSTEM_ADMIN)
    {
        return Err(ZenonError::AuthFailed("permission denied".into()));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn exec_snapshot_backup_ddl(
    identity: &IdentityEngine,
    engine: &mut ZenonEngine<LinuxKernelEnv>,
    pool: &ZenonPoolManager<NativeForwardConn>,
    backup_profiles: &Mutex<BackupProfileRegistry>,
    backup_profiles_redacted: &ArcSwap<Vec<RedactedBackupProfile>>,
    auth_is_identity: bool,
    session_ns: NamespaceId,
    actor: &ActorContext,
    stmt: &Statement,
) -> Result<(ExecResult, bool)> {
    match stmt {
        Statement::SnapshotNamespace { ns_name, snap_name } => {
            let ns_id = engine
                .namespace_id_by_name(ns_name)
                .ok_or_else(|| ZenonError::NotFound(format!("namespace '{ns_name}' not found")))?;
            check_snapshot_ns_access(identity, auth_is_identity, session_ns, actor, ns_id, true)?;
            engine.snapshot_namespace(NamespaceId(ns_id), snap_name)?;
            Ok((rbac_ok_result("SNAPSHOT NAMESPACE"), true))
        }
        Statement::ShowSnapshots { ns_name } => {
            let (target_ns_id, resolved_name) = match ns_name {
                Some(name) => {
                    let id = engine.namespace_id_by_name(name).ok_or_else(|| {
                        ZenonError::NotFound(format!("namespace '{name}' not found"))
                    })?;
                    (id, name.to_ascii_lowercase())
                }
                None => {
                    let id = session_ns.0;
                    let name = engine
                        .list_namespaces()
                        .into_iter()
                        .find(|n| n.ns_id == id)
                        .map_or_else(|| format!("ns_{id}"), |n| n.name);
                    (id, name)
                }
            };
            check_snapshot_ns_access(
                identity,
                auth_is_identity,
                session_ns,
                actor,
                target_ns_id,
                false,
            )?;
            let snaps = engine.list_namespace_snapshots(NamespaceId(target_ns_id))?;
            let cols = vec![
                OutputCol {
                    name: "namespace".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "snapshot_name".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "manifest_gen".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "pax_file_count".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "total_bytes".into(),
                    col_type: ColType::Int64,
                },
            ];
            let rows: Vec<Vec<Value>> = snaps
                .into_iter()
                .map(|s| {
                    vec![
                        Value::Text(resolved_name.clone()),
                        Value::Text(s.name),
                        Value::Int64(s.manifest_gen as i64),
                        Value::Int64(s.pax_file_count as i64),
                        Value::Int64(s.total_bytes as i64),
                    ]
                })
                .collect();
            let count = rows.len() as u64;
            Ok((
                ExecResult {
                    columns: cols,
                    rows,
                    rows_affected: count,
                    command_tag: format!("SELECT {count}"),
                    batches_yielded: 0,
                },
                false,
            ))
        }
        Statement::RollbackSnapshot { ns_name, snap_name } => {
            let ns_id = engine
                .namespace_id_by_name(ns_name)
                .ok_or_else(|| ZenonError::NotFound(format!("namespace '{ns_name}' not found")))?;
            check_snapshot_ns_access(identity, auth_is_identity, session_ns, actor, ns_id, true)?;
            engine.rollback_namespace_snapshot(NamespaceId(ns_id), snap_name)?;
            Ok((rbac_ok_result("ROLLBACK NAMESPACE"), true))
        }
        Statement::CloneNamespace {
            src_ns,
            snap_name,
            dst_ns,
        } => {
            let src_ns_id = engine
                .namespace_id_by_name(src_ns)
                .ok_or_else(|| ZenonError::NotFound(format!("namespace '{src_ns}' not found")))?;
            check_snapshot_ns_access(
                identity,
                auth_is_identity,
                session_ns,
                actor,
                src_ns_id,
                true,
            )?;
            let dst_ns_id =
                engine.clone_namespace_snapshot(NamespaceId(src_ns_id), snap_name, dst_ns)?;
            if auth_is_identity {
                let bind_role = if actor.user_id == UserId::ROOT_USER_ID {
                    RoleId::ROOT
                } else {
                    actor.role_id
                };
                let ep = identity.bind_namespace_creator(actor.user_id, dst_ns_id.0, bind_role)?;
                pool.on_identity_epoch_change(ep, Some(dst_ns_id.0));
            }
            Ok((rbac_ok_result("CLONE NAMESPACE"), true))
        }
        Statement::DropSnapshot { ns_name, snap_name } => {
            let ns_id = engine
                .namespace_id_by_name(ns_name)
                .ok_or_else(|| ZenonError::NotFound(format!("namespace '{ns_name}' not found")))?;
            check_snapshot_ns_access(identity, auth_is_identity, session_ns, actor, ns_id, true)?;
            engine.drop_namespace_snapshot(NamespaceId(ns_id), snap_name)?;
            Ok((rbac_ok_result("DROP SNAPSHOT"), false))
        }
        Statement::CreateBackupProfile {
            name,
            target_uri,
            aead_key_hex,
            s3_access,
            s3_secret,
            s3_region,
            pitr_enabled,
            timeout_ms,
        } => {
            check_backup_profile_admin(identity, auth_is_identity, session_ns, actor)?;
            let target = parse_backup_target_uri(
                target_uri,
                s3_access.as_deref(),
                s3_secret.as_deref(),
                s3_region.as_deref(),
            )?;
            let aead_key = match aead_key_hex.as_deref() {
                Some(h) => Some(parse_hex_32(h)?),
                None => None,
            };
            let profile = BackupProfile {
                name: name.to_ascii_lowercase(),
                target,
                aead_key,
                zstd_level: 3,
                chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
                pitr_enabled: *pitr_enabled,
                archive_timeout_ms: timeout_ms.unwrap_or(DEFAULT_ARCHIVE_TIMEOUT_MS),
                archive_max_ram_bytes: DEFAULT_ARCHIVE_MAX_RAM_BYTES,
                created_at_ms: CoreClock::wall_ms(),
            };
            let mut reg = backup_profiles.lock().unwrap_or_else(|e| e.into_inner());
            reg.upsert(profile)?;
            backup_profiles_redacted.store(Arc::new(reg.list_redacted()));
            Ok((rbac_ok_result("CREATE BACKUP PROFILE"), false))
        }
        Statement::DropBackupProfile { name } => {
            check_backup_profile_admin(identity, auth_is_identity, session_ns, actor)?;
            let mut reg = backup_profiles.lock().unwrap_or_else(|e| e.into_inner());
            let removed = reg.remove(&name.to_ascii_lowercase())?;
            if !removed {
                return Err(ZenonError::NotFound(format!(
                    "backup profile '{name}' not found"
                )));
            }
            backup_profiles_redacted.store(Arc::new(reg.list_redacted()));
            Ok((rbac_ok_result("DROP BACKUP PROFILE"), false))
        }
        _ => Err(ZenonError::InvalidSql(
            "unsupported snapshot/backup DDL statement".into(),
        )),
    }
}
