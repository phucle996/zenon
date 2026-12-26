use std::sync::Mutex;

use arc_swap::ArcSwap;
use zenon_backup::{BackupProfileRegistry, RedactedBackupProfile};
use zenon_core::{ColType, NamespaceId, Result, StorageEnv, Value, ZenonError};
use zenon_identity::{ActorContext, IdentityEngine, PermMask};
use zenon_planner::{AlterNamespaceAction, OutputCol, Statement};
use zenon_pool::ZenonPoolManager;
use zenon_storage::NamespaceQuota;
use zenon_worker::ExecResult;

use crate::ingress::WorkerCtx;
use crate::sql::ddl_rbac::rbac_ok_result;
use crate::sql::ddl_snapshot_backup::exec_snapshot_backup_ddl;
use crate::topology_runtime::NativeForwardConn;
use zenon_engine::{NamespaceSnapshotEntry, ZenonEngine};

pub(crate) struct NamespaceDdlCtx<'a> {
    pub(crate) identity: &'a IdentityEngine,
    pub(crate) pool: &'a ZenonPoolManager<NativeForwardConn>,
    pub(crate) backup_profiles: &'a Mutex<BackupProfileRegistry>,
    pub(crate) backup_profiles_redacted: &'a ArcSwap<Vec<RedactedBackupProfile>>,
    pub(crate) auth_is_identity: bool,
    pub(crate) session_ns: NamespaceId,
    pub(crate) actor: &'a ActorContext,
}

pub(crate) fn exec_namespace_ddl_standalone<E: StorageEnv>(
    engine: &mut ZenonEngine<E>,
    ctx: &NamespaceDdlCtx<'_>,
    stmt: &Statement,
) -> Result<(ExecResult, bool)> {
    match stmt {
        Statement::CreateNamespace(s) => {
            if !ctx.session_ns.is_system() {
                return Err(ZenonError::AuthFailed(
                    "CREATE NAMESPACE requires system namespace (ns_id = 0)".into(),
                ));
            }
            let owner = if ctx.auth_is_identity {
                let owner_name = s.owner.as_deref().ok_or_else(|| {
                    ZenonError::InvalidSql(
                        "CREATE NAMESPACE requires OWNER <user> in identity mode".into(),
                    )
                })?;
                ctx.identity
                    .validate_transfer_namespace_owner(ctx.actor, owner_name)?;
                Some(owner_name)
            } else {
                None
            };
            let default_q = NamespaceQuota::default();
            let quota = NamespaceQuota {
                max_ram_bytes: s
                    .max_ram_mb
                    .map_or(default_q.max_ram_bytes, |mb| mb.saturating_mul(1024 * 1024)),
                max_disk_bytes: s.max_disk_mb.map_or(default_q.max_disk_bytes, |mb| {
                    mb.saturating_mul(1024 * 1024)
                }),
                max_conns: s.max_conns.unwrap_or(default_q.max_conns),
                _pad: 0,
                max_wal_bytes_per_sec: default_q.max_wal_bytes_per_sec,
            };
            let meta = engine.create_namespace(&s.name, s.ns_id, quota)?;
            if let Some(owner_name) = owner {
                let ep = ctx
                    .identity
                    .transfer_namespace_owner(ctx.actor, owner_name, meta.ns_id)?;
                ctx.pool.on_identity_epoch_change(ep, Some(0));
                ctx.pool.on_identity_epoch_change(ep, Some(meta.ns_id));
            }
            Ok((rbac_ok_result("CREATE NAMESPACE"), true))
        }
        Statement::AlterNamespace { name, action } => {
            if !ctx.session_ns.is_system() {
                return Err(ZenonError::AuthFailed(
                    "ALTER NAMESPACE requires system namespace (ns_id = 0)".into(),
                ));
            }
            let ns_id = engine
                .namespace_id_by_name(name)
                .ok_or_else(|| ZenonError::NotFound(format!("namespace '{name}' not found")))?;
            if ns_id == 0 {
                return Err(ZenonError::InvalidArg(
                    "cannot alter system namespace".into(),
                ));
            }
            match action {
                AlterNamespaceAction::Suspend => {
                    if !ctx.auth_is_identity {
                        return Err(ZenonError::InvalidSql(
                            "ALTER NAMESPACE SUSPEND requires identity mode".into(),
                        ));
                    }
                    let ep = ctx
                        .identity
                        .set_namespace_suspended(ctx.actor, ns_id, true)?;
                    ctx.pool.poison_namespace(NamespaceId(ns_id));
                    ctx.pool.on_identity_epoch_change(ep, Some(ns_id));
                    Ok((rbac_ok_result("ALTER NAMESPACE"), true))
                }
                AlterNamespaceAction::Resume => {
                    if !ctx.auth_is_identity {
                        return Err(ZenonError::InvalidSql(
                            "ALTER NAMESPACE RESUME requires identity mode".into(),
                        ));
                    }
                    let ep = ctx
                        .identity
                        .set_namespace_suspended(ctx.actor, ns_id, false)?;
                    ctx.pool.on_identity_epoch_change(ep, Some(ns_id));
                    Ok((rbac_ok_result("ALTER NAMESPACE"), true))
                }
                AlterNamespaceAction::SetQuota {
                    max_ram_mb,
                    max_disk_mb,
                    max_conns,
                } => {
                    if ctx.auth_is_identity {
                        ctx.identity.check_ns_governance_authority(
                            ctx.actor,
                            ns_id,
                            PermMask::MANAGE_QUOTA,
                        )?;
                    }
                    let cur = engine.effective_ns_quota(NamespaceId(ns_id))?;
                    let quota = NamespaceQuota {
                        max_ram_bytes: max_ram_mb
                            .map_or(cur.max_ram_bytes, |mb| mb.saturating_mul(1024 * 1024)),
                        max_disk_bytes: max_disk_mb
                            .map_or(cur.max_disk_bytes, |mb| mb.saturating_mul(1024 * 1024)),
                        max_conns: max_conns.unwrap_or(cur.max_conns),
                        _pad: 0,
                        max_wal_bytes_per_sec: cur.max_wal_bytes_per_sec,
                    };
                    engine.set_namespace_quota(NamespaceId(ns_id), quota)?;
                    Ok((rbac_ok_result("ALTER NAMESPACE"), true))
                }
                AlterNamespaceAction::SetReplicas(rf) => {
                    if *rf != 1 {
                        return Err(ZenonError::InvalidArg(
                            "standalone mode only supports REPLICAS 1".into(),
                        ));
                    }
                    Ok((rbac_ok_result("ALTER NAMESPACE"), false))
                }
                AlterNamespaceAction::GrantOwner(perms) => {
                    if !ctx.auth_is_identity {
                        return Err(ZenonError::InvalidSql(
                            "ALTER NAMESPACE GRANT requires identity mode".into(),
                        ));
                    }
                    let mask = PermMask::parse_perm_list(perms)?;
                    let ep = ctx.identity.grant_owner_perm(ctx.actor, ns_id, mask)?;
                    ctx.pool.on_identity_epoch_change(ep, Some(ns_id));
                    Ok((rbac_ok_result("ALTER NAMESPACE"), false))
                }
                AlterNamespaceAction::RevokeOwner(perms) => {
                    if !ctx.auth_is_identity {
                        return Err(ZenonError::InvalidSql(
                            "ALTER NAMESPACE REVOKE requires identity mode".into(),
                        ));
                    }
                    let mask = PermMask::parse_perm_list(perms)?;
                    let ep = ctx.identity.revoke_owner_perm(ctx.actor, ns_id, mask)?;
                    ctx.pool.on_identity_epoch_change(ep, Some(ns_id));
                    Ok((rbac_ok_result("ALTER NAMESPACE"), false))
                }
                AlterNamespaceAction::ResetOwnerPassword(password) => {
                    if !ctx.auth_is_identity {
                        return Err(ZenonError::InvalidSql(
                            "ALTER NAMESPACE RESET OWNER PASSWORD requires identity mode".into(),
                        ));
                    }
                    let ep = ctx
                        .identity
                        .reset_owner_password(ctx.actor, ns_id, password)?;
                    ctx.pool.on_identity_epoch_change(ep, Some(ns_id));
                    Ok((rbac_ok_result("ALTER NAMESPACE"), false))
                }
                AlterNamespaceAction::TransferOwner(new_owner) => {
                    if !ctx.auth_is_identity {
                        return Err(ZenonError::InvalidSql(
                            "ALTER NAMESPACE TRANSFER OWNER requires identity mode".into(),
                        ));
                    }
                    let ep = ctx
                        .identity
                        .reassign_namespace_owner(ctx.actor, ns_id, new_owner)?;
                    ctx.pool.poison_namespace(NamespaceId(ns_id));
                    ctx.pool.on_identity_epoch_change(ep, Some(0));
                    ctx.pool.on_identity_epoch_change(ep, Some(ns_id));
                    Ok((rbac_ok_result("ALTER NAMESPACE"), false))
                }
            }
        }
        Statement::DropNamespace { name, if_exists } => {
            if !ctx.session_ns.is_system() {
                return Err(ZenonError::AuthFailed(
                    "DROP NAMESPACE requires system namespace (ns_id = 0)".into(),
                ));
            }
            if ctx.auth_is_identity
                && let Some(ns_id) = engine.namespace_id_by_name(name)
            {
                ctx.identity.check_ns_governance_authority(
                    ctx.actor,
                    ns_id,
                    PermMask::SYSTEM_ADMIN,
                )?;
            }
            let dropped = engine.drop_namespace(name, *if_exists)?;
            if let Some(ns_id) = dropped {
                ctx.pool.poison_namespace(ns_id);
                if ctx.auth_is_identity {
                    let ep = ctx.identity.purge_namespace(ns_id.0)?;
                    ctx.pool.on_identity_epoch_change(ep, Some(ns_id.0));
                }
            }
            Ok((rbac_ok_result("DROP NAMESPACE"), dropped.is_some()))
        }
        Statement::SnapshotNamespace { .. }
        | Statement::ShowSnapshots { .. }
        | Statement::RollbackSnapshot { .. }
        | Statement::CloneNamespace { .. }
        | Statement::DropSnapshot { .. }
        | Statement::CreateBackupProfile { .. }
        | Statement::DropBackupProfile { .. } => exec_snapshot_backup_ddl(engine, ctx, stmt),
        _ => Err(ZenonError::InvalidSql(
            "unsupported namespace DDL statement".into(),
        )),
    }
}

pub(crate) fn exec_show_namespaces_for_user(
    session_ns: NamespaceId,
    ctx: &WorkerCtx<'_>,
) -> Result<ExecResult> {
    let rsnap = ctx.snapshot();
    let visible: Vec<&NamespaceSnapshotEntry> = if session_ns.is_system() {
        rsnap.namespaces.iter().collect()
    } else {
        rsnap
            .namespaces
            .iter()
            .filter(|n| n.ns_id == session_ns.0)
            .collect()
    };

    let id_snap = ctx.identity.snapshot_guard();
    let rows: Vec<Vec<Value>> = visible
        .into_iter()
        .map(|n| {
            let state = if id_snap.is_ns_suspended(n.ns_id) {
                "Suspended".to_owned()
            } else {
                n.state.clone()
            };
            vec![
                Value::Int64(i64::from(n.ns_id)),
                Value::Text(n.name.clone()),
                Value::Text(state),
                Value::Int64(n.ram_bytes as i64),
                Value::Int64(n.pax_disk_bytes as i64),
            ]
        })
        .collect();
    let count = rows.len() as u64;
    Ok(ExecResult {
        columns: vec![
            OutputCol {
                name: "ns_id".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "name".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "state".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "ram_bytes".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "pax_disk_bytes".into(),
                col_type: ColType::Int64,
            },
        ],
        rows,
        rows_affected: count,
        command_tag: "SHOW NAMESPACES".into(),
        batches_yielded: 0,
    })
}
