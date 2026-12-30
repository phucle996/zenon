use std::sync::Mutex;

use arc_swap::ArcSwap;
use zenon_backup::{BackupProfileRegistry, RedactedBackupProfile};
use zenon_core::{ColType, NamespaceId, Result, StorageEnv, Value, ZenonError};
use zenon_identity::{ActorContext, IdentityEngine, PermMask};
use zenon_planner::{AlterNamespaceAction, OutputCol, Statement};
use zenon_pool::ZenonPoolManager;
use zenon_storage::NamespaceQuota;
use zenon_worker::ExecResult;

use crate::cluster::NativeForwardConn;
use crate::ingress::WorkerCtx;
use crate::sql::ddl_rbac::rbac_ok_result;
use crate::sql::ddl_snapshot_backup::exec_snapshot_backup_ddl;
use zenon_engine::{NamespaceSnapshotEntry, ZenonEngine};

#[inline]
pub(crate) fn build_namespace_quota(
    base: NamespaceQuota,
    max_ram_mb: Option<u64>,
    max_disk_mb: Option<u64>,
    max_conns: Option<u32>,
) -> NamespaceQuota {
    NamespaceQuota {
        max_ram_bytes: max_ram_mb.map_or(base.max_ram_bytes, |mb| mb.saturating_mul(1024 * 1024)),
        max_disk_bytes: max_disk_mb
            .map_or(base.max_disk_bytes, |mb| mb.saturating_mul(1024 * 1024)),
        max_conns: max_conns.unwrap_or(base.max_conns),
        _pad: 0,
        max_wal_bytes_per_sec: base.max_wal_bytes_per_sec,
    }
}

pub(crate) struct NamespaceDdlCtx<'a> {
    pub(crate) identity: &'a IdentityEngine,
    pub(crate) pool: &'a ZenonPoolManager<NativeForwardConn>,
    pub(crate) backup_profiles: &'a Mutex<BackupProfileRegistry>,
    pub(crate) backup_profiles_redacted: &'a ArcSwap<Vec<RedactedBackupProfile>>,
    pub(crate) auth_is_identity: bool,
    pub(crate) session_ns: NamespaceId,
    pub(crate) actor: &'a ActorContext,
}

pub(crate) fn validate_create_ns_owner<'a>(
    identity: &IdentityEngine,
    actor: &ActorContext,
    auth_is_identity: bool,
    owner: Option<&'a str>,
) -> Result<Option<&'a str>> {
    if !auth_is_identity {
        return Ok(None);
    }
    let owner_name = owner.ok_or_else(|| {
        ZenonError::InvalidSql("CREATE NAMESPACE requires OWNER <user> in identity mode".into())
    })?;
    identity.validate_transfer_namespace_owner(actor, owner_name)?;
    Ok(Some(owner_name))
}

pub(crate) fn prepare_ns_governance_op(
    identity: &IdentityEngine,
    actor: &ActorContext,
    auth_is_identity: bool,
    target_ns: u32,
    action: &AlterNamespaceAction,
) -> Result<Vec<u8>> {
    if !auth_is_identity {
        return Err(ZenonError::InvalidSql(
            "ALTER NAMESPACE governance requires identity mode".into(),
        ));
    }
    match action {
        AlterNamespaceAction::Suspend => {
            identity.prepare_set_namespace_suspended(actor, target_ns, true)
        }
        AlterNamespaceAction::Resume => {
            identity.prepare_set_namespace_suspended(actor, target_ns, false)
        }
        AlterNamespaceAction::GrantOwner(perms) => {
            let mask = PermMask::parse_perm_list(perms)?;
            identity.prepare_grant_owner_perm(actor, target_ns, mask)
        }
        AlterNamespaceAction::RevokeOwner(perms) => {
            let mask = PermMask::parse_perm_list(perms)?;
            identity.prepare_revoke_owner_perm(actor, target_ns, mask)
        }
        AlterNamespaceAction::ResetOwnerPassword(pw) => {
            identity.prepare_reset_owner_password(actor, target_ns, pw)
        }
        AlterNamespaceAction::TransferOwner(new_owner) => {
            identity.prepare_reassign_namespace_owner(actor, target_ns, new_owner)
        }
        AlterNamespaceAction::SetQuota { .. } | AlterNamespaceAction::SetReplicas(_) => {
            Err(ZenonError::InvalidSql(
                "unsupported namespace governance action".into(),
            ))
        }
    }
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
            let owner = validate_create_ns_owner(
                ctx.identity,
                ctx.actor,
                ctx.auth_is_identity,
                s.owner.as_deref(),
            )?;
            let quota = build_namespace_quota(
                NamespaceQuota::default(),
                s.max_ram_mb,
                s.max_disk_mb,
                s.max_conns,
            );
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
                    let quota = build_namespace_quota(cur, *max_ram_mb, *max_disk_mb, *max_conns);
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
                _ => {
                    let op = prepare_ns_governance_op(
                        ctx.identity,
                        ctx.actor,
                        ctx.auth_is_identity,
                        ns_id,
                        action,
                    )?;
                    let ep = ctx.identity.apply_replicated_op(&op)?;
                    if matches!(
                        action,
                        AlterNamespaceAction::Suspend | AlterNamespaceAction::TransferOwner(_)
                    ) {
                        ctx.pool.poison_namespace(NamespaceId(ns_id));
                    }
                    if matches!(action, AlterNamespaceAction::TransferOwner(_)) {
                        ctx.pool.on_identity_epoch_change(ep, Some(0));
                    }
                    ctx.pool.on_identity_epoch_change(ep, Some(ns_id));
                    let rebuild_snap = matches!(
                        action,
                        AlterNamespaceAction::Suspend | AlterNamespaceAction::Resume
                    );
                    Ok((rbac_ok_result("ALTER NAMESPACE"), rebuild_snap))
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

pub(crate) fn resolve_ns_id_from_str(
    rsnap: &zenon_engine::ReadSnapshot,
    raw: &str,
) -> Option<u32> {
    if let Some(id) = rsnap.ns_id_by_name(raw) {
        return Some(id);
    }
    if let Ok(id) = raw.parse::<u32>()
        && rsnap.namespaces.iter().any(|n| n.ns_id == id)
    {
        return Some(id);
    }
    None
}

pub(crate) fn build_namespaces_table(
    entries: &[NamespaceSnapshotEntry],
    filter_ns: Option<NamespaceId>,
    identity: &IdentityEngine,
) -> (Vec<OutputCol>, Vec<Vec<Value>>) {
    let id_snap = identity.snapshot_guard();
    let cols = vec![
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
    ];
    let rows = entries
        .iter()
        .filter(|n| filter_ns.is_none_or(|f| n.ns_id == f.0))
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
    (cols, rows)
}

pub(crate) fn exec_show_namespaces_for_user(
    session_ns: NamespaceId,
    ctx: &WorkerCtx<'_>,
) -> Result<ExecResult> {
    let filter = (!session_ns.is_system()).then_some(session_ns);
    let (columns, rows) =
        build_namespaces_table(&ctx.snapshot().namespaces, filter, ctx.identity);
    let rows_affected = rows.len() as u64;
    Ok(ExecResult {
        columns,
        rows,
        rows_affected,
        command_tag: "SHOW NAMESPACES".into(),
        batches_yielded: 0,
    })
}
