use std::sync::Mutex;

use arc_swap::ArcSwap;
use zenon_backup::{BackupProfileRegistry, RedactedBackupProfile};
use zenon_core::{ColType, LinuxKernelEnv, NamespaceId, Result, Value, ZenonError};
use zenon_identity::{ActorContext, IdentityEngine, RoleId, UserId};
use zenon_planner::{OutputCol, Statement};
use zenon_pool::ZenonPoolManager;
use zenon_storage::{NamespaceQuota, SYSTEM_NS_ID};
use zenon_wire::ConnSlot;
use zenon_worker::ExecResult;

use crate::engine::{NamespaceSnapshotEntry, ZenonEngine};
use crate::ingress::{ConnAux, WorkerCtx};
use crate::sql::ddl_rbac::rbac_ok_result;
use crate::sql::ddl_snapshot_backup::exec_snapshot_backup_ddl;
use crate::topology_runtime::PgForwardConn;

#[allow(clippy::too_many_arguments)]
pub(crate) fn exec_namespace_ddl_standalone(
    identity: &IdentityEngine,
    engine: &mut ZenonEngine<LinuxKernelEnv>,
    pool: &ZenonPoolManager<PgForwardConn>,
    backup_profiles: &Mutex<BackupProfileRegistry>,
    backup_profiles_redacted: &ArcSwap<Vec<RedactedBackupProfile>>,
    auth_is_identity: bool,
    session_ns: NamespaceId,
    actor: &ActorContext,
    stmt: &Statement,
) -> Result<(ExecResult, bool)> {
    match stmt {
        Statement::CreateNamespace(s) => {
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
            if auth_is_identity {
                let bind_role = if actor.user_id == UserId::ROOT_USER_ID {
                    RoleId::ROOT
                } else {
                    actor.role_id
                };
                let ep = identity.bind_namespace_creator(actor.user_id, meta.ns_id, bind_role)?;
                pool.on_identity_epoch_change(ep, Some(meta.ns_id));
            }
            Ok((rbac_ok_result("CREATE NAMESPACE"), true))
        }
        Statement::DropNamespace { name, if_exists } => {
            let dropped = engine.drop_namespace(name, *if_exists)?;
            if let Some(ns_id) = dropped {
                pool.poison_namespace(ns_id);
                if auth_is_identity {
                    let ep = identity.purge_namespace_bindings(ns_id.0)?;
                    pool.on_identity_epoch_change(ep, Some(ns_id.0));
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
        | Statement::DropBackupProfile { .. } => exec_snapshot_backup_ddl(
            identity,
            engine,
            pool,
            backup_profiles,
            backup_profiles_redacted,
            auth_is_identity,
            session_ns,
            actor,
            stmt,
        ),
        _ => Err(ZenonError::InvalidSql(
            "unsupported namespace DDL statement".into(),
        )),
    }
}

pub(crate) fn exec_show_namespaces(slot: &ConnSlot, ctx: &WorkerCtx<'_>) -> Result<ExecResult> {
    let rsnap = ctx.read_snapshot.load();
    let visible: Vec<&NamespaceSnapshotEntry> = if ctx.cfg.auth.is_identity() {
        let id_snap = ctx.identity.snapshot_guard();
        let has_sys_global = id_snap
            .resolve_session_for_namespace(slot.identity.user_id, SYSTEM_NS_ID)
            .is_ok_and(|c| c.role_id.is_global());
        if has_sys_global {
            rsnap.namespaces.iter().collect()
        } else {
            let bound = id_snap.list_user_namespaces(slot.identity.user_id);
            rsnap
                .namespaces
                .iter()
                .filter(|n| bound.iter().any(|&(id, _)| id == n.ns_id))
                .collect()
        }
    } else {
        rsnap.namespaces.iter().collect()
    };

    let rows: Vec<Vec<Value>> = visible
        .into_iter()
        .map(|n| {
            vec![
                Value::Int64(i64::from(n.ns_id)),
                Value::Text(n.name.clone()),
                Value::Text(n.state.clone()),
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

pub(crate) fn exec_use_namespace(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &WorkerCtx<'_>,
    name: &str,
) -> Result<ExecResult> {
    if slot.tx_id.0 != 0 {
        return Err(ZenonError::InvalidSql(
            "cannot switch namespace inside a transaction".into(),
        ));
    }
    let rsnap = ctx.read_snapshot.load();
    let target_ns_id = rsnap
        .ns_id_by_name(name)
        .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
    let new_ns = NamespaceId(target_ns_id);

    if ctx.cfg.auth.is_identity() {
        let id_snap = ctx.identity.snapshot_guard();
        let new_cache = id_snap
            .resolve_session_for_namespace(slot.identity.user_id, target_ns_id)
            .map_err(|_| ZenonError::NotFound("namespace not found".into()))?;
        if slot.admitted && slot.tenant_id != new_ns {
            ctx.admission
                .admit_connection(new_ns)
                .map_err(|e| ZenonError::QuotaExceeded(e.to_string()))?;
            ctx.admission.release_connection(slot.tenant_id);
        }
        slot.tenant_id = new_ns;
        slot.identity = new_cache;
    } else {
        if slot.admitted && slot.tenant_id != new_ns {
            ctx.admission
                .admit_connection(new_ns)
                .map_err(|e| ZenonError::QuotaExceeded(e.to_string()))?;
            ctx.admission.release_connection(slot.tenant_id);
        }
        slot.tenant_id = new_ns;
    }

    slot.stmts.clear();
    slot.portals.clear();
    aux.stmt_output_cols.clear();
    Ok(rbac_ok_result("USE NAMESPACE"))
}
