use zenon_core::{ColType, NamespaceId, Result, StorageEnv, Value, ZenonError};
use zenon_identity::{ActorContext, IdentityEngine, IdentityOp, PermMask};
use zenon_planner::{OutputCol, Statement};
use zenon_pool::ZenonPoolManager;
use zenon_worker::ExecResult;

use crate::cluster::NativeForwardConn;
use zenon_engine::ZenonEngine;

pub(crate) fn rbac_ok_result(tag: &'static str) -> ExecResult {
    ExecResult {
        columns: Vec::new(),
        rows: Vec::new(),
        rows_affected: 0,
        command_tag: tag.into(),
        batches_yielded: 0,
    }
}

pub(crate) fn build_roles_table(
    identity: &IdentityEngine,
    actor: &ActorContext,
) -> Result<(Vec<OutputCol>, Vec<Vec<Value>>)> {
    let roles = identity.list_visible_roles(actor)?;
    let cols = vec![
        OutputCol {
            name: "role_id".into(),
            col_type: ColType::Int64,
        },
        OutputCol {
            name: "ns_id".into(),
            col_type: ColType::Int64,
        },
        OutputCol {
            name: "role_name".into(),
            col_type: ColType::Text,
        },
        OutputCol {
            name: "base_mask_hex".into(),
            col_type: ColType::Text,
        },
    ];
    let rows = roles
        .into_iter()
        .map(|r| {
            vec![
                Value::Int64(i64::from(r.role_id.0)),
                Value::Int64(i64::from(r.tenant_id)),
                Value::Text(r.role_name),
                Value::Text(format!("0x{:016x}", r.base_mask.0)),
            ]
        })
        .collect();
    Ok((cols, rows))
}

pub(crate) fn exec_show_roles(
    identity: &IdentityEngine,
    actor: &ActorContext,
) -> Result<ExecResult> {
    let (columns, rows) = build_roles_table(identity, actor)?;
    let rows_affected = rows.len() as u64;
    Ok(ExecResult {
        columns,
        rows,
        rows_affected,
        command_tag: "SHOW ROLES".into(),
        batches_yielded: 0,
    })
}

pub(crate) fn build_users_table(
    identity: &IdentityEngine,
    actor: &ActorContext,
) -> Result<(Vec<OutputCol>, Vec<Vec<Value>>)> {
    let users = identity.list_visible_users(actor)?;
    let cols = vec![
        OutputCol {
            name: "user_id".into(),
            col_type: ColType::Int64,
        },
        OutputCol {
            name: "ns_id".into(),
            col_type: ColType::Int64,
        },
        OutputCol {
            name: "role_id".into(),
            col_type: ColType::Int64,
        },
        OutputCol {
            name: "username".into(),
            col_type: ColType::Text,
        },
    ];
    let rows = users
        .into_iter()
        .map(|u| {
            vec![
                Value::Int64(i64::from(u.user_id.0)),
                Value::Int64(i64::from(u.tenant_id)),
                Value::Int64(i64::from(u.role_id.0)),
                Value::Text(u.username),
            ]
        })
        .collect();
    Ok((cols, rows))
}

pub(crate) fn exec_show_users(
    identity: &IdentityEngine,
    actor: &ActorContext,
) -> Result<ExecResult> {
    let (columns, rows) = build_users_table(identity, actor)?;
    let rows_affected = rows.len() as u64;
    Ok(ExecResult {
        columns,
        rows,
        rows_affected,
        command_tag: "SHOW USERS".into(),
        batches_yielded: 0,
    })
}

pub(crate) fn identity_op_affected_tenant(
    identity: &IdentityEngine,
    op: &IdentityOp,
) -> Option<u32> {
    match op {
        IdentityOp::CreateRole { tenant_id, .. }
        | IdentityOp::DropRole { tenant_id, .. }
        | IdentityOp::GrantPerm { tenant_id, .. }
        | IdentityOp::RevokePerm { tenant_id, .. }
        | IdentityOp::CreateUser { tenant_id, .. } => Some(*tenant_id),
        IdentityOp::DropUser { user_id } | IdentityOp::ResetPassword { user_id, .. } => identity
            .snapshot_guard()
            .user_slot(*user_id)
            .map(|u| u.tenant_id),
        IdentityOp::TransferNamespaceOwner { target_ns_id, .. } => Some(*target_ns_id),
        IdentityOp::ReassignNamespaceOwner { ns_id, .. }
        | IdentityOp::SetNamespaceSuspended { ns_id, .. }
        | IdentityOp::GrantOwnerPerm { ns_id, .. }
        | IdentityOp::RevokeOwnerPerm { ns_id, .. }
        | IdentityOp::PurgeNamespace { ns_id } => Some(*ns_id),
    }
}

pub(crate) fn exec_rbac_ddl_standalone<E: StorageEnv>(
    identity: &IdentityEngine,
    engine: &ZenonEngine<E>,
    pool: &ZenonPoolManager<NativeForwardConn>,
    actor: &ActorContext,
    stmt: &Statement,
) -> Result<ExecResult> {
    let (op_bytes, tag) = prepare_rbac_ddl_op(identity, engine, actor, stmt)?;
    let ep = identity.apply_replicated_op(&op_bytes)?;
    pool.on_identity_epoch_change(ep, Some(actor.tenant_id));
    Ok(rbac_ok_result(tag))
}

pub(crate) fn prepare_rbac_ddl_op<E: StorageEnv>(
    identity: &IdentityEngine,
    engine: &ZenonEngine<E>,
    actor: &ActorContext,
    stmt: &Statement,
) -> Result<(Vec<u8>, &'static str)> {
    let ns_id = actor.tenant_id;
    match stmt {
        Statement::CreateRole(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let (_, op) = identity.prepare_create_role(actor, &s.name, s.level, mask)?;
            Ok((op, "CREATE ROLE"))
        }
        Statement::DropRole(s) => {
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(ns_id, &s.name)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let op = identity.prepare_drop_role(actor, role_id)?;
            Ok((op, "DROP ROLE"))
        }
        Statement::CreateUser(s) => {
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(ns_id, &s.role_name)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let (_, op) = identity.prepare_create_user(actor, &s.username, &s.password, role_id)?;
            Ok((op, "CREATE USER"))
        }
        Statement::DropUser { username } => {
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id_in_ns(ns_id, username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let op = identity.prepare_drop_user(actor, user_id)?;
            Ok((op, "DROP USER"))
        }
        Statement::Grant(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(ns_id, &s.role_name)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let table_id = match &s.table {
                Some(t) => Some(
                    engine
                        .table_id_by_name_in_ns(NamespaceId(ns_id), t)
                        .ok_or_else(|| {
                            ZenonError::NotFound(format!("table '{t}' does not exist"))
                        })?,
                ),
                None => None,
            };
            let op = identity.prepare_grant_perm(actor, role_id, table_id, mask)?;
            Ok((op, "GRANT"))
        }
        Statement::Revoke(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(ns_id, &s.role_name)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let table_id = match &s.table {
                Some(t) => Some(
                    engine
                        .table_id_by_name_in_ns(NamespaceId(ns_id), t)
                        .ok_or_else(|| {
                            ZenonError::NotFound(format!("table '{t}' does not exist"))
                        })?,
                ),
                None => None,
            };
            let op = identity.prepare_revoke_perm(actor, role_id, table_id, mask)?;
            Ok((op, "REVOKE"))
        }
        Statement::ResetPassword { username, password } => {
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id_in_ns(ns_id, username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let op = identity.prepare_reset_password(actor, user_id, password)?;
            Ok((op, "ALTER USER"))
        }
        _ => Err(ZenonError::InvalidSql("unsupported RBAC statement".into())),
    }
}
