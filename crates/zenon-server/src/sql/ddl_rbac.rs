use zenon_core::{ColType, NamespaceId, Result, StorageEnv, Value, ZenonError};
use zenon_identity::{ActorContext, IdentityEngine, IdentityOp, PermMask, decode_identity_op};
use zenon_planner::{OutputCol, Statement};
use zenon_pool::ZenonPoolManager;
use zenon_worker::ExecResult;

use crate::engine::ZenonEngine;
use crate::topology_runtime::NativeForwardConn;

pub(crate) fn rbac_ok_result(tag: &'static str) -> ExecResult {
    ExecResult {
        columns: Vec::new(),
        rows: Vec::new(),
        rows_affected: 0,
        command_tag: tag.into(),
        batches_yielded: 0,
    }
}

pub(crate) fn exec_show_roles(
    identity: &IdentityEngine,
    actor: &ActorContext,
) -> Result<ExecResult> {
    let roles = identity.list_visible_roles(actor)?;
    let rows = roles
        .into_iter()
        .map(|r| {
            vec![
                Value::Int64(i64::from(r.role_id.0)),
                Value::Text(if r.is_tenant { "tenant" } else { "global" }.into()),
                Value::Int64(i64::from(r.tenant_id)),
                Value::Text(r.role_name),
                Value::Text(format!("0x{:016x}", r.base_mask.0)),
            ]
        })
        .collect::<Vec<_>>();
    let count = rows.len() as u64;
    Ok(ExecResult {
        columns: vec![
            OutputCol {
                name: "role_id".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "scope".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "tenant_id".into(),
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
        ],
        rows,
        rows_affected: count,
        command_tag: "SHOW ROLES".into(),
        batches_yielded: 0,
    })
}

pub(crate) fn exec_show_users(
    identity: &IdentityEngine,
    actor: &ActorContext,
) -> Result<ExecResult> {
    let users = identity.list_visible_users(actor)?;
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
        .collect::<Vec<_>>();
    let count = rows.len() as u64;
    Ok(ExecResult {
        columns: vec![
            OutputCol {
                name: "user_id".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "tenant_id".into(),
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
        ],
        rows,
        rows_affected: count,
        command_tag: "SHOW USERS".into(),
        batches_yielded: 0,
    })
}

pub(crate) fn identity_op_affected_tenant(
    identity: &IdentityEngine,
    op_bytes: &[u8],
) -> Option<u32> {
    let Ok(op) = decode_identity_op(op_bytes) else {
        return None;
    };
    match op {
        IdentityOp::CreateRole {
            role_id, tenant_id, ..
        }
        | IdentityOp::DropRole { role_id, tenant_id }
        | IdentityOp::GrantPerm {
            role_id, tenant_id, ..
        }
        | IdentityOp::RevokePerm {
            role_id, tenant_id, ..
        }
        | IdentityOp::CreateUser {
            role_id, tenant_id, ..
        } => {
            if role_id.is_global() {
                None
            } else {
                Some(tenant_id)
            }
        }
        IdentityOp::DropUser { user_id } | IdentityOp::ResetPassword { user_id, .. } => {
            let snap = identity.snapshot_guard();
            snap.user_slot(user_id).and_then(|u| {
                if u.role_id.is_global() {
                    None
                } else {
                    Some(u.tenant_id)
                }
            })
        }
        IdentityOp::BindUserNamespace { ns_id, .. }
        | IdentityOp::UnbindUserNamespace { ns_id, .. }
        | IdentityOp::PurgeNamespaceBindings { ns_id } => Some(ns_id),
    }
}

pub(crate) fn exec_rbac_ddl_standalone<E: StorageEnv>(
    identity: &IdentityEngine,
    engine: &ZenonEngine<E>,
    pool: &ZenonPoolManager<NativeForwardConn>,
    actor: &ActorContext,
    stmt: &Statement,
) -> Result<ExecResult> {
    match stmt {
        Statement::CreateRole(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let (rid, ep) =
                identity.create_role(actor, &s.name, s.is_tenant, tenant_id, s.level, mask)?;
            let affected = if rid.is_global() {
                None
            } else {
                Some(tenant_id)
            };
            pool.on_identity_epoch_change(ep, affected);
            Ok(rbac_ok_result("CREATE ROLE"))
        }
        Statement::DropRole(s) => {
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let ep = identity.drop_role(actor, role_id, tenant_id)?;
            let affected = if role_id.is_global() {
                None
            } else {
                Some(tenant_id)
            };
            pool.on_identity_epoch_change(ep, affected);
            Ok(rbac_ok_result("DROP ROLE"))
        }
        Statement::CreateUser(s) => {
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                actor.tenant_id
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.role_name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let (_, ep) =
                identity.create_user(actor, &s.username, &s.password, role_id, tenant_id)?;
            let affected = if role_id.is_global() {
                None
            } else {
                Some(tenant_id)
            };
            pool.on_identity_epoch_change(ep, affected);
            Ok(rbac_ok_result("CREATE USER"))
        }
        Statement::DropUser { username } => {
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let affected = snap.user_slot(user_id).and_then(|u| {
                if u.role_id.is_global() {
                    None
                } else {
                    Some(u.tenant_id)
                }
            });
            let ep = identity.drop_user(actor, user_id)?;
            pool.on_identity_epoch_change(ep, affected);
            Ok(rbac_ok_result("DROP USER"))
        }
        Statement::Grant(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.role_name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let table_id = match &s.table {
                Some(t) => Some(
                    engine
                        .table_id_by_name_in_ns(NamespaceId(actor.tenant_id), t)
                        .ok_or_else(|| {
                            ZenonError::NotFound(format!("table '{t}' does not exist"))
                        })?,
                ),
                None => None,
            };
            let ep = identity.grant_perm(actor, role_id, tenant_id, table_id, mask)?;
            let affected = if role_id.is_global() {
                None
            } else {
                Some(tenant_id)
            };
            pool.on_identity_epoch_change(ep, affected);
            Ok(rbac_ok_result("GRANT"))
        }
        Statement::Revoke(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.role_name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let table_id = match &s.table {
                Some(t) => Some(
                    engine
                        .table_id_by_name_in_ns(NamespaceId(actor.tenant_id), t)
                        .ok_or_else(|| {
                            ZenonError::NotFound(format!("table '{t}' does not exist"))
                        })?,
                ),
                None => None,
            };
            let ep = identity.revoke_perm(actor, role_id, tenant_id, table_id, mask)?;
            let affected = if role_id.is_global() {
                None
            } else {
                Some(tenant_id)
            };
            pool.on_identity_epoch_change(ep, affected);
            Ok(rbac_ok_result("REVOKE"))
        }
        Statement::ResetPassword { username, password } => {
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let affected = snap.user_slot(user_id).and_then(|u| {
                if u.role_id.is_global() {
                    None
                } else {
                    Some(u.tenant_id)
                }
            });
            let ep = identity.reset_password(actor, user_id, password)?;
            pool.on_identity_epoch_change(ep, affected);
            Ok(rbac_ok_result("ALTER USER"))
        }
        Statement::BindUserNamespace {
            ns_name,
            role_name,
            username,
        } => {
            let ns_id = engine
                .namespace_id_by_name(ns_name)
                .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let role_id = snap
                .resolve_role_id(role_name, Some(ns_id))
                .or_else(|| snap.resolve_role_id(role_name, None))
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let ep = identity.bind_user_namespace(actor, user_id, ns_id, role_id)?;
            pool.on_identity_epoch_change(ep, Some(ns_id));
            Ok(rbac_ok_result("GRANT NAMESPACE"))
        }
        Statement::UnbindUserNamespace { ns_name, username } => {
            let ns_id = engine
                .namespace_id_by_name(ns_name)
                .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let ep = identity.unbind_user_namespace(actor, user_id, ns_id)?;
            pool.on_identity_epoch_change(ep, Some(ns_id));
            Ok(rbac_ok_result("REVOKE NAMESPACE"))
        }
        _ => Err(ZenonError::InvalidSql("unsupported RBAC statement".into())),
    }
}

pub(crate) fn prepare_rbac_ddl_op<E: StorageEnv>(
    identity: &IdentityEngine,
    engine: &ZenonEngine<E>,
    actor: &ActorContext,
    stmt: &Statement,
) -> Result<(Vec<u8>, &'static str)> {
    match stmt {
        Statement::CreateRole(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let (_, op) = identity.prepare_create_role(
                actor,
                &s.name,
                s.is_tenant,
                tenant_id,
                s.level,
                mask,
            )?;
            Ok((op, "CREATE ROLE"))
        }
        Statement::DropRole(s) => {
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let op = identity.prepare_drop_role(actor, role_id, tenant_id)?;
            Ok((op, "DROP ROLE"))
        }
        Statement::CreateUser(s) => {
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                actor.tenant_id
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.role_name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let (_, op) = identity.prepare_create_user(
                actor,
                &s.username,
                &s.password,
                role_id,
                tenant_id,
            )?;
            Ok((op, "CREATE USER"))
        }
        Statement::DropUser { username } => {
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let op = identity.prepare_drop_user(actor, user_id)?;
            Ok((op, "DROP USER"))
        }
        Statement::Grant(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.role_name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let table_id = match &s.table {
                Some(t) => Some(
                    engine
                        .table_id_by_name_in_ns(NamespaceId(actor.tenant_id), t)
                        .ok_or_else(|| {
                            ZenonError::NotFound(format!("table '{t}' does not exist"))
                        })?,
                ),
                None => None,
            };
            let op = identity.prepare_grant_perm(actor, role_id, tenant_id, table_id, mask)?;
            Ok((op, "GRANT"))
        }
        Statement::Revoke(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.role_name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let table_id = match &s.table {
                Some(t) => Some(
                    engine
                        .table_id_by_name_in_ns(NamespaceId(actor.tenant_id), t)
                        .ok_or_else(|| {
                            ZenonError::NotFound(format!("table '{t}' does not exist"))
                        })?,
                ),
                None => None,
            };
            let op = identity.prepare_revoke_perm(actor, role_id, tenant_id, table_id, mask)?;
            Ok((op, "REVOKE"))
        }
        Statement::ResetPassword { username, password } => {
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let op = identity.prepare_reset_password(actor, user_id, password)?;
            Ok((op, "ALTER USER"))
        }
        Statement::BindUserNamespace {
            ns_name,
            role_name,
            username,
        } => {
            let ns_id = engine
                .namespace_id_by_name(ns_name)
                .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let role_id = snap
                .resolve_role_id(role_name, Some(ns_id))
                .or_else(|| snap.resolve_role_id(role_name, None))
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let op = identity.prepare_bind_user_namespace(actor, user_id, ns_id, role_id)?;
            Ok((op, "GRANT NAMESPACE"))
        }
        Statement::UnbindUserNamespace { ns_name, username } => {
            let ns_id = engine
                .namespace_id_by_name(ns_name)
                .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let op = identity.prepare_unbind_user_namespace(actor, user_id, ns_id)?;
            Ok((op, "REVOKE NAMESPACE"))
        }
        _ => Err(ZenonError::InvalidSql("unsupported RBAC statement".into())),
    }
}
