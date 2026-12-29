use zenon_core::{CoreClock, NamespaceId, Result, StorageEnv, ZenonError};
use zenon_engine::{ReplicatedEntry, ZenonEngine};
use zenon_identity::{ActorContext, PermMask};
use zenon_planner::{AlterNamespaceAction, CreateNamespaceStmt, Statement};

use crate::ingress::ConnHandle;
use crate::sql::ddl_namespace::{NamespaceDdlCtx, exec_namespace_ddl_standalone};
use crate::sql::ddl_rbac::{prepare_rbac_ddl_op, rbac_ok_result};
use crate::topology_runtime::ClusterRuntime;

use super::super::apply::rebuild_and_publish;
use super::super::{ReplyMeta, WriterServices};
use super::meta::{MetaProposalTarget, submit_meta_identity_op};
use super::{ClusterBatchState, send_simple_reply};

pub(super) struct ClusterDdlReq<'a> {
    pub(super) worker_id: usize,
    pub(super) handle: ConnHandle,
    pub(super) ns_id: NamespaceId,
    pub(super) actor: &'a ActorContext,
    pub(super) stmt: &'a Statement,
    pub(super) meta: ReplyMeta,
    pub(super) now_ns: u64,
}

pub(super) fn handle_cluster_rbac_ddl<E: StorageEnv>(
    cl: &mut ClusterRuntime<E>,
    engine: &ZenonEngine<E>,
    svc: &WriterServices<'_>,
    req: ClusterDdlReq<'_>,
    state: &mut ClusterBatchState<'_>,
) {
    match prepare_rbac_ddl_op(svc.identity, engine, req.actor, req.stmt) {
        Ok((op_bytes, command_tag)) => {
            submit_meta_identity_op(
                cl,
                state.pending_meta_proposals,
                op_bytes,
                MetaProposalTarget {
                    worker_id: req.worker_id,
                    handle: req.handle,
                    meta: req.meta,
                    command_tag,
                },
                req.now_ns,
                state.reply_bus,
            );
        }
        Err(e) => {
            send_simple_reply(state.reply_bus, req.worker_id, req.handle, req.meta, Err(e));
        }
    }
}

pub(super) fn handle_cluster_namespace_ddl<E: StorageEnv + Send>(
    cl: &mut ClusterRuntime<E>,
    engine: &mut ZenonEngine<E>,
    svc: &WriterServices<'_>,
    req: ClusterDdlReq<'_>,
    state: &mut ClusterBatchState<'_>,
) -> bool {
    if let Statement::CreateNamespace(s) = req.stmt {
        return handle_create_namespace(cl, engine, svc, req, s, state);
    }
    if let Statement::AlterNamespace {
        name,
        action: AlterNamespaceAction::SetReplicas(rf),
    } = req.stmt
    {
        handle_alter_namespace_replicas(cl, engine, svc, req, name, *rf, state);
        return false;
    }
    if let Statement::AlterNamespace { name, action } = req.stmt
        && !matches!(
            action,
            AlterNamespaceAction::SetQuota { .. } | AlterNamespaceAction::SetReplicas(_)
        )
    {
        handle_alter_namespace_governance(cl, engine, svc, req, name, action, state);
        return false;
    }

    let drop_ns_id = if let Statement::DropNamespace { name, .. } = req.stmt {
        engine.namespace_id_by_name(name).map(NamespaceId)
    } else {
        None
    };
    let ddl_ctx = NamespaceDdlCtx {
        identity: svc.identity,
        pool: svc.forward_pool,
        backup_profiles: svc.backup_profiles,
        backup_profiles_redacted: svc.backup_profiles_redacted,
        auth_is_identity: svc.cfg.auth.is_identity(),
        session_ns: req.ns_id,
        actor: req.actor,
    };
    let reply_res = match exec_namespace_ddl_standalone(engine, &ddl_ctx, req.stmt) {
        Ok((exec_res, rebuild)) => {
            if let Some(dropped_ns) = drop_ns_id
                && rebuild
            {
                cl.drop_namespace_topology(dropped_ns, req.now_ns);
            }
            if rebuild {
                rebuild_and_publish(engine, state.snap);
            }
            Ok(exec_res)
        }
        Err(e) => Err(e),
    };
    send_simple_reply(
        state.reply_bus,
        req.worker_id,
        req.handle,
        req.meta,
        reply_res,
    );
    false
}

fn build_create_ns_quota(s: &CreateNamespaceStmt) -> zenon_storage::NamespaceQuota {
    let default_q = zenon_storage::NamespaceQuota::default();
    zenon_storage::NamespaceQuota {
        max_ram_bytes: s
            .max_ram_mb
            .map_or(default_q.max_ram_bytes, |mb| mb.saturating_mul(1024 * 1024)),
        max_disk_bytes: s
            .max_disk_mb
            .map_or(default_q.max_disk_bytes, |mb| mb.saturating_mul(1024 * 1024)),
        max_conns: s.max_conns.unwrap_or(default_q.max_conns),
        _pad: 0,
        max_wal_bytes_per_sec: default_q.max_wal_bytes_per_sec,
    }
}

fn handle_create_namespace<E: StorageEnv + Send>(
    cl: &mut ClusterRuntime<E>,
    engine: &mut ZenonEngine<E>,
    svc: &WriterServices<'_>,
    req: ClusterDdlReq<'_>,
    s: &CreateNamespaceStmt,
    state: &mut ClusterBatchState<'_>,
) -> bool {
    let mut proposed_any = false;
    let create_res: Result<Option<Vec<u8>>> = (|| {
        if !req.ns_id.is_system() {
            return Err(ZenonError::AuthFailed(
                "CREATE NAMESPACE requires system namespace (ns_id = 0)".into(),
            ));
        }
        let owner = if svc.cfg.auth.is_identity() {
            let name = s.owner.as_deref().ok_or_else(|| {
                ZenonError::InvalidSql(
                    "CREATE NAMESPACE requires OWNER <user> in identity mode".into(),
                )
            })?;
            svc.identity
                .validate_transfer_namespace_owner(req.actor, name)?;
            Some(name)
        } else {
            None
        };
        let quota = build_create_ns_quota(s);
        let ns_meta = engine.create_namespace(&s.name, s.ns_id, quota)?;
        if let Err(e) = cl.register_namespace_topology(
            NamespaceId(ns_meta.ns_id),
            s.name.clone(),
            s.shards,
            s.replicas,
            req.now_ns,
        ) {
            let _ = engine.drop_namespace(&s.name, true);
            return Err(e);
        }
        rebuild_and_publish(engine, state.snap);
        if cl.is_data_leader() {
            let commit_ts = engine.tx_manager().hlc().next_ts(CoreClock::wall_ms());
            let repl = ReplicatedEntry::Ddl {
                commit_ts,
                ns_id: 0,
                sql: format!("CREATE NAMESPACE {} ID {}", s.name, ns_meta.ns_id),
            };
            if cl.propose_replicated_deferred(&repl, req.now_ns).is_ok() {
                proposed_any = true;
            }
        }
        match owner {
            Some(name) => Ok(Some(svc.identity.prepare_transfer_namespace_owner(
                req.actor,
                name,
                ns_meta.ns_id,
            )?)),
            None => Ok(None),
        }
    })();

    match create_res {
        Ok(Some(op_bytes)) => {
            submit_meta_identity_op(
                cl,
                state.pending_meta_proposals,
                op_bytes,
                MetaProposalTarget {
                    worker_id: req.worker_id,
                    handle: req.handle,
                    meta: req.meta,
                    command_tag: "CREATE NAMESPACE",
                },
                req.now_ns,
                state.reply_bus,
            );
        }
        Ok(None) => {
            send_simple_reply(
                state.reply_bus,
                req.worker_id,
                req.handle,
                req.meta,
                Ok(rbac_ok_result("CREATE NAMESPACE")),
            );
        }
        Err(e) => {
            send_simple_reply(state.reply_bus, req.worker_id, req.handle, req.meta, Err(e));
        }
    }
    proposed_any
}

fn handle_alter_namespace_replicas<E: StorageEnv>(
    cl: &mut ClusterRuntime<E>,
    engine: &ZenonEngine<E>,
    svc: &WriterServices<'_>,
    req: ClusterDdlReq<'_>,
    name: &str,
    rf: u16,
    state: &mut ClusterBatchState<'_>,
) {
    let res = (|| {
        if !req.ns_id.is_system() {
            return Err(ZenonError::AuthFailed(
                "ALTER NAMESPACE requires system namespace (ns_id = 0)".into(),
            ));
        }
        let target_ns = engine
            .namespace_id_by_name(name)
            .ok_or_else(|| ZenonError::NotFound(format!("namespace '{name}' not found")))?;
        if target_ns == 0 {
            return Err(ZenonError::InvalidArg(
                "cannot alter system namespace".into(),
            ));
        }
        if svc.cfg.auth.is_identity() {
            svc.identity.check_ns_governance_authority(
                req.actor,
                target_ns,
                PermMask::SYSTEM_ADMIN,
            )?;
        }
        cl.alter_namespace_replicas(NamespaceId(target_ns), rf, req.now_ns)?;
        Ok(rbac_ok_result("ALTER NAMESPACE"))
    })();
    send_simple_reply(state.reply_bus, req.worker_id, req.handle, req.meta, res);
}

fn handle_alter_namespace_governance<E: StorageEnv>(
    cl: &mut ClusterRuntime<E>,
    engine: &ZenonEngine<E>,
    svc: &WriterServices<'_>,
    req: ClusterDdlReq<'_>,
    name: &str,
    action: &AlterNamespaceAction,
    state: &mut ClusterBatchState<'_>,
) {
    let prep_res: Result<Vec<u8>> = (|| {
        if !req.ns_id.is_system() {
            return Err(ZenonError::AuthFailed(
                "ALTER NAMESPACE requires system namespace (ns_id = 0)".into(),
            ));
        }
        if !svc.cfg.auth.is_identity() {
            return Err(ZenonError::InvalidSql(
                "ALTER NAMESPACE governance requires identity mode".into(),
            ));
        }
        let target_ns = engine
            .namespace_id_by_name(name)
            .ok_or_else(|| ZenonError::NotFound(format!("namespace '{name}' not found")))?;
        if target_ns == 0 {
            return Err(ZenonError::InvalidArg(
                "cannot alter system namespace".into(),
            ));
        }
        match action {
            AlterNamespaceAction::Suspend => {
                svc.identity
                    .prepare_set_namespace_suspended(req.actor, target_ns, true)
            }
            AlterNamespaceAction::Resume => {
                svc.identity
                    .prepare_set_namespace_suspended(req.actor, target_ns, false)
            }
            AlterNamespaceAction::GrantOwner(perms) => {
                let mask = PermMask::parse_perm_list(perms)?;
                svc.identity
                    .prepare_grant_owner_perm(req.actor, target_ns, mask)
            }
            AlterNamespaceAction::RevokeOwner(perms) => {
                let mask = PermMask::parse_perm_list(perms)?;
                svc.identity
                    .prepare_revoke_owner_perm(req.actor, target_ns, mask)
            }
            AlterNamespaceAction::ResetOwnerPassword(pw) => {
                svc.identity
                    .prepare_reset_owner_password(req.actor, target_ns, pw)
            }
            AlterNamespaceAction::TransferOwner(new_owner) => svc
                .identity
                .prepare_reassign_namespace_owner(req.actor, target_ns, new_owner),
            AlterNamespaceAction::SetQuota { .. } | AlterNamespaceAction::SetReplicas(_) => {
                unreachable!()
            }
        }
    })();

    match prep_res {
        Ok(op_bytes) => {
            submit_meta_identity_op(
                cl,
                state.pending_meta_proposals,
                op_bytes,
                MetaProposalTarget {
                    worker_id: req.worker_id,
                    handle: req.handle,
                    meta: req.meta,
                    command_tag: "ALTER NAMESPACE",
                },
                req.now_ns,
                state.reply_bus,
            );
        }
        Err(e) => {
            send_simple_reply(state.reply_bus, req.worker_id, req.handle, req.meta, Err(e));
        }
    }
}
