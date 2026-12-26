use std::collections::VecDeque;
use std::sync::{Arc, mpsc};

use hashbrown::HashSet;
use zenon_core::{CoreClock, NamespaceId, SpscRing, StorageEnv, TableId, ZenonError};
use zenon_identity::{IdentityEngine, IdentityOp, PermMask, decode_identity_op};
use zenon_planner::AlterNamespaceAction;
use zenon_pool::ZenonPoolManager;

use crate::runtime::server::EventFd;
use crate::runtime::stream_hub::StreamHub;
use crate::sql::ddl_namespace::{NamespaceDdlCtx, exec_namespace_ddl_standalone};
use crate::sql::ddl_rbac::{identity_op_affected_tenant, prepare_rbac_ddl_op, rbac_ok_result};
use crate::topology_runtime::{ClusterRuntime, ForwardReq, NativeForwardConn};
use zenon_engine::{ExportedTxBatch, ReplicatedEntry, SqlClusterKind, ZenonEngine};

use super::boxes::{BoxClientTarget, BoxWatchHub};
use super::locks::{LockWaiterTable, ParkedSqlWaiter, StreamLockTarget};
use super::{
    PendingMetaProposal, PendingProposal, PendingProposalKind, PendingRead, SnapshotSlot,
    WorkerReplyBus, WriteReply, WriteReq, WriterServices, flush_worker_signals,
    push_reply_to_worker,
};

pub(super) fn poll_cluster_and_meta<E: StorageEnv>(
    cl: &mut ClusterRuntime<E>,
    identity: &IdentityEngine,
    forward_pool: &ZenonPoolManager<NativeForwardConn>,
    pending_meta_proposals: &mut Vec<PendingMetaProposal>,
    reply_bus: &mut WorkerReplyBus<'_>,
) -> bool {
    let out_rings = reply_bus.out_rings;
    let out_efds = reply_bus.out_efds;
    let notify_workers = &mut *reply_bus.notify_workers;
    let mut did_work = false;
    let now_ns = CoreClock::now_ns();
    if cl.poll_and_step(now_ns) {
        did_work = true;
    }
    let id_ops = cl.drain_identity_ops();
    if !id_ops.is_empty() {
        did_work = true;
        for op_bytes in id_ops {
            let (affected_tenant, poison_ns) = match decode_identity_op(&op_bytes) {
                Ok(op) => {
                    let affected = identity_op_affected_tenant(identity, &op);
                    let poison = match op {
                        IdentityOp::SetNamespaceSuspended {
                            ns_id,
                            suspended: true,
                        }
                        | IdentityOp::ReassignNamespaceOwner { ns_id, .. }
                        | IdentityOp::PurgeNamespace { ns_id } => Some(NamespaceId(ns_id)),
                        _ => None,
                    };
                    (affected, poison)
                }
                Err(_) => (None, None),
            };
            let apply_res = identity.apply_replicated_op(&op_bytes);
            if let Ok(new_epoch) = apply_res {
                if let Some(pns) = poison_ns {
                    forward_pool.poison_namespace(pns);
                }
                forward_pool.on_identity_epoch_change(new_epoch, affected_tenant);
            }
            if let Some(pos) = pending_meta_proposals
                .iter()
                .position(|p| p.op_bytes == op_bytes)
            {
                let done = pending_meta_proposals.remove(pos);
                let reply_res = apply_res.map(|_| rbac_ok_result(done.command_tag));
                push_reply_to_worker(
                    done.worker_id,
                    WriteReply {
                        handle: done.handle,
                        meta: done.meta,
                        conn_tx: None,
                        tx_still_pending: false,
                        result: reply_res,
                    },
                    out_rings,
                    out_efds,
                    notify_workers,
                );
            }
        }
        flush_worker_signals(out_efds, notify_workers);
    }
    if !pending_meta_proposals.is_empty() {
        let now_coarse_ns = CoreClock::coarse_ns();
        let mut idx = 0usize;
        while idx < pending_meta_proposals.len() {
            if now_coarse_ns >= pending_meta_proposals[idx].deadline_ns {
                let expired = pending_meta_proposals.remove(idx);
                did_work = true;
                push_reply_to_worker(
                    expired.worker_id,
                    WriteReply {
                        handle: expired.handle,
                        meta: expired.meta,
                        conn_tx: None,
                        tx_still_pending: false,
                        result: Err(ZenonError::Timeout(
                            "meta-raft identity proposal timed out".into(),
                        )),
                    },
                    out_rings,
                    out_efds,
                    notify_workers,
                );
                continue;
            }
            if pending_meta_proposals[idx].lsn.is_none()
                && now_coarse_ns.saturating_sub(pending_meta_proposals[idx].last_send_ns)
                    >= 120_000_000
            {
                if cl.is_meta_leader() {
                    let bytes = pending_meta_proposals[idx].op_bytes.clone();
                    if let Ok((term, lsn)) = cl.propose_identity_op(bytes, now_ns) {
                        pending_meta_proposals[idx].lsn = Some((term, lsn));
                    }
                } else {
                    let _ = cl
                        .forward_identity_op_to_meta_leader(&pending_meta_proposals[idx].op_bytes);
                }
                pending_meta_proposals[idx].last_send_ns = now_coarse_ns;
            }
            idx += 1;
        }
        flush_worker_signals(out_efds, notify_workers);
    }
    did_work
}

pub(super) struct ClusterBatchState<'a> {
    pub(super) forward_tx: Option<&'a mpsc::Sender<ForwardReq>>,
    pub(super) max_staleness_ns: u64,
    pub(super) in_flight_raft_keys: &'a mut HashSet<(TableId, Vec<u8>)>,
    pub(super) pending_proposals: &'a mut VecDeque<PendingProposal>,
    pub(super) pending_meta_proposals: &'a mut Vec<PendingMetaProposal>,
    pub(super) pending_reads: &'a mut Vec<PendingRead>,
    pub(super) snap: &'a mut SnapshotSlot<'a>,
    pub(super) reply_bus: &'a mut WorkerReplyBus<'a>,
    pub(super) lock_waiters: &'a mut LockWaiterTable,
    pub(super) box_hub: &'a mut BoxWatchHub,
    pub(super) stream_hub: &'a StreamHub,
}

pub(super) fn submit_cluster_batch<E: StorageEnv + Send>(
    cl: &mut ClusterRuntime<E>,
    engine: &mut ZenonEngine<E>,
    svc: &WriterServices<'_>,
    batch: &mut Vec<WriteReq>,
    state: &mut ClusterBatchState<'_>,
) {
    let cfg = svc.cfg;
    let identity = svc.identity;
    let forward_pool = svc.forward_pool;
    let backup_profiles = svc.backup_profiles;
    let backup_profiles_redacted = svc.backup_profiles_redacted;
    let forward_tx = state.forward_tx;
    let max_staleness_ns = state.max_staleness_ns;
    let in_flight_raft_keys = &mut *state.in_flight_raft_keys;
    let pending_proposals = &mut *state.pending_proposals;
    let pending_meta_proposals = &mut *state.pending_meta_proposals;
    let pending_reads = &mut *state.pending_reads;
    let current_snap = &mut *state.snap.current;
    let read_snapshot = state.snap.published;
    let out_rings = state.reply_bus.out_rings;
    let out_efds = state.reply_bus.out_efds;
    let notify_workers = &mut *state.reply_bus.notify_workers;
    let lock_waiters = &mut *state.lock_waiters;
    let box_hub = &mut *state.box_hub;
    let stream_hub = state.stream_hub;
    let now_ns = CoreClock::now_ns();
    for req in batch.drain(..) {
        match req {
            WriteReq::AbortTx { tx_id } => {
                engine.abort_tx(tx_id);
            }
            WriteReq::ProducerConnect { ns_id, producer } => {
                engine.on_producer_connect(ns_id, producer);
            }
            WriteReq::ConnClosed {
                worker_id,
                handle,
                ns_id,
                producer,
                now_ns,
            } => {
                lock_waiters.on_conn_closed(engine, worker_id, handle, ns_id, producer, now_ns);
                box_hub.on_conn_closed(engine, stream_hub, worker_id, handle);
            }
            WriteReq::LockAcquire {
                worker_id,
                handle,
                ns_id,
                producer,
                stream_id,
                req,
            } => {
                lock_waiters.handle_lock_acquire(
                    engine,
                    stream_hub,
                    StreamLockTarget {
                        worker_id,
                        handle,
                        ns_id,
                        producer,
                        stream_id,
                    },
                    req,
                );
            }
            WriteReq::LockRelease {
                worker_id,
                handle,
                ns_id,
                producer,
                stream_id,
                req,
            } => {
                lock_waiters.handle_lock_release(
                    engine,
                    stream_hub,
                    StreamLockTarget {
                        worker_id,
                        handle,
                        ns_id,
                        producer,
                        stream_id,
                    },
                    req,
                );
            }
            WriteReq::LockCancel {
                worker_id,
                handle,
                ns_id,
                producer,
                stream_id,
                waiter_id,
            } => {
                lock_waiters.handle_lock_cancel(
                    engine,
                    stream_hub,
                    StreamLockTarget {
                        worker_id,
                        handle,
                        ns_id,
                        producer,
                        stream_id,
                    },
                    waiter_id,
                );
            }
            WriteReq::BoxPush {
                worker_id,
                handle,
                ns_id,
                producer,
                stream_id,
                req,
            } => {
                let _ = box_hub.handle_box_push(
                    engine,
                    stream_hub,
                    BoxClientTarget {
                        worker_id,
                        handle,
                        ns_id,
                        producer,
                        stream_id,
                    },
                    req,
                );
                box_hub.dispatch_ready_boxes(engine, stream_hub);
            }
            WriteReq::BoxWatchOpen {
                worker_id,
                handle,
                ns_id,
                producer,
                stream_id,
                req,
            } => {
                box_hub.handle_box_watch_open(
                    engine,
                    stream_hub,
                    BoxClientTarget {
                        worker_id,
                        handle,
                        ns_id,
                        producer,
                        stream_id,
                    },
                    req,
                );
            }
            WriteReq::BoxAck {
                worker_id,
                handle,
                ns_id,
                producer,
                stream_id,
                req,
            } => {
                let _ = box_hub.handle_box_ack(
                    engine,
                    stream_hub,
                    BoxClientTarget {
                        worker_id,
                        handle,
                        ns_id,
                        producer,
                        stream_id,
                    },
                    req,
                );
            }
            WriteReq::BoxWatchClose {
                worker_id,
                handle,
                ns_id,
                producer,
                stream_id,
                req,
            } => {
                box_hub.handle_box_watch_close(
                    engine,
                    stream_hub,
                    BoxClientTarget {
                        worker_id,
                        handle,
                        ns_id,
                        producer,
                        stream_id,
                    },
                    req,
                );
            }
            WriteReq::RbacDdl {
                worker_id,
                handle,
                actor,
                stmt,
                meta,
            } => match prepare_rbac_ddl_op(identity, engine, &actor, &stmt) {
                Ok((op_bytes, command_tag)) => {
                    submit_meta_identity_op(
                        cl,
                        pending_meta_proposals,
                        op_bytes,
                        MetaProposalTarget {
                            worker_id,
                            handle,
                            meta,
                            command_tag,
                        },
                        now_ns,
                        &mut WorkerReplyBus {
                            out_rings,
                            out_efds,
                            notify_workers,
                        },
                    );
                }
                Err(e) => {
                    push_reply_to_worker(
                        worker_id,
                        WriteReply {
                            handle,
                            meta,
                            conn_tx: None,
                            tx_still_pending: false,
                            result: Err(e),
                        },
                        out_rings,
                        out_efds,
                        notify_workers,
                    );
                }
            },
            WriteReq::NamespaceDdl {
                worker_id,
                handle,
                ns_id,
                actor,
                stmt,
                meta,
            } => {
                if let zenon_planner::Statement::CreateNamespace(ref s) = *stmt {
                    let create_res: zenon_core::Result<(u32, Option<Vec<u8>>)> = (|| {
                        if !ns_id.is_system() {
                            return Err(ZenonError::AuthFailed(
                                "CREATE NAMESPACE requires system namespace (ns_id = 0)".into(),
                            ));
                        }
                        let owner = if cfg.auth.is_identity() {
                            let name = s.owner.as_deref().ok_or_else(|| {
                                ZenonError::InvalidSql(
                                    "CREATE NAMESPACE requires OWNER <user> in identity mode"
                                        .into(),
                                )
                            })?;
                            identity.validate_transfer_namespace_owner(&actor, name)?;
                            Some(name)
                        } else {
                            None
                        };
                        let default_q = zenon_storage::NamespaceQuota::default();
                        let quota = zenon_storage::NamespaceQuota {
                            max_ram_bytes: s.max_ram_mb.map_or(default_q.max_ram_bytes, |mb| {
                                mb.saturating_mul(1024 * 1024)
                            }),
                            max_disk_bytes: s.max_disk_mb.map_or(default_q.max_disk_bytes, |mb| {
                                mb.saturating_mul(1024 * 1024)
                            }),
                            max_conns: s.max_conns.unwrap_or(default_q.max_conns),
                            _pad: 0,
                            max_wal_bytes_per_sec: default_q.max_wal_bytes_per_sec,
                        };
                        let ns_meta = engine.create_namespace(&s.name, s.ns_id, quota)?;
                        *current_snap = Arc::new(engine.build_read_snapshot());
                        read_snapshot.store(Arc::clone(current_snap));
                        if cl.is_data_leader() {
                            let commit_ts = engine.tx_manager().hlc().next_ts(CoreClock::wall_ms());
                            let repl = ReplicatedEntry::Ddl {
                                commit_ts,
                                ns_id: 0,
                                sql: format!("CREATE NAMESPACE {} ID {}", s.name, ns_meta.ns_id),
                            };
                            let _ = cl.propose_replicated(&repl, now_ns);
                        }
                        let id_op = match owner {
                            Some(name) => Some(identity.prepare_transfer_namespace_owner(
                                &actor,
                                name,
                                ns_meta.ns_id,
                            )?),
                            None => None,
                        };
                        Ok((ns_meta.ns_id, id_op))
                    })(
                    );
                    match create_res {
                        Ok((_, Some(op_bytes))) => {
                            submit_meta_identity_op(
                                cl,
                                pending_meta_proposals,
                                op_bytes,
                                MetaProposalTarget {
                                    worker_id,
                                    handle,
                                    meta,
                                    command_tag: "CREATE NAMESPACE",
                                },
                                now_ns,
                                &mut WorkerReplyBus {
                                    out_rings,
                                    out_efds,
                                    notify_workers,
                                },
                            );
                        }
                        Ok((_, None)) => {
                            push_reply_to_worker(
                                worker_id,
                                WriteReply {
                                    handle,
                                    meta,
                                    conn_tx: None,
                                    tx_still_pending: false,
                                    result: Ok(crate::sql::ddl_rbac::rbac_ok_result(
                                        "CREATE NAMESPACE",
                                    )),
                                },
                                out_rings,
                                out_efds,
                                notify_workers,
                            );
                        }
                        Err(e) => {
                            push_reply_to_worker(
                                worker_id,
                                WriteReply {
                                    handle,
                                    meta,
                                    conn_tx: None,
                                    tx_still_pending: false,
                                    result: Err(e),
                                },
                                out_rings,
                                out_efds,
                                notify_workers,
                            );
                        }
                    }
                    continue;
                }
                if let zenon_planner::Statement::AlterNamespace {
                    ref name,
                    ref action,
                } = *stmt
                    && !matches!(action, AlterNamespaceAction::SetQuota { .. })
                {
                    let prep_res: zenon_core::Result<Vec<u8>> =
                        (|| {
                            if !ns_id.is_system() {
                                return Err(ZenonError::AuthFailed(
                                    "ALTER NAMESPACE requires system namespace (ns_id = 0)".into(),
                                ));
                            }
                            if !cfg.auth.is_identity() {
                                return Err(ZenonError::InvalidSql(
                                    "ALTER NAMESPACE governance requires identity mode".into(),
                                ));
                            }
                            let target_ns = engine.namespace_id_by_name(name).ok_or_else(|| {
                                ZenonError::NotFound(format!("namespace '{name}' not found"))
                            })?;
                            if target_ns == 0 {
                                return Err(ZenonError::InvalidArg(
                                    "cannot alter system namespace".into(),
                                ));
                            }
                            match action {
                                AlterNamespaceAction::Suspend => identity
                                    .prepare_set_namespace_suspended(&actor, target_ns, true),
                                AlterNamespaceAction::Resume => identity
                                    .prepare_set_namespace_suspended(&actor, target_ns, false),
                                AlterNamespaceAction::GrantOwner(perms) => {
                                    let mask = PermMask::parse_perm_list(perms)?;
                                    identity.prepare_grant_owner_perm(&actor, target_ns, mask)
                                }
                                AlterNamespaceAction::RevokeOwner(perms) => {
                                    let mask = PermMask::parse_perm_list(perms)?;
                                    identity.prepare_revoke_owner_perm(&actor, target_ns, mask)
                                }
                                AlterNamespaceAction::ResetOwnerPassword(pw) => {
                                    identity.prepare_reset_owner_password(&actor, target_ns, pw)
                                }
                                AlterNamespaceAction::TransferOwner(new_owner) => identity
                                    .prepare_reassign_namespace_owner(&actor, target_ns, new_owner),
                                AlterNamespaceAction::SetQuota { .. } => unreachable!(),
                            }
                        })();
                    match prep_res {
                        Ok(op_bytes) => {
                            submit_meta_identity_op(
                                cl,
                                pending_meta_proposals,
                                op_bytes,
                                MetaProposalTarget {
                                    worker_id,
                                    handle,
                                    meta,
                                    command_tag: "ALTER NAMESPACE",
                                },
                                now_ns,
                                &mut WorkerReplyBus {
                                    out_rings,
                                    out_efds,
                                    notify_workers,
                                },
                            );
                        }
                        Err(e) => {
                            push_reply_to_worker(
                                worker_id,
                                WriteReply {
                                    handle,
                                    meta,
                                    conn_tx: None,
                                    tx_still_pending: false,
                                    result: Err(e),
                                },
                                out_rings,
                                out_efds,
                                notify_workers,
                            );
                        }
                    }
                    continue;
                }
                let ddl_ctx = NamespaceDdlCtx {
                    identity,
                    pool: forward_pool,
                    backup_profiles,
                    backup_profiles_redacted,
                    auth_is_identity: cfg.auth.is_identity(),
                    session_ns: ns_id,
                    actor: &actor,
                };
                let res = exec_namespace_ddl_standalone(engine, &ddl_ctx, &stmt);
                let reply_res = match res {
                    Ok((exec_res, rebuild)) => {
                        if rebuild {
                            *current_snap = Arc::new(engine.build_read_snapshot());
                            read_snapshot.store(Arc::clone(current_snap));
                        }
                        Ok(exec_res)
                    }
                    Err(e) => Err(e),
                };
                push_reply_to_worker(
                    worker_id,
                    WriteReply {
                        handle,
                        meta,
                        conn_tx: None,
                        tx_still_pending: false,
                        result: reply_res,
                    },
                    out_rings,
                    out_efds,
                    notify_workers,
                );
            }
            WriteReq::Exec {
                worker_id,
                handle,
                ns_id,
                mut conn_tx,
                producer,
                sql,
                params,
                meta,
            } => {
                engine.set_active_producer(Some((ns_id, producer)));
                let kind = engine.classify_sql(ns_id, &sql);
                if let Some(active_tx) = conn_tx {
                    match kind {
                        SqlClusterKind::TxCommit => {
                            if !cl.is_data_leader() {
                                engine.abort_tx(active_tx);
                                push_reply_to_worker(
                                    worker_id,
                                    WriteReply {
                                        handle,
                                        meta,
                                        conn_tx: None,
                                        tx_still_pending: false,
                                        result: Err(ZenonError::TxConflict(
                                            "not raft leader".into(),
                                        )),
                                    },
                                    out_rings,
                                    out_efds,
                                    notify_workers,
                                );
                                continue;
                            }
                            let exported = match engine.export_tx_for_raft(active_tx) {
                                Ok(v) => v,
                                Err(e) => {
                                    engine.abort_tx(active_tx);
                                    push_reply_to_worker(
                                        worker_id,
                                        WriteReply {
                                            handle,
                                            meta,
                                            conn_tx: None,
                                            tx_still_pending: false,
                                            result: Err(e),
                                        },
                                        out_rings,
                                        out_efds,
                                        notify_workers,
                                    );
                                    continue;
                                }
                            };
                            let ExportedTxBatch {
                                row_ops,
                                box_ops,
                                conflict_keys,
                            } = exported;
                            if row_ops.is_empty() && box_ops.is_empty() {
                                let res = engine
                                    .commit_staged_tx_deferred(active_tx)
                                    .map(|o| o.result);
                                push_reply_to_worker(
                                    worker_id,
                                    WriteReply {
                                        handle,
                                        meta,
                                        conn_tx: None,
                                        tx_still_pending: false,
                                        result: res,
                                    },
                                    out_rings,
                                    out_efds,
                                    notify_workers,
                                );
                            } else if conflict_keys
                                .iter()
                                .any(|k| in_flight_raft_keys.contains(k))
                            {
                                engine.abort_tx(active_tx);
                                push_reply_to_worker(
                                    worker_id,
                                    WriteReply {
                                        handle,
                                        meta,
                                        conn_tx: None,
                                        tx_still_pending: false,
                                        result: Err(ZenonError::TxConflict(
                                            "concurrent in-flight write conflict".into(),
                                        )),
                                    },
                                    out_rings,
                                    out_efds,
                                    notify_workers,
                                );
                            } else {
                                let commit_ts =
                                    engine.tx_manager().hlc().next_ts(CoreClock::wall_ms());
                                let entry = ReplicatedEntry::RowBatch {
                                    commit_ts,
                                    ns_id: ns_id.0,
                                    row_ops,
                                    box_ops,
                                };
                                match cl.propose_replicated(&entry, now_ns) {
                                    Ok((term, lsn)) => {
                                        for k in &conflict_keys {
                                            in_flight_raft_keys.insert(k.clone());
                                        }
                                        pending_proposals.push_back(PendingProposal {
                                            lsn,
                                            term,
                                            kind: PendingProposalKind::CommitTx(active_tx),
                                            conflict_keys,
                                            worker_id,
                                            handle,
                                            meta,
                                        });
                                    }
                                    Err(e) => {
                                        engine.abort_tx(active_tx);
                                        push_reply_to_worker(
                                            worker_id,
                                            WriteReply {
                                                handle,
                                                meta,
                                                conn_tx: None,
                                                tx_still_pending: false,
                                                result: Err(e),
                                            },
                                            out_rings,
                                            out_efds,
                                            notify_workers,
                                        );
                                    }
                                }
                            }
                        }
                        SqlClusterKind::TxRollback => {
                            let res = engine
                                .execute_sql_statement_deferred(ns_id, &mut conn_tx, &sql, &params)
                                .map(|o| o.result);
                            push_reply_to_worker(
                                worker_id,
                                WriteReply {
                                    handle,
                                    meta,
                                    conn_tx,
                                    tx_still_pending: false,
                                    result: res,
                                },
                                out_rings,
                                out_efds,
                                notify_workers,
                            );
                        }
                        SqlClusterKind::Ddl => {
                            push_reply_to_worker(
                                worker_id,
                                WriteReply {
                                    handle,
                                    meta,
                                    conn_tx,
                                    tx_still_pending: true,
                                    result: Err(ZenonError::InvalidSql(
                                        "DDL statements cannot run inside an explicit transaction in cluster mode"
                                            .into(),
                                    )),
                                },
                                out_rings,
                                out_efds,
                                notify_workers,
                            );
                        }
                        _ => match engine.execute_sql_statement_deferred(
                            ns_id,
                            &mut conn_tx,
                            &sql,
                            &params,
                        ) {
                            Ok(outcome) => {
                                if let Some(waiter_id) = outcome.blocked_waiter {
                                    lock_waiters.sql_waiters.insert(
                                        waiter_id,
                                        ParkedSqlWaiter {
                                            worker_id,
                                            handle,
                                            ns_id,
                                            conn_tx,
                                            producer,
                                            sql,
                                            params,
                                            meta,
                                            autocommit_tx: outcome.blocked_autocommit_tx,
                                        },
                                    );
                                    continue;
                                }
                                push_reply_to_worker(
                                    worker_id,
                                    WriteReply {
                                        handle,
                                        meta,
                                        conn_tx,
                                        tx_still_pending: false,
                                        result: Ok(outcome.result),
                                    },
                                    out_rings,
                                    out_efds,
                                    notify_workers,
                                );
                            }
                            Err(e) => {
                                let tx_still_pending =
                                    conn_tx.is_some_and(|t| engine.is_tx_pending(t));
                                push_reply_to_worker(
                                    worker_id,
                                    WriteReply {
                                        handle,
                                        meta,
                                        conn_tx,
                                        tx_still_pending,
                                        result: Err(e),
                                    },
                                    out_rings,
                                    out_efds,
                                    notify_workers,
                                );
                            }
                        },
                    }
                    continue;
                }

                match kind {
                    SqlClusterKind::ReadOnly => {
                        if cl.is_data_leader() {
                            if cl.is_lease_valid(now_ns) {
                                let res = engine
                                    .execute_sql_statement_deferred(
                                        ns_id,
                                        &mut conn_tx,
                                        &sql,
                                        &params,
                                    )
                                    .map(|o| o.result);
                                push_reply_to_worker(
                                    worker_id,
                                    WriteReply {
                                        handle,
                                        meta,
                                        conn_tx,
                                        tx_still_pending: false,
                                        result: res,
                                    },
                                    out_rings,
                                    out_efds,
                                    notify_workers,
                                );
                            } else {
                                match cl.request_read_index(now_ns) {
                                    Ok((_, Some(_))) => {
                                        let res = engine
                                            .execute_sql_statement_deferred(
                                                ns_id,
                                                &mut conn_tx,
                                                &sql,
                                                &params,
                                            )
                                            .map(|o| o.result);
                                        push_reply_to_worker(
                                            worker_id,
                                            WriteReply {
                                                handle,
                                                meta,
                                                conn_tx,
                                                tx_still_pending: false,
                                                result: res,
                                            },
                                            out_rings,
                                            out_efds,
                                            notify_workers,
                                        );
                                    }
                                    Ok((req_id, None)) => {
                                        pending_reads.push(PendingRead {
                                            req_id,
                                            worker_id,
                                            handle,
                                            ns_id,
                                            sql,
                                            params,
                                            meta,
                                            deadline_ns: CoreClock::coarse_ns()
                                                .saturating_add(2_000_000_000),
                                        });
                                    }
                                    Err(e) => {
                                        push_reply_to_worker(
                                            worker_id,
                                            WriteReply {
                                                handle,
                                                meta,
                                                conn_tx: None,
                                                tx_still_pending: false,
                                                result: Err(e),
                                            },
                                            out_rings,
                                            out_efds,
                                            notify_workers,
                                        );
                                    }
                                }
                            }
                        } else if cl.is_within_staleness(now_ns, max_staleness_ns) {
                            let res = engine
                                .execute_sql_statement_deferred(ns_id, &mut conn_tx, &sql, &params)
                                .map(|o| o.result);
                            push_reply_to_worker(
                                worker_id,
                                WriteReply {
                                    handle,
                                    meta,
                                    conn_tx,
                                    tx_still_pending: false,
                                    result: res,
                                },
                                out_rings,
                                out_efds,
                                notify_workers,
                            );
                        } else {
                            push_reply_to_worker(
                                worker_id,
                                WriteReply {
                                    handle,
                                    meta,
                                    conn_tx: None,
                                    tx_still_pending: false,
                                    result: Err(ZenonError::Timeout(
                                        "replica exceeds max_staleness_ms".into(),
                                    )),
                                },
                                out_rings,
                                out_efds,
                                notify_workers,
                            );
                        }
                    }
                    SqlClusterKind::TxCommit | SqlClusterKind::TxRollback => {
                        let res = engine
                            .execute_sql_statement_deferred(ns_id, &mut conn_tx, &sql, &params)
                            .map(|o| o.result);
                        push_reply_to_worker(
                            worker_id,
                            WriteReply {
                                handle,
                                meta,
                                conn_tx,
                                tx_still_pending: false,
                                result: res,
                            },
                            out_rings,
                            out_efds,
                            notify_workers,
                        );
                    }
                    SqlClusterKind::TxBegin => {
                        if !cl.is_data_leader() {
                            push_reply_to_worker(
                                worker_id,
                                WriteReply {
                                    handle,
                                    meta,
                                    conn_tx: None,
                                    tx_still_pending: false,
                                    result: Err(ZenonError::TxConflict(
                                        "explicit transactions require raft leader".into(),
                                    )),
                                },
                                out_rings,
                                out_efds,
                                notify_workers,
                            );
                        } else {
                            let res = engine
                                .execute_sql_statement_deferred(ns_id, &mut conn_tx, &sql, &params)
                                .map(|o| o.result);
                            push_reply_to_worker(
                                worker_id,
                                WriteReply {
                                    handle,
                                    meta,
                                    conn_tx,
                                    tx_still_pending: false,
                                    result: res,
                                },
                                out_rings,
                                out_efds,
                                notify_workers,
                            );
                        }
                    }
                    SqlClusterKind::Ddl => {
                        if !cl.is_data_leader() {
                            if let Some(ftx) = forward_tx {
                                let preferred_leader = cl.leader_client_addr();
                                if ftx
                                    .send(ForwardReq {
                                        worker_id,
                                        handle,
                                        sql,
                                        params,
                                        meta,
                                        preferred_leader,
                                    })
                                    .is_err()
                                {
                                    continue;
                                }
                            } else {
                                push_reply_to_worker(
                                    worker_id,
                                    WriteReply {
                                        handle,
                                        meta,
                                        conn_tx: None,
                                        tx_still_pending: false,
                                        result: Err(ZenonError::TxConflict(
                                            "not raft leader".into(),
                                        )),
                                    },
                                    out_rings,
                                    out_efds,
                                    notify_workers,
                                );
                            }
                        } else {
                            let commit_ts = engine.tx_manager().hlc().next_ts(CoreClock::wall_ms());
                            let entry = ReplicatedEntry::Ddl {
                                commit_ts,
                                ns_id: ns_id.0,
                                sql,
                            };
                            match cl.propose_replicated(&entry, now_ns) {
                                Ok((term, lsn)) => {
                                    pending_proposals.push_back(PendingProposal {
                                        lsn,
                                        term,
                                        kind: PendingProposalKind::Ddl,
                                        conflict_keys: Vec::new(),
                                        worker_id,
                                        handle,
                                        meta,
                                    });
                                }
                                Err(e) => {
                                    push_reply_to_worker(
                                        worker_id,
                                        WriteReply {
                                            handle,
                                            meta,
                                            conn_tx: None,
                                            tx_still_pending: false,
                                            result: Err(e),
                                        },
                                        out_rings,
                                        out_efds,
                                        notify_workers,
                                    );
                                }
                            }
                        }
                    }
                    SqlClusterKind::Dml => {
                        if !cl.is_data_leader() {
                            if let Some(ftx) = forward_tx {
                                let preferred_leader = cl.leader_client_addr();
                                if ftx
                                    .send(ForwardReq {
                                        worker_id,
                                        handle,
                                        sql,
                                        params,
                                        meta,
                                        preferred_leader,
                                    })
                                    .is_err()
                                {
                                    continue;
                                }
                            } else {
                                push_reply_to_worker(
                                    worker_id,
                                    WriteReply {
                                        handle,
                                        meta,
                                        conn_tx: None,
                                        tx_still_pending: false,
                                        result: Err(ZenonError::TxConflict(
                                            "not raft leader".into(),
                                        )),
                                    },
                                    out_rings,
                                    out_efds,
                                    notify_workers,
                                );
                            }
                        } else {
                            let tx_id = engine.tx_manager_mut().begin_tx();
                            let mut staged_tx = Some(tx_id);
                            let exec_res = engine.execute_sql_statement_deferred(
                                ns_id,
                                &mut staged_tx,
                                &sql,
                                &params,
                            );
                            match exec_res {
                                Err(e) => {
                                    engine.abort_tx(tx_id);
                                    push_reply_to_worker(
                                        worker_id,
                                        WriteReply {
                                            handle,
                                            meta,
                                            conn_tx: None,
                                            tx_still_pending: false,
                                            result: Err(e),
                                        },
                                        out_rings,
                                        out_efds,
                                        notify_workers,
                                    );
                                }
                                Ok(outcome) => {
                                    if let Some(waiter_id) = outcome.blocked_waiter {
                                        lock_waiters.sql_waiters.insert(
                                            waiter_id,
                                            ParkedSqlWaiter {
                                                worker_id,
                                                handle,
                                                ns_id,
                                                conn_tx: None,
                                                producer,
                                                sql,
                                                params,
                                                meta,
                                                autocommit_tx: Some(tx_id),
                                            },
                                        );
                                        continue;
                                    }
                                    let exported = match engine.export_tx_for_raft(tx_id) {
                                        Ok(v) => v,
                                        Err(e) => {
                                            engine.abort_tx(tx_id);
                                            push_reply_to_worker(
                                                worker_id,
                                                WriteReply {
                                                    handle,
                                                    meta,
                                                    conn_tx: None,
                                                    tx_still_pending: false,
                                                    result: Err(e),
                                                },
                                                out_rings,
                                                out_efds,
                                                notify_workers,
                                            );
                                            continue;
                                        }
                                    };
                                    let ExportedTxBatch {
                                        row_ops,
                                        box_ops,
                                        conflict_keys,
                                    } = exported;
                                    if row_ops.is_empty() && box_ops.is_empty() {
                                        let _ = engine.commit_staged_tx_deferred(tx_id);
                                        push_reply_to_worker(
                                            worker_id,
                                            WriteReply {
                                                handle,
                                                meta,
                                                conn_tx: None,
                                                tx_still_pending: false,
                                                result: Ok(outcome.result),
                                            },
                                            out_rings,
                                            out_efds,
                                            notify_workers,
                                        );
                                    } else if conflict_keys
                                        .iter()
                                        .any(|k| in_flight_raft_keys.contains(k))
                                    {
                                        engine.abort_tx(tx_id);
                                        push_reply_to_worker(
                                            worker_id,
                                            WriteReply {
                                                handle,
                                                meta,
                                                conn_tx: None,
                                                tx_still_pending: false,
                                                result: Err(ZenonError::TxConflict(
                                                    "concurrent in-flight write conflict".into(),
                                                )),
                                            },
                                            out_rings,
                                            out_efds,
                                            notify_workers,
                                        );
                                    } else {
                                        let commit_ts =
                                            engine.tx_manager().hlc().next_ts(CoreClock::wall_ms());
                                        let entry = ReplicatedEntry::RowBatch {
                                            commit_ts,
                                            ns_id: ns_id.0,
                                            row_ops,
                                            box_ops,
                                        };
                                        match cl.propose_replicated(&entry, now_ns) {
                                            Ok((term, lsn)) => {
                                                for k in &conflict_keys {
                                                    in_flight_raft_keys.insert(k.clone());
                                                }
                                                pending_proposals.push_back(PendingProposal {
                                                    lsn,
                                                    term,
                                                    kind: PendingProposalKind::AutocommitStaged {
                                                        tx_id,
                                                        result: outcome.result,
                                                    },
                                                    conflict_keys,
                                                    worker_id,
                                                    handle,
                                                    meta,
                                                });
                                            }
                                            Err(e) => {
                                                engine.abort_tx(tx_id);
                                                push_reply_to_worker(
                                                    worker_id,
                                                    WriteReply {
                                                        handle,
                                                        meta,
                                                        conn_tx: None,
                                                        tx_still_pending: false,
                                                        result: Err(e),
                                                    },
                                                    out_rings,
                                                    out_efds,
                                                    notify_workers,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    flush_worker_signals(out_efds, notify_workers);
}

pub(super) fn complete_pending_reads<E: StorageEnv + Send>(
    cl: &mut ClusterRuntime<E>,
    engine: &mut ZenonEngine<E>,
    pending_reads: &mut Vec<PendingRead>,
    out_rings: &[Arc<SpscRing<WriteReply>>],
    out_efds: &[Arc<EventFd>],
    notify_workers: &mut [bool],
) -> bool {
    let mut did_work = false;
    let completed_reads = cl.drain_completed_reads();
    let lease_ok = cl.is_lease_valid(CoreClock::now_ns());
    let now_coarse_ns = CoreClock::coarse_ns();
    let mut remaining = Vec::new();
    for pr in pending_reads.drain(..) {
        let matched = completed_reads.iter().find(|r| r.req_id == pr.req_id);
        if lease_ok || matched.is_some_and(|r| r.ok) {
            did_work = true;
            let mut local_tx = None;
            let res = engine
                .execute_sql_statement_deferred(pr.ns_id, &mut local_tx, &pr.sql, &pr.params)
                .map(|o| o.result);
            push_reply_to_worker(
                pr.worker_id,
                WriteReply {
                    handle: pr.handle,
                    meta: pr.meta,
                    conn_tx: None,
                    tx_still_pending: false,
                    result: res,
                },
                out_rings,
                out_efds,
                notify_workers,
            );
        } else if matched.is_some_and(|r| !r.ok)
            || now_coarse_ns >= pr.deadline_ns
            || !cl.is_data_leader()
        {
            did_work = true;
            push_reply_to_worker(
                pr.worker_id,
                WriteReply {
                    handle: pr.handle,
                    meta: pr.meta,
                    conn_tx: None,
                    tx_still_pending: false,
                    result: Err(ZenonError::TxConflict("leader read index failed".into())),
                },
                out_rings,
                out_efds,
                notify_workers,
            );
        } else {
            remaining.push(pr);
        }
    }
    *pending_reads = remaining;
    flush_worker_signals(out_efds, notify_workers);
    did_work
}

pub(super) fn fail_lost_leadership_proposals<E: StorageEnv>(
    engine: &mut ZenonEngine<E>,
    pending_proposals: &mut VecDeque<PendingProposal>,
    in_flight_raft_keys: &mut HashSet<(TableId, Vec<u8>)>,
    out_rings: &[Arc<SpscRing<WriteReply>>],
    out_efds: &[Arc<EventFd>],
    notify_workers: &mut [bool],
) {
    while let Some(prop) = pending_proposals.pop_front() {
        for k in &prop.conflict_keys {
            in_flight_raft_keys.remove(k);
        }
        match prop.kind {
            PendingProposalKind::CommitTx(tid)
            | PendingProposalKind::AutocommitStaged { tx_id: tid, .. } => {
                engine.abort_tx(tid);
            }
            PendingProposalKind::Ddl => {}
        }
        push_reply_to_worker(
            prop.worker_id,
            WriteReply {
                handle: prop.handle,
                meta: prop.meta,
                conn_tx: None,
                tx_still_pending: false,
                result: Err(ZenonError::TxConflict("leadership lost".into())),
            },
            out_rings,
            out_efds,
            notify_workers,
        );
    }
    flush_worker_signals(out_efds, notify_workers);
}

struct MetaProposalTarget {
    worker_id: usize,
    handle: crate::ingress::ConnHandle,
    meta: super::ReplyMeta,
    command_tag: &'static str,
}

fn submit_meta_identity_op<E: StorageEnv>(
    cl: &mut ClusterRuntime<E>,
    pending_meta_proposals: &mut Vec<PendingMetaProposal>,
    op_bytes: Vec<u8>,
    target: MetaProposalTarget,
    now_ns: u64,
    reply_bus: &mut WorkerReplyBus<'_>,
) {
    let now_coarse_ns = CoreClock::coarse_ns();
    let deadline_ns = now_coarse_ns.saturating_add(5_000_000_000);
    if cl.is_meta_leader() {
        match cl.propose_identity_op(op_bytes.clone(), now_ns) {
            Ok((term, lsn)) => {
                pending_meta_proposals.push(PendingMetaProposal {
                    lsn: Some((term, lsn)),
                    op_bytes,
                    worker_id: target.worker_id,
                    handle: target.handle,
                    meta: target.meta,
                    command_tag: target.command_tag,
                    deadline_ns,
                    last_send_ns: now_coarse_ns,
                });
            }
            Err(e) => {
                push_reply_to_worker(
                    target.worker_id,
                    WriteReply {
                        handle: target.handle,
                        meta: target.meta,
                        conn_tx: None,
                        tx_still_pending: false,
                        result: Err(e),
                    },
                    reply_bus.out_rings,
                    reply_bus.out_efds,
                    reply_bus.notify_workers,
                );
            }
        }
    } else {
        let _ = cl.forward_identity_op_to_meta_leader(&op_bytes);
        pending_meta_proposals.push(PendingMetaProposal {
            lsn: None,
            op_bytes,
            worker_id: target.worker_id,
            handle: target.handle,
            meta: target.meta,
            command_tag: target.command_tag,
            deadline_ns,
            last_send_ns: now_coarse_ns,
        });
    }
}
