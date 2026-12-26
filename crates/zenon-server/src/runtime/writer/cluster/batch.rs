use std::sync::Arc;

use zenon_core::{CoreClock, NamespaceId, StorageEnv, TableId, ZenonError, wyhash_bytes};
use zenon_identity::PermMask;
use zenon_planner::AlterNamespaceAction;
use zenon_transport::ZNW1_IDEMPOTENT_SEQ_BIT;

use crate::sql::ddl_namespace::{NamespaceDdlCtx, exec_namespace_ddl_standalone};
use crate::sql::ddl_rbac::prepare_rbac_ddl_op;
use crate::topology_runtime::{ClusterRuntime, ForwardReq};
use zenon_engine::{ExportedTxBatch, ReplicatedEntry, SqlClusterKind, ZenonEngine};

use super::super::boxes::BoxClientTarget;
use super::super::locks::{ParkedSqlWaiter, StreamLockTarget};
use super::super::{
    PendingProposal, PendingProposalKind, PendingRead, WorkerReplyBus, WriteReply, WriteReq,
    WriterServices, flush_worker_signals, push_reply_to_worker,
};
use super::ClusterBatchState;
use super::meta::{MetaProposalTarget, submit_meta_identity_op};

pub(in crate::runtime::writer) fn submit_cluster_batch<E: StorageEnv + Send>(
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
    let mut proposed_any = false;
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
                        if let Err(e) = cl.register_namespace_topology(
                            NamespaceId(ns_meta.ns_id),
                            s.name.clone(),
                            s.shards,
                            s.replicas,
                            now_ns,
                        ) {
                            let _ = engine.drop_namespace(&s.name, true);
                            return Err(e);
                        }
                        *current_snap = Arc::new(engine.build_read_snapshot());
                        read_snapshot.publish(Arc::clone(current_snap));
                        if cl.is_data_leader() {
                            let commit_ts = engine.tx_manager().hlc().next_ts(CoreClock::wall_ms());
                            let repl = ReplicatedEntry::Ddl {
                                commit_ts,
                                ns_id: 0,
                                sql: format!("CREATE NAMESPACE {} ID {}", s.name, ns_meta.ns_id),
                            };
                            if cl.propose_replicated_deferred(&repl, now_ns).is_ok() {
                                proposed_any = true;
                            }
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
                    action: AlterNamespaceAction::SetReplicas(rf),
                } = *stmt
                {
                    let res = (|| {
                        if !ns_id.is_system() {
                            return Err(ZenonError::AuthFailed(
                                "ALTER NAMESPACE requires system namespace (ns_id = 0)".into(),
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
                        if cfg.auth.is_identity() {
                            identity.check_ns_governance_authority(
                                &actor,
                                target_ns,
                                PermMask::SYSTEM_ADMIN,
                            )?;
                        }
                        cl.alter_namespace_replicas(NamespaceId(target_ns), rf, now_ns)?;
                        Ok(crate::sql::ddl_rbac::rbac_ok_result("ALTER NAMESPACE"))
                    })();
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
                    continue;
                }
                if let zenon_planner::Statement::AlterNamespace {
                    ref name,
                    ref action,
                } = *stmt
                    && !matches!(
                        action,
                        AlterNamespaceAction::SetQuota { .. } | AlterNamespaceAction::SetReplicas(_)
                    )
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
                                AlterNamespaceAction::SetQuota { .. }
                                | AlterNamespaceAction::SetReplicas(_) => unreachable!(),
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
                let drop_ns_id = if let zenon_planner::Statement::DropNamespace { ref name, .. } = *stmt
                {
                    engine.namespace_id_by_name(name).map(NamespaceId)
                } else {
                    None
                };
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
                        if let Some(dropped_ns) = drop_ns_id
                            && rebuild
                        {
                            cl.drop_namespace_topology(dropped_ns, now_ns);
                        }
                        if rebuild {
                            *current_snap = Arc::new(engine.build_read_snapshot());
                            read_snapshot.publish(Arc::clone(current_snap));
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
                                let ns_shards = cl.namespace_shards_count(ns_id);
                                if ns_shards > 1 && row_ops.len() > 1 {
                                    let mut touched = Vec::with_capacity(4);
                                    let mut first_tid = TableId(0);
                                    for rop in &row_ops {
                                        let (tid, pbytes) = match rop {
                                            zenon_engine::ReplicatedRowOp::Put {
                                                table_id,
                                                part_bytes,
                                                ..
                                            }
                                            | zenon_engine::ReplicatedRowOp::Delete {
                                                table_id,
                                                part_bytes,
                                                ..
                                            } => (*table_id, part_bytes.as_slice()),
                                        };
                                        if first_tid.0 == 0 {
                                            first_tid = tid;
                                        }
                                        let s = zenon_core::shard_for_bytes(pbytes, ns_shards);
                                        let shard_tid =
                                            zenon_core::encode_shard_tablet_id(ns_id, s);
                                        if !touched.contains(&shard_tid) {
                                            touched.push(shard_tid);
                                        }
                                    }
                                    if touched.len() > 1
                                        && !cl.coordinate_local_2pc(
                                            commit_ts.0,
                                            ns_id,
                                            first_tid,
                                            &touched,
                                        )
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
                                                    "cross-shard 2PC prepare aborted".into(),
                                                )),
                                            },
                                            out_rings,
                                            out_efds,
                                            notify_workers,
                                        );
                                        continue;
                                    }
                                }
                                let entry = ReplicatedEntry::RowBatch {
                                    commit_ts,
                                    ns_id: ns_id.0,
                                    row_ops,
                                    box_ops,
                                    idempotency: None,
                                };
                                match cl.propose_replicated_deferred(&entry, now_ns) {
                                    Ok((term, lsn)) => {
                                        proposed_any = true;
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
                                        producer,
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
                            match cl.propose_replicated_deferred(&entry, now_ns) {
                                Ok((term, lsn)) => {
                                    proposed_any = true;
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
                                        producer,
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
                            let idemp_key = if (meta.req_tx_id & ZNW1_IDEMPOTENT_SEQ_BIT) != 0 {
                                let seq = meta.req_tx_id & !ZNW1_IDEMPOTENT_SEQ_BIT;
                                if seq != 0 {
                                    Some((wyhash_bytes(producer.as_bytes()), seq))
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            if let Some((ph, seq)) = idemp_key
                                && let Some(cached_rows) = engine.lookup_idempotent(ph, seq)
                            {
                                push_reply_to_worker(
                                    worker_id,
                                    WriteReply {
                                        handle,
                                        meta,
                                        conn_tx: None,
                                        tx_still_pending: false,
                                        result: Ok(zenon_worker::ExecResult {
                                            columns: Vec::new(),
                                            rows: Vec::new(),
                                            rows_affected: cached_rows,
                                            command_tag: format!("IDEMPOTENT OK {cached_rows}"),
                                            batches_yielded: 0,
                                        }),
                                    },
                                    out_rings,
                                    out_efds,
                                    notify_workers,
                                );
                                continue;
                            }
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
                                            idempotency: idemp_key.map(|(ph, seq)| {
                                                (ph, seq, outcome.result.rows_affected)
                                            }),
                                        };
                                        match cl.propose_replicated_deferred(&entry, now_ns) {
                                            Ok((term, lsn)) => {
                                                proposed_any = true;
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
    if proposed_any {
        cl.flush_replicated(now_ns);
    }
    flush_worker_signals(out_efds, notify_workers);
}

