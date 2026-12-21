use std::collections::VecDeque;
use std::sync::{Arc, Mutex, mpsc};

use arc_swap::ArcSwap;
use hashbrown::HashMap;
use zenon_backup::{BackupProfileRegistry, RedactedBackupProfile};
use zenon_core::{CoreClock, SpscRing, StorageEnv, TxId, ZenonError};
use zenon_identity::IdentityEngine;
use zenon_pool::ZenonPoolManager;

use crate::config::ServerConfig;
use crate::engine::{ReadSnapshot, SqlClusterKind, ZenonEngine};
use crate::server::EventFd;
use crate::sql::ddl_namespace::exec_namespace_ddl_standalone;
use crate::sql::ddl_rbac::{identity_op_affected_tenant, prepare_rbac_ddl_op, rbac_ok_result};
use crate::topology_runtime::{
    ClusterRuntime, ForwardReq, NativeForwardConn, ReplicatedSqlOp, ReplicatedStmt,
};

use super::{
    PendingMetaProposal, PendingProposal, PendingProposalKind, PendingRead, WriteReply, WriteReq,
    flush_worker_signals, push_reply_to_worker,
};

#[allow(clippy::too_many_arguments)]
pub(super) fn poll_cluster_and_meta<E: StorageEnv>(
    cl: &mut ClusterRuntime<E>,
    identity: &IdentityEngine,
    forward_pool: &ZenonPoolManager<NativeForwardConn>,
    pending_meta_proposals: &mut Vec<PendingMetaProposal>,
    out_rings: &[Arc<SpscRing<WriteReply>>],
    out_efds: &[Arc<EventFd>],
    notify_workers: &mut [bool],
) -> bool {
    let mut did_work = false;
    let now_ns = CoreClock::now_ns();
    if cl.poll_and_step(now_ns) {
        did_work = true;
    }
    let id_ops = cl.drain_identity_ops();
    if !id_ops.is_empty() {
        did_work = true;
        for op_bytes in id_ops {
            let affected_tenant = identity_op_affected_tenant(identity, &op_bytes);
            let apply_res = identity.apply_replicated_op(&op_bytes);
            if let Ok(new_epoch) = apply_res {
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

#[allow(clippy::too_many_arguments)]
pub(super) fn submit_cluster_batch<E: StorageEnv + Send>(
    cl: &mut ClusterRuntime<E>,
    engine: &mut ZenonEngine<E>,
    cfg: &ServerConfig,
    identity: &IdentityEngine,
    forward_pool: &ZenonPoolManager<NativeForwardConn>,
    backup_profiles: &Mutex<BackupProfileRegistry>,
    backup_profiles_redacted: &ArcSwap<Vec<RedactedBackupProfile>>,
    forward_tx: Option<&mpsc::Sender<ForwardReq>>,
    max_staleness_ns: u64,
    batch: &mut Vec<WriteReq>,
    tx_buffered_stmts: &mut HashMap<TxId, Vec<ReplicatedStmt>>,
    pending_proposals: &mut VecDeque<PendingProposal>,
    pending_meta_proposals: &mut Vec<PendingMetaProposal>,
    pending_reads: &mut Vec<PendingRead>,
    current_snap: &mut Arc<ReadSnapshot>,
    read_snapshot: &Arc<ArcSwap<ReadSnapshot>>,
    out_rings: &[Arc<SpscRing<WriteReply>>],
    out_efds: &[Arc<EventFd>],
    notify_workers: &mut [bool],
) {
    let now_ns = CoreClock::now_ns();
    for req in batch.drain(..) {
        match req {
            WriteReq::AbortTx { tx_id } => {
                tx_buffered_stmts.remove(&tx_id);
                engine.abort_tx(tx_id);
            }
            WriteReq::RbacDdl {
                worker_id,
                handle,
                actor,
                stmt,
                meta,
            } => match prepare_rbac_ddl_op(identity, engine, &actor, &stmt) {
                Ok((op_bytes, command_tag)) => {
                    let now_coarse_ns = CoreClock::coarse_ns();
                    let deadline_ns = now_coarse_ns.saturating_add(5_000_000_000);
                    if cl.is_meta_leader() {
                        match cl.propose_identity_op(op_bytes.clone(), now_ns) {
                            Ok((term, lsn)) => {
                                pending_meta_proposals.push(PendingMetaProposal {
                                    lsn: Some((term, lsn)),
                                    op_bytes,
                                    worker_id,
                                    handle,
                                    meta,
                                    command_tag,
                                    deadline_ns,
                                    last_send_ns: now_coarse_ns,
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
                    } else {
                        let _ = cl.forward_identity_op_to_meta_leader(&op_bytes);
                        pending_meta_proposals.push(PendingMetaProposal {
                            lsn: None,
                            op_bytes,
                            worker_id,
                            handle,
                            meta,
                            command_tag,
                            deadline_ns,
                            last_send_ns: now_coarse_ns,
                        });
                    }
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
                let res = exec_namespace_ddl_standalone(
                    identity,
                    engine,
                    forward_pool,
                    backup_profiles,
                    backup_profiles_redacted,
                    cfg.auth.is_identity(),
                    ns_id,
                    &actor,
                    &stmt,
                );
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
                sql,
                params,
                meta,
            } => {
                let kind = engine.classify_sql(ns_id, &sql);
                if let Some(active_tx) = conn_tx {
                    match kind {
                        SqlClusterKind::TxCommit => {
                            let stmts = tx_buffered_stmts.remove(&active_tx).unwrap_or_default();
                            if stmts.is_empty() {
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
                            } else if !cl.is_data_leader() {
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
                            } else {
                                let commit_ts =
                                    engine.tx_manager().hlc().next_ts(CoreClock::wall_ms());
                                let op = ReplicatedSqlOp { commit_ts, stmts };
                                match cl.propose_sql(&op, now_ns) {
                                    Ok((term, lsn)) => {
                                        pending_proposals.push_back(PendingProposal {
                                            lsn,
                                            term,
                                            kind: PendingProposalKind::CommitTx(active_tx),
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
                            tx_buffered_stmts.remove(&active_tx);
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
                        _ => match engine.execute_sql_statement_deferred(
                            ns_id,
                            &mut conn_tx,
                            &sql,
                            &params,
                        ) {
                            Ok(outcome) => {
                                if kind == SqlClusterKind::Mutating {
                                    tx_buffered_stmts
                                        .entry(active_tx)
                                        .or_default()
                                        .push(ReplicatedStmt { sql, params });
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
                            if let Some(tid) = conn_tx {
                                tx_buffered_stmts.entry(tid).or_default();
                            }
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
                    SqlClusterKind::Mutating => {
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
                            let op = ReplicatedSqlOp {
                                commit_ts,
                                stmts: vec![ReplicatedStmt { sql, params }],
                            };
                            match cl.propose_sql(&op, now_ns) {
                                Ok((term, lsn)) => {
                                    pending_proposals.push_back(PendingProposal {
                                        lsn,
                                        term,
                                        kind: PendingProposalKind::Autocommit,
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
    out_rings: &[Arc<SpscRing<WriteReply>>],
    out_efds: &[Arc<EventFd>],
    notify_workers: &mut [bool],
) {
    while let Some(prop) = pending_proposals.pop_front() {
        if let PendingProposalKind::CommitTx(tid) = prop.kind {
            engine.abort_tx(tid);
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
