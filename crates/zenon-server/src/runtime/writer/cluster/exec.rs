use std::sync::Arc;

use zenon_core::{
    CoreClock, NamespaceId, ProducerId, StorageEnv, TableId, TxId, Value, ZenonError, wyhash_bytes,
};
use zenon_engine::{
    ExportedTxBatch, ReplicatedEntry, ReplicatedRowOp, SqlClusterKind, ZenonEngine,
};
use zenon_transport::ZNW1_IDEMPOTENT_SEQ_BIT;
use zenon_worker::ExecResult;

use crate::ingress::ConnHandle;
use crate::topology_runtime::{ClusterRuntime, ForwardReq};

use super::super::locks::ParkedSqlWaiter;
use super::super::{PendingProposal, PendingProposalKind, PendingRead, ReplyMeta};
use super::{ClusterBatchState, send_simple_reply, send_tx_reply};

pub(super) struct ClusterExecReq {
    pub(super) worker_id: usize,
    pub(super) handle: ConnHandle,
    pub(super) ns_id: NamespaceId,
    pub(super) conn_tx: Option<TxId>,
    pub(super) producer: ProducerId,
    pub(super) sql: Arc<str>,
    pub(super) params: Vec<Value>,
    pub(super) meta: ReplyMeta,
}

pub(super) fn handle_cluster_exec<E: StorageEnv + Send>(
    cl: &mut ClusterRuntime<E>,
    engine: &mut ZenonEngine<E>,
    req: ClusterExecReq,
    now_ns: u64,
    state: &mut ClusterBatchState<'_>,
) -> bool {
    engine.set_active_producer(Some((req.ns_id, req.producer)));
    let kind = engine.classify_sql(req.ns_id, &req.sql);
    let proposed = if let Some(active_tx) = req.conn_tx {
        handle_tx_exec(cl, engine, req, active_tx, kind, now_ns, state)
    } else {
        match kind {
            SqlClusterKind::ReadOnly => {
                handle_readonly_exec(cl, engine, req, now_ns, state);
                false
            }
            SqlClusterKind::TxCommit | SqlClusterKind::TxRollback => {
                let mut conn_tx = None;
                let res = engine
                    .execute_sql_statement_deferred(req.ns_id, &mut conn_tx, &req.sql, &req.params)
                    .map(|o| o.result);
                send_tx_reply(
                    state.reply_bus,
                    req.worker_id,
                    req.handle,
                    req.meta,
                    conn_tx,
                    false,
                    res,
                );
                false
            }
            SqlClusterKind::TxBegin => {
                if !cl.is_data_leader() {
                    send_simple_reply(
                        state.reply_bus,
                        req.worker_id,
                        req.handle,
                        req.meta,
                        Err(ZenonError::TxConflict(
                            "explicit transactions require raft leader".into(),
                        )),
                    );
                } else {
                    let mut conn_tx = None;
                    let res = engine
                        .execute_sql_statement_deferred(
                            req.ns_id,
                            &mut conn_tx,
                            &req.sql,
                            &req.params,
                        )
                        .map(|o| o.result);
                    send_tx_reply(
                        state.reply_bus,
                        req.worker_id,
                        req.handle,
                        req.meta,
                        conn_tx,
                        false,
                        res,
                    );
                }
                false
            }
            SqlClusterKind::Ddl => handle_autocommit_ddl(cl, engine, req, now_ns, state),
            SqlClusterKind::Dml => handle_autocommit_dml(cl, engine, req, now_ns, state),
        }
    };
    engine.set_active_producer(None);
    proposed
}

fn handle_tx_exec<E: StorageEnv + Send>(
    cl: &mut ClusterRuntime<E>,
    engine: &mut ZenonEngine<E>,
    req: ClusterExecReq,
    active_tx: TxId,
    kind: SqlClusterKind,
    now_ns: u64,
    state: &mut ClusterBatchState<'_>,
) -> bool {
    match kind {
        SqlClusterKind::TxCommit => {
            commit_cluster_tx(cl, engine, req, active_tx, now_ns, state)
        }
        SqlClusterKind::TxRollback => {
            let mut conn_tx = Some(active_tx);
            let res = engine
                .execute_sql_statement_deferred(req.ns_id, &mut conn_tx, &req.sql, &req.params)
                .map(|o| o.result);
            send_tx_reply(
                state.reply_bus,
                req.worker_id,
                req.handle,
                req.meta,
                conn_tx,
                false,
                res,
            );
            false
        }
        SqlClusterKind::Ddl => {
            send_tx_reply(
                state.reply_bus,
                req.worker_id,
                req.handle,
                req.meta,
                Some(active_tx),
                true,
                Err(ZenonError::InvalidSql(
                    "DDL statements cannot run inside an explicit transaction in cluster mode"
                        .into(),
                )),
            );
            false
        }
        _ => {
            let mut conn_tx = Some(active_tx);
            match engine.execute_sql_statement_deferred(
                req.ns_id,
                &mut conn_tx,
                &req.sql,
                &req.params,
            ) {
                Ok(outcome) => {
                    if let Some(waiter_id) = outcome.blocked_waiter {
                        state.lock_waiters.sql_waiters.insert(
                            waiter_id,
                            ParkedSqlWaiter {
                                worker_id: req.worker_id,
                                handle: req.handle,
                                ns_id: req.ns_id,
                                conn_tx,
                                producer: req.producer,
                                sql: req.sql,
                                params: req.params,
                                meta: req.meta,
                                autocommit_tx: outcome.blocked_autocommit_tx,
                            },
                        );
                        return false;
                    }
                    send_tx_reply(
                        state.reply_bus,
                        req.worker_id,
                        req.handle,
                        req.meta,
                        conn_tx,
                        false,
                        Ok(outcome.result),
                    );
                }
                Err(e) => {
                    let tx_still_pending = conn_tx.is_some_and(|t| engine.is_tx_pending(t));
                    send_tx_reply(
                        state.reply_bus,
                        req.worker_id,
                        req.handle,
                        req.meta,
                        conn_tx,
                        tx_still_pending,
                        Err(e),
                    );
                }
            }
            false
        }
    }
}

fn coordinate_cross_shard_2pc<E: StorageEnv>(
    cl: &mut ClusterRuntime<E>,
    ns_id: NamespaceId,
    commit_ts: u64,
    row_ops: &[ReplicatedRowOp],
) -> bool {
    let ns_shards = cl.namespace_shards_count(ns_id);
    if ns_shards <= 1 || row_ops.len() <= 1 {
        return true;
    }
    let mut touched = Vec::with_capacity(4);
    let mut first_tid = TableId(0);
    for rop in row_ops {
        let (tid, pbytes) = match rop {
            ReplicatedRowOp::Put {
                table_id,
                part_bytes,
                ..
            }
            | ReplicatedRowOp::Delete {
                table_id,
                part_bytes,
                ..
            } => (*table_id, part_bytes.as_slice()),
        };
        if first_tid.0 == 0 {
            first_tid = tid;
        }
        let s = zenon_core::shard_for_bytes(pbytes, ns_shards);
        let shard_tid = zenon_core::encode_shard_tablet_id(ns_id, s);
        if !touched.contains(&shard_tid) {
            touched.push(shard_tid);
        }
    }
    touched.len() <= 1 || cl.coordinate_local_2pc(commit_ts, ns_id, first_tid, &touched)
}

fn commit_cluster_tx<E: StorageEnv>(
    cl: &mut ClusterRuntime<E>,
    engine: &mut ZenonEngine<E>,
    req: ClusterExecReq,
    active_tx: TxId,
    now_ns: u64,
    state: &mut ClusterBatchState<'_>,
) -> bool {
    if !cl.is_data_leader() {
        engine.abort_tx(active_tx);
        send_simple_reply(
            state.reply_bus,
            req.worker_id,
            req.handle,
            req.meta,
            Err(ZenonError::TxConflict("not raft leader".into())),
        );
        return false;
    }
    let exported = match engine.export_tx_for_raft(active_tx) {
        Ok(v) => v,
        Err(e) => {
            engine.abort_tx(active_tx);
            send_simple_reply(
                state.reply_bus,
                req.worker_id,
                req.handle,
                req.meta,
                Err(e),
            );
            return false;
        }
    };
    if exported.row_ops.is_empty() && exported.box_ops.is_empty() {
        let res = engine
            .commit_staged_tx_deferred(active_tx)
            .map(|o| o.result);
        send_simple_reply(state.reply_bus, req.worker_id, req.handle, req.meta, res);
        return false;
    }
    propose_row_batch(
        cl,
        engine,
        ProposalTarget {
            ns_id: req.ns_id,
            tx_id: active_tx,
            worker_id: req.worker_id,
            handle: req.handle,
            meta: req.meta,
            kind: PendingProposalKind::CommitTx(active_tx),
            idempotency: None,
            check_2pc: true,
        },
        exported,
        now_ns,
        state,
    )
}

struct ProposalTarget {
    ns_id: NamespaceId,
    tx_id: TxId,
    worker_id: usize,
    handle: ConnHandle,
    meta: ReplyMeta,
    kind: PendingProposalKind,
    idempotency: Option<(u64, u64, u64)>,
    check_2pc: bool,
}

fn propose_row_batch<E: StorageEnv>(
    cl: &mut ClusterRuntime<E>,
    engine: &mut ZenonEngine<E>,
    target: ProposalTarget,
    exported: ExportedTxBatch,
    now_ns: u64,
    state: &mut ClusterBatchState<'_>,
) -> bool {
    let ExportedTxBatch {
        row_ops,
        box_ops,
        conflict_keys,
    } = exported;
    if conflict_keys
        .iter()
        .any(|k| state.in_flight_raft_keys.contains(k))
    {
        engine.abort_tx(target.tx_id);
        send_simple_reply(
            state.reply_bus,
            target.worker_id,
            target.handle,
            target.meta,
            Err(ZenonError::TxConflict(
                "concurrent in-flight write conflict".into(),
            )),
        );
        return false;
    }

    let commit_ts = engine.tx_manager().hlc().next_ts(CoreClock::wall_ms());
    if target.check_2pc && !coordinate_cross_shard_2pc(cl, target.ns_id, commit_ts.0, &row_ops) {
        engine.abort_tx(target.tx_id);
        send_simple_reply(
            state.reply_bus,
            target.worker_id,
            target.handle,
            target.meta,
            Err(ZenonError::TxConflict(
                "cross-shard 2PC prepare aborted".into(),
            )),
        );
        return false;
    }

    let entry = ReplicatedEntry::RowBatch {
        commit_ts,
        ns_id: target.ns_id.0,
        row_ops,
        box_ops,
        idempotency: target.idempotency,
    };
    match cl.propose_replicated_deferred(&entry, now_ns) {
        Ok((term, lsn)) => {
            for k in &conflict_keys {
                state.in_flight_raft_keys.insert(k.clone());
            }
            state.pending_proposals.push_back(PendingProposal {
                lsn,
                term,
                kind: target.kind,
                conflict_keys,
                worker_id: target.worker_id,
                handle: target.handle,
                meta: target.meta,
            });
            true
        }
        Err(e) => {
            engine.abort_tx(target.tx_id);
            send_simple_reply(
                state.reply_bus,
                target.worker_id,
                target.handle,
                target.meta,
                Err(e),
            );
            false
        }
    }
}

fn handle_readonly_exec<E: StorageEnv + Send>(
    cl: &mut ClusterRuntime<E>,
    engine: &mut ZenonEngine<E>,
    req: ClusterExecReq,
    now_ns: u64,
    state: &mut ClusterBatchState<'_>,
) {
    let mut conn_tx = None;
    if cl.is_data_leader() {
        if cl.is_lease_valid(now_ns) {
            let res = engine
                .execute_sql_statement_deferred(req.ns_id, &mut conn_tx, &req.sql, &req.params)
                .map(|o| o.result);
            send_tx_reply(
                state.reply_bus,
                req.worker_id,
                req.handle,
                req.meta,
                conn_tx,
                false,
                res,
            );
            return;
        }
        match cl.request_read_index(now_ns) {
            Ok((_, Some(_))) => {
                let res = engine
                    .execute_sql_statement_deferred(req.ns_id, &mut conn_tx, &req.sql, &req.params)
                    .map(|o| o.result);
                send_tx_reply(
                    state.reply_bus,
                    req.worker_id,
                    req.handle,
                    req.meta,
                    conn_tx,
                    false,
                    res,
                );
            }
            Ok((req_id, None)) => {
                state.pending_reads.push(PendingRead {
                    req_id,
                    worker_id: req.worker_id,
                    handle: req.handle,
                    ns_id: req.ns_id,
                    sql: req.sql,
                    params: req.params,
                    meta: req.meta,
                    deadline_ns: CoreClock::coarse_ns().saturating_add(2_000_000_000),
                });
            }
            Err(e) => {
                send_simple_reply(
                    state.reply_bus,
                    req.worker_id,
                    req.handle,
                    req.meta,
                    Err(e),
                );
            }
        }
        return;
    }

    if cl.is_within_staleness(now_ns, state.max_staleness_ns) {
        let res = engine
            .execute_sql_statement_deferred(req.ns_id, &mut conn_tx, &req.sql, &req.params)
            .map(|o| o.result);
        send_tx_reply(
            state.reply_bus,
            req.worker_id,
            req.handle,
            req.meta,
            conn_tx,
            false,
            res,
        );
    } else {
        send_simple_reply(
            state.reply_bus,
            req.worker_id,
            req.handle,
            req.meta,
            Err(ZenonError::Timeout(
                "replica exceeds max_staleness_ms".into(),
            )),
        );
    }
}

fn forward_or_reject_non_leader<E: StorageEnv>(
    cl: &ClusterRuntime<E>,
    req: ClusterExecReq,
    state: &mut ClusterBatchState<'_>,
) {
    if let Some(ftx) = state.forward_tx {
        let preferred_leader = cl.leader_client_addr();
        let _ = ftx.send(ForwardReq {
            worker_id: req.worker_id,
            handle: req.handle,
            producer: req.producer,
            sql: req.sql,
            params: req.params,
            meta: req.meta,
            preferred_leader,
        });
    } else {
        send_simple_reply(
            state.reply_bus,
            req.worker_id,
            req.handle,
            req.meta,
            Err(ZenonError::TxConflict("not raft leader".into())),
        );
    }
}

fn handle_autocommit_ddl<E: StorageEnv>(
    cl: &mut ClusterRuntime<E>,
    engine: &ZenonEngine<E>,
    req: ClusterExecReq,
    now_ns: u64,
    state: &mut ClusterBatchState<'_>,
) -> bool {
    if !cl.is_data_leader() {
        forward_or_reject_non_leader(cl, req, state);
        return false;
    }
    let commit_ts = engine.tx_manager().hlc().next_ts(CoreClock::wall_ms());
    let entry = ReplicatedEntry::Ddl {
        commit_ts,
        ns_id: req.ns_id.0,
        sql: req.sql.to_string(),
    };
    match cl.propose_replicated_deferred(&entry, now_ns) {
        Ok((term, lsn)) => {
            state.pending_proposals.push_back(PendingProposal {
                lsn,
                term,
                kind: PendingProposalKind::Ddl,
                conflict_keys: Vec::new(),
                worker_id: req.worker_id,
                handle: req.handle,
                meta: req.meta,
            });
            true
        }
        Err(e) => {
            send_simple_reply(
                state.reply_bus,
                req.worker_id,
                req.handle,
                req.meta,
                Err(e),
            );
            false
        }
    }
}

fn handle_autocommit_dml<E: StorageEnv + Send>(
    cl: &mut ClusterRuntime<E>,
    engine: &mut ZenonEngine<E>,
    req: ClusterExecReq,
    now_ns: u64,
    state: &mut ClusterBatchState<'_>,
) -> bool {
    if !cl.is_data_leader() {
        forward_or_reject_non_leader(cl, req, state);
        return false;
    }
    let idemp_key = if (req.meta.req_tx_id & ZNW1_IDEMPOTENT_SEQ_BIT) != 0 {
        let seq = req.meta.req_tx_id & !ZNW1_IDEMPOTENT_SEQ_BIT;
        if seq != 0 {
            Some((wyhash_bytes(req.producer.as_bytes()), seq))
        } else {
            None
        }
    } else {
        None
    };
    if let Some((ph, seq)) = idemp_key
        && let Some(cached_rows) = engine.lookup_idempotent(ph, seq)
    {
        send_simple_reply(
            state.reply_bus,
            req.worker_id,
            req.handle,
            req.meta,
            Ok(ExecResult {
                columns: Vec::new(),
                rows: Vec::new(),
                rows_affected: cached_rows,
                command_tag: format!("IDEMPOTENT OK {cached_rows}"),
                batches_yielded: 0,
            }),
        );
        return false;
    }

    let tx_id = engine.tx_manager_mut().begin_tx();
    let mut staged_tx = Some(tx_id);
    let outcome = match engine.execute_sql_statement_deferred(
        req.ns_id,
        &mut staged_tx,
        &req.sql,
        &req.params,
    ) {
        Ok(o) => o,
        Err(e) => {
            engine.abort_tx(tx_id);
            send_simple_reply(
                state.reply_bus,
                req.worker_id,
                req.handle,
                req.meta,
                Err(e),
            );
            return false;
        }
    };

    if let Some(waiter_id) = outcome.blocked_waiter {
        state.lock_waiters.sql_waiters.insert(
            waiter_id,
            ParkedSqlWaiter {
                worker_id: req.worker_id,
                handle: req.handle,
                ns_id: req.ns_id,
                conn_tx: None,
                producer: req.producer,
                sql: req.sql,
                params: req.params,
                meta: req.meta,
                autocommit_tx: Some(tx_id),
            },
        );
        return false;
    }

    let exported = match engine.export_tx_for_raft(tx_id) {
        Ok(v) => v,
        Err(e) => {
            engine.abort_tx(tx_id);
            send_simple_reply(
                state.reply_bus,
                req.worker_id,
                req.handle,
                req.meta,
                Err(e),
            );
            return false;
        }
    };

    if exported.row_ops.is_empty() && exported.box_ops.is_empty() {
        let _ = engine.commit_staged_tx_deferred(tx_id);
        send_simple_reply(
            state.reply_bus,
            req.worker_id,
            req.handle,
            req.meta,
            Ok(outcome.result),
        );
        return false;
    }

    let idempotency = idemp_key.map(|(ph, seq)| (ph, seq, outcome.result.rows_affected));
    propose_row_batch(
        cl,
        engine,
        ProposalTarget {
            ns_id: req.ns_id,
            tx_id,
            worker_id: req.worker_id,
            handle: req.handle,
            meta: req.meta,
            kind: PendingProposalKind::AutocommitStaged {
                tx_id,
                result: outcome.result,
            },
            idempotency,
            check_2pc: false,
        },
        exported,
        now_ns,
        state,
    )
}
