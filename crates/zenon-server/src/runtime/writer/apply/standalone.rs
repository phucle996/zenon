use zenon_core::{StorageEnv, TableId};
use zenon_engine::ZenonEngine;
use zenon_wal::{TX_FLAG_DURABLE, WalChangeRecord};

use crate::runtime::stream_hub::StreamHub;
use crate::sql::ddl_namespace::{NamespaceDdlCtx, exec_namespace_ddl_standalone};
use crate::sql::ddl_rbac::exec_rbac_ddl_standalone;

use super::super::boxes::{BoxWatchHub, PendingBoxAck};
use super::super::locks::{LockWaiterTable, ParkedSqlWaiter};
use super::super::{PendingReply, WriteReply, WriteReq, WriterServices};
use super::{BatchOutcomeAccum, LocalWriteState, handle_local_write_req, record_exec_outcome};

pub(in crate::runtime::writer) struct StandaloneBatchBufs<'a> {
    pub(in crate::runtime::writer) batch: &'a mut Vec<WriteReq>,
    pub(in crate::runtime::writer) pending_replies: &'a mut Vec<PendingReply>,
    pub(in crate::runtime::writer) pending_box_acks: &'a mut Vec<PendingBoxAck>,
    pub(in crate::runtime::writer) dirty_keys: &'a mut Vec<(TableId, Vec<u8>)>,
    pub(in crate::runtime::writer) wal_changes: &'a mut Vec<WalChangeRecord>,
    pub(in crate::runtime::writer) lock_waiters: &'a mut LockWaiterTable,
    pub(in crate::runtime::writer) box_hub: &'a mut BoxWatchHub,
    pub(in crate::runtime::writer) stream_hub: &'a StreamHub,
}

pub(in crate::runtime::writer) fn apply_standalone_batch<E: StorageEnv + Send>(
    engine: &mut ZenonEngine<E>,
    svc: &WriterServices<'_>,
    bufs: &mut StandaloneBatchBufs<'_>,
) -> (bool, bool) {
    let StandaloneBatchBufs {
        batch,
        pending_replies,
        pending_box_acks,
        dirty_keys: batch_dirty_keys,
        wal_changes,
        lock_waiters,
        box_hub,
        stream_hub,
    } = bufs;
    pending_replies.clear();
    pending_box_acks.clear();
    batch_dirty_keys.clear();
    wal_changes.clear();
    let mut accum = BatchOutcomeAccum {
        wal_dirty: false,
        full_snapshot_rebuild: false,
        dirty_keys: batch_dirty_keys,
        wal_changes,
    };

    for req in batch.drain(..) {
        let mut local = LocalWriteState {
            lock_waiters,
            box_hub,
            pending_box_acks,
            stream_hub,
            dirty_keys: accum.dirty_keys,
            wal_dirty: accum.wal_dirty,
        };
        let remaining = handle_local_write_req(req, engine, &mut local);
        accum.wal_dirty = local.wal_dirty;
        let Some(req) = remaining else {
            continue;
        };

        match req {
            WriteReq::RbacDdl {
                worker_id,
                handle,
                actor,
                stmt,
                meta,
            } => {
                let res =
                    exec_rbac_ddl_standalone(svc.identity, engine, svc.forward_pool, &actor, &stmt);
                pending_replies.push(PendingReply {
                    worker_id,
                    durability: TX_FLAG_DURABLE,
                    reply: WriteReply {
                        handle,
                        meta,
                        conn_tx: None,
                        tx_still_pending: false,
                        result: res,
                    },
                });
            }
            WriteReq::NamespaceDdl {
                worker_id,
                handle,
                ns_id,
                actor,
                stmt,
                meta,
            } => {
                let ddl_ctx = NamespaceDdlCtx {
                    identity: svc.identity,
                    pool: svc.forward_pool,
                    backup_profiles: svc.backup_profiles,
                    backup_profiles_redacted: svc.backup_profiles_redacted,
                    auth_is_identity: svc.cfg.auth.is_identity(),
                    session_ns: ns_id,
                    actor: &actor,
                };
                let reply_res = match exec_namespace_ddl_standalone(engine, &ddl_ctx, &stmt) {
                    Ok((exec_res, rebuild)) => {
                        accum.full_snapshot_rebuild |= rebuild;
                        Ok(exec_res)
                    }
                    Err(e) => Err(e),
                };
                pending_replies.push(PendingReply {
                    worker_id,
                    durability: TX_FLAG_DURABLE,
                    reply: WriteReply {
                        handle,
                        meta,
                        conn_tx: None,
                        tx_still_pending: false,
                        result: reply_res,
                    },
                });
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
                let idemp_key = conn_tx
                    .is_none()
                    .then(|| super::super::extract_idemp_key(meta.req_tx_id, producer))
                    .flatten();
                if let Some((ph, seq)) = idemp_key
                    && let Some(cached_rows) = engine.lookup_idempotent(ph, seq)
                {
                    pending_replies.push(PendingReply {
                        worker_id,
                        durability: TX_FLAG_DURABLE,
                        reply: WriteReply {
                            handle,
                            meta,
                            conn_tx: None,
                            tx_still_pending: false,
                            result: Ok(super::super::idempotent_ok_result(cached_rows)),
                        },
                    });
                    continue;
                }
                engine.set_active_producer(Some((ns_id, producer)));
                let exec_res =
                    engine.execute_sql_statement_deferred(ns_id, &mut conn_tx, &sql, &params);
                engine.set_active_producer(None);
                match exec_res {
                    Ok(outcome) => {
                        if let Some((ph, seq)) = idemp_key
                            && outcome.blocked_waiter.is_none()
                        {
                            engine.record_idempotent(ph, seq, outcome.result.rows_affected);
                        }
                        if let Some(waiter_id) = outcome.blocked_waiter {
                            lock_waiters.sql_waiters.insert(
                                waiter_id,
                                ParkedSqlWaiter {
                                    worker_id,
                                    handle,
                                    ns_id,
                                    conn_tx,
                                    autocommit_tx: outcome.blocked_autocommit_tx,
                                    producer,
                                    sql,
                                    params,
                                    meta,
                                },
                            );
                            continue;
                        }
                        let (result, durability) =
                            record_exec_outcome(outcome, producer.as_bytes(), &mut accum);
                        pending_replies.push(PendingReply {
                            worker_id,
                            durability,
                            reply: WriteReply {
                                handle,
                                meta,
                                conn_tx,
                                tx_still_pending: false,
                                result: Ok(result),
                            },
                        });
                    }
                    Err(e) => {
                        let tx_still_pending = conn_tx.is_some_and(|t| engine.is_tx_pending(t));
                        pending_replies.push(PendingReply {
                            worker_id,
                            durability: TX_FLAG_DURABLE,
                            reply: WriteReply {
                                handle,
                                meta,
                                conn_tx,
                                tx_still_pending,
                                result: Err(e),
                            },
                        });
                    }
                }
            }
            _ => unreachable!(),
        }
    }

    (accum.wal_dirty, accum.full_snapshot_rebuild)
}
