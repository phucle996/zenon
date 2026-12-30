use std::collections::VecDeque;

use hashbrown::HashSet;
use zenon_core::{CoreClock, NamespaceId, StorageEnv, TableId, ZenonError};
use zenon_engine::{ReplicatedEntry, ZenonEngine, decode_replicated_entry};
use zenon_raft::{EntryPayload, LogEntry};
use zenon_storage::NamespaceQuota;
use zenon_wal::{TX_FLAG_DURABLE, WalChangeRecord};

use crate::cluster::LocalRaftView;
use crate::sql::ddl_namespace::build_namespace_quota;

use super::super::{PendingProposal, PendingProposalKind, PendingReply, WriteReply};
use super::{BatchOutcomeAccum, record_exec_outcome};

pub(in crate::runtime::writer) struct ClusterApplyCtx<'a> {
    pub(in crate::runtime::writer) local_raft_view: &'a LocalRaftView,
    pub(in crate::runtime::writer) pending_proposals: &'a mut VecDeque<PendingProposal>,
    pub(in crate::runtime::writer) in_flight_raft_keys: &'a mut HashSet<(TableId, Vec<u8>)>,
    pub(in crate::runtime::writer) pending_replies: &'a mut Vec<PendingReply>,
    pub(in crate::runtime::writer) batch_dirty_keys: &'a mut Vec<(TableId, Vec<u8>)>,
    pub(in crate::runtime::writer) wal_changes: &'a mut Vec<WalChangeRecord>,
}

pub(in crate::runtime::writer) fn apply_committed_cluster_entries<E: StorageEnv + Send>(
    committed: Vec<LogEntry>,
    engine: &mut ZenonEngine<E>,
    ctx: &mut ClusterApplyCtx<'_>,
) -> (bool, bool) {
    let local_raft_view = ctx.local_raft_view;
    let pending_proposals = &mut *ctx.pending_proposals;
    let in_flight_raft_keys = &mut *ctx.in_flight_raft_keys;
    let pending_replies = &mut *ctx.pending_replies;

    pending_replies.clear();
    ctx.batch_dirty_keys.clear();
    ctx.wal_changes.clear();
    let mut accum = BatchOutcomeAccum {
        wal_dirty: false,
        full_snapshot_rebuild: false,
        dirty_keys: ctx.batch_dirty_keys,
        wal_changes: ctx.wal_changes,
    };

    for entry in committed {
        while pending_proposals
            .front()
            .is_some_and(|f| f.lsn < entry.index || (f.lsn == entry.index && f.term != entry.term))
        {
            let Some(stale) = pending_proposals.pop_front() else {
                break;
            };
            super::super::abort_pending_proposal(engine, in_flight_raft_keys, &stale);
            pending_replies.push(PendingReply {
                worker_id: stale.worker_id,
                durability: TX_FLAG_DURABLE,
                reply: WriteReply {
                    handle: stale.handle,
                    meta: stale.meta,
                    conn_tx: None,
                    tx_still_pending: false,
                    result: Err(ZenonError::TxConflict(
                        "leadership lost before commit".into(),
                    )),
                },
            });
        }

        let matched_prop = if pending_proposals
            .front()
            .is_some_and(|p| p.lsn == entry.index && p.term == entry.term)
        {
            let prop = pending_proposals.pop_front();
            if let Some(ref p) = prop {
                for k in &p.conflict_keys {
                    in_flight_raft_keys.remove(k);
                }
            }
            prop
        } else {
            None
        };

        let mut advance_applied = true;
        if let EntryPayload::Data(bytes) = entry.payload
            && let Ok(repl) = decode_replicated_entry(&bytes)
        {
            engine
                .tx_manager()
                .hlc()
                .observe_remote(repl.commit_ts(), CoreClock::wall_ms());

            match matched_prop {
                Some(PendingProposal {
                    kind: PendingProposalKind::CommitTx(tid),
                    worker_id,
                    handle,
                    meta,
                    ..
                }) => {
                    let (durability, result) = match engine.commit_staged_tx_deferred(tid) {
                        Ok(outcome) => {
                            let (res, dur) = record_exec_outcome(outcome, b"cluster", &mut accum);
                            (dur, Ok(res))
                        }
                        Err(e) => (TX_FLAG_DURABLE, Err(e)),
                    };
                    pending_replies.push(PendingReply {
                        worker_id,
                        durability,
                        reply: WriteReply {
                            handle,
                            meta,
                            conn_tx: None,
                            tx_still_pending: false,
                            result,
                        },
                    });
                }
                Some(PendingProposal {
                    kind: PendingProposalKind::AutocommitStaged { tx_id, result },
                    worker_id,
                    handle,
                    meta,
                    ..
                }) => {
                    let dup_rows = match &repl {
                        ReplicatedEntry::RowBatch {
                            idempotency: Some((ph, seq, _)),
                            ..
                        } => engine.lookup_idempotent(*ph, *seq),
                        _ => None,
                    };
                    let (durability, reply_res) = if let Some(cached_rows) = dup_rows {
                        engine.abort_tx(tx_id);
                        (
                            TX_FLAG_DURABLE,
                            Ok(super::super::idempotent_ok_result(cached_rows)),
                        )
                    } else {
                        match engine.commit_staged_tx_deferred(tx_id) {
                            Ok(outcome) => {
                                if let ReplicatedEntry::RowBatch {
                                    idempotency: Some((ph, seq, rows)),
                                    ..
                                } = repl
                                {
                                    engine.record_idempotent(ph, seq, rows);
                                }
                                let (_, dur) =
                                    record_exec_outcome(outcome, b"cluster", &mut accum);
                                (dur, Ok(result))
                            }
                            Err(e) => (TX_FLAG_DURABLE, Err(e)),
                        }
                    };
                    pending_replies.push(PendingReply {
                        worker_id,
                        durability,
                        reply: WriteReply {
                            handle,
                            meta,
                            conn_tx: None,
                            tx_still_pending: false,
                            result: reply_res,
                        },
                    });
                }
                Some(PendingProposal {
                    kind: PendingProposalKind::Ddl,
                    worker_id,
                    handle,
                    meta,
                    ..
                }) => {
                    if let ReplicatedEntry::Ddl { ns_id, sql, .. } = repl {
                        let mut local_tx = None;
                        let (durability, conn_tx, result) = match engine
                            .execute_sql_statement_deferred(
                                NamespaceId(ns_id),
                                &mut local_tx,
                                &sql,
                                &[],
                            ) {
                            Ok(outcome) => {
                                let (res, dur) =
                                    record_exec_outcome(outcome, b"cluster", &mut accum);
                                (dur, local_tx, Ok(res))
                            }
                            Err(e) => (TX_FLAG_DURABLE, None, Err(e)),
                        };
                        pending_replies.push(PendingReply {
                            worker_id,
                            durability,
                            reply: WriteReply {
                                handle,
                                meta,
                                conn_tx,
                                tx_still_pending: false,
                                result,
                            },
                        });
                    }
                }
                None => match repl {
                    ReplicatedEntry::RowBatch {
                        ns_id,
                        row_ops,
                        box_ops,
                        idempotency,
                        ..
                    } => {
                        if let Some((ph, seq, _)) = idempotency
                            && engine.lookup_idempotent(ph, seq).is_some()
                        {
                            local_raft_view.set_applied_index(entry.index);
                            continue;
                        }
                        match engine.apply_replicated_batch(NamespaceId(ns_id), &row_ops, &box_ops)
                        {
                            Ok(outcome) => {
                                if let Some((ph, seq, rows)) = idempotency {
                                    engine.record_idempotent(ph, seq, rows);
                                }
                                let _ = record_exec_outcome(outcome, b"cluster", &mut accum);
                            }
                            Err(_) => {
                                advance_applied = false;
                            }
                        }
                    }
                    ReplicatedEntry::Ddl { ns_id, sql, .. } => {
                        if ns_id == 0
                            && let Ok(parsed) = zenon_planner::parse_sql(&sql)
                        {
                            match parsed {
                                zenon_planner::Statement::CreateNamespace(s) => {
                                    let quota = build_namespace_quota(
                                        NamespaceQuota::default(),
                                        s.max_ram_mb,
                                        s.max_disk_mb,
                                        s.max_conns,
                                    );
                                    if engine.namespace_id_by_name(&s.name).is_none() {
                                        match engine.create_namespace(&s.name, s.ns_id, quota) {
                                            Ok(_) => accum.full_snapshot_rebuild = true,
                                            Err(_) => advance_applied = false,
                                        }
                                    }
                                }
                                zenon_planner::Statement::DropNamespace { name, if_exists } => {
                                    match engine.drop_namespace(&name, if_exists) {
                                        Ok(Some(_)) => accum.full_snapshot_rebuild = true,
                                        Ok(None) => {}
                                        Err(_) => advance_applied = false,
                                    }
                                }
                                _ => {}
                            }
                        } else {
                            let mut local_tx = None;
                            match engine.execute_sql_statement_deferred(
                                NamespaceId(ns_id),
                                &mut local_tx,
                                &sql,
                                &[],
                            ) {
                                Ok(outcome) => {
                                    let _ = record_exec_outcome(outcome, b"cluster", &mut accum);
                                }
                                Err(_) => advance_applied = false,
                            }
                        }
                    }
                },
            }
        }

        if advance_applied {
            local_raft_view.set_applied_index(entry.index);
        } else {
            break;
        }
    }

    (accum.wal_dirty, accum.full_snapshot_rebuild)
}
