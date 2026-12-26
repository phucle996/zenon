use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use hashbrown::HashSet;
use zenon_core::{
    CoreClock, LogisticsTask, Lsn, NamespaceId, StorageEnv, TableId, ZenonError, wyhash_bytes,
};
use zenon_topology::{EntryPayload, LogEntry};
use zenon_transport::ZNW1_IDEMPOTENT_SEQ_BIT;
use zenon_wal::{TX_FLAG_DURABLE, WalChangeRecord};

use crate::runtime::server::{AdminStats, PoolStatsSnapshot};
use crate::runtime::stream_hub::StreamHub;
use crate::sql::ddl_namespace::{NamespaceDdlCtx, exec_namespace_ddl_standalone};
use crate::sql::ddl_rbac::exec_rbac_ddl_standalone;
use crate::topology_runtime::{ClusterRuntime, LocalRaftView};
use zenon_engine::{PendingRowChange, ReplicatedEntry, ZenonEngine, decode_replicated_entry};

use super::boxes::{BoxClientTarget, BoxWatchHub};
use super::locks::{LockWaiterTable, ParkedSqlWaiter, StreamLockTarget};
use super::{
    EngineCmd, LogisticsHandle, PendingProposal, PendingProposalKind, PendingReply, SnapshotSlot,
    WriteReply, WriteReq, WriterServices, WriterTelemetry,
};

pub(super) struct CmdCtx<'a> {
    pub(super) svc: &'a WriterServices<'a>,
    pub(super) logistics: LogisticsHandle<'a>,
    pub(super) telemetry: &'a mut WriterTelemetry<'a>,
    pub(super) snap: &'a mut SnapshotSlot<'a>,
}

pub(super) fn handle_engine_cmd<E: StorageEnv>(
    cmd: EngineCmd,
    engine: &mut ZenonEngine<E>,
    cluster: Option<&mut ClusterRuntime<E>>,
    ctx: &mut CmdCtx<'_>,
) -> bool {
    let cfg = ctx.svc.cfg;
    let forward_pool = ctx.svc.forward_pool;
    let worker_metrics = ctx.telemetry.worker_metrics;
    let logistics_tx = ctx.logistics.tx;
    let logistics_wake = ctx.logistics.wake;
    let wal_preconverted_slots = ctx.telemetry.wal_preconverted_slots;
    let pitr_archived_segments = ctx.telemetry.pitr_archived_segments;
    let pitr_archive_gaps = ctx.telemetry.pitr_archive_gaps;
    let shadow_stats = &mut *ctx.telemetry.shadow_stats;
    let current_snap = &mut *ctx.snap.current;
    let read_snapshot = ctx.snap.published;
    match cmd {
        EngineCmd::GetStats(reply) => {
            let mut es = engine.stats();
            let mut active_conns = 0usize;
            let mut all_guard_pages = !worker_metrics.is_empty();
            for wm in worker_metrics {
                active_conns += wm.active_connections.load(Ordering::Relaxed);
                es.queries_executed += wm.queries_executed.load(Ordering::Relaxed);
                es.plan_cache_hits += wm.plan_cache_hits.load(Ordering::Relaxed);
                es.plan_cache_misses += wm.plan_cache_misses.load(Ordering::Relaxed);
                es.plan_cache_entries += wm.plan_cache_entries.load(Ordering::Relaxed);
                es.micro_plan_cache_hits += wm.micro_plan_cache_hits.load(Ordering::Relaxed);
                es.micro_plan_cache_misses += wm.micro_plan_cache_misses.load(Ordering::Relaxed);
                es.micro_plan_cache_entries += wm.micro_plan_cache_entries.load(Ordering::Relaxed);
                es.pre_agg_hits += wm.pre_agg_hits.load(Ordering::Relaxed);
                es.pages_pruned += wm.pages_pruned.load(Ordering::Relaxed);
                es.batches_yielded += wm.batches_yielded.load(Ordering::Relaxed);
                es.parallel_batch_scans += wm.parallel_batch_scans.load(Ordering::Relaxed);
                all_guard_pages &= wm.guard_pages_active.load(Ordering::Acquire);
            }
            let rdma = cluster
                .as_ref()
                .map(|cl| cl.rdma_stats())
                .unwrap_or_default();
            let auto_heal_migrations = cluster
                .as_ref()
                .map_or(0, |cl| cl.auto_heal_migrations());
            let live_voters = cluster
                .as_ref()
                .map_or(1, |cl| cl.data_voter_count());
            let st = AdminStats {
                active_connections: active_conns,
                engine: es,
                repacked_tablets: shadow_stats.repacked_tablets,
                coalesced_pairs: shadow_stats.coalesced_pairs,
                wal_reclaimed_segments: shadow_stats.wal_reclaimed_segments,
                undo_gc_records: shadow_stats.undo_gc_records,
                sealed_tablets: shadow_stats.sealed_tablets,
                pool_stats: PoolStatsSnapshot::from(forward_pool.stats()),
                worker_guard_pages: all_guard_pages,
                pax_manifest_gen: engine.pax_manifest_gen(),
                pax_checkpoint_lsn: engine.pax_checkpoint_lsn().0,
                boot_recovery_ms: engine.boot_recovery_ms(),
                wal_preconverted_slots: wal_preconverted_slots.load(Ordering::Acquire),
                pitr_archived_segments: pitr_archived_segments.load(Ordering::Acquire),
                pitr_archive_gaps: pitr_archive_gaps.load(Ordering::Acquire),
                rdma_enabled: rdma.enabled,
                rdma_active_peers: rdma.active_peers,
                rdma_tx_frames: rdma.tx_frames,
                rdma_rx_frames: rdma.rx_frames,
                rdma_tx_bytes: rdma.tx_bytes,
                rdma_rx_bytes: rdma.rx_bytes,
                auto_heal_migrations,
                live_voters,
            };
            let _ = reply.send(st);
        }
        EngineCmd::SealAll(reply) => {
            let res = engine.seal_and_checkpoint_pax(None).map(|outcome| {
                shadow_stats.sealed_tablets += outcome.sealed_count as u64;
                if let Some(ckpt_lsn) = outcome.checkpoint_lsn
                    && let Ok(reclaimed) = engine.reclaim_wal_for_active_manifest(ckpt_lsn)
                {
                    shadow_stats.wal_reclaimed_segments += reclaimed as u64;
                }
                *current_snap = Arc::new(engine.build_read_snapshot());
                read_snapshot.publish(Arc::clone(current_snap));
                outcome.sealed_count
            });
            let _ = reply.send(res);
        }
        EngineCmd::CaptureSnapshot { name, reply } => {
            let _ = reply.send(engine.capture_snapshot(&name));
        }
        EngineCmd::TransferLeader { target, reply } => {
            let res = match cluster {
                Some(cl) => cl.initiate_transfer_leader(target, CoreClock::now_ns()),
                None => Err(ZenonError::InvalidArg(
                    "leader transfer requires quorum mode".into(),
                )),
            };
            let _ = reply.send(res);
        }
        EngineCmd::ShadowTick { seal_threshold } => {
            let mut changed = false;
            let mut committed_ckpt: Option<Lsn> = None;
            if let Ok(outcome) = engine.seal_and_checkpoint_pax(Some(seal_threshold)) {
                if outcome.sealed_count > 0 {
                    shadow_stats.sealed_tablets += outcome.sealed_count as u64;
                    changed = true;
                }
                if outcome.checkpoint_lsn.is_some() {
                    committed_ckpt = outcome.checkpoint_lsn;
                }
            }
            if let Ok(rep) = engine.run_maintenance_without_wal_gc() {
                shadow_stats.repacked_tablets += rep.repacked_tablets as u64;
                shadow_stats.coalesced_pairs += rep.coalesced_pairs as u64;
                shadow_stats.undo_gc_records += rep.undo_gc_records as u64;
                if rep.repacked_tablets > 0 || rep.coalesced_pairs > 0 {
                    changed = true;
                    if let Ok(Some(ckpt_lsn)) = engine.commit_pax_checkpoint() {
                        committed_ckpt = Some(ckpt_lsn);
                    }
                }
            }
            if let Some(ckpt_lsn) = committed_ckpt
                && logistics_tx.dispatch(LogisticsTask::ReclaimWalSlots {
                    checkpoint_lsn: ckpt_lsn,
                })
            {
                logistics_wake.signal();
            }
            let hib_candidates =
                engine.collect_hibernation_candidates(CoreClock::wall_ms(), cfg.ns_idle_evict_ms);
            for ns_id in hib_candidates {
                if logistics_tx.dispatch(LogisticsTask::HibernateNamespace {
                    ns_id: NamespaceId(ns_id),
                }) {
                    logistics_wake.signal();
                }
            }
            if changed {
                *current_snap = Arc::new(engine.build_read_snapshot());
                read_snapshot.publish(Arc::clone(current_snap));
            }
        }
        EngineCmd::SealTabletToColdPax {
            table_id,
            tablet_id,
        } => {
            if let Ok((sealed, ckpt)) =
                engine.seal_single_tablet_and_checkpoint(table_id, tablet_id)
            {
                if sealed {
                    shadow_stats.sealed_tablets += 1;
                    *current_snap = Arc::new(engine.build_read_snapshot());
                    read_snapshot.publish(Arc::clone(current_snap));
                }
                if let Some(checkpoint_lsn) = ckpt
                    && logistics_tx.dispatch(LogisticsTask::ReclaimWalSlots { checkpoint_lsn })
                {
                    logistics_wake.signal();
                }
            }
        }
        EngineCmd::RepackColdPax {
            table_id,
            tablet_id,
        } => {
            if let Ok((repacked, ckpt)) =
                engine.repack_single_tablet_and_checkpoint(table_id, tablet_id)
            {
                if repacked {
                    shadow_stats.repacked_tablets += 1;
                    *current_snap = Arc::new(engine.build_read_snapshot());
                    read_snapshot.publish(Arc::clone(current_snap));
                }
                if let Some(checkpoint_lsn) = ckpt
                    && logistics_tx.dispatch(LogisticsTask::ReclaimWalSlots { checkpoint_lsn })
                {
                    logistics_wake.signal();
                }
            }
        }
        EngineCmd::ReclaimWalSlots { checkpoint_lsn } => {
            if let Ok(reclaimed) = engine.reclaim_wal_for_active_manifest(checkpoint_lsn) {
                shadow_stats.wal_reclaimed_segments += reclaimed as u64;
            }
        }
        EngineCmd::HibernateNamespace { ns_id, reply } => {
            let res = engine.hibernate_namespace(ns_id);
            if res.is_ok() {
                *current_snap = Arc::new(engine.build_read_snapshot());
                read_snapshot.publish(Arc::clone(current_snap));
            }
            if let Some(tx) = reply {
                let _ = tx.send(res);
            }
        }
        EngineCmd::ListNamespaces(reply) => {
            let _ = reply.send(engine.list_namespaces());
        }
        EngineCmd::SetNamespaceQuota {
            ns_id,
            quota,
            reply,
        } => {
            let _ = reply.send(engine.set_namespace_quota(ns_id, quota));
        }
        EngineCmd::SnapshotNamespaceHardlink { ns_id, name, reply } => {
            let res = engine.snapshot_namespace(ns_id, &name);
            if res.is_ok() {
                *current_snap = Arc::new(engine.build_read_snapshot());
                read_snapshot.publish(Arc::clone(current_snap));
            }
            let _ = reply.send(res);
        }
        EngineCmd::ListNamespaceSnapshots { ns_id, reply } => {
            let _ = reply.send(engine.list_namespace_snapshots(ns_id));
        }
        EngineCmd::RollbackNamespaceSnapshot { ns_id, name, reply } => {
            let res = engine.rollback_namespace_snapshot(ns_id, &name);
            if res.is_ok() {
                *current_snap = Arc::new(engine.build_read_snapshot());
                read_snapshot.publish(Arc::clone(current_snap));
            }
            let _ = reply.send(res);
        }
        EngineCmd::CloneNamespaceSnapshot {
            src_ns_id,
            snap_name,
            dst_ns_name,
            reply,
        } => {
            let res = engine.clone_namespace_snapshot(src_ns_id, &snap_name, &dst_ns_name);
            if res.is_ok() {
                *current_snap = Arc::new(engine.build_read_snapshot());
                read_snapshot.publish(Arc::clone(current_snap));
            }
            let _ = reply.send(res);
        }
        EngineCmd::DropNamespaceSnapshot { ns_id, name, reply } => {
            let _ = reply.send(engine.drop_namespace_snapshot(ns_id, &name));
        }
        EngineCmd::PrepareBackupSnapshot {
            backup_id,
            namespace_filter,
            reply,
        } => {
            let res = engine.prepare_backup_snapshot_view(backup_id, namespace_filter);
            if res.is_ok() {
                *current_snap = Arc::new(engine.build_read_snapshot());
                read_snapshot.publish(Arc::clone(current_snap));
            }
            let _ = reply.send(res);
        }
        EngineCmd::CleanupBackupSnapshots { snap_name, ns_ids } => {
            engine.cleanup_backup_snapshots(&snap_name, &ns_ids);
        }
        EngineCmd::MountRestoredNamespace {
            ns_name,
            archived_ns_id,
            quota,
            staged_ns_dir,
            reply,
        } => {
            let res =
                engine.mount_restored_namespace(&ns_name, archived_ns_id, quota, &staged_ns_dir);
            if res.is_ok() {
                *current_snap = Arc::new(engine.build_read_snapshot());
                read_snapshot.publish(Arc::clone(current_snap));
            }
            let _ = reply.send(res);
        }
        EngineCmd::StartLiveSync {
            ns_id,
            tablet_id,
            target,
            base_lsn,
            pax_bytes,
            hot_bytes,
            reply,
        } => {
            let res = match cluster {
                Some(cl) => {
                    cl.start_live_sync(ns_id, tablet_id, target, base_lsn, pax_bytes, hot_bytes)
                }
                None => Err(ZenonError::InvalidArg(
                    "live sync requires cluster mode".into(),
                )),
            };
            let _ = reply.send(res);
        }
        EngineCmd::DrainLiveSyncs(reply) => {
            let done = match cluster {
                Some(cl) => cl.drain_completed_live_syncs(),
                None => Vec::new(),
            };
            let _ = reply.send(done);
        }
        EngineCmd::Shutdown => return true,
    }
    false
}

pub(super) struct StandaloneBatchBufs<'a> {
    pub(super) batch: &'a mut Vec<WriteReq>,
    pub(super) pending_replies: &'a mut Vec<PendingReply>,
    pub(super) dirty_keys: &'a mut Vec<(TableId, Vec<u8>)>,
    pub(super) wal_changes: &'a mut Vec<WalChangeRecord>,
    pub(super) lock_waiters: &'a mut LockWaiterTable,
    pub(super) box_hub: &'a mut BoxWatchHub,
    pub(super) stream_hub: &'a StreamHub,
}

fn push_committed_changes(
    changes: Vec<PendingRowChange>,
    producer_bytes: &[u8],
    out: &mut Vec<WalChangeRecord>,
) {
    for ch in changes {
        let mut rec = WalChangeRecord {
            lsn: Lsn(0),
            hlc_ts: 0,
            ns_id: ch.ns_id,
            table_id: ch.table_id,
            bucket_id: ch.bucket_id,
            op: ch.op,
            producer_len: 0,
            producer: [0u8; 32],
            pk: ch.pk,
            before: ch.before,
            after: ch.after,
        };
        rec.set_producer(producer_bytes);
        out.push(rec);
    }
}

pub(super) fn apply_standalone_batch<E: StorageEnv + Send>(
    engine: &mut ZenonEngine<E>,
    svc: &WriterServices<'_>,
    bufs: &mut StandaloneBatchBufs<'_>,
) -> (bool, bool) {
    let StandaloneBatchBufs {
        batch,
        pending_replies,
        dirty_keys: batch_dirty_keys,
        wal_changes,
        lock_waiters,
        box_hub,
        stream_hub,
    } = bufs;
    pending_replies.clear();
    batch_dirty_keys.clear();
    wal_changes.clear();
    let mut wal_dirty = false;
    let mut full_snapshot_rebuild = false;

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
                let (dirty, dkeys) = box_hub.handle_box_push(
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
                wal_dirty |= dirty;
                batch_dirty_keys.extend(dkeys);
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
                wal_dirty |= box_hub.handle_box_ack(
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
                let res = exec_namespace_ddl_standalone(engine, &ddl_ctx, &stmt);
                let reply_res = match res {
                    Ok((exec_res, rebuild)) => {
                        full_snapshot_rebuild |= rebuild;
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
                let idemp_key = if conn_tx.is_none()
                    && (meta.req_tx_id & ZNW1_IDEMPOTENT_SEQ_BIT) != 0
                {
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
                    pending_replies.push(PendingReply {
                        worker_id,
                        durability: TX_FLAG_DURABLE,
                        reply: WriteReply {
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
                        let durability = if outcome.wal_dirty {
                            0
                        } else {
                            TX_FLAG_DURABLE
                        };
                        wal_dirty |= outcome.wal_dirty;
                        full_snapshot_rebuild |= outcome.full_snapshot_rebuild;
                        if !outcome.committed_changes.is_empty() {
                            push_committed_changes(
                                outcome.committed_changes,
                                producer.as_bytes(),
                                wal_changes,
                            );
                        }
                        batch_dirty_keys.extend(outcome.dirty_keys);
                        pending_replies.push(PendingReply {
                            worker_id,
                            durability,
                            reply: WriteReply {
                                handle,
                                meta,
                                conn_tx,
                                tx_still_pending: false,
                                result: Ok(outcome.result),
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
        }
    }

    (wal_dirty, full_snapshot_rebuild)
}

pub(super) struct ClusterApplyCtx<'a> {
    pub(super) local_raft_view: &'a LocalRaftView,
    pub(super) pending_proposals: &'a mut VecDeque<PendingProposal>,
    pub(super) in_flight_raft_keys: &'a mut HashSet<(TableId, Vec<u8>)>,
    pub(super) pending_replies: &'a mut Vec<PendingReply>,
    pub(super) batch_dirty_keys: &'a mut Vec<(TableId, Vec<u8>)>,
    pub(super) wal_changes: &'a mut Vec<WalChangeRecord>,
}

pub(super) fn apply_committed_cluster_entries<E: StorageEnv + Send>(
    committed: Vec<LogEntry>,
    engine: &mut ZenonEngine<E>,
    ctx: &mut ClusterApplyCtx<'_>,
) -> (bool, bool) {
    let local_raft_view = ctx.local_raft_view;
    let pending_proposals = &mut *ctx.pending_proposals;
    let in_flight_raft_keys = &mut *ctx.in_flight_raft_keys;
    let pending_replies = &mut *ctx.pending_replies;
    let batch_dirty_keys = &mut *ctx.batch_dirty_keys;
    let wal_changes = &mut *ctx.wal_changes;

    pending_replies.clear();
    batch_dirty_keys.clear();
    wal_changes.clear();
    let mut wal_dirty = false;
    let mut full_snapshot_rebuild = false;

    for entry in committed {
        while let Some(front) = pending_proposals.front() {
            if front.lsn < entry.index || (front.lsn == entry.index && front.term != entry.term) {
                let stale = pending_proposals.pop_front().unwrap();
                for k in &stale.conflict_keys {
                    in_flight_raft_keys.remove(k);
                }
                match stale.kind {
                    PendingProposalKind::CommitTx(tid)
                    | PendingProposalKind::AutocommitStaged { tx_id: tid, .. } => {
                        engine.abort_tx(tid);
                    }
                    PendingProposalKind::Ddl => {}
                }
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
            } else {
                break;
            }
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
                }) => match engine.commit_staged_tx_deferred(tid) {
                    Ok(outcome) => {
                        let durability = if outcome.wal_dirty {
                            0
                        } else {
                            TX_FLAG_DURABLE
                        };
                        wal_dirty |= outcome.wal_dirty;
                        full_snapshot_rebuild |= outcome.full_snapshot_rebuild;
                        if !outcome.committed_changes.is_empty() {
                            push_committed_changes(
                                outcome.committed_changes,
                                b"cluster",
                                wal_changes,
                            );
                        }
                        batch_dirty_keys.extend(outcome.dirty_keys);
                        pending_replies.push(PendingReply {
                            worker_id,
                            durability,
                            reply: WriteReply {
                                handle,
                                meta,
                                conn_tx: None,
                                tx_still_pending: false,
                                result: Ok(outcome.result),
                            },
                        });
                    }
                    Err(e) => {
                        pending_replies.push(PendingReply {
                            worker_id,
                            durability: TX_FLAG_DURABLE,
                            reply: WriteReply {
                                handle,
                                meta,
                                conn_tx: None,
                                tx_still_pending: false,
                                result: Err(e),
                            },
                        });
                    }
                },
                Some(PendingProposal {
                    kind: PendingProposalKind::AutocommitStaged { tx_id, result },
                    worker_id,
                    handle,
                    meta,
                    ..
                }) => match engine.commit_staged_tx_deferred(tx_id) {
                    Ok(outcome) => {
                        if let ReplicatedEntry::RowBatch {
                            idempotency: Some((ph, seq, rows)),
                            ..
                        } = repl
                        {
                            engine.record_idempotent(ph, seq, rows);
                        }
                        let durability = if outcome.wal_dirty {
                            0
                        } else {
                            TX_FLAG_DURABLE
                        };
                        wal_dirty |= outcome.wal_dirty;
                        full_snapshot_rebuild |= outcome.full_snapshot_rebuild;
                        if !outcome.committed_changes.is_empty() {
                            push_committed_changes(
                                outcome.committed_changes,
                                b"cluster",
                                wal_changes,
                            );
                        }
                        batch_dirty_keys.extend(outcome.dirty_keys);
                        pending_replies.push(PendingReply {
                            worker_id,
                            durability,
                            reply: WriteReply {
                                handle,
                                meta,
                                conn_tx: None,
                                tx_still_pending: false,
                                result: Ok(result),
                            },
                        });
                    }
                    Err(e) => {
                        pending_replies.push(PendingReply {
                            worker_id,
                            durability: TX_FLAG_DURABLE,
                            reply: WriteReply {
                                handle,
                                meta,
                                conn_tx: None,
                                tx_still_pending: false,
                                result: Err(e),
                            },
                        });
                    }
                },
                Some(PendingProposal {
                    kind: PendingProposalKind::Ddl,
                    worker_id,
                    handle,
                    meta,
                    ..
                }) => {
                    if let ReplicatedEntry::Ddl { ns_id, sql, .. } = repl {
                        let mut local_tx = None;
                        match engine.execute_sql_statement_deferred(
                            NamespaceId(ns_id),
                            &mut local_tx,
                            &sql,
                            &[],
                        ) {
                            Ok(outcome) => {
                                let durability = if outcome.wal_dirty {
                                    0
                                } else {
                                    TX_FLAG_DURABLE
                                };
                                wal_dirty |= outcome.wal_dirty;
                                full_snapshot_rebuild |= outcome.full_snapshot_rebuild;
                                if !outcome.committed_changes.is_empty() {
                                    push_committed_changes(
                                        outcome.committed_changes,
                                        b"cluster",
                                        wal_changes,
                                    );
                                }
                                batch_dirty_keys.extend(outcome.dirty_keys);
                                pending_replies.push(PendingReply {
                                    worker_id,
                                    durability,
                                    reply: WriteReply {
                                        handle,
                                        meta,
                                        conn_tx: local_tx,
                                        tx_still_pending: false,
                                        result: Ok(outcome.result),
                                    },
                                });
                            }
                            Err(e) => {
                                pending_replies.push(PendingReply {
                                    worker_id,
                                    durability: TX_FLAG_DURABLE,
                                    reply: WriteReply {
                                        handle,
                                        meta,
                                        conn_tx: None,
                                        tx_still_pending: false,
                                        result: Err(e),
                                    },
                                });
                            }
                        }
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
                        if let Ok(outcome) =
                            engine.apply_replicated_batch(NamespaceId(ns_id), &row_ops, &box_ops)
                        {
                            if let Some((ph, seq, rows)) = idempotency {
                                engine.record_idempotent(ph, seq, rows);
                            }
                            wal_dirty |= outcome.wal_dirty;
                            full_snapshot_rebuild |= outcome.full_snapshot_rebuild;
                            if !outcome.committed_changes.is_empty() {
                                push_committed_changes(
                                    outcome.committed_changes,
                                    b"cluster",
                                    wal_changes,
                                );
                            }
                            batch_dirty_keys.extend(outcome.dirty_keys);
                        }
                    }
                    ReplicatedEntry::Ddl { ns_id, sql, .. } => {
                        if ns_id == 0
                            && let Ok(parsed) = zenon_planner::parse_sql(&sql)
                        {
                            match parsed {
                                zenon_planner::Statement::CreateNamespace(s) => {
                                    let default_q = zenon_storage::NamespaceQuota::default();
                                    let quota = zenon_storage::NamespaceQuota {
                                        max_ram_bytes: s
                                            .max_ram_mb
                                            .map_or(default_q.max_ram_bytes, |mb| {
                                                mb.saturating_mul(1024 * 1024)
                                            }),
                                        max_disk_bytes: s
                                            .max_disk_mb
                                            .map_or(default_q.max_disk_bytes, |mb| {
                                                mb.saturating_mul(1024 * 1024)
                                            }),
                                        max_conns: s.max_conns.unwrap_or(default_q.max_conns),
                                        _pad: 0,
                                        max_wal_bytes_per_sec: default_q.max_wal_bytes_per_sec,
                                    };
                                    if engine.namespace_id_by_name(&s.name).is_none()
                                        && engine.create_namespace(&s.name, s.ns_id, quota).is_ok()
                                    {
                                        full_snapshot_rebuild = true;
                                    }
                                }
                                zenon_planner::Statement::DropNamespace { name, if_exists }
                                    if engine
                                        .drop_namespace(&name, if_exists)
                                        .ok()
                                        .flatten()
                                        .is_some() =>
                                {
                                    full_snapshot_rebuild = true;
                                }
                                _ => {}
                            }
                        } else {
                            let mut local_tx = None;
                            if let Ok(outcome) = engine.execute_sql_statement_deferred(
                                NamespaceId(ns_id),
                                &mut local_tx,
                                &sql,
                                &[],
                            ) {
                                wal_dirty |= outcome.wal_dirty;
                                full_snapshot_rebuild |= outcome.full_snapshot_rebuild;
                                if !outcome.committed_changes.is_empty() {
                                    push_committed_changes(
                                        outcome.committed_changes,
                                        b"cluster",
                                        wal_changes,
                                    );
                                }
                                batch_dirty_keys.extend(outcome.dirty_keys);
                            }
                        }
                    }
                },
            }
        }

        local_raft_view.set_applied_index(entry.index);
    }

    (wal_dirty, full_snapshot_rebuild)
}
