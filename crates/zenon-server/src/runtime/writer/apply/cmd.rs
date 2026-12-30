use std::sync::atomic::Ordering;

use zenon_core::{CoreClock, Lsn, NamespaceId, StorageEnv, ZenonError};
use zenon_engine::ZenonEngine;

use crate::cluster::ClusterRuntime;
use crate::runtime::server::{AdminStats, PoolStatsSnapshot};

use super::super::{EngineCmd, SnapshotSlot, WriterServices, WriterTelemetry};
use super::rebuild_and_publish;

pub(in crate::runtime::writer) struct CmdCtx<'a> {
    pub(in crate::runtime::writer) svc: &'a WriterServices<'a>,
    pub(in crate::runtime::writer) telemetry: &'a mut WriterTelemetry<'a>,
    pub(in crate::runtime::writer) snap: &'a mut SnapshotSlot<'a>,
}

pub(in crate::runtime::writer) fn handle_engine_cmd<E: StorageEnv>(
    cmd: EngineCmd,
    engine: &mut ZenonEngine<E>,
    cluster: Option<&mut ClusterRuntime<E>>,
    ctx: &mut CmdCtx<'_>,
) -> bool {
    let cfg = ctx.svc.cfg;
    let forward_pool = ctx.svc.forward_pool;
    let worker_metrics = ctx.telemetry.worker_metrics;
    let wal_preconverted_slots = ctx.telemetry.wal_preconverted_slots;
    let pitr_archived_segments = ctx.telemetry.pitr_archived_segments;
    let pitr_archive_gaps = ctx.telemetry.pitr_archive_gaps;
    let shadow_stats = &mut *ctx.telemetry.shadow_stats;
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
            let live_voters = cluster.as_ref().map_or(1, |cl| cl.data_voter_count());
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
                rebuild_and_publish(engine, ctx.snap);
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
                && let Ok(reclaimed) = engine.reclaim_wal_for_active_manifest(ckpt_lsn)
            {
                shadow_stats.wal_reclaimed_segments += reclaimed as u64;
            }
            let hib_candidates =
                engine.collect_hibernation_candidates(CoreClock::wall_ms(), cfg.ns_idle_evict_ms);
            for ns_id in hib_candidates {
                if engine.hibernate_namespace(NamespaceId(ns_id)).is_ok() {
                    changed = true;
                }
            }
            if changed {
                rebuild_and_publish(engine, ctx.snap);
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
                    rebuild_and_publish(engine, ctx.snap);
                }
                if let Some(checkpoint_lsn) = ckpt
                    && let Ok(reclaimed) = engine.reclaim_wal_for_active_manifest(checkpoint_lsn)
                {
                    shadow_stats.wal_reclaimed_segments += reclaimed as u64;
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
                    rebuild_and_publish(engine, ctx.snap);
                }
                if let Some(checkpoint_lsn) = ckpt
                    && let Ok(reclaimed) = engine.reclaim_wal_for_active_manifest(checkpoint_lsn)
                {
                    shadow_stats.wal_reclaimed_segments += reclaimed as u64;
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
                rebuild_and_publish(engine, ctx.snap);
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
                rebuild_and_publish(engine, ctx.snap);
            }
            let _ = reply.send(res);
        }
        EngineCmd::ListNamespaceSnapshots { ns_id, reply } => {
            let _ = reply.send(engine.list_namespace_snapshots(ns_id));
        }
        EngineCmd::RollbackNamespaceSnapshot { ns_id, name, reply } => {
            let res = engine.rollback_namespace_snapshot(ns_id, &name);
            if res.is_ok() {
                rebuild_and_publish(engine, ctx.snap);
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
                rebuild_and_publish(engine, ctx.snap);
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
                rebuild_and_publish(engine, ctx.snap);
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
                rebuild_and_publish(engine, ctx.snap);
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
