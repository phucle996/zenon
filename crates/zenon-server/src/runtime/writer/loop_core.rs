use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, mpsc};

use arc_swap::ArcSwap;
use hashbrown::HashSet;
use zenon_backup::{BackupProfileRegistry, RedactedBackupProfile};
use zenon_core::{
    CoreClock, CoreId, Lsn, Result, SelectedBlockIoPath, SpscRing, StorageEnv, TableId, ZenonError,
    bootstrap_probe, pin_thread_to_core,
};
use crate::runtime::lanes::{FrontlineLaneHandle, LogisticsTask};
use zenon_identity::IdentityEngine;
use zenon_pool::ZenonPoolManager;
use zenon_raft::{TopologyMode, TopologyWatch};
use zenon_wal::{
    LinuxIoUringEnv, LinuxPosixEnv, TX_FLAG_ABORTED, TX_FLAG_DURABLE, WalChangeRecord,
    WalRingBroker,
};

use crate::cluster::{
    ClusterRuntime, DATA_TABLET_ID, ForwardReq, ForwardedReply, LocalRaftView, NativeForwardConn,
};
use crate::config::ServerConfig;
use crate::runtime::server::{
    CLUSTER_POLL_TIMEOUT_MS, EventFd, MAX_GROUP_COMMIT_BATCH, POLL_TIMEOUT_MS,
};
use crate::runtime::snapshot_bus::SnapshotPublisher;
use crate::runtime::stream_hub::StreamHub;
use zenon_engine::{EngineOpenOptions, WorkerReadMetrics, ZenonEngine};

use super::apply::{
    ClusterApplyCtx, CmdCtx, StandaloneBatchBufs, apply_committed_cluster_entries,
    apply_standalone_batch, handle_engine_cmd, rebuild_and_publish,
};
use super::boxes::{BoxWatchHub, PendingBoxAck, deliver_pending_box_acks};
use super::lanes::IntraLaneMesh;
use super::cluster::{
    ClusterBatchState, complete_pending_reads, fail_lost_leadership_proposals,
    poll_cluster_and_meta, submit_cluster_batch,
};
use super::locks::LockWaiterTable;
use super::{
    EngineCmd, LogisticsHandle, PendingMetaProposal, PendingProposal, PendingRead, PendingReply,
    ShadowCounters, SnapshotSlot, WorkerReplyBus, WriteReply, WriteReq, WriterServices,
    WriterTelemetry, WriterWake, flush_worker_signals, push_reply_to_worker,
};

pub(crate) struct WriterCoreArgs {
    pub(crate) core: CoreId,
    pub(crate) cfg: ServerConfig,
    pub(crate) bound_client_addr: SocketAddr,
    pub(crate) cmd_rx: mpsc::Receiver<EngineCmd>,
    pub(crate) writer_wake: Arc<WriterWake>,
    pub(crate) intra_lane_mesh: Arc<IntraLaneMesh>,
    pub(crate) read_snapshot: Arc<SnapshotPublisher>,
    pub(crate) topology_watch: TopologyWatch,
    pub(crate) local_raft_view: Arc<LocalRaftView>,
    pub(crate) forward_pool: Arc<ZenonPoolManager<NativeForwardConn>>,
    pub(crate) identity: Arc<IdentityEngine>,
    pub(crate) forward_tx: Option<mpsc::Sender<ForwardReq>>,
    pub(crate) forwarded_reply_rx: Option<mpsc::Receiver<ForwardedReply>>,
    pub(crate) in_rings: Vec<Arc<SpscRing<WriteReq>>>,
    pub(crate) out_rings: Vec<Arc<SpscRing<WriteReply>>>,
    pub(crate) out_efds: Vec<Arc<EventFd>>,
    pub(crate) worker_metrics: Vec<Arc<WorkerReadMetrics>>,
    pub(crate) logistics_tx: FrontlineLaneHandle,
    pub(crate) logistics_wake: Arc<EventFd>,
    pub(crate) wal_preconverted_slots: Arc<AtomicU64>,
    pub(crate) pitr_archived_segments: Arc<AtomicU64>,
    pub(crate) pitr_archive_gaps: Arc<AtomicU64>,
    pub(crate) backup_profiles: Arc<Mutex<BackupProfileRegistry>>,
    pub(crate) backup_profiles_redacted: Arc<ArcSwap<Vec<RedactedBackupProfile>>>,
    pub(crate) wal_broker: Arc<WalRingBroker>,
    pub(crate) stream_hub: Arc<StreamHub>,
    pub(crate) ready_tx: mpsc::SyncSender<Result<Option<SocketAddr>>>,
}

pub(crate) fn run_writer_core(args: WriterCoreArgs) {
    let _ = pin_thread_to_core(args.core);

    let probed = bootstrap_probe()
        .map(|p| p.block_io_path)
        .unwrap_or(SelectedBlockIoPath::PosixFallback);
    if probed == SelectedBlockIoPath::IoUringDirect
        && let Ok(env) = LinuxIoUringEnv::new(0x5A45_4E4F_4E01)
    {
        run_writer_core_typed(env, LinuxIoUringEnv::new, args);
        return;
    }

    let env = match LinuxPosixEnv::new(0x5A45_4E4F_4E01) {
        Ok(e) => e,
        Err(e) => {
            let _ = args.ready_tx.send(Err(e));
            return;
        }
    };
    run_writer_core_typed(env, LinuxPosixEnv::new, args);
}

fn run_writer_core_typed<E: StorageEnv + Send>(
    env: E,
    open_raft_env: fn(u64) -> Result<E>,
    args: WriterCoreArgs,
) {
    let WriterCoreArgs {
        core: _,
        cfg,
        bound_client_addr,
        cmd_rx,
        writer_wake,
        intra_lane_mesh,
        read_snapshot,
        topology_watch,
        local_raft_view,
        forward_pool,
        identity,
        forward_tx,
        forwarded_reply_rx,
        in_rings,
        out_rings,
        out_efds,
        worker_metrics,
        logistics_tx,
        logistics_wake,
        wal_preconverted_slots,
        pitr_archived_segments,
        pitr_archive_gaps,
        backup_profiles,
        backup_profiles_redacted,
        wal_broker,
        stream_hub,
        ready_tx,
    } = args;
    let mut engine = match ZenonEngine::open_with_wal_cluster(
        env,
        &cfg.data_dir,
        EngineOpenOptions {
            wal_cfg: cfg.wal_config,
            enable_pax: true,
            max_namespaces: cfg.max_namespaces,
            max_active_namespaces: cfg.max_active_namespaces,
            wal_cores: cfg.cores.max(1),
        },
        |core_idx| open_raft_env(0x5A45_4E4F_4E10 + core_idx as u64),
    ) {
        Ok(eng) => eng,
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };
    engine.set_wal_broker(Arc::clone(&wal_broker));

    let mut cluster = if cfg.topology_mode != TopologyMode::Standalone {
        match ClusterRuntime::open(
            &cfg,
            bound_client_addr,
            topology_watch,
            Arc::clone(&local_raft_view),
            Arc::clone(&intra_lane_mesh),
            open_raft_env,
        ) {
            Ok(c) => Some(c),
            Err(e) => {
                let _ = engine.close();
                let _ = ready_tx.send(Err(e));
                return;
            }
        }
    } else {
        None
    };

    let mut current_snap = Arc::new(engine.build_read_snapshot());
    read_snapshot.publish(Arc::clone(&current_snap));

    let bound_peer = cluster.as_ref().map(ClusterRuntime::peer_local_addr);
    if ready_tx.send(Ok(bound_peer)).is_err() {
        if let Some(c) = cluster {
            c.close();
        }
        let _ = engine.close();
        return;
    }

    let worker_count = in_rings.len();
    let max_staleness_ns = cfg.max_staleness_ms.saturating_mul(1_000_000);
    let mut rr_cursor = 0usize;
    let mut batch: Vec<WriteReq> = Vec::with_capacity(MAX_GROUP_COMMIT_BATCH);
    let mut pending_replies: Vec<PendingReply> = Vec::with_capacity(MAX_GROUP_COMMIT_BATCH);
    let mut pending_box_acks: Vec<PendingBoxAck> = Vec::with_capacity(32);
    let mut batch_dirty_keys: Vec<(TableId, Vec<u8>)> = Vec::with_capacity(256);
    let mut batch_wal_changes: Vec<WalChangeRecord> = Vec::with_capacity(256);
    let saved_cdc_lsn = WalRingBroker::load_checkpoints(&cfg.data_dir.join("wal_readers.ckpt"))
        .map(|ckpts| ckpts.iter().map(|c| c.acked_lsn).max().unwrap_or(0))
        .unwrap_or(0);
    let mut wal_lsn_seq = engine.wal_checkpoint_lsn().0.max(saved_cdc_lsn);
    let mut notify_workers = vec![false; worker_count];
    let mut pending_proposals: VecDeque<PendingProposal> = VecDeque::new();
    let mut in_flight_raft_keys: HashSet<(TableId, Vec<u8>)> = HashSet::new();
    let mut pending_meta_proposals: Vec<PendingMetaProposal> = Vec::new();
    let mut pending_reads: Vec<PendingRead> = Vec::new();
    let mut lock_waiters = LockWaiterTable::default();
    let mut box_hub = BoxWatchHub::default();
    let mut shadow_stats = ShadowCounters {
        repacked_tablets: 0,
        coalesced_pairs: 0,
        wal_reclaimed_segments: 0,
        undo_gc_records: 0,
        sealed_tablets: 0,
    };
    let mut last_preconvert_path: Option<PathBuf> = None;

    let svc = WriterServices {
        cfg: &cfg,
        identity: &identity,
        forward_pool: &forward_pool,
        backup_profiles: &backup_profiles,
        backup_profiles_redacted: &backup_profiles_redacted,
    };
    let mut stop = false;
    loop {
        let mut did_work = false;

        if let Some(cl) = cluster.as_mut() {
            let mut reply_bus = WorkerReplyBus {
                out_rings: &out_rings,
                out_efds: &out_efds,
                notify_workers: &mut notify_workers,
            };
            if poll_cluster_and_meta(
                cl,
                &identity,
                &forward_pool,
                &mut pending_meta_proposals,
                &mut reply_bus,
            ) {
                did_work = true;
            }
        }

        if let Some(rx) = forwarded_reply_rx.as_ref() {
            while let Ok(fwd) = rx.try_recv() {
                did_work = true;
                push_reply_to_worker(
                    fwd.worker_id,
                    fwd.reply,
                    &out_rings,
                    &out_efds,
                    &mut notify_workers,
                );
            }
            flush_worker_signals(&out_efds, &mut notify_workers);
        }

        while let Ok(cmd) = cmd_rx.try_recv() {
            did_work = true;
            let mut telemetry = WriterTelemetry {
                worker_metrics: &worker_metrics,
                wal_preconverted_slots: &wal_preconverted_slots,
                pitr_archived_segments: &pitr_archived_segments,
                pitr_archive_gaps: &pitr_archive_gaps,
                shadow_stats: &mut shadow_stats,
            };
            let mut snap = SnapshotSlot {
                current: &mut current_snap,
                published: &read_snapshot,
            };
            let mut cmd_ctx = CmdCtx {
                svc: &svc,
                telemetry: &mut telemetry,
                snap: &mut snap,
            };
            if handle_engine_cmd(cmd, &mut engine, cluster.as_mut(), &mut cmd_ctx) {
                stop = true;
            }
        }

        batch.clear();
        while batch.len() < MAX_GROUP_COMMIT_BATCH {
            let Some(retry_req) = lock_waiters.ready_sql_retries.pop_front() else {
                break;
            };
            batch.push(retry_req);
        }
        while batch.len() < MAX_GROUP_COMMIT_BATCH {
            let mut popped_any = false;
            let mut w = rr_cursor;
            for _ in 0..worker_count {
                if batch.len() >= MAX_GROUP_COMMIT_BATCH {
                    break;
                }
                if let Some(req) = in_rings[w].try_pop() {
                    batch.push(req);
                    popped_any = true;
                }
                w += 1;
                if w == worker_count {
                    w = 0;
                }
            }
            if !popped_any {
                break;
            }
            rr_cursor += 1;
            if rr_cursor == worker_count {
                rr_cursor = 0;
            }
        }

        if let Some(cl) = cluster.as_mut() {
            if !batch.is_empty() {
                did_work = true;
                pending_box_acks.clear();
                let local_wal_dirty = {
                    let mut snap = SnapshotSlot {
                        current: &mut current_snap,
                        published: &read_snapshot,
                    };
                    let mut reply_bus = WorkerReplyBus {
                        out_rings: &out_rings,
                        out_efds: &out_efds,
                        notify_workers: &mut notify_workers,
                    };
                    let mut state = ClusterBatchState {
                        forward_tx: forward_tx.as_ref(),
                        max_staleness_ns,
                        in_flight_raft_keys: &mut in_flight_raft_keys,
                        pending_proposals: &mut pending_proposals,
                        pending_meta_proposals: &mut pending_meta_proposals,
                        pending_reads: &mut pending_reads,
                        dirty_keys: &mut batch_dirty_keys,
                        snap: &mut snap,
                        reply_bus: &mut reply_bus,
                        lock_waiters: &mut lock_waiters,
                        box_hub: &mut box_hub,
                        pending_box_acks: &mut pending_box_acks,
                        stream_hub: &stream_hub,
                    };
                    submit_cluster_batch(cl, &mut engine, &svc, &mut batch, &mut state)
                };
                if local_wal_dirty || !batch_dirty_keys.is_empty() || !pending_box_acks.is_empty()
                {
                    pending_replies.clear();
                    batch_wal_changes.clear();
                    flush_wal_and_publish(
                        &mut engine,
                        FlushFlags {
                            wal_dirty: local_wal_dirty,
                            sync_engine_wal: true,
                            full_snapshot_rebuild: false,
                        },
                        &mut FlushEnv {
                            dirty_keys: &batch_dirty_keys,
                            wal_changes: &mut batch_wal_changes,
                            wal_broker: &wal_broker,
                            wal_lsn_seq: &mut wal_lsn_seq,
                            current_snap: &mut current_snap,
                            read_snapshot: &read_snapshot,
                            logistics: LogisticsHandle {
                                tx: &logistics_tx,
                                wake: &logistics_wake,
                            },
                            last_preconvert_path: &mut last_preconvert_path,
                            pending_replies: &mut pending_replies,
                            pending_box_acks: &mut pending_box_acks,
                            stream_hub: &stream_hub,
                            out_rings: &out_rings,
                            out_efds: &out_efds,
                            notify_workers: &mut notify_workers,
                        },
                    );
                    box_hub.dispatch_ready_boxes(&mut engine, &stream_hub);
                }
            }

            let committed = cl.drain_committed_data();
            if !committed.is_empty() {
                did_work = true;
                for entry in &committed {
                    if let zenon_raft::EntryPayload::Data(bytes) = &entry.payload {
                        cl.feed_live_sync_delta(DATA_TABLET_ID, entry.index, bytes);
                    }
                }
                let mut apply_ctx = ClusterApplyCtx {
                    local_raft_view: &local_raft_view,
                    pending_proposals: &mut pending_proposals,
                    in_flight_raft_keys: &mut in_flight_raft_keys,
                    pending_replies: &mut pending_replies,
                    batch_dirty_keys: &mut batch_dirty_keys,
                    wal_changes: &mut batch_wal_changes,
                };
                let (wal_dirty, full_snapshot_rebuild) =
                    apply_committed_cluster_entries(committed, &mut engine, &mut apply_ctx);
                flush_wal_and_publish(
                    &mut engine,
                    FlushFlags {
                        wal_dirty,
                        sync_engine_wal: false,
                        full_snapshot_rebuild,
                    },
                    &mut FlushEnv {
                        dirty_keys: &batch_dirty_keys,
                        wal_changes: &mut batch_wal_changes,
                        wal_broker: &wal_broker,
                        wal_lsn_seq: &mut wal_lsn_seq,
                        current_snap: &mut current_snap,
                        read_snapshot: &read_snapshot,
                        logistics: LogisticsHandle {
                            tx: &logistics_tx,
                            wake: &logistics_wake,
                        },
                        last_preconvert_path: &mut last_preconvert_path,
                        pending_replies: &mut pending_replies,
                        pending_box_acks: &mut pending_box_acks,
                        stream_hub: &stream_hub,
                        out_rings: &out_rings,
                        out_efds: &out_efds,
                        notify_workers: &mut notify_workers,
                    },
                );
            }

            if cl.drive_auto_heal(&mut engine, CoreClock::now_ns()) {
                did_work = true;
                let mut snap = SnapshotSlot {
                    current: &mut current_snap,
                    published: &read_snapshot,
                };
                rebuild_and_publish(&engine, &mut snap);
            }

            if !pending_reads.is_empty() {
                let mut reply_bus = WorkerReplyBus {
                    out_rings: &out_rings,
                    out_efds: &out_efds,
                    notify_workers: &mut notify_workers,
                };
                if complete_pending_reads(cl, &mut engine, &mut pending_reads, &mut reply_bus) {
                    did_work = true;
                }
            }

            if !cl.is_data_leader() {
                let mut reply_bus = WorkerReplyBus {
                    out_rings: &out_rings,
                    out_efds: &out_efds,
                    notify_workers: &mut notify_workers,
                };
                if !pending_proposals.is_empty() {
                    did_work = true;
                    fail_lost_leadership_proposals(
                        &mut engine,
                        &mut pending_proposals,
                        &mut in_flight_raft_keys,
                        &mut reply_bus,
                    );
                }
                if !lock_waiters.sql_waiters.is_empty()
                    && lock_waiters.fail_all_sql_waiters(
                        &mut engine,
                        "leadership lost",
                        &mut reply_bus,
                    )
                {
                    did_work = true;
                }
            }

            let mut wakeup_bus = WorkerReplyBus {
                out_rings: &out_rings,
                out_efds: &out_efds,
                notify_workers: &mut notify_workers,
            };
            if sweep_locks_and_boxes(&mut engine, &mut lock_waiters, &mut box_hub, &stream_hub, &mut wakeup_bus)
                || !lock_waiters.ready_sql_retries.is_empty()
            {
                did_work = true;
            }

            if stop {
                break;
            }

            if !did_work {
                sleep_writer_until_event(&writer_wake, &in_rings, CLUSTER_POLL_TIMEOUT_MS);
            }
            continue;
        }

        if !batch.is_empty() {
            let mut bufs = StandaloneBatchBufs {
                batch: &mut batch,
                pending_replies: &mut pending_replies,
                pending_box_acks: &mut pending_box_acks,
                dirty_keys: &mut batch_dirty_keys,
                wal_changes: &mut batch_wal_changes,
                lock_waiters: &mut lock_waiters,
                box_hub: &mut box_hub,
                stream_hub: &stream_hub,
            };
            let (wal_dirty, full_snapshot_rebuild) =
                apply_standalone_batch(&mut engine, &svc, &mut bufs);
            flush_wal_and_publish(
                &mut engine,
                FlushFlags {
                    wal_dirty,
                    sync_engine_wal: true,
                    full_snapshot_rebuild,
                },
                &mut FlushEnv {
                    dirty_keys: &batch_dirty_keys,
                    wal_changes: &mut batch_wal_changes,
                    wal_broker: &wal_broker,
                    wal_lsn_seq: &mut wal_lsn_seq,
                    current_snap: &mut current_snap,
                    read_snapshot: &read_snapshot,
                    logistics: LogisticsHandle {
                        tx: &logistics_tx,
                        wake: &logistics_wake,
                    },
                    last_preconvert_path: &mut last_preconvert_path,
                    pending_replies: &mut pending_replies,
                    pending_box_acks: &mut pending_box_acks,
                    stream_hub: &stream_hub,
                    out_rings: &out_rings,
                    out_efds: &out_efds,
                    notify_workers: &mut notify_workers,
                },
            );
            let mut wakeup_bus = WorkerReplyBus {
                out_rings: &out_rings,
                out_efds: &out_efds,
                notify_workers: &mut notify_workers,
            };
            lock_waiters.process_wakeups(&mut engine, &stream_hub, &mut wakeup_bus);
            box_hub.dispatch_ready_boxes(&mut engine, &stream_hub);
            continue;
        }

        let mut wakeup_bus = WorkerReplyBus {
            out_rings: &out_rings,
            out_efds: &out_efds,
            notify_workers: &mut notify_workers,
        };
        if sweep_locks_and_boxes(&mut engine, &mut lock_waiters, &mut box_hub, &stream_hub, &mut wakeup_bus) {
            continue;
        }

        if stop {
            break;
        }

        if !did_work {
            let poll_ms = if lock_waiters.has_waiters()
                || !engine.lock_manager().is_empty()
                || box_hub.has_watchers()
            {
                5
            } else {
                POLL_TIMEOUT_MS
            };
            sleep_writer_until_event(&writer_wake, &in_rings, poll_ms);
        }
    }

    if let Some(c) = cluster {
        c.close();
    }
    let _ = engine.close();
}

fn sweep_locks_and_boxes<E: StorageEnv>(
    engine: &mut ZenonEngine<E>,
    lock_waiters: &mut LockWaiterTable,
    box_hub: &mut BoxWatchHub,
    stream_hub: &StreamHub,
    reply_bus: &mut WorkerReplyBus<'_>,
) -> bool {
    if engine.lock_manager().is_empty()
        && !lock_waiters.has_waiters()
        && !engine.has_boxes()
        && !box_hub.has_watchers()
    {
        return false;
    }
    let now_ns = CoreClock::coarse_ns();
    engine.sweep_expired_locks(now_ns);
    engine.sweep_expired_boxes(now_ns, CoreClock::wall_ms());
    box_hub.sweep_expired_claims(now_ns);
    box_hub.dispatch_ready_boxes(engine, stream_hub);
    lock_waiters.process_wakeups(engine, stream_hub, reply_bus)
}

#[derive(Clone, Copy)]
struct FlushFlags {
    wal_dirty: bool,
    sync_engine_wal: bool,
    full_snapshot_rebuild: bool,
}

struct FlushEnv<'a> {
    dirty_keys: &'a [(TableId, Vec<u8>)],
    wal_changes: &'a mut Vec<WalChangeRecord>,
    wal_broker: &'a WalRingBroker,
    wal_lsn_seq: &'a mut u64,
    current_snap: &'a mut Arc<zenon_engine::ReadSnapshot>,
    read_snapshot: &'a Arc<SnapshotPublisher>,
    logistics: LogisticsHandle<'a>,
    last_preconvert_path: &'a mut Option<PathBuf>,
    pending_replies: &'a mut Vec<PendingReply>,
    pending_box_acks: &'a mut Vec<PendingBoxAck>,
    stream_hub: &'a StreamHub,
    out_rings: &'a [Arc<SpscRing<WriteReply>>],
    out_efds: &'a [Arc<EventFd>],
    notify_workers: &'a mut [bool],
}

fn flush_wal_and_publish<E: StorageEnv>(
    engine: &mut ZenonEngine<E>,
    flags: FlushFlags,
    ctx: &mut FlushEnv<'_>,
) {
    let wal_dirty = flags.wal_dirty;
    let sync_engine_wal = flags.sync_engine_wal;
    let full_snapshot_rebuild = flags.full_snapshot_rebuild;
    let batch_dirty_keys = ctx.dirty_keys;
    let wal_changes = &mut *ctx.wal_changes;
    let wal_broker = ctx.wal_broker;
    let wal_lsn_seq = &mut *ctx.wal_lsn_seq;
    let logistics_tx = ctx.logistics.tx;
    let logistics_wake = ctx.logistics.wake;
    let last_preconvert_path = &mut *ctx.last_preconvert_path;
    let pending_replies = &mut *ctx.pending_replies;
    let pending_box_acks = &mut *ctx.pending_box_acks;
    let stream_hub = ctx.stream_hub;
    let out_rings = ctx.out_rings;
    let out_efds = ctx.out_efds;
    let notify_workers = &mut *ctx.notify_workers;
    let mut wal_committed_ok = !wal_dirty;
    let mut wal_err_msg: Option<String> = None;
    if wal_dirty {
        match engine.flush_wal_group_commit_with_sync(sync_engine_wal) {
            Ok(_) => {
                wal_committed_ok = true;
                for item in pending_replies.iter_mut() {
                    item.durability |= TX_FLAG_DURABLE;
                }
                if let Some((path, target_bytes)) = engine.next_wal_prealloc_target()
                    && last_preconvert_path.as_ref() != Some(&path)
                    && logistics_tx.dispatch(LogisticsTask::PreconvertWalSlot {
                        path: path.clone(),
                        target_bytes,
                    })
                {
                    logistics_wake.signal();
                    *last_preconvert_path = Some(path);
                }
            }
            Err(flush_err) => {
                let msg = flush_err.to_string();
                for item in pending_replies.iter_mut() {
                    if (item.durability & TX_FLAG_DURABLE) == 0 {
                        item.durability |= TX_FLAG_ABORTED;
                        item.reply.result = Err(ZenonError::Io(std::io::Error::other(msg.clone())));
                    }
                }
                wal_err_msg = Some(msg);
            }
        }
    }

    if full_snapshot_rebuild {
        let mut snap = SnapshotSlot {
            current: ctx.current_snap,
            published: ctx.read_snapshot,
        };
        rebuild_and_publish(engine, &mut snap);
    } else if !batch_dirty_keys.is_empty() {
        *ctx.current_snap =
            Arc::new(engine.apply_dirty_keys_to_snapshot(ctx.current_snap, batch_dirty_keys));
        ctx.read_snapshot.publish(Arc::clone(ctx.current_snap));
    }

    if wal_committed_ok && !wal_changes.is_empty() {
        let wall_ns = CoreClock::wall_ns();
        let base_lsn = engine.wal_checkpoint_lsn().0;
        for rec in wal_changes.iter_mut() {
            *wal_lsn_seq = (*wal_lsn_seq).max(base_lsn).saturating_add(1);
            rec.lsn = Lsn(*wal_lsn_seq);
            rec.hlc_ts = wall_ns;
        }
        wal_broker.publish_batch(wal_changes.drain(..));
        logistics_wake.signal();
    } else {
        wal_changes.clear();
    }

    if !pending_box_acks.is_empty() {
        deliver_pending_box_acks(
            pending_box_acks,
            stream_hub,
            wal_committed_ok,
            wal_err_msg.as_deref(),
        );
    }

    for item in pending_replies.drain(..) {
        debug_assert!((item.durability & (TX_FLAG_DURABLE | TX_FLAG_ABORTED)) != 0);
        push_reply_to_worker(
            item.worker_id,
            item.reply,
            out_rings,
            out_efds,
            notify_workers,
        );
    }
    flush_worker_signals(out_efds, notify_workers);
}

fn sleep_writer_until_event(
    writer_wake: &WriterWake,
    in_rings: &[Arc<SpscRing<WriteReq>>],
    timeout_ms: i32,
) {
    writer_wake.sleep_poll_if_empty(timeout_ms, || in_rings.iter().any(|r| !r.is_empty()));
}
