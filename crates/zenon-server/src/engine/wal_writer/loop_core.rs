use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use arc_swap::ArcSwap;
use hashbrown::HashMap;
use zenon_backup::{BackupProfileRegistry, RedactedBackupProfile};
use zenon_core::{
    CoreId, FrontlineLaneHandle, LogisticsTask, Result, SelectedBlockIoPath, SpscRing, StorageEnv,
    TableId, TxId, ZenonError, bootstrap_probe, pin_thread_to_core,
};
use zenon_identity::IdentityEngine;
use zenon_pool::ZenonPoolManager;
use zenon_topology::{TopologyMode, TopologyWatch};
use zenon_wal::{LinuxIoUringEnv, LinuxPosixEnv, TX_FLAG_ABORTED, TX_FLAG_DURABLE};

use crate::config::ServerConfig;
use crate::engine::{ReadSnapshot, WorkerReadMetrics, ZenonEngine};
use crate::server::{CLUSTER_POLL_TIMEOUT_MS, EventFd, MAX_GROUP_COMMIT_BATCH, POLL_TIMEOUT_MS};
use crate::topology_runtime::{
    ClusterRuntime, ForwardReq, ForwardedReply, LocalRaftView, NativeForwardConn, ReplicatedStmt,
};

use super::apply::{apply_committed_cluster_entries, apply_standalone_batch, handle_engine_cmd};
use super::cluster::{
    complete_pending_reads, fail_lost_leadership_proposals, poll_cluster_and_meta,
    submit_cluster_batch,
};
use super::{
    EngineCmd, PendingMetaProposal, PendingProposal, PendingRead, PendingReply, ShadowCounters,
    WriteReply, WriteReq, WriterWake, flush_worker_signals, push_reply_to_worker,
};

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_writer_core(
    core: CoreId,
    cfg: ServerConfig,
    bound_client_addr: SocketAddr,
    cmd_rx: mpsc::Receiver<EngineCmd>,
    writer_wake: Arc<WriterWake>,
    read_snapshot: Arc<ArcSwap<ReadSnapshot>>,
    topology_watch: TopologyWatch,
    local_raft_view: Arc<LocalRaftView>,
    forward_pool: Arc<ZenonPoolManager<NativeForwardConn>>,
    identity: Arc<IdentityEngine>,
    forward_tx: Option<mpsc::Sender<ForwardReq>>,
    forwarded_reply_rx: Option<mpsc::Receiver<ForwardedReply>>,
    in_rings: Vec<Arc<SpscRing<WriteReq>>>,
    out_rings: Vec<Arc<SpscRing<WriteReply>>>,
    out_efds: Vec<Arc<EventFd>>,
    worker_metrics: Vec<Arc<WorkerReadMetrics>>,
    logistics_tx: FrontlineLaneHandle,
    logistics_wake: Arc<EventFd>,
    wal_preconverted_slots: Arc<AtomicU64>,
    pitr_archived_segments: Arc<AtomicU64>,
    pitr_archive_gaps: Arc<AtomicU64>,
    backup_profiles: Arc<Mutex<BackupProfileRegistry>>,
    backup_profiles_redacted: Arc<ArcSwap<Vec<RedactedBackupProfile>>>,
    ready_tx: mpsc::SyncSender<Result<Option<SocketAddr>>>,
) {
    let _ = pin_thread_to_core(core);

    let probed = bootstrap_probe()
        .map(|p| p.block_io_path)
        .unwrap_or(SelectedBlockIoPath::PosixFallback);
    if probed == SelectedBlockIoPath::IoUringDirect
        && let Ok(env) = LinuxIoUringEnv::new(0x5A45_4E4F_4E01)
    {
        run_writer_core_typed(
            env,
            LinuxIoUringEnv::new,
            cfg,
            bound_client_addr,
            cmd_rx,
            writer_wake,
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
            ready_tx,
        );
        return;
    }

    let env = match LinuxPosixEnv::new(0x5A45_4E4F_4E01) {
        Ok(e) => e,
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };
    run_writer_core_typed(
        env,
        LinuxPosixEnv::new,
        cfg,
        bound_client_addr,
        cmd_rx,
        writer_wake,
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
        ready_tx,
    );
}

#[allow(clippy::too_many_arguments)]
fn run_writer_core_typed<E: StorageEnv + Send>(
    env: E,
    open_raft_env: fn(u64) -> Result<E>,
    cfg: ServerConfig,
    bound_client_addr: SocketAddr,
    cmd_rx: mpsc::Receiver<EngineCmd>,
    writer_wake: Arc<WriterWake>,
    read_snapshot: Arc<ArcSwap<ReadSnapshot>>,
    topology_watch: TopologyWatch,
    local_raft_view: Arc<LocalRaftView>,
    forward_pool: Arc<ZenonPoolManager<NativeForwardConn>>,
    identity: Arc<IdentityEngine>,
    forward_tx: Option<mpsc::Sender<ForwardReq>>,
    forwarded_reply_rx: Option<mpsc::Receiver<ForwardedReply>>,
    in_rings: Vec<Arc<SpscRing<WriteReq>>>,
    out_rings: Vec<Arc<SpscRing<WriteReply>>>,
    out_efds: Vec<Arc<EventFd>>,
    worker_metrics: Vec<Arc<WorkerReadMetrics>>,
    logistics_tx: FrontlineLaneHandle,
    logistics_wake: Arc<EventFd>,
    wal_preconverted_slots: Arc<AtomicU64>,
    pitr_archived_segments: Arc<AtomicU64>,
    pitr_archive_gaps: Arc<AtomicU64>,
    backup_profiles: Arc<Mutex<BackupProfileRegistry>>,
    backup_profiles_redacted: Arc<ArcSwap<Vec<RedactedBackupProfile>>>,
    ready_tx: mpsc::SyncSender<Result<Option<SocketAddr>>>,
) {
    let mut engine = match ZenonEngine::open_with_wal_cluster(
        env,
        &cfg.data_dir,
        cfg.wal_config,
        true,
        cfg.max_namespaces,
        cfg.max_active_namespaces,
        cfg.cores.max(1),
        |core_idx| open_raft_env(0x5A45_4E4F_4E10 + core_idx as u64),
    ) {
        Ok(eng) => eng,
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };

    let mut cluster = if cfg.topology_mode != TopologyMode::Standalone {
        match ClusterRuntime::open(
            &cfg,
            bound_client_addr,
            topology_watch,
            Arc::clone(&local_raft_view),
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
    read_snapshot.store(Arc::clone(&current_snap));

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
    let mut batch_dirty_keys: Vec<(TableId, Vec<u8>)> = Vec::with_capacity(256);
    let mut notify_workers = vec![false; worker_count];
    let mut pending_proposals: VecDeque<PendingProposal> = VecDeque::new();
    let mut pending_meta_proposals: Vec<PendingMetaProposal> = Vec::new();
    let mut pending_reads: Vec<PendingRead> = Vec::new();
    let mut tx_buffered_stmts: HashMap<TxId, Vec<ReplicatedStmt>> = HashMap::new();
    let mut shadow_stats = ShadowCounters {
        repacked_tablets: 0,
        coalesced_pairs: 0,
        wal_reclaimed_segments: 0,
        undo_gc_records: 0,
        sealed_tablets: 0,
    };
    let mut last_preconvert_path: Option<PathBuf> = None;

    let mut stop = false;
    loop {
        let mut did_work = false;

        if let Some(cl) = cluster.as_mut()
            && poll_cluster_and_meta(
                cl,
                &identity,
                &forward_pool,
                &mut pending_meta_proposals,
                &out_rings,
                &out_efds,
                &mut notify_workers,
            )
        {
            did_work = true;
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
            if handle_engine_cmd(
                cmd,
                &mut engine,
                cluster.as_mut(),
                &cfg,
                &identity,
                &forward_pool,
                &worker_metrics,
                &logistics_tx,
                &logistics_wake,
                &wal_preconverted_slots,
                &pitr_archived_segments,
                &pitr_archive_gaps,
                &mut shadow_stats,
                &mut current_snap,
                &read_snapshot,
            ) {
                stop = true;
            }
        }

        batch.clear();
        while batch.len() < MAX_GROUP_COMMIT_BATCH {
            let mut popped_any = false;
            for offset in 0..worker_count {
                if batch.len() >= MAX_GROUP_COMMIT_BATCH {
                    break;
                }
                let w = (rr_cursor + offset) % worker_count;
                if let Some(req) = in_rings[w].try_pop() {
                    batch.push(req);
                    popped_any = true;
                }
            }
            if !popped_any {
                break;
            }
            rr_cursor = (rr_cursor + 1) % worker_count;
        }

        if let Some(cl) = cluster.as_mut() {
            if !batch.is_empty() {
                did_work = true;
                submit_cluster_batch(
                    cl,
                    &mut engine,
                    &cfg,
                    &identity,
                    &forward_pool,
                    &backup_profiles,
                    &backup_profiles_redacted,
                    forward_tx.as_ref(),
                    max_staleness_ns,
                    &mut batch,
                    &mut tx_buffered_stmts,
                    &mut pending_proposals,
                    &mut pending_meta_proposals,
                    &mut pending_reads,
                    &mut current_snap,
                    &read_snapshot,
                    &out_rings,
                    &out_efds,
                    &mut notify_workers,
                );
            }

            let committed = cl.drain_committed_data();
            if !committed.is_empty() {
                did_work = true;
                let (wal_dirty, full_snapshot_rebuild) = apply_committed_cluster_entries(
                    committed,
                    &mut engine,
                    &local_raft_view,
                    &mut pending_proposals,
                    &mut pending_replies,
                    &mut batch_dirty_keys,
                );
                flush_wal_and_publish(
                    &mut engine,
                    wal_dirty,
                    full_snapshot_rebuild,
                    &batch_dirty_keys,
                    &mut current_snap,
                    &read_snapshot,
                    &logistics_tx,
                    &logistics_wake,
                    &mut last_preconvert_path,
                    &mut pending_replies,
                    &out_rings,
                    &out_efds,
                    &mut notify_workers,
                );
            }

            if !pending_reads.is_empty()
                && complete_pending_reads(
                    cl,
                    &mut engine,
                    &mut pending_reads,
                    &out_rings,
                    &out_efds,
                    &mut notify_workers,
                )
            {
                did_work = true;
            }

            if !pending_proposals.is_empty() && !cl.is_data_leader() {
                did_work = true;
                fail_lost_leadership_proposals(
                    &mut engine,
                    &mut pending_proposals,
                    &out_rings,
                    &out_efds,
                    &mut notify_workers,
                );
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
            let (wal_dirty, full_snapshot_rebuild) = apply_standalone_batch(
                &mut engine,
                &cfg,
                &identity,
                &forward_pool,
                &backup_profiles,
                &backup_profiles_redacted,
                &mut batch,
                &mut pending_replies,
                &mut batch_dirty_keys,
            );
            flush_wal_and_publish(
                &mut engine,
                wal_dirty,
                full_snapshot_rebuild,
                &batch_dirty_keys,
                &mut current_snap,
                &read_snapshot,
                &logistics_tx,
                &logistics_wake,
                &mut last_preconvert_path,
                &mut pending_replies,
                &out_rings,
                &out_efds,
                &mut notify_workers,
            );
            continue;
        }

        if stop {
            break;
        }

        if !did_work {
            sleep_writer_until_event(&writer_wake, &in_rings, POLL_TIMEOUT_MS);
        }
    }

    if let Some(c) = cluster {
        c.close();
    }
    let _ = engine.close();
}

#[allow(clippy::too_many_arguments)]
fn flush_wal_and_publish<E: StorageEnv>(
    engine: &mut ZenonEngine<E>,
    wal_dirty: bool,
    full_snapshot_rebuild: bool,
    batch_dirty_keys: &[(TableId, Vec<u8>)],
    current_snap: &mut Arc<ReadSnapshot>,
    read_snapshot: &Arc<ArcSwap<ReadSnapshot>>,
    logistics_tx: &FrontlineLaneHandle,
    logistics_wake: &Arc<EventFd>,
    last_preconvert_path: &mut Option<PathBuf>,
    pending_replies: &mut Vec<PendingReply>,
    out_rings: &[Arc<SpscRing<WriteReply>>],
    out_efds: &[Arc<EventFd>],
    notify_workers: &mut [bool],
) {
    if wal_dirty {
        match engine.flush_wal_group_commit() {
            Ok(_) => {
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
            }
        }
    }

    if full_snapshot_rebuild {
        *current_snap = Arc::new(engine.build_read_snapshot());
        read_snapshot.store(Arc::clone(current_snap));
    } else if !batch_dirty_keys.is_empty() {
        *current_snap =
            Arc::new(engine.apply_dirty_keys_to_snapshot(current_snap, batch_dirty_keys));
        read_snapshot.store(Arc::clone(current_snap));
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
    writer_wake.sleeping.store(true, Ordering::SeqCst);
    if in_rings.iter().any(|r| !r.is_empty()) {
        writer_wake.sleeping.store(false, Ordering::Release);
        return;
    }
    let mut pfd = libc::pollfd {
        fd: writer_wake.efd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: pfd points to a single valid pollfd struct for writer_wake.efd.
    let _ = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    writer_wake.efd.drain();
    writer_wake.sleeping.store(false, Ordering::Release);
}
