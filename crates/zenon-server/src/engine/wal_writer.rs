use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

use arc_swap::ArcSwap;
use hashbrown::HashMap;
use zenon_backup::{BackupProfileRegistry, RedactedBackupProfile};
use zenon_core::{
    CoreClock, CoreId, FrontlineLaneHandle, LinuxKernelEnv, LogisticsTask, Lsn, NamespaceId,
    RaftTerm, Result, SpscRing, TableId, TabletId, TxId, Value, ZenonError, pin_thread_to_core,
};
use zenon_identity::{ActorContext, IdentityEngine, RoleId, UserId};
use zenon_planner::Statement;
use zenon_pool::ZenonPoolManager;
use zenon_storage::{CowSnapshotManifest, LocalSnapshotInfo, NamespaceQuota};
use zenon_topology::{EntryPayload, NodeId, TopologyMode, TopologyWatch};
use zenon_transport::L4ReqOp;
use zenon_wal::{TX_FLAG_ABORTED, TX_FLAG_DURABLE, TxDurabilityBits};
use zenon_wire::{ConnHandle, FormatCode};
use zenon_worker::ExecResult;

use crate::config::ServerConfig;
use crate::engine::{
    NamespaceSnapshotEntry, PreparedBackupView, ReadSnapshot, SqlClusterKind, WorkerReadMetrics,
    ZenonEngine,
};
use crate::server::{
    AdminStats, CLUSTER_POLL_TIMEOUT_MS, EventFd, MAX_GROUP_COMMIT_BATCH, POLL_TIMEOUT_MS,
    PoolStatsSnapshot,
};
use crate::sql::ddl_namespace::exec_namespace_ddl_standalone;
use crate::sql::ddl_rbac::{
    exec_rbac_ddl_standalone, identity_op_affected_tenant, prepare_rbac_ddl_op, rbac_ok_result,
};
use crate::topology_runtime::{
    ClusterRuntime, ForwardReq, ForwardedReply, LocalRaftView, PgForwardConn, ReplicatedSqlOp,
    ReplicatedStmt,
};

pub(crate) struct WriterWake {
    sleeping: AtomicBool,
    efd: EventFd,
}

impl WriterWake {
    pub(crate) fn new() -> Result<Self> {
        Ok(Self {
            sleeping: AtomicBool::new(false),
            efd: EventFd::new()?,
        })
    }

    #[inline]
    pub(crate) fn notify(&self) {
        fence(Ordering::SeqCst);
        if self.sleeping.load(Ordering::SeqCst) {
            self.efd.signal();
        }
    }

    #[inline]
    pub(crate) fn notify_always(&self) {
        self.efd.signal();
    }
}

pub(crate) enum EngineCmd {
    GetStats(mpsc::SyncSender<AdminStats>),
    SealAll(mpsc::SyncSender<Result<usize>>),
    CaptureSnapshot {
        name: String,
        reply: mpsc::SyncSender<Result<CowSnapshotManifest>>,
    },
    TransferLeader {
        target: Option<NodeId>,
        reply: mpsc::SyncSender<Result<NodeId>>,
    },
    ShadowTick {
        seal_threshold: usize,
    },
    SealTabletToColdPax {
        table_id: TableId,
        tablet_id: TabletId,
    },
    RepackColdPax {
        table_id: TableId,
        tablet_id: TabletId,
    },
    ReclaimWalSlots {
        checkpoint_lsn: Lsn,
    },
    HibernateNamespace {
        ns_id: NamespaceId,
        reply: Option<mpsc::SyncSender<Result<u64>>>,
    },
    ListNamespaces(mpsc::SyncSender<Vec<NamespaceSnapshotEntry>>),
    SetNamespaceQuota {
        ns_id: NamespaceId,
        quota: NamespaceQuota,
        reply: mpsc::SyncSender<Result<()>>,
    },
    SnapshotNamespaceHardlink {
        ns_id: NamespaceId,
        name: String,
        reply: mpsc::SyncSender<Result<PathBuf>>,
    },
    ListNamespaceSnapshots {
        ns_id: NamespaceId,
        reply: mpsc::SyncSender<Result<Vec<LocalSnapshotInfo>>>,
    },
    RollbackNamespaceSnapshot {
        ns_id: NamespaceId,
        name: String,
        reply: mpsc::SyncSender<Result<u64>>,
    },
    CloneNamespaceSnapshot {
        src_ns_id: NamespaceId,
        snap_name: String,
        dst_ns_name: String,
        reply: mpsc::SyncSender<Result<NamespaceId>>,
    },
    DropNamespaceSnapshot {
        ns_id: NamespaceId,
        name: String,
        reply: mpsc::SyncSender<Result<()>>,
    },
    PrepareBackupSnapshot {
        backup_id: u64,
        namespace_filter: Option<NamespaceId>,
        reply: mpsc::SyncSender<Result<PreparedBackupView>>,
    },
    CleanupBackupSnapshots {
        snap_name: String,
        ns_ids: Vec<u32>,
    },
    MountRestoredNamespace {
        ns_name: String,
        archived_ns_id: u32,
        quota: NamespaceQuota,
        staged_ns_dir: PathBuf,
        reply: mpsc::SyncSender<Result<NamespaceId>>,
    },
    Shutdown,
}

pub(crate) enum ReplyMeta {
    Simple,
    Extended {
        portal_name: String,
        result_formats: Vec<FormatCode>,
        max_rows: u32,
    },
    L4 {
        req_id: u32,
        op: L4ReqOp,
    },
}

pub(crate) enum WriteReq {
    Exec {
        worker_id: usize,
        handle: ConnHandle,
        ns_id: NamespaceId,
        conn_tx: Option<TxId>,
        sql: String,
        params: Vec<Value>,
        meta: ReplyMeta,
    },
    RbacDdl {
        worker_id: usize,
        handle: ConnHandle,
        actor: ActorContext,
        stmt: Box<Statement>,
        meta: ReplyMeta,
    },
    NamespaceDdl {
        worker_id: usize,
        handle: ConnHandle,
        ns_id: NamespaceId,
        actor: ActorContext,
        stmt: Box<Statement>,
        meta: ReplyMeta,
    },
    UpdateI64 {
        worker_id: usize,
        handle: ConnHandle,
        ns_id: NamespaceId,
        req_id: u32,
        table_name: String,
        pk: i64,
        delta: i64,
        col_idx: Option<u16>,
    },
    AbortTx {
        tx_id: TxId,
    },
}

pub(crate) struct WriteReply {
    pub(crate) handle: ConnHandle,
    pub(crate) meta: ReplyMeta,
    pub(crate) conn_tx: Option<TxId>,
    pub(crate) tx_still_pending: bool,
    pub(crate) result: Result<ExecResult>,
}

struct PendingReply {
    worker_id: usize,
    durability: TxDurabilityBits,
    reply: WriteReply,
}

struct ShadowCounters {
    repacked_tablets: u64,
    coalesced_pairs: u64,
    wal_reclaimed_segments: u64,
    undo_gc_records: u64,
    sealed_tablets: u64,
}

enum PendingProposalKind {
    Autocommit,
    CommitTx(TxId),
}

struct PendingProposal {
    lsn: Lsn,
    term: RaftTerm,
    kind: PendingProposalKind,
    worker_id: usize,
    handle: ConnHandle,
    meta: ReplyMeta,
}

struct PendingRead {
    req_id: u64,
    worker_id: usize,
    handle: ConnHandle,
    ns_id: NamespaceId,
    sql: String,
    params: Vec<Value>,
    meta: ReplyMeta,
    deadline_ns: u64,
}

struct PendingMetaProposal {
    lsn: Option<(RaftTerm, Lsn)>,
    op_bytes: Vec<u8>,
    worker_id: usize,
    handle: ConnHandle,
    meta: ReplyMeta,
    command_tag: &'static str,
    deadline_ns: u64,
    last_send_ns: u64,
}

fn push_reply_to_worker(
    worker_id: usize,
    mut reply: WriteReply,
    out_rings: &[Arc<SpscRing<WriteReply>>],
    out_efds: &[Arc<EventFd>],
    notify_workers: &mut [bool],
) {
    loop {
        match out_rings[worker_id].try_push(reply) {
            Ok(()) => {
                notify_workers[worker_id] = true;
                return;
            }
            Err(returned) => {
                reply = returned;
                out_efds[worker_id].signal();
                thread::yield_now();
            }
        }
    }
}

fn flush_worker_signals(out_efds: &[Arc<EventFd>], notify_workers: &mut [bool]) {
    for (w, needs_sig) in notify_workers.iter_mut().enumerate() {
        if *needs_sig {
            out_efds[w].signal();
            *needs_sig = false;
        }
    }
}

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
    forward_pool: Arc<ZenonPoolManager<PgForwardConn>>,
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

    let env = match LinuxKernelEnv::new(0x5A45_4E4F_4E01) {
        Ok(e) => e,
        Err(e) => {
            let _ = ready_tx.send(Err(e));
            return;
        }
    };
    let mut engine = match ZenonEngine::open_with_namespace_limits(
        env,
        &cfg.data_dir,
        cfg.wal_config,
        true,
        cfg.max_namespaces,
        cfg.max_active_namespaces,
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
    let mut batch_dirty_keys: Vec<(zenon_core::TableId, Vec<u8>)> = Vec::with_capacity(256);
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

        if let Some(cl) = cluster.as_mut() {
            let now_ns = CoreClock::now_ns();
            if cl.poll_and_step(now_ns) {
                did_work = true;
            }
            let id_ops = cl.drain_identity_ops();
            if !id_ops.is_empty() {
                did_work = true;
                for op_bytes in id_ops {
                    let affected_tenant = identity_op_affected_tenant(&identity, &op_bytes);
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
                            &out_rings,
                            &out_efds,
                            &mut notify_workers,
                        );
                    }
                }
                flush_worker_signals(&out_efds, &mut notify_workers);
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
                            &out_rings,
                            &out_efds,
                            &mut notify_workers,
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
                            let _ = cl.forward_identity_op_to_meta_leader(
                                &pending_meta_proposals[idx].op_bytes,
                            );
                        }
                        pending_meta_proposals[idx].last_send_ns = now_coarse_ns;
                    }
                    idx += 1;
                }
                flush_worker_signals(&out_efds, &mut notify_workers);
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
            match cmd {
                EngineCmd::GetStats(reply) => {
                    let mut es = engine.stats();
                    let mut active_conns = 0usize;
                    let mut all_guard_pages = !worker_metrics.is_empty();
                    for wm in &worker_metrics {
                        active_conns += wm.active_connections.load(Ordering::Relaxed);
                        es.queries_executed += wm.queries_executed.load(Ordering::Relaxed);
                        es.plan_cache_hits += wm.plan_cache_hits.load(Ordering::Relaxed);
                        es.plan_cache_misses += wm.plan_cache_misses.load(Ordering::Relaxed);
                        es.plan_cache_entries += wm.plan_cache_entries.load(Ordering::Relaxed);
                        es.pre_agg_hits += wm.pre_agg_hits.load(Ordering::Relaxed);
                        es.pages_pruned += wm.pages_pruned.load(Ordering::Relaxed);
                        es.batches_yielded += wm.batches_yielded.load(Ordering::Relaxed);
                        all_guard_pages &= wm.guard_pages_active.load(Ordering::Acquire);
                    }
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
                        current_snap = Arc::new(engine.build_read_snapshot());
                        read_snapshot.store(Arc::clone(&current_snap));
                        outcome.sealed_count
                    });
                    let _ = reply.send(res);
                }
                EngineCmd::CaptureSnapshot { name, reply } => {
                    let _ = reply.send(engine.capture_snapshot(&name));
                }
                EngineCmd::TransferLeader { target, reply } => {
                    let res = match cluster.as_mut() {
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
                    let hib_candidates = engine
                        .collect_hibernation_candidates(CoreClock::wall_ms(), cfg.ns_idle_evict_ms);
                    for ns_id in hib_candidates {
                        if logistics_tx.dispatch(LogisticsTask::HibernateNamespace {
                            ns_id: NamespaceId(ns_id),
                        }) {
                            logistics_wake.signal();
                        }
                    }
                    if changed {
                        current_snap = Arc::new(engine.build_read_snapshot());
                        read_snapshot.store(Arc::clone(&current_snap));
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
                            current_snap = Arc::new(engine.build_read_snapshot());
                            read_snapshot.store(Arc::clone(&current_snap));
                        }
                        if let Some(checkpoint_lsn) = ckpt
                            && logistics_tx
                                .dispatch(LogisticsTask::ReclaimWalSlots { checkpoint_lsn })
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
                            current_snap = Arc::new(engine.build_read_snapshot());
                            read_snapshot.store(Arc::clone(&current_snap));
                        }
                        if let Some(checkpoint_lsn) = ckpt
                            && logistics_tx
                                .dispatch(LogisticsTask::ReclaimWalSlots { checkpoint_lsn })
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
                        current_snap = Arc::new(engine.build_read_snapshot());
                        read_snapshot.store(Arc::clone(&current_snap));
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
                        current_snap = Arc::new(engine.build_read_snapshot());
                        read_snapshot.store(Arc::clone(&current_snap));
                    }
                    let _ = reply.send(res);
                }
                EngineCmd::ListNamespaceSnapshots { ns_id, reply } => {
                    let _ = reply.send(engine.list_namespace_snapshots(ns_id));
                }
                EngineCmd::RollbackNamespaceSnapshot { ns_id, name, reply } => {
                    let res = engine.rollback_namespace_snapshot(ns_id, &name);
                    if res.is_ok() {
                        current_snap = Arc::new(engine.build_read_snapshot());
                        read_snapshot.store(Arc::clone(&current_snap));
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
                    if let Ok(dst_ns) = res {
                        if cfg.auth.is_identity()
                            && let Ok(ep) = identity.bind_namespace_creator(
                                UserId::ROOT_USER_ID,
                                dst_ns.0,
                                RoleId::ROOT,
                            )
                        {
                            forward_pool.on_identity_epoch_change(ep, Some(dst_ns.0));
                        }
                        current_snap = Arc::new(engine.build_read_snapshot());
                        read_snapshot.store(Arc::clone(&current_snap));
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
                        current_snap = Arc::new(engine.build_read_snapshot());
                        read_snapshot.store(Arc::clone(&current_snap));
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
                    let res = engine.mount_restored_namespace(
                        &ns_name,
                        archived_ns_id,
                        quota,
                        &staged_ns_dir,
                    );
                    if let Ok(mounted_ns) = res {
                        if cfg.auth.is_identity()
                            && let Ok(ep) = identity.bind_namespace_creator(
                                UserId::ROOT_USER_ID,
                                mounted_ns.0,
                                RoleId::ROOT,
                            )
                        {
                            forward_pool.on_identity_epoch_change(ep, Some(mounted_ns.0));
                        }
                        current_snap = Arc::new(engine.build_read_snapshot());
                        read_snapshot.store(Arc::clone(&current_snap));
                    }
                    let _ = reply.send(res);
                }
                EngineCmd::Shutdown => {
                    stop = true;
                }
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
                        } => match prepare_rbac_ddl_op(&identity, &engine, &actor, &stmt) {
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
                                                &out_rings,
                                                &out_efds,
                                                &mut notify_workers,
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
                                    &out_rings,
                                    &out_efds,
                                    &mut notify_workers,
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
                                &identity,
                                &mut engine,
                                &forward_pool,
                                &backup_profiles,
                                &backup_profiles_redacted,
                                cfg.auth.is_identity(),
                                ns_id,
                                &actor,
                                &stmt,
                            );
                            let reply_res = match res {
                                Ok((exec_res, rebuild)) => {
                                    if rebuild {
                                        current_snap = Arc::new(engine.build_read_snapshot());
                                        read_snapshot.store(Arc::clone(&current_snap));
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
                                &out_rings,
                                &out_efds,
                                &mut notify_workers,
                            );
                        }
                        WriteReq::UpdateI64 {
                            worker_id,
                            handle,
                            ns_id,
                            req_id,
                            table_name,
                            pk,
                            delta,
                            col_idx,
                        } => {
                            let meta = ReplyMeta::L4 {
                                req_id,
                                op: L4ReqOp::UpdateI64,
                            };
                            match engine.update_i64_to_sql(ns_id, &table_name, pk, delta, col_idx) {
                                Ok((sql, params)) => {
                                    if !cl.is_data_leader() {
                                        if let Some(ftx) = forward_tx.as_ref() {
                                            let preferred_leader = cl.leader_client_addr();
                                            let _ = ftx.send(ForwardReq {
                                                worker_id,
                                                handle,
                                                sql,
                                                params,
                                                meta,
                                                preferred_leader,
                                            });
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
                                                &out_rings,
                                                &out_efds,
                                                &mut notify_workers,
                                            );
                                        }
                                    } else {
                                        let commit_ts =
                                            engine.tx_manager().hlc().next_ts(CoreClock::wall_ms());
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
                                                    &out_rings,
                                                    &out_efds,
                                                    &mut notify_workers,
                                                );
                                            }
                                        }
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
                                        &out_rings,
                                        &out_efds,
                                        &mut notify_workers,
                                    );
                                }
                            }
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
                                        let stmts = tx_buffered_stmts
                                            .remove(&active_tx)
                                            .unwrap_or_default();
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
                                                &out_rings,
                                                &out_efds,
                                                &mut notify_workers,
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
                                                &out_rings,
                                                &out_efds,
                                                &mut notify_workers,
                                            );
                                        } else {
                                            let commit_ts = engine
                                                .tx_manager()
                                                .hlc()
                                                .next_ts(CoreClock::wall_ms());
                                            let op = ReplicatedSqlOp { commit_ts, stmts };
                                            match cl.propose_sql(&op, now_ns) {
                                                Ok((term, lsn)) => {
                                                    pending_proposals.push_back(PendingProposal {
                                                        lsn,
                                                        term,
                                                        kind: PendingProposalKind::CommitTx(
                                                            active_tx,
                                                        ),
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
                                                        &out_rings,
                                                        &out_efds,
                                                        &mut notify_workers,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    SqlClusterKind::TxRollback => {
                                        tx_buffered_stmts.remove(&active_tx);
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
                                            &out_rings,
                                            &out_efds,
                                            &mut notify_workers,
                                        );
                                    }
                                    _ => {
                                        match engine.execute_sql_statement_deferred(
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
                                                    &out_rings,
                                                    &out_efds,
                                                    &mut notify_workers,
                                                );
                                            }
                                            Err(e) => {
                                                let tx_still_pending = conn_tx
                                                    .is_some_and(|t| engine.is_tx_pending(t));
                                                push_reply_to_worker(
                                                    worker_id,
                                                    WriteReply {
                                                        handle,
                                                        meta,
                                                        conn_tx,
                                                        tx_still_pending,
                                                        result: Err(e),
                                                    },
                                                    &out_rings,
                                                    &out_efds,
                                                    &mut notify_workers,
                                                );
                                            }
                                        }
                                    }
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
                                                &out_rings,
                                                &out_efds,
                                                &mut notify_workers,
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
                                                        &out_rings,
                                                        &out_efds,
                                                        &mut notify_workers,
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
                                                        &out_rings,
                                                        &out_efds,
                                                        &mut notify_workers,
                                                    );
                                                }
                                            }
                                        }
                                    } else if cl.is_within_staleness(now_ns, max_staleness_ns) {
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
                                            &out_rings,
                                            &out_efds,
                                            &mut notify_workers,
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
                                            &out_rings,
                                            &out_efds,
                                            &mut notify_workers,
                                        );
                                    }
                                }
                                SqlClusterKind::TxCommit | SqlClusterKind::TxRollback => {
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
                                        &out_rings,
                                        &out_efds,
                                        &mut notify_workers,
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
                                                    "explicit transactions require raft leader"
                                                        .into(),
                                                )),
                                            },
                                            &out_rings,
                                            &out_efds,
                                            &mut notify_workers,
                                        );
                                    } else {
                                        let res = engine
                                            .execute_sql_statement_deferred(
                                                ns_id,
                                                &mut conn_tx,
                                                &sql,
                                                &params,
                                            )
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
                                            &out_rings,
                                            &out_efds,
                                            &mut notify_workers,
                                        );
                                    }
                                }
                                SqlClusterKind::Mutating => {
                                    if !cl.is_data_leader() {
                                        if let Some(ftx) = forward_tx.as_ref() {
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
                                                &out_rings,
                                                &out_efds,
                                                &mut notify_workers,
                                            );
                                        }
                                    } else {
                                        let commit_ts =
                                            engine.tx_manager().hlc().next_ts(CoreClock::wall_ms());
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
                                                    &out_rings,
                                                    &out_efds,
                                                    &mut notify_workers,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                flush_worker_signals(&out_efds, &mut notify_workers);
            }

            let committed = cl.drain_committed_data();
            if !committed.is_empty() {
                did_work = true;
                pending_replies.clear();
                batch_dirty_keys.clear();
                let mut wal_dirty = false;
                let mut full_snapshot_rebuild = false;

                for entry in committed {
                    while let Some(front) = pending_proposals.front() {
                        if front.lsn < entry.index
                            || (front.lsn == entry.index && front.term != entry.term)
                        {
                            let stale = pending_proposals.pop_front().unwrap();
                            if let PendingProposalKind::CommitTx(tid) = stale.kind {
                                engine.abort_tx(tid);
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
                        pending_proposals.pop_front()
                    } else {
                        None
                    };

                    if let EntryPayload::Data(bytes) = entry.payload
                        && let Ok(op) = serde_json::from_slice::<ReplicatedSqlOp>(&bytes)
                    {
                        engine
                            .tx_manager()
                            .hlc()
                            .observe_remote(op.commit_ts, CoreClock::wall_ms());

                        match matched_prop {
                            Some(PendingProposal {
                                kind: PendingProposalKind::CommitTx(tid),
                                worker_id,
                                handle,
                                meta,
                                ..
                            }) => {
                                let mut local_tx = Some(tid);
                                match engine.execute_sql_statement_deferred(
                                    NamespaceId::DEFAULT,
                                    &mut local_tx,
                                    "COMMIT",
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
                            Some(PendingProposal {
                                kind: PendingProposalKind::Autocommit,
                                worker_id,
                                handle,
                                meta,
                                ..
                            }) => {
                                if let Some(stmt) = op.stmts.first() {
                                    let mut local_tx = None;
                                    match engine.execute_sql_statement_deferred(
                                        NamespaceId::DEFAULT,
                                        &mut local_tx,
                                        &stmt.sql,
                                        &stmt.params,
                                    ) {
                                        Ok(outcome) => {
                                            let durability = if outcome.wal_dirty {
                                                0
                                            } else {
                                                TX_FLAG_DURABLE
                                            };
                                            wal_dirty |= outcome.wal_dirty;
                                            full_snapshot_rebuild |= outcome.full_snapshot_rebuild;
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
                            None => {
                                if op.stmts.len() == 1 {
                                    let mut local_tx = None;
                                    if let Ok(outcome) = engine.execute_sql_statement_deferred(
                                        NamespaceId::DEFAULT,
                                        &mut local_tx,
                                        &op.stmts[0].sql,
                                        &op.stmts[0].params,
                                    ) {
                                        wal_dirty |= outcome.wal_dirty;
                                        full_snapshot_rebuild |= outcome.full_snapshot_rebuild;
                                        batch_dirty_keys.extend(outcome.dirty_keys);
                                    }
                                } else if op.stmts.len() > 1 {
                                    let mut local_tx = None;
                                    let _ = engine.execute_sql_statement_deferred(
                                        NamespaceId::DEFAULT,
                                        &mut local_tx,
                                        "BEGIN",
                                        &[],
                                    );
                                    let mut ok = true;
                                    for stmt in &op.stmts {
                                        if engine
                                            .execute_sql_statement_deferred(
                                                NamespaceId::DEFAULT,
                                                &mut local_tx,
                                                &stmt.sql,
                                                &stmt.params,
                                            )
                                            .is_err()
                                        {
                                            ok = false;
                                            break;
                                        }
                                    }
                                    if ok {
                                        if let Ok(outcome) = engine.execute_sql_statement_deferred(
                                            NamespaceId::DEFAULT,
                                            &mut local_tx,
                                            "COMMIT",
                                            &[],
                                        ) {
                                            wal_dirty |= outcome.wal_dirty;
                                            full_snapshot_rebuild |= outcome.full_snapshot_rebuild;
                                            batch_dirty_keys.extend(outcome.dirty_keys);
                                        }
                                    } else if let Some(tid) = local_tx {
                                        engine.abort_tx(tid);
                                    }
                                }
                            }
                        }
                    }

                    local_raft_view.set_applied_index(entry.index);
                }

                if wal_dirty {
                    match engine.flush_wal_group_commit() {
                        Ok(_) => {
                            for item in &mut pending_replies {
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
                                last_preconvert_path = Some(path);
                            }
                        }
                        Err(flush_err) => {
                            let msg = flush_err.to_string();
                            for item in &mut pending_replies {
                                if (item.durability & TX_FLAG_DURABLE) == 0 {
                                    item.durability |= TX_FLAG_ABORTED;
                                    item.reply.result =
                                        Err(ZenonError::Io(std::io::Error::other(msg.clone())));
                                }
                            }
                        }
                    }
                }

                if full_snapshot_rebuild {
                    current_snap = Arc::new(engine.build_read_snapshot());
                    read_snapshot.store(Arc::clone(&current_snap));
                } else if !batch_dirty_keys.is_empty() {
                    current_snap = Arc::new(
                        engine.apply_dirty_keys_to_snapshot(&current_snap, &batch_dirty_keys),
                    );
                    read_snapshot.store(Arc::clone(&current_snap));
                }

                for item in pending_replies.drain(..) {
                    debug_assert!((item.durability & (TX_FLAG_DURABLE | TX_FLAG_ABORTED)) != 0);
                    push_reply_to_worker(
                        item.worker_id,
                        item.reply,
                        &out_rings,
                        &out_efds,
                        &mut notify_workers,
                    );
                }
                flush_worker_signals(&out_efds, &mut notify_workers);
            }

            if !pending_reads.is_empty() {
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
                            .execute_sql_statement_deferred(
                                pr.ns_id,
                                &mut local_tx,
                                &pr.sql,
                                &pr.params,
                            )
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
                            &out_rings,
                            &out_efds,
                            &mut notify_workers,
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
                                result: Err(ZenonError::TxConflict(
                                    "leader read index failed".into(),
                                )),
                            },
                            &out_rings,
                            &out_efds,
                            &mut notify_workers,
                        );
                    } else {
                        remaining.push(pr);
                    }
                }
                pending_reads = remaining;
                flush_worker_signals(&out_efds, &mut notify_workers);
            }

            if !pending_proposals.is_empty() && !cl.is_data_leader() {
                did_work = true;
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
                        &out_rings,
                        &out_efds,
                        &mut notify_workers,
                    );
                }
                flush_worker_signals(&out_efds, &mut notify_workers);
            }

            if stop {
                break;
            }

            if !did_work {
                writer_wake.sleeping.store(true, Ordering::SeqCst);
                let any_pending = in_rings.iter().any(|r| !r.is_empty());
                if any_pending {
                    writer_wake.sleeping.store(false, Ordering::Release);
                    continue;
                }
                let mut pfd = libc::pollfd {
                    fd: writer_wake.efd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: pfd points to a single valid pollfd struct for writer_wake.efd.
                let _ = unsafe { libc::poll(&mut pfd, 1, CLUSTER_POLL_TIMEOUT_MS) };
                writer_wake.efd.drain();
                writer_wake.sleeping.store(false, Ordering::Release);
            }
            continue;
        }

        if !batch.is_empty() {
            pending_replies.clear();
            batch_dirty_keys.clear();
            let mut wal_dirty = false;
            let mut full_snapshot_rebuild = false;

            for req in batch.drain(..) {
                match req {
                    WriteReq::AbortTx { tx_id } => {
                        engine.abort_tx(tx_id);
                    }
                    WriteReq::RbacDdl {
                        worker_id,
                        handle,
                        actor,
                        stmt,
                        meta,
                    } => {
                        let res = exec_rbac_ddl_standalone(
                            &identity,
                            &engine,
                            &forward_pool,
                            &actor,
                            &stmt,
                        );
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
                        let res = exec_namespace_ddl_standalone(
                            &identity,
                            &mut engine,
                            &forward_pool,
                            &backup_profiles,
                            &backup_profiles_redacted,
                            cfg.auth.is_identity(),
                            ns_id,
                            &actor,
                            &stmt,
                        );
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
                    WriteReq::UpdateI64 {
                        worker_id,
                        handle,
                        ns_id,
                        req_id,
                        table_name,
                        pk,
                        delta,
                        col_idx,
                    } => {
                        let meta = ReplyMeta::L4 {
                            req_id,
                            op: L4ReqOp::UpdateI64,
                        };
                        match engine.update_i64_deferred(ns_id, &table_name, pk, delta, col_idx) {
                            Ok(outcome) => {
                                let durability = if outcome.wal_dirty {
                                    0
                                } else {
                                    TX_FLAG_DURABLE
                                };
                                wal_dirty |= outcome.wal_dirty;
                                full_snapshot_rebuild |= outcome.full_snapshot_rebuild;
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
                        }
                    }
                    WriteReq::Exec {
                        worker_id,
                        handle,
                        ns_id,
                        mut conn_tx,
                        sql,
                        params,
                        meta,
                    } => match engine.execute_sql_statement_deferred(
                        ns_id,
                        &mut conn_tx,
                        &sql,
                        &params,
                    ) {
                        Ok(outcome) => {
                            let durability = if outcome.wal_dirty {
                                0
                            } else {
                                TX_FLAG_DURABLE
                            };
                            wal_dirty |= outcome.wal_dirty;
                            full_snapshot_rebuild |= outcome.full_snapshot_rebuild;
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
                    },
                }
            }

            if wal_dirty {
                match engine.flush_wal_group_commit() {
                    Ok(_) => {
                        for item in &mut pending_replies {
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
                            last_preconvert_path = Some(path);
                        }
                    }
                    Err(flush_err) => {
                        let msg = flush_err.to_string();
                        for item in &mut pending_replies {
                            if (item.durability & TX_FLAG_DURABLE) == 0 {
                                item.durability |= TX_FLAG_ABORTED;
                                item.reply.result =
                                    Err(ZenonError::Io(std::io::Error::other(msg.clone())));
                            }
                        }
                    }
                }
            }

            if full_snapshot_rebuild {
                current_snap = Arc::new(engine.build_read_snapshot());
                read_snapshot.store(Arc::clone(&current_snap));
            } else if !batch_dirty_keys.is_empty() {
                current_snap =
                    Arc::new(engine.apply_dirty_keys_to_snapshot(&current_snap, &batch_dirty_keys));
                read_snapshot.store(Arc::clone(&current_snap));
            }

            for item in pending_replies.drain(..) {
                debug_assert!((item.durability & (TX_FLAG_DURABLE | TX_FLAG_ABORTED)) != 0);
                push_reply_to_worker(
                    item.worker_id,
                    item.reply,
                    &out_rings,
                    &out_efds,
                    &mut notify_workers,
                );
            }
            flush_worker_signals(&out_efds, &mut notify_workers);
            continue;
        }

        if stop {
            break;
        }

        if !did_work {
            writer_wake.sleeping.store(true, Ordering::SeqCst);
            let any_pending = in_rings.iter().any(|r| !r.is_empty());
            if any_pending {
                writer_wake.sleeping.store(false, Ordering::Release);
                continue;
            }
            let mut pfd = libc::pollfd {
                fd: writer_wake.efd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: pfd points to a single valid pollfd struct for writer_wake.efd.
            let _ = unsafe { libc::poll(&mut pfd, 1, POLL_TIMEOUT_MS) };
            writer_wake.efd.drain();
            writer_wake.sleeping.store(false, Ordering::Release);
        }
    }

    if let Some(c) = cluster {
        c.close();
    }
    let _ = engine.close();
}
