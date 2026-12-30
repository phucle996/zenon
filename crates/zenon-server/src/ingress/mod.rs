pub(crate) mod epoll;
pub(crate) mod native;
pub(crate) mod uring;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

use arc_swap::ArcSwap;
use zenon_backup::RedactedBackupProfile;
use zenon_core::{
    BootstrapHardwareProfile, CoreClock, CoreId, Result, SpscRing, Value, ZenonError,
    configure_frontline_thread,
};
use crate::runtime::lanes::{FrontlineLaneHandle, LogisticsTask};
use zenon_engine::{ReadGate, ReadSnapshot, WorkerReadMetrics};
use zenon_identity::{AuthRateLimiter, IdentityEngine};
use zenon_observability::{LogProducer, ObservabilityRuntime};
use zenon_planner::PlanCache;
use zenon_pool::{HARD_MAX_CONNS_PER_CORE, ZenonPoolManager, set_current_thread_lane};
use zenon_tls::TlsHandshakeLimiter;
use zenon_raft::{TopologyMode, TopologyWatch};
use zenon_transport::{NativeOp, SockListener};
use zenon_worker::{CHUNK_SLOT_BYTES, IsolatedWorkerArena};

use crate::cluster::{LocalRaftView, NativeForwardConn};
use crate::config::ServerConfig;
use crate::runtime::server::{EventFd, POLL_TIMEOUT_MS, WORKER_PLAN_CACHE_CAP};
use crate::runtime::snapshot_bus::{SnapshotPublisher, WorkerSnapshotCache};
use crate::runtime::stream_hub::{StreamHub, StreamPushMsg};
use crate::runtime::writer::{WriteReply, WriteReq, WriterWake};

use epoll::{EPOLL_TAG_LISTEN, EPOLL_TAG_REPLY, WorkerEpoll, decode_conn_tag};
use native::{
    CONN_FLAG_AWAITING_WRITER, CONN_FLAG_CLOSING, CONN_FLAG_URING_MODE, CONN_FLAG_URING_POLL,
    CONN_FLAG_URING_RECV, CONN_FLAG_URING_SEND, CloseConnCtx, NativeConn, NativeConnSlab,
    accept_pending_native, close_native_connection, deliver_stream_push, drive_native_connection,
    handle_native_writer_reply, monotonic_ds, process_native_frames, push_topology_hints_all,
};
use uring::{
    URING_OP_LISTEN, URING_OP_POLL, URING_OP_RECV, URING_OP_REPLY, URING_OP_SEND, WorkerIoUring,
    decode_uring_tag, encode_uring_tag,
};

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct ConnHandle {
    pub(crate) index: u16,
    pub(crate) generation: u16,
}

const _: () = assert!(std::mem::size_of::<ConnHandle>() == 4);

pub(crate) struct WorkerCtx<'a> {
    pub(crate) worker_id: usize,
    pub(crate) cfg: &'a ServerConfig,
    pub(crate) bound_addr: SocketAddr,
    pub(crate) hardware: &'static BootstrapHardwareProfile,
    pub(crate) topology_watch: &'a TopologyWatch,
    pub(crate) wal_preconverted_slots: &'a AtomicU64,
    pub(crate) pitr_archived_segments: &'a AtomicU64,
    pub(crate) pitr_archive_gaps: &'a AtomicU64,
    pub(crate) backup_profiles_redacted: &'a ArcSwap<Vec<RedactedBackupProfile>>,
    pub(crate) read_snapshot: &'a SnapshotPublisher,
    pub(crate) snap_cache: &'a mut WorkerSnapshotCache,
    pub(crate) raft_view: &'a LocalRaftView,
    pub(crate) identity: &'a IdentityEngine,
    pub(crate) rate_limiter: &'a mut AuthRateLimiter,
    pub(crate) tls_limiter: &'a mut TlsHandshakeLimiter,
    pub(crate) forward_pool: &'a ZenonPoolManager<NativeForwardConn>,
    pub(crate) metrics: &'a WorkerReadMetrics,
    pub(crate) observability: &'a ObservabilityRuntime,
    pub(crate) stream_hub: &'a StreamHub,
    pub(crate) log_tx: &'a LogProducer,
    pub(crate) to_writer: &'a SpscRing<WriteReq>,
    pub(crate) writer_wake: &'a WriterWake,
    pub(crate) shutdown: &'a AtomicBool,
    pub(crate) epoll: Option<&'a WorkerEpoll>,
    pub(crate) plan_cache: &'a mut PlanCache,
    pub(crate) params_scratch: &'a mut Vec<Value>,
    pub(crate) pushed_to_writer: bool,
}

impl WorkerCtx<'_> {
    #[inline]
    pub(crate) fn push_to_writer(&mut self, req: WriteReq) -> bool {
        if push_to_writer_ring(self.to_writer, self.writer_wake, self.shutdown, req) {
            self.pushed_to_writer = true;
            true
        } else {
            false
        }
    }
    #[inline(always)]
    pub(crate) fn sync_snapshot(&mut self) {
        self.snap_cache.sync(self.read_snapshot);
    }

    #[inline(always)]
    pub(crate) fn snapshot(&self) -> &ReadSnapshot {
        self.snap_cache.current()
    }

    #[inline(always)]
    pub(crate) fn read_gate(&self) -> ReadGate {
        if self.cfg.topology_mode == TopologyMode::Standalone {
            ReadGate::Standalone
        } else {
            let now_ns = CoreClock::now_ns();
            let max_staleness_ns = self.cfg.max_staleness_ms.saturating_mul(1_000_000);
            ReadGate::Cluster {
                is_leader: self.raft_view.role() == zenon_raft::RaftRole::Leader,
                lease_valid: self.raft_view.is_lease_valid(now_ns),
                within_staleness: self.raft_view.is_within_staleness(now_ns, max_staleness_ns),
            }
        }
    }
}

pub(crate) struct FrontlineWorkerArgs {
    pub(crate) worker_id: usize,
    pub(crate) listener: SockListener,
    pub(crate) bound_addr: SocketAddr,
    pub(crate) cfg: ServerConfig,
    pub(crate) hardware: &'static BootstrapHardwareProfile,
    pub(crate) topology_watch: TopologyWatch,
    pub(crate) wal_preconverted_slots: Arc<AtomicU64>,
    pub(crate) pitr_archived_segments: Arc<AtomicU64>,
    pub(crate) pitr_archive_gaps: Arc<AtomicU64>,
    pub(crate) backup_profiles_redacted: Arc<ArcSwap<Vec<RedactedBackupProfile>>>,
    pub(crate) shutdown: Arc<AtomicBool>,
    pub(crate) read_snapshot: Arc<SnapshotPublisher>,
    pub(crate) raft_view: Arc<LocalRaftView>,
    pub(crate) identity: Arc<IdentityEngine>,
    pub(crate) forward_pool: Arc<ZenonPoolManager<NativeForwardConn>>,
    pub(crate) to_writer: Arc<SpscRing<WriteReq>>,
    pub(crate) reply_ring: Arc<SpscRing<WriteReply>>,
    pub(crate) reply_efd: Arc<EventFd>,
    pub(crate) writer_wake: Arc<WriterWake>,
    pub(crate) metrics: Arc<WorkerReadMetrics>,
    pub(crate) observability: Arc<ObservabilityRuntime>,
    pub(crate) stream_hub: Arc<StreamHub>,
    pub(crate) log_tx: LogProducer,
    pub(crate) logistics_tx: FrontlineLaneHandle,
    pub(crate) logistics_wake: Arc<EventFd>,
    pub(crate) sighup_flag: Option<&'static AtomicBool>,
}

struct WorkerCtxState {
    snap_cache: WorkerSnapshotCache,
    plan_cache: PlanCache,
    rate_limiter: AuthRateLimiter,
    tls_limiter: TlsHandshakeLimiter,
    params_scratch: Vec<Value>,
}

struct WorkerIoBufs {
    arena: IsolatedWorkerArena,
    slab: NativeConnSlab,
    handle_scratch: Vec<ConnHandle>,
    accepted_scratch: Vec<ConnHandle>,
    hint_closed_scratch: Vec<ConnHandle>,
    zombie_scratch: Vec<ConnHandle>,
    payload_scratch: Vec<u8>,
    frame_copy_scratch: Vec<u8>,
    stream_push_scratch: Vec<StreamPushMsg>,
    last_hint_topo_epoch: u64,
    last_hint_id_epoch: u64,
    last_pool_sweep_ns: u64,
    pool_sweep_interval_ns: u64,
    last_idle_sweep_ns: u64,
    idle_sweep_interval_ns: u64,
    idle_timeout_ds: u32,
}

impl FrontlineWorkerArgs {
    #[inline]
    fn make_ctx<'a>(
        &'a self,
        state: &'a mut WorkerCtxState,
        epoll: Option<&'a WorkerEpoll>,
    ) -> WorkerCtx<'a> {
        state.snap_cache.sync(&self.read_snapshot);
        WorkerCtx {
            worker_id: self.worker_id,
            cfg: &self.cfg,
            bound_addr: self.bound_addr,
            hardware: self.hardware,
            topology_watch: &self.topology_watch,
            wal_preconverted_slots: &self.wal_preconverted_slots,
            pitr_archived_segments: &self.pitr_archived_segments,
            pitr_archive_gaps: &self.pitr_archive_gaps,
            backup_profiles_redacted: &self.backup_profiles_redacted,
            read_snapshot: &self.read_snapshot,
            snap_cache: &mut state.snap_cache,
            raft_view: &self.raft_view,
            identity: &self.identity,
            rate_limiter: &mut state.rate_limiter,
            tls_limiter: &mut state.tls_limiter,
            forward_pool: &self.forward_pool,
            metrics: &self.metrics,
            observability: &self.observability,
            stream_hub: &self.stream_hub,
            log_tx: &self.log_tx,
            to_writer: &self.to_writer,
            writer_wake: &self.writer_wake,
            shutdown: &self.shutdown,
            epoll,
            plan_cache: &mut state.plan_cache,
            params_scratch: &mut state.params_scratch,
            pushed_to_writer: false,
        }
    }

    #[inline(always)]
    fn has_pending_work(&self) -> bool {
        !self.reply_ring.is_empty() || self.stream_hub.has_pending_for_worker(self.worker_id)
    }

    #[inline]
    fn poll_housekeeping(&self, io: &mut WorkerIoBufs) {
        if let Some(flag) = self.sighup_flag
            && flag.swap(false, Ordering::AcqRel)
            && self
                .logistics_tx
                .dispatch(LogisticsTask::ReloadTlsFromFiles)
        {
            self.logistics_wake.signal();
        }
        let now_coarse_ns = CoreClock::coarse_ns();
        if now_coarse_ns.saturating_sub(io.last_pool_sweep_ns) >= io.pool_sweep_interval_ns {
            io.last_pool_sweep_ns = now_coarse_ns;
            if self.logistics_tx.dispatch(LogisticsTask::PrewarmPoolLane {
                lane_id: self.worker_id as u16,
            }) {
                self.logistics_wake.signal();
            }
        }
    }
}

fn drain_replies_and_pushes(
    shared: &FrontlineWorkerArgs,
    io: &mut WorkerIoBufs,
    epoll: Option<&WorkerEpoll>,
    ctx: &mut WorkerCtx<'_>,
    mut on_conn: impl FnMut(ConnHandle, bool, &mut NativeConnSlab),
) {
    shared.reply_efd.drain();
    while let Some(reply) = shared.reply_ring.try_pop() {
        let h = reply.handle;
        let frame_slot = io.arena.slot_mut(0).expect("native frame slot 0");
        let close = handle_native_writer_reply(
            reply,
            &mut io.slab,
            frame_slot,
            &mut io.payload_scratch,
            &mut io.frame_copy_scratch,
            ctx,
        );
        on_conn(h, close, &mut io.slab);
    }

    io.stream_push_scratch.clear();
    shared
        .stream_hub
        .drain_worker_pushes(shared.worker_id, &mut io.stream_push_scratch);
    let push_len = io.stream_push_scratch.len();
    for idx in 0..push_len {
        if idx + 1 < push_len {
            io.slab.prefetch_conn_l1(io.stream_push_scratch[idx + 1].handle);
        }
        let push = std::mem::replace(
            &mut io.stream_push_scratch[idx],
            StreamPushMsg {
                handle: ConnHandle {
                    index: 0,
                    generation: 0,
                },
                stream_id: 0,
                ns_id: 0,
                bucket_id: 0,
                tx_id: 0,
                op: NativeOp::Ping,
                flags: 0,
                payload: Vec::new(),
            },
        );
        let h = push.handle;
        let frame_slot = io.arena.slot_mut(0).expect("native push slot 0");
        let close = deliver_stream_push(push, &mut io.slab, epoll, frame_slot);
        on_conn(h, close, &mut io.slab);
    }
    io.stream_push_scratch.clear();
}

fn accept_connections(
    shared: &FrontlineWorkerArgs,
    io: &mut WorkerIoBufs,
    ctx: &mut WorkerCtx<'_>,
    mut on_accept: impl FnMut(ConnHandle, &mut NativeConnSlab),
) {
    io.accepted_scratch.clear();
    accept_pending_native(&shared.listener, &mut io.slab, ctx, &mut io.accepted_scratch);
    for idx in 0..io.accepted_scratch.len() {
        let h = io.accepted_scratch[idx];
        on_accept(h, &mut io.slab);
    }
    let active = io.slab.active_count();
    shared
        .forward_pool
        .balancer()
        .set_core_active(shared.worker_id, active as u32);
    shared
        .metrics
        .active_connections
        .store(active, Ordering::Relaxed);
}

fn maybe_push_topology_hints(
    shared: &FrontlineWorkerArgs,
    io: &mut WorkerIoBufs,
    ctx: &WorkerCtx<'_>,
    mut on_conn: impl FnMut(ConnHandle, bool, &mut NativeConnSlab),
) {
    if io.slab.active_count() == 0 {
        return;
    }
    let cur_topo_epoch = shared.topology_watch.epoch().0;
    let cur_id_epoch = shared.identity.epoch();
    if cur_topo_epoch == io.last_hint_topo_epoch && cur_id_epoch == io.last_hint_id_epoch {
        return;
    }
    io.last_hint_topo_epoch = cur_topo_epoch;
    io.last_hint_id_epoch = cur_id_epoch;
    io.slab.collect_active_handles(&mut io.handle_scratch);
    io.hint_closed_scratch.clear();
    let frame_slot = io.arena.slot_mut(0).expect("native hint slot 0");
    push_topology_hints_all(
        &mut io.slab,
        &io.handle_scratch,
        frame_slot,
        &mut io.payload_scratch,
        ctx,
        &mut io.hint_closed_scratch,
    );
    for idx in 0..io.hint_closed_scratch.len() {
        let h = io.hint_closed_scratch[idx];
        on_conn(h, true, &mut io.slab);
    }
    for idx in 0..io.handle_scratch.len() {
        let h = io.handle_scratch[idx];
        on_conn(h, false, &mut io.slab);
    }
}

fn sweep_zombie_conns(
    io: &mut WorkerIoBufs,
    mut on_zombie: impl FnMut(ConnHandle, &mut NativeConnSlab),
) {
    if io.idle_timeout_ds == 0 || io.slab.active_count() == 0 {
        return;
    }
    let now_ns = CoreClock::coarse_ns();
    if now_ns.saturating_sub(io.last_idle_sweep_ns) < io.idle_sweep_interval_ns {
        return;
    }
    io.last_idle_sweep_ns = now_ns;
    io.zombie_scratch.clear();
    io.slab
        .collect_idle_zombies(monotonic_ds(), io.idle_timeout_ds, &mut io.zombie_scratch);
    for idx in 0..io.zombie_scratch.len() {
        let h = io.zombie_scratch[idx];
        on_zombie(h, &mut io.slab);
    }
}

fn close_conn_batch(
    shared: &FrontlineWorkerArgs,
    io: &mut WorkerIoBufs,
    handles: &[ConnHandle],
    epoll: Option<&WorkerEpoll>,
    mut pre_close: impl FnMut(ConnHandle, &NativeConn) -> bool,
) {
    if handles.is_empty() {
        return;
    }
    let close_ctx = CloseConnCtx {
        worker_id: shared.worker_id,
        epoll,
        to_writer: &shared.to_writer,
        writer_wake: &shared.writer_wake,
        shutdown: &shared.shutdown,
        stream_hub: &shared.stream_hub,
    };
    let mut sent_abort = false;
    for &h in handles {
        if let Some(conn) = io.slab.get(h)
            && !pre_close(h, conn)
        {
            continue;
        }
        if close_native_connection(h, &mut io.slab, &close_ctx) {
            sent_abort = true;
        }
    }
    if sent_abort {
        shared.writer_wake.notify();
    }
    let active = io.slab.active_count();
    shared
        .forward_pool
        .balancer()
        .set_core_active(shared.worker_id, active as u32);
    shared
        .metrics
        .active_connections
        .store(active, Ordering::Relaxed);
}

fn shutdown_worker(
    shared: &FrontlineWorkerArgs,
    io: &mut WorkerIoBufs,
    epoll: Option<&WorkerEpoll>,
) {
    let close_ctx = CloseConnCtx {
        worker_id: shared.worker_id,
        epoll,
        to_writer: &shared.to_writer,
        writer_wake: &shared.writer_wake,
        shutdown: &shared.shutdown,
        stream_hub: &shared.stream_hub,
    };
    let mut sent_abort = false;
    io.slab.collect_active_handles(&mut io.handle_scratch);
    for h in io.handle_scratch.drain(..) {
        if close_native_connection(h, &mut io.slab, &close_ctx) {
            sent_abort = true;
        }
    }
    if sent_abort {
        shared.writer_wake.notify();
    }
    shared
        .forward_pool
        .balancer()
        .set_core_active(shared.worker_id, 0);
    shared.metrics.active_connections.store(0, Ordering::Relaxed);
    let _ = shared.logistics_tx.dispatch(LogisticsTask::Shutdown);
    shared.logistics_wake.signal();
}

pub(crate) fn run_frontline_worker(
    core: CoreId,
    worker_arena: IsolatedWorkerArena,
    shared: FrontlineWorkerArgs,
) {
    let _ = configure_frontline_thread(core);
    set_current_thread_lane(shared.worker_id);

    let max_conns = shared.cfg.max_slab_conns.clamp(16, HARD_MAX_CONNS_PER_CORE);
    let pool_sweep_interval_ns = shared.cfg.shadow_interval.as_nanos().max(1) as u64;
    let idle_timeout_ms = shared.cfg.conn_idle_timeout_ms;
    let idle_timeout_ds = if idle_timeout_ms == 0 {
        0
    } else {
        (idle_timeout_ms.div_ceil(100) as u32).max(1)
    };
    let idle_sweep_interval_ns = if idle_timeout_ms == 0 {
        u64::MAX
    } else {
        (idle_timeout_ms / 4).clamp(50, 500).saturating_mul(1_000_000)
    };
    let cluster_reserved = shared.cfg.topology_mode != TopologyMode::Standalone;
    let last_hint_topo_epoch = shared.topology_watch.epoch().0;
    let last_hint_id_epoch = shared.identity.epoch();
    let now_ns = CoreClock::coarse_ns();

    let mut ctx_state = WorkerCtxState {
        snap_cache: WorkerSnapshotCache::new(&shared.read_snapshot),
        plan_cache: PlanCache::new(WORKER_PLAN_CACHE_CAP),
        rate_limiter: AuthRateLimiter::new(),
        tls_limiter: TlsHandshakeLimiter::new(),
        params_scratch: Vec::with_capacity(8),
    };
    let mut io = WorkerIoBufs {
        arena: worker_arena,
        slab: NativeConnSlab::new(shared.worker_id, max_conns, cluster_reserved),
        handle_scratch: Vec::with_capacity(64),
        accepted_scratch: Vec::with_capacity(16),
        hint_closed_scratch: Vec::with_capacity(16),
        zombie_scratch: Vec::with_capacity(16),
        payload_scratch: Vec::with_capacity(CHUNK_SLOT_BYTES),
        frame_copy_scratch: Vec::with_capacity(CHUNK_SLOT_BYTES),
        stream_push_scratch: Vec::with_capacity(32),
        last_hint_topo_epoch,
        last_hint_id_epoch,
        last_pool_sweep_ns: now_ns,
        pool_sweep_interval_ns,
        last_idle_sweep_ns: now_ns,
        idle_sweep_interval_ns,
        idle_timeout_ds,
    };

    let reply_fd = shared.reply_efd.as_raw_fd();
    let listen_fd = shared.listener.as_raw_fd();

    if let Some(ring) = WorkerIoUring::try_new(max_conns, reply_fd, listen_fd) {
        run_uring_loop(&shared, &mut ctx_state, &mut io, ring, reply_fd, listen_fd);
        shutdown_worker(&shared, &mut io, None);
        return;
    }

    let Ok(worker_epoll) = WorkerEpoll::new() else {
        return;
    };
    if worker_epoll
        .add(reply_fd, libc::EPOLLIN as u32, EPOLL_TAG_REPLY)
        .is_err()
        || worker_epoll
            .add(listen_fd, libc::EPOLLIN as u32, EPOLL_TAG_LISTEN)
            .is_err()
    {
        return;
    }
    run_epoll_loop(&shared, &mut ctx_state, &mut io, &worker_epoll);
    shutdown_worker(&shared, &mut io, Some(&worker_epoll));
}

fn run_uring_loop(
    shared: &FrontlineWorkerArgs,
    ctx_state: &mut WorkerCtxState,
    io: &mut WorkerIoBufs,
    mut ring: WorkerIoUring,
    reply_fd: i32,
    listen_fd: i32,
) {
    let mut cqes = [(0u64, 0i32, 0u32); 256];
    let mut ready_to_destroy: Vec<ConnHandle> = Vec::with_capacity(16);

    loop {
        if shared.shutdown.load(Ordering::Acquire) {
            break;
        }

        let has_pending_work = shared.has_pending_work();
        let want = usize::from(!has_pending_work);
        match ring.submit_and_wait(want, POLL_TIMEOUT_MS) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
        if shared.shutdown.load(Ordering::Acquire) {
            break;
        }
        shared.poll_housekeeping(io);

        let cqe_count = ring.drain_cqes(&mut cqes);
        ready_to_destroy.clear();
        let mut ctx = shared.make_ctx(ctx_state, None);
        let mut reply_ready = has_pending_work;
        let mut listen_ready = false;

        for &(user_data, res, flags) in &cqes[..cqe_count] {
            let (op, handle) = decode_uring_tag(user_data);
            match op {
                URING_OP_REPLY => {
                    reply_ready = true;
                    if !WorkerIoUring::cqe_has_more(flags) {
                        ring.arm_reply_poll(reply_fd);
                    }
                }
                URING_OP_LISTEN => {
                    listen_ready = true;
                    if !WorkerIoUring::cqe_has_more(flags) {
                        ring.arm_listen_poll(listen_fd);
                    }
                }
                URING_OP_RECV => {
                    handle_uring_recv(
                        handle,
                        res,
                        io,
                        &mut ring,
                        &mut ready_to_destroy,
                        &mut ctx,
                    );
                }
                URING_OP_SEND => {
                    handle_uring_send(handle, res, &mut io.slab, &mut ring, &mut ready_to_destroy);
                }
                URING_OP_POLL => {
                    handle_uring_poll(
                        handle,
                        res,
                        io,
                        &mut ring,
                        &mut ready_to_destroy,
                        &mut ctx,
                    );
                }
                _ => {}
            }
        }

        if reply_ready || shared.has_pending_work() {
            drain_replies_and_pushes(shared, io, None, &mut ctx, |h, close, slab| {
                if close {
                    begin_close_uring(h, slab, &mut ring, &mut ready_to_destroy);
                } else {
                    arm_conn_uring(h, slab, &mut ring, &mut ready_to_destroy);
                }
            });
        }

        if listen_ready {
            accept_connections(shared, io, &mut ctx, |h, slab| {
                if let Some(conn) = slab.get_mut(h)
                    && conn.can_use_uring_rw()
                    && ring.register_conn_fd(h.index, conn.io.as_raw_fd())
                {
                    conn.set_flag(CONN_FLAG_URING_MODE, true);
                }
                arm_conn_uring(h, slab, &mut ring, &mut ready_to_destroy);
            });
        }

        maybe_push_topology_hints(shared, io, &ctx, |h, close, slab| {
            if close {
                begin_close_uring(h, slab, &mut ring, &mut ready_to_destroy);
            } else {
                arm_conn_uring(h, slab, &mut ring, &mut ready_to_destroy);
            }
        });

        sweep_zombie_conns(io, |h, slab| {
            begin_close_uring(h, slab, &mut ring, &mut ready_to_destroy);
        });

        if ctx.pushed_to_writer {
            shared.writer_wake.notify();
        }

        close_conn_batch(shared, io, &ready_to_destroy, None, |h, conn| {
            if conn.uring_any_inflight() {
                return false;
            }
            if conn.has_flag(CONN_FLAG_URING_MODE) {
                ring.unregister_conn_fd(h.index);
            }
            true
        });
    }

    // SAFETY: drop io_uring fd before freeing native_slab buffers so kernel cancels all in-flight I/O first.
    ring.submit_now();
    drop(ring);
}

fn handle_uring_recv(
    handle: ConnHandle,
    res: i32,
    io: &mut WorkerIoBufs,
    ring: &mut WorkerIoUring,
    ready_to_destroy: &mut Vec<ConnHandle>,
    ctx: &mut WorkerCtx<'_>,
) {
    let Some(conn) = io.slab.get_mut(handle) else {
        return;
    };
    conn.set_flag(CONN_FLAG_URING_RECV, false);
    if conn.has_flag(CONN_FLAG_CLOSING) {
        if !conn.uring_any_inflight() {
            ready_to_destroy.push(handle);
        }
        return;
    }
    if res > 0 {
        conn.commit_uring_recv(res as usize);
        let mut close_now = false;
        if !conn.has_flag(CONN_FLAG_AWAITING_WRITER) {
            let frame_slot = io.arena.slot_mut(0).expect("native frame slot 0");
            if process_native_frames(
                handle,
                conn,
                frame_slot,
                &mut io.payload_scratch,
                &mut io.frame_copy_scratch,
                ctx,
            ) {
                conn.set_flag(CONN_FLAG_CLOSING, true);
                close_now = true;
            }
        }
        let closing = close_now || conn.has_flag(CONN_FLAG_CLOSING);
        io.slab.touch_io(handle);
        if closing {
            begin_close_uring(handle, &mut io.slab, ring, ready_to_destroy);
        } else {
            arm_conn_uring(handle, &mut io.slab, ring, ready_to_destroy);
        }
    } else if res == -libc::EAGAIN || res == -libc::EINTR {
        arm_conn_uring(handle, &mut io.slab, ring, ready_to_destroy);
    } else {
        if res == 0 && !conn.unread().is_empty() && !conn.has_flag(CONN_FLAG_AWAITING_WRITER) {
            let frame_slot = io.arena.slot_mut(0).expect("native frame slot 0");
            let _ = process_native_frames(
                handle,
                conn,
                frame_slot,
                &mut io.payload_scratch,
                &mut io.frame_copy_scratch,
                ctx,
            );
        }
        conn.set_flag(CONN_FLAG_CLOSING, true);
        begin_close_uring(handle, &mut io.slab, ring, ready_to_destroy);
    }
}

fn handle_uring_send(
    handle: ConnHandle,
    res: i32,
    slab: &mut NativeConnSlab,
    ring: &mut WorkerIoUring,
    ready_to_destroy: &mut Vec<ConnHandle>,
) {
    let Some(conn) = slab.get_mut(handle) else {
        return;
    };
    conn.set_flag(CONN_FLAG_URING_SEND, false);
    if res > 0 {
        conn.commit_uring_send(res as usize);
        let mut should_close = false;
        if let Some((ptr, len)) = conn.pending_uring_send_slice() {
            if ring.submit_send_fixed(handle, ptr, len) {
                conn.set_flag(CONN_FLAG_URING_SEND, true);
            } else {
                should_close = true;
            }
        } else if conn.has_flag(CONN_FLAG_CLOSING) && !conn.has_flag(CONN_FLAG_AWAITING_WRITER) {
            should_close = true;
        }
        slab.touch_io(handle);
        if should_close {
            begin_close_uring(handle, slab, ring, ready_to_destroy);
        }
    } else if res == -libc::EAGAIN || res == -libc::EINTR {
        if let Some((ptr, len)) = conn.pending_uring_send_slice() {
            if ring.submit_send_fixed(handle, ptr, len) {
                conn.set_flag(CONN_FLAG_URING_SEND, true);
            } else {
                begin_close_uring(handle, slab, ring, ready_to_destroy);
            }
        }
    } else {
        conn.clear_pending_writes();
        conn.set_flag(CONN_FLAG_CLOSING, true);
        begin_close_uring(handle, slab, ring, ready_to_destroy);
    }
}

fn handle_uring_poll(
    handle: ConnHandle,
    res: i32,
    io: &mut WorkerIoBufs,
    ring: &mut WorkerIoUring,
    ready_to_destroy: &mut Vec<ConnHandle>,
    ctx: &mut WorkerCtx<'_>,
) {
    let Some(conn) = io.slab.get_mut(handle) else {
        return;
    };
    conn.set_flag(CONN_FLAG_URING_POLL, false);
    if conn.has_flag(CONN_FLAG_CLOSING) {
        if !conn.uring_any_inflight() {
            ready_to_destroy.push(handle);
        }
        return;
    }
    let revents = if res < 0 {
        libc::EPOLLERR as u32
    } else {
        res as u32
    };
    let close_now = drive_native_connection(
        handle,
        revents,
        &mut io.slab,
        &mut io.arena,
        &mut io.payload_scratch,
        &mut io.frame_copy_scratch,
        ctx,
    );
    if close_now {
        begin_close_uring(handle, &mut io.slab, ring, ready_to_destroy);
    } else {
        if let Some(conn) = io.slab.get_mut(handle)
            && !conn.has_flag(CONN_FLAG_URING_MODE)
            && conn.can_use_uring_rw()
            && ring.register_conn_fd(handle.index, conn.io.as_raw_fd())
        {
            conn.set_flag(CONN_FLAG_URING_MODE, true);
        }
        arm_conn_uring(handle, &mut io.slab, ring, ready_to_destroy);
    }
}

fn run_epoll_loop(
    shared: &FrontlineWorkerArgs,
    ctx_state: &mut WorkerCtxState,
    io: &mut WorkerIoBufs,
    worker_epoll: &WorkerEpoll,
) {
    let mut epoll_events = [libc::epoll_event { events: 0, u64: 0 }; 256];
    let mut native_to_close: Vec<ConnHandle> = Vec::with_capacity(16);

    loop {
        if shared.shutdown.load(Ordering::Acquire) {
            break;
        }

        let has_pending_work = shared.has_pending_work();
        let timeout_ms = if has_pending_work { 0 } else { POLL_TIMEOUT_MS };
        let ready = match worker_epoll.wait(&mut epoll_events, timeout_ms) {
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if shared.shutdown.load(Ordering::Acquire) {
            break;
        }
        shared.poll_housekeeping(io);

        native_to_close.clear();
        let mut ctx = shared.make_ctx(ctx_state, Some(worker_epoll));
        let mut reply_ready = has_pending_work;
        let mut listen_ready = false;

        for ev in &epoll_events[..ready] {
            match ev.u64 {
                EPOLL_TAG_REPLY => reply_ready = true,
                EPOLL_TAG_LISTEN => listen_ready = true,
                tag => {
                    let handle = decode_conn_tag(tag);
                    let close_now = drive_native_connection(
                        handle,
                        ev.events,
                        &mut io.slab,
                        &mut io.arena,
                        &mut io.payload_scratch,
                        &mut io.frame_copy_scratch,
                        &mut ctx,
                    );
                    if close_now {
                        native_to_close.push(handle);
                    }
                }
            }
        }

        if reply_ready || shared.has_pending_work() {
            drain_replies_and_pushes(shared, io, Some(worker_epoll), &mut ctx, |h, close, _| {
                if close {
                    native_to_close.push(h);
                }
            });
        }

        if listen_ready {
            accept_connections(shared, io, &mut ctx, |_, _| {});
        }

        maybe_push_topology_hints(shared, io, &ctx, |h, close, _| {
            if close {
                native_to_close.push(h);
            }
        });

        sweep_zombie_conns(io, |h, _| {
            native_to_close.push(h);
        });

        if ctx.pushed_to_writer {
            shared.writer_wake.notify();
        }

        close_conn_batch(shared, io, &native_to_close, Some(worker_epoll), |_, _| true);
    }
}

fn arm_conn_uring(
    handle: ConnHandle,
    native_slab: &mut NativeConnSlab,
    ring: &mut WorkerIoUring,
    ready_to_destroy: &mut Vec<ConnHandle>,
) {
    let Some(conn) = native_slab.get_mut(handle) else {
        return;
    };
    if conn.has_flag(CONN_FLAG_URING_MODE) {
        if !conn.has_flag(CONN_FLAG_URING_SEND)
            && let Some((ptr, len)) = conn.pending_uring_send_slice()
        {
            if ring.submit_send_fixed(handle, ptr, len) {
                conn.set_flag(CONN_FLAG_URING_SEND, true);
            } else {
                begin_close_uring(handle, native_slab, ring, ready_to_destroy);
                return;
            }
        }
        if !conn.has_flag(CONN_FLAG_CLOSING)
            && !conn.has_flag(CONN_FLAG_URING_RECV)
            && !conn.has_flag(CONN_FLAG_AWAITING_WRITER)
        {
            let Some((ptr, len)) = conn.prepare_uring_recv_buf() else {
                begin_close_uring(handle, native_slab, ring, ready_to_destroy);
                return;
            };
            if ring.submit_recv_fixed(handle, ptr, len) {
                conn.set_flag(CONN_FLAG_URING_RECV, true);
            } else {
                begin_close_uring(handle, native_slab, ring, ready_to_destroy);
            }
        }
        return;
    }
    if !conn.has_flag(CONN_FLAG_CLOSING) && !conn.has_flag(CONN_FLAG_URING_POLL) {
        let mask = (libc::POLLIN
            | libc::POLLRDHUP
            | if conn.has_pending_write() {
                libc::POLLOUT
            } else {
                0
            }) as u32;
        if ring.submit_poll_fd(handle, conn.io.as_raw_fd(), mask) {
            conn.set_flag(CONN_FLAG_URING_POLL, true);
        } else {
            begin_close_uring(handle, native_slab, ring, ready_to_destroy);
        }
    }
}

fn begin_close_uring(
    handle: ConnHandle,
    native_slab: &mut NativeConnSlab,
    ring: &mut WorkerIoUring,
    ready_to_destroy: &mut Vec<ConnHandle>,
) {
    let Some(conn) = native_slab.get_mut(handle) else {
        return;
    };
    conn.set_flag(CONN_FLAG_CLOSING, true);
    if conn.has_flag(CONN_FLAG_URING_MODE)
        && !conn.has_flag(CONN_FLAG_URING_SEND)
        && !conn.has_flag(CONN_FLAG_AWAITING_WRITER)
        && let Some((ptr, len)) = conn.pending_uring_send_slice()
        && ring.submit_send_fixed(handle, ptr, len)
    {
        conn.set_flag(CONN_FLAG_URING_SEND, true);
    }
    if conn.uring_any_inflight() {
        if conn.has_flag(CONN_FLAG_URING_RECV) {
            let _ = ring.cancel_user_data(encode_uring_tag(URING_OP_RECV, handle));
        }
        if conn.has_flag(CONN_FLAG_URING_POLL) {
            let _ = ring.cancel_user_data(encode_uring_tag(URING_OP_POLL, handle));
        }
        return;
    }
    ready_to_destroy.push(handle);
}

pub(crate) fn push_to_writer_ring(
    ring: &SpscRing<WriteReq>,
    writer_wake: &WriterWake,
    shutdown: &AtomicBool,
    mut req: WriteReq,
) -> bool {
    let mut spins = 0u32;
    loop {
        match ring.try_push(req) {
            Ok(()) => return true,
            Err(returned) => {
                if shutdown.load(Ordering::Acquire) {
                    return false;
                }
                req = returned;
                if spins == 0 || (spins & 0x3f) == 0 {
                    writer_wake.notify_always();
                }
                spins = spins.wrapping_add(1);
                thread::yield_now();
            }
        }
    }
}

pub(crate) fn write_fd_nonblocking(fd: i32, data: &[u8]) -> Result<usize> {
    if data.is_empty() {
        return Ok(0);
    }
    loop {
        // SAFETY: fd is valid, data points to readable bytes; MSG_NOSIGNAL prevents SIGPIPE.
        let n = unsafe {
            libc::send(
                fd,
                data.as_ptr().cast::<libc::c_void>(),
                data.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(0);
        }
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(ZenonError::Io(err));
    }
}
