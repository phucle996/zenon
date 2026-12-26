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
    BootstrapHardwareProfile, CoreClock, CoreId, FrontlineLaneHandle, LogisticsTask, Result,
    SpscRing, Value, ZenonError, configure_frontline_thread,
};
use zenon_identity::{AuthRateLimiter, IdentityEngine};
use zenon_observability::{LogProducer, ObservabilityRuntime};
use zenon_planner::PlanCache;
use zenon_pool::{ZenonPoolManager, set_current_thread_lane};
use zenon_tls::TlsHandshakeLimiter;
use zenon_topology::{TopologyMode, TopologyWatch};
use zenon_transport::SockListener;
use zenon_worker::{CHUNK_SLOT_BYTES, IsolatedWorkerArena};

use crate::config::ServerConfig;
use crate::runtime::server::{EventFd, POLL_TIMEOUT_MS, WORKER_PLAN_CACHE_CAP};
use crate::runtime::snapshot_bus::{SnapshotPublisher, WorkerSnapshotCache};
use crate::runtime::stream_hub::{StreamHub, StreamPushMsg};
use crate::runtime::writer::{WriteReply, WriteReq, WriterWake};
use crate::topology_runtime::{LocalRaftView, NativeForwardConn};
use zenon_engine::{ReadGate, ReadSnapshot, WorkerReadMetrics};

use epoll::{EPOLL_TAG_LISTEN, EPOLL_TAG_REPLY, WorkerEpoll, decode_conn_tag};
use native::{
    NativeConnSlab, accept_pending_native, close_native_connection, deliver_stream_push,
    drive_native_connection, handle_native_writer_reply, process_native_frames,
    push_topology_hints_all,
};
use uring::{
    URING_OP_LISTEN, URING_OP_POLL, URING_OP_RECV, URING_OP_REPLY, URING_OP_SEND, WorkerIoUring,
    decode_uring_tag, encode_uring_tag,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct ConnHandle {
    pub(crate) index: u32,
    pub(crate) generation: u32,
}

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
    pub(crate) epoll: Option<&'a WorkerEpoll>,
    pub(crate) plan_cache: &'a mut PlanCache,
    pub(crate) params_scratch: &'a mut Vec<Value>,
    pub(crate) pushed_to_writer: bool,
}

impl WorkerCtx<'_> {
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
                is_leader: self.raft_view.role() == zenon_topology::RaftRole::Leader,
                lease_valid: self.raft_view.is_lease_valid(now_ns),
                within_staleness: self.raft_view.is_within_staleness(now_ns, max_staleness_ns),
            }
        }
    }
}

pub(crate) struct FrontlineWorkerArgs {
    pub(crate) worker_id: usize,
    pub(crate) core: CoreId,
    pub(crate) listener: SockListener,
    pub(crate) bound_addr: SocketAddr,
    pub(crate) worker_arena: IsolatedWorkerArena,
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

pub(crate) fn run_frontline_worker(args: FrontlineWorkerArgs) {
    let FrontlineWorkerArgs {
        worker_id,
        core,
        listener,
        bound_addr,
        mut worker_arena,
        cfg,
        hardware,
        topology_watch,
        wal_preconverted_slots,
        pitr_archived_segments,
        pitr_archive_gaps,
        backup_profiles_redacted,
        shutdown,
        read_snapshot,
        raft_view,
        identity,
        forward_pool,
        to_writer,
        reply_ring,
        reply_efd,
        writer_wake,
        metrics,
        observability,
        stream_hub,
        log_tx,
        logistics_tx,
        logistics_wake,
        sighup_flag,
    } = args;
    let _ = configure_frontline_thread(core);
    set_current_thread_lane(worker_id);
    let pool_sweep_interval_ns = cfg.shadow_interval.as_nanos().max(1) as u64;
    let mut last_pool_sweep_ns = CoreClock::coarse_ns();

    let max_conns = cfg.max_slab_conns.max(16);
    let mut native_slab = NativeConnSlab::new(worker_id, max_conns);
    let mut native_active_handles: Vec<ConnHandle> = Vec::with_capacity(64);
    let mut native_payload_scratch: Vec<u8> = Vec::with_capacity(CHUNK_SLOT_BYTES);
    let mut native_frame_copy_scratch: Vec<u8> = Vec::with_capacity(CHUNK_SLOT_BYTES);
    let mut params_scratch: Vec<Value> = Vec::with_capacity(8);
    let mut stream_push_scratch: Vec<StreamPushMsg> = Vec::with_capacity(32);
    let mut epoll_events = [libc::epoll_event { events: 0, u64: 0 }; 256];
    let mut plan_cache = PlanCache::new(WORKER_PLAN_CACHE_CAP);
    let mut snap_cache = WorkerSnapshotCache::new(&read_snapshot);
    let mut rate_limiter = AuthRateLimiter::new();
    let mut tls_limiter = TlsHandshakeLimiter::new();
    let mut last_hint_topo_epoch = topology_watch.current().epoch.0;
    let mut last_hint_id_epoch = identity.epoch();

    let reply_fd = reply_efd.as_raw_fd();
    let listen_fd = listener.as_raw_fd();

    if let Some(mut ring) = WorkerIoUring::try_new(max_conns, reply_fd, listen_fd) {
        let mut cqes = [(0u64, 0i32, 0u32); 256];
        let mut ready_to_destroy: Vec<ConnHandle> = Vec::with_capacity(16);

        loop {
            if shutdown.load(Ordering::Acquire) {
                break;
            }

            let has_pending_work =
                !reply_ring.is_empty() || stream_hub.has_pending_for_worker(worker_id);
            let want = usize::from(!has_pending_work);
            match ring.submit_and_wait(want, POLL_TIMEOUT_MS) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            if let Some(flag) = sighup_flag
                && flag.swap(false, Ordering::AcqRel)
                && logistics_tx.dispatch(LogisticsTask::ReloadTlsFromFiles)
            {
                logistics_wake.signal();
            }
            let now_coarse_ns = CoreClock::coarse_ns();
            if now_coarse_ns.saturating_sub(last_pool_sweep_ns) >= pool_sweep_interval_ns {
                last_pool_sweep_ns = now_coarse_ns;
                if logistics_tx.dispatch(LogisticsTask::PrewarmPoolLane {
                    lane_id: worker_id as u16,
                }) {
                    logistics_wake.signal();
                }
            }

            let cqe_count = ring.drain_cqes(&mut cqes);
            ready_to_destroy.clear();
            snap_cache.sync(&read_snapshot);
            let mut ctx = WorkerCtx {
                worker_id,
                cfg: &cfg,
                bound_addr,
                hardware,
                topology_watch: &topology_watch,
                wal_preconverted_slots: &wal_preconverted_slots,
                pitr_archived_segments: &pitr_archived_segments,
                pitr_archive_gaps: &pitr_archive_gaps,
                backup_profiles_redacted: &backup_profiles_redacted,
                read_snapshot: &read_snapshot,
                snap_cache: &mut snap_cache,
                raft_view: &raft_view,
                identity: &identity,
                rate_limiter: &mut rate_limiter,
                tls_limiter: &mut tls_limiter,
                forward_pool: &forward_pool,
                metrics: &metrics,
                observability: &observability,
                stream_hub: &stream_hub,
                log_tx: &log_tx,
                to_writer: &to_writer,
                epoll: None,
                plan_cache: &mut plan_cache,
                params_scratch: &mut params_scratch,
                pushed_to_writer: false,
            };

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
                        let Some(conn) = native_slab.get_mut(handle) else {
                            continue;
                        };
                        conn.set_uring_recv_armed(false);
                        if conn.is_closing() {
                            if !conn.uring_any_inflight() {
                                ready_to_destroy.push(handle);
                            }
                            continue;
                        }
                        if res > 0 {
                            conn.commit_uring_recv(res as usize);
                            let mut close_now = false;
                            if !conn.is_awaiting_writer() {
                                let frame_slot =
                                    worker_arena.slot_mut(0).expect("native frame slot 0");
                                if process_native_frames(
                                    handle,
                                    conn,
                                    frame_slot,
                                    &mut native_payload_scratch,
                                    &mut native_frame_copy_scratch,
                                    &mut ctx,
                                ) {
                                    conn.set_closing(true);
                                    close_now = true;
                                }
                            }
                            if close_now || conn.is_closing() {
                                begin_close_uring(
                                    handle,
                                    &mut native_slab,
                                    &mut ring,
                                    &mut ready_to_destroy,
                                );
                            } else {
                                arm_conn_uring(handle, &mut native_slab, &mut ring);
                            }
                        } else if res == -libc::EAGAIN || res == -libc::EINTR {
                            arm_conn_uring(handle, &mut native_slab, &mut ring);
                        } else {
                            if res == 0 && !conn.unread().is_empty() && !conn.is_awaiting_writer() {
                                let frame_slot =
                                    worker_arena.slot_mut(0).expect("native frame slot 0");
                                let _ = process_native_frames(
                                    handle,
                                    conn,
                                    frame_slot,
                                    &mut native_payload_scratch,
                                    &mut native_frame_copy_scratch,
                                    &mut ctx,
                                );
                            }
                            conn.set_closing(true);
                            begin_close_uring(
                                handle,
                                &mut native_slab,
                                &mut ring,
                                &mut ready_to_destroy,
                            );
                        }
                    }
                    URING_OP_SEND => {
                        let Some(conn) = native_slab.get_mut(handle) else {
                            continue;
                        };
                        conn.set_uring_send_armed(false);
                        if res > 0 {
                            conn.commit_uring_send(res as usize);
                            if let Some((ptr, len)) = conn.pending_uring_send_slice() {
                                conn.set_uring_send_armed(true);
                                ring.submit_send_fixed(handle, ptr, len);
                            } else if conn.is_closing() && !conn.is_awaiting_writer() {
                                begin_close_uring(
                                    handle,
                                    &mut native_slab,
                                    &mut ring,
                                    &mut ready_to_destroy,
                                );
                            }
                        } else if res == -libc::EAGAIN || res == -libc::EINTR {
                            if let Some((ptr, len)) = conn.pending_uring_send_slice() {
                                conn.set_uring_send_armed(true);
                                ring.submit_send_fixed(handle, ptr, len);
                            }
                        } else {
                            conn.clear_pending_writes();
                            conn.set_closing(true);
                            begin_close_uring(
                                handle,
                                &mut native_slab,
                                &mut ring,
                                &mut ready_to_destroy,
                            );
                        }
                    }
                    URING_OP_POLL => {
                        let Some(conn) = native_slab.get_mut(handle) else {
                            continue;
                        };
                        conn.set_uring_poll_armed(false);
                        if conn.is_closing() {
                            if !conn.uring_any_inflight() {
                                ready_to_destroy.push(handle);
                            }
                            continue;
                        }
                        let revents = if res < 0 {
                            libc::EPOLLERR as u32
                        } else {
                            res as u32
                        };
                        let close_now = drive_native_connection(
                            handle,
                            revents,
                            &mut native_slab,
                            &mut worker_arena,
                            &mut native_payload_scratch,
                            &mut native_frame_copy_scratch,
                            &mut ctx,
                        );
                        if close_now {
                            begin_close_uring(
                                handle,
                                &mut native_slab,
                                &mut ring,
                                &mut ready_to_destroy,
                            );
                        } else {
                            if let Some(conn) = native_slab.get_mut(handle)
                                && !conn.is_uring_mode()
                                && conn.can_use_uring_rw()
                                && ring.register_conn_fd(handle.index, conn.io.as_raw_fd())
                            {
                                conn.set_uring_mode(true);
                            }
                            arm_conn_uring(handle, &mut native_slab, &mut ring);
                        }
                    }
                    _ => {}
                }
            }

            if reply_ready || !reply_ring.is_empty() || stream_hub.has_pending_for_worker(worker_id)
            {
                reply_efd.drain();
                while let Some(reply) = reply_ring.try_pop() {
                    let h = reply.handle;
                    let frame_slot = worker_arena.slot_mut(0).expect("native frame slot 0");
                    if handle_native_writer_reply(
                        reply,
                        &mut native_slab,
                        frame_slot,
                        &mut native_payload_scratch,
                        &mut native_frame_copy_scratch,
                        &mut ctx,
                    ) {
                        begin_close_uring(h, &mut native_slab, &mut ring, &mut ready_to_destroy);
                    } else {
                        arm_conn_uring(h, &mut native_slab, &mut ring);
                    }
                }
                stream_push_scratch.clear();
                stream_hub.drain_worker_pushes(worker_id, &mut stream_push_scratch);
                let push_len = stream_push_scratch.len();
                for idx in 0..push_len {
                    if idx + 1 < push_len {
                        native_slab.prefetch_conn_l1(stream_push_scratch[idx + 1].handle);
                    }
                    let push = std::mem::replace(
                        &mut stream_push_scratch[idx],
                        StreamPushMsg {
                            handle: ConnHandle {
                                index: 0,
                                generation: 0,
                            },
                            stream_id: 0,
                            ns_id: 0,
                            bucket_id: 0,
                            tx_id: 0,
                            op: zenon_transport::NativeOp::Ping,
                            flags: 0,
                            payload: Vec::new(),
                        },
                    );
                    let h = push.handle;
                    let frame_slot = worker_arena.slot_mut(0).expect("native push slot 0");
                    if deliver_stream_push(push, &mut native_slab, None, frame_slot) {
                        begin_close_uring(h, &mut native_slab, &mut ring, &mut ready_to_destroy);
                    } else {
                        arm_conn_uring(h, &mut native_slab, &mut ring);
                    }
                }
                stream_push_scratch.clear();
            }

            if listen_ready {
                let accepted = accept_pending_native(
                    &listener,
                    &mut native_slab,
                    &mut native_active_handles,
                    &mut ctx,
                );
                for h in accepted {
                    if let Some(conn) = native_slab.get_mut(h)
                        && conn.can_use_uring_rw()
                        && ring.register_conn_fd(h.index, conn.io.as_raw_fd())
                    {
                        conn.set_uring_mode(true);
                    }
                    arm_conn_uring(h, &mut native_slab, &mut ring);
                }
                metrics
                    .active_connections
                    .store(native_slab.active_count(), Ordering::Relaxed);
            }

            if !native_active_handles.is_empty() {
                let cur_topo_epoch = topology_watch.current().epoch.0;
                let cur_id_epoch = identity.epoch();
                if cur_topo_epoch != last_hint_topo_epoch || cur_id_epoch != last_hint_id_epoch {
                    last_hint_topo_epoch = cur_topo_epoch;
                    last_hint_id_epoch = cur_id_epoch;
                    let frame_slot = worker_arena.slot_mut(0).expect("native hint slot 0");
                    let hint_closed = push_topology_hints_all(
                        &mut native_slab,
                        &native_active_handles,
                        frame_slot,
                        &mut native_payload_scratch,
                        &ctx,
                    );
                    for h in hint_closed {
                        begin_close_uring(h, &mut native_slab, &mut ring, &mut ready_to_destroy);
                    }
                    for &h in &native_active_handles {
                        arm_conn_uring(h, &mut native_slab, &mut ring);
                    }
                }
            }

            if ctx.pushed_to_writer {
                writer_wake.notify();
            }

            if !ready_to_destroy.is_empty() {
                let mut sent_abort = false;
                for &h in &ready_to_destroy {
                    if let Some(conn) = native_slab.get(h) {
                        if conn.uring_any_inflight() {
                            continue;
                        }
                        if conn.is_uring_mode() {
                            ring.unregister_conn_fd(h.index);
                        }
                    }
                    if close_native_connection(
                        worker_id,
                        h,
                        &mut native_slab,
                        None,
                        &to_writer,
                        &stream_hub,
                    ) {
                        sent_abort = true;
                    }
                    if let Some(pos) = native_active_handles.iter().position(|&x| x == h) {
                        native_active_handles.swap_remove(pos);
                    }
                }
                if sent_abort {
                    writer_wake.notify();
                }
                metrics
                    .active_connections
                    .store(native_slab.active_count(), Ordering::Relaxed);
            }
        }

        // SAFETY: drop io_uring fd before freeing native_slab buffers so kernel cancels all in-flight I/O first.
        ring.submit_now();
        drop(ring);

        let mut sent_abort = false;
        for h in native_active_handles {
            if close_native_connection(
                worker_id,
                h,
                &mut native_slab,
                None,
                &to_writer,
                &stream_hub,
            ) {
                sent_abort = true;
            }
        }
        if sent_abort {
            writer_wake.notify();
        }
        metrics.active_connections.store(0, Ordering::Relaxed);
        let _ = logistics_tx.dispatch(LogisticsTask::Shutdown);
        logistics_wake.signal();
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

    let mut native_to_close: Vec<ConnHandle> = Vec::with_capacity(16);

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }

        let has_pending_work =
            !reply_ring.is_empty() || stream_hub.has_pending_for_worker(worker_id);
        let timeout_ms = if has_pending_work { 0 } else { POLL_TIMEOUT_MS };
        let ready = match worker_epoll.wait(&mut epoll_events, timeout_ms) {
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        if let Some(flag) = sighup_flag
            && flag.swap(false, Ordering::AcqRel)
            && logistics_tx.dispatch(LogisticsTask::ReloadTlsFromFiles)
        {
            logistics_wake.signal();
        }
        let now_coarse_ns = CoreClock::coarse_ns();
        if now_coarse_ns.saturating_sub(last_pool_sweep_ns) >= pool_sweep_interval_ns {
            last_pool_sweep_ns = now_coarse_ns;
            if logistics_tx.dispatch(LogisticsTask::PrewarmPoolLane {
                lane_id: worker_id as u16,
            }) {
                logistics_wake.signal();
            }
        }

        native_to_close.clear();
        snap_cache.sync(&read_snapshot);
        let mut ctx = WorkerCtx {
            worker_id,
            cfg: &cfg,
            bound_addr,
            hardware,
            topology_watch: &topology_watch,
            wal_preconverted_slots: &wal_preconverted_slots,
            pitr_archived_segments: &pitr_archived_segments,
            pitr_archive_gaps: &pitr_archive_gaps,
            backup_profiles_redacted: &backup_profiles_redacted,
            read_snapshot: &read_snapshot,
            snap_cache: &mut snap_cache,
            raft_view: &raft_view,
            identity: &identity,
            rate_limiter: &mut rate_limiter,
            tls_limiter: &mut tls_limiter,
            forward_pool: &forward_pool,
            metrics: &metrics,
            observability: &observability,
            stream_hub: &stream_hub,
            log_tx: &log_tx,
            to_writer: &to_writer,
            epoll: Some(&worker_epoll),
            plan_cache: &mut plan_cache,
            params_scratch: &mut params_scratch,
            pushed_to_writer: false,
        };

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
                        &mut native_slab,
                        &mut worker_arena,
                        &mut native_payload_scratch,
                        &mut native_frame_copy_scratch,
                        &mut ctx,
                    );
                    if close_now {
                        native_to_close.push(handle);
                    }
                }
            }
        }

        if reply_ready || !reply_ring.is_empty() || stream_hub.has_pending_for_worker(worker_id) {
            reply_efd.drain();
            while let Some(reply) = reply_ring.try_pop() {
                let h = reply.handle;
                let frame_slot = worker_arena.slot_mut(0).expect("native frame slot 0");
                if handle_native_writer_reply(
                    reply,
                    &mut native_slab,
                    frame_slot,
                    &mut native_payload_scratch,
                    &mut native_frame_copy_scratch,
                    &mut ctx,
                ) {
                    native_to_close.push(h);
                }
            }
            stream_push_scratch.clear();
            stream_hub.drain_worker_pushes(worker_id, &mut stream_push_scratch);
            let push_len = stream_push_scratch.len();
            for idx in 0..push_len {
                if idx + 1 < push_len {
                    native_slab.prefetch_conn_l1(stream_push_scratch[idx + 1].handle);
                }
                let push = std::mem::replace(
                    &mut stream_push_scratch[idx],
                    StreamPushMsg {
                        handle: ConnHandle {
                            index: 0,
                            generation: 0,
                        },
                        stream_id: 0,
                        ns_id: 0,
                        bucket_id: 0,
                        tx_id: 0,
                        op: zenon_transport::NativeOp::Ping,
                        flags: 0,
                        payload: Vec::new(),
                    },
                );
                let h = push.handle;
                let frame_slot = worker_arena.slot_mut(0).expect("native push slot 0");
                if deliver_stream_push(push, &mut native_slab, Some(&worker_epoll), frame_slot) {
                    native_to_close.push(h);
                }
            }
            stream_push_scratch.clear();
        }

        if listen_ready {
            let _ = accept_pending_native(
                &listener,
                &mut native_slab,
                &mut native_active_handles,
                &mut ctx,
            );
            metrics
                .active_connections
                .store(native_slab.active_count(), Ordering::Relaxed);
        }

        if !native_active_handles.is_empty() {
            let cur_topo_epoch = topology_watch.current().epoch.0;
            let cur_id_epoch = identity.epoch();
            if cur_topo_epoch != last_hint_topo_epoch || cur_id_epoch != last_hint_id_epoch {
                last_hint_topo_epoch = cur_topo_epoch;
                last_hint_id_epoch = cur_id_epoch;
                let frame_slot = worker_arena.slot_mut(0).expect("native hint slot 0");
                let hint_closed = push_topology_hints_all(
                    &mut native_slab,
                    &native_active_handles,
                    frame_slot,
                    &mut native_payload_scratch,
                    &ctx,
                );
                native_to_close.extend(hint_closed);
            }
        }

        if ctx.pushed_to_writer {
            writer_wake.notify();
        }

        if !native_to_close.is_empty() {
            let mut sent_abort = false;
            for &h in &native_to_close {
                if close_native_connection(
                    worker_id,
                    h,
                    &mut native_slab,
                    Some(&worker_epoll),
                    &to_writer,
                    &stream_hub,
                ) {
                    sent_abort = true;
                }
                if let Some(pos) = native_active_handles.iter().position(|&x| x == h) {
                    native_active_handles.swap_remove(pos);
                }
            }
            if sent_abort {
                writer_wake.notify();
            }
            metrics
                .active_connections
                .store(native_slab.active_count(), Ordering::Relaxed);
        }
    }

    let mut sent_abort = false;
    for h in native_active_handles {
        if close_native_connection(
            worker_id,
            h,
            &mut native_slab,
            Some(&worker_epoll),
            &to_writer,
            &stream_hub,
        ) {
            sent_abort = true;
        }
    }
    if sent_abort {
        writer_wake.notify();
    }
    metrics.active_connections.store(0, Ordering::Relaxed);
    let _ = logistics_tx.dispatch(LogisticsTask::Shutdown);
    logistics_wake.signal();
}

fn arm_conn_uring(handle: ConnHandle, native_slab: &mut NativeConnSlab, ring: &mut WorkerIoUring) {
    let Some(conn) = native_slab.get_mut(handle) else {
        return;
    };
    if conn.is_uring_mode() {
        if !conn.uring_send_armed()
            && let Some((ptr, len)) = conn.pending_uring_send_slice()
        {
            conn.set_uring_send_armed(true);
            ring.submit_send_fixed(handle, ptr, len);
        }
        if !conn.is_closing() && !conn.uring_recv_armed() {
            let (ptr, len) = conn.prepare_uring_recv_buf();
            conn.set_uring_recv_armed(true);
            ring.submit_recv_fixed(handle, ptr, len);
        }
        return;
    }
    if !conn.is_closing() && !conn.uring_poll_armed() {
        let mask = (libc::POLLIN
            | libc::POLLRDHUP
            | if conn.has_pending_write() {
                libc::POLLOUT
            } else {
                0
            }) as u32;
        conn.set_uring_poll_armed(true);
        ring.submit_poll_fd(handle, conn.io.as_raw_fd(), mask);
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
    conn.set_closing(true);
    if conn.is_uring_mode()
        && !conn.uring_send_armed()
        && !conn.is_awaiting_writer()
        && let Some((ptr, len)) = conn.pending_uring_send_slice()
    {
        conn.set_uring_send_armed(true);
        ring.submit_send_fixed(handle, ptr, len);
    }
    if conn.uring_any_inflight() {
        if conn.uring_recv_armed() {
            ring.cancel_user_data(encode_uring_tag(URING_OP_RECV, handle));
        }
        if conn.uring_poll_armed() {
            ring.cancel_user_data(encode_uring_tag(URING_OP_POLL, handle));
        }
        return;
    }
    ready_to_destroy.push(handle);
}

pub(crate) fn push_to_writer_ring(ring: &SpscRing<WriteReq>, mut req: WriteReq) {
    loop {
        match ring.try_push(req) {
            Ok(()) => return,
            Err(returned) => {
                req = returned;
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
