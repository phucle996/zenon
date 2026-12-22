pub(crate) mod native;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use arc_swap::ArcSwap;
use zenon_backup::RedactedBackupProfile;
use zenon_core::{
    BootstrapHardwareProfile, CoreClock, CoreId, FrontlineLaneHandle, LogisticsTask, Result,
    SpscRing, ZenonError, configure_frontline_thread,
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
use crate::runtime::stream_hub::{StreamHub, StreamPushMsg};
use crate::runtime::writer::{WriteReply, WriteReq, WriterWake};
use crate::topology_runtime::{LocalRaftView, NativeForwardConn};
use zenon_engine::{ReadGate, ReadSnapshot, WorkerReadMetrics};

use native::{
    NativeConnSlab, accept_pending_native, close_native_connection, deliver_stream_push,
    drive_native_connection, handle_native_writer_reply, push_topology_hints_all,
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
    pub(crate) read_snapshot: &'a ArcSwap<ReadSnapshot>,
    pub(crate) raft_view: &'a LocalRaftView,
    pub(crate) identity: &'a IdentityEngine,
    pub(crate) rate_limiter: &'a Mutex<AuthRateLimiter>,
    pub(crate) tls_limiter: &'a Mutex<TlsHandshakeLimiter>,
    pub(crate) forward_pool: &'a ZenonPoolManager<NativeForwardConn>,
    pub(crate) metrics: &'a WorkerReadMetrics,
    pub(crate) observability: &'a ObservabilityRuntime,
    pub(crate) stream_hub: &'a StreamHub,
    pub(crate) log_tx: &'a LogProducer,
    pub(crate) to_writer: &'a SpscRing<WriteReq>,
    pub(crate) plan_cache: &'a mut PlanCache,
    pub(crate) pushed_to_writer: bool,
}

impl WorkerCtx<'_> {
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
    pub(crate) read_snapshot: Arc<ArcSwap<ReadSnapshot>>,
    pub(crate) raft_view: Arc<LocalRaftView>,
    pub(crate) identity: Arc<IdentityEngine>,
    pub(crate) rate_limiter: Arc<Mutex<AuthRateLimiter>>,
    pub(crate) tls_limiter: Arc<Mutex<TlsHandshakeLimiter>>,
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
        rate_limiter,
        tls_limiter,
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
    let mut stream_push_scratch: Vec<StreamPushMsg> = Vec::with_capacity(32);
    let mut ready_indices: Vec<usize> = Vec::with_capacity(64);
    let mut poll_fds: Vec<libc::pollfd> = Vec::with_capacity(72);
    let mut plan_cache = PlanCache::new(WORKER_PLAN_CACHE_CAP);
    let mut last_hint_topo_epoch = topology_watch.current().epoch.0;
    let mut last_hint_id_epoch = identity.epoch();

    let reply_fd = reply_efd.as_raw_fd();
    let listen_fd = listener.as_raw_fd();

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }

        poll_fds.clear();
        poll_fds.push(libc::pollfd {
            fd: reply_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        poll_fds.push(libc::pollfd {
            fd: listen_fd,
            events: libc::POLLIN,
            revents: 0,
        });

        let native_poll_start = poll_fds.len();
        for &h in &native_active_handles {
            if let Some((fd, ev)) = native_slab.poll_entry(h) {
                poll_fds.push(libc::pollfd {
                    fd,
                    events: ev,
                    revents: 0,
                });
            }
        }
        let native_poll_count = poll_fds.len() - native_poll_start;

        // SAFETY: poll_fds is a valid contiguous array of pollfd structs.
        let ready = unsafe {
            libc::poll(
                poll_fds.as_mut_ptr(),
                poll_fds.len() as libc::nfds_t,
                POLL_TIMEOUT_MS,
            )
        };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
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

        let mut native_to_close: Vec<ConnHandle> = Vec::new();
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
            raft_view: &raft_view,
            identity: &identity,
            rate_limiter: &rate_limiter,
            tls_limiter: &tls_limiter,
            forward_pool: &forward_pool,
            metrics: &metrics,
            observability: &observability,
            stream_hub: &stream_hub,
            log_tx: &log_tx,
            to_writer: &to_writer,
            plan_cache: &mut plan_cache,
            pushed_to_writer: false,
        };

        if (poll_fds[0].revents & libc::POLLIN) != 0
            || !reply_ring.is_empty()
            || stream_hub.has_pending_for_worker(worker_id)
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
                        op: zenon_transport::NativeOp::Ping,
                        flags: 0,
                        payload: Vec::new(),
                    },
                );
                let h = push.handle;
                let frame_slot = worker_arena.slot_mut(0).expect("native push slot 0");
                if deliver_stream_push(push, &mut native_slab, frame_slot) {
                    native_to_close.push(h);
                }
            }
            stream_push_scratch.clear();
        }

        if (poll_fds[1].revents & libc::POLLIN) != 0 {
            accept_pending_native(
                &listener,
                &mut native_slab,
                &mut native_active_handles,
                &cfg,
                &tls_limiter,
                topology_watch.current().epoch.0,
                identity.epoch(),
            );
            metrics
                .active_connections
                .store(native_slab.active_count(), Ordering::Relaxed);
        }

        if native_poll_count > 0 {
            let native_count = native_active_handles.len().min(native_poll_count);
            ready_indices.clear();
            for i in 0..native_count {
                let handle = native_active_handles[i];
                if native_slab.should_force_close(handle) {
                    native_to_close.push(handle);
                    continue;
                }
                if poll_fds[native_poll_start + i].revents != 0 {
                    ready_indices.push(i);
                }
            }
            for k in 0..ready_indices.len() {
                if k + 1 < ready_indices.len() {
                    native_slab.prefetch_conn_l1(native_active_handles[ready_indices[k + 1]]);
                }
                let i = ready_indices[k];
                let handle = native_active_handles[i];
                let revents = poll_fds[native_poll_start + i].revents;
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
                    native_to_close.push(handle);
                }
            }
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
            for h in native_to_close {
                if close_native_connection(h, &mut native_slab, &to_writer, &stream_hub) {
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
        if close_native_connection(h, &mut native_slab, &to_writer, &stream_hub) {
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
                libc::MSG_NOSIGNAL,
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
