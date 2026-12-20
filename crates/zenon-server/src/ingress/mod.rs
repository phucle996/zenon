pub(crate) mod l4;
pub(crate) mod pgwire;

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use arc_swap::ArcSwap;
use hashbrown::HashMap;
use zenon_backup::RedactedBackupProfile;
use zenon_core::{
    BootstrapHardwareProfile, CoreClock, CoreId, FrontlineLaneHandle, LogisticsTask, Result,
    SpscRing, ZenonError, configure_frontline_thread,
};
use zenon_identity::{AuthRateLimiter, IdentityEngine, UserId};
use zenon_planner::{OutputCol, PlanCache};
use zenon_pool::{ZenonPoolManager, set_current_thread_lane};
use zenon_tls::{TlsHandshakeLimiter, TlsSessionMeta};
use zenon_topology::{TopologyMode, TopologyWatch};
use zenon_transport::SockListener;
use zenon_wire::{ConnHandle, ConnSlab, PrebakedRowDesc};
use zenon_worker::{CHUNK_SLOT_BYTES, IsolatedWorkerArena};

use crate::config::ServerConfig;
use crate::engine::wal_writer::{ReplyMeta, WriteReply, WriteReq, WriterWake};
use crate::engine::{ReadGate, ReadSnapshot, WorkerReadMetrics};
use crate::server::{
    EventFd, POLL_TIMEOUT_MS, READ_BUF_CAP, SharedAdmission, WORKER_PLAN_CACHE_CAP, WRITE_BUF_CAP,
};
use crate::topology_runtime::{LocalRaftView, PgForwardConn};

use l4::{L4ConnSlab, accept_pending_l4, drive_l4_connection, handle_l4_writer_reply};
use pgwire::{accept_pending, close_connection, drive_connection, handle_writer_reply};

#[derive(Default)]
pub(crate) struct ConnAux {
    pub(crate) tls: Option<rustls::ServerConnection>,
    pub(crate) tls_meta: TlsSessionMeta,
    pub(crate) tls_handshake_done: bool,
    pub(crate) tls_cert_user: Option<String>,
    pub(crate) pending_user: Option<(UserId, String)>,
    pub(crate) requested_ns: Option<String>,
    pub(crate) stmt_output_cols: HashMap<String, Vec<OutputCol>>,
    pub(crate) session_vars: HashMap<String, String>,
    pub(crate) pending_simple: VecDeque<String>,
    pub(crate) in_simple_query: bool,
    pub(crate) awaiting_writer: bool,
    pub(crate) extended_skip_until_sync: bool,
    pub(crate) closing: bool,
}

pub(crate) struct WorkerCtx<'a> {
    pub(crate) worker_id: usize,
    pub(crate) cfg: &'a ServerConfig,
    pub(crate) hardware: &'static BootstrapHardwareProfile,
    pub(crate) topology_watch: &'a TopologyWatch,
    pub(crate) wal_preconverted_slots: &'a AtomicU64,
    pub(crate) pitr_archived_segments: &'a AtomicU64,
    pub(crate) pitr_archive_gaps: &'a AtomicU64,
    pub(crate) backup_profiles_redacted: &'a ArcSwap<Vec<RedactedBackupProfile>>,
    pub(crate) admission: &'a SharedAdmission,
    pub(crate) read_snapshot: &'a ArcSwap<ReadSnapshot>,
    pub(crate) raft_view: &'a LocalRaftView,
    pub(crate) identity: &'a IdentityEngine,
    pub(crate) rate_limiter: &'a Mutex<AuthRateLimiter>,
    pub(crate) tls_limiter: &'a Mutex<TlsHandshakeLimiter>,
    pub(crate) forward_pool: &'a ZenonPoolManager<PgForwardConn>,
    pub(crate) metrics: &'a WorkerReadMetrics,
    pub(crate) to_writer: &'a SpscRing<WriteReq>,
    pub(crate) plan_cache: &'a mut PlanCache,
    pub(crate) row_desc_cache: &'a mut HashMap<u64, PrebakedRowDesc>,
    pub(crate) pushed_to_writer: bool,
}

impl<'a> WorkerCtx<'a> {
    #[inline(always)]
    pub(crate) fn read_gate(&self) -> ReadGate<'a> {
        if self.cfg.topology_mode == TopologyMode::Standalone {
            ReadGate::Standalone
        } else {
            ReadGate::Cluster {
                view: self.raft_view,
                max_staleness_ns: self.cfg.max_staleness_ms.saturating_mul(1_000_000),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_frontline_worker(
    worker_id: usize,
    core: CoreId,
    listener: SockListener,
    l4_listener: Option<SockListener>,
    mut worker_arena: IsolatedWorkerArena,
    cfg: ServerConfig,
    hardware: &'static BootstrapHardwareProfile,
    topology_watch: TopologyWatch,
    wal_preconverted_slots: Arc<AtomicU64>,
    pitr_archived_segments: Arc<AtomicU64>,
    pitr_archive_gaps: Arc<AtomicU64>,
    backup_profiles_redacted: Arc<ArcSwap<Vec<RedactedBackupProfile>>>,
    shutdown: Arc<AtomicBool>,
    admission: Arc<SharedAdmission>,
    read_snapshot: Arc<ArcSwap<ReadSnapshot>>,
    raft_view: Arc<LocalRaftView>,
    identity: Arc<IdentityEngine>,
    rate_limiter: Arc<Mutex<AuthRateLimiter>>,
    tls_limiter: Arc<Mutex<TlsHandshakeLimiter>>,
    forward_pool: Arc<ZenonPoolManager<PgForwardConn>>,
    to_writer: Arc<SpscRing<WriteReq>>,
    reply_ring: Arc<SpscRing<WriteReply>>,
    reply_efd: Arc<EventFd>,
    writer_wake: Arc<WriterWake>,
    metrics: Arc<WorkerReadMetrics>,
    logistics_tx: FrontlineLaneHandle,
    logistics_wake: Arc<EventFd>,
    sighup_flag: Option<&'static AtomicBool>,
) {
    let _ = configure_frontline_thread(core);
    set_current_thread_lane(worker_id);
    let pool_sweep_interval_ns = cfg.shadow_interval.as_nanos().max(1) as u64;
    let mut last_pool_sweep_ns = CoreClock::coarse_ns();

    let max_conns = cfg.max_slab_conns.max(16);
    let mut slab = ConnSlab::new(max_conns, READ_BUF_CAP, WRITE_BUF_CAP);
    let mut aux_map: HashMap<u32, ConnAux> = HashMap::new();
    let mut active_handles: Vec<ConnHandle> = Vec::with_capacity(64);
    let mut l4_slab = L4ConnSlab::new(max_conns);
    let mut l4_active_handles: Vec<ConnHandle> = Vec::with_capacity(64);
    let mut l4_session_vars: HashMap<String, String> = HashMap::new();
    let mut l4_payload_scratch: Vec<u8> = Vec::with_capacity(CHUNK_SLOT_BYTES);
    let mut poll_fds: Vec<libc::pollfd> = Vec::with_capacity(68);
    let mut plan_cache = PlanCache::new(WORKER_PLAN_CACHE_CAP);
    let mut row_desc_cache: HashMap<u64, PrebakedRowDesc> = HashMap::new();
    let mut next_pid: i32 = 1000 + (worker_id as i32) * 100_000;

    let listen_fd = listener.as_raw_fd();
    let reply_fd = reply_efd.as_raw_fd();

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }

        poll_fds.clear();
        poll_fds.push(libc::pollfd {
            fd: listen_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        poll_fds.push(libc::pollfd {
            fd: reply_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        let l4_listen_poll_idx = l4_listener.as_ref().map(|l| {
            let idx = poll_fds.len();
            poll_fds.push(libc::pollfd {
                fd: l.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            idx
        });

        let pg_poll_start = poll_fds.len();
        for &h in &active_handles {
            if let Some(slot) = slab.get(h) {
                let aux = aux_map.get(&h.index);
                let mut ev = libc::POLLIN;
                if !slot.write_buf.is_empty()
                    || aux
                        .and_then(|a| a.tls.as_ref())
                        .is_some_and(|t| t.wants_write())
                {
                    ev |= libc::POLLOUT;
                }
                poll_fds.push(libc::pollfd {
                    fd: slot.fd,
                    events: ev,
                    revents: 0,
                });
            }
        }
        let pg_poll_count = poll_fds.len() - pg_poll_start;

        let l4_poll_start = poll_fds.len();
        for &h in &l4_active_handles {
            if let Some(conn) = l4_slab.get(h) {
                let mut ev = libc::POLLIN;
                if conn.has_pending_write() {
                    ev |= libc::POLLOUT;
                }
                poll_fds.push(libc::pollfd {
                    fd: conn.io.as_raw_fd(),
                    events: ev,
                    revents: 0,
                });
            }
        }
        let l4_poll_count = poll_fds.len() - l4_poll_start;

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

        let mut to_close: Vec<ConnHandle> = Vec::new();
        let mut l4_to_close: Vec<ConnHandle> = Vec::new();
        let mut ctx = WorkerCtx {
            worker_id,
            cfg: &cfg,
            hardware,
            topology_watch: &topology_watch,
            wal_preconverted_slots: &wal_preconverted_slots,
            pitr_archived_segments: &pitr_archived_segments,
            pitr_archive_gaps: &pitr_archive_gaps,
            backup_profiles_redacted: &backup_profiles_redacted,
            admission: &admission,
            read_snapshot: &read_snapshot,
            raft_view: &raft_view,
            identity: &identity,
            rate_limiter: &rate_limiter,
            tls_limiter: &tls_limiter,
            forward_pool: &forward_pool,
            metrics: &metrics,
            to_writer: &to_writer,
            plan_cache: &mut plan_cache,
            row_desc_cache: &mut row_desc_cache,
            pushed_to_writer: false,
        };

        if (poll_fds[1].revents & libc::POLLIN) != 0 || !reply_ring.is_empty() {
            reply_efd.drain();
            while let Some(reply) = reply_ring.try_pop() {
                let h = reply.handle;
                if matches!(reply.meta, ReplyMeta::L4 { .. }) {
                    let chunk_slot = worker_arena.slot_mut(0).expect("l4 chunk slot 0");
                    if handle_l4_writer_reply(
                        reply,
                        &mut l4_slab,
                        chunk_slot,
                        &mut l4_payload_scratch,
                        &mut l4_session_vars,
                        &mut ctx,
                    ) {
                        l4_to_close.push(h);
                    }
                } else if handle_writer_reply(reply, &mut slab, &mut aux_map, &mut ctx) {
                    to_close.push(h);
                }
            }
        }

        if (poll_fds[0].revents & libc::POLLIN) != 0 {
            accept_pending(
                listen_fd,
                &mut slab,
                &mut aux_map,
                &mut active_handles,
                &mut next_pid,
            );
            metrics.active_connections.store(
                slab.active_count() + l4_slab.active_count(),
                Ordering::Relaxed,
            );
        }

        if let (Some(l4_l), Some(idx)) = (l4_listener.as_ref(), l4_listen_poll_idx)
            && (poll_fds[idx].revents & libc::POLLIN) != 0
        {
            accept_pending_l4(
                l4_l,
                &mut l4_slab,
                &mut l4_active_handles,
                &cfg,
                &tls_limiter,
                identity.epoch(),
            );
            metrics.active_connections.store(
                slab.active_count() + l4_slab.active_count(),
                Ordering::Relaxed,
            );
        }

        if pg_poll_count > 0 {
            worker_arena.reset_scratch();
            let read_scratch = worker_arena
                .alloc_scratch(READ_BUF_CAP, 64)
                .expect("worker arena scratch capacity");
            let conn_count = active_handles.len().min(pg_poll_count);
            for i in 0..conn_count {
                let handle = active_handles[i];
                let revents = poll_fds[pg_poll_start + i].revents;
                let force_close = aux_map.get(&handle.index).is_some_and(|a| {
                    a.closing
                        && !a.awaiting_writer
                        && slab.get(handle).is_some_and(|s| s.write_buf.is_empty())
                        && !a.tls.as_ref().is_some_and(|t| t.wants_write())
                });
                if force_close {
                    to_close.push(handle);
                    continue;
                }
                if revents == 0 {
                    continue;
                }
                let close_now = drive_connection(
                    handle,
                    revents,
                    &mut slab,
                    &mut aux_map,
                    &mut ctx,
                    read_scratch,
                );
                if close_now {
                    to_close.push(handle);
                }
            }
        }

        if l4_poll_count > 0 {
            let l4_count = l4_active_handles.len().min(l4_poll_count);
            for i in 0..l4_count {
                let handle = l4_active_handles[i];
                let revents = poll_fds[l4_poll_start + i].revents;
                let force_close = l4_slab
                    .get(handle)
                    .is_some_and(|c| c.closing && !c.awaiting_writer && !c.has_pending_write());
                if force_close {
                    l4_to_close.push(handle);
                    continue;
                }
                if revents == 0 {
                    continue;
                }
                let close_now = drive_l4_connection(
                    handle,
                    revents,
                    &mut l4_slab,
                    &mut worker_arena,
                    &mut l4_payload_scratch,
                    &mut l4_session_vars,
                    &mut ctx,
                );
                if close_now {
                    l4_to_close.push(handle);
                }
            }
        }

        if ctx.pushed_to_writer {
            writer_wake.notify();
        }

        if !to_close.is_empty() {
            let mut sent_abort = false;
            for h in to_close {
                if close_connection(h, &mut slab, &mut aux_map, &admission, &to_writer) {
                    sent_abort = true;
                }
                if let Some(pos) = active_handles.iter().position(|&x| x == h) {
                    active_handles.swap_remove(pos);
                }
            }
            if sent_abort {
                writer_wake.notify();
            }
            metrics.active_connections.store(
                slab.active_count() + l4_slab.active_count(),
                Ordering::Relaxed,
            );
        }

        if !l4_to_close.is_empty() {
            for h in l4_to_close {
                let _ = l4_slab.release(h);
                if let Some(pos) = l4_active_handles.iter().position(|&x| x == h) {
                    l4_active_handles.swap_remove(pos);
                }
            }
            metrics.active_connections.store(
                slab.active_count() + l4_slab.active_count(),
                Ordering::Relaxed,
            );
        }

        if row_desc_cache.len() > 1024 {
            row_desc_cache.clear();
        }
    }

    let mut sent_abort = false;
    for h in active_handles {
        if close_connection(h, &mut slab, &mut aux_map, &admission, &to_writer) {
            sent_abort = true;
        }
    }
    for h in l4_active_handles {
        let _ = l4_slab.release(h);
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

pub(crate) fn peer_ip_from_sockaddr(storage: &libc::sockaddr_storage) -> IpAddr {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            // SAFETY: ss_family == AF_INET guarantees storage holds a valid sockaddr_in.
            let sin =
                unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
            IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
        }
        libc::AF_INET6 => {
            // SAFETY: ss_family == AF_INET6 guarantees storage holds a valid sockaddr_in6.
            let sin6 = unsafe {
                &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in6)
            };
            IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr))
        }
        _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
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
