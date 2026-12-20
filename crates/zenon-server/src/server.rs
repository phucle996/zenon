use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use zenon_backup::BackupProfileRegistry;
use zenon_core::{
    BootstrapHardwareProfile, CoreClock, CoreId, DEFAULT_LOGISTICS_RING_CAP, KernelCapabilities,
    NamespaceId, Result, SpscRing, TenantId, ZenonError, build_lane_bindings, create_lane_pair,
    probe::bootstrap_probe,
};
use zenon_identity::{AuthRateLimiter, IdentityEngine};
use zenon_pool::{PoolConfig, PoolStats, ZenonPoolManager};
use zenon_storage::{CowSnapshotManifest, LocalSnapshotInfo, NamespaceQuota};
use zenon_tls::{TlsEngine, TlsHandshakeLimiter, install_sighup_flag};
use zenon_topology::{NodeId, TopologyMode, TopologySnapshot, TopologyWatch};
use zenon_transport::{SockListener, UdsListener};
use zenon_wire::{AdmissionController, AdmissionError, ConnSlot, TenantLimits};
use zenon_worker::IsolatedWorkerArena;

use crate::config::{AuthMode, ServerConfig};
use crate::control::{UdsCtlServer, run_admin_http};
use crate::engine::wal_writer::{EngineCmd, WriterWake, run_writer_core};
use crate::engine::{EngineStats, NamespaceSnapshotEntry, ReadSnapshot, WorkerReadMetrics};
use crate::ingress::run_frontline_worker;
use crate::logistics::run_logistics_lane;
use crate::topology_runtime::{
    ForwardReq, ForwardedReply, LocalRaftView, PgForwardConn, run_forwarder_thread,
};

pub(crate) const READ_BUF_CAP: usize = 8192;
pub(crate) const WRITE_BUF_CAP: usize = 16384;
pub(crate) const POLL_TIMEOUT_MS: i32 = 20;
pub(crate) const CLUSTER_POLL_TIMEOUT_MS: i32 = 1;
pub(crate) const ESTIMATED_QUERY_MEM: u64 = 4096;
pub(crate) const MAX_GROUP_COMMIT_BATCH: usize = 128;
pub(crate) const WORKER_PLAN_CACHE_CAP: usize = 512;
pub(crate) const DEFAULT_TENANT_ID: u32 = 1;
pub(crate) const MAX_UDS_CTL_CONNS: usize = 16;
pub(crate) const MAX_LOGISTICS_POLLFDS: usize = 2 + MAX_UDS_CTL_CONNS;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolStatsSnapshot {
    pub hits: u64,
    pub misses: u64,
    pub releases: u64,
    pub evictions: u64,
    pub poisoned_drops: u64,
    pub idle_conns: usize,
    pub mux_conns: usize,
    pub mux_active_streams: u32,
}

impl From<PoolStats> for PoolStatsSnapshot {
    #[inline]
    fn from(s: PoolStats) -> Self {
        Self {
            hits: s.hits,
            misses: s.misses,
            releases: s.releases,
            evictions: s.evictions,
            poisoned_drops: s.poisoned_drops,
            idle_conns: s.idle_conns,
            mux_conns: s.mux_conns,
            mux_active_streams: s.mux_active_streams,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct AdminStats {
    pub active_connections: usize,
    pub engine: EngineStats,
    pub repacked_tablets: u64,
    pub coalesced_pairs: u64,
    pub wal_reclaimed_segments: u64,
    pub undo_gc_records: u64,
    pub sealed_tablets: u64,
    pub pool_stats: PoolStatsSnapshot,
    pub worker_guard_pages: bool,
    pub pax_manifest_gen: u64,
    pub pax_checkpoint_lsn: u64,
    pub boot_recovery_ms: u64,
    pub wal_preconverted_slots: u64,
    pub pitr_archived_segments: u64,
    pub pitr_archive_gaps: u64,
}

pub(crate) struct EventFd {
    fd: OwnedFd,
}

impl EventFd {
    pub(crate) fn new() -> Result<Self> {
        // SAFETY: eventfd with EFD_NONBLOCK | EFD_CLOEXEC returns a valid owned fd or -1.
        let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw < 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: raw is a freshly created valid eventfd file descriptor.
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(raw) },
        })
    }

    #[inline(always)]
    pub(crate) fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    #[inline]
    pub(crate) fn signal(&self) {
        let val = 1u64.to_ne_bytes();
        // SAFETY: self.fd is a valid eventfd and val is an 8-byte buffer.
        let _ = unsafe {
            libc::write(
                self.fd.as_raw_fd(),
                val.as_ptr().cast::<libc::c_void>(),
                val.len(),
            )
        };
    }

    #[inline]
    pub(crate) fn drain(&self) {
        let mut buf = [0u8; 8];
        // SAFETY: self.fd is a valid non-blocking eventfd and buf is an 8-byte buffer.
        let _ = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
    }
}

pub(crate) struct SharedAdmission {
    default_limits: TenantLimits,
    default_conns: AtomicU32,
    default_inflight: AtomicU32,
    default_mem: AtomicU64,
    other: Mutex<AdmissionController>,
}

impl SharedAdmission {
    pub(crate) fn new(default_limits: TenantLimits) -> Self {
        Self {
            default_limits,
            default_conns: AtomicU32::new(0),
            default_inflight: AtomicU32::new(0),
            default_mem: AtomicU64::new(0),
            other: Mutex::new(AdmissionController::new(default_limits)),
        }
    }

    pub(crate) fn admit_connection(
        &self,
        tenant_id: TenantId,
    ) -> std::result::Result<(), AdmissionError> {
        if tenant_id.0 != DEFAULT_TENANT_ID {
            return self.other.lock().unwrap().admit_connection(tenant_id);
        }
        let limit = self.default_limits.max_connections;
        self.default_conns
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if cur >= limit { None } else { Some(cur + 1) }
            })
            .map(|_| ())
            .map_err(|active| AdmissionError::TooManyConnections {
                tenant_id,
                active,
                limit,
            })
    }

    pub(crate) fn release_connection(&self, tenant_id: TenantId) {
        if tenant_id.0 != DEFAULT_TENANT_ID {
            self.other.lock().unwrap().release_connection(tenant_id);
            return;
        }
        let _ = self
            .default_conns
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(1))
            });
    }

    pub(crate) fn admit_query(
        &self,
        tenant_id: TenantId,
        estimated_mem_bytes: u64,
    ) -> std::result::Result<(), AdmissionError> {
        if tenant_id.0 != DEFAULT_TENANT_ID {
            return self
                .other
                .lock()
                .unwrap()
                .admit_query(tenant_id, estimated_mem_bytes);
        }
        let max_q = self.default_limits.max_inflight_queries;
        self.default_inflight
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if cur >= max_q { None } else { Some(cur + 1) }
            })
            .map_err(|active| AdmissionError::TooManyInflightQueries {
                tenant_id,
                active,
                limit: max_q,
            })?;

        let max_mem = self.default_limits.max_memory_bytes;
        if let Err(used) =
            self.default_mem
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    let next = cur.saturating_add(estimated_mem_bytes);
                    if next > max_mem { None } else { Some(next) }
                })
        {
            let _ =
                self.default_inflight
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        Some(cur.saturating_sub(1))
                    });
            return Err(AdmissionError::MemoryLimitExceeded {
                tenant_id,
                used,
                requested: estimated_mem_bytes,
                limit: max_mem,
            });
        }
        Ok(())
    }

    pub(crate) fn release_query(&self, tenant_id: TenantId, reserved_mem_bytes: u64) {
        if tenant_id.0 != DEFAULT_TENANT_ID {
            self.other
                .lock()
                .unwrap()
                .release_query(tenant_id, reserved_mem_bytes);
            return;
        }
        let _ = self
            .default_inflight
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(1))
            });
        let _ = self
            .default_mem
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(reserved_mem_bytes))
            });
    }

    pub(crate) fn release_conn_slot(&self, slot: &mut ConnSlot) {
        let tid = slot.tenant_id;
        if slot.inflight_query {
            self.release_query(tid, slot.reserved_mem_bytes);
            slot.inflight_query = false;
            slot.reserved_mem_bytes = 0;
        } else if slot.reserved_mem_bytes > 0 {
            if tid.0 == DEFAULT_TENANT_ID {
                let bytes = slot.reserved_mem_bytes;
                let _ = self
                    .default_mem
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                        Some(cur.saturating_sub(bytes))
                    });
            } else {
                self.other
                    .lock()
                    .unwrap()
                    .release_memory(tid, slot.reserved_mem_bytes);
            }
            slot.reserved_mem_bytes = 0;
        }
        if slot.admitted {
            self.release_connection(tid);
            slot.admitted = false;
        }
    }
}

pub struct ZenonServer {
    listen_addr: SocketAddr,
    l4_listen_addr: Option<SocketAddr>,
    peer_listen_addr: Option<SocketAddr>,
    uds_socket_path: Option<PathBuf>,
    admin_addr: Option<SocketAddr>,
    l4_tls: Option<Arc<TlsEngine>>,
    peer_tls: Option<Arc<TlsEngine>>,
    pg_tls: Option<Arc<TlsEngine>>,
    hardware: &'static BootstrapHardwareProfile,
    topology_watch: TopologyWatch,
    shutdown_flag: Arc<AtomicBool>,
    joined: bool,
    cmd_tx: mpsc::Sender<EngineCmd>,
    writer_wake: Arc<WriterWake>,
    worker_reply_efds: Vec<Arc<EventFd>>,
    logistics_wakes: Vec<Arc<EventFd>>,
    worker_handles: Vec<JoinHandle<()>>,
    logistics_handles: Vec<JoinHandle<()>>,
    writer_handle: Option<JoinHandle<()>>,
    forwarder_handle: Option<JoinHandle<()>>,
    admin_handle: Option<JoinHandle<()>>,
}

impl ZenonServer {
    pub fn start(cfg: ServerConfig) -> Result<Self> {
        let hardware = bootstrap_probe()?;
        let worker_count = cfg.cores.max(1);

        let first_listener = SockListener::bind_reuseport(cfg.listen_addr, 1024)?;
        let listen_addr = first_listener.local_addr();
        let mut listeners = Vec::with_capacity(worker_count);
        listeners.push(first_listener);
        for _ in 1..worker_count {
            listeners.push(SockListener::bind_reuseport(listen_addr, 1024)?);
        }

        let (mut l4_listeners, l4_listen_addr) = match cfg.l4_listen_addr {
            Some(req_l4) => {
                let first_l4 = SockListener::bind_reuseport(req_l4, 1024)?;
                let bound_l4 = first_l4.local_addr();
                let mut vec = Vec::with_capacity(worker_count);
                vec.push(Some(first_l4));
                for _ in 1..worker_count {
                    vec.push(Some(SockListener::bind_reuseport(bound_l4, 1024)?));
                }
                (vec, Some(bound_l4))
            }
            None => {
                let mut vec = Vec::with_capacity(worker_count);
                for _ in 0..worker_count {
                    vec.push(None);
                }
                (vec, None)
            }
        };

        let (admin_listener, admin_addr) = match cfg.admin_addr {
            Some(addr) => {
                let l = TcpListener::bind(addr)?;
                l.set_nonblocking(true)?;
                let bound = l.local_addr()?;
                (Some(l), Some(bound))
            }
            None => (None, None),
        };

        let (mut uds_listener_opt, uds_socket_path) = match cfg.uds_socket.as_ref() {
            Some(path) => {
                let l = UdsListener::bind(path)?;
                let bound = l.path().to_path_buf();
                (Some(l), Some(bound))
            }
            None => (None, None),
        };

        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let (cmd_tx, cmd_rx) = mpsc::channel::<EngineCmd>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<Option<SocketAddr>>>(1);

        let avail_cpus = thread::available_parallelism().map_or(1, |n| n.get());
        let lane_bindings = build_lane_bindings(worker_count, &hardware.cpu);
        let writer_core = CoreId((worker_count % avail_cpus) as u16);

        let ring_cap = (cfg.max_slab_conns.max(16) * 2)
            .max(256)
            .next_power_of_two();
        let mut to_writer_rings = Vec::with_capacity(worker_count);
        let mut reply_rings = Vec::with_capacity(worker_count);
        let mut worker_reply_efds = Vec::with_capacity(worker_count);
        let mut worker_metrics = Vec::with_capacity(worker_count);
        let mut worker_arenas = Vec::with_capacity(worker_count);
        let mut frontline_logistics_txs = Vec::with_capacity(worker_count);
        let mut logistics_inboxes = Vec::with_capacity(worker_count);
        let mut logistics_wakes = Vec::with_capacity(worker_count);
        for binding in &lane_bindings {
            let arena = IsolatedWorkerArena::with_defaults()?;
            if !arena.has_guard_pages()
                || arena.front_guard_ptr() >= arena.base_ptr()
                || arena.base_ptr() >= arena.rear_guard_ptr()
            {
                return Err(ZenonError::Io(std::io::Error::other(
                    "worker arena MMU guard pages inactive",
                )));
            }
            let metrics = Arc::new(WorkerReadMetrics::default());
            metrics.guard_pages_active.store(true, Ordering::Release);
            to_writer_rings.push(Arc::new(SpscRing::with_capacity(ring_cap)));
            reply_rings.push(Arc::new(SpscRing::with_capacity(ring_cap)));
            worker_reply_efds.push(Arc::new(EventFd::new()?));
            worker_metrics.push(metrics);
            worker_arenas.push(arena);
            let (fl_tx, lg_rx) = create_lane_pair(*binding, DEFAULT_LOGISTICS_RING_CAP);
            frontline_logistics_txs.push(fl_tx);
            logistics_inboxes.push(lg_rx);
            logistics_wakes.push(Arc::new(EventFd::new()?));
        }
        let (writer_logistics_tx, writer_logistics_inbox) =
            create_lane_pair(lane_bindings[0], DEFAULT_LOGISTICS_RING_CAP);
        let wal_preconverted_slots = Arc::new(AtomicU64::new(0));
        let pitr_archived_segments = Arc::new(AtomicU64::new(0));
        let pitr_archive_gaps = Arc::new(AtomicU64::new(0));
        let backup_reg = BackupProfileRegistry::open(&cfg.data_dir)?;
        let backup_profiles_redacted = Arc::new(ArcSwap::from_pointee(backup_reg.list_redacted()));
        let backup_profiles = Arc::new(Mutex::new(backup_reg));

        let writer_wake = Arc::new(WriterWake::new()?);
        let read_snapshot = Arc::new(ArcSwap::from_pointee(ReadSnapshot::empty()));
        let admission = Arc::new(SharedAdmission::new(cfg.tenant_limits));
        let forward_pool = Arc::new(ZenonPoolManager::<PgForwardConn>::new(
            worker_count.max(1),
            PoolConfig::default(),
        ));
        let identity = match &cfg.auth {
            AuthMode::Identity { root_password } => {
                std::fs::create_dir_all(&cfg.data_dir)?;
                Arc::new(IdentityEngine::new_with_root(
                    root_password,
                    Some(cfg.data_dir.join("identity.bin")),
                )?)
            }
            AuthMode::Trust | AuthMode::Cleartext { .. } | AuthMode::ScramSha256 { .. } => {
                Arc::new(IdentityEngine::new_with_root("zenon", None)?)
            }
        };
        let rate_limiter = Arc::new(Mutex::new(AuthRateLimiter::new()));
        let tls_limiter = Arc::new(Mutex::new(TlsHandshakeLimiter::new()));
        let l4_tls_ref = cfg.l4_tls.clone();
        let peer_tls_ref = cfg.peer_tls.clone();
        let pg_tls_ref = cfg.pg_tls.clone();
        let mut shadow_tls_engines: Vec<Arc<TlsEngine>> = Vec::with_capacity(3);
        for eng in [
            l4_tls_ref.as_ref(),
            peer_tls_ref.as_ref(),
            pg_tls_ref.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if !shadow_tls_engines.iter().any(|e| Arc::ptr_eq(e, eng)) {
                shadow_tls_engines.push(Arc::clone(eng));
            }
        }
        let sighup_flag = if !shadow_tls_engines.is_empty() {
            install_sighup_flag().ok()
        } else {
            None
        };

        let init_peer_str = cfg
            .peer_listen_addr
            .map(|a| a.to_string())
            .unwrap_or_default();
        let topology_watch = TopologyWatch::new(TopologySnapshot::standalone(
            cfg.node_id,
            listen_addr.to_string(),
            init_peer_str,
        ));
        let local_raft_view = if cfg.topology_mode == TopologyMode::Standalone {
            Arc::new(LocalRaftView::new_standalone(cfg.node_id))
        } else {
            let is_voter = cfg
                .peers
                .iter()
                .find(|p| p.node_id == cfg.node_id)
                .is_none_or(|p| p.role.is_voter());
            let voter_count = cfg
                .peers
                .iter()
                .filter(|p| p.role.is_voter())
                .count()
                .max(1) as u32;
            Arc::new(LocalRaftView::new_cluster(
                cfg.topology_mode,
                is_voter,
                voter_count,
                CoreClock::now_ns(),
            ))
        };

        let (forward_tx, forwarded_reply_rx, forwarder_handle) =
            if cfg.topology_mode != TopologyMode::Standalone {
                let (ftx, frx) = mpsc::channel::<ForwardReq>();
                let (rtx, rrx) = mpsc::channel::<ForwardedReply>();
                let fw_shutdown = Arc::clone(&shutdown_flag);
                let fw_watch = topology_watch.clone();
                let fw_view = Arc::clone(&local_raft_view);
                let fw_pool = Arc::clone(&forward_pool);
                let fw_auth = cfg.auth.clone();
                let fw_node = cfg.node_id;
                let fw_mode = cfg.topology_mode;
                let fw_wake = Arc::clone(&writer_wake);
                let fh = thread::Builder::new()
                    .name("zenon-forwarder".into())
                    .spawn(move || {
                        run_forwarder_thread(
                            fw_node,
                            fw_mode,
                            fw_auth,
                            fw_shutdown,
                            fw_watch,
                            fw_view,
                            fw_pool,
                            frx,
                            rtx,
                            fw_wake,
                        );
                    })?;
                (Some(ftx), Some(rrx), Some(fh))
            } else {
                (None, None, None)
            };

        let wr_cfg = cfg.clone();
        let wr_wake = Arc::clone(&writer_wake);
        let wr_snap = Arc::clone(&read_snapshot);
        let wr_watch = topology_watch.clone();
        let wr_view = Arc::clone(&local_raft_view);
        let wr_pool = Arc::clone(&forward_pool);
        let wr_identity = Arc::clone(&identity);
        let wr_in_rings = to_writer_rings.clone();
        let wr_out_rings = reply_rings.clone();
        let wr_out_efds = worker_reply_efds.clone();
        let wr_metrics = worker_metrics.clone();
        let wr_logistics_wake = Arc::clone(&logistics_wakes[0]);
        let wr_preconverted = Arc::clone(&wal_preconverted_slots);
        let wr_pitr_archived = Arc::clone(&pitr_archived_segments);
        let wr_pitr_gaps = Arc::clone(&pitr_archive_gaps);
        let wr_backup_profiles = Arc::clone(&backup_profiles);
        let wr_backup_redacted = Arc::clone(&backup_profiles_redacted);

        let writer_handle =
            thread::Builder::new()
                .name("zenon-writer".into())
                .spawn(move || {
                    run_writer_core(
                        writer_core,
                        wr_cfg,
                        listen_addr,
                        cmd_rx,
                        wr_wake,
                        wr_snap,
                        wr_watch,
                        wr_view,
                        wr_pool,
                        wr_identity,
                        forward_tx,
                        forwarded_reply_rx,
                        wr_in_rings,
                        wr_out_rings,
                        wr_out_efds,
                        wr_metrics,
                        writer_logistics_tx,
                        wr_logistics_wake,
                        wr_preconverted,
                        wr_pitr_archived,
                        wr_pitr_gaps,
                        wr_backup_profiles,
                        wr_backup_redacted,
                        ready_tx,
                    );
                })?;

        let peer_listen_addr = match ready_rx.recv() {
            Ok(Ok(bound_peer)) => bound_peer,
            Ok(Err(e)) => {
                shutdown_flag.store(true, Ordering::Release);
                writer_wake.notify_always();
                if let Some(h) = forwarder_handle {
                    let _ = h.join();
                }
                let _ = writer_handle.join();
                return Err(e);
            }
            Err(_) => {
                shutdown_flag.store(true, Ordering::Release);
                writer_wake.notify_always();
                if let Some(h) = forwarder_handle {
                    let _ = h.join();
                }
                let _ = writer_handle.join();
                return Err(ZenonError::Io(std::io::Error::other(
                    "writer core terminated during startup",
                )));
            }
        };

        let mut worker_handles = Vec::with_capacity(worker_count);
        for (worker_id, ((listener, worker_arena), logistics_tx)) in listeners
            .into_iter()
            .zip(worker_arenas)
            .zip(frontline_logistics_txs)
            .enumerate()
        {
            let l4_listener = l4_listeners[worker_id].take();
            let core = lane_bindings[worker_id].frontline_core;
            let w_cfg = cfg.clone();
            let w_shutdown = Arc::clone(&shutdown_flag);
            let w_adm = Arc::clone(&admission);
            let w_snap = Arc::clone(&read_snapshot);
            let w_view = Arc::clone(&local_raft_view);
            let w_identity = Arc::clone(&identity);
            let w_rate_limiter = Arc::clone(&rate_limiter);
            let w_tls_limiter = Arc::clone(&tls_limiter);
            let w_pool = Arc::clone(&forward_pool);
            let w_to_writer = Arc::clone(&to_writer_rings[worker_id]);
            let w_reply_ring = Arc::clone(&reply_rings[worker_id]);
            let w_reply_efd = Arc::clone(&worker_reply_efds[worker_id]);
            let w_wake = Arc::clone(&writer_wake);
            let w_metrics = Arc::clone(&worker_metrics[worker_id]);
            let w_logistics_wake = Arc::clone(&logistics_wakes[worker_id]);
            let w_sighup = if worker_id == 0 { sighup_flag } else { None };
            let w_topology_watch = topology_watch.clone();
            let w_preconverted = Arc::clone(&wal_preconverted_slots);
            let w_pitr_archived = Arc::clone(&pitr_archived_segments);
            let w_pitr_gaps = Arc::clone(&pitr_archive_gaps);
            let w_backup_redacted = Arc::clone(&backup_profiles_redacted);

            let handle = thread::Builder::new()
                .name(format!("zenon-frontline-{worker_id}"))
                .spawn(move || {
                    run_frontline_worker(
                        worker_id,
                        core,
                        listener,
                        l4_listener,
                        worker_arena,
                        w_cfg,
                        hardware,
                        w_topology_watch,
                        w_preconverted,
                        w_pitr_archived,
                        w_pitr_gaps,
                        w_backup_redacted,
                        w_shutdown,
                        w_adm,
                        w_snap,
                        w_view,
                        w_identity,
                        w_rate_limiter,
                        w_tls_limiter,
                        w_pool,
                        w_to_writer,
                        w_reply_ring,
                        w_reply_efd,
                        w_wake,
                        w_metrics,
                        logistics_tx,
                        w_logistics_wake,
                        w_sighup,
                    );
                })?;
            worker_handles.push(handle);
        }

        let seal_threshold = cfg.seal_threshold;
        let logistics_interval = cfg.shadow_interval;
        let node_id = cfg.node_id;
        let topology_mode = cfg.topology_mode;
        let mut writer_inbox_opt = Some(writer_logistics_inbox);
        let mut logistics_handles = Vec::with_capacity(worker_count);
        for (lane_id, inbox) in logistics_inboxes.into_iter().enumerate() {
            let lg_shutdown = Arc::clone(&shutdown_flag);
            let lg_cmd_tx = cmd_tx.clone();
            let lg_writer_wake = Arc::clone(&writer_wake);
            let lg_wake = Arc::clone(&logistics_wakes[lane_id]);
            let lg_pool = Arc::clone(&forward_pool);
            let lg_tls = if lane_id == 0 {
                shadow_tls_engines.clone()
            } else {
                Vec::new()
            };
            let lg_writer_inbox = if lane_id == 0 {
                writer_inbox_opt.take()
            } else {
                None
            };
            let lg_uds_ctl = if lane_id == 0 {
                uds_listener_opt.take().map(|listener| UdsCtlServer {
                    listener,
                    conns: Vec::with_capacity(MAX_UDS_CTL_CONNS),
                    req_buf: Vec::with_capacity(1024),
                    resp_scratch: Vec::with_capacity(4096),
                    node_id,
                    topology_mode,
                    cores: worker_count,
                    data_dir: cfg.data_dir.clone(),
                    hardware,
                    topology_watch: topology_watch.clone(),
                    local_raft_view: Arc::clone(&local_raft_view),
                    identity: Arc::clone(&identity),
                    read_snapshot: Arc::clone(&read_snapshot),
                    backup_profiles: Arc::clone(&backup_profiles),
                    pitr_archived_segments: Arc::clone(&pitr_archived_segments),
                    pitr_archive_gaps: Arc::clone(&pitr_archive_gaps),
                    l4_tls: l4_tls_ref.clone(),
                    peer_tls: peer_tls_ref.clone(),
                    pg_tls: pg_tls_ref.clone(),
                })
            } else {
                None
            };
            let lg_preconverted = Arc::clone(&wal_preconverted_slots);
            let lg_pitr_archived = Arc::clone(&pitr_archived_segments);
            let lg_pitr_gaps = Arc::clone(&pitr_archive_gaps);
            let lg_backup_profiles = Arc::clone(&backup_profiles);
            let lg_backup_redacted = Arc::clone(&backup_profiles_redacted);
            let lg_data_dir = cfg.data_dir.clone();
            let handle = thread::Builder::new()
                .name(format!("zenon-logistics-{lane_id}"))
                .spawn(move || {
                    run_logistics_lane(
                        inbox,
                        lg_writer_inbox,
                        lg_wake,
                        lg_shutdown,
                        lg_cmd_tx,
                        lg_writer_wake,
                        lg_pool,
                        seal_threshold,
                        logistics_interval,
                        lg_tls,
                        lg_preconverted,
                        lg_pitr_archived,
                        lg_pitr_gaps,
                        lg_backup_profiles,
                        lg_backup_redacted,
                        lg_data_dir,
                        lg_uds_ctl,
                    );
                })?;
            logistics_handles.push(handle);
        }

        let admin_handle = if let Some(al) = admin_listener {
            let ad_shutdown = Arc::clone(&shutdown_flag);
            let ad_tx = cmd_tx.clone();
            let ad_wake = Arc::clone(&writer_wake);
            let ad_watch = topology_watch.clone();
            let ad_view = Arc::clone(&local_raft_view);
            let ad_identity = Arc::clone(&identity);
            Some(
                thread::Builder::new()
                    .name("zenon-admin".into())
                    .spawn(move || {
                        run_admin_http(
                            al,
                            listen_addr,
                            hardware,
                            ad_shutdown,
                            ad_tx,
                            ad_wake,
                            ad_watch,
                            ad_view,
                            ad_identity,
                        );
                    })?,
            )
        } else {
            None
        };

        Ok(Self {
            listen_addr,
            l4_listen_addr,
            peer_listen_addr,
            uds_socket_path,
            admin_addr,
            l4_tls: l4_tls_ref,
            peer_tls: peer_tls_ref,
            pg_tls: pg_tls_ref,
            hardware,
            topology_watch,
            shutdown_flag,
            joined: false,
            cmd_tx,
            writer_wake,
            worker_reply_efds,
            logistics_wakes,
            worker_handles,
            logistics_handles,
            writer_handle: Some(writer_handle),
            forwarder_handle,
            admin_handle,
        })
    }

    #[inline(always)]
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    #[inline(always)]
    pub fn l4_listen_addr(&self) -> Option<SocketAddr> {
        self.l4_listen_addr
    }

    #[inline(always)]
    pub fn peer_listen_addr(&self) -> Option<SocketAddr> {
        self.peer_listen_addr
    }

    #[inline(always)]
    pub fn uds_socket_path(&self) -> Option<&Path> {
        self.uds_socket_path.as_deref()
    }

    #[inline(always)]
    pub fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin_addr
    }

    #[inline(always)]
    pub fn is_shutdown(&self) -> bool {
        self.shutdown_flag.load(Ordering::Acquire)
    }

    #[inline]
    pub fn l4_tls(&self) -> Option<&Arc<TlsEngine>> {
        self.l4_tls.as_ref()
    }

    #[inline]
    pub fn peer_tls(&self) -> Option<&Arc<TlsEngine>> {
        self.peer_tls.as_ref()
    }

    #[inline]
    pub fn pg_tls(&self) -> Option<&Arc<TlsEngine>> {
        self.pg_tls.as_ref()
    }

    #[inline(always)]
    pub fn hardware(&self) -> &'static BootstrapHardwareProfile {
        self.hardware
    }

    #[inline(always)]
    pub fn kernel_caps(&self) -> KernelCapabilities {
        self.hardware.kernel
    }

    #[inline]
    pub fn topology_snapshot(&self) -> Arc<TopologySnapshot> {
        self.topology_watch.current()
    }

    pub fn transfer_leader(&self, target: Option<NodeId>) -> Result<NodeId> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::TransferLeader { target, reply: tx })
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.writer_wake.notify_always();
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("transfer channel closed")))?
    }

    pub fn stats(&self) -> Result<AdminStats> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::GetStats(tx))
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.writer_wake.notify_always();
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("stats channel closed")))
    }

    pub fn seal_all(&self) -> Result<usize> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::SealAll(tx))
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.writer_wake.notify_always();
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("seal channel closed")))?
    }

    pub fn capture_snapshot(&self, name: impl Into<String>) -> Result<CowSnapshotManifest> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::CaptureSnapshot {
                name: name.into(),
                reply: tx,
            })
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.writer_wake.notify_always();
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("snapshot channel closed")))?
    }

    pub fn list_namespaces(&self) -> Result<Vec<NamespaceSnapshotEntry>> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::ListNamespaces(tx))
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.writer_wake.notify_always();
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("namespaces channel closed")))
    }

    pub fn set_namespace_quota(&self, ns_id: NamespaceId, quota: NamespaceQuota) -> Result<()> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::SetNamespaceQuota {
                ns_id,
                quota,
                reply: tx,
            })
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.writer_wake.notify_always();
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("quota channel closed")))?
    }

    pub fn hibernate_namespace(&self, ns_id: NamespaceId) -> Result<u64> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::HibernateNamespace {
                ns_id,
                reply: Some(tx),
            })
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.writer_wake.notify_always();
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("hibernate channel closed")))?
    }

    pub fn snapshot_namespace_hardlink(
        &self,
        ns_id: NamespaceId,
        name: impl Into<String>,
    ) -> Result<PathBuf> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::SnapshotNamespaceHardlink {
                ns_id,
                name: name.into(),
                reply: tx,
            })
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.writer_wake.notify_always();
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("ns snapshot channel closed")))?
    }

    pub fn list_namespace_snapshots(&self, ns_id: NamespaceId) -> Result<Vec<LocalSnapshotInfo>> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::ListNamespaceSnapshots { ns_id, reply: tx })
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.writer_wake.notify_always();
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("list snapshots channel closed")))?
    }

    pub fn rollback_namespace_snapshot(
        &self,
        ns_id: NamespaceId,
        name: impl Into<String>,
    ) -> Result<u64> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::RollbackNamespaceSnapshot {
                ns_id,
                name: name.into(),
                reply: tx,
            })
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.writer_wake.notify_always();
        rx.recv().map_err(|_| {
            ZenonError::Io(std::io::Error::other("rollback snapshot channel closed"))
        })?
    }

    pub fn clone_namespace_snapshot(
        &self,
        src_ns_id: NamespaceId,
        snap_name: impl Into<String>,
        dst_ns_name: impl Into<String>,
    ) -> Result<NamespaceId> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::CloneNamespaceSnapshot {
                src_ns_id,
                snap_name: snap_name.into(),
                dst_ns_name: dst_ns_name.into(),
                reply: tx,
            })
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.writer_wake.notify_always();
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("clone snapshot channel closed")))?
    }

    pub fn drop_namespace_snapshot(
        &self,
        ns_id: NamespaceId,
        name: impl Into<String>,
    ) -> Result<()> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::DropNamespaceSnapshot {
                ns_id,
                name: name.into(),
                reply: tx,
            })
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.writer_wake.notify_always();
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("drop snapshot channel closed")))?
    }

    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if self.joined {
            return;
        }
        self.joined = true;
        self.shutdown_flag.store(true, Ordering::Release);
        for efd in &self.worker_reply_efds {
            efd.signal();
        }
        for efd in &self.logistics_wakes {
            efd.signal();
        }
        if let Some(a) = self.admin_addr {
            let _ = TcpStream::connect_timeout(&a, Duration::from_millis(50));
        }
        if let Some(h) = self.admin_handle.take() {
            let _ = h.join();
        }
        for h in self.worker_handles.drain(..) {
            let _ = h.join();
        }
        for h in self.logistics_handles.drain(..) {
            let _ = h.join();
        }
        let _ = self.cmd_tx.send(EngineCmd::Shutdown);
        self.writer_wake.notify_always();
        if let Some(h) = self.writer_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.forwarder_handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ZenonServer {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}
