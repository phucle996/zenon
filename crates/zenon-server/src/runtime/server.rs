use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use zenon_backup::BackupProfileRegistry;
use zenon_core::{
    BootstrapHardwareProfile, CoreClock, DEFAULT_LOGISTICS_RING_CAP, KernelCapabilities, Lsn,
    NamespaceId, Result, ShardLaneLut, SpscRing, TabletId, ZenonError, build_core_topology,
    create_lane_pair, probe::bootstrap_probe,
};
use zenon_identity::IdentityEngine;
use zenon_observability::{
    LogFormat, LogLevel, ObservabilityRuntime, create_core_log_channel, spawn_metrics_http_server,
};
use zenon_pool::{PoolConfig, PoolStats, ZenonPoolManager};
use zenon_storage::{CowSnapshotManifest, LocalSnapshotInfo, NamespaceQuota};
use zenon_tls::{TlsEngine, install_sighup_flag};
use zenon_topology::{CompletedLiveSync, NodeId, TopologyMode, TopologySnapshot, TopologyWatch};
use zenon_transport::{SockListener, UdsListener};
use zenon_wal::WalRingBroker;
use zenon_worker::IsolatedWorkerArena;

use crate::config::{AuthMode, ServerConfig};
use crate::control::{AdminHttpCtx, UdsCtlServer, run_admin_http};
use crate::ingress::{FrontlineWorkerArgs, run_frontline_worker};
use crate::runtime::cdc_egress::spawn_cdc_egress_thread;
use crate::runtime::logistics::{LogisticsLaneArgs, run_logistics_lane};
use crate::runtime::snapshot_bus::SnapshotPublisher;
use crate::runtime::stream_hub::StreamHub;
use crate::runtime::writer::lanes::{IntraLaneMesh, spawn_secondary_writer_lanes};
use crate::runtime::writer::{EngineCmd, WriterCoreArgs, WriterWake, run_writer_core};
use crate::topology_runtime::{
    ForwardReq, ForwardedReply, ForwarderArgs, LocalRaftView, NativeForwardConn,
    run_forwarder_thread,
};
use zenon_engine::{EngineStats, NamespaceSnapshotEntry, ReadSnapshot, WorkerReadMetrics};

pub(crate) const POLL_TIMEOUT_MS: i32 = 20;
pub(crate) const CLUSTER_POLL_TIMEOUT_MS: i32 = 1;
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
    pub rdma_enabled: bool,
    pub rdma_active_peers: usize,
    pub rdma_tx_frames: u64,
    pub rdma_rx_frames: u64,
    pub rdma_tx_bytes: u64,
    pub rdma_rx_bytes: u64,
    pub auto_heal_migrations: u64,
    pub live_voters: usize,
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

pub struct ZenonServer {
    listen_addr: SocketAddr,
    peer_listen_addr: Option<SocketAddr>,
    uds_socket_path: Option<PathBuf>,
    admin_addr: Option<SocketAddr>,
    metrics_addr: Option<SocketAddr>,
    observability: Arc<ObservabilityRuntime>,
    client_tls: Option<Arc<TlsEngine>>,
    peer_tls: Option<Arc<TlsEngine>>,
    hardware: &'static BootstrapHardwareProfile,
    topology_watch: TopologyWatch,
    wal_broker: Arc<WalRingBroker>,
    shutdown_flag: Arc<AtomicBool>,
    joined: bool,
    cmd_tx: mpsc::Sender<EngineCmd>,
    writer_wake: Arc<WriterWake>,
    intra_lane_mesh: Arc<IntraLaneMesh>,
    worker_reply_efds: Vec<Arc<EventFd>>,
    logistics_wakes: Vec<Arc<EventFd>>,
    worker_handles: Vec<JoinHandle<()>>,
    logistics_handles: Vec<JoinHandle<()>>,
    writer_handle: Option<JoinHandle<()>>,
    secondary_writer_handles: Vec<JoinHandle<()>>,
    forwarder_handle: Option<JoinHandle<()>>,
    cdc_egress_handle: Option<JoinHandle<()>>,
    admin_handle: Option<JoinHandle<()>>,
    metrics_handle: Option<JoinHandle<()>>,
}

impl ZenonServer {
    pub fn start(cfg: ServerConfig) -> Result<Self> {
        zenon_core::set_global_node_id((cfg.node_id.0 & 0x03FF) as u16);
        let hardware = bootstrap_probe()?;
        let worker_count = cfg.cores.max(1);

        let first_listener = SockListener::bind_reuseport(cfg.listen_addr, 1024)?;
        let listen_addr = first_listener.local_addr();
        let mut listeners = Vec::with_capacity(worker_count);
        listeners.push(first_listener);
        for _ in 1..worker_count {
            listeners.push(SockListener::bind_reuseport(listen_addr, 1024)?);
        }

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

        let core_topo = build_core_topology(worker_count, cfg.writer_cores.max(1), &hardware.cpu);
        let lane_bindings = core_topo.frontline_bindings;
        let writer_cores = core_topo.writer_cores;
        let writer_core = writer_cores[0];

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
        let log_level =
            LogLevel::from_str_name(&cfg.observability.log_level).unwrap_or(LogLevel::Info);
        let log_format =
            LogFormat::from_str_name(&cfg.observability.log_format).unwrap_or(LogFormat::Text);
        let observability = Arc::new(ObservabilityRuntime::new(
            worker_count,
            log_level,
            log_format,
            cfg.observability.slow_query_ms,
            cfg.observability.perf_pmu_enabled,
        ));
        let mut log_producers = Vec::with_capacity(worker_count);
        let mut log_consumers = Vec::with_capacity(worker_count);
        for (lane_idx, binding) in lane_bindings.iter().enumerate() {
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
            let (lp, lc) = create_core_log_channel(lane_idx as u16, log_level, log_format);
            log_producers.push(lp);
            log_consumers.push(lc);
        }
        let (writer_logistics_tx, writer_logistics_inbox) =
            create_lane_pair(lane_bindings[0], DEFAULT_LOGISTICS_RING_CAP);
        let wal_ring_cap = cfg.stream.replay_max_events_per_ns.max(4096);
        let wal_broker = Arc::new(WalRingBroker::new(wal_ring_cap, 0));
        let stream_hub = Arc::new(StreamHub::new(
            &cfg.stream,
            &wal_broker,
            worker_reply_efds.clone(),
        ));
        let mut lg_wal_broker_opt = Some(Arc::clone(&wal_broker));
        let wal_preconverted_slots = Arc::new(AtomicU64::new(0));
        let pitr_archived_segments = Arc::new(AtomicU64::new(0));
        let pitr_archive_gaps = Arc::new(AtomicU64::new(0));
        let backup_reg = BackupProfileRegistry::open(&cfg.data_dir)?;
        let backup_profiles_redacted = Arc::new(ArcSwap::from_pointee(backup_reg.list_redacted()));
        let backup_profiles = Arc::new(Mutex::new(backup_reg));

        let writer_wake = Arc::new(WriterWake::new()?);
        let intra_lane_mesh = Arc::new(IntraLaneMesh::new(
            writer_cores.len(),
            Arc::clone(&writer_wake),
        )?);
        let secondary_writer_handles = spawn_secondary_writer_lanes(
            &writer_cores,
            cfg.node_id,
            cfg.raft_config,
            &intra_lane_mesh,
            &shutdown_flag,
        )?;
        let read_snapshot = Arc::new(SnapshotPublisher::new(ReadSnapshot::empty()));
        let forward_pool = Arc::new(ZenonPoolManager::<NativeForwardConn>::new(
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
        let client_tls_ref = cfg.client_tls.clone();
        let peer_tls_ref = cfg.peer_tls.clone();
        let mut shadow_tls_engines: Vec<Arc<TlsEngine>> = Vec::with_capacity(2);
        for eng in [client_tls_ref.as_ref(), peer_tls_ref.as_ref()]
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
        let init_client_str = listen_addr.to_string();
        let topology_watch = TopologyWatch::new(TopologySnapshot::standalone(
            cfg.node_id,
            init_client_str,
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
                        run_forwarder_thread(ForwarderArgs {
                            local_node: fw_node,
                            mode: fw_mode,
                            auth: fw_auth,
                            shutdown: fw_shutdown,
                            watch: fw_watch,
                            view: fw_view,
                            pool: fw_pool,
                            req_rx: frx,
                            reply_tx: rtx,
                            writer_wake: fw_wake,
                        });
                    })?;
                (Some(ftx), Some(rrx), Some(fh))
            } else {
                (None, None, None)
            };

        let wr_cfg = cfg.clone();
        let wr_wake = Arc::clone(&writer_wake);
        let wr_mesh = Arc::clone(&intra_lane_mesh);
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
        let wr_wal_broker = Arc::clone(&wal_broker);
        let wr_stream_hub = Arc::clone(&stream_hub);

        let writer_handle =
            thread::Builder::new()
                .name("zenon-writer".into())
                .spawn(move || {
                    run_writer_core(WriterCoreArgs {
                        core: writer_core,
                        cfg: wr_cfg,
                        bound_client_addr: listen_addr,
                        cmd_rx,
                        writer_wake: wr_wake,
                        intra_lane_mesh: wr_mesh,
                        read_snapshot: wr_snap,
                        topology_watch: wr_watch,
                        local_raft_view: wr_view,
                        forward_pool: wr_pool,
                        identity: wr_identity,
                        forward_tx,
                        forwarded_reply_rx,
                        in_rings: wr_in_rings,
                        out_rings: wr_out_rings,
                        out_efds: wr_out_efds,
                        worker_metrics: wr_metrics,
                        logistics_tx: writer_logistics_tx,
                        logistics_wake: wr_logistics_wake,
                        wal_preconverted_slots: wr_preconverted,
                        pitr_archived_segments: wr_pitr_archived,
                        pitr_archive_gaps: wr_pitr_gaps,
                        backup_profiles: wr_backup_profiles,
                        backup_profiles_redacted: wr_backup_redacted,
                        wal_broker: wr_wal_broker,
                        stream_hub: wr_stream_hub,
                        ready_tx,
                    });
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
            let core = lane_bindings[worker_id].frontline_core;
            let w_cfg = cfg.clone();
            let w_shutdown = Arc::clone(&shutdown_flag);
            let w_snap = Arc::clone(&read_snapshot);
            let w_view = Arc::clone(&local_raft_view);
            let w_identity = Arc::clone(&identity);
            let w_pool = Arc::clone(&forward_pool);
            let w_to_writer = Arc::clone(&to_writer_rings[worker_id]);
            let w_reply_ring = Arc::clone(&reply_rings[worker_id]);
            let w_reply_efd = Arc::clone(&worker_reply_efds[worker_id]);
            let w_wake = Arc::clone(&writer_wake);
            let w_metrics = Arc::clone(&worker_metrics[worker_id]);
            let w_observability = Arc::clone(&observability);
            let w_stream_hub = Arc::clone(&stream_hub);
            let w_log_tx = log_producers.remove(0);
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
                    run_frontline_worker(FrontlineWorkerArgs {
                        worker_id,
                        core,
                        listener,
                        bound_addr: listen_addr,
                        worker_arena,
                        cfg: w_cfg,
                        hardware,
                        topology_watch: w_topology_watch,
                        wal_preconverted_slots: w_preconverted,
                        pitr_archived_segments: w_pitr_archived,
                        pitr_archive_gaps: w_pitr_gaps,
                        backup_profiles_redacted: w_backup_redacted,
                        shutdown: w_shutdown,
                        read_snapshot: w_snap,
                        raft_view: w_view,
                        identity: w_identity,
                        forward_pool: w_pool,
                        to_writer: w_to_writer,
                        reply_ring: w_reply_ring,
                        reply_efd: w_reply_efd,
                        writer_wake: w_wake,
                        metrics: w_metrics,
                        observability: w_observability,
                        stream_hub: w_stream_hub,
                        log_tx: w_log_tx,
                        logistics_tx,
                        logistics_wake: w_logistics_wake,
                        sighup_flag: w_sighup,
                    });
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
                    client_tls: client_tls_ref.clone(),
                    peer_tls: peer_tls_ref.clone(),
                    observability: Arc::clone(&observability),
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
            let lg_log_consumer = log_consumers.remove(0);
            let lg_identity = Arc::clone(&identity);
            let lg_stream_hub = Arc::clone(&stream_hub);
            let lg_wal_broker = if lane_id == 0 {
                lg_wal_broker_opt.take()
            } else {
                None
            };
            let handle = thread::Builder::new()
                .name(format!("zenon-logistics-{lane_id}"))
                .spawn(move || {
                    run_logistics_lane(LogisticsLaneArgs {
                        inbox,
                        writer_inbox: lg_writer_inbox,
                        wake_efd: lg_wake,
                        shutdown: lg_shutdown,
                        cmd_tx: lg_cmd_tx,
                        writer_wake: lg_writer_wake,
                        forward_pool: lg_pool,
                        seal_threshold,
                        interval: logistics_interval,
                        tls_engines: lg_tls,
                        wal_preconverted_slots: lg_preconverted,
                        pitr_archived_segments: lg_pitr_archived,
                        pitr_archive_gaps: lg_pitr_gaps,
                        backup_profiles: lg_backup_profiles,
                        backup_profiles_redacted: lg_backup_redacted,
                        data_dir: lg_data_dir,
                        uds_ctl: lg_uds_ctl,
                        log_consumer: lg_log_consumer,
                        identity: lg_identity,
                        stream_hub: lg_stream_hub,
                        wal_broker: lg_wal_broker,
                    });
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
                        run_admin_http(AdminHttpCtx {
                            listener: al,
                            pg_addr: listen_addr,
                            hardware,
                            shutdown: ad_shutdown,
                            cmd_tx: ad_tx,
                            writer_wake: ad_wake,
                            topology_watch: ad_watch,
                            local_raft_view: ad_view,
                            identity: ad_identity,
                        });
                    })?,
            )
        } else {
            None
        };

        let (metrics_addr, metrics_handle) = if cfg.observability.metrics_enabled {
            let req_addr: SocketAddr = cfg.observability.metrics_listen.parse().map_err(|e| {
                ZenonError::InvalidArg(format!("invalid observability.metrics_listen: {e}"))
            })?;
            let (bound, h) = spawn_metrics_http_server(
                req_addr,
                Arc::clone(&observability.metrics),
                Arc::clone(&shutdown_flag),
            )?;
            (Some(bound), Some(h))
        } else {
            (None, None)
        };

        let cdc_egress_handle = if cfg.stream.enabled && !cfg.stream.sinks.is_empty() {
            spawn_cdc_egress_thread(
                &cfg.stream.sinks,
                cfg.data_dir.clone(),
                Arc::clone(&wal_broker),
                Arc::clone(&read_snapshot),
                Arc::clone(&shutdown_flag),
            )?
        } else {
            None
        };

        Ok(Self {
            listen_addr,
            peer_listen_addr,
            uds_socket_path,
            admin_addr,
            metrics_addr,
            observability,
            client_tls: client_tls_ref,
            peer_tls: peer_tls_ref,
            hardware,
            topology_watch,
            wal_broker,
            shutdown_flag,
            joined: false,
            cmd_tx,
            writer_wake,
            intra_lane_mesh,
            worker_reply_efds,
            logistics_wakes,
            worker_handles,
            logistics_handles,
            writer_handle: Some(writer_handle),
            secondary_writer_handles,
            forwarder_handle,
            cdc_egress_handle,
            admin_handle,
            metrics_handle,
        })
    }

    #[inline(always)]
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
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
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    #[inline]
    pub fn observability(&self) -> &Arc<ObservabilityRuntime> {
        &self.observability
    }

    #[inline(always)]
    pub fn is_shutdown(&self) -> bool {
        self.shutdown_flag.load(Ordering::Acquire)
    }

    #[inline]
    pub fn client_tls(&self) -> Option<&Arc<TlsEngine>> {
        self.client_tls.as_ref()
    }

    #[inline]
    pub fn peer_tls(&self) -> Option<&Arc<TlsEngine>> {
        self.peer_tls.as_ref()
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

    #[inline(always)]
    pub fn writer_core_count(&self) -> usize {
        self.intra_lane_mesh.lane_count()
    }

    #[inline(always)]
    pub fn shard_lane_lut(&self) -> ShardLaneLut {
        self.intra_lane_mesh.lut()
    }

    pub fn coordinate_intra_node_2pc(
        &self,
        tx_id: u64,
        ns_id: NamespaceId,
        table_id: zenon_core::TableId,
        participants: &[zenon_core::TabletId],
    ) -> bool {
        self.intra_lane_mesh
            .run_local_2pc(tx_id, ns_id, table_id, participants)
    }

    #[inline]
    pub fn wal_broker(&self) -> &Arc<WalRingBroker> {
        &self.wal_broker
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

    pub fn start_live_sync(
        &self,
        ns_id: NamespaceId,
        tablet_id: TabletId,
        target: NodeId,
        base_lsn: Lsn,
        pax_bytes: Vec<u8>,
        hot_bytes: Vec<u8>,
    ) -> Result<u64> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::StartLiveSync {
                ns_id,
                tablet_id,
                target,
                base_lsn,
                pax_bytes,
                hot_bytes,
                reply: tx,
            })
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.writer_wake.notify_always();
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("live sync channel closed")))?
    }

    pub fn drain_completed_live_syncs(&self) -> Result<Vec<CompletedLiveSync>> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.cmd_tx
            .send(EngineCmd::DrainLiveSyncs(tx))
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.writer_wake.notify_always();
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("live sync drain closed")))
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
        self.wal_broker.wake_all();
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
        if let Some(a) = self.metrics_addr {
            let _ = TcpStream::connect_timeout(&a, Duration::from_millis(50));
        }
        if let Some(h) = self.metrics_handle.take() {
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
        self.intra_lane_mesh.shutdown_secondary_lanes();
        if let Some(h) = self.writer_handle.take() {
            let _ = h.join();
        }
        for h in self.secondary_writer_handles.drain(..) {
            let _ = h.join();
        }
        if let Some(h) = self.cdc_egress_handle.take() {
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
