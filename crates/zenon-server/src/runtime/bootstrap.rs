use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

use arc_swap::ArcSwap;
use zenon_backup::BackupProfileRegistry;
use zenon_core::{CoreClock, Result, SpscRing, ZenonError, probe::bootstrap_probe};
use zenon_engine::{ReadSnapshot, WorkerReadMetrics};
use zenon_identity::IdentityEngine;
use zenon_observability::{
    LogFormat, LogLevel, ObservabilityRuntime, create_core_log_channel, spawn_metrics_http_server,
};
use zenon_pool::{PoolConfig, ZenonPoolManager};
use zenon_raft::{TopologyMode, TopologySnapshot, TopologyWatch};
use zenon_tls::install_sighup_flag;
use zenon_transport::{SockListener, UdsListener};
use zenon_wal::WalRingBroker;
use zenon_worker::IsolatedWorkerArena;

use crate::cluster::{
    ForwardReq, ForwardedReply, ForwarderArgs, LocalRaftView, NativeForwardConn,
    run_forwarder_thread,
};
use crate::config::{AuthMode, ServerConfig};
use crate::control::uds::unique_tls_engines;
use crate::control::{AdminHttpCtx, UdsCtlServer, run_admin_http};
use crate::ingress::{FrontlineWorkerArgs, run_frontline_worker};
use crate::runtime::cdc_egress::spawn_cdc_egress_thread;
use crate::runtime::lanes::{DEFAULT_LOGISTICS_RING_CAP, build_core_topology, create_lane_pair};
use crate::runtime::logistics::{LogisticsLaneArgs, run_logistics_lane};
use crate::runtime::server::{EventFd, MAX_UDS_CTL_CONNS, RuntimeHandles, ZenonServer};
use crate::runtime::snapshot_bus::SnapshotPublisher;
use crate::runtime::stream_hub::StreamHub;
use crate::runtime::writer::lanes::{IntraLaneMesh, spawn_secondary_writer_lanes};
use crate::runtime::writer::{EngineCmd, WriterCoreArgs, WriterWake, run_writer_core};

struct StartupRollback {
    handles: Option<RuntimeHandles>,
}

impl StartupRollback {
    fn new(handles: RuntimeHandles) -> Self {
        Self {
            handles: Some(handles),
        }
    }

    fn handles_mut(&mut self) -> &mut RuntimeHandles {
        self.handles
            .as_mut()
            .expect("StartupRollback handles active before commit")
    }

    fn commit(mut self) -> RuntimeHandles {
        self.handles
            .take()
            .expect("StartupRollback committed once")
    }
}

impl Drop for StartupRollback {
    fn drop(&mut self) {
        if let Some(mut handles) = self.handles.take() {
            handles.shutdown_all();
        }
    }
}

pub(crate) fn start_server(cfg: ServerConfig) -> Result<ZenonServer> {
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
    let secondary_writer_handles =
        spawn_secondary_writer_lanes(&writer_cores, &intra_lane_mesh, &shutdown_flag)?;
    let mut rollback = StartupRollback::new(RuntimeHandles {
        admin_addr,
        metrics_addr: None,
        wal_broker: Arc::clone(&wal_broker),
        shutdown_flag: Arc::clone(&shutdown_flag),
        cmd_tx: cmd_tx.clone(),
        writer_wake: Arc::clone(&writer_wake),
        intra_lane_mesh: Arc::clone(&intra_lane_mesh),
        worker_reply_efds: worker_reply_efds.clone(),
        logistics_wakes: logistics_wakes.clone(),
        worker_handles: Vec::new(),
        logistics_handles: Vec::new(),
        writer_handle: None,
        secondary_writer_handles,
        forwarder_handle: None,
        cdc_egress_handle: None,
        admin_handle: None,
        metrics_handle: None,
    });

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
    let shadow_tls_engines = unique_tls_engines(client_tls_ref.as_ref(), peer_tls_ref.as_ref());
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

    let (forward_tx, forwarded_reply_rx) = if cfg.topology_mode != TopologyMode::Standalone {
        let (ftx, frx) = mpsc::channel::<ForwardReq>();
        let (rtx, rrx) = mpsc::channel::<ForwardedReply>();
        let fw_shutdown = Arc::clone(&shutdown_flag);
        let fw_watch = topology_watch.clone();
        let fw_view = Arc::clone(&local_raft_view);
        let fw_pool = Arc::clone(&forward_pool);
        let fw_auth = cfg.auth.clone();
        let fw_tls = cfg.client_tls.clone();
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
                    client_tls: fw_tls,
                    shutdown: fw_shutdown,
                    watch: fw_watch,
                    view: fw_view,
                    pool: fw_pool,
                    req_rx: frx,
                    reply_tx: rtx,
                    writer_wake: fw_wake,
                });
            })?;
        rollback.handles_mut().forwarder_handle = Some(fh);
        (Some(ftx), Some(rrx))
    } else {
        (None, None)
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

    let writer_handle = thread::Builder::new()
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
    rollback.handles_mut().writer_handle = Some(writer_handle);

    let peer_listen_addr = match ready_rx.recv() {
        Ok(Ok(bound_peer)) => bound_peer,
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(ZenonError::Io(std::io::Error::other(
                "writer core terminated during startup",
            )));
        }
    };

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
                run_frontline_worker(
                    core,
                    worker_arena,
                    FrontlineWorkerArgs {
                        worker_id,
                        listener,
                        bound_addr: listen_addr,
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
                    },
                );
            })?;
        rollback.handles_mut().worker_handles.push(handle);
    }

    let seal_threshold = cfg.seal_threshold;
    let logistics_interval = cfg.shadow_interval;
    let node_id = cfg.node_id;
    let topology_mode = cfg.topology_mode;
    let mut writer_inbox_opt = Some(writer_logistics_inbox);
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
        rollback.handles_mut().logistics_handles.push(handle);
    }

    if let Some(al) = admin_listener {
        let ad_shutdown = Arc::clone(&shutdown_flag);
        let ad_tx = cmd_tx.clone();
        let ad_wake = Arc::clone(&writer_wake);
        let ad_watch = topology_watch.clone();
        let ad_view = Arc::clone(&local_raft_view);
        let ad_identity = Arc::clone(&identity);
        rollback.handles_mut().admin_handle = Some(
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
        );
    }

    if cfg.observability.metrics_enabled {
        let req_addr: SocketAddr = cfg.observability.metrics_listen.parse().map_err(|e| {
            ZenonError::InvalidArg(format!("invalid observability.metrics_listen: {e}"))
        })?;
        let (bound, h) = spawn_metrics_http_server(
            req_addr,
            Arc::clone(&observability.metrics),
            Arc::clone(&shutdown_flag),
        )?;
        rollback.handles_mut().metrics_addr = Some(bound);
        rollback.handles_mut().metrics_handle = Some(h);
    }

    if cfg.stream.enabled && !cfg.stream.sinks.is_empty() {
        rollback.handles_mut().cdc_egress_handle = spawn_cdc_egress_thread(
            &cfg.stream.sinks,
            cfg.data_dir.clone(),
            Arc::clone(&wal_broker),
            Arc::clone(&read_snapshot),
            Arc::clone(&shutdown_flag),
        )?;
    }

    Ok(ZenonServer {
        listen_addr,
        peer_listen_addr,
        uds_socket_path,
        observability,
        client_tls: client_tls_ref,
        peer_tls: peer_tls_ref,
        hardware,
        topology_watch,
        handles: rollback.commit(),
        joined: false,
    })
}
