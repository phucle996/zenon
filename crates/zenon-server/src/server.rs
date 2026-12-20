use std::collections::VecDeque;
use std::ffi::CString;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use arc_swap::ArcSwap;
use hashbrown::HashMap;
use serde::{Deserialize, Serialize};
use zenon_backup::{
    BackupProfile, BackupProfileRegistry, BackupRequest, BackupTargetKind, CoreWalArchiveQueue,
    DEFAULT_ARCHIVE_MAX_RAM_BYTES, DEFAULT_ARCHIVE_TIMEOUT_MS, DEFAULT_CHUNK_SIZE_BYTES,
    RedactedBackupProfile, RestoreRequest, TargetBackend, WalArchiveEntry, run_parallel_backup,
    run_parallel_restore, verify_backup,
};
use zenon_config::ZenonConfig;
use zenon_core::{
    AlignedBuf, BootstrapHardwareProfile, ColType, CoreClock, CoreId, DEFAULT_LOGISTICS_RING_CAP,
    FrontlineLaneHandle, KernelCapabilities, LinuxKernelEnv, LogisticsLaneInbox, LogisticsTask,
    Lsn, NamespaceId, RaftTerm, Result, SECTOR_SIZE, SpscRing, TableId, TabletId, TenantId, TxId,
    Value, ZenonError, align_up, build_lane_bindings, configure_frontline_thread,
    configure_logistics_thread, create_lane_pair, pin_thread_to_core, probe::bootstrap_probe,
};
use zenon_identity::{
    ActorContext, AuthRateLimiter, IdentityEngine, IdentityOp, PermMask, RoleId,
    SessionIdentityCache, UserId, check_base_perm_fast, check_perm_fast, decode_identity_op,
    verify_password_direct,
};
use zenon_planner::{
    Expr, OutputCol, PlanCache, QueryStmt, SelectItem, Statement, parse_sql, required_permission,
};
use zenon_pool::{PoolConfig, PoolStats, ZenonPoolManager, set_current_thread_lane};
use zenon_storage::{
    CowSnapshotManifest, LocalSnapshotInfo, NamespaceQuota, SYSTEM_NS_ID, decode_registry_bin,
    namespace_dir,
};
use zenon_tls::{
    ALPN_POSTGRESQL, ALPN_ZENON_L4, ALPN_ZENON_PEER, CertSerial, ClientAuthMode, KtlsUpgrade,
    TlsEngine, TlsFilePaths, TlsHandshakeLimiter, TlsSessionMeta, TlsStream, install_sighup_flag,
    parse_peer_cert_der, try_upgrade_server_to_ktls,
};
use zenon_topology::{
    EntryPayload, FailureDomain, NodeId, RaftConfig, ReplicaRole, TopologyMode, TopologySnapshot,
    TopologyWatch,
};
use zenon_transport::{
    CtlOp, CtlStatus, L4_REQ_HEADER_SIZE, L4_REQ_MAGIC, L4_REQ_MAX_PAYLOAD, L4ReqOp, SockListener,
    UdsListener, decode_l4_auth_payload, decode_l4_req, read_ctl_frame, tune_accepted_socket,
    write_ctl_frame,
};
use zenon_wal::{TX_FLAG_ABORTED, TX_FLAG_DURABLE, TxDurabilityBits, WalConfig};
use zenon_wire::{
    AdmissionController, AdmissionError, AuthCredential, AuthOutcome, AuthSession, CancelKey,
    ConnHandle, ConnSlab, ConnSlot, ConnState, DEFAULT_SCRAM_ITERATIONS, FormatCode, FrontendMsg,
    Portal, PrebakedRowDesc, PreparedStmt, ScramCredentials, SqlState, StartupPacket,
    StartupParams, TargetKind, TenantLimits, TxStatus, decode_frontend, decode_param_value,
    decode_startup, encode_backend_key_data, encode_bind_complete, encode_close_complete,
    encode_command_complete, encode_data_row, encode_empty_query_response, encode_error_response,
    encode_no_data, encode_parameter_description, encode_parameter_status, encode_parse_complete,
    encode_portal_suspended, encode_ready_for_query, new_tls_server_connection, resolve_format,
    write_ssl_response,
};
use zenon_worker::{
    CHUNK_FLAG_EOS_ABORT, CHUNK_FLAG_EOS_OK, CHUNK_FLAG_MORE, CHUNK_FLAG_PRIORITY_OLTP,
    CHUNK_MAX_PAYLOAD, CHUNK_SLOT_BYTES, ExecResult, IsolatedWorkerArena, encode_chunk_frame,
};

use crate::backend::{
    EngineStats, LocalTryResult, NamespaceSnapshotEntry, PreparedBackupView, ReadGate,
    ReadSnapshot, SqlClusterKind, WorkerReadMetrics, ZenonEngine, col_type_from_pg_oid,
    encode_l4_exec_result, l4_agg_filtered_gt_i64, l4_agg_full, l4_point_lookup_i64,
    prebaked_row_desc_cached, prepare_statement_on_snapshot, try_execute_local,
};
use crate::topology_runtime::{
    ClusterRuntime, ForwardReq, ForwardedReply, LocalRaftView, PeerSpec, PgForwardConn,
    ReplicatedSqlOp, ReplicatedStmt, format_topology_json, run_forwarder_thread,
};

const READ_BUF_CAP: usize = 8192;
const WRITE_BUF_CAP: usize = 16384;
const POLL_TIMEOUT_MS: i32 = 20;
const CLUSTER_POLL_TIMEOUT_MS: i32 = 1;
const ESTIMATED_QUERY_MEM: u64 = 4096;
const MAX_GROUP_COMMIT_BATCH: usize = 128;
const WORKER_PLAN_CACHE_CAP: usize = 512;
const DEFAULT_TENANT_ID: u32 = 1;
const DEFAULT_MAX_STALENESS_MS: u64 = 5000;
const MAX_UDS_CTL_CONNS: usize = 16;
const MAX_LOGISTICS_POLLFDS: usize = 2 + MAX_UDS_CTL_CONNS;

#[derive(Debug, Clone)]
pub enum AuthMode {
    Trust,
    Cleartext {
        user: String,
        password: String,
    },
    ScramSha256 {
        user: String,
        creds: ScramCredentials,
    },
    Identity {
        root_password: String,
    },
}

impl AuthMode {
    #[inline(always)]
    pub const fn is_identity(&self) -> bool {
        matches!(self, Self::Identity { .. })
    }
}

#[derive(Clone)]
pub struct ServerConfig {
    pub listen_addr: SocketAddr,
    pub l4_listen_addr: Option<SocketAddr>,
    pub data_dir: PathBuf,
    pub cores: usize,
    pub auth: AuthMode,
    pub tls_config: Option<Arc<rustls::ServerConfig>>,
    pub l4_tls: Option<Arc<TlsEngine>>,
    pub peer_tls: Option<Arc<TlsEngine>>,
    pub pg_tls: Option<Arc<TlsEngine>>,
    pub uds_socket: Option<PathBuf>,
    pub admin_addr: Option<SocketAddr>,
    pub wal_config: WalConfig,
    pub tenant_limits: TenantLimits,
    pub max_slab_conns: usize,
    pub seal_threshold: usize,
    pub shadow_interval: Duration,
    pub max_namespaces: usize,
    pub max_active_namespaces: usize,
    pub ns_idle_evict_ms: u64,
    pub topology_mode: TopologyMode,
    pub node_id: NodeId,
    pub peer_listen_addr: Option<SocketAddr>,
    pub peers: Vec<PeerSpec>,
    pub peer_psk: Option<Vec<u8>>,
    pub max_staleness_ms: u64,
    pub raft_config: RaftConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:5432".parse().unwrap(),
            l4_listen_addr: None,
            data_dir: PathBuf::from("./zenon_data"),
            cores: 1,
            auth: AuthMode::Trust,
            tls_config: None,
            l4_tls: None,
            peer_tls: None,
            pg_tls: None,
            uds_socket: None,
            admin_addr: None,
            wal_config: WalConfig::default(),
            tenant_limits: TenantLimits::default(),
            max_slab_conns: 1024,
            seal_threshold: 4096,
            shadow_interval: Duration::from_secs(2),
            max_namespaces: 100_000,
            max_active_namespaces: 256,
            ns_idle_evict_ms: 300_000,
            topology_mode: TopologyMode::Standalone,
            node_id: NodeId(1),
            peer_listen_addr: None,
            peers: Vec::new(),
            peer_psk: None,
            max_staleness_ms: DEFAULT_MAX_STALENESS_MS,
            raft_config: RaftConfig::default(),
        }
    }
}

impl ServerConfig {
    pub fn from_zenon_config(cfg: &ZenonConfig, hw: &BootstrapHardwareProfile) -> Result<Self> {
        cfg.validate_against_sot(hw)?;

        let listen_addr = cfg
            .transport
            .pg_listen
            .parse::<SocketAddr>()
            .map_err(|e| ZenonError::InvalidArg(format!("invalid transport.pg_listen: {e}")))?;
        let l4_listen_addr = cfg
            .transport
            .l4_listen
            .as_deref()
            .map(|s| {
                s.parse::<SocketAddr>().map_err(|e| {
                    ZenonError::InvalidArg(format!("invalid transport.l4_listen: {e}"))
                })
            })
            .transpose()?;
        let admin_addr = cfg
            .node
            .admin_http
            .as_deref()
            .map(|s| {
                s.parse::<SocketAddr>()
                    .map_err(|e| ZenonError::InvalidArg(format!("invalid node.admin_http: {e}")))
            })
            .transpose()?;
        let peer_listen_addr = cfg
            .topology
            .peer_listen
            .as_deref()
            .map(|s| {
                s.parse::<SocketAddr>().map_err(|e| {
                    ZenonError::InvalidArg(format!("invalid topology.peer_listen: {e}"))
                })
            })
            .transpose()?;

        let topology_mode = match cfg.topology.mode.as_str() {
            "standalone" => TopologyMode::Standalone,
            "quorum" => TopologyMode::Quorum,
            "local_async" => TopologyMode::LocalAsync,
            other => {
                return Err(ZenonError::InvalidArg(format!(
                    "invalid topology.mode '{other}'"
                )));
            }
        };

        let mut peers = Vec::with_capacity(cfg.topology.peers.len());
        for p in &cfg.topology.peers {
            let peer_addr = p.peer_addr.parse::<SocketAddr>().map_err(|e| {
                ZenonError::InvalidArg(format!("invalid peer_addr '{}': {e}", p.peer_addr))
            })?;
            let client_addr = p.client_addr.parse::<SocketAddr>().map_err(|e| {
                ZenonError::InvalidArg(format!("invalid client_addr '{}': {e}", p.client_addr))
            })?;
            let role = match p.role.as_str() {
                "voter" => ReplicaRole::Voter,
                "hot_standby" => ReplicaRole::HotStandby,
                "learner" => ReplicaRole::Learner,
                other => {
                    return Err(ZenonError::InvalidArg(format!(
                        "invalid peer role '{other}'"
                    )));
                }
            };
            peers.push(PeerSpec {
                node_id: NodeId(p.id),
                peer_addr,
                client_addr,
                role,
                domain: FailureDomain {
                    region: p.region.clone(),
                    zone: p.zone.clone(),
                    rack: p.rack.clone(),
                },
            });
        }

        let auth = match cfg.identity.auth_mode.as_str() {
            "trust" => AuthMode::Trust,
            "cleartext" => AuthMode::Cleartext {
                user: cfg.identity.user.clone(),
                password: cfg.identity.password.clone(),
            },
            "scram" => {
                let creds = ScramCredentials::from_password_random_salt(
                    &cfg.identity.password,
                    DEFAULT_SCRAM_ITERATIONS,
                )?;
                AuthMode::ScramSha256 {
                    user: cfg.identity.user.clone(),
                    creds,
                }
            }
            "identity" => {
                let root_password = if cfg.identity.password.is_empty() {
                    String::from("zenon")
                } else {
                    cfg.identity.password.clone()
                };
                AuthMode::Identity { root_password }
            }
            other => {
                return Err(ZenonError::InvalidArg(format!(
                    "invalid identity.auth_mode '{other}'"
                )));
            }
        };

        let enable_ktls = match cfg.tls.ktls_mode.as_str() {
            "force" => true,
            "off" => false,
            _ => hw.kernel.ktls_available,
        };
        let client_auth = match cfg.tls.client_auth.as_str() {
            "mtls-scram" => ClientAuthMode::MtlsWithScram,
            "mtls-cert" => ClientAuthMode::MtlsCertIdentity,
            _ => ClientAuthMode::None,
        };

        let (l4_tls, pg_tls) = match (&cfg.tls.cert_path, &cfg.tls.key_path) {
            (Some(cert_path), Some(key_path)) => {
                let paths = TlsFilePaths {
                    cert_path: cert_path.clone(),
                    key_path: key_path.clone(),
                    client_ca_path: cfg.tls.client_ca_path.clone(),
                    peer_ca_path: None,
                };
                let l4_eng = TlsEngine::from_files(
                    paths.clone(),
                    client_auth,
                    vec![ALPN_ZENON_L4.to_vec()],
                    enable_ktls,
                )?;
                let pg_eng = TlsEngine::from_files(
                    paths,
                    client_auth,
                    vec![ALPN_POSTGRESQL.to_vec()],
                    enable_ktls,
                )?;
                (Some(Arc::new(l4_eng)), Some(Arc::new(pg_eng)))
            }
            _ => (None, None),
        };

        let peer_tls = match (
            &cfg.tls.peer_cert_path,
            &cfg.tls.peer_key_path,
            &cfg.tls.peer_ca_path,
        ) {
            (Some(cert_path), Some(key_path), Some(ca_path)) => {
                let paths = TlsFilePaths {
                    cert_path: cert_path.clone(),
                    key_path: key_path.clone(),
                    client_ca_path: Some(ca_path.clone()),
                    peer_ca_path: Some(ca_path.clone()),
                };
                let eng = TlsEngine::from_files(
                    paths,
                    ClientAuthMode::MtlsCertIdentity,
                    vec![ALPN_ZENON_PEER.to_vec()],
                    enable_ktls,
                )?;
                Some(Arc::new(eng))
            }
            _ => None,
        };

        let wal_config = WalConfig {
            segment_size: cfg.wal.segment_size_mb * 1024 * 1024,
            batch_buf_size: cfg.wal.batch_buf_kb * 1024,
            gc_live_ratio_threshold: 0.5,
        };

        Ok(Self {
            listen_addr,
            l4_listen_addr,
            data_dir: cfg.node.data_dir.clone(),
            cores: hw.cpu.frontline_cores.len().max(1),
            auth,
            tls_config: None,
            l4_tls,
            peer_tls,
            pg_tls,
            uds_socket: Some(cfg.effective_uds_socket()),
            admin_addr,
            wal_config,
            tenant_limits: TenantLimits::default(),
            max_slab_conns: cfg.transport.max_conns,
            seal_threshold: cfg.storage.seal_threshold,
            shadow_interval: Duration::from_millis(cfg.storage.logistics_interval_ms),
            max_namespaces: cfg.storage.max_namespaces,
            max_active_namespaces: cfg.storage.max_active_namespaces,
            ns_idle_evict_ms: cfg.storage.ns_idle_evict_ms,
            topology_mode,
            node_id: NodeId(cfg.node.node_id),
            peer_listen_addr,
            peers,
            peer_psk: cfg
                .topology
                .peer_psk
                .as_ref()
                .map(|s| s.as_bytes().to_vec()),
            max_staleness_ms: cfg.topology.max_staleness_ms,
            raft_config: RaftConfig::default(),
        })
    }
}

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

struct EventFd {
    fd: OwnedFd,
}

impl EventFd {
    fn new() -> Result<Self> {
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
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    #[inline]
    fn signal(&self) {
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
    fn drain(&self) {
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

pub(crate) struct WriterWake {
    sleeping: AtomicBool,
    efd: EventFd,
}

impl WriterWake {
    fn new() -> Result<Self> {
        Ok(Self {
            sleeping: AtomicBool::new(false),
            efd: EventFd::new()?,
        })
    }

    #[inline]
    fn notify(&self) {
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

struct SharedAdmission {
    default_limits: TenantLimits,
    default_conns: AtomicU32,
    default_inflight: AtomicU32,
    default_mem: AtomicU64,
    other: Mutex<AdmissionController>,
}

impl SharedAdmission {
    fn new(default_limits: TenantLimits) -> Self {
        Self {
            default_limits,
            default_conns: AtomicU32::new(0),
            default_inflight: AtomicU32::new(0),
            default_mem: AtomicU64::new(0),
            other: Mutex::new(AdmissionController::new(default_limits)),
        }
    }

    fn admit_connection(&self, tenant_id: TenantId) -> std::result::Result<(), AdmissionError> {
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

    fn release_connection(&self, tenant_id: TenantId) {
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

    fn admit_query(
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

    fn release_query(&self, tenant_id: TenantId, reserved_mem_bytes: u64) {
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

    fn release_conn_slot(&self, slot: &mut ConnSlot) {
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

enum EngineCmd {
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

enum WriteReq {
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

#[derive(Default)]
struct ConnAux {
    tls: Option<rustls::ServerConnection>,
    tls_meta: TlsSessionMeta,
    tls_handshake_done: bool,
    tls_cert_user: Option<String>,
    pending_user: Option<(UserId, String)>,
    requested_ns: Option<String>,
    stmt_output_cols: HashMap<String, Vec<OutputCol>>,
    session_vars: HashMap<String, String>,
    pending_simple: VecDeque<String>,
    in_simple_query: bool,
    awaiting_writer: bool,
    extended_skip_until_sync: bool,
    closing: bool,
}

struct WorkerCtx<'a> {
    worker_id: usize,
    cfg: &'a ServerConfig,
    hardware: &'static BootstrapHardwareProfile,
    topology_watch: &'a TopologyWatch,
    wal_preconverted_slots: &'a AtomicU64,
    pitr_archived_segments: &'a AtomicU64,
    pitr_archive_gaps: &'a AtomicU64,
    backup_profiles_redacted: &'a ArcSwap<Vec<RedactedBackupProfile>>,
    admission: &'a SharedAdmission,
    read_snapshot: &'a ArcSwap<ReadSnapshot>,
    raft_view: &'a LocalRaftView,
    identity: &'a IdentityEngine,
    rate_limiter: &'a Mutex<AuthRateLimiter>,
    tls_limiter: &'a Mutex<TlsHandshakeLimiter>,
    forward_pool: &'a ZenonPoolManager<PgForwardConn>,
    metrics: &'a WorkerReadMetrics,
    to_writer: &'a SpscRing<WriteReq>,
    plan_cache: &'a mut PlanCache,
    row_desc_cache: &'a mut HashMap<u64, PrebakedRowDesc>,
    pushed_to_writer: bool,
}

impl<'a> WorkerCtx<'a> {
    #[inline(always)]
    fn read_gate(&self) -> ReadGate<'a> {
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

#[inline]
fn query_error_sqlstate(err: &ZenonError) -> SqlState {
    match err {
        ZenonError::AuthFailed(_) => SqlState::InsufficientPrivilege,
        other => SqlState::from_zenon_error(other),
    }
}

fn rbac_ok_result(tag: &'static str) -> ExecResult {
    ExecResult {
        columns: Vec::new(),
        rows: Vec::new(),
        rows_affected: 0,
        command_tag: tag.into(),
        batches_yielded: 0,
    }
}

fn exec_show_roles(identity: &IdentityEngine, actor: &ActorContext) -> Result<ExecResult> {
    let roles = identity.list_visible_roles(actor)?;
    let rows = roles
        .into_iter()
        .map(|r| {
            vec![
                Value::Int64(i64::from(r.role_id.0)),
                Value::Text(if r.is_tenant { "tenant" } else { "global" }.into()),
                Value::Int64(i64::from(r.tenant_id)),
                Value::Text(r.role_name),
                Value::Text(format!("0x{:016x}", r.base_mask.0)),
            ]
        })
        .collect::<Vec<_>>();
    let count = rows.len() as u64;
    Ok(ExecResult {
        columns: vec![
            OutputCol {
                name: "role_id".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "scope".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "tenant_id".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "role_name".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "base_mask_hex".into(),
                col_type: ColType::Text,
            },
        ],
        rows,
        rows_affected: count,
        command_tag: "SHOW ROLES".into(),
        batches_yielded: 0,
    })
}

fn exec_show_users(identity: &IdentityEngine, actor: &ActorContext) -> Result<ExecResult> {
    let users = identity.list_visible_users(actor)?;
    let rows = users
        .into_iter()
        .map(|u| {
            vec![
                Value::Int64(i64::from(u.user_id.0)),
                Value::Int64(i64::from(u.tenant_id)),
                Value::Int64(i64::from(u.role_id.0)),
                Value::Text(u.username),
            ]
        })
        .collect::<Vec<_>>();
    let count = rows.len() as u64;
    Ok(ExecResult {
        columns: vec![
            OutputCol {
                name: "user_id".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "tenant_id".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "role_id".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "username".into(),
                col_type: ColType::Text,
            },
        ],
        rows,
        rows_affected: count,
        command_tag: "SHOW USERS".into(),
        batches_yielded: 0,
    })
}

fn identity_op_affected_tenant(identity: &IdentityEngine, op_bytes: &[u8]) -> Option<u32> {
    let Ok(op) = decode_identity_op(op_bytes) else {
        return None;
    };
    match op {
        IdentityOp::CreateRole {
            role_id, tenant_id, ..
        }
        | IdentityOp::DropRole { role_id, tenant_id }
        | IdentityOp::GrantPerm {
            role_id, tenant_id, ..
        }
        | IdentityOp::RevokePerm {
            role_id, tenant_id, ..
        }
        | IdentityOp::CreateUser {
            role_id, tenant_id, ..
        } => {
            if role_id.is_global() {
                None
            } else {
                Some(tenant_id)
            }
        }
        IdentityOp::DropUser { user_id } | IdentityOp::ResetPassword { user_id, .. } => {
            let snap = identity.snapshot_guard();
            snap.user_slot(user_id).and_then(|u| {
                if u.role_id.is_global() {
                    None
                } else {
                    Some(u.tenant_id)
                }
            })
        }
        IdentityOp::BindUserNamespace { ns_id, .. }
        | IdentityOp::UnbindUserNamespace { ns_id, .. }
        | IdentityOp::PurgeNamespaceBindings { ns_id } => Some(ns_id),
    }
}

fn parse_hex_32(hex: &str) -> Result<[u8; 32]> {
    let trimmed = hex.trim();
    let raw = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if raw.len() != 64 {
        return Err(ZenonError::InvalidArg(
            "AEAD key must be exactly 64 hex characters (32 bytes)".into(),
        ));
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

#[inline]
fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ZenonError::InvalidArg(
            "invalid hex character in key".into(),
        )),
    }
}

fn parse_backup_target_uri(
    uri: &str,
    s3_access: Option<&str>,
    s3_secret: Option<&str>,
    s3_region: Option<&str>,
) -> Result<BackupTargetKind> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err(ZenonError::InvalidArg(
            "backup target URI must not be empty".into(),
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("file://") {
        if rest.is_empty() {
            return Err(ZenonError::InvalidArg(
                "file:// backup target path is empty".into(),
            ));
        }
        return Ok(BackupTargetKind::LocalFs {
            path: rest.to_owned(),
        });
    }
    let s3_parsed = if let Some(rest) = trimmed.strip_prefix("s3://") {
        Some((rest, true))
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        Some((rest, true))
    } else {
        trimmed.strip_prefix("http://").map(|rest| (rest, false))
    };
    if let Some((rest, use_tls)) = s3_parsed {
        let (endpoint, path_part) = rest.split_once('/').ok_or_else(|| {
            ZenonError::InvalidArg(
                "S3 target URI requires <host[:port]>/<bucket>[/<prefix>]".into(),
            )
        })?;
        if endpoint.is_empty() {
            return Err(ZenonError::InvalidArg(
                "S3 target URI missing endpoint host".into(),
            ));
        }
        let (bucket, prefix_raw) = path_part.split_once('/').unwrap_or((path_part, ""));
        if bucket.is_empty() {
            return Err(ZenonError::InvalidArg(
                "S3 target URI missing bucket name".into(),
            ));
        }
        let access_key = s3_access
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ZenonError::InvalidArg("S3 backup target requires S3_ACCESS".into()))?;
        let secret_key = s3_secret
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ZenonError::InvalidArg("S3 backup target requires S3_SECRET".into()))?;
        let region = s3_region.filter(|s| !s.is_empty()).unwrap_or("us-east-1");
        return Ok(BackupTargetKind::S3 {
            endpoint: endpoint.to_owned(),
            bucket: bucket.to_owned(),
            prefix: prefix_raw.trim_matches('/').to_owned(),
            region: region.to_owned(),
            access_key: access_key.to_owned(),
            secret_key: secret_key.to_owned(),
            use_tls,
        });
    }
    if trimmed.contains("://") {
        return Err(ZenonError::InvalidArg(format!(
            "unsupported backup target scheme in '{trimmed}'"
        )));
    }
    Ok(BackupTargetKind::LocalFs {
        path: trimmed.to_owned(),
    })
}

fn check_snapshot_ns_access(
    identity: &IdentityEngine,
    auth_is_identity: bool,
    session_ns: NamespaceId,
    actor: &ActorContext,
    target_ns_id: u32,
    require_write: bool,
) -> Result<()> {
    if !auth_is_identity {
        return Ok(());
    }
    let id_snap = identity.snapshot_guard();
    let target_cache = id_snap
        .resolve_session_for_namespace(actor.user_id, target_ns_id)
        .map_err(|_| ZenonError::NotFound("namespace not found".into()))?;
    if !require_write {
        return Ok(());
    }
    if session_ns.0 == target_ns_id || session_ns.is_system() {
        let ok = target_cache.base_mask.contains_all(PermMask::CREATE_TABLE)
            || target_cache.base_mask.contains_all(PermMask::SYSTEM_ADMIN);
        if ok {
            return Ok(());
        }
    }
    Err(ZenonError::AuthFailed("permission denied".into()))
}

fn check_backup_profile_admin(
    identity: &IdentityEngine,
    auth_is_identity: bool,
    session_ns: NamespaceId,
    actor: &ActorContext,
) -> Result<()> {
    if !auth_is_identity {
        return Ok(());
    }
    if !session_ns.is_system() {
        return Err(ZenonError::AuthFailed(
            "backup profiles require system namespace".into(),
        ));
    }
    let id_snap = identity.snapshot_guard();
    let sys_cache = id_snap
        .resolve_session_for_namespace(actor.user_id, SYSTEM_NS_ID)
        .map_err(|_| ZenonError::AuthFailed("permission denied".into()))?;
    if !sys_cache.base_mask.contains_all(PermMask::BACKUP_ADMIN)
        && !sys_cache.base_mask.contains_all(PermMask::SYSTEM_ADMIN)
    {
        return Err(ZenonError::AuthFailed("permission denied".into()));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn exec_namespace_ddl_standalone(
    identity: &IdentityEngine,
    engine: &mut ZenonEngine<LinuxKernelEnv>,
    pool: &ZenonPoolManager<PgForwardConn>,
    backup_profiles: &Mutex<BackupProfileRegistry>,
    backup_profiles_redacted: &ArcSwap<Vec<RedactedBackupProfile>>,
    auth_is_identity: bool,
    session_ns: NamespaceId,
    actor: &ActorContext,
    stmt: &Statement,
) -> Result<(ExecResult, bool)> {
    match stmt {
        Statement::CreateNamespace(s) => {
            let default_q = NamespaceQuota::default();
            let quota = NamespaceQuota {
                max_ram_bytes: s
                    .max_ram_mb
                    .map_or(default_q.max_ram_bytes, |mb| mb.saturating_mul(1024 * 1024)),
                max_disk_bytes: s.max_disk_mb.map_or(default_q.max_disk_bytes, |mb| {
                    mb.saturating_mul(1024 * 1024)
                }),
                max_conns: s.max_conns.unwrap_or(default_q.max_conns),
                _pad: 0,
                max_wal_bytes_per_sec: default_q.max_wal_bytes_per_sec,
            };
            let meta = engine.create_namespace(&s.name, s.ns_id, quota)?;
            if auth_is_identity {
                let bind_role = if actor.user_id == UserId::ROOT_USER_ID {
                    RoleId::ROOT
                } else {
                    actor.role_id
                };
                let ep = identity.bind_namespace_creator(actor.user_id, meta.ns_id, bind_role)?;
                pool.on_identity_epoch_change(ep, Some(meta.ns_id));
            }
            Ok((rbac_ok_result("CREATE NAMESPACE"), true))
        }
        Statement::DropNamespace { name, if_exists } => {
            let dropped = engine.drop_namespace(name, *if_exists)?;
            if let Some(ns_id) = dropped {
                pool.poison_namespace(ns_id);
                if auth_is_identity {
                    let ep = identity.purge_namespace_bindings(ns_id.0)?;
                    pool.on_identity_epoch_change(ep, Some(ns_id.0));
                }
            }
            Ok((rbac_ok_result("DROP NAMESPACE"), dropped.is_some()))
        }
        Statement::SnapshotNamespace { ns_name, snap_name } => {
            let ns_id = engine
                .namespace_id_by_name(ns_name)
                .ok_or_else(|| ZenonError::NotFound(format!("namespace '{ns_name}' not found")))?;
            check_snapshot_ns_access(identity, auth_is_identity, session_ns, actor, ns_id, true)?;
            engine.snapshot_namespace(NamespaceId(ns_id), snap_name)?;
            Ok((rbac_ok_result("SNAPSHOT NAMESPACE"), true))
        }
        Statement::ShowSnapshots { ns_name } => {
            let (target_ns_id, resolved_name) = match ns_name {
                Some(name) => {
                    let id = engine.namespace_id_by_name(name).ok_or_else(|| {
                        ZenonError::NotFound(format!("namespace '{name}' not found"))
                    })?;
                    (id, name.to_ascii_lowercase())
                }
                None => {
                    let id = session_ns.0;
                    let name = engine
                        .list_namespaces()
                        .into_iter()
                        .find(|n| n.ns_id == id)
                        .map_or_else(|| format!("ns_{id}"), |n| n.name);
                    (id, name)
                }
            };
            check_snapshot_ns_access(
                identity,
                auth_is_identity,
                session_ns,
                actor,
                target_ns_id,
                false,
            )?;
            let snaps = engine.list_namespace_snapshots(NamespaceId(target_ns_id))?;
            let cols = vec![
                OutputCol {
                    name: "namespace".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "snapshot_name".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "manifest_gen".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "pax_file_count".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "total_bytes".into(),
                    col_type: ColType::Int64,
                },
            ];
            let rows: Vec<Vec<Value>> = snaps
                .into_iter()
                .map(|s| {
                    vec![
                        Value::Text(resolved_name.clone()),
                        Value::Text(s.name),
                        Value::Int64(s.manifest_gen as i64),
                        Value::Int64(s.pax_file_count as i64),
                        Value::Int64(s.total_bytes as i64),
                    ]
                })
                .collect();
            let count = rows.len() as u64;
            Ok((
                ExecResult {
                    columns: cols,
                    rows,
                    rows_affected: count,
                    command_tag: format!("SELECT {count}"),
                    batches_yielded: 0,
                },
                false,
            ))
        }
        Statement::RollbackSnapshot { ns_name, snap_name } => {
            let ns_id = engine
                .namespace_id_by_name(ns_name)
                .ok_or_else(|| ZenonError::NotFound(format!("namespace '{ns_name}' not found")))?;
            check_snapshot_ns_access(identity, auth_is_identity, session_ns, actor, ns_id, true)?;
            engine.rollback_namespace_snapshot(NamespaceId(ns_id), snap_name)?;
            Ok((rbac_ok_result("ROLLBACK NAMESPACE"), true))
        }
        Statement::CloneNamespace {
            src_ns,
            snap_name,
            dst_ns,
        } => {
            let src_ns_id = engine
                .namespace_id_by_name(src_ns)
                .ok_or_else(|| ZenonError::NotFound(format!("namespace '{src_ns}' not found")))?;
            check_snapshot_ns_access(
                identity,
                auth_is_identity,
                session_ns,
                actor,
                src_ns_id,
                true,
            )?;
            let dst_ns_id =
                engine.clone_namespace_snapshot(NamespaceId(src_ns_id), snap_name, dst_ns)?;
            if auth_is_identity {
                let bind_role = if actor.user_id == UserId::ROOT_USER_ID {
                    RoleId::ROOT
                } else {
                    actor.role_id
                };
                let ep = identity.bind_namespace_creator(actor.user_id, dst_ns_id.0, bind_role)?;
                pool.on_identity_epoch_change(ep, Some(dst_ns_id.0));
            }
            Ok((rbac_ok_result("CLONE NAMESPACE"), true))
        }
        Statement::DropSnapshot { ns_name, snap_name } => {
            let ns_id = engine
                .namespace_id_by_name(ns_name)
                .ok_or_else(|| ZenonError::NotFound(format!("namespace '{ns_name}' not found")))?;
            check_snapshot_ns_access(identity, auth_is_identity, session_ns, actor, ns_id, true)?;
            engine.drop_namespace_snapshot(NamespaceId(ns_id), snap_name)?;
            Ok((rbac_ok_result("DROP SNAPSHOT"), false))
        }
        Statement::CreateBackupProfile {
            name,
            target_uri,
            aead_key_hex,
            s3_access,
            s3_secret,
            s3_region,
            pitr_enabled,
            timeout_ms,
        } => {
            check_backup_profile_admin(identity, auth_is_identity, session_ns, actor)?;
            let target = parse_backup_target_uri(
                target_uri,
                s3_access.as_deref(),
                s3_secret.as_deref(),
                s3_region.as_deref(),
            )?;
            let aead_key = match aead_key_hex.as_deref() {
                Some(h) => Some(parse_hex_32(h)?),
                None => None,
            };
            let profile = BackupProfile {
                name: name.to_ascii_lowercase(),
                target,
                aead_key,
                zstd_level: 3,
                chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
                pitr_enabled: *pitr_enabled,
                archive_timeout_ms: timeout_ms.unwrap_or(DEFAULT_ARCHIVE_TIMEOUT_MS),
                archive_max_ram_bytes: DEFAULT_ARCHIVE_MAX_RAM_BYTES,
                created_at_ms: CoreClock::wall_ms(),
            };
            let mut reg = backup_profiles.lock().unwrap_or_else(|e| e.into_inner());
            reg.upsert(profile)?;
            backup_profiles_redacted.store(Arc::new(reg.list_redacted()));
            Ok((rbac_ok_result("CREATE BACKUP PROFILE"), false))
        }
        Statement::DropBackupProfile { name } => {
            check_backup_profile_admin(identity, auth_is_identity, session_ns, actor)?;
            let mut reg = backup_profiles.lock().unwrap_or_else(|e| e.into_inner());
            let removed = reg.remove(&name.to_ascii_lowercase())?;
            if !removed {
                return Err(ZenonError::NotFound(format!(
                    "backup profile '{name}' not found"
                )));
            }
            backup_profiles_redacted.store(Arc::new(reg.list_redacted()));
            Ok((rbac_ok_result("DROP BACKUP PROFILE"), false))
        }
        _ => Err(ZenonError::InvalidSql(
            "unsupported namespace DDL statement".into(),
        )),
    }
}

fn exec_rbac_ddl_standalone(
    identity: &IdentityEngine,
    engine: &ZenonEngine<LinuxKernelEnv>,
    pool: &ZenonPoolManager<PgForwardConn>,
    actor: &ActorContext,
    stmt: &Statement,
) -> Result<ExecResult> {
    match stmt {
        Statement::CreateRole(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let (rid, ep) =
                identity.create_role(actor, &s.name, s.is_tenant, tenant_id, s.level, mask)?;
            let affected = if rid.is_global() {
                None
            } else {
                Some(tenant_id)
            };
            pool.on_identity_epoch_change(ep, affected);
            Ok(rbac_ok_result("CREATE ROLE"))
        }
        Statement::DropRole(s) => {
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let ep = identity.drop_role(actor, role_id, tenant_id)?;
            let affected = if role_id.is_global() {
                None
            } else {
                Some(tenant_id)
            };
            pool.on_identity_epoch_change(ep, affected);
            Ok(rbac_ok_result("DROP ROLE"))
        }
        Statement::CreateUser(s) => {
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                actor.tenant_id
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.role_name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let (_, ep) =
                identity.create_user(actor, &s.username, &s.password, role_id, tenant_id)?;
            let affected = if role_id.is_global() {
                None
            } else {
                Some(tenant_id)
            };
            pool.on_identity_epoch_change(ep, affected);
            Ok(rbac_ok_result("CREATE USER"))
        }
        Statement::DropUser { username } => {
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let affected = snap.user_slot(user_id).and_then(|u| {
                if u.role_id.is_global() {
                    None
                } else {
                    Some(u.tenant_id)
                }
            });
            let ep = identity.drop_user(actor, user_id)?;
            pool.on_identity_epoch_change(ep, affected);
            Ok(rbac_ok_result("DROP USER"))
        }
        Statement::Grant(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.role_name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let table_id = match &s.table {
                Some(t) => Some(
                    engine
                        .table_id_by_name_in_ns(NamespaceId(actor.tenant_id), t)
                        .ok_or_else(|| {
                            ZenonError::NotFound(format!("table '{t}' does not exist"))
                        })?,
                ),
                None => None,
            };
            let ep = identity.grant_perm(actor, role_id, tenant_id, table_id, mask)?;
            let affected = if role_id.is_global() {
                None
            } else {
                Some(tenant_id)
            };
            pool.on_identity_epoch_change(ep, affected);
            Ok(rbac_ok_result("GRANT"))
        }
        Statement::Revoke(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.role_name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let table_id = match &s.table {
                Some(t) => Some(
                    engine
                        .table_id_by_name_in_ns(NamespaceId(actor.tenant_id), t)
                        .ok_or_else(|| {
                            ZenonError::NotFound(format!("table '{t}' does not exist"))
                        })?,
                ),
                None => None,
            };
            let ep = identity.revoke_perm(actor, role_id, tenant_id, table_id, mask)?;
            let affected = if role_id.is_global() {
                None
            } else {
                Some(tenant_id)
            };
            pool.on_identity_epoch_change(ep, affected);
            Ok(rbac_ok_result("REVOKE"))
        }
        Statement::ResetPassword { username, password } => {
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let affected = snap.user_slot(user_id).and_then(|u| {
                if u.role_id.is_global() {
                    None
                } else {
                    Some(u.tenant_id)
                }
            });
            let ep = identity.reset_password(actor, user_id, password)?;
            pool.on_identity_epoch_change(ep, affected);
            Ok(rbac_ok_result("ALTER USER"))
        }
        Statement::BindUserNamespace {
            ns_name,
            role_name,
            username,
        } => {
            let ns_id = engine
                .namespace_id_by_name(ns_name)
                .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let role_id = snap
                .resolve_role_id(role_name, Some(ns_id))
                .or_else(|| snap.resolve_role_id(role_name, None))
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let ep = identity.bind_user_namespace(actor, user_id, ns_id, role_id)?;
            pool.on_identity_epoch_change(ep, Some(ns_id));
            Ok(rbac_ok_result("GRANT NAMESPACE"))
        }
        Statement::UnbindUserNamespace { ns_name, username } => {
            let ns_id = engine
                .namespace_id_by_name(ns_name)
                .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let ep = identity.unbind_user_namespace(actor, user_id, ns_id)?;
            pool.on_identity_epoch_change(ep, Some(ns_id));
            Ok(rbac_ok_result("REVOKE NAMESPACE"))
        }
        _ => Err(ZenonError::InvalidSql("unsupported RBAC statement".into())),
    }
}

fn prepare_rbac_ddl_op(
    identity: &IdentityEngine,
    engine: &ZenonEngine<LinuxKernelEnv>,
    actor: &ActorContext,
    stmt: &Statement,
) -> Result<(Vec<u8>, &'static str)> {
    match stmt {
        Statement::CreateRole(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let (_, op) = identity.prepare_create_role(
                actor,
                &s.name,
                s.is_tenant,
                tenant_id,
                s.level,
                mask,
            )?;
            Ok((op, "CREATE ROLE"))
        }
        Statement::DropRole(s) => {
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let op = identity.prepare_drop_role(actor, role_id, tenant_id)?;
            Ok((op, "DROP ROLE"))
        }
        Statement::CreateUser(s) => {
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                actor.tenant_id
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.role_name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let (_, op) = identity.prepare_create_user(
                actor,
                &s.username,
                &s.password,
                role_id,
                tenant_id,
            )?;
            Ok((op, "CREATE USER"))
        }
        Statement::DropUser { username } => {
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let op = identity.prepare_drop_user(actor, user_id)?;
            Ok((op, "DROP USER"))
        }
        Statement::Grant(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.role_name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let table_id = match &s.table {
                Some(t) => Some(
                    engine
                        .table_id_by_name_in_ns(NamespaceId(actor.tenant_id), t)
                        .ok_or_else(|| {
                            ZenonError::NotFound(format!("table '{t}' does not exist"))
                        })?,
                ),
                None => None,
            };
            let op = identity.prepare_grant_perm(actor, role_id, tenant_id, table_id, mask)?;
            Ok((op, "GRANT"))
        }
        Statement::Revoke(s) => {
            let mask = PermMask::parse_perm_list(&s.perms)?;
            let tenant_id = if s.is_tenant {
                s.tenant_id.unwrap_or(actor.tenant_id)
            } else {
                0
            };
            let lookup = s.is_tenant.then_some(tenant_id);
            let snap = identity.snapshot();
            let role_id = snap
                .resolve_role_id(&s.role_name, lookup)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let table_id = match &s.table {
                Some(t) => Some(
                    engine
                        .table_id_by_name_in_ns(NamespaceId(actor.tenant_id), t)
                        .ok_or_else(|| {
                            ZenonError::NotFound(format!("table '{t}' does not exist"))
                        })?,
                ),
                None => None,
            };
            let op = identity.prepare_revoke_perm(actor, role_id, tenant_id, table_id, mask)?;
            Ok((op, "REVOKE"))
        }
        Statement::ResetPassword { username, password } => {
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let op = identity.prepare_reset_password(actor, user_id, password)?;
            Ok((op, "ALTER USER"))
        }
        Statement::BindUserNamespace {
            ns_name,
            role_name,
            username,
        } => {
            let ns_id = engine
                .namespace_id_by_name(ns_name)
                .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let role_id = snap
                .resolve_role_id(role_name, Some(ns_id))
                .or_else(|| snap.resolve_role_id(role_name, None))
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
            let op = identity.prepare_bind_user_namespace(actor, user_id, ns_id, role_id)?;
            Ok((op, "GRANT NAMESPACE"))
        }
        Statement::UnbindUserNamespace { ns_name, username } => {
            let ns_id = engine
                .namespace_id_by_name(ns_name)
                .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
            let snap = identity.snapshot();
            let user_id = snap
                .resolve_user_id(username)
                .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
            let op = identity.prepare_unbind_user_namespace(actor, user_id, ns_id)?;
            Ok((op, "REVOKE NAMESPACE"))
        }
        _ => Err(ZenonError::InvalidSql("unsupported RBAC statement".into())),
    }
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
fn run_writer_core(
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

enum L4ConnIo {
    Plain(TcpStream),
    TlsHandshaking {
        sock: TcpStream,
        conn: Box<rustls::ServerConnection>,
        epoch: u64,
    },
    Tls(TlsStream),
}

impl L4ConnIo {
    #[inline(always)]
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Plain(s) => s.as_raw_fd(),
            Self::TlsHandshaking { sock, .. } => sock.as_raw_fd(),
            Self::Tls(s) => s.as_raw_fd(),
        }
    }

    #[inline(always)]
    fn wants_tls_write(&self) -> bool {
        match self {
            Self::Plain(_) | Self::Tls(TlsStream::Ktls(_)) => false,
            Self::TlsHandshaking { conn, .. } => conn.wants_write(),
            Self::Tls(TlsStream::UserspaceServer(s)) => s.conn.wants_write(),
            Self::Tls(TlsStream::UserspaceClient(s)) => s.conn.wants_write(),
        }
    }
}

struct L4Conn {
    io: L4ConnIo,
    tls_meta: TlsSessionMeta,
    generation: u32,
    peer_ip: IpAddr,
    l4_identity: SessionIdentityCache,
    l4_authenticated: bool,
    read_buf: Vec<u8>,
    read_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    awaiting_writer: bool,
    closing: bool,
}

impl L4Conn {
    #[inline(always)]
    fn unread(&self) -> &[u8] {
        &self.read_buf[self.read_pos..]
    }

    #[inline(always)]
    fn consume_read(&mut self, n: usize) {
        self.read_pos += n;
        if self.read_pos >= self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= 4096 {
            self.read_buf.drain(..self.read_pos);
            self.read_pos = 0;
        }
    }

    #[inline(always)]
    fn has_pending_write(&self) -> bool {
        self.write_pos < self.write_buf.len() || self.io.wants_tls_write()
    }
}

struct L4ConnSlab {
    slots: Vec<Option<L4Conn>>,
    free_list: Vec<u32>,
    next_gen: u32,
    active: usize,
    max_conns: usize,
}

impl L4ConnSlab {
    fn new(max_conns: usize) -> Self {
        Self {
            slots: Vec::with_capacity(max_conns.min(64)),
            free_list: Vec::new(),
            next_gen: 1,
            active: 0,
            max_conns,
        }
    }

    #[inline(always)]
    fn active_count(&self) -> usize {
        self.active
    }

    fn allocate(
        &mut self,
        io: L4ConnIo,
        peer_ip: IpAddr,
        require_auth: bool,
        init_epoch: u64,
    ) -> Option<ConnHandle> {
        if self.active >= self.max_conns {
            return None;
        }
        let generation = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        let conn = L4Conn {
            io,
            tls_meta: TlsSessionMeta::default(),
            generation,
            peer_ip,
            l4_identity: SessionIdentityCache::root(init_epoch),
            l4_authenticated: !require_auth,
            read_buf: Vec::with_capacity(CHUNK_SLOT_BYTES),
            read_pos: 0,
            write_buf: Vec::with_capacity(CHUNK_SLOT_BYTES),
            write_pos: 0,
            awaiting_writer: false,
            closing: false,
        };
        let index = if let Some(idx) = self.free_list.pop() {
            self.slots[idx as usize] = Some(conn);
            idx
        } else {
            let idx = self.slots.len() as u32;
            self.slots.push(Some(conn));
            idx
        };
        self.active += 1;
        Some(ConnHandle { index, generation })
    }

    #[inline(always)]
    fn get(&self, h: ConnHandle) -> Option<&L4Conn> {
        self.slots
            .get(h.index as usize)?
            .as_ref()
            .filter(|c| c.generation == h.generation)
    }

    #[inline(always)]
    fn get_mut(&mut self, h: ConnHandle) -> Option<&mut L4Conn> {
        self.slots
            .get_mut(h.index as usize)?
            .as_mut()
            .filter(|c| c.generation == h.generation)
    }

    fn release(&mut self, h: ConnHandle) -> bool {
        let Some(slot) = self.slots.get_mut(h.index as usize) else {
            return false;
        };
        if slot.as_ref().is_some_and(|c| c.generation == h.generation) {
            let _ = slot.take();
            self.active = self.active.saturating_sub(1);
            self.free_list.push(h.index);
            return true;
        }
        false
    }

    fn take_for_upgrade(&mut self, h: ConnHandle) -> Option<L4Conn> {
        let slot = self.slots.get_mut(h.index as usize)?;
        if slot.as_ref().is_some_and(|c| c.generation == h.generation) {
            return slot.take();
        }
        None
    }

    fn restore_taken(&mut self, h: ConnHandle, conn: L4Conn) {
        if let Some(slot) = self.slots.get_mut(h.index as usize) {
            *slot = Some(conn);
        }
    }

    fn finish_release_taken(&mut self, h: ConnHandle) {
        self.active = self.active.saturating_sub(1);
        self.free_list.push(h.index);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_frontline_worker(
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

fn push_to_writer_ring(ring: &SpscRing<WriteReq>, mut req: WriteReq) {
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

fn handle_writer_reply(
    reply: WriteReply,
    slab: &mut ConnSlab,
    aux_map: &mut HashMap<u32, ConnAux>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    let Some(slot) = slab.get_mut(reply.handle) else {
        if let Some(tx_id) = reply.conn_tx {
            push_to_writer_ring(ctx.to_writer, WriteReq::AbortTx { tx_id });
            ctx.pushed_to_writer = true;
        }
        return false;
    };
    let aux = aux_map.entry(reply.handle.index).or_default();

    if slot.inflight_query {
        ctx.admission
            .release_query(slot.tenant_id, slot.reserved_mem_bytes);
        slot.inflight_query = false;
        slot.reserved_mem_bytes = 0;
    }
    aux.awaiting_writer = false;

    match reply.meta {
        ReplyMeta::Simple => {
            match reply.result {
                Ok(exec) => {
                    slot.tx_id = reply.conn_tx.unwrap_or(TxId(0));
                    slot.state = if reply.conn_tx.is_some() {
                        ConnState::InTx
                    } else {
                        ConnState::Idle
                    };
                    if !exec.columns.is_empty() {
                        let epoch = ctx.read_snapshot.load().epoch;
                        prebaked_row_desc_cached(ctx.row_desc_cache, epoch, &exec.columns, &[])
                            .write_to(&mut slot.write_buf);
                        for row in &exec.rows {
                            encode_data_row(row, &[], &mut slot.write_buf);
                        }
                    }
                    encode_command_complete(&exec.command_tag, &mut slot.write_buf);
                }
                Err(e) => {
                    update_tx_state_from_reply(slot, reply.conn_tx, reply.tx_still_pending);
                    encode_error_response(
                        "ERROR",
                        query_error_sqlstate(&e),
                        &e.to_string(),
                        None,
                        &mut slot.write_buf,
                    );
                    aux.pending_simple.clear();
                }
            }
            drive_pending_simple(reply.handle, slot, aux, ctx);
        }
        ReplyMeta::Extended {
            portal_name,
            result_formats,
            max_rows,
        } => match reply.result {
            Ok(exec) => {
                slot.tx_id = reply.conn_tx.unwrap_or(TxId(0));
                slot.state = if reply.conn_tx.is_some() {
                    ConnState::InTx
                } else {
                    ConnState::Idle
                };
                let limit = if max_rows == 0 {
                    exec.rows.len()
                } else {
                    (max_rows as usize).min(exec.rows.len())
                };
                for row in &exec.rows[..limit] {
                    encode_data_row(row, &result_formats, &mut slot.write_buf);
                }
                if max_rows > 0 && exec.rows.len() > limit {
                    encode_portal_suspended(&mut slot.write_buf);
                } else {
                    if let Some(p) = slot.portals.get_mut(&portal_name) {
                        p.completed = true;
                    }
                    encode_command_complete(&exec.command_tag, &mut slot.write_buf);
                }
            }
            Err(e) => {
                update_tx_state_from_reply(slot, reply.conn_tx, reply.tx_still_pending);
                encode_error_response(
                    "ERROR",
                    query_error_sqlstate(&e),
                    &e.to_string(),
                    None,
                    &mut slot.write_buf,
                );
                aux.extended_skip_until_sync = true;
            }
        },
        ReplyMeta::L4 { .. } => return false,
    }

    if !aux.closing && !aux.awaiting_writer {
        process_conn_frames(reply.handle, slot, aux, ctx);
    }

    if flush_conn(slot, aux).is_err() {
        aux.closing = true;
        return true;
    }
    false
}

fn peer_ip_from_sockaddr(storage: &libc::sockaddr_storage) -> IpAddr {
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

fn accept_pending(
    listen_fd: i32,
    slab: &mut ConnSlab,
    aux_map: &mut HashMap<u32, ConnAux>,
    active_handles: &mut Vec<ConnHandle>,
    next_pid: &mut i32,
) {
    loop {
        // SAFETY: sockaddr_storage is a plain C struct safe to zero-initialize.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut addr_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: listen_fd is a valid non-blocking listening socket; storage/addr_len are valid out-params.
        let client_fd = unsafe {
            libc::accept4(
                listen_fd,
                (&raw mut storage).cast::<libc::sockaddr>(),
                &raw mut addr_len,
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            )
        };
        if client_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::Interrupted
            {
                break;
            }
            break;
        }
        tune_accepted_socket(client_fd);
        let peer_ip = peer_ip_from_sockaddr(&storage);
        let pid = *next_pid;
        *next_pid = next_pid.wrapping_add(1);
        let cancel_key = CancelKey {
            process_id: pid,
            secret_key: pid.wrapping_mul(0x045d_9f3b),
        };
        if let Some(handle) = slab.allocate(client_fd, cancel_key) {
            if let Some(slot) = slab.get_mut(handle) {
                slot.peer_ip = peer_ip;
            }
            aux_map.insert(handle.index, ConnAux::default());
            active_handles.push(handle);
        } else {
            let mut err_buf = Vec::with_capacity(128);
            encode_error_response(
                "FATAL",
                SqlState::TooManyConnections,
                "connection slab exhausted",
                None,
                &mut err_buf,
            );
            let _ = write_fd_nonblocking(client_fd, &err_buf);
            // SAFETY: client_fd is freshly accepted and not owned elsewhere.
            unsafe {
                libc::close(client_fd);
            }
        }
    }
}

fn drive_connection(
    handle: ConnHandle,
    revents: i16,
    slab: &mut ConnSlab,
    aux_map: &mut HashMap<u32, ConnAux>,
    ctx: &mut WorkerCtx<'_>,
    read_scratch: &mut [u8],
) -> bool {
    let Some(slot) = slab.get_mut(handle) else {
        return true;
    };
    let aux = aux_map.entry(handle.index).or_default();

    if (revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
        return true;
    }

    let mut peer_eof = false;
    if (revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
        match read_conn(slot, aux, ctx, read_scratch) {
            Ok(true) => peer_eof = true,
            Ok(false) => {}
            Err(_) => return true,
        }
    }

    if !aux.closing && !aux.awaiting_writer {
        process_conn_frames(handle, slot, aux, ctx);
    }

    if flush_conn(slot, aux).is_err() {
        return true;
    }

    if aux.closing
        && !aux.awaiting_writer
        && slot.write_buf.is_empty()
        && !aux.tls.as_ref().is_some_and(|t| t.wants_write())
    {
        return true;
    }

    peer_eof && !aux.awaiting_writer && slot.unread().is_empty() && slot.write_buf.is_empty()
}

fn read_conn(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &WorkerCtx<'_>,
    scratch: &mut [u8],
) -> Result<bool> {
    let fd = slot.fd;
    loop {
        // SAFETY: fd is valid and scratch is writable.
        let n = unsafe {
            libc::recv(
                fd,
                scratch.as_mut_ptr().cast::<libc::c_void>(),
                scratch.len(),
                0,
            )
        };
        if n == 0 {
            return Ok(true);
        }
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(false);
            }
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ZenonError::Io(err));
        }

        let got = &scratch[..n as usize];
        if let Some(tls) = aux.tls.as_mut() {
            let mut cursor = std::io::Cursor::new(got);
            while (cursor.position() as usize) < got.len() {
                tls.read_tls(&mut cursor)
                    .map_err(|e| ZenonError::WireProtocol(format!("tls read: {e}")))?;
                if let Err(e) = tls.process_new_packets() {
                    let mut alert = Vec::new();
                    while tls.wants_write() && tls.write_tls(&mut alert).is_ok() {}
                    if !alert.is_empty() {
                        let _ = write_fd_nonblocking(fd, &alert);
                    }
                    if !aux.tls_handshake_done && ctx.cfg.pg_tls.is_some() {
                        ctx.tls_limiter
                            .lock()
                            .unwrap_or_else(|err| err.into_inner())
                            .record_failure(slot.peer_ip, CoreClock::wall_ms());
                    }
                    return Err(ZenonError::WireProtocol(format!("tls handshake: {e}")));
                }
                if !aux.tls_handshake_done && !tls.is_handshaking() {
                    aux.tls_handshake_done = true;
                    if let Some(pg_tls) = &ctx.cfg.pg_tls {
                        let parsed = match tls.peer_certificates().and_then(|c| c.first()) {
                            Some(leaf) => Some(parse_peer_cert_der(leaf.as_ref())?),
                            None => None,
                        };
                        if let Some(ref pc) = parsed {
                            if pg_tls.is_serial_revoked(&pc.serial) {
                                ctx.tls_limiter
                                    .lock()
                                    .unwrap_or_else(|err| err.into_inner())
                                    .record_failure(slot.peer_ip, CoreClock::wall_ms());
                                return Err(ZenonError::AuthFailed("certificate revoked".into()));
                            }
                            aux.tls_meta =
                                TlsSessionMeta::new(aux.tls_meta.cached_tls_epoch, Some(pc));
                            aux.tls_cert_user = pc.extract_identity_username().map(str::to_owned);
                        }
                        ctx.tls_limiter
                            .lock()
                            .unwrap_or_else(|err| err.into_inner())
                            .record_success(slot.peer_ip);
                    }
                }
                let mut plain = [0u8; 4096];
                loop {
                    match tls.reader().read(&mut plain) {
                        Ok(0) => break,
                        Ok(m) => slot.append_read(&plain[..m]),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(ZenonError::Io(e)),
                    }
                }
            }
        } else {
            slot.append_read(got);
        }
    }
}

fn flush_conn(slot: &mut ConnSlot, aux: &mut ConnAux) -> Result<()> {
    if let Some(tls) = aux.tls.as_mut() {
        if !slot.write_buf.is_empty() {
            tls.writer()
                .write_all(&slot.write_buf)
                .map_err(|e| ZenonError::WireProtocol(format!("tls write: {e}")))?;
            slot.write_buf.clear();
        }
        let mut encrypted = Vec::new();
        while tls.wants_write() {
            tls.write_tls(&mut encrypted)
                .map_err(|e| ZenonError::WireProtocol(format!("tls flush: {e}")))?;
        }
        if !encrypted.is_empty() {
            let written = write_fd_nonblocking(slot.fd, &encrypted)?;
            if written < encrypted.len() {
                return Err(ZenonError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "partial tls socket write",
                )));
            }
        }
        return Ok(());
    }

    while !slot.write_buf.is_empty() {
        let written = write_fd_nonblocking(slot.fd, &slot.write_buf)?;
        if written == 0 {
            break;
        }
        slot.write_buf.drain(..written);
    }
    Ok(())
}

fn write_fd_nonblocking(fd: i32, data: &[u8]) -> Result<usize> {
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

fn close_connection(
    handle: ConnHandle,
    slab: &mut ConnSlab,
    aux_map: &mut HashMap<u32, ConnAux>,
    admission: &SharedAdmission,
    to_writer: &SpscRing<WriteReq>,
) -> bool {
    let Some(slot) = slab.get_mut(handle) else {
        return false;
    };
    let fd = slot.fd;
    let tx_id = slot.tx_id;
    let mut sent_abort = false;
    if tx_id.0 != 0 {
        push_to_writer_ring(to_writer, WriteReq::AbortTx { tx_id });
        sent_abort = true;
    }
    admission.release_conn_slot(slot);
    aux_map.remove(&handle.index);
    slab.release(handle);
    if fd >= 0 {
        // SAFETY: fd was uniquely owned by this ConnSlot.
        unsafe {
            libc::close(fd);
        }
    }
    sent_abort
}

fn process_conn_frames(
    handle: ConnHandle,
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &mut WorkerCtx<'_>,
) {
    loop {
        if aux.closing || aux.awaiting_writer {
            return;
        }
        if aux.in_simple_query {
            drive_pending_simple(handle, slot, aux, ctx);
            if aux.awaiting_writer {
                return;
            }
            continue;
        }

        if slot.state == ConnState::Startup {
            match decode_startup(slot.unread()) {
                Ok(None) => return,
                Ok(Some((pkt, consumed))) => {
                    slot.consume_read(consumed);
                    handle_startup_packet(slot, aux, ctx, pkt);
                }
                Err(e) => {
                    encode_error_response(
                        "FATAL",
                        SqlState::from_zenon_error(&e),
                        &e.to_string(),
                        None,
                        &mut slot.write_buf,
                    );
                    aux.closing = true;
                    return;
                }
            }
            continue;
        }

        let decoded = decode_frontend(slot.unread());
        let (msg, consumed) = match decoded {
            Ok(None) => return,
            Ok(Some(pair)) => pair,
            Err(e) => {
                encode_error_response(
                    "FATAL",
                    SqlState::from_zenon_error(&e),
                    &e.to_string(),
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            }
        };

        if slot.state == ConnState::Auth {
            match msg {
                FrontendMsg::Password(payload) => {
                    let payload_owned = payload.to_vec();
                    slot.consume_read(consumed);
                    match slot
                        .auth
                        .handle_password(&payload_owned, &mut slot.write_buf)
                    {
                        Ok(AuthOutcome::Continue) => {}
                        Ok(AuthOutcome::Authenticated) => {
                            if let Some((user_id, username)) = aux.pending_user.take() {
                                ctx.rate_limiter
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .record_success(&username, slot.peer_ip);
                                let id_snap = ctx.identity.snapshot_guard();
                                let rsnap = ctx.read_snapshot.load();
                                match resolve_login_session(
                                    &id_snap,
                                    &rsnap,
                                    user_id,
                                    aux.requested_ns.as_deref(),
                                ) {
                                    Ok((new_tid, cache)) => {
                                        if slot.admitted && slot.tenant_id != new_tid {
                                            ctx.admission.release_connection(slot.tenant_id);
                                            if let Err(adm_err) =
                                                ctx.admission.admit_connection(new_tid)
                                            {
                                                slot.admitted = false;
                                                adm_err.write_error_response(&mut slot.write_buf);
                                                aux.closing = true;
                                                return;
                                            }
                                            slot.tenant_id = new_tid;
                                        }
                                        slot.identity = cache;
                                        finish_authentication(slot);
                                    }
                                    Err(e) => {
                                        encode_error_response(
                                            "FATAL",
                                            SqlState::InvalidPassword,
                                            &e.to_string(),
                                            None,
                                            &mut slot.write_buf,
                                        );
                                        aux.closing = true;
                                        return;
                                    }
                                }
                            } else {
                                slot.identity = SessionIdentityCache::root(ctx.identity.epoch());
                                finish_authentication(slot);
                            }
                        }
                        Err(e) => {
                            if let Some((_, username)) = aux.pending_user.take() {
                                ctx.rate_limiter
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .record_failure(&username, slot.peer_ip, CoreClock::wall_ms());
                            }
                            encode_error_response(
                                "FATAL",
                                SqlState::from_zenon_error(&e),
                                &e.to_string(),
                                None,
                                &mut slot.write_buf,
                            );
                            aux.closing = true;
                            return;
                        }
                    }
                }
                FrontendMsg::Terminate => {
                    slot.consume_read(consumed);
                    aux.closing = true;
                    return;
                }
                _ => {
                    slot.consume_read(consumed);
                    encode_error_response(
                        "FATAL",
                        SqlState::ProtocolViolation,
                        "expected password message during authentication",
                        None,
                        &mut slot.write_buf,
                    );
                    aux.closing = true;
                    return;
                }
            }
            continue;
        }

        match msg {
            FrontendMsg::Terminate => {
                slot.consume_read(consumed);
                aux.closing = true;
                return;
            }
            FrontendMsg::Query(sql) => {
                let sql_owned = sql.to_owned();
                slot.consume_read(consumed);
                handle_simple_query(handle, slot, aux, ctx, &sql_owned);
            }
            FrontendMsg::Parse {
                name,
                query,
                param_oids,
            } => {
                let name = name.to_owned();
                let query = query.to_owned();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                handle_parse(slot, aux, ctx, name, query, param_oids);
            }
            FrontendMsg::Bind {
                portal,
                statement,
                param_formats,
                params,
                result_formats,
            } => {
                let portal = portal.to_owned();
                let statement = statement.to_owned();
                let params: Vec<Option<Vec<u8>>> =
                    params.into_iter().map(|p| p.map(|b| b.to_vec())).collect();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                handle_bind(
                    slot,
                    aux,
                    ctx,
                    portal,
                    statement,
                    param_formats,
                    params,
                    result_formats,
                );
            }
            FrontendMsg::Describe { kind, name } => {
                let name = name.to_owned();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                handle_describe(slot, aux, kind, &name);
            }
            FrontendMsg::Execute { portal, max_rows } => {
                let portal = portal.to_owned();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                handle_execute(handle, slot, aux, ctx, &portal, max_rows);
            }
            FrontendMsg::Close { kind, name } => {
                let name = name.to_owned();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                match kind {
                    TargetKind::Statement => {
                        slot.stmts.remove(&name);
                        aux.stmt_output_cols.remove(&name);
                    }
                    TargetKind::Portal => {
                        slot.portals.remove(&name);
                    }
                }
                encode_close_complete(&mut slot.write_buf);
            }
            FrontendMsg::Flush => {
                slot.consume_read(consumed);
                let _ = flush_conn(slot, aux);
            }
            FrontendMsg::Sync => {
                slot.consume_read(consumed);
                aux.extended_skip_until_sync = false;
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
            }
            FrontendMsg::Password(_)
            | FrontendMsg::CopyData(_)
            | FrontendMsg::CopyDone
            | FrontendMsg::CopyFail(_) => {
                slot.consume_read(consumed);
                encode_error_response(
                    "ERROR",
                    SqlState::FeatureNotSupported,
                    "unexpected message in current connection state",
                    None,
                    &mut slot.write_buf,
                );
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
            }
        }
    }
}

fn handle_startup_packet(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &WorkerCtx<'_>,
    pkt: StartupPacket,
) {
    match pkt {
        StartupPacket::SslRequest => {
            if let Some(pg_tls) = &ctx.cfg.pg_tls {
                let rate_ok = ctx
                    .tls_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .check_and_record_attempt(slot.peer_ip, CoreClock::wall_ms());
                if rate_ok.is_err() {
                    write_ssl_response(false, &mut slot.write_buf);
                    aux.closing = true;
                    return;
                }
                match pg_tls.new_nonblocking_server_conn() {
                    Ok((conn, epoch)) => {
                        write_ssl_response(true, &mut slot.write_buf);
                        let _ = flush_conn(slot, aux);
                        aux.tls = Some(conn);
                        aux.tls_meta = TlsSessionMeta::new(epoch, None);
                        aux.tls_handshake_done = false;
                        aux.tls_cert_user = None;
                        slot.tls_upgraded = true;
                    }
                    Err(e) => {
                        encode_error_response(
                            "FATAL",
                            SqlState::from_zenon_error(&e),
                            &e.to_string(),
                            None,
                            &mut slot.write_buf,
                        );
                        aux.closing = true;
                    }
                }
            } else if let Some(tls_cfg) = &ctx.cfg.tls_config {
                write_ssl_response(true, &mut slot.write_buf);
                let _ = flush_conn(slot, aux);
                match new_tls_server_connection(Arc::clone(tls_cfg)) {
                    Ok(conn) => {
                        aux.tls = Some(conn);
                        slot.tls_upgraded = true;
                    }
                    Err(e) => {
                        encode_error_response(
                            "FATAL",
                            SqlState::from_zenon_error(&e),
                            &e.to_string(),
                            None,
                            &mut slot.write_buf,
                        );
                        aux.closing = true;
                    }
                }
            } else {
                write_ssl_response(false, &mut slot.write_buf);
            }
        }
        StartupPacket::GssEncRequest => {
            write_ssl_response(false, &mut slot.write_buf);
        }
        StartupPacket::CancelRequest(_) => {
            aux.closing = true;
        }
        StartupPacket::Startup(params) => {
            handle_startup_auth(slot, aux, ctx, params);
        }
    }
}

fn extract_requested_namespace(params: &StartupParams) -> Option<String> {
    if let Some((_, v)) = params
        .extra
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("namespace") || k.eq_ignore_ascii_case("tenant_id"))
        && !v.trim().is_empty()
    {
        return Some(v.trim().to_owned());
    }
    let db = params.database.trim();
    if !db.is_empty() && !db.eq_ignore_ascii_case("zenon") && !db.eq_ignore_ascii_case("postgres") {
        return Some(db.to_owned());
    }
    None
}

fn resolve_ns_id_from_str(rsnap: &ReadSnapshot, raw: &str) -> Option<u32> {
    if let Some(id) = rsnap.ns_id_by_name(raw) {
        return Some(id);
    }
    if let Ok(id) = raw.parse::<u32>()
        && rsnap.namespaces.iter().any(|n| n.ns_id == id)
    {
        return Some(id);
    }
    None
}

fn resolve_login_session(
    id_snap: &zenon_identity::IdentitySnapshot,
    rsnap: &ReadSnapshot,
    user_id: UserId,
    requested_ns: Option<&str>,
) -> Result<(NamespaceId, SessionIdentityCache)> {
    if let Some(req) = requested_ns {
        let target_ns = resolve_ns_id_from_str(rsnap, req)
            .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
        let cache = id_snap.resolve_session_for_namespace(user_id, target_ns)?;
        return Ok((NamespaceId(target_ns), cache));
    }
    if let Ok(cache) = id_snap.resolve_session_for_namespace(user_id, DEFAULT_TENANT_ID) {
        return Ok((NamespaceId(DEFAULT_TENANT_ID), cache));
    }
    if let Some(user) = id_snap.user_slot(user_id)
        && let Ok(cache) = id_snap.resolve_session_for_namespace(user_id, user.tenant_id)
    {
        return Ok((NamespaceId(user.tenant_id), cache));
    }
    for (ns_id, _) in id_snap.list_user_namespaces(user_id) {
        if let Ok(cache) = id_snap.resolve_session_for_namespace(user_id, ns_id) {
            return Ok((NamespaceId(ns_id), cache));
        }
    }
    Err(ZenonError::AuthFailed("no namespace binding".into()))
}

fn handle_startup_auth(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &WorkerCtx<'_>,
    params: StartupParams,
) {
    let requested_ns = extract_requested_namespace(&params);
    aux.requested_ns = requested_ns.clone();

    let rsnap = ctx.read_snapshot.load();
    let tenant_id = match requested_ns.as_deref() {
        Some(req) => match resolve_ns_id_from_str(&rsnap, req) {
            Some(id) => NamespaceId(id),
            None => {
                if !ctx.cfg.auth.is_identity() {
                    encode_error_response(
                        "FATAL",
                        SqlState::UndefinedTable,
                        "namespace not found",
                        None,
                        &mut slot.write_buf,
                    );
                    aux.closing = true;
                    return;
                }
                NamespaceId(DEFAULT_TENANT_ID)
            }
        },
        None => NamespaceId(DEFAULT_TENANT_ID),
    };

    if let Err(adm_err) = ctx.admission.admit_connection(tenant_id) {
        adm_err.write_error_response(&mut slot.write_buf);
        aux.closing = true;
        return;
    }

    slot.tenant_id = tenant_id;
    slot.admitted = true;
    slot.user = params.user;
    slot.database = params.database;
    slot.application_name = params.application_name;

    if let Some(pg_tls) = &ctx.cfg.pg_tls {
        let mode = pg_tls.client_auth_mode();
        if mode != ClientAuthMode::None && (!slot.tls_upgraded || !aux.tls_meta.has_peer_cert) {
            encode_error_response(
                "FATAL",
                SqlState::InvalidAuthorizationSpecification,
                "mTLS client certificate required",
                None,
                &mut slot.write_buf,
            );
            aux.closing = true;
            return;
        }
        if slot.tls_upgraded && pg_tls.check_tls_session(&mut aux.tls_meta).is_err() {
            encode_error_response(
                "FATAL",
                SqlState::InvalidPassword,
                "certificate revoked",
                None,
                &mut slot.write_buf,
            );
            aux.closing = true;
            return;
        }
        if mode == ClientAuthMode::MtlsCertIdentity {
            let Some(cert_user) = aux.tls_cert_user.as_deref() else {
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidPassword,
                    "missing identity in client certificate",
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            };
            if !slot.user.is_empty() && slot.user != cert_user {
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidAuthorizationSpecification,
                    "certificate identity mismatch",
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            }
            if slot.user.is_empty() {
                slot.user = cert_user.to_owned();
            }
            let id_snap = ctx.identity.snapshot_guard();
            let resolved =
                id_snap
                    .authenticate_user_lookup(cert_user)
                    .and_then(|(uid, _, _, _, _, _)| {
                        resolve_login_session(&id_snap, &rsnap, uid, aux.requested_ns.as_deref())
                            .ok()
                    });
            let Some((new_tid, cache)) = resolved else {
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidPassword,
                    "authentication failed",
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            };
            if slot.admitted && slot.tenant_id != new_tid {
                ctx.admission.release_connection(slot.tenant_id);
                if let Err(adm_err) = ctx.admission.admit_connection(new_tid) {
                    slot.admitted = false;
                    adm_err.write_error_response(&mut slot.write_buf);
                    aux.closing = true;
                    return;
                }
                slot.tenant_id = new_tid;
            }
            slot.identity = cache;
            let (auth_sess, _) = AuthSession::start(AuthCredential::Trust, &mut slot.write_buf);
            slot.auth = auth_sess;
            finish_authentication(slot);
            return;
        }
    }

    let cred = match &ctx.cfg.auth {
        AuthMode::Trust => {
            slot.identity = SessionIdentityCache::root(ctx.identity.epoch());
            AuthCredential::Trust
        }
        AuthMode::Cleartext { user, password } => {
            if !user.is_empty() && slot.user != *user {
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidAuthorizationSpecification,
                    &format!("role '{}' does not exist", slot.user),
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            }
            slot.identity = SessionIdentityCache::root(ctx.identity.epoch());
            AuthCredential::Cleartext(password.clone())
        }
        AuthMode::ScramSha256 { user, creds } => {
            if !user.is_empty() && slot.user != *user {
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidAuthorizationSpecification,
                    &format!("role '{}' does not exist", slot.user),
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            }
            slot.identity = SessionIdentityCache::root(ctx.identity.epoch());
            AuthCredential::ScramSha256(creds.clone())
        }
        AuthMode::Identity { .. } => {
            let now_ms = CoreClock::wall_ms();
            if let Err(e) = ctx
                .rate_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_allowed(&slot.user, slot.peer_ip, now_ms)
            {
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidPassword,
                    &e.to_string(),
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            }
            let id_snap = ctx.identity.snapshot_guard();
            let Some((user_id, _, _, _, _, scram)) = id_snap.authenticate_user_lookup(&slot.user)
            else {
                ctx.rate_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure(&slot.user, slot.peer_ip, now_ms);
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidPassword,
                    "authentication failed",
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            };
            let creds = ScramCredentials::from_identity_record(scram);
            aux.pending_user = Some((user_id, slot.user.clone()));
            AuthCredential::ScramSha256(creds)
        }
    };

    let (auth_sess, outcome) = AuthSession::start(cred, &mut slot.write_buf);
    slot.auth = auth_sess;
    if outcome == AuthOutcome::Authenticated {
        finish_authentication(slot);
    } else {
        slot.state = ConnState::Auth;
    }
}

fn finish_authentication(slot: &mut ConnSlot) {
    let superuser = if slot.identity.role_id == RoleId::ROOT_ROLE_ID {
        "on"
    } else {
        "off"
    };
    encode_parameter_status("server_version", "16.0 (Zenon 0.1.0)", &mut slot.write_buf);
    encode_parameter_status("server_encoding", "UTF8", &mut slot.write_buf);
    encode_parameter_status("client_encoding", "UTF8", &mut slot.write_buf);
    encode_parameter_status("standard_conforming_strings", "on", &mut slot.write_buf);
    encode_parameter_status("DateStyle", "ISO, MDY", &mut slot.write_buf);
    encode_parameter_status("TimeZone", "UTC", &mut slot.write_buf);
    encode_parameter_status("integer_datetimes", "on", &mut slot.write_buf);
    encode_parameter_status("is_superuser", superuser, &mut slot.write_buf);
    encode_backend_key_data(
        slot.cancel_key.process_id,
        slot.cancel_key.secret_key,
        &mut slot.write_buf,
    );
    encode_ready_for_query(TxStatus::Idle, &mut slot.write_buf);
    slot.state = ConnState::Idle;
}

enum PgAuthzAction {
    Proceed,
    ShowRoles,
    ShowUsers,
    ShowNamespaces,
    UseNamespace(String),
    SystemView {
        view_name: String,
        query: Box<QueryStmt>,
    },
    RbacDdl(Box<Statement>),
    NamespaceDdl(Box<Statement>),
    Denied,
    Revoked,
}

fn match_system_view_query(ns_id: NamespaceId, stmt: &Statement) -> Option<(String, QueryStmt)> {
    let Statement::Query(q) = stmt else {
        return None;
    };
    let from = q.from.as_ref()?;
    let lower = from.name.to_ascii_lowercase();
    let view = if let Some(rest) = lower.strip_prefix("system.") {
        rest
    } else if ns_id.is_system() {
        lower.as_str()
    } else {
        return None;
    };
    if matches!(
        view,
        "namespaces" | "roles" | "users" | "nodes" | "wal" | "hardware" | "backup_profiles"
    ) {
        Some((view.to_owned(), q.clone()))
    } else {
        None
    }
}

fn project_virtual_rows(
    all_cols: Vec<OutputCol>,
    all_rows: Vec<Vec<Value>>,
    query: &QueryStmt,
) -> Result<ExecResult> {
    let is_wildcard = query.projection.len() == 1
        && matches!(
            query.projection[0],
            SelectItem::Wildcard | SelectItem::QualifiedWildcard(_)
        );
    if is_wildcard {
        let count = all_rows.len() as u64;
        return Ok(ExecResult {
            columns: all_cols,
            rows: all_rows,
            rows_affected: count,
            command_tag: format!("SELECT {count}"),
            batches_yielded: 0,
        });
    }

    let mut out_cols = Vec::with_capacity(query.projection.len());
    let mut col_idxs = Vec::with_capacity(query.projection.len());
    for item in &query.projection {
        match item {
            SelectItem::Wildcard | SelectItem::QualifiedWildcard(_) => {
                for (i, c) in all_cols.iter().enumerate() {
                    out_cols.push(c.clone());
                    col_idxs.push(i);
                }
            }
            SelectItem::Expr {
                expr: Expr::Column { name, .. },
                alias,
            } => {
                let idx = all_cols
                    .iter()
                    .position(|c| c.name.eq_ignore_ascii_case(name))
                    .ok_or_else(|| ZenonError::InvalidSql(format!("unknown column '{name}'")))?;
                out_cols.push(OutputCol {
                    name: alias.clone().unwrap_or_else(|| all_cols[idx].name.clone()),
                    col_type: all_cols[idx].col_type,
                });
                col_idxs.push(idx);
            }
            _ => {
                return Err(ZenonError::InvalidSql(
                    "system views support column projections and '*'".into(),
                ));
            }
        }
    }

    let mut out_rows = Vec::with_capacity(all_rows.len());
    for row in all_rows {
        let mut proj = Vec::with_capacity(col_idxs.len());
        for &idx in &col_idxs {
            proj.push(row[idx].clone());
        }
        out_rows.push(proj);
    }
    let count = out_rows.len() as u64;
    Ok(ExecResult {
        columns: out_cols,
        rows: out_rows,
        rows_affected: count,
        command_tag: format!("SELECT {count}"),
        batches_yielded: 0,
    })
}

fn exec_system_view(
    view_name: &str,
    query: &QueryStmt,
    slot: &ConnSlot,
    ctx: &WorkerCtx<'_>,
) -> Result<ExecResult> {
    let sys_actor = if ctx.cfg.auth.is_identity() {
        let id_snap = ctx.identity.snapshot_guard();
        let sys_cache = id_snap
            .resolve_session_for_namespace(slot.identity.user_id, SYSTEM_NS_ID)
            .map_err(|_| {
                ZenonError::NotFound(format!("relation 'system.{view_name}' does not exist"))
            })?;
        let has_perm = if view_name == "backup_profiles" {
            sys_cache.base_mask.contains_all(PermMask::SELECT)
                || sys_cache.base_mask.contains_all(PermMask::BACKUP_ADMIN)
                || sys_cache.base_mask.contains_all(PermMask::SYSTEM_ADMIN)
        } else {
            sys_cache.base_mask.contains_all(PermMask::SELECT)
        };
        if !has_perm {
            return Err(ZenonError::AuthFailed("permission denied".into()));
        }
        sys_cache.to_actor()
    } else {
        ActorContext::root()
    };

    let (cols, rows) = match view_name {
        "namespaces" => {
            let rsnap = ctx.read_snapshot.load();
            let cols = vec![
                OutputCol {
                    name: "ns_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "name".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "state".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "ram_bytes".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "pax_disk_bytes".into(),
                    col_type: ColType::Int64,
                },
            ];
            let rows = rsnap
                .namespaces
                .iter()
                .map(|n| {
                    vec![
                        Value::Int64(i64::from(n.ns_id)),
                        Value::Text(n.name.clone()),
                        Value::Text(n.state.clone()),
                        Value::Int64(n.ram_bytes as i64),
                        Value::Int64(n.pax_disk_bytes as i64),
                    ]
                })
                .collect();
            (cols, rows)
        }
        "roles" => {
            let roles = ctx.identity.list_visible_roles(&sys_actor)?;
            let cols = vec![
                OutputCol {
                    name: "role_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "scope".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "ns_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "role_name".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "base_mask_hex".into(),
                    col_type: ColType::Text,
                },
            ];
            let rows = roles
                .into_iter()
                .map(|r| {
                    vec![
                        Value::Int64(i64::from(r.role_id.0)),
                        Value::Text(if r.is_tenant { "namespace" } else { "global" }.into()),
                        Value::Int64(i64::from(r.tenant_id)),
                        Value::Text(r.role_name),
                        Value::Text(format!("0x{:016x}", r.base_mask.0)),
                    ]
                })
                .collect();
            (cols, rows)
        }
        "users" => {
            let users = ctx.identity.list_visible_users(&sys_actor)?;
            let cols = vec![
                OutputCol {
                    name: "user_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "ns_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "role_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "username".into(),
                    col_type: ColType::Text,
                },
            ];
            let rows = users
                .into_iter()
                .map(|u| {
                    vec![
                        Value::Int64(i64::from(u.user_id.0)),
                        Value::Int64(i64::from(u.tenant_id)),
                        Value::Int64(i64::from(u.role_id.0)),
                        Value::Text(u.username),
                    ]
                })
                .collect();
            (cols, rows)
        }
        "nodes" => {
            let topo = ctx.topology_watch.current();
            let mode = match ctx.cfg.topology_mode {
                TopologyMode::Standalone => "standalone",
                TopologyMode::Quorum => "quorum",
                TopologyMode::LocalAsync => "local_async",
            };
            let local_role = format!("{:?}", ctx.raft_view.role());
            let cols = vec![
                OutputCol {
                    name: "node_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "role".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "topology_mode".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "client_addr".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "peer_addr".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "alive".into(),
                    col_type: ColType::Bool,
                },
            ];
            let rows = topo
                .nodes
                .iter()
                .map(|n| {
                    let role = if n.id == ctx.cfg.node_id {
                        local_role.clone()
                    } else {
                        String::from("Peer")
                    };
                    vec![
                        Value::Int64(i64::from(n.id.0)),
                        Value::Text(role),
                        Value::Text(mode.into()),
                        Value::Text(n.client_addr.clone()),
                        Value::Text(n.peer_addr.clone()),
                        Value::Bool(n.alive),
                    ]
                })
                .collect();
            (cols, rows)
        }
        "wal" => {
            let rsnap = ctx.read_snapshot.load();
            let preconverted = ctx.wal_preconverted_slots.load(Ordering::Acquire);
            let pitr_archived = ctx.pitr_archived_segments.load(Ordering::Acquire);
            let pitr_gaps = ctx.pitr_archive_gaps.load(Ordering::Acquire);
            let cols = vec![
                OutputCol {
                    name: "wal_checkpoint_lsn".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "pax_checkpoint_lsn".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "pax_manifest_gen".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "wal_preconverted_slots".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "pitr_archived_segments".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "pitr_archive_gaps".into(),
                    col_type: ColType::Int64,
                },
            ];
            let rows = vec![vec![
                Value::Int64(rsnap.wal_checkpoint_lsn as i64),
                Value::Int64(rsnap.pax_checkpoint_lsn as i64),
                Value::Int64(rsnap.pax_manifest_gen as i64),
                Value::Int64(preconverted as i64),
                Value::Int64(pitr_archived as i64),
                Value::Int64(pitr_gaps as i64),
            ]];
            (cols, rows)
        }
        "backup_profiles" => {
            let profiles = ctx.backup_profiles_redacted.load();
            let cols = vec![
                OutputCol {
                    name: "name".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "target_kind".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "target_summary".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "encrypted".into(),
                    col_type: ColType::Bool,
                },
                OutputCol {
                    name: "pitr_enabled".into(),
                    col_type: ColType::Bool,
                },
                OutputCol {
                    name: "archive_timeout_ms".into(),
                    col_type: ColType::Int64,
                },
            ];
            let rows = profiles
                .iter()
                .map(|p| {
                    vec![
                        Value::Text(p.name.clone()),
                        Value::Text(p.target_kind.clone()),
                        Value::Text(p.target_summary.clone()),
                        Value::Bool(p.encryption_enabled),
                        Value::Bool(p.pitr_enabled),
                        Value::Int64(p.archive_timeout_ms as i64),
                    ]
                })
                .collect();
            (cols, rows)
        }
        "hardware" => {
            let hw = ctx.hardware;
            let cols = vec![
                OutputCol {
                    name: "kernel_version".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "logical_cpus".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "physical_cores".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "avx2".into(),
                    col_type: ColType::Bool,
                },
                OutputCol {
                    name: "avx512".into(),
                    col_type: ColType::Bool,
                },
                OutputCol {
                    name: "io_uring_fixed".into(),
                    col_type: ColType::Bool,
                },
                OutputCol {
                    name: "ktls".into(),
                    col_type: ColType::Bool,
                },
            ];
            let rows = vec![vec![
                Value::Text(hw.kernel.version.to_string()),
                Value::Int64(i64::from(hw.cpu.logical_cpus)),
                Value::Int64(i64::from(hw.cpu.physical_cores)),
                Value::Bool(hw.isa.avx2),
                Value::Bool(hw.isa.avx512f),
                Value::Bool(hw.kernel.fixed_files),
                Value::Bool(hw.kernel.ktls_available),
            ]];
            (cols, rows)
        }
        _ => {
            return Err(ZenonError::NotFound(format!(
                "relation 'system.{view_name}' does not exist"
            )));
        }
    };

    project_virtual_rows(cols, rows, query)
}

fn exec_show_namespaces(slot: &ConnSlot, ctx: &WorkerCtx<'_>) -> Result<ExecResult> {
    let rsnap = ctx.read_snapshot.load();
    let visible: Vec<&NamespaceSnapshotEntry> = if ctx.cfg.auth.is_identity() {
        let id_snap = ctx.identity.snapshot_guard();
        let has_sys_global = id_snap
            .resolve_session_for_namespace(slot.identity.user_id, SYSTEM_NS_ID)
            .is_ok_and(|c| c.role_id.is_global());
        if has_sys_global {
            rsnap.namespaces.iter().collect()
        } else {
            let bound = id_snap.list_user_namespaces(slot.identity.user_id);
            rsnap
                .namespaces
                .iter()
                .filter(|n| bound.iter().any(|&(id, _)| id == n.ns_id))
                .collect()
        }
    } else {
        rsnap.namespaces.iter().collect()
    };

    let rows: Vec<Vec<Value>> = visible
        .into_iter()
        .map(|n| {
            vec![
                Value::Int64(i64::from(n.ns_id)),
                Value::Text(n.name.clone()),
                Value::Text(n.state.clone()),
                Value::Int64(n.ram_bytes as i64),
                Value::Int64(n.pax_disk_bytes as i64),
            ]
        })
        .collect();
    let count = rows.len() as u64;
    Ok(ExecResult {
        columns: vec![
            OutputCol {
                name: "ns_id".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "name".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "state".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "ram_bytes".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "pax_disk_bytes".into(),
                col_type: ColType::Int64,
            },
        ],
        rows,
        rows_affected: count,
        command_tag: "SHOW NAMESPACES".into(),
        batches_yielded: 0,
    })
}

fn exec_use_namespace(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &WorkerCtx<'_>,
    name: &str,
) -> Result<ExecResult> {
    if slot.tx_id.0 != 0 {
        return Err(ZenonError::InvalidSql(
            "cannot switch namespace inside a transaction".into(),
        ));
    }
    let rsnap = ctx.read_snapshot.load();
    let target_ns_id = rsnap
        .ns_id_by_name(name)
        .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
    let new_ns = NamespaceId(target_ns_id);

    if ctx.cfg.auth.is_identity() {
        let id_snap = ctx.identity.snapshot_guard();
        let new_cache = id_snap
            .resolve_session_for_namespace(slot.identity.user_id, target_ns_id)
            .map_err(|_| ZenonError::NotFound("namespace not found".into()))?;
        if slot.admitted && slot.tenant_id != new_ns {
            ctx.admission
                .admit_connection(new_ns)
                .map_err(|e| ZenonError::QuotaExceeded(e.to_string()))?;
            ctx.admission.release_connection(slot.tenant_id);
        }
        slot.tenant_id = new_ns;
        slot.identity = new_cache;
    } else {
        if slot.admitted && slot.tenant_id != new_ns {
            ctx.admission
                .admit_connection(new_ns)
                .map_err(|e| ZenonError::QuotaExceeded(e.to_string()))?;
            ctx.admission.release_connection(slot.tenant_id);
        }
        slot.tenant_id = new_ns;
    }

    slot.stmts.clear();
    slot.portals.clear();
    aux.stmt_output_cols.clear();
    Ok(rbac_ok_result("USE NAMESPACE"))
}

fn authorize_pg_sql(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &WorkerCtx<'_>,
    sql: &str,
) -> PgAuthzAction {
    if let Some(pg_tls) = &ctx.cfg.pg_tls
        && slot.tls_upgraded
        && pg_tls.check_tls_session(&mut aux.tls_meta).is_err()
    {
        ctx.forward_pool
            .on_identity_epoch_change(ctx.identity.epoch(), Some(slot.identity.tenant_id));
        encode_error_response(
            "FATAL",
            SqlState::InvalidPassword,
            "certificate revoked",
            None,
            &mut slot.write_buf,
        );
        aux.closing = true;
        return PgAuthzAction::Revoked;
    }

    let enforce = ctx.cfg.auth.is_identity();
    if enforce {
        let id_snap = ctx.identity.snapshot_guard();
        if slot.identity.cached_epoch != id_snap.epoch {
            match id_snap.refresh_session_for_namespace(slot.identity.user_id, slot.tenant_id.0) {
                Ok(refreshed) => {
                    slot.identity = refreshed;
                }
                Err(_) => {
                    ctx.forward_pool
                        .on_identity_epoch_change(id_snap.epoch, Some(slot.tenant_id.0));
                    encode_error_response(
                        "FATAL",
                        SqlState::InvalidPassword,
                        "session revoked",
                        None,
                        &mut slot.write_buf,
                    );
                    aux.closing = true;
                    return PgAuthzAction::Revoked;
                }
            }
        }
    }

    let trimmed = sql.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return PgAuthzAction::Proceed;
    }

    let Ok(stmt) = parse_sql(trimmed) else {
        return PgAuthzAction::Proceed;
    };

    if let Some((view_name, query)) = match_system_view_query(slot.tenant_id, &stmt) {
        return PgAuthzAction::SystemView {
            view_name,
            query: Box::new(query),
        };
    }

    if enforce {
        let (req_mask, table_name) = required_permission(&stmt);
        if req_mask != PermMask::NONE {
            let id_snap = ctx.identity.snapshot_guard();
            let is_ns_bind = matches!(
                stmt,
                Statement::BindUserNamespace { .. } | Statement::UnbindUserNamespace { .. }
            );
            let is_backup_profile = matches!(
                stmt,
                Statement::CreateBackupProfile { .. } | Statement::DropBackupProfile { .. }
            );
            let is_snap_ddl = matches!(
                stmt,
                Statement::SnapshotNamespace { .. }
                    | Statement::RollbackSnapshot { .. }
                    | Statement::CloneNamespace { .. }
                    | Statement::DropSnapshot { .. }
            );
            let allowed = if is_backup_profile {
                slot.tenant_id.is_system()
                    && (check_base_perm_fast(&slot.identity, id_snap.epoch, PermMask::BACKUP_ADMIN)
                        || check_base_perm_fast(
                            &slot.identity,
                            id_snap.epoch,
                            PermMask::SYSTEM_ADMIN,
                        ))
            } else if is_snap_ddl {
                check_base_perm_fast(&slot.identity, id_snap.epoch, PermMask::CREATE_TABLE)
                    || check_base_perm_fast(&slot.identity, id_snap.epoch, PermMask::SYSTEM_ADMIN)
            } else if is_ns_bind {
                check_base_perm_fast(&slot.identity, id_snap.epoch, PermMask::USER_ADMIN)
                    || check_base_perm_fast(&slot.identity, id_snap.epoch, PermMask::SYSTEM_ADMIN)
            } else if check_base_perm_fast(&slot.identity, id_snap.epoch, req_mask) {
                true
            } else {
                let table_id = table_name.and_then(|t| {
                    let rsnap = ctx.read_snapshot.load();
                    rsnap
                        .table_id_by_name_in_ns(slot.tenant_id, t)
                        .map(|id| id.0)
                });
                check_perm_fast(&slot.identity, &id_snap, req_mask, table_id).is_ok()
            };
            if !allowed {
                encode_error_response(
                    "ERROR",
                    SqlState::InsufficientPrivilege,
                    "permission denied",
                    None,
                    &mut slot.write_buf,
                );
                return PgAuthzAction::Denied;
            }
        }
    }

    match stmt {
        Statement::ShowRoles => PgAuthzAction::ShowRoles,
        Statement::ShowUsers => PgAuthzAction::ShowUsers,
        Statement::ShowNamespaces => PgAuthzAction::ShowNamespaces,
        Statement::UseNamespace { name } => PgAuthzAction::UseNamespace(name),
        Statement::CreateNamespace(_)
        | Statement::DropNamespace { .. }
        | Statement::SnapshotNamespace { .. }
        | Statement::ShowSnapshots { .. }
        | Statement::RollbackSnapshot { .. }
        | Statement::CloneNamespace { .. }
        | Statement::DropSnapshot { .. }
        | Statement::CreateBackupProfile { .. }
        | Statement::DropBackupProfile { .. } => PgAuthzAction::NamespaceDdl(Box::new(stmt)),
        Statement::CreateRole(_)
        | Statement::DropRole(_)
        | Statement::CreateUser(_)
        | Statement::DropUser { .. }
        | Statement::Grant(_)
        | Statement::Revoke(_)
        | Statement::ResetPassword { .. }
        | Statement::BindUserNamespace { .. }
        | Statement::UnbindUserNamespace { .. } => PgAuthzAction::RbacDdl(Box::new(stmt)),
        _ => PgAuthzAction::Proceed,
    }
}

fn write_simple_exec_result(
    slot: &mut ConnSlot,
    ctx: &mut WorkerCtx<'_>,
    res: Result<ExecResult>,
) -> bool {
    match res {
        Ok(exec) => {
            if !exec.columns.is_empty() {
                let epoch = ctx.read_snapshot.load().epoch;
                prebaked_row_desc_cached(ctx.row_desc_cache, epoch, &exec.columns, &[])
                    .write_to(&mut slot.write_buf);
                for row in &exec.rows {
                    encode_data_row(row, &[], &mut slot.write_buf);
                }
            }
            encode_command_complete(&exec.command_tag, &mut slot.write_buf);
            true
        }
        Err(e) => {
            encode_error_response(
                "ERROR",
                query_error_sqlstate(&e),
                &e.to_string(),
                None,
                &mut slot.write_buf,
            );
            false
        }
    }
}

fn handle_simple_query(
    handle: ConnHandle,
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &mut WorkerCtx<'_>,
    sql: &str,
) {
    let stmts = split_sql_statements(sql);
    if stmts.is_empty() {
        encode_empty_query_response(&mut slot.write_buf);
        encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
        return;
    }

    if stmts.len() == 1 && slot.tx_id.0 == 0 && slot.state != ConnState::TxFailed {
        let stmt_sql = stmts[0];
        match authorize_pg_sql(slot, aux, ctx, stmt_sql) {
            PgAuthzAction::Revoked => return,
            PgAuthzAction::Denied => {
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
                return;
            }
            PgAuthzAction::ShowRoles => {
                let res = exec_show_roles(ctx.identity, &slot.identity.to_actor());
                let _ = write_simple_exec_result(slot, ctx, res);
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
                return;
            }
            PgAuthzAction::ShowUsers => {
                let res = exec_show_users(ctx.identity, &slot.identity.to_actor());
                let _ = write_simple_exec_result(slot, ctx, res);
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
                return;
            }
            PgAuthzAction::ShowNamespaces => {
                let res = exec_show_namespaces(slot, ctx);
                let _ = write_simple_exec_result(slot, ctx, res);
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
                return;
            }
            PgAuthzAction::UseNamespace(name) => {
                let res = exec_use_namespace(slot, aux, ctx, &name);
                let _ = write_simple_exec_result(slot, ctx, res);
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
                return;
            }
            PgAuthzAction::SystemView { view_name, query } => {
                let res = exec_system_view(&view_name, &query, slot, ctx);
                let _ = write_simple_exec_result(slot, ctx, res);
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
                return;
            }
            PgAuthzAction::RbacDdl(stmt) => {
                aux.in_simple_query = true;
                aux.awaiting_writer = true;
                push_to_writer_ring(
                    ctx.to_writer,
                    WriteReq::RbacDdl {
                        worker_id: ctx.worker_id,
                        handle,
                        actor: slot.identity.to_actor(),
                        stmt,
                        meta: ReplyMeta::Simple,
                    },
                );
                ctx.pushed_to_writer = true;
                return;
            }
            PgAuthzAction::NamespaceDdl(stmt) => {
                aux.in_simple_query = true;
                aux.awaiting_writer = true;
                push_to_writer_ring(
                    ctx.to_writer,
                    WriteReq::NamespaceDdl {
                        worker_id: ctx.worker_id,
                        handle,
                        ns_id: slot.tenant_id,
                        actor: slot.identity.to_actor(),
                        stmt,
                        meta: ReplyMeta::Simple,
                    },
                );
                ctx.pushed_to_writer = true;
                return;
            }
            PgAuthzAction::Proceed => {}
        }
        if let Err(adm_err) = ctx
            .admission
            .admit_query(slot.tenant_id, ESTIMATED_QUERY_MEM)
        {
            adm_err.write_error_response(&mut slot.write_buf);
            encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
            return;
        }
        let snap = ctx.read_snapshot.load();
        let gate = ctx.read_gate();
        match try_execute_local(
            &snap,
            slot.tenant_id,
            ctx.plan_cache,
            &mut aux.session_vars,
            ctx.metrics,
            gate,
            stmt_sql,
            &[],
        ) {
            LocalTryResult::Handled(res) => {
                ctx.admission
                    .release_query(slot.tenant_id, ESTIMATED_QUERY_MEM);
                match res {
                    Ok(exec) => {
                        if !exec.columns.is_empty() {
                            prebaked_row_desc_cached(
                                ctx.row_desc_cache,
                                snap.epoch,
                                &exec.columns,
                                &[],
                            )
                            .write_to(&mut slot.write_buf);
                            for row in &exec.rows {
                                encode_data_row(row, &[], &mut slot.write_buf);
                            }
                        }
                        encode_command_complete(&exec.command_tag, &mut slot.write_buf);
                    }
                    Err(e) => {
                        encode_error_response(
                            "ERROR",
                            SqlState::from_zenon_error(&e),
                            &e.to_string(),
                            None,
                            &mut slot.write_buf,
                        );
                    }
                }
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
                return;
            }
            LocalTryResult::NeedsWriter => {
                slot.inflight_query = true;
                slot.reserved_mem_bytes = ESTIMATED_QUERY_MEM;
                aux.in_simple_query = true;
                aux.awaiting_writer = true;
                push_to_writer_ring(
                    ctx.to_writer,
                    WriteReq::Exec {
                        worker_id: ctx.worker_id,
                        handle,
                        ns_id: slot.tenant_id,
                        conn_tx: None,
                        sql: stmt_sql.to_owned(),
                        params: Vec::new(),
                        meta: ReplyMeta::Simple,
                    },
                );
                ctx.pushed_to_writer = true;
                return;
            }
        }
    }

    aux.pending_simple.clear();
    for s in stmts {
        aux.pending_simple.push_back(s.to_owned());
    }
    aux.in_simple_query = true;
    drive_pending_simple(handle, slot, aux, ctx);
}

fn drive_pending_simple(
    handle: ConnHandle,
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &mut WorkerCtx<'_>,
) {
    while let Some(stmt_sql) = aux.pending_simple.pop_front() {
        if slot.state == ConnState::TxFailed {
            if is_rollback_or_end(&stmt_sql) {
                if slot.tx_id.0 != 0 {
                    push_to_writer_ring(ctx.to_writer, WriteReq::AbortTx { tx_id: slot.tx_id });
                    ctx.pushed_to_writer = true;
                    slot.tx_id = TxId(0);
                }
                slot.state = ConnState::Idle;
                encode_command_complete("ROLLBACK", &mut slot.write_buf);
                continue;
            }
            encode_error_response(
                "ERROR",
                SqlState::InFailedSqlTransaction,
                "current transaction is aborted, commands ignored until end of transaction block",
                None,
                &mut slot.write_buf,
            );
            aux.pending_simple.clear();
            break;
        }

        match authorize_pg_sql(slot, aux, ctx, &stmt_sql) {
            PgAuthzAction::Revoked => {
                aux.pending_simple.clear();
                aux.in_simple_query = false;
                return;
            }
            PgAuthzAction::Denied => {
                aux.pending_simple.clear();
                break;
            }
            PgAuthzAction::ShowRoles => {
                let res = exec_show_roles(ctx.identity, &slot.identity.to_actor());
                if !write_simple_exec_result(slot, ctx, res) {
                    aux.pending_simple.clear();
                    break;
                }
                continue;
            }
            PgAuthzAction::ShowUsers => {
                let res = exec_show_users(ctx.identity, &slot.identity.to_actor());
                if !write_simple_exec_result(slot, ctx, res) {
                    aux.pending_simple.clear();
                    break;
                }
                continue;
            }
            PgAuthzAction::ShowNamespaces => {
                let res = exec_show_namespaces(slot, ctx);
                if !write_simple_exec_result(slot, ctx, res) {
                    aux.pending_simple.clear();
                    break;
                }
                continue;
            }
            PgAuthzAction::UseNamespace(name) => {
                let res = exec_use_namespace(slot, aux, ctx, &name);
                if !write_simple_exec_result(slot, ctx, res) {
                    aux.pending_simple.clear();
                    break;
                }
                continue;
            }
            PgAuthzAction::SystemView { view_name, query } => {
                let res = exec_system_view(&view_name, &query, slot, ctx);
                if !write_simple_exec_result(slot, ctx, res) {
                    aux.pending_simple.clear();
                    break;
                }
                continue;
            }
            PgAuthzAction::RbacDdl(stmt) => {
                aux.awaiting_writer = true;
                push_to_writer_ring(
                    ctx.to_writer,
                    WriteReq::RbacDdl {
                        worker_id: ctx.worker_id,
                        handle,
                        actor: slot.identity.to_actor(),
                        stmt,
                        meta: ReplyMeta::Simple,
                    },
                );
                ctx.pushed_to_writer = true;
                return;
            }
            PgAuthzAction::NamespaceDdl(stmt) => {
                aux.awaiting_writer = true;
                push_to_writer_ring(
                    ctx.to_writer,
                    WriteReq::NamespaceDdl {
                        worker_id: ctx.worker_id,
                        handle,
                        ns_id: slot.tenant_id,
                        actor: slot.identity.to_actor(),
                        stmt,
                        meta: ReplyMeta::Simple,
                    },
                );
                ctx.pushed_to_writer = true;
                return;
            }
            PgAuthzAction::Proceed => {}
        }

        if let Err(adm_err) = ctx
            .admission
            .admit_query(slot.tenant_id, ESTIMATED_QUERY_MEM)
        {
            adm_err.write_error_response(&mut slot.write_buf);
            aux.pending_simple.clear();
            break;
        }

        if slot.tx_id.0 == 0 {
            let snap = ctx.read_snapshot.load();
            let gate = ctx.read_gate();
            match try_execute_local(
                &snap,
                slot.tenant_id,
                ctx.plan_cache,
                &mut aux.session_vars,
                ctx.metrics,
                gate,
                &stmt_sql,
                &[],
            ) {
                LocalTryResult::Handled(res) => {
                    ctx.admission
                        .release_query(slot.tenant_id, ESTIMATED_QUERY_MEM);
                    match res {
                        Ok(exec) => {
                            if !exec.columns.is_empty() {
                                prebaked_row_desc_cached(
                                    ctx.row_desc_cache,
                                    snap.epoch,
                                    &exec.columns,
                                    &[],
                                )
                                .write_to(&mut slot.write_buf);
                                for row in &exec.rows {
                                    encode_data_row(row, &[], &mut slot.write_buf);
                                }
                            }
                            encode_command_complete(&exec.command_tag, &mut slot.write_buf);
                        }
                        Err(e) => {
                            encode_error_response(
                                "ERROR",
                                SqlState::from_zenon_error(&e),
                                &e.to_string(),
                                None,
                                &mut slot.write_buf,
                            );
                            aux.pending_simple.clear();
                            break;
                        }
                    }
                    continue;
                }
                LocalTryResult::NeedsWriter => {}
            }
        }

        slot.inflight_query = true;
        slot.reserved_mem_bytes = ESTIMATED_QUERY_MEM;
        aux.awaiting_writer = true;
        let conn_tx = if slot.tx_id.0 != 0 {
            Some(slot.tx_id)
        } else {
            None
        };
        push_to_writer_ring(
            ctx.to_writer,
            WriteReq::Exec {
                worker_id: ctx.worker_id,
                handle,
                ns_id: slot.tenant_id,
                conn_tx,
                sql: stmt_sql,
                params: Vec::new(),
                meta: ReplyMeta::Simple,
            },
        );
        ctx.pushed_to_writer = true;
        return;
    }

    aux.in_simple_query = false;
    encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
}

fn handle_parse(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &mut WorkerCtx<'_>,
    name: String,
    query: String,
    param_oids: Vec<u32>,
) {
    match authorize_pg_sql(slot, aux, ctx, &query) {
        PgAuthzAction::Revoked => return,
        PgAuthzAction::Denied => {
            aux.extended_skip_until_sync = true;
            return;
        }
        PgAuthzAction::ShowRoles
        | PgAuthzAction::ShowUsers
        | PgAuthzAction::ShowNamespaces
        | PgAuthzAction::UseNamespace(_)
        | PgAuthzAction::SystemView { .. }
        | PgAuthzAction::RbacDdl(_)
        | PgAuthzAction::NamespaceDdl(_)
        | PgAuthzAction::Proceed => {}
    }
    let snap = ctx.read_snapshot.load();
    match prepare_statement_on_snapshot(&snap, slot.tenant_id, ctx.plan_cache, &query, &param_oids)
    {
        Ok(info) => {
            let row_desc = if info.output_cols.is_empty() {
                None
            } else {
                Some(
                    prebaked_row_desc_cached(
                        ctx.row_desc_cache,
                        snap.epoch,
                        &info.output_cols,
                        &[],
                    )
                    .clone(),
                )
            };
            aux.stmt_output_cols.insert(name.clone(), info.output_cols);
            slot.stmts.insert(
                name,
                PreparedStmt {
                    sql: query,
                    param_oids: info.param_oids,
                    row_desc,
                },
            );
            encode_parse_complete(&mut slot.write_buf);
        }
        Err(e) => {
            encode_error_response(
                "ERROR",
                SqlState::from_zenon_error(&e),
                &e.to_string(),
                None,
                &mut slot.write_buf,
            );
            aux.extended_skip_until_sync = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_bind(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &mut WorkerCtx<'_>,
    portal: String,
    statement: String,
    param_formats: Vec<FormatCode>,
    params: Vec<Option<Vec<u8>>>,
    result_formats: Vec<FormatCode>,
) {
    if !slot.stmts.contains_key(&statement) {
        encode_error_response(
            "ERROR",
            SqlState::InvalidSqlStatementName,
            &format!("prepared statement '{statement}' does not exist"),
            None,
            &mut slot.write_buf,
        );
        aux.extended_skip_until_sync = true;
        return;
    }

    let epoch = ctx.read_snapshot.load().epoch;
    let row_desc = aux.stmt_output_cols.get(&statement).and_then(|cols| {
        if cols.is_empty() {
            None
        } else {
            Some(prebaked_row_desc_cached(ctx.row_desc_cache, epoch, cols, &result_formats).clone())
        }
    });

    slot.portals.insert(
        portal,
        Portal {
            stmt_name: statement,
            param_formats,
            params,
            result_formats,
            row_desc,
            completed: false,
        },
    );
    encode_bind_complete(&mut slot.write_buf);
}

fn handle_describe(slot: &mut ConnSlot, aux: &mut ConnAux, kind: TargetKind, name: &str) {
    match kind {
        TargetKind::Statement => {
            let Some(stmt) = slot.stmts.get(name) else {
                encode_error_response(
                    "ERROR",
                    SqlState::InvalidSqlStatementName,
                    &format!("prepared statement '{name}' does not exist"),
                    None,
                    &mut slot.write_buf,
                );
                aux.extended_skip_until_sync = true;
                return;
            };
            encode_parameter_description(&stmt.param_oids, &mut slot.write_buf);
            if let Some(rd) = &stmt.row_desc {
                rd.write_to(&mut slot.write_buf);
            } else {
                encode_no_data(&mut slot.write_buf);
            }
        }
        TargetKind::Portal => {
            let Some(portal) = slot.portals.get(name) else {
                encode_error_response(
                    "ERROR",
                    SqlState::InvalidCursorName,
                    &format!("portal '{name}' does not exist"),
                    None,
                    &mut slot.write_buf,
                );
                aux.extended_skip_until_sync = true;
                return;
            };
            if let Some(rd) = &portal.row_desc {
                rd.write_to(&mut slot.write_buf);
            } else {
                encode_no_data(&mut slot.write_buf);
            }
        }
    }
}

fn handle_execute(
    handle: ConnHandle,
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &mut WorkerCtx<'_>,
    portal_name: &str,
    max_rows: u32,
) {
    let Some(portal) = slot.portals.get(portal_name).cloned() else {
        encode_error_response(
            "ERROR",
            SqlState::InvalidCursorName,
            &format!("portal '{portal_name}' does not exist"),
            None,
            &mut slot.write_buf,
        );
        aux.extended_skip_until_sync = true;
        return;
    };
    let Some(stmt) = slot.stmts.get(&portal.stmt_name).cloned() else {
        encode_error_response(
            "ERROR",
            SqlState::InvalidSqlStatementName,
            &format!("prepared statement '{}' does not exist", portal.stmt_name),
            None,
            &mut slot.write_buf,
        );
        aux.extended_skip_until_sync = true;
        return;
    };

    if slot.state == ConnState::TxFailed {
        if is_rollback_or_end(&stmt.sql) {
            if slot.tx_id.0 != 0 {
                push_to_writer_ring(ctx.to_writer, WriteReq::AbortTx { tx_id: slot.tx_id });
                ctx.pushed_to_writer = true;
                slot.tx_id = TxId(0);
            }
            slot.state = ConnState::Idle;
            encode_command_complete("ROLLBACK", &mut slot.write_buf);
            return;
        }
        encode_error_response(
            "ERROR",
            SqlState::InFailedSqlTransaction,
            "current transaction is aborted, commands ignored until end of transaction block",
            None,
            &mut slot.write_buf,
        );
        aux.extended_skip_until_sync = true;
        return;
    }

    let mut decoded_params: Vec<Value> = Vec::with_capacity(portal.params.len());
    for (i, raw) in portal.params.iter().enumerate() {
        let oid = stmt.param_oids.get(i).copied().unwrap_or(25);
        let col_type = col_type_from_pg_oid(oid);
        let fmt = resolve_format(&portal.param_formats, i);
        match decode_param_value(raw.as_deref(), col_type, fmt) {
            Ok(v) => decoded_params.push(v),
            Err(e) => {
                encode_error_response(
                    "ERROR",
                    SqlState::InvalidTextRepresentation,
                    &e.to_string(),
                    None,
                    &mut slot.write_buf,
                );
                aux.extended_skip_until_sync = true;
                return;
            }
        }
    }

    match authorize_pg_sql(slot, aux, ctx, &stmt.sql) {
        PgAuthzAction::Revoked => return,
        PgAuthzAction::Denied => {
            aux.extended_skip_until_sync = true;
            return;
        }
        PgAuthzAction::ShowRoles
        | PgAuthzAction::ShowUsers
        | PgAuthzAction::ShowNamespaces
        | PgAuthzAction::UseNamespace(_)
        | PgAuthzAction::SystemView { .. } => {
            let res = match authorize_pg_sql(slot, aux, ctx, &stmt.sql) {
                PgAuthzAction::ShowRoles => {
                    exec_show_roles(ctx.identity, &slot.identity.to_actor())
                }
                PgAuthzAction::ShowUsers => {
                    exec_show_users(ctx.identity, &slot.identity.to_actor())
                }
                PgAuthzAction::ShowNamespaces => exec_show_namespaces(slot, ctx),
                PgAuthzAction::UseNamespace(name) => exec_use_namespace(slot, aux, ctx, &name),
                PgAuthzAction::SystemView { view_name, query } => {
                    exec_system_view(&view_name, &query, slot, ctx)
                }
                _ => Err(ZenonError::InvalidSql(
                    "unexpected extended statement".into(),
                )),
            };
            match res {
                Ok(exec) => {
                    let limit = if max_rows == 0 {
                        exec.rows.len()
                    } else {
                        (max_rows as usize).min(exec.rows.len())
                    };
                    for row in &exec.rows[..limit] {
                        encode_data_row(row, &portal.result_formats, &mut slot.write_buf);
                    }
                    if max_rows > 0 && exec.rows.len() > limit {
                        encode_portal_suspended(&mut slot.write_buf);
                    } else {
                        if let Some(p) = slot.portals.get_mut(portal_name) {
                            p.completed = true;
                        }
                        encode_command_complete(&exec.command_tag, &mut slot.write_buf);
                    }
                }
                Err(e) => {
                    encode_error_response(
                        "ERROR",
                        query_error_sqlstate(&e),
                        &e.to_string(),
                        None,
                        &mut slot.write_buf,
                    );
                    aux.extended_skip_until_sync = true;
                }
            }
            return;
        }
        PgAuthzAction::RbacDdl(rbac_stmt) => {
            aux.awaiting_writer = true;
            push_to_writer_ring(
                ctx.to_writer,
                WriteReq::RbacDdl {
                    worker_id: ctx.worker_id,
                    handle,
                    actor: slot.identity.to_actor(),
                    stmt: rbac_stmt,
                    meta: ReplyMeta::Extended {
                        portal_name: portal_name.to_owned(),
                        result_formats: portal.result_formats,
                        max_rows,
                    },
                },
            );
            ctx.pushed_to_writer = true;
            return;
        }
        PgAuthzAction::NamespaceDdl(ns_stmt) => {
            aux.awaiting_writer = true;
            push_to_writer_ring(
                ctx.to_writer,
                WriteReq::NamespaceDdl {
                    worker_id: ctx.worker_id,
                    handle,
                    ns_id: slot.tenant_id,
                    actor: slot.identity.to_actor(),
                    stmt: ns_stmt,
                    meta: ReplyMeta::Extended {
                        portal_name: portal_name.to_owned(),
                        result_formats: portal.result_formats,
                        max_rows,
                    },
                },
            );
            ctx.pushed_to_writer = true;
            return;
        }
        PgAuthzAction::Proceed => {}
    }

    if let Err(adm_err) = ctx
        .admission
        .admit_query(slot.tenant_id, ESTIMATED_QUERY_MEM)
    {
        adm_err.write_error_response(&mut slot.write_buf);
        aux.extended_skip_until_sync = true;
        return;
    }

    if slot.tx_id.0 == 0 {
        let snap = ctx.read_snapshot.load();
        let gate = ctx.read_gate();
        match try_execute_local(
            &snap,
            slot.tenant_id,
            ctx.plan_cache,
            &mut aux.session_vars,
            ctx.metrics,
            gate,
            &stmt.sql,
            &decoded_params,
        ) {
            LocalTryResult::Handled(res) => {
                ctx.admission
                    .release_query(slot.tenant_id, ESTIMATED_QUERY_MEM);
                match res {
                    Ok(exec) => {
                        let limit = if max_rows == 0 {
                            exec.rows.len()
                        } else {
                            (max_rows as usize).min(exec.rows.len())
                        };
                        for row in &exec.rows[..limit] {
                            encode_data_row(row, &portal.result_formats, &mut slot.write_buf);
                        }
                        if max_rows > 0 && exec.rows.len() > limit {
                            encode_portal_suspended(&mut slot.write_buf);
                        } else {
                            if let Some(p) = slot.portals.get_mut(portal_name) {
                                p.completed = true;
                            }
                            encode_command_complete(&exec.command_tag, &mut slot.write_buf);
                        }
                    }
                    Err(e) => {
                        encode_error_response(
                            "ERROR",
                            SqlState::from_zenon_error(&e),
                            &e.to_string(),
                            None,
                            &mut slot.write_buf,
                        );
                        aux.extended_skip_until_sync = true;
                    }
                }
                return;
            }
            LocalTryResult::NeedsWriter => {}
        }
    }

    slot.inflight_query = true;
    slot.reserved_mem_bytes = ESTIMATED_QUERY_MEM;
    aux.awaiting_writer = true;
    let conn_tx = if slot.tx_id.0 != 0 {
        Some(slot.tx_id)
    } else {
        None
    };
    push_to_writer_ring(
        ctx.to_writer,
        WriteReq::Exec {
            worker_id: ctx.worker_id,
            handle,
            ns_id: slot.tenant_id,
            conn_tx,
            sql: stmt.sql,
            params: decoded_params,
            meta: ReplyMeta::Extended {
                portal_name: portal_name.to_owned(),
                result_formats: portal.result_formats,
                max_rows,
            },
        },
    );
    ctx.pushed_to_writer = true;
}

fn update_tx_state_from_reply(slot: &mut ConnSlot, conn_tx: Option<TxId>, tx_still_pending: bool) {
    match conn_tx {
        Some(tx_id) if tx_still_pending => {
            slot.tx_id = tx_id;
            slot.state = ConnState::TxFailed;
        }
        _ => {
            slot.tx_id = TxId(0);
            slot.state = ConnState::Idle;
        }
    }
}

fn split_sql_statements(sql: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = sql.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b';' {
            let part = sql[start..i].trim();
            if !part.is_empty() {
                out.push(part);
            }
            start = i + 1;
        }
        i += 1;
    }

    let tail = sql[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn is_rollback_or_end(sql: &str) -> bool {
    let first = sql
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_end_matches(';');
    first.eq_ignore_ascii_case("rollback")
        || first.eq_ignore_ascii_case("commit")
        || first.eq_ignore_ascii_case("end")
}

fn accept_pending_l4(
    listener: &SockListener,
    l4_slab: &mut L4ConnSlab,
    l4_active_handles: &mut Vec<ConnHandle>,
    cfg: &ServerConfig,
    tls_limiter: &Mutex<TlsHandshakeLimiter>,
    init_epoch: u64,
) {
    while let Ok(Some((owned_fd, peer))) = listener.accept_nonblocking() {
        let raw_fd = owned_fd.into_raw_fd();
        // SAFETY: raw_fd is a newly accepted non-blocking TCP socket exclusively owned here.
        let sock = unsafe { TcpStream::from_raw_fd(raw_fd) };
        let (io, require_auth) = if let Some(l4_tls) = &cfg.l4_tls {
            let rate_ok = tls_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_and_record_attempt(peer.ip(), CoreClock::wall_ms());
            if rate_ok.is_err() {
                continue;
            }
            let Ok((tls_conn, epoch)) = l4_tls.new_nonblocking_server_conn() else {
                continue;
            };
            (
                L4ConnIo::TlsHandshaking {
                    sock,
                    conn: Box::new(tls_conn),
                    epoch,
                },
                true,
            )
        } else {
            (L4ConnIo::Plain(sock), cfg.auth.is_identity())
        };
        if let Some(handle) = l4_slab.allocate(io, peer.ip(), require_auth, init_epoch) {
            l4_active_handles.push(handle);
        }
    }
}

fn l4_check_perm(
    conn: &L4Conn,
    ctx: &WorkerCtx<'_>,
    snap: &ReadSnapshot,
    ns_id: NamespaceId,
    required: PermMask,
    table_name: Option<&str>,
) -> bool {
    if !ctx.cfg.auth.is_identity() || required == PermMask::NONE {
        return true;
    }
    let id_snap = ctx.identity.snapshot_guard();
    if check_base_perm_fast(&conn.l4_identity, id_snap.epoch, required) {
        return true;
    }
    let table_id = table_name.and_then(|t| snap.table_by_name_in_ns(ns_id, t).map(|s| s.id.0));
    check_perm_fast(&conn.l4_identity, &id_snap, required, table_id).is_ok()
}

fn drive_l4_connection(
    handle: ConnHandle,
    revents: i16,
    l4_slab: &mut L4ConnSlab,
    worker_arena: &mut IsolatedWorkerArena,
    payload_scratch: &mut Vec<u8>,
    session_vars: &mut HashMap<String, String>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    if (revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
        return true;
    }

    let is_handshaking = matches!(
        l4_slab.get(handle).map(|c| &c.io),
        Some(L4ConnIo::TlsHandshaking { .. })
    );
    if is_handshaking {
        let mut hs_done = false;
        let mut hs_failed = false;
        let peer_ip;
        {
            let Some(conn) = l4_slab.get_mut(handle) else {
                return true;
            };
            peer_ip = conn.peer_ip;
            if let L4ConnIo::TlsHandshaking {
                sock,
                conn: tls_conn,
                ..
            } = &mut conn.io
            {
                loop {
                    while tls_conn.wants_write() {
                        match tls_conn.write_tls(sock) {
                            Ok(0) => {
                                hs_failed = true;
                                break;
                            }
                            Ok(_) => {}
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => {
                                hs_failed = true;
                                break;
                            }
                        }
                    }
                    if hs_failed {
                        break;
                    }
                    if !tls_conn.is_handshaking() && !tls_conn.wants_write() {
                        hs_done = true;
                        break;
                    }
                    if !tls_conn.wants_read() {
                        break;
                    }
                    match tls_conn.read_tls(sock) {
                        Ok(0) => {
                            hs_failed = true;
                            break;
                        }
                        Ok(_) => {
                            if tls_conn.process_new_packets().is_err() {
                                let _ = tls_conn.write_tls(sock);
                                hs_failed = true;
                                break;
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => {
                            hs_failed = true;
                            break;
                        }
                    }
                }
            }
        }
        if hs_failed {
            ctx.tls_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_failure(peer_ip, CoreClock::wall_ms());
            return true;
        }
        if !hs_done {
            return false;
        }
        let Some(l4_tls) = &ctx.cfg.l4_tls else {
            return true;
        };
        let Some(mut owned) = l4_slab.take_for_upgrade(handle) else {
            return true;
        };
        let L4ConnIo::TlsHandshaking {
            sock,
            conn: tls_conn,
            epoch,
        } = owned.io
        else {
            l4_slab.restore_taken(handle, owned);
            return true;
        };

        let peer_cert = match tls_conn.peer_certificates().and_then(|c| c.first()) {
            Some(leaf) => match parse_peer_cert_der(leaf.as_ref()) {
                Ok(parsed) => Some(parsed),
                Err(_) => {
                    ctx.tls_limiter
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_failure(peer_ip, CoreClock::wall_ms());
                    l4_slab.finish_release_taken(handle);
                    return true;
                }
            },
            None => None,
        };
        if let Some(ref pc) = peer_cert
            && l4_tls.is_serial_revoked(&pc.serial)
        {
            ctx.tls_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_failure(peer_ip, CoreClock::wall_ms());
            l4_slab.finish_release_taken(handle);
            return true;
        }

        match l4_tls.client_auth_mode() {
            ClientAuthMode::MtlsCertIdentity => {
                let username = peer_cert
                    .as_ref()
                    .and_then(|c| c.extract_identity_username());
                let resolved = username.and_then(|u| {
                    let id_snap = ctx.identity.snapshot_guard();
                    let rsnap = ctx.read_snapshot.load();
                    id_snap
                        .authenticate_user_lookup(u)
                        .and_then(|(uid, _, _, _, _, _)| {
                            resolve_login_session(&id_snap, &rsnap, uid, None)
                                .ok()
                                .map(|(_, c)| c)
                        })
                });
                let Some(cache) = resolved else {
                    ctx.tls_limiter
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_failure(peer_ip, CoreClock::wall_ms());
                    l4_slab.finish_release_taken(handle);
                    return true;
                };
                owned.l4_identity = cache;
                owned.l4_authenticated = true;
            }
            ClientAuthMode::MtlsWithScram => {
                if peer_cert.is_none() {
                    ctx.tls_limiter
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_failure(peer_ip, CoreClock::wall_ms());
                    l4_slab.finish_release_taken(handle);
                    return true;
                }
                owned.l4_authenticated = false;
            }
            ClientAuthMode::None => {
                owned.l4_authenticated = !ctx.cfg.auth.is_identity();
            }
        }

        let upgraded = if l4_tls.ktls_enabled() {
            match try_upgrade_server_to_ktls(sock, *tls_conn) {
                Ok(KtlsUpgrade::Offloaded(tcp)) => Ok(TlsStream::Ktls(tcp)),
                Ok(KtlsUpgrade::Fallback(tcp, c)) => Ok(TlsStream::UserspaceServer(Box::new(
                    rustls::StreamOwned::new(c, tcp),
                ))),
                Err(e) => Err(e),
            }
        } else {
            Ok(TlsStream::UserspaceServer(Box::new(
                rustls::StreamOwned::new(*tls_conn, sock),
            )))
        };
        let Ok(tls_stream) = upgraded else {
            ctx.tls_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_failure(peer_ip, CoreClock::wall_ms());
            l4_slab.finish_release_taken(handle);
            return true;
        };

        ctx.tls_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_success(peer_ip);
        owned.tls_meta = TlsSessionMeta::new(epoch, peer_cert.as_ref());
        owned.io = L4ConnIo::Tls(tls_stream);
        l4_slab.restore_taken(handle, owned);
    }

    let Some(conn) = l4_slab.get_mut(handle) else {
        return true;
    };

    let mut peer_eof = false;
    if is_handshaking || (revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
        let recv_slot = worker_arena.slot_mut(1).expect("l4 recv slot 1");
        match read_l4_io(&mut conn.io, recv_slot, &mut conn.read_buf) {
            Ok(eof) => peer_eof = eof,
            Err(()) => return true,
        }
    }

    if !conn.closing && !conn.awaiting_writer {
        let chunk_slot = worker_arena.slot_mut(0).expect("l4 chunk slot 0");
        if process_l4_frames(handle, conn, chunk_slot, payload_scratch, session_vars, ctx) {
            return true;
        }
    }

    if flush_l4_conn(conn).is_err() {
        return true;
    }

    if conn.closing && !conn.awaiting_writer && !conn.has_pending_write() {
        return true;
    }

    peer_eof && !conn.awaiting_writer && conn.unread().is_empty() && !conn.has_pending_write()
}

fn read_l4_io(
    io: &mut L4ConnIo,
    recv_slot: &mut [u8],
    out: &mut Vec<u8>,
) -> std::result::Result<bool, ()> {
    match io {
        L4ConnIo::Plain(tcp) | L4ConnIo::Tls(TlsStream::Ktls(tcp)) => {
            let fd = tcp.as_raw_fd();
            loop {
                // SAFETY: fd is a valid non-blocking socket and recv_slot is writable.
                let n = unsafe {
                    libc::recv(
                        fd,
                        recv_slot.as_mut_ptr().cast::<libc::c_void>(),
                        recv_slot.len(),
                        0,
                    )
                };
                if n == 0 {
                    return Ok(true);
                }
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == ErrorKind::WouldBlock {
                        return Ok(false);
                    }
                    if err.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(());
                }
                out.extend_from_slice(&recv_slot[..n as usize]);
            }
        }
        L4ConnIo::Tls(TlsStream::UserspaceServer(s)) => {
            loop {
                match s.conn.reader().read(recv_slot) {
                    Ok(0) => return Ok(true),
                    Ok(m) => out.extend_from_slice(&recv_slot[..m]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => return Err(()),
                }
            }
            loop {
                match s.conn.read_tls(&mut s.sock) {
                    Ok(0) => return Ok(true),
                    Ok(_) => {
                        if s.conn.process_new_packets().is_err() {
                            return Err(());
                        }
                        loop {
                            match s.conn.reader().read(recv_slot) {
                                Ok(0) => return Ok(true),
                                Ok(m) => out.extend_from_slice(&recv_slot[..m]),
                                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                                Err(_) => return Err(()),
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return Err(()),
                }
            }
        }
        L4ConnIo::Tls(TlsStream::UserspaceClient(_)) | L4ConnIo::TlsHandshaking { .. } => Ok(false),
    }
}

fn handle_l4_writer_reply(
    reply: WriteReply,
    l4_slab: &mut L4ConnSlab,
    chunk_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    session_vars: &mut HashMap<String, String>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    let ReplyMeta::L4 { req_id, op } = reply.meta else {
        return false;
    };
    let Some(conn) = l4_slab.get_mut(reply.handle) else {
        return false;
    };
    conn.awaiting_writer = false;

    let close_now = match op {
        L4ReqOp::UpdateI64 => match reply.result {
            Ok(exec) => {
                let payload = exec.rows_affected.to_le_bytes();
                send_l4_chunk_payload(
                    conn,
                    req_id,
                    CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP,
                    &payload,
                    chunk_slot,
                )
            }
            Err(e) => send_l4_error_chunk(
                conn,
                req_id,
                CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                &e.to_string(),
                chunk_slot,
            ),
        },
        _ => match reply.result {
            Ok(exec) => {
                encode_l4_exec_result(&exec, payload_scratch);
                send_l4_chunk_payload(conn, req_id, CHUNK_FLAG_EOS_OK, payload_scratch, chunk_slot)
            }
            Err(e) => send_l4_error_chunk(
                conn,
                req_id,
                CHUNK_FLAG_EOS_ABORT,
                &e.to_string(),
                chunk_slot,
            ),
        },
    };
    if close_now {
        conn.closing = true;
        return true;
    }

    if !conn.closing
        && !conn.awaiting_writer
        && process_l4_frames(
            reply.handle,
            conn,
            chunk_slot,
            payload_scratch,
            session_vars,
            ctx,
        )
    {
        conn.closing = true;
        return true;
    }

    if flush_l4_conn(conn).is_err() {
        conn.closing = true;
        return true;
    }
    false
}

fn process_l4_frames(
    handle: ConnHandle,
    conn: &mut L4Conn,
    chunk_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    session_vars: &mut HashMap<String, String>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    loop {
        if conn.closing || conn.awaiting_writer {
            return false;
        }
        let unread = conn.unread();
        if unread.len() < L4_REQ_HEADER_SIZE {
            return false;
        }
        let magic = u32::from_le_bytes([unread[0], unread[1], unread[2], unread[3]]);
        if magic != L4_REQ_MAGIC {
            let _ = send_l4_error_chunk(
                conn,
                0,
                CHUNK_FLAG_EOS_ABORT,
                &format!("invalid l4 magic: 0x{magic:08X}"),
                chunk_slot,
            );
            conn.closing = true;
            return false;
        }
        let payload_len =
            u32::from_le_bytes([unread[16], unread[17], unread[18], unread[19]]) as usize;
        if payload_len > L4_REQ_MAX_PAYLOAD {
            let _ = send_l4_error_chunk(
                conn,
                0,
                CHUNK_FLAG_EOS_ABORT,
                "l4 payload exceeds max",
                chunk_slot,
            );
            conn.closing = true;
            return false;
        }
        let frame_len = L4_REQ_HEADER_SIZE + payload_len;
        if unread.len() < frame_len {
            return false;
        }

        let (req_id, hdr_ns_id, op) = {
            let unread = &conn.read_buf[conn.read_pos..];
            match decode_l4_req(&unread[..frame_len]) {
                Ok((hdr, _)) => (
                    hdr.req_id,
                    u32::from(hdr.tenant_id),
                    L4ReqOp::from_u8(hdr.op).expect("validated by decode_l4_req"),
                ),
                Err(e) => {
                    let _ = send_l4_error_chunk(
                        conn,
                        0,
                        CHUNK_FLAG_EOS_ABORT,
                        &e.to_string(),
                        chunk_slot,
                    );
                    conn.closing = true;
                    return false;
                }
            }
        };

        let mut close_now = false;
        let mut dispatched_writer = false;

        if let Some(l4_tls) = &ctx.cfg.l4_tls
            && l4_tls.check_tls_session(&mut conn.tls_meta).is_err()
        {
            ctx.forward_pool
                .on_identity_epoch_change(ctx.identity.epoch(), Some(conn.l4_identity.tenant_id));
            close_now = send_l4_error_chunk(
                conn,
                req_id,
                CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                "certificate revoked",
                chunk_slot,
            );
            conn.closing = true;
            conn.consume_read(frame_len);
            return close_now;
        }

        let enforce_identity = ctx.cfg.auth.is_identity();
        if enforce_identity
            && !matches!(
                op,
                L4ReqOp::Ping | L4ReqOp::CreditAck | L4ReqOp::AuthPassword
            )
        {
            if !conn.l4_authenticated {
                close_now = send_l4_error_chunk(
                    conn,
                    req_id,
                    CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                    "authentication required",
                    chunk_slot,
                );
                conn.consume_read(frame_len);
                if close_now {
                    return true;
                }
                continue;
            }
            let id_snap = ctx.identity.snapshot_guard();
            if conn.l4_identity.cached_epoch != id_snap.epoch {
                match id_snap.refresh_session_for_namespace(
                    conn.l4_identity.user_id,
                    conn.l4_identity.tenant_id,
                ) {
                    Ok(refreshed) => {
                        conn.l4_identity = refreshed;
                    }
                    Err(_) => {
                        ctx.forward_pool.on_identity_epoch_change(
                            id_snap.epoch,
                            Some(conn.l4_identity.tenant_id),
                        );
                        close_now = send_l4_error_chunk(
                            conn,
                            req_id,
                            CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                            "session revoked",
                            chunk_slot,
                        );
                        conn.closing = true;
                        conn.consume_read(frame_len);
                        return close_now;
                    }
                }
            }
        }

        let payload_start = conn.read_pos + L4_REQ_HEADER_SIZE;
        let payload_end = conn.read_pos + frame_len;

        match op {
            L4ReqOp::Ping => {
                close_now = send_l4_chunk_payload(
                    conn,
                    req_id,
                    CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP,
                    &[],
                    chunk_slot,
                );
            }
            L4ReqOp::CreditAck => {}
            L4ReqOp::AuthPassword => {
                let auth_parsed =
                    decode_l4_auth_payload(&conn.read_buf[payload_start..payload_end])
                        .map(|(u, p)| (u.to_owned(), p.to_owned()));
                match auth_parsed {
                    Ok((username, password)) => {
                        if !enforce_identity {
                            conn.l4_authenticated = true;
                            conn.l4_identity = SessionIdentityCache::root(ctx.identity.epoch());
                            close_now = send_l4_chunk_payload(
                                conn,
                                req_id,
                                CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP,
                                b"OK",
                                chunk_slot,
                            );
                        } else {
                            let now_ms = CoreClock::wall_ms();
                            let rate_res = ctx
                                .rate_limiter
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .check_allowed(&username, conn.peer_ip, now_ms);
                            if let Err(e) = rate_res {
                                close_now = send_l4_error_chunk(
                                    conn,
                                    req_id,
                                    CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                                    &e.to_string(),
                                    chunk_slot,
                                );
                            } else {
                                let id_snap = ctx.identity.snapshot_guard();
                                let auth_ok = id_snap
                                    .authenticate_user_lookup(&username)
                                    .filter(|(_, _, _, _, _, scram)| {
                                        verify_password_direct(&password, scram)
                                    })
                                    .and_then(|(uid, _, _, _, _, _)| {
                                        if hdr_ns_id != 0 {
                                            id_snap
                                                .resolve_session_for_namespace(uid, hdr_ns_id)
                                                .ok()
                                        } else {
                                            let rsnap = ctx.read_snapshot.load();
                                            resolve_login_session(&id_snap, &rsnap, uid, None)
                                                .ok()
                                                .map(|(_, c)| c)
                                        }
                                    });
                                if let Some(cache) = auth_ok {
                                    ctx.rate_limiter
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .record_success(&username, conn.peer_ip);
                                    conn.l4_identity = cache;
                                    conn.l4_authenticated = true;
                                    close_now = send_l4_chunk_payload(
                                        conn,
                                        req_id,
                                        CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP,
                                        b"OK",
                                        chunk_slot,
                                    );
                                } else {
                                    ctx.rate_limiter
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .record_failure(&username, conn.peer_ip, now_ms);
                                    close_now = send_l4_error_chunk(
                                        conn,
                                        req_id,
                                        CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                                        "authentication failed",
                                        chunk_slot,
                                    );
                                }
                            }
                        }
                    }
                    Err(e) => {
                        close_now = send_l4_error_chunk(
                            conn,
                            req_id,
                            CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                            &e.to_string(),
                            chunk_slot,
                        );
                    }
                }
            }
            L4ReqOp::PointLookupI64 => {
                let l4_ns = NamespaceId(if enforce_identity {
                    conn.l4_identity.tenant_id
                } else if hdr_ns_id != 0 {
                    hdr_ns_id
                } else {
                    DEFAULT_TENANT_ID
                });
                let snap = ctx.read_snapshot.load();
                let gate = ctx.read_gate();
                let res = match parse_l4_point_lookup(&conn.read_buf[payload_start..payload_end]) {
                    Ok((table_name, pk)) => {
                        if !l4_check_perm(
                            conn,
                            ctx,
                            &snap,
                            l4_ns,
                            PermMask::SELECT,
                            Some(table_name),
                        ) {
                            Err(String::from("permission denied"))
                        } else {
                            l4_point_lookup_i64(
                                &snap,
                                l4_ns,
                                ctx.metrics,
                                gate,
                                table_name,
                                pk,
                                payload_scratch,
                            )
                            .map_err(|e| e.to_string())
                        }
                    }
                    Err(msg) => Err(msg.to_owned()),
                };
                close_now = match res {
                    Ok(()) => send_l4_chunk_payload(
                        conn,
                        req_id,
                        CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP,
                        payload_scratch,
                        chunk_slot,
                    ),
                    Err(msg) => send_l4_error_chunk(
                        conn,
                        req_id,
                        CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                        &msg,
                        chunk_slot,
                    ),
                };
            }
            L4ReqOp::AggFull => {
                let l4_ns = NamespaceId(if enforce_identity {
                    conn.l4_identity.tenant_id
                } else if hdr_ns_id != 0 {
                    hdr_ns_id
                } else {
                    DEFAULT_TENANT_ID
                });
                let snap = ctx.read_snapshot.load();
                let gate = ctx.read_gate();
                let res = match parse_l4_agg_full(&conn.read_buf[payload_start..payload_end]) {
                    Ok((table_name, col_idx)) => {
                        if !l4_check_perm(
                            conn,
                            ctx,
                            &snap,
                            l4_ns,
                            PermMask::SELECT,
                            Some(table_name),
                        ) {
                            Err(String::from("permission denied"))
                        } else {
                            l4_agg_full(
                                &snap,
                                l4_ns,
                                ctx.metrics,
                                gate,
                                table_name,
                                col_idx,
                                payload_scratch,
                            )
                            .map_err(|e| e.to_string())
                        }
                    }
                    Err(msg) => Err(msg.to_owned()),
                };
                close_now = match res {
                    Ok(()) => send_l4_chunk_payload(
                        conn,
                        req_id,
                        CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP,
                        payload_scratch,
                        chunk_slot,
                    ),
                    Err(msg) => send_l4_error_chunk(
                        conn,
                        req_id,
                        CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                        &msg,
                        chunk_slot,
                    ),
                };
            }
            L4ReqOp::AggFilteredGtI64 => {
                let l4_ns = NamespaceId(if enforce_identity {
                    conn.l4_identity.tenant_id
                } else if hdr_ns_id != 0 {
                    hdr_ns_id
                } else {
                    DEFAULT_TENANT_ID
                });
                let snap = ctx.read_snapshot.load();
                let gate = ctx.read_gate();
                let res = match parse_l4_agg_filtered_gt(&conn.read_buf[payload_start..payload_end])
                {
                    Ok((table_name, group_col, filter_col, threshold)) => {
                        if !l4_check_perm(
                            conn,
                            ctx,
                            &snap,
                            l4_ns,
                            PermMask::SELECT,
                            Some(table_name),
                        ) {
                            Err(String::from("permission denied"))
                        } else {
                            l4_agg_filtered_gt_i64(
                                &snap,
                                l4_ns,
                                ctx.metrics,
                                gate,
                                table_name,
                                group_col,
                                filter_col,
                                threshold,
                                payload_scratch,
                            )
                            .map_err(|e| e.to_string())
                        }
                    }
                    Err(msg) => Err(msg.to_owned()),
                };
                close_now = match res {
                    Ok(()) => send_l4_chunk_payload(
                        conn,
                        req_id,
                        CHUNK_FLAG_EOS_OK,
                        payload_scratch,
                        chunk_slot,
                    ),
                    Err(msg) => {
                        send_l4_error_chunk(conn, req_id, CHUNK_FLAG_EOS_ABORT, &msg, chunk_slot)
                    }
                };
            }
            L4ReqOp::UpdateI64 => {
                let l4_ns = NamespaceId(if enforce_identity {
                    conn.l4_identity.tenant_id
                } else if hdr_ns_id != 0 {
                    hdr_ns_id
                } else {
                    DEFAULT_TENANT_ID
                });
                enum L4UpdAction {
                    Bin {
                        table_name: String,
                        pk: i64,
                        delta: i64,
                        col_idx: Option<u16>,
                    },
                    Sql(String),
                    Err(&'static str),
                }
                let action = {
                    let payload = &conn.read_buf[payload_start..payload_end];
                    let snap = ctx.read_snapshot.load();
                    if let Some((table_name, pk, delta, col_idx)) = parse_l4_update_i64(payload) {
                        if !l4_check_perm(
                            conn,
                            ctx,
                            &snap,
                            l4_ns,
                            PermMask::UPDATE,
                            Some(table_name),
                        ) {
                            L4UpdAction::Err("permission denied")
                        } else {
                            L4UpdAction::Bin {
                                table_name: table_name.to_owned(),
                                pk,
                                delta,
                                col_idx,
                            }
                        }
                    } else if let Ok(sql) = std::str::from_utf8(payload) {
                        let allowed = if enforce_identity {
                            let trimmed = sql.trim().trim_end_matches(';').trim();
                            parse_sql(trimmed).map_or(true, |stmt| {
                                let (mask, tbl) = required_permission(&stmt);
                                l4_check_perm(conn, ctx, &snap, l4_ns, mask, tbl)
                            })
                        } else {
                            true
                        };
                        if !allowed {
                            L4UpdAction::Err("permission denied")
                        } else {
                            L4UpdAction::Sql(sql.to_owned())
                        }
                    } else {
                        L4UpdAction::Err("invalid UpdateI64 payload")
                    }
                };
                match action {
                    L4UpdAction::Bin {
                        table_name,
                        pk,
                        delta,
                        col_idx,
                    } => {
                        push_to_writer_ring(
                            ctx.to_writer,
                            WriteReq::UpdateI64 {
                                worker_id: ctx.worker_id,
                                handle,
                                ns_id: l4_ns,
                                req_id,
                                table_name,
                                pk,
                                delta,
                                col_idx,
                            },
                        );
                        ctx.pushed_to_writer = true;
                        dispatched_writer = true;
                    }
                    L4UpdAction::Sql(sql_owned) => {
                        push_to_writer_ring(
                            ctx.to_writer,
                            WriteReq::Exec {
                                worker_id: ctx.worker_id,
                                handle,
                                ns_id: l4_ns,
                                conn_tx: None,
                                sql: sql_owned,
                                params: Vec::new(),
                                meta: ReplyMeta::L4 {
                                    req_id,
                                    op: L4ReqOp::UpdateI64,
                                },
                            },
                        );
                        ctx.pushed_to_writer = true;
                        dispatched_writer = true;
                    }
                    L4UpdAction::Err(msg) => {
                        close_now = send_l4_error_chunk(
                            conn,
                            req_id,
                            CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                            msg,
                            chunk_slot,
                        );
                    }
                }
            }
            L4ReqOp::SqlQuery => {
                let l4_ns = NamespaceId(if enforce_identity {
                    conn.l4_identity.tenant_id
                } else if hdr_ns_id != 0 {
                    hdr_ns_id
                } else {
                    DEFAULT_TENANT_ID
                });
                enum L4SqlOutcome {
                    Encoded,
                    Err(String),
                    WriterExec(String),
                    WriterRbac(Box<Statement>),
                }
                let outcome = {
                    let payload = &conn.read_buf[payload_start..payload_end];
                    match std::str::from_utf8(payload) {
                        Ok(sql) => {
                            let snap = ctx.read_snapshot.load();
                            let trimmed = sql.trim().trim_end_matches(';').trim();
                            let parsed = parse_sql(trimmed).ok();
                            let perm_denied = enforce_identity
                                && parsed.as_ref().is_some_and(|stmt| {
                                    let (mask, tbl) = required_permission(stmt);
                                    !l4_check_perm(conn, ctx, &snap, l4_ns, mask, tbl)
                                });
                            if perm_denied {
                                L4SqlOutcome::Err("permission denied".into())
                            } else if let Some(Statement::ShowRoles) = parsed {
                                match exec_show_roles(ctx.identity, &conn.l4_identity.to_actor()) {
                                    Ok(exec) => {
                                        encode_l4_exec_result(&exec, payload_scratch);
                                        L4SqlOutcome::Encoded
                                    }
                                    Err(e) => L4SqlOutcome::Err(e.to_string()),
                                }
                            } else if let Some(Statement::ShowUsers) = parsed {
                                match exec_show_users(ctx.identity, &conn.l4_identity.to_actor()) {
                                    Ok(exec) => {
                                        encode_l4_exec_result(&exec, payload_scratch);
                                        L4SqlOutcome::Encoded
                                    }
                                    Err(e) => L4SqlOutcome::Err(e.to_string()),
                                }
                            } else if let Some(
                                stmt @ (Statement::CreateRole(_)
                                | Statement::DropRole(_)
                                | Statement::CreateUser(_)
                                | Statement::DropUser { .. }
                                | Statement::Grant(_)
                                | Statement::Revoke(_)
                                | Statement::ResetPassword { .. }
                                | Statement::BindUserNamespace { .. }
                                | Statement::UnbindUserNamespace { .. }),
                            ) = parsed
                            {
                                L4SqlOutcome::WriterRbac(Box::new(stmt))
                            } else {
                                let gate = ctx.read_gate();
                                match try_execute_local(
                                    &snap,
                                    l4_ns,
                                    ctx.plan_cache,
                                    session_vars,
                                    ctx.metrics,
                                    gate,
                                    sql,
                                    &[],
                                ) {
                                    LocalTryResult::Handled(Ok(exec)) => {
                                        encode_l4_exec_result(&exec, payload_scratch);
                                        L4SqlOutcome::Encoded
                                    }
                                    LocalTryResult::Handled(Err(e)) => {
                                        L4SqlOutcome::Err(e.to_string())
                                    }
                                    LocalTryResult::NeedsWriter => {
                                        L4SqlOutcome::WriterExec(sql.to_owned())
                                    }
                                }
                            }
                        }
                        Err(_) => L4SqlOutcome::Err("invalid utf-8 sql payload".into()),
                    }
                };
                match outcome {
                    L4SqlOutcome::Encoded => {
                        close_now = send_l4_chunk_payload(
                            conn,
                            req_id,
                            CHUNK_FLAG_EOS_OK,
                            payload_scratch,
                            chunk_slot,
                        );
                    }
                    L4SqlOutcome::Err(msg) => {
                        close_now = send_l4_error_chunk(
                            conn,
                            req_id,
                            CHUNK_FLAG_EOS_ABORT,
                            &msg,
                            chunk_slot,
                        );
                    }
                    L4SqlOutcome::WriterExec(sql_owned) => {
                        push_to_writer_ring(
                            ctx.to_writer,
                            WriteReq::Exec {
                                worker_id: ctx.worker_id,
                                handle,
                                ns_id: l4_ns,
                                conn_tx: None,
                                sql: sql_owned,
                                params: Vec::new(),
                                meta: ReplyMeta::L4 {
                                    req_id,
                                    op: L4ReqOp::SqlQuery,
                                },
                            },
                        );
                        ctx.pushed_to_writer = true;
                        dispatched_writer = true;
                    }
                    L4SqlOutcome::WriterRbac(stmt) => {
                        push_to_writer_ring(
                            ctx.to_writer,
                            WriteReq::RbacDdl {
                                worker_id: ctx.worker_id,
                                handle,
                                actor: conn.l4_identity.to_actor(),
                                stmt,
                                meta: ReplyMeta::L4 {
                                    req_id,
                                    op: L4ReqOp::SqlQuery,
                                },
                            },
                        );
                        ctx.pushed_to_writer = true;
                        dispatched_writer = true;
                    }
                }
            }
        }

        conn.consume_read(frame_len);
        if close_now {
            return true;
        }
        if dispatched_writer {
            conn.awaiting_writer = true;
            return false;
        }
    }
}

fn parse_l4_point_lookup(payload: &[u8]) -> std::result::Result<(&str, i64), &'static str> {
    if payload.len() < 10 {
        return Err("truncated PointLookupI64 payload");
    }
    let table_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    if payload.len() != 2 + table_len + 8 {
        return Err("invalid PointLookupI64 payload length");
    }
    let table =
        std::str::from_utf8(&payload[2..2 + table_len]).map_err(|_| "invalid table utf8")?;
    let off = 2 + table_len;
    let pk = i64::from_le_bytes(payload[off..off + 8].try_into().unwrap());
    Ok((table, pk))
}

fn parse_l4_agg_full(payload: &[u8]) -> std::result::Result<(&str, u16), &'static str> {
    if payload.len() < 4 {
        return Err("truncated AggFull payload");
    }
    let table_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    if payload.len() != 2 + table_len + 2 {
        return Err("invalid AggFull payload length");
    }
    let table =
        std::str::from_utf8(&payload[2..2 + table_len]).map_err(|_| "invalid table utf8")?;
    let off = 2 + table_len;
    let col_idx = u16::from_le_bytes([payload[off], payload[off + 1]]);
    Ok((table, col_idx))
}

fn parse_l4_agg_filtered_gt(
    payload: &[u8],
) -> std::result::Result<(&str, u16, u16, i64), &'static str> {
    if payload.len() < 14 {
        return Err("truncated AggFilteredGtI64 payload");
    }
    let table_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    if payload.len() != 2 + table_len + 12 {
        return Err("invalid AggFilteredGtI64 payload length");
    }
    let table =
        std::str::from_utf8(&payload[2..2 + table_len]).map_err(|_| "invalid table utf8")?;
    let off = 2 + table_len;
    let group_col = u16::from_le_bytes([payload[off], payload[off + 1]]);
    let filter_col = u16::from_le_bytes([payload[off + 2], payload[off + 3]]);
    let threshold = i64::from_le_bytes(payload[off + 4..off + 12].try_into().unwrap());
    Ok((table, group_col, filter_col, threshold))
}

fn parse_l4_update_i64(payload: &[u8]) -> Option<(&str, i64, i64, Option<u16>)> {
    if payload.len() < 18 {
        return None;
    }
    let table_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let base_len = 2 + table_len + 16;
    if payload.len() != base_len && payload.len() != base_len + 2 {
        return None;
    }
    let table = std::str::from_utf8(&payload[2..2 + table_len]).ok()?;
    let off = 2 + table_len;
    let pk = i64::from_le_bytes(payload[off..off + 8].try_into().ok()?);
    let delta = i64::from_le_bytes(payload[off + 8..off + 16].try_into().ok()?);
    let col_idx = if payload.len() == base_len + 2 {
        Some(u16::from_le_bytes([payload[off + 16], payload[off + 17]]))
    } else {
        None
    };
    Some((table, pk, delta, col_idx))
}

fn send_l4_error_chunk(
    conn: &mut L4Conn,
    req_id: u32,
    flags: u16,
    msg: &str,
    chunk_slot: &mut [u8],
) -> bool {
    let bytes = msg.as_bytes();
    let trimmed = &bytes[..bytes.len().min(CHUNK_MAX_PAYLOAD)];
    send_l4_chunk_payload(conn, req_id, flags, trimmed, chunk_slot)
}

fn send_l4_chunk_payload(
    conn: &mut L4Conn,
    req_id: u32,
    base_flags: u16,
    payload: &[u8],
    chunk_slot: &mut [u8],
) -> bool {
    if payload.len() <= CHUNK_MAX_PAYLOAD {
        let Ok(frame_len) = encode_chunk_frame(req_id, 0, base_flags, payload, chunk_slot) else {
            return true;
        };
        return write_l4_frame(conn, &chunk_slot[..frame_len]);
    }
    let mut offset = 0usize;
    let mut seq = 0u32;
    let non_eos_flags = (base_flags & !CHUNK_FLAG_EOS_OK) | CHUNK_FLAG_MORE;
    while offset < payload.len() {
        let end = (offset + CHUNK_MAX_PAYLOAD).min(payload.len());
        let flags = if end < payload.len() {
            non_eos_flags
        } else {
            base_flags
        };
        let Ok(frame_len) =
            encode_chunk_frame(req_id, seq, flags, &payload[offset..end], chunk_slot)
        else {
            return true;
        };
        if write_l4_frame(conn, &chunk_slot[..frame_len]) {
            return true;
        }
        offset = end;
        seq = seq.wrapping_add(1);
    }
    false
}

fn write_l4_frame(conn: &mut L4Conn, frame: &[u8]) -> bool {
    match &conn.io {
        L4ConnIo::Plain(tcp) | L4ConnIo::Tls(TlsStream::Ktls(tcp)) => {
            if !conn.has_pending_write() {
                match write_fd_nonblocking(tcp.as_raw_fd(), frame) {
                    Ok(written) => {
                        if written == frame.len() {
                            return false;
                        }
                        conn.write_buf.clear();
                        conn.write_pos = 0;
                        conn.write_buf.extend_from_slice(&frame[written..]);
                        return false;
                    }
                    Err(_) => return true,
                }
            }
            conn.write_buf.extend_from_slice(frame);
            false
        }
        L4ConnIo::Tls(TlsStream::UserspaceServer(_)) => {
            conn.write_buf.extend_from_slice(frame);
            flush_l4_conn(conn).is_err()
        }
        L4ConnIo::Tls(TlsStream::UserspaceClient(_)) | L4ConnIo::TlsHandshaking { .. } => true,
    }
}

fn flush_l4_conn(conn: &mut L4Conn) -> Result<()> {
    match &mut conn.io {
        L4ConnIo::Plain(tcp) | L4ConnIo::Tls(TlsStream::Ktls(tcp)) => {
            let fd = tcp.as_raw_fd();
            while conn.write_pos < conn.write_buf.len() {
                let written = write_fd_nonblocking(fd, &conn.write_buf[conn.write_pos..])?;
                if written == 0 {
                    break;
                }
                conn.write_pos += written;
            }
        }
        L4ConnIo::Tls(TlsStream::UserspaceServer(s)) => loop {
            while s.conn.wants_write() {
                match s.conn.write_tls(&mut s.sock) {
                    Ok(0) => {
                        return Err(ZenonError::Io(std::io::Error::new(
                            ErrorKind::WriteZero,
                            "l4 tls socket closed during write",
                        )));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(ZenonError::Io(e)),
                }
            }
            if s.conn.wants_write() || conn.write_pos >= conn.write_buf.len() {
                break;
            }
            let n = s.conn.writer().write(&conn.write_buf[conn.write_pos..])?;
            if n == 0 {
                break;
            }
            conn.write_pos += n;
        },
        L4ConnIo::Tls(TlsStream::UserspaceClient(_)) | L4ConnIo::TlsHandshaking { .. } => {}
    }
    if conn.write_pos >= conn.write_buf.len() {
        conn.write_buf.clear();
        conn.write_pos = 0;
    }
    Ok(())
}

const PRECONVERT_CHUNK_BYTES: usize = 512 * 1024;

struct UdsCtlServer {
    listener: UdsListener,
    conns: Vec<UnixStream>,
    req_buf: Vec<u8>,
    resp_scratch: Vec<u8>,
    node_id: NodeId,
    topology_mode: TopologyMode,
    cores: usize,
    data_dir: PathBuf,
    hardware: &'static BootstrapHardwareProfile,
    topology_watch: TopologyWatch,
    local_raft_view: Arc<LocalRaftView>,
    identity: Arc<IdentityEngine>,
    read_snapshot: Arc<ArcSwap<ReadSnapshot>>,
    backup_profiles: Arc<Mutex<BackupProfileRegistry>>,
    pitr_archived_segments: Arc<AtomicU64>,
    pitr_archive_gaps: Arc<AtomicU64>,
    l4_tls: Option<Arc<TlsEngine>>,
    peer_tls: Option<Arc<TlsEngine>>,
    pg_tls: Option<Arc<TlsEngine>>,
}

#[derive(Deserialize)]
struct BackupCtlReq {
    profile: String,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    base_archive: Option<String>,
}

#[derive(Deserialize)]
struct BackupVerifyCtlReq {
    profile: String,
    archive: String,
}

#[derive(Deserialize)]
struct NamespaceSnapshotCtlReq {
    action: String,
    namespace: String,
    #[serde(default)]
    snapshot: Option<String>,
    #[serde(default)]
    target_namespace: Option<String>,
}

#[derive(Deserialize)]
struct RestoreNamespaceCtlReq {
    profile: String,
    archive: String,
    namespace: String,
    #[serde(default)]
    base_archive: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn run_logistics_lane(
    inbox: LogisticsLaneInbox,
    writer_inbox: Option<LogisticsLaneInbox>,
    wake_efd: Arc<EventFd>,
    shutdown: Arc<AtomicBool>,
    cmd_tx: mpsc::Sender<EngineCmd>,
    writer_wake: Arc<WriterWake>,
    forward_pool: Arc<ZenonPoolManager<PgForwardConn>>,
    seal_threshold: usize,
    interval: Duration,
    tls_engines: Vec<Arc<TlsEngine>>,
    wal_preconverted_slots: Arc<AtomicU64>,
    pitr_archived_segments: Arc<AtomicU64>,
    pitr_archive_gaps: Arc<AtomicU64>,
    backup_profiles: Arc<Mutex<BackupProfileRegistry>>,
    backup_profiles_redacted: Arc<ArcSwap<Vec<RedactedBackupProfile>>>,
    data_dir: PathBuf,
    mut uds_ctl: Option<UdsCtlServer>,
) {
    let binding = inbox.binding;
    let _ = configure_logistics_thread(binding.logistics_core);
    let lane_id = binding.lane_id as usize;
    let interval_ns = interval.as_nanos().max(1) as u64;
    let mut last_tick_ns = CoreClock::coarse_ns();
    let mut tasks: Vec<LogisticsTask> = Vec::with_capacity(64);
    let mut prezero_buf = AlignedBuf::new_zeroed(PRECONVERT_CHUNK_BYTES, SECTOR_SIZE);
    let mut pitr_queue = CoreWalArchiveQueue::new(
        lane_id as u16,
        DEFAULT_ARCHIVE_MAX_RAM_BYTES,
        DEFAULT_ARCHIVE_TIMEOUT_MS,
    );
    let mut pitr_seen_segs: hashbrown::HashSet<u64> = hashbrown::HashSet::new();
    let mut pitr_reported_archived = 0u64;
    let mut pitr_reported_gaps = 0usize;
    let wake_fd = wake_efd.as_raw_fd();
    let mut pollfds = [libc::pollfd {
        fd: -1,
        events: 0,
        revents: 0,
    }; MAX_LOGISTICS_POLLFDS];

    loop {
        tasks.clear();
        inbox.drain_into(&mut tasks, 64);
        if let Some(w_inbox) = writer_inbox.as_ref() {
            w_inbox.drain_into(&mut tasks, 64);
        }

        let mut stop = false;
        for task in tasks.drain(..) {
            match task {
                LogisticsTask::PreconvertWalSlot { path, target_bytes } => {
                    if let Ok(true) = preconvert_wal_slot(&path, target_bytes, &mut prezero_buf) {
                        wal_preconverted_slots.fetch_add(1, Ordering::Release);
                    }
                }
                LogisticsTask::SealTabletToColdPax {
                    table_id,
                    tablet_id,
                    checkpoint_lsn: _,
                } => {
                    if cmd_tx
                        .send(EngineCmd::SealTabletToColdPax {
                            table_id,
                            tablet_id,
                        })
                        .is_ok()
                    {
                        writer_wake.notify_always();
                    }
                }
                LogisticsTask::RepackColdPax {
                    table_id,
                    tablet_id,
                } => {
                    if cmd_tx
                        .send(EngineCmd::RepackColdPax {
                            table_id,
                            tablet_id,
                        })
                        .is_ok()
                    {
                        writer_wake.notify_always();
                    }
                }
                LogisticsTask::ReclaimWalSlots { checkpoint_lsn } => {
                    if cmd_tx
                        .send(EngineCmd::ReclaimWalSlots { checkpoint_lsn })
                        .is_ok()
                    {
                        writer_wake.notify_always();
                    }
                }
                LogisticsTask::PrewarmPoolLane { lane_id: target } => {
                    let _ = forward_pool.sweep_lane(target as usize, CoreClock::wall_ms());
                }
                LogisticsTask::ReloadTlsFromFiles => {
                    for eng in &tls_engines {
                        let _ = eng.reload_from_files();
                    }
                }
                LogisticsTask::HibernateNamespace { ns_id } => {
                    if cmd_tx
                        .send(EngineCmd::HibernateNamespace { ns_id, reply: None })
                        .is_ok()
                    {
                        writer_wake.notify_always();
                    }
                }
                LogisticsTask::Shutdown => {
                    stop = true;
                }
            }
        }
        if stop || shutdown.load(Ordering::Acquire) {
            break;
        }

        let now_ns = CoreClock::coarse_ns();
        if now_ns.saturating_sub(last_tick_ns) >= interval_ns {
            last_tick_ns = now_ns;
            let _ = forward_pool.sweep_lane(lane_id, CoreClock::wall_ms());
            poll_pitr_archive_tick(
                lane_id,
                &data_dir,
                &backup_profiles,
                &backup_profiles_redacted,
                &mut pitr_queue,
                &mut pitr_seen_segs,
                &mut pitr_reported_archived,
                &mut pitr_reported_gaps,
                &pitr_archived_segments,
                &pitr_archive_gaps,
            );
            if lane_id == 0 {
                if cmd_tx
                    .send(EngineCmd::ShadowTick { seal_threshold })
                    .is_err()
                {
                    break;
                }
                writer_wake.notify_always();
            }
        }

        pollfds[0] = libc::pollfd {
            fd: wake_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut nfds = 1usize;
        let mut listener_idx = 0usize;
        let mut conn_base = 0usize;
        let mut conn_count = 0usize;
        if let Some(ctl) = uds_ctl.as_ref() {
            listener_idx = nfds;
            pollfds[nfds] = libc::pollfd {
                fd: ctl.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
            conn_base = nfds;
            conn_count = ctl.conns.len().min(MAX_UDS_CTL_CONNS);
            for stream in ctl.conns.iter().take(conn_count) {
                pollfds[nfds] = libc::pollfd {
                    fd: stream.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                nfds += 1;
            }
        }

        // SAFETY: pollfds holds nfds <= MAX_LOGISTICS_POLLFDS valid open file descriptors.
        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), nfds as libc::nfds_t, POLL_TIMEOUT_MS) };
        if pollfds[0].revents & libc::POLLIN != 0 {
            wake_efd.drain();
        }
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        if rc <= 0 {
            continue;
        }

        if let Some(ctl) = uds_ctl.as_mut() {
            let mut drop_mask = [false; MAX_UDS_CTL_CONNS];
            let mut shutdown_requested = false;
            for (idx, drop_slot) in drop_mask.iter_mut().enumerate().take(conn_count) {
                let revents = pollfds[conn_base + idx].revents;
                if revents == 0 {
                    continue;
                }
                if revents & libc::POLLIN != 0 {
                    match read_ctl_frame(&mut ctl.conns[idx], &mut ctl.req_buf) {
                        Ok(hdr) => {
                            let (status, resp_body, do_shutdown) = handle_uds_ctl_op(
                                hdr.op,
                                &ctl.req_buf,
                                ctl,
                                &cmd_tx,
                                &writer_wake,
                                &forward_pool,
                                &shutdown,
                            );
                            if write_ctl_frame(
                                &mut ctl.conns[idx],
                                hdr.op,
                                status,
                                &resp_body,
                                &mut ctl.resp_scratch,
                            )
                            .is_err()
                            {
                                *drop_slot = true;
                            }
                            if do_shutdown {
                                shutdown_requested = true;
                                break;
                            }
                        }
                        Err(_) => {
                            *drop_slot = true;
                        }
                    }
                } else if revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                    *drop_slot = true;
                }
            }
            for idx in (0..conn_count).rev() {
                if drop_mask[idx] {
                    ctl.conns.swap_remove(idx);
                }
            }
            if shutdown_requested {
                break;
            }
            if pollfds[listener_idx].revents & libc::POLLIN != 0 {
                loop {
                    match ctl.listener.accept_verified() {
                        Ok(Some((stream, _cred))) => {
                            if ctl.conns.len() < MAX_UDS_CTL_CONNS {
                                ctl.conns.push(stream);
                            }
                        }
                        Ok(None) => break,
                        Err(_) => continue,
                    }
                }
            }
        }
    }
}

fn query_admin_stats(
    cmd_tx: &mpsc::Sender<EngineCmd>,
    writer_wake: &WriterWake,
) -> Option<AdminStats> {
    let (tx, rx) = mpsc::sync_channel(1);
    if cmd_tx.send(EngineCmd::GetStats(tx)).is_err() {
        return None;
    }
    writer_wake.notify_always();
    rx.recv_timeout(Duration::from_secs(2)).ok()
}

fn max_tls_epoch(
    l4_tls: Option<&TlsEngine>,
    peer_tls: Option<&TlsEngine>,
    pg_tls: Option<&TlsEngine>,
) -> u64 {
    let e1 = l4_tls.map_or(0, TlsEngine::epoch);
    let e2 = peer_tls.map_or(0, TlsEngine::epoch);
    let e3 = pg_tls.map_or(0, TlsEngine::epoch);
    e1.max(e2).max(e3)
}

fn parse_cert_serial_hex(raw: &str) -> Result<CertSerial> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let mut digits = [0u8; 40];
    let mut dlen = 0usize;
    for b in hex.bytes() {
        if b == b':' {
            continue;
        }
        let nibble = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => {
                return Err(ZenonError::InvalidArg(format!(
                    "invalid hex digit in certificate serial '{trimmed}'"
                )));
            }
        };
        if dlen >= digits.len() {
            return Err(ZenonError::InvalidArg(
                "certificate serial exceeds 20 bytes".into(),
            ));
        }
        digits[dlen] = nibble;
        dlen += 1;
    }
    if dlen == 0 {
        return Err(ZenonError::InvalidArg(
            "certificate serial must not be empty".into(),
        ));
    }
    let mut bytes = [0u8; 20];
    let mut blen = 0usize;
    let mut pos = 0usize;
    if dlen % 2 == 1 {
        bytes[0] = digits[0];
        blen = 1;
        pos = 1;
    }
    while pos < dlen {
        bytes[blen] = (digits[pos] << 4) | digits[pos + 1];
        blen += 1;
        pos += 2;
    }
    CertSerial::from_slice(&bytes[..blen])
}

fn ctl_error_json(msg: &str) -> Vec<u8> {
    serde_json::json!({ "error": msg }).to_string().into_bytes()
}

fn handle_uds_ctl_op(
    op: CtlOp,
    payload: &[u8],
    ctl: &UdsCtlServer,
    cmd_tx: &mpsc::Sender<EngineCmd>,
    writer_wake: &WriterWake,
    forward_pool: &ZenonPoolManager<PgForwardConn>,
    shutdown: &AtomicBool,
) -> (CtlStatus, Vec<u8>, bool) {
    match op {
        CtlOp::Ping => (CtlStatus::Ok, b"pong".to_vec(), false),
        CtlOp::Status => {
            let Some(stats) = query_admin_stats(cmd_tx, writer_wake) else {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("writer stats unavailable"),
                    false,
                );
            };
            let topo_mode = match ctl.topology_mode {
                TopologyMode::Standalone => "standalone",
                TopologyMode::Quorum => "quorum",
                TopologyMode::LocalAsync => "local_async",
            };
            let tls_epoch = max_tls_epoch(
                ctl.l4_tls.as_deref(),
                ctl.peer_tls.as_deref(),
                ctl.pg_tls.as_deref(),
            );
            let identity_epoch = ctl.identity.snapshot_guard().epoch;
            let body = serde_json::json!({
                "status": "ok",
                "node_id": ctl.node_id.0,
                "topology_mode": topo_mode,
                "cores": ctl.cores,
                "pax_manifest_gen": stats.pax_manifest_gen,
                "boot_recovery_ms": stats.boot_recovery_ms,
                "tls_epoch": tls_epoch,
                "identity_epoch": identity_epoch,
                "pitr_archived_segments": ctl.pitr_archived_segments.load(Ordering::Acquire),
                "pitr_archive_gaps": ctl.pitr_archive_gaps.load(Ordering::Acquire),
            })
            .to_string()
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        CtlOp::Hardware => match serde_json::to_vec(ctl.hardware) {
            Ok(bytes) => (CtlStatus::Ok, bytes, false),
            Err(e) => (
                CtlStatus::InternalError,
                ctl_error_json(&e.to_string()),
                false,
            ),
        },
        CtlOp::Metrics => {
            let Some(stats) = query_admin_stats(cmd_tx, writer_wake) else {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("writer stats unavailable"),
                    false,
                );
            };
            match serde_json::to_vec(&stats) {
                Ok(bytes) => (CtlStatus::Ok, bytes, false),
                Err(e) => (
                    CtlStatus::InternalError,
                    ctl_error_json(&e.to_string()),
                    false,
                ),
            }
        }
        CtlOp::Topology => (
            CtlStatus::Ok,
            format_topology_json(&ctl.topology_watch, &ctl.local_raft_view).into_bytes(),
            false,
        ),
        CtlOp::IdentityEpoch => {
            let snap = ctl.identity.snapshot_guard();
            let body = format!(
                "{{\"epoch\":{},\"users\":{},\"global_roles\":{}}}",
                snap.epoch,
                snap.active_user_count(),
                snap.active_global_role_count(),
            )
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        CtlOp::WalStats => {
            let Some(stats) = query_admin_stats(cmd_tx, writer_wake) else {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("writer stats unavailable"),
                    false,
                );
            };
            let body = serde_json::json!({
                "wal_reclaimed_segments": stats.wal_reclaimed_segments,
                "wal_preconverted_slots": stats.wal_preconverted_slots,
                "pax_checkpoint_lsn": stats.pax_checkpoint_lsn,
                "pax_manifest_gen": stats.pax_manifest_gen,
                "pitr_archived_segments": ctl.pitr_archived_segments.load(Ordering::Acquire),
                "pitr_archive_gaps": ctl.pitr_archive_gaps.load(Ordering::Acquire),
            })
            .to_string()
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        CtlOp::Seal => {
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx.send(EngineCmd::SealAll(tx)).is_err() {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("seal dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(sealed_tablets)) => {
                    let (manifest_gen, lsn) = query_admin_stats(cmd_tx, writer_wake)
                        .map_or((0, 0), |s| (s.pax_manifest_gen, s.pax_checkpoint_lsn));
                    let body = serde_json::json!({
                        "sealed_tablets": sealed_tablets,
                        "pax_manifest_gen": manifest_gen,
                        "pax_checkpoint_lsn": lsn,
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Ok(Err(e)) => (
                    CtlStatus::InternalError,
                    ctl_error_json(&e.to_string()),
                    false,
                ),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("seal timed out"),
                    false,
                ),
            }
        }
        CtlOp::Snapshot => {
            let Ok(name_raw) = std::str::from_utf8(payload) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("snapshot name must be valid UTF-8"),
                    false,
                );
            };
            let name = name_raw.trim();
            if name.is_empty() {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("snapshot name must not be empty"),
                    false,
                );
            }
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx
                .send(EngineCmd::CaptureSnapshot {
                    name: name.to_string(),
                    reply: tx,
                })
                .is_err()
            {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(manifest)) => match serde_json::to_vec(&manifest) {
                    Ok(bytes) => (CtlStatus::Ok, bytes, false),
                    Err(e) => (
                        CtlStatus::InternalError,
                        ctl_error_json(&e.to_string()),
                        false,
                    ),
                },
                Ok(Err(e)) => (
                    CtlStatus::InternalError,
                    ctl_error_json(&e.to_string()),
                    false,
                ),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot timed out"),
                    false,
                ),
            }
        }
        CtlOp::TransferLeader => {
            let Ok(raw) = std::str::from_utf8(payload) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("target node_id must be valid UTF-8"),
                    false,
                );
            };
            let trimmed = raw.trim();
            let target = if trimmed.is_empty() {
                None
            } else {
                match trimmed.parse::<u32>() {
                    Ok(id) if id > 0 => Some(NodeId(id)),
                    _ => {
                        return (
                            CtlStatus::InvalidArg,
                            ctl_error_json("invalid target node_id"),
                            false,
                        );
                    }
                }
            };
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx
                .send(EngineCmd::TransferLeader { target, reply: tx })
                .is_err()
            {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("transfer-leader dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(dst)) => {
                    let body = serde_json::json!({
                        "status": "transfer_initiated",
                        "target": dst.0,
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Ok(Err(ZenonError::InvalidArg(msg))) => {
                    (CtlStatus::InvalidArg, ctl_error_json(&msg), false)
                }
                Ok(Err(e)) => (
                    CtlStatus::InternalError,
                    ctl_error_json(&e.to_string()),
                    false,
                ),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("transfer-leader timed out"),
                    false,
                ),
            }
        }
        CtlOp::TlsReload => {
            let mut engines: Vec<&Arc<TlsEngine>> = Vec::with_capacity(3);
            for eng in [
                ctl.l4_tls.as_ref(),
                ctl.peer_tls.as_ref(),
                ctl.pg_tls.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                if !engines.iter().any(|e| Arc::ptr_eq(e, eng)) {
                    engines.push(eng);
                }
            }
            if engines.is_empty() {
                return (
                    CtlStatus::Unsupported,
                    ctl_error_json("no TLS engines configured"),
                    false,
                );
            }
            for eng in engines {
                if let Err(e) = eng.reload_from_files() {
                    return (
                        CtlStatus::InternalError,
                        ctl_error_json(&e.to_string()),
                        false,
                    );
                }
            }
            let body = serde_json::json!({
                "reloaded": true,
                "l4_tls_epoch": ctl.l4_tls.as_deref().map_or(0, TlsEngine::epoch),
                "peer_tls_epoch": ctl.peer_tls.as_deref().map_or(0, TlsEngine::epoch),
                "pg_tls_epoch": ctl.pg_tls.as_deref().map_or(0, TlsEngine::epoch),
            })
            .to_string()
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        CtlOp::TlsRevoke => {
            let Ok(raw) = std::str::from_utf8(payload) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("certificate serial must be valid UTF-8"),
                    false,
                );
            };
            let serial = match parse_cert_serial_hex(raw) {
                Ok(s) => s,
                Err(e) => {
                    return (CtlStatus::InvalidArg, ctl_error_json(&e.to_string()), false);
                }
            };
            let mut engines: Vec<&Arc<TlsEngine>> = Vec::with_capacity(3);
            for eng in [
                ctl.l4_tls.as_ref(),
                ctl.peer_tls.as_ref(),
                ctl.pg_tls.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                if !engines.iter().any(|e| Arc::ptr_eq(e, eng)) {
                    engines.push(eng);
                }
            }
            if engines.is_empty() {
                return (
                    CtlStatus::Unsupported,
                    ctl_error_json("no TLS engines configured"),
                    false,
                );
            }
            for eng in engines {
                eng.revoke_serial(serial);
            }
            let _ = forward_pool.core().poison_matching(|_| true);
            let tls_epoch = max_tls_epoch(
                ctl.l4_tls.as_deref(),
                ctl.peer_tls.as_deref(),
                ctl.pg_tls.as_deref(),
            );
            let body = serde_json::json!({
                "revoked": serial.to_hex(),
                "tls_epoch": tls_epoch,
            })
            .to_string()
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        CtlOp::Namespaces => {
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx.send(EngineCmd::ListNamespaces(tx)).is_err() {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("namespaces dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(2)) {
                Ok(namespaces) => {
                    let active_count = namespaces.iter().filter(|n| n.state == "Active").count();
                    let total_count = namespaces.len();
                    let body = serde_json::json!({
                        "active_count": active_count,
                        "total_count": total_count,
                        "namespaces": namespaces,
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("namespaces query timed out"),
                    false,
                ),
            }
        }
        CtlOp::Backup => handle_uds_backup(payload, ctl, cmd_tx, writer_wake),
        CtlOp::BackupVerify => handle_uds_backup_verify(payload, ctl),
        CtlOp::NamespaceSnapshot => {
            handle_uds_namespace_snapshot(payload, ctl, cmd_tx, writer_wake)
        }
        CtlOp::RestoreNamespace => handle_uds_restore_namespace(payload, ctl, cmd_tx, writer_wake),
        CtlOp::Shutdown => {
            shutdown.store(true, Ordering::Release);
            writer_wake.notify_always();
            (CtlStatus::Ok, b"{\"shutting_down\":true}".to_vec(), true)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn poll_pitr_archive_tick(
    lane_id: usize,
    data_dir: &Path,
    backup_profiles: &Mutex<BackupProfileRegistry>,
    backup_profiles_redacted: &ArcSwap<Vec<RedactedBackupProfile>>,
    pitr_queue: &mut CoreWalArchiveQueue,
    seen_segs: &mut hashbrown::HashSet<u64>,
    reported_archived: &mut u64,
    reported_gaps: &mut usize,
    pitr_archived_segments: &AtomicU64,
    pitr_archive_gaps: &AtomicU64,
) {
    let redacted = backup_profiles_redacted.load();
    let Some(profile_name) = redacted
        .iter()
        .find(|p| p.pitr_enabled)
        .map(|p| p.name.clone())
    else {
        return;
    };
    let profile = {
        let reg = backup_profiles.lock().unwrap_or_else(|e| e.into_inner());
        reg.get(&profile_name).cloned()
    };
    let Some(profile) = profile else {
        return;
    };
    pitr_queue.max_ram_bytes = profile.archive_max_ram_bytes;
    pitr_queue.archive_timeout_ms = profile.archive_timeout_ms;

    if lane_id == 0 {
        let wal_dir = data_dir.join("wal");
        if let Ok(rd) = std::fs::read_dir(&wal_dir) {
            let mut segs: Vec<(u64, PathBuf)> = Vec::new();
            for entry in rd.flatten() {
                let fname = entry.file_name();
                let s = fname.to_string_lossy();
                if let Some(hex) = s.strip_prefix("wal-").and_then(|x| x.strip_suffix(".seg"))
                    && hex.len() == 16
                    && let Ok(seg_id) = u64::from_str_radix(hex, 16)
                {
                    segs.push((seg_id, entry.path()));
                }
            }
            segs.sort_unstable_by_key(|(id, _)| *id);
            if segs.len() > 1 {
                let sealed_count = segs.len() - 1;
                let now_ms = CoreClock::wall_ms();
                for (seg_id, path) in segs.into_iter().take(sealed_count) {
                    if !seen_segs.insert(seg_id) {
                        continue;
                    }
                    if let Ok(raw_bytes) = std::fs::read(&path)
                        && !raw_bytes.is_empty()
                    {
                        let _ = pitr_queue.enqueue_sealed_segment(WalArchiveEntry {
                            core_id: 0,
                            segment_seq: seg_id,
                            min_lsn: seg_id,
                            max_lsn: seg_id,
                            max_tx_id: 0,
                            sealed_at_ms: now_ms,
                            raw_bytes,
                        });
                    }
                }
            }
        }
    }

    if pitr_queue.pending_count() > 0 {
        let target = TargetBackend::from_kind(&profile.target, 1);
        let _ = pitr_queue.poll_upload(
            CoreClock::wall_ms(),
            &target,
            profile.aead_key,
            profile.zstd_level,
        );
    }

    if pitr_queue.archived_count > *reported_archived {
        let delta = pitr_queue.archived_count - *reported_archived;
        *reported_archived = pitr_queue.archived_count;
        pitr_archived_segments.fetch_add(delta, Ordering::Release);
    }
    if pitr_queue.gaps.len() > *reported_gaps {
        let delta = (pitr_queue.gaps.len() - *reported_gaps) as u64;
        *reported_gaps = pitr_queue.gaps.len();
        pitr_archive_gaps.fetch_add(delta, Ordering::Release);
    }
}

fn next_backup_id() -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed) & 0xfff;
    (CoreClock::wall_ms() << 12) | seq
}

fn map_zenon_err_to_ctl(err: ZenonError) -> (CtlStatus, Vec<u8>, bool) {
    let status = match err {
        ZenonError::InvalidArg(_) | ZenonError::InvalidSql(_) | ZenonError::DuplicateKey(_) => {
            CtlStatus::InvalidArg
        }
        ZenonError::AuthFailed(_) => CtlStatus::Unauthorized,
        ZenonError::NotFound(_) => CtlStatus::NotFound,
        _ => CtlStatus::InternalError,
    };
    (status, ctl_error_json(&err.to_string()), false)
}

fn resolve_ctl_ns_id(snap: &ReadSnapshot, name_or_id: &str) -> Result<NamespaceId> {
    if let Some(id) = snap.ns_id_by_name(name_or_id) {
        return Ok(NamespaceId(id));
    }
    if let Ok(id) = name_or_id.parse::<u32>()
        && snap.namespaces.iter().any(|n| n.ns_id == id)
    {
        return Ok(NamespaceId(id));
    }
    Err(ZenonError::NotFound(format!(
        "namespace '{name_or_id}' not found"
    )))
}

fn handle_uds_backup(
    payload: &[u8],
    ctl: &UdsCtlServer,
    cmd_tx: &mpsc::Sender<EngineCmd>,
    writer_wake: &WriterWake,
) -> (CtlStatus, Vec<u8>, bool) {
    let req: BackupCtlReq = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => {
            return (
                CtlStatus::InvalidArg,
                ctl_error_json(&format!("invalid backup request JSON: {e}")),
                false,
            );
        }
    };
    let profile = {
        let reg = ctl
            .backup_profiles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reg.get(&req.profile.to_ascii_lowercase()).cloned()
    };
    let Some(profile) = profile else {
        return (
            CtlStatus::NotFound,
            ctl_error_json(&format!("backup profile '{}' not found", req.profile)),
            false,
        );
    };

    let ns_filter = match req.namespace.as_deref() {
        Some(ns_name) => {
            let snap = ctl.read_snapshot.load();
            match resolve_ctl_ns_id(&snap, ns_name) {
                Ok(id) => Some(id),
                Err(e) => return map_zenon_err_to_ctl(e),
            }
        }
        None => None,
    };

    let backup_id = next_backup_id();
    let (tx, rx) = mpsc::sync_channel(1);
    if cmd_tx
        .send(EngineCmd::PrepareBackupSnapshot {
            backup_id,
            namespace_filter: ns_filter,
            reply: tx,
        })
        .is_err()
    {
        return (
            CtlStatus::InternalError,
            ctl_error_json("backup snapshot dispatch failed"),
            false,
        );
    }
    writer_wake.notify_always();
    let view = match rx.recv_timeout(Duration::from_secs(30)) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return map_zenon_err_to_ctl(e),
        Err(_) => {
            return (
                CtlStatus::InternalError,
                ctl_error_json("backup snapshot preparation timed out"),
                false,
            );
        }
    };

    let target = TargetBackend::from_kind(&profile.target, ctl.cores);
    let backup_res = run_parallel_backup(
        &BackupRequest {
            data_dir: view.view_dir.clone(),
            backup_id,
            base_archive: req.base_archive,
            namespace_filter: view.namespace_filter,
            worker_threads: ctl.cores,
            zstd_level: profile.zstd_level,
            chunk_size_bytes: profile.chunk_size_bytes,
            aead_key: profile.aead_key,
            checkpoint_lsn: view.checkpoint_lsn,
        },
        &target,
    );

    let _ = std::fs::remove_dir_all(&view.view_dir);
    let _ = cmd_tx.send(EngineCmd::CleanupBackupSnapshots {
        snap_name: view.snap_name,
        ns_ids: view.snapshotted_ns_ids,
    });
    writer_wake.notify_always();

    match backup_res {
        Ok(report) => {
            let body = serde_json::json!({
                "backup_id": report.backup_id,
                "archive_name": report.archive_name,
                "total_chunks": report.total_chunks,
                "reused_chunks": report.reused_chunks,
                "raw_bytes": report.raw_bytes,
                "archive_bytes": report.archive_bytes,
                "elapsed_ms": report.elapsed_ms,
                "worker_threads": report.worker_threads,
                "master_sha256_hex": report.master_sha256_hex,
            })
            .to_string()
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        Err(e) => map_zenon_err_to_ctl(e),
    }
}

fn handle_uds_backup_verify(payload: &[u8], ctl: &UdsCtlServer) -> (CtlStatus, Vec<u8>, bool) {
    let req: BackupVerifyCtlReq = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => {
            return (
                CtlStatus::InvalidArg,
                ctl_error_json(&format!("invalid backup-verify request JSON: {e}")),
                false,
            );
        }
    };
    let profile = {
        let reg = ctl
            .backup_profiles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reg.get(&req.profile.to_ascii_lowercase()).cloned()
    };
    let Some(profile) = profile else {
        return (
            CtlStatus::NotFound,
            ctl_error_json(&format!("backup profile '{}' not found", req.profile)),
            false,
        );
    };

    let target = TargetBackend::from_kind(&profile.target, ctl.cores);
    match verify_backup(&req.archive, profile.aead_key, &target, ctl.cores) {
        Ok(report) => {
            let body = serde_json::json!({
                "archive_name": report.archive_name,
                "backup_id": report.backup_id,
                "chunk_count": report.chunk_count,
                "verified_chunks": report.verified_chunks,
                "reused_chunks": report.reused_chunks,
                "total_raw_bytes": report.total_raw_bytes,
                "master_sha256_hex": report.master_sha256_hex,
            })
            .to_string()
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        Err(e) => map_zenon_err_to_ctl(e),
    }
}

fn handle_uds_namespace_snapshot(
    payload: &[u8],
    ctl: &UdsCtlServer,
    cmd_tx: &mpsc::Sender<EngineCmd>,
    writer_wake: &WriterWake,
) -> (CtlStatus, Vec<u8>, bool) {
    let req: NamespaceSnapshotCtlReq = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => {
            return (
                CtlStatus::InvalidArg,
                ctl_error_json(&format!("invalid namespace-snapshot request JSON: {e}")),
                false,
            );
        }
    };
    let snap = ctl.read_snapshot.load();
    let ns_id = match resolve_ctl_ns_id(&snap, &req.namespace) {
        Ok(id) => id,
        Err(e) => return map_zenon_err_to_ctl(e),
    };

    match req.action.as_str() {
        "create" => {
            let Some(snap_name) = req.snapshot.filter(|s| !s.is_empty()) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("snapshot name is required for action 'create'"),
                    false,
                );
            };
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx
                .send(EngineCmd::SnapshotNamespaceHardlink {
                    ns_id,
                    name: snap_name.clone(),
                    reply: tx,
                })
                .is_err()
            {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(10)) {
                Ok(Ok(path)) => {
                    let body = serde_json::json!({
                        "action": "create",
                        "namespace": req.namespace,
                        "ns_id": ns_id.0,
                        "snapshot": snap_name,
                        "path": path.display().to_string(),
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Ok(Err(e)) => map_zenon_err_to_ctl(e),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot create timed out"),
                    false,
                ),
            }
        }
        "list" => {
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx
                .send(EngineCmd::ListNamespaceSnapshots { ns_id, reply: tx })
                .is_err()
            {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot list dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(snaps)) => {
                    let list: Vec<serde_json::Value> = snaps
                        .into_iter()
                        .map(|s| {
                            serde_json::json!({
                                "name": s.name,
                                "manifest_gen": s.manifest_gen,
                                "pax_file_count": s.pax_file_count,
                                "total_bytes": s.total_bytes,
                            })
                        })
                        .collect();
                    let body = serde_json::json!({
                        "action": "list",
                        "namespace": req.namespace,
                        "ns_id": ns_id.0,
                        "snapshots": list,
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Ok(Err(e)) => map_zenon_err_to_ctl(e),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot list timed out"),
                    false,
                ),
            }
        }
        "rollback" => {
            let Some(snap_name) = req.snapshot.filter(|s| !s.is_empty()) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("snapshot name is required for action 'rollback'"),
                    false,
                );
            };
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx
                .send(EngineCmd::RollbackNamespaceSnapshot {
                    ns_id,
                    name: snap_name.clone(),
                    reply: tx,
                })
                .is_err()
            {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot rollback dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(10)) {
                Ok(Ok(manifest_gen)) => {
                    let body = serde_json::json!({
                        "action": "rollback",
                        "namespace": req.namespace,
                        "ns_id": ns_id.0,
                        "snapshot": snap_name,
                        "manifest_gen": manifest_gen,
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Ok(Err(e)) => map_zenon_err_to_ctl(e),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot rollback timed out"),
                    false,
                ),
            }
        }
        "clone" => {
            let Some(snap_name) = req.snapshot.filter(|s| !s.is_empty()) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("snapshot name is required for action 'clone'"),
                    false,
                );
            };
            let Some(dst_ns) = req.target_namespace.filter(|s| !s.is_empty()) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("target_namespace is required for action 'clone'"),
                    false,
                );
            };
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx
                .send(EngineCmd::CloneNamespaceSnapshot {
                    src_ns_id: ns_id,
                    snap_name: snap_name.clone(),
                    dst_ns_name: dst_ns.clone(),
                    reply: tx,
                })
                .is_err()
            {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot clone dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(10)) {
                Ok(Ok(dst_ns_id)) => {
                    let body = serde_json::json!({
                        "action": "clone",
                        "namespace": req.namespace,
                        "snapshot": snap_name,
                        "target_namespace": dst_ns,
                        "target_ns_id": dst_ns_id.0,
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Ok(Err(e)) => map_zenon_err_to_ctl(e),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot clone timed out"),
                    false,
                ),
            }
        }
        "drop" => {
            let Some(snap_name) = req.snapshot.filter(|s| !s.is_empty()) else {
                return (
                    CtlStatus::InvalidArg,
                    ctl_error_json("snapshot name is required for action 'drop'"),
                    false,
                );
            };
            let (tx, rx) = mpsc::sync_channel(1);
            if cmd_tx
                .send(EngineCmd::DropNamespaceSnapshot {
                    ns_id,
                    name: snap_name.clone(),
                    reply: tx,
                })
                .is_err()
            {
                return (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot drop dispatch failed"),
                    false,
                );
            }
            writer_wake.notify_always();
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(())) => {
                    let body = serde_json::json!({
                        "action": "drop",
                        "namespace": req.namespace,
                        "ns_id": ns_id.0,
                        "snapshot": snap_name,
                        "dropped": true,
                    })
                    .to_string()
                    .into_bytes();
                    (CtlStatus::Ok, body, false)
                }
                Ok(Err(e)) => map_zenon_err_to_ctl(e),
                Err(_) => (
                    CtlStatus::InternalError,
                    ctl_error_json("snapshot drop timed out"),
                    false,
                ),
            }
        }
        other => (
            CtlStatus::InvalidArg,
            ctl_error_json(&format!(
                "invalid snapshot action '{other}' (expected create|list|rollback|clone|drop)"
            )),
            false,
        ),
    }
}

fn handle_uds_restore_namespace(
    payload: &[u8],
    ctl: &UdsCtlServer,
    cmd_tx: &mpsc::Sender<EngineCmd>,
    writer_wake: &WriterWake,
) -> (CtlStatus, Vec<u8>, bool) {
    let req: RestoreNamespaceCtlReq = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => {
            return (
                CtlStatus::InvalidArg,
                ctl_error_json(&format!("invalid restore-namespace request JSON: {e}")),
                false,
            );
        }
    };
    let profile = {
        let reg = ctl
            .backup_profiles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reg.get(&req.profile.to_ascii_lowercase()).cloned()
    };
    let Some(profile) = profile else {
        return (
            CtlStatus::NotFound,
            ctl_error_json(&format!("backup profile '{}' not found", req.profile)),
            false,
        );
    };

    let target = TargetBackend::from_kind(&profile.target, ctl.cores);
    let stage_id = next_backup_id();
    let stage_root = ctl
        .data_dir
        .join(format!(".online_ns_restore_{stage_id:016x}"));
    let meta_stage = stage_root.join("sys_meta");
    let ns_stage = stage_root.join("ns_data");
    if let Err(e) = std::fs::create_dir_all(&meta_stage) {
        return map_zenon_err_to_ctl(ZenonError::Io(e));
    }

    let resolve_res: Result<(u32, String, NamespaceQuota)> = (|| {
        let _ = run_parallel_restore(
            &RestoreRequest {
                archive_name: req.archive.clone(),
                base_archive: req.base_archive.clone(),
                target_data_dir: meta_stage.clone(),
                namespace_filter: Some(NamespaceId::SYSTEM),
                aead_key: profile.aead_key,
                worker_threads: ctl.cores,
                pitr_to_tx: None,
                pitr_to_ts_ms: None,
            },
            &target,
        )?;
        let reg_path = meta_stage.join("namespaces/registry.bin");
        if reg_path.is_file() {
            let entries = decode_registry_bin(&std::fs::read(&reg_path)?)?;
            let lower = req.namespace.to_ascii_lowercase();
            if let Some(meta) = entries.iter().find(|m| m.name.eq_ignore_ascii_case(&lower)) {
                return Ok((meta.ns_id, meta.name.clone(), meta.quota));
            }
            if let Ok(parsed_id) = req.namespace.parse::<u32>()
                && let Some(meta) = entries.iter().find(|m| m.ns_id == parsed_id)
            {
                return Ok((meta.ns_id, meta.name.clone(), meta.quota));
            }
        }
        let snap = ctl.read_snapshot.load();
        if let Ok(live_id) = resolve_ctl_ns_id(&snap, &req.namespace) {
            return Ok((
                live_id.0,
                req.namespace.to_ascii_lowercase(),
                NamespaceQuota::default(),
            ));
        }
        Err(ZenonError::NotFound(format!(
            "namespace '{}' not found in archive '{}'",
            req.namespace, req.archive
        )))
    })();

    let (archived_ns_id, resolved_name, quota) = match resolve_res {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&stage_root);
            return map_zenon_err_to_ctl(e);
        }
    };

    let restore_res = run_parallel_restore(
        &RestoreRequest {
            archive_name: req.archive.clone(),
            base_archive: req.base_archive,
            target_data_dir: ns_stage.clone(),
            namespace_filter: Some(NamespaceId(archived_ns_id)),
            aead_key: profile.aead_key,
            worker_threads: ctl.cores,
            pitr_to_tx: None,
            pitr_to_ts_ms: None,
        },
        &target,
    );
    let report = match restore_res {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&stage_root);
            return map_zenon_err_to_ctl(e);
        }
    };

    let staged_ns_dir = namespace_dir(&ns_stage, archived_ns_id);
    let (tx, rx) = mpsc::sync_channel(1);
    if cmd_tx
        .send(EngineCmd::MountRestoredNamespace {
            ns_name: resolved_name.clone(),
            archived_ns_id,
            quota,
            staged_ns_dir,
            reply: tx,
        })
        .is_err()
    {
        let _ = std::fs::remove_dir_all(&stage_root);
        return (
            CtlStatus::InternalError,
            ctl_error_json("restore-namespace mount dispatch failed"),
            false,
        );
    }
    writer_wake.notify_always();
    let mount_res = rx.recv_timeout(Duration::from_secs(30));
    let _ = std::fs::remove_dir_all(&stage_root);

    match mount_res {
        Ok(Ok(mounted_ns_id)) => {
            let body = serde_json::json!({
                "archive_name": report.archive_name,
                "namespace": resolved_name,
                "ns_id": mounted_ns_id.0,
                "restored_files": report.restored_files,
                "restored_chunks": report.restored_chunks,
                "bytes_written": report.bytes_written,
                "elapsed_ms": report.elapsed_ms,
            })
            .to_string()
            .into_bytes();
            (CtlStatus::Ok, body, false)
        }
        Ok(Err(e)) => map_zenon_err_to_ctl(e),
        Err(_) => (
            CtlStatus::InternalError,
            ctl_error_json("restore-namespace mount timed out"),
            false,
        ),
    }
}

fn preconvert_wal_slot(
    path: &Path,
    target_bytes: u64,
    prezero_buf: &mut AlignedBuf,
) -> Result<bool> {
    if target_bytes == 0 {
        return Ok(false);
    }
    if let Ok(meta) = std::fs::metadata(path)
        && meta.len() >= target_bytes
    {
        return Ok(false);
    }

    let tmp_path = path.with_extension("seg.prealloc");
    let c_tmp = CString::new(tmp_path.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in wal prealloc path".into()))?;
    let c_dst = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in wal segment path".into()))?;

    // SAFETY: c_tmp is NUL-terminated; O_DIRECT avoids polluting OS page cache with pre-zeroed WAL extents.
    let mut fd = unsafe {
        libc::open(
            c_tmp.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_DIRECT | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        // QUIRK: tmpfs/overlayfs reject O_DIRECT with EINVAL/EOPNOTSUPP; fall back to buffered pre-zero + fdatasync.
        if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) {
            // SAFETY: c_tmp is NUL-terminated.
            fd = unsafe {
                libc::open(
                    c_tmp.as_ptr(),
                    libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(ZenonError::Io(std::io::Error::last_os_error()));
            }
        } else {
            return Err(ZenonError::Io(err));
        }
    }
    // SAFETY: fd is a freshly opened uniquely owned file descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let target_size = align_up(target_bytes as usize, SECTOR_SIZE) as u64;
    // SAFETY: owned holds a valid open fd; mode 0 allocates physical extents and sets i_size.
    let rc = unsafe { libc::fallocate(owned.as_raw_fd(), 0, 0, target_size as libc::off_t) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EINVAL)) {
            // SAFETY: fallback to ftruncate when filesystem rejects fallocate.
            if unsafe { libc::ftruncate(owned.as_raw_fd(), target_size as libc::off_t) } != 0 {
                let terr = std::io::Error::last_os_error();
                let _ = std::fs::remove_file(&tmp_path);
                return Err(ZenonError::Io(terr));
            }
        } else {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ZenonError::Io(err));
        }
    }

    let chunk_cap = prezero_buf.len().min(PRECONVERT_CHUNK_BYTES);
    let mut off = 0u64;
    while off < target_size {
        let chunk = ((target_size - off) as usize).min(chunk_cap);
        // SAFETY: owned is open and prezero_buf is 4 KiB-aligned with chunk <= prezero_buf.len().
        let n = unsafe {
            libc::pwrite(
                owned.as_raw_fd(),
                prezero_buf.as_ptr().cast::<libc::c_void>(),
                chunk,
                off as libc::off_t,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ZenonError::Io(err));
        }
        if n == 0 {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ZenonError::Io(std::io::Error::new(
                ErrorKind::WriteZero,
                "short preconvert wal write",
            )));
        }
        off += n as u64;
    }

    loop {
        // SAFETY: owned is a valid open fd.
        if unsafe { libc::fdatasync(owned.as_raw_fd()) } == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ZenonError::Io(err));
        }
    }
    drop(owned);

    // QUIRK: link(2) fails atomically with EEXIST if CoreWal already opened & populated `path`, preventing rename from clobbering a live WAL segment.
    // SAFETY: c_tmp and c_dst are valid NUL-terminated paths.
    let link_rc = unsafe { libc::link(c_tmp.as_ptr(), c_dst.as_ptr()) };
    let link_err = if link_rc != 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    let _ = std::fs::remove_file(&tmp_path);

    if let Some(err) = link_err {
        if err.kind() == ErrorKind::AlreadyExists {
            return Ok(false);
        }
        return Err(ZenonError::Io(err));
    }

    if let Some(parent) = path.parent() {
        let _ = fsync_parent_dir(parent);
    }
    Ok(true)
}

fn fsync_parent_dir(dir: &Path) -> Result<()> {
    let c_path = CString::new(dir.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in dir path".into()))?;
    // SAFETY: c_path is NUL-terminated.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: fd is a freshly opened directory descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    loop {
        // SAFETY: owned holds a valid directory fd.
        if unsafe { libc::fsync(owned.as_raw_fd()) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(ZenonError::Io(err));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_admin_http(
    listener: TcpListener,
    pg_addr: SocketAddr,
    hardware: &'static BootstrapHardwareProfile,
    shutdown: Arc<AtomicBool>,
    cmd_tx: mpsc::Sender<EngineCmd>,
    writer_wake: Arc<WriterWake>,
    topology_watch: TopologyWatch,
    local_raft_view: Arc<LocalRaftView>,
    identity: Arc<IdentityEngine>,
) {
    let fd = listener.as_raw_fd();
    while !shutdown.load(Ordering::Acquire) {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd points to a single valid pollfd struct.
        let rc = unsafe { libc::poll(&mut pfd, 1, POLL_TIMEOUT_MS) };
        if rc <= 0 {
            continue;
        }
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let Ok((mut stream, _)) = listener.accept() else {
            continue;
        };
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

        let mut req_buf = [0u8; 2048];
        let Ok(n) = stream.read(&mut req_buf) else {
            continue;
        };
        if n == 0 {
            continue;
        }
        let req_str = String::from_utf8_lossy(&req_buf[..n]);
        let mut line = req_str.lines().next().unwrap_or("").split_whitespace();
        let method = line.next().unwrap_or("");
        let path = line.next().unwrap_or("");

        let (status, body) = match (method, path) {
            ("GET", "/health") => (
                "200 OK",
                format!("{{\"status\":\"ok\",\"listen\":\"{pg_addr}\"}}"),
            ),
            ("GET", "/hardware") => (
                "200 OK",
                serde_json::to_string(hardware).unwrap_or_else(|_| "{}".into()),
            ),
            ("GET", "/topology") => (
                "200 OK",
                format_topology_json(&topology_watch, &local_raft_view),
            ),
            ("GET", "/identity/epoch") => {
                let snap = identity.snapshot_guard();
                (
                    "200 OK",
                    format!(
                        "{{\"epoch\":{},\"users\":{},\"global_roles\":{}}}",
                        snap.epoch,
                        snap.active_user_count(),
                        snap.active_global_role_count(),
                    ),
                )
            }
            ("POST", "/transfer-leader") => {
                let target = req_str
                    .split_once("\r\n\r\n")
                    .and_then(|(_, b)| serde_json::from_str::<serde_json::Value>(b.trim()).ok())
                    .and_then(|v| v.get("target").and_then(|t| t.as_u64()))
                    .map(|id| NodeId(id as u32));
                let (tx, rx) = mpsc::sync_channel(1);
                if cmd_tx
                    .send(EngineCmd::TransferLeader { target, reply: tx })
                    .is_ok()
                {
                    writer_wake.notify_always();
                    match rx.recv_timeout(Duration::from_secs(5)) {
                        Ok(Ok(dst)) => (
                            "200 OK",
                            format!("{{\"status\":\"transfer_initiated\",\"target\":{}}}", dst.0),
                        ),
                        Ok(Err(ZenonError::TxConflict(msg))) => {
                            ("409 Conflict", format!("{{\"error\":\"{msg}\"}}"))
                        }
                        Ok(Err(e)) => ("400 Bad Request", format!("{{\"error\":\"{e}\"}}")),
                        Err(_) => (
                            "503 Service Unavailable",
                            "{\"error\":\"unavailable\"}".into(),
                        ),
                    }
                } else {
                    (
                        "503 Service Unavailable",
                        "{\"error\":\"unavailable\"}".into(),
                    )
                }
            }
            ("GET", "/metrics") => {
                let (tx, rx) = mpsc::sync_channel(1);
                if cmd_tx.send(EngineCmd::GetStats(tx)).is_ok() {
                    writer_wake.notify_always();
                    if let Ok(stats) = rx.recv_timeout(Duration::from_secs(2)) {
                        let json = serde_json::to_string(&stats).unwrap_or_else(|_| "{}".into());
                        ("200 OK", json)
                    } else {
                        (
                            "503 Service Unavailable",
                            "{\"error\":\"unavailable\"}".into(),
                        )
                    }
                } else {
                    (
                        "503 Service Unavailable",
                        "{\"error\":\"unavailable\"}".into(),
                    )
                }
            }
            ("POST", "/seal") => {
                let (tx, rx) = mpsc::sync_channel(1);
                if cmd_tx.send(EngineCmd::SealAll(tx)).is_ok() {
                    writer_wake.notify_always();
                    if let Ok(Ok(sealed)) = rx.recv_timeout(Duration::from_secs(5)) {
                        ("200 OK", format!("{{\"sealed_tablets\":{sealed}}}"))
                    } else {
                        (
                            "500 Internal Server Error",
                            "{\"error\":\"seal failed\"}".into(),
                        )
                    }
                } else {
                    (
                        "500 Internal Server Error",
                        "{\"error\":\"seal failed\"}".into(),
                    )
                }
            }
            ("POST", "/snapshot") => {
                let (tx, rx) = mpsc::sync_channel(1);
                if cmd_tx
                    .send(EngineCmd::CaptureSnapshot {
                        name: "admin_snapshot".into(),
                        reply: tx,
                    })
                    .is_ok()
                {
                    writer_wake.notify_always();
                    if let Ok(Ok(manifest)) = rx.recv_timeout(Duration::from_secs(5)) {
                        (
                            "200 OK",
                            format!(
                                "{{\"snapshot_id\":{},\"tables\":{}}}",
                                manifest.snapshot_id,
                                manifest.tables.len()
                            ),
                        )
                    } else {
                        (
                            "500 Internal Server Error",
                            "{\"error\":\"snapshot failed\"}".into(),
                        )
                    }
                } else {
                    (
                        "500 Internal Server Error",
                        "{\"error\":\"snapshot failed\"}".into(),
                    )
                }
            }
            _ => ("404 Not Found", "{\"error\":\"not found\"}".into()),
        };

        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    }
}
