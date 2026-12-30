use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use zenon_config::{ConfigVault, ObservabilityConfig, RuntimeKnobs, StreamConfig, ZenonConfig};
use zenon_core::{BootstrapHardwareProfile, Result, ZenonError};
use zenon_identity::{DEFAULT_SCRAM_ITERATIONS, ScramCredentials};
use zenon_pool::{
    DEFAULT_CONN_IDLE_TIMEOUT_MS, DEFAULT_MAX_CONNS_PER_CORE, HARD_MAX_CONNS_PER_CORE,
};
use zenon_tls::{AlpnProtocol, ClientAuthMode, TlsEngine, TlsFilePaths};
use zenon_topology::{
    DEFAULT_DEAD_NODE_TIMEOUT_MS, FailureDomain, NodeId, RaftConfig, ReplicaRole, TopologyMode,
};
use zenon_wal::WalConfig;

use crate::topology_runtime::PeerSpec;

const DEFAULT_MAX_STALENESS_MS: u64 = 5000;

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
    pub data_dir: PathBuf,
    pub cores: usize,
    pub writer_cores: usize,
    pub default_ns_shards: u16,
    pub default_ns_replicas: u16,
    pub auth: AuthMode,
    pub client_tls: Option<Arc<TlsEngine>>,
    pub peer_tls: Option<Arc<TlsEngine>>,
    pub uds_socket: Option<PathBuf>,
    pub admin_addr: Option<SocketAddr>,
    pub wal_config: WalConfig,
    pub max_slab_conns: usize,
    pub conn_idle_timeout_ms: u64,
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
    pub dead_node_timeout_ms: u64,
    pub raft_config: RaftConfig,
    pub observability: ObservabilityConfig,
    pub stream: StreamConfig,
    pub config_vault: Option<Arc<ConfigVault>>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:5432".parse().unwrap(),
            data_dir: PathBuf::from("./zenon_data"),
            cores: 1,
            writer_cores: 1,
            default_ns_shards: 0,
            default_ns_replicas: 0,
            auth: AuthMode::Trust,
            client_tls: None,
            peer_tls: None,
            uds_socket: None,
            admin_addr: None,
            wal_config: WalConfig::default(),
            max_slab_conns: DEFAULT_MAX_CONNS_PER_CORE,
            conn_idle_timeout_ms: DEFAULT_CONN_IDLE_TIMEOUT_MS,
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
            dead_node_timeout_ms: DEFAULT_DEAD_NODE_TIMEOUT_MS,
            raft_config: RaftConfig::default(),
            observability: ObservabilityConfig::default(),
            stream: StreamConfig::default(),
            config_vault: None,
        }
    }
}

impl ServerConfig {
    pub fn from_vault(vault: Arc<ConfigVault>, hw: &BootstrapHardwareProfile) -> Result<Self> {
        let mut srv = vault.with_config(|cfg| Self::from_zenon_config(cfg, hw))??;
        srv.config_vault = Some(vault);
        Ok(srv)
    }

    pub fn from_zenon_config(cfg: &ZenonConfig, hw: &BootstrapHardwareProfile) -> Result<Self> {
        cfg.validate_against_sot(hw)?;

        let listen_addr = cfg
            .transport
            .listen
            .parse::<SocketAddr>()
            .map_err(|e| ZenonError::InvalidArg(format!("invalid transport.listen: {e}")))?;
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
                "spare" => ReplicaRole::Spare,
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

        let client_tls = match (&cfg.tls.cert_path, &cfg.tls.key_path) {
            (Some(cert_path), Some(key_path)) => {
                let paths = TlsFilePaths {
                    cert_path: cert_path.clone(),
                    key_path: key_path.clone(),
                    client_ca_path: cfg.tls.client_ca_path.clone(),
                    peer_ca_path: None,
                };
                let eng = TlsEngine::from_files(
                    paths,
                    client_auth,
                    AlpnProtocol::Native,
                    enable_ktls,
                )?;
                Some(Arc::new(eng))
            }
            _ => None,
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
                    AlpnProtocol::Peer,
                    enable_ktls,
                )?;
                Some(Arc::new(eng))
            }
            _ => None,
        };

        let knobs = RuntimeKnobs::from_config(cfg);
        let wal_config = WalConfig {
            segment_size: knobs.wal_segment_bytes,
            batch_buf_size: knobs.wal_batch_buf_bytes,
            gc_live_ratio_threshold: 0.5,
        };

        let total_phys = hw.cpu.frontline_cores.len().max(1);
        let default_writers = if topology_mode == TopologyMode::Standalone {
            1
        } else {
            (total_phys / 2).max(1)
        };
        Ok(Self {
            listen_addr,
            data_dir: cfg.node.data_dir.clone(),
            cores: total_phys,
            writer_cores: default_writers,
            default_ns_shards: 0,
            default_ns_replicas: 0,
            auth,
            client_tls,
            peer_tls,
            uds_socket: Some(cfg.effective_uds_socket()),
            admin_addr,
            wal_config,
            max_slab_conns: cfg.transport.max_conns.clamp(16, HARD_MAX_CONNS_PER_CORE),
            conn_idle_timeout_ms: DEFAULT_CONN_IDLE_TIMEOUT_MS,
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
            dead_node_timeout_ms: DEFAULT_DEAD_NODE_TIMEOUT_MS,
            raft_config: RaftConfig::default(),
            observability: cfg.observability.clone(),
            stream: cfg.stream.clone(),
            config_vault: None,
        })
    }
}
