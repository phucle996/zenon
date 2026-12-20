use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use zenon_config::ZenonConfig;
use zenon_core::{BootstrapHardwareProfile, Result, ZenonError};
use zenon_tls::{
    ALPN_POSTGRESQL, ALPN_ZENON_L4, ALPN_ZENON_PEER, ClientAuthMode, TlsEngine, TlsFilePaths,
};
use zenon_topology::{FailureDomain, NodeId, RaftConfig, ReplicaRole, TopologyMode};
use zenon_wal::WalConfig;
use zenon_wire::{DEFAULT_SCRAM_ITERATIONS, ScramCredentials, TenantLimits};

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
