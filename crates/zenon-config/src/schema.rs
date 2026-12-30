use std::path::PathBuf;
use std::sync::atomic::{Ordering, compiler_fence};

use serde::{Deserialize, Serialize};

pub(crate) fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid aligned mutable reference within the owned slice.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

pub(crate) fn zeroize_string(s: &mut String) {
    // SAFETY: Writing all NUL bytes preserves valid UTF-8 for the string buffer.
    let bytes = unsafe { s.as_bytes_mut() };
    zeroize_bytes(bytes);
    s.clear();
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    pub node_id: u32,
    pub data_dir: PathBuf,
    pub uds_socket: Option<PathBuf>,
    pub admin_http: Option<String>,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            node_id: 1,
            data_dir: PathBuf::from("./zenon_data"),
            uds_socket: None,
            admin_http: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerConfigEntry {
    pub id: u32,
    pub peer_addr: String,
    pub client_addr: String,
    pub role: String,
    pub region: String,
    pub zone: String,
    pub rack: String,
}

impl Default for PeerConfigEntry {
    fn default() -> Self {
        Self {
            id: 0,
            peer_addr: String::new(),
            client_addr: String::new(),
            role: String::from("voter"),
            region: String::from("default"),
            zone: String::from("default"),
            rack: String::from("default"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyConfig {
    pub mode: String,
    pub peer_listen: Option<String>,
    pub peer_psk: Option<String>,
    pub max_staleness_ms: u64,
    pub peers: Vec<PeerConfigEntry>,
}

impl Default for TopologyConfig {
    fn default() -> Self {
        Self {
            mode: String::from("standalone"),
            peer_listen: None,
            peer_psk: None,
            max_staleness_ms: 5000,
            peers: Vec::new(),
        }
    }
}

impl Drop for TopologyConfig {
    fn drop(&mut self) {
        if let Some(ref mut psk) = self.peer_psk {
            zeroize_string(psk);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportConfig {
    pub listen: String,
    pub max_conns: usize,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            listen: String::from("127.0.0.1:5432"),
            max_conns: 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalFileConfig {
    pub segment_size_mb: u64,
    pub batch_buf_kb: usize,
}

impl Default for WalFileConfig {
    fn default() -> Self {
        Self {
            segment_size_mb: 64,
            batch_buf_kb: 256,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageConfig {
    pub seal_threshold: usize,
    pub logistics_interval_ms: u64,
    pub max_namespaces: usize,
    pub max_active_namespaces: usize,
    pub ns_idle_evict_ms: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            seal_threshold: 4096,
            logistics_interval_ms: 2000,
            max_namespaces: 100_000,
            max_active_namespaces: 256,
            ns_idle_evict_ms: 300_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityConfig {
    pub auth_mode: String,
    pub user: String,
    pub password: String,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            auth_mode: String::from("trust"),
            user: String::from("zenon"),
            password: String::new(),
        }
    }
}

impl Drop for IdentityConfig {
    fn drop(&mut self) {
        zeroize_string(&mut self.password);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsConfig {
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub client_ca_path: Option<PathBuf>,
    pub client_auth: String,
    pub ktls_mode: String,
    pub peer_cert_path: Option<PathBuf>,
    pub peer_key_path: Option<PathBuf>,
    pub peer_ca_path: Option<PathBuf>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            cert_path: None,
            key_path: None,
            client_ca_path: None,
            client_auth: String::from("none"),
            ktls_mode: String::from("auto"),
            peer_cert_path: None,
            peer_key_path: None,
            peer_ca_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservabilityConfig {
    pub log_level: String,
    pub log_format: String,
    pub metrics_enabled: bool,
    pub metrics_listen: String,
    pub slow_query_ms: u64,
    pub perf_pmu_enabled: bool,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            log_level: String::from("info"),
            log_format: String::from("text"),
            metrics_enabled: false,
            metrics_listen: String::from("127.0.0.1:9100"),
            slow_query_ms: 0,
            perf_pmu_enabled: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamSinkConfig {
    pub name: String,
    pub kind: String,
    pub ns_id: u32,
    #[serde(default)]
    pub namespace: String,
    pub endpoint: String,
    pub topic: String,
    pub outbound_only: bool,
    #[serde(default = "default_sink_max_lag")]
    pub max_lag_entries: u64,
    #[serde(default)]
    pub ack_protocol: bool,
}

fn default_sink_max_lag() -> u64 {
    4096
}

impl Default for StreamSinkConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: String::from("kafka"),
            ns_id: 0,
            namespace: String::new(),
            endpoint: String::new(),
            topic: String::new(),
            outbound_only: true,
            max_lag_entries: default_sink_max_lag(),
            ack_protocol: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamConfig {
    pub enabled: bool,
    pub replay_max_events_per_ns: usize,
    pub resume_ttl_ms: u64,
    pub coalesce_interval_ms: u64,
    pub sinks: Vec<StreamSinkConfig>,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            replay_max_events_per_ns: 4096,
            resume_ttl_ms: 30_000,
            coalesce_interval_ms: 5,
            sinks: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZenonConfig {
    pub node: NodeConfig,
    pub topology: TopologyConfig,
    pub transport: TransportConfig,
    pub wal: WalFileConfig,
    pub storage: StorageConfig,
    pub identity: IdentityConfig,
    pub tls: TlsConfig,
    #[serde(default)]
    pub observability: ObservabilityConfig,
    #[serde(default)]
    pub stream: StreamConfig,
}

impl ZenonConfig {
    pub fn effective_uds_socket(&self) -> PathBuf {
        match &self.node.uds_socket {
            Some(path) => path.clone(),
            None => self.node.data_dir.join("zenond.sock"),
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeKnobs {
    pub wal_segment_bytes: u64,
    pub wal_batch_buf_bytes: usize,
    pub max_conns: usize,
    pub seal_threshold: usize,
    pub logistics_interval_ms: u64,
    pub max_namespaces: usize,
    pub max_active_namespaces: usize,
    pub ns_idle_evict_ms: u64,
    pub max_staleness_ms: u64,
    pub slow_query_ms: u64,
    pub stream_replay_max_events: usize,
    pub stream_resume_ttl_ms: u64,
    pub stream_coalesce_ms: u64,
    pub node_id: u32,
    pub metrics_enabled: u8,
    pub perf_pmu_enabled: u8,
    pub stream_enabled: u8,
    pub _pad: u8,
}

const _: () = assert!(std::mem::size_of::<RuntimeKnobs>() == 112);

impl RuntimeKnobs {
    #[inline]
    pub fn from_config(cfg: &ZenonConfig) -> Self {
        Self {
            wal_segment_bytes: cfg.wal.segment_size_mb.saturating_mul(1024 * 1024),
            wal_batch_buf_bytes: cfg.wal.batch_buf_kb.saturating_mul(1024),
            max_conns: cfg.transport.max_conns,
            seal_threshold: cfg.storage.seal_threshold,
            logistics_interval_ms: cfg.storage.logistics_interval_ms,
            max_namespaces: cfg.storage.max_namespaces,
            max_active_namespaces: cfg.storage.max_active_namespaces,
            ns_idle_evict_ms: cfg.storage.ns_idle_evict_ms,
            max_staleness_ms: cfg.topology.max_staleness_ms,
            slow_query_ms: cfg.observability.slow_query_ms,
            stream_replay_max_events: cfg.stream.replay_max_events_per_ns,
            stream_resume_ttl_ms: cfg.stream.resume_ttl_ms,
            stream_coalesce_ms: cfg.stream.coalesce_interval_ms,
            node_id: cfg.node.node_id,
            metrics_enabled: u8::from(cfg.observability.metrics_enabled),
            perf_pmu_enabled: u8::from(cfg.observability.perf_pmu_enabled),
            stream_enabled: u8::from(cfg.stream.enabled),
            _pad: 0,
        }
    }
}
