use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zenon_core::{BootstrapHardwareProfile, Result, ZenonError};

use crate::toml_parser::{TomlEntry, TomlValue, parse_toml};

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

fn entry_err(entry: &TomlEntry, msg: impl AsRef<str>) -> ZenonError {
    ZenonError::InvalidArg(format!(
        "zenon.toml:{}: key '{}': {}",
        entry.line,
        entry.key,
        msg.as_ref()
    ))
}

fn expect_str(entry: &TomlEntry) -> Result<String> {
    match &entry.value {
        TomlValue::Str(s) => Ok(s.clone()),
        other => Err(entry_err(
            entry,
            format!("expected string, got {}", other.type_name()),
        )),
    }
}

fn expect_opt_str(entry: &TomlEntry) -> Result<Option<String>> {
    let s = expect_str(entry)?;
    if s.is_empty() { Ok(None) } else { Ok(Some(s)) }
}

fn expect_opt_path(entry: &TomlEntry) -> Result<Option<PathBuf>> {
    let s = expect_str(entry)?;
    if s.is_empty() {
        Ok(None)
    } else {
        Ok(Some(PathBuf::from(s)))
    }
}

fn expect_u32(entry: &TomlEntry) -> Result<u32> {
    match &entry.value {
        TomlValue::Int(v) => u32::try_from(*v)
            .map_err(|_| entry_err(entry, format!("value {v} out of range for u32"))),
        other => Err(entry_err(
            entry,
            format!("expected integer, got {}", other.type_name()),
        )),
    }
}

fn expect_u64(entry: &TomlEntry) -> Result<u64> {
    match &entry.value {
        TomlValue::Int(v) => u64::try_from(*v)
            .map_err(|_| entry_err(entry, format!("value {v} out of range for u64"))),
        other => Err(entry_err(
            entry,
            format!("expected integer, got {}", other.type_name()),
        )),
    }
}

fn expect_usize(entry: &TomlEntry) -> Result<usize> {
    match &entry.value {
        TomlValue::Int(v) => usize::try_from(*v)
            .map_err(|_| entry_err(entry, format!("value {v} out of range for usize"))),
        other => Err(entry_err(
            entry,
            format!("expected integer, got {}", other.type_name()),
        )),
    }
}

fn expect_bool(entry: &TomlEntry) -> Result<bool> {
    match &entry.value {
        TomlValue::Bool(v) => Ok(*v),
        other => Err(entry_err(
            entry,
            format!("expected boolean, got {}", other.type_name()),
        )),
    }
}

fn validate_socket_addr(field: &str, raw: &str) -> Result<()> {
    raw.parse::<SocketAddr>()
        .map_err(|e| ZenonError::InvalidArg(format!("invalid {field} '{raw}': {e}")))?;
    Ok(())
}

impl ZenonConfig {
    pub fn effective_uds_socket(&self) -> PathBuf {
        match &self.node.uds_socket {
            Some(path) => path.clone(),
            None => self.node.data_dir.join("zenond.sock"),
        }
    }

    pub fn from_toml_file(path: &Path) -> Result<Self> {
        let src = fs::read_to_string(path)?;
        Self::from_toml_str(&src)
    }

    pub fn from_toml_str(src: &str) -> Result<Self> {
        let doc = parse_toml(src)?;
        if let Some(entry) = doc.root.first() {
            return Err(ZenonError::InvalidArg(format!(
                "zenon.toml:{}: unexpected top-level key '{}'",
                entry.line, entry.key
            )));
        }

        let mut cfg = Self::default();

        for table in &doc.tables {
            match table.name.as_str() {
                "node" => {
                    for entry in &table.entries {
                        match entry.key.as_str() {
                            "node_id" => cfg.node.node_id = expect_u32(entry)?,
                            "data_dir" => cfg.node.data_dir = PathBuf::from(expect_str(entry)?),
                            "uds_socket" => cfg.node.uds_socket = expect_opt_path(entry)?,
                            "admin_http" => cfg.node.admin_http = expect_opt_str(entry)?,
                            unknown => {
                                return Err(ZenonError::InvalidArg(format!(
                                    "zenon.toml:{}: unknown key '{}' in [node]",
                                    entry.line, unknown
                                )));
                            }
                        }
                    }
                }
                "topology" => {
                    for entry in &table.entries {
                        match entry.key.as_str() {
                            "mode" => cfg.topology.mode = expect_str(entry)?,
                            "peer_listen" => cfg.topology.peer_listen = expect_opt_str(entry)?,
                            "peer_psk" => cfg.topology.peer_psk = expect_opt_str(entry)?,
                            "max_staleness_ms" => {
                                cfg.topology.max_staleness_ms = expect_u64(entry)?
                            }
                            unknown => {
                                return Err(ZenonError::InvalidArg(format!(
                                    "zenon.toml:{}: unknown key '{}' in [topology]",
                                    entry.line, unknown
                                )));
                            }
                        }
                    }
                }
                "transport" => {
                    for entry in &table.entries {
                        match entry.key.as_str() {
                            "listen" => cfg.transport.listen = expect_str(entry)?,
                            "max_conns" => cfg.transport.max_conns = expect_usize(entry)?,
                            unknown => {
                                return Err(ZenonError::InvalidArg(format!(
                                    "zenon.toml:{}: unknown key '{}' in [transport]",
                                    entry.line, unknown
                                )));
                            }
                        }
                    }
                }
                "wal" => {
                    for entry in &table.entries {
                        match entry.key.as_str() {
                            "segment_size_mb" => cfg.wal.segment_size_mb = expect_u64(entry)?,
                            "batch_buf_kb" => cfg.wal.batch_buf_kb = expect_usize(entry)?,
                            unknown => {
                                return Err(ZenonError::InvalidArg(format!(
                                    "zenon.toml:{}: unknown key '{}' in [wal]",
                                    entry.line, unknown
                                )));
                            }
                        }
                    }
                }
                "storage" => {
                    for entry in &table.entries {
                        match entry.key.as_str() {
                            "seal_threshold" => cfg.storage.seal_threshold = expect_usize(entry)?,
                            "logistics_interval_ms" => {
                                cfg.storage.logistics_interval_ms = expect_u64(entry)?;
                            }
                            "max_namespaces" => {
                                cfg.storage.max_namespaces = expect_usize(entry)?;
                            }
                            "max_active_namespaces" => {
                                cfg.storage.max_active_namespaces = expect_usize(entry)?;
                            }
                            "ns_idle_evict_ms" => {
                                cfg.storage.ns_idle_evict_ms = expect_u64(entry)?;
                            }
                            unknown => {
                                return Err(ZenonError::InvalidArg(format!(
                                    "zenon.toml:{}: unknown key '{}' in [storage]",
                                    entry.line, unknown
                                )));
                            }
                        }
                    }
                }
                "identity" => {
                    for entry in &table.entries {
                        match entry.key.as_str() {
                            "auth_mode" => cfg.identity.auth_mode = expect_str(entry)?,
                            "user" => cfg.identity.user = expect_str(entry)?,
                            "password" => cfg.identity.password = expect_str(entry)?,
                            unknown => {
                                return Err(ZenonError::InvalidArg(format!(
                                    "zenon.toml:{}: unknown key '{}' in [identity]",
                                    entry.line, unknown
                                )));
                            }
                        }
                    }
                }
                "tls" => {
                    for entry in &table.entries {
                        match entry.key.as_str() {
                            "cert_path" => cfg.tls.cert_path = expect_opt_path(entry)?,
                            "key_path" => cfg.tls.key_path = expect_opt_path(entry)?,
                            "client_ca_path" => cfg.tls.client_ca_path = expect_opt_path(entry)?,
                            "client_auth" => cfg.tls.client_auth = expect_str(entry)?,
                            "ktls_mode" => cfg.tls.ktls_mode = expect_str(entry)?,
                            "peer_cert_path" => cfg.tls.peer_cert_path = expect_opt_path(entry)?,
                            "peer_key_path" => cfg.tls.peer_key_path = expect_opt_path(entry)?,
                            "peer_ca_path" => cfg.tls.peer_ca_path = expect_opt_path(entry)?,
                            unknown => {
                                return Err(ZenonError::InvalidArg(format!(
                                    "zenon.toml:{}: unknown key '{}' in [tls]",
                                    entry.line, unknown
                                )));
                            }
                        }
                    }
                }
                "observability" => {
                    for entry in &table.entries {
                        match entry.key.as_str() {
                            "log_level" => cfg.observability.log_level = expect_str(entry)?,
                            "log_format" => cfg.observability.log_format = expect_str(entry)?,
                            "metrics_enabled" => {
                                cfg.observability.metrics_enabled = expect_bool(entry)?;
                            }
                            "metrics_listen" => {
                                cfg.observability.metrics_listen = expect_str(entry)?;
                            }
                            "slow_query_ms" => {
                                cfg.observability.slow_query_ms = expect_u64(entry)?;
                            }
                            "perf_pmu_enabled" => {
                                cfg.observability.perf_pmu_enabled = expect_bool(entry)?;
                            }
                            unknown => {
                                return Err(ZenonError::InvalidArg(format!(
                                    "zenon.toml:{}: unknown key '{}' in [observability]",
                                    entry.line, unknown
                                )));
                            }
                        }
                    }
                }
                "stream" => {
                    for entry in &table.entries {
                        match entry.key.as_str() {
                            "enabled" => cfg.stream.enabled = expect_bool(entry)?,
                            "replay_max_events_per_ns" => {
                                cfg.stream.replay_max_events_per_ns = expect_usize(entry)?;
                            }
                            "resume_ttl_ms" => {
                                cfg.stream.resume_ttl_ms = expect_u64(entry)?;
                            }
                            "coalesce_interval_ms" => {
                                cfg.stream.coalesce_interval_ms = expect_u64(entry)?;
                            }
                            unknown => {
                                return Err(ZenonError::InvalidArg(format!(
                                    "zenon.toml:{}: unknown key '{}' in [stream]",
                                    entry.line, unknown
                                )));
                            }
                        }
                    }
                }
                unknown => {
                    return Err(ZenonError::InvalidArg(format!(
                        "zenon.toml:{}: unknown section '[{}]'",
                        table.line, unknown
                    )));
                }
            }
        }

        for table in &doc.array_tables {
            match table.name.as_str() {
                "topology.peers" => {
                    let mut peer = PeerConfigEntry::default();
                    for entry in &table.entries {
                        match entry.key.as_str() {
                            "id" => peer.id = expect_u32(entry)?,
                            "peer_addr" => peer.peer_addr = expect_str(entry)?,
                            "client_addr" => peer.client_addr = expect_str(entry)?,
                            "role" => peer.role = expect_str(entry)?,
                            "region" => peer.region = expect_str(entry)?,
                            "zone" => peer.zone = expect_str(entry)?,
                            "rack" => peer.rack = expect_str(entry)?,
                            unknown => {
                                return Err(ZenonError::InvalidArg(format!(
                                    "zenon.toml:{}: unknown key '{}' in [[topology.peers]]",
                                    entry.line, unknown
                                )));
                            }
                        }
                    }
                    cfg.topology.peers.push(peer);
                }
                "stream.sinks" => {
                    let mut sink = StreamSinkConfig::default();
                    for entry in &table.entries {
                        match entry.key.as_str() {
                            "name" => sink.name = expect_str(entry)?,
                            "kind" => sink.kind = expect_str(entry)?,
                            "ns_id" => sink.ns_id = expect_u32(entry)?,
                            "namespace" => sink.namespace = expect_str(entry)?,
                            "endpoint" => sink.endpoint = expect_str(entry)?,
                            "topic" => sink.topic = expect_str(entry)?,
                            "outbound_only" => sink.outbound_only = expect_bool(entry)?,
                            "max_lag_entries" => sink.max_lag_entries = expect_u64(entry)?,
                            "ack_protocol" => sink.ack_protocol = expect_bool(entry)?,
                            unknown => {
                                return Err(ZenonError::InvalidArg(format!(
                                    "zenon.toml:{}: unknown key '{}' in [[stream.sinks]]",
                                    entry.line, unknown
                                )));
                            }
                        }
                    }
                    cfg.stream.sinks.push(sink);
                }
                other => {
                    return Err(ZenonError::InvalidArg(format!(
                        "zenon.toml:{}: unknown array table '[[{}]]'",
                        table.line, other
                    )));
                }
            }
        }

        Ok(cfg)
    }

    pub fn validate_against_sot(&self, hw: &BootstrapHardwareProfile) -> Result<()> {
        if self.node.node_id == 0 {
            return Err(ZenonError::InvalidArg("node.node_id must be > 0".into()));
        }
        if self.node.data_dir.as_os_str().is_empty() {
            return Err(ZenonError::InvalidArg(
                "node.data_dir must not be empty".into(),
            ));
        }
        if let Some(ref addr) = self.node.admin_http {
            validate_socket_addr("node.admin_http", addr)?;
        }

        validate_socket_addr("transport.listen", &self.transport.listen)?;
        if self.transport.max_conns < 1 {
            return Err(ZenonError::InvalidArg(
                "transport.max_conns must be >= 1".into(),
            ));
        }

        if self.wal.segment_size_mb < 1 {
            return Err(ZenonError::InvalidArg(
                "wal.segment_size_mb must be >= 1".into(),
            ));
        }
        if self.wal.batch_buf_kb < 4 || !self.wal.batch_buf_kb.is_multiple_of(4) {
            return Err(ZenonError::InvalidArg(
                "wal.batch_buf_kb must be >= 4 and a multiple of 4".into(),
            ));
        }

        if self.storage.logistics_interval_ms == 0 {
            return Err(ZenonError::InvalidArg(
                "storage.logistics_interval_ms must be >= 1".into(),
            ));
        }
        if self.storage.max_namespaces < 1 {
            return Err(ZenonError::InvalidArg(
                "storage.max_namespaces must be >= 1".into(),
            ));
        }
        if self.storage.max_active_namespaces < 1 {
            return Err(ZenonError::InvalidArg(
                "storage.max_active_namespaces must be >= 1".into(),
            ));
        }

        if let Some(ref addr) = self.topology.peer_listen {
            validate_socket_addr("topology.peer_listen", addr)?;
        }
        if let Some(ref psk) = self.topology.peer_psk
            && psk.is_empty()
        {
            return Err(ZenonError::InvalidArg(
                "topology.peer_psk must not be empty".into(),
            ));
        }

        let is_clustered = match self.topology.mode.as_str() {
            "standalone" => false,
            "quorum" | "local_async" => true,
            other => {
                return Err(ZenonError::InvalidArg(format!(
                    "invalid topology.mode '{other}' (expected standalone|quorum|local_async)"
                )));
            }
        };

        let mut seen_peer_ids = Vec::with_capacity(self.topology.peers.len());
        for (idx, peer) in self.topology.peers.iter().enumerate() {
            if peer.id == 0 {
                return Err(ZenonError::InvalidArg(format!(
                    "topology.peers[{idx}].id must be > 0"
                )));
            }
            if seen_peer_ids.contains(&peer.id) {
                return Err(ZenonError::InvalidArg(format!(
                    "duplicate peer id {} in topology.peers",
                    peer.id
                )));
            }
            seen_peer_ids.push(peer.id);
            validate_socket_addr(&format!("topology.peers[{idx}].peer_addr"), &peer.peer_addr)?;
            validate_socket_addr(
                &format!("topology.peers[{idx}].client_addr"),
                &peer.client_addr,
            )?;
            if !matches!(
                peer.role.as_str(),
                "voter" | "hot_standby" | "learner" | "spare"
            ) {
                return Err(ZenonError::InvalidArg(format!(
                    "invalid topology.peers[{idx}].role '{}' (expected voter|hot_standby|learner|spare)",
                    peer.role
                )));
            }
        }

        if is_clustered {
            if self.topology.peer_listen.is_none() {
                return Err(ZenonError::InvalidArg(format!(
                    "topology.peer_listen is required when topology.mode = '{}'",
                    self.topology.mode
                )));
            }
            if self.topology.peers.is_empty() {
                return Err(ZenonError::InvalidArg(format!(
                    "topology.peers must not be empty when topology.mode = '{}'",
                    self.topology.mode
                )));
            }
            if !seen_peer_ids.contains(&self.node.node_id) {
                return Err(ZenonError::InvalidArg(format!(
                    "topology.peers must include local node.node_id {}",
                    self.node.node_id
                )));
            }
        }

        if !matches!(
            self.identity.auth_mode.as_str(),
            "trust" | "identity" | "cleartext" | "scram"
        ) {
            return Err(ZenonError::InvalidArg(format!(
                "invalid identity.auth_mode '{}' (expected trust|identity|cleartext|scram)",
                self.identity.auth_mode
            )));
        }

        if !matches!(
            self.tls.client_auth.as_str(),
            "none" | "mtls-scram" | "mtls-cert"
        ) {
            return Err(ZenonError::InvalidArg(format!(
                "invalid tls.client_auth '{}' (expected none|mtls-scram|mtls-cert)",
                self.tls.client_auth
            )));
        }

        match self.tls.ktls_mode.as_str() {
            "auto" | "off" => {}
            "force" => {
                if !hw.kernel.ktls_available {
                    return Err(ZenonError::KernelUnsupported(
                        "tls.ktls_mode = 'force' requires Linux kTLS support".into(),
                    ));
                }
            }
            other => {
                return Err(ZenonError::InvalidArg(format!(
                    "invalid tls.ktls_mode '{other}' (expected auto|force|off)"
                )));
            }
        }

        if self.tls.cert_path.is_some() != self.tls.key_path.is_some() {
            return Err(ZenonError::InvalidArg(
                "tls.cert_path and tls.key_path must be specified together".into(),
            ));
        }

        let peer_tls_set = usize::from(self.tls.peer_cert_path.is_some())
            + usize::from(self.tls.peer_key_path.is_some())
            + usize::from(self.tls.peer_ca_path.is_some());
        if peer_tls_set != 0 && peer_tls_set != 3 {
            return Err(ZenonError::InvalidArg(
                "tls.peer_cert_path, tls.peer_key_path, and tls.peer_ca_path must be specified together"
                    .into(),
            ));
        }

        if matches!(self.tls.client_auth.as_str(), "mtls-scram" | "mtls-cert") {
            if self.tls.client_ca_path.is_none() {
                return Err(ZenonError::InvalidArg(format!(
                    "tls.client_ca_path is required when tls.client_auth = '{}'",
                    self.tls.client_auth
                )));
            }
            if self.tls.cert_path.is_none() {
                return Err(ZenonError::InvalidArg(format!(
                    "tls.cert_path and tls.key_path are required when tls.client_auth = '{}'",
                    self.tls.client_auth
                )));
            }
        }

        if !matches!(
            self.observability.log_level.as_str(),
            "debug" | "info" | "warn" | "error"
        ) {
            return Err(ZenonError::InvalidArg(format!(
                "invalid observability.log_level '{}' (expected debug|info|warn|error)",
                self.observability.log_level
            )));
        }
        if !matches!(self.observability.log_format.as_str(), "text" | "json") {
            return Err(ZenonError::InvalidArg(format!(
                "invalid observability.log_format '{}' (expected text|json)",
                self.observability.log_format
            )));
        }
        if self.observability.metrics_enabled {
            validate_socket_addr(
                "observability.metrics_listen",
                &self.observability.metrics_listen,
            )?;
        }

        if self.stream.replay_max_events_per_ns < 1 {
            return Err(ZenonError::InvalidArg(
                "stream.replay_max_events_per_ns must be >= 1".into(),
            ));
        }
        if self.stream.resume_ttl_ms < 1 {
            return Err(ZenonError::InvalidArg(
                "stream.resume_ttl_ms must be >= 1".into(),
            ));
        }
        for (idx, sink) in self.stream.sinks.iter().enumerate() {
            if sink.name.is_empty() {
                return Err(ZenonError::InvalidArg(format!(
                    "stream.sinks[{idx}].name must not be empty"
                )));
            }
            if !matches!(sink.kind.as_str(), "kafka" | "nats" | "webhook") {
                return Err(ZenonError::InvalidArg(format!(
                    "invalid stream.sinks[{idx}].kind '{}' (expected kafka|nats|webhook)",
                    sink.kind
                )));
            }
            validate_socket_addr(&format!("stream.sinks[{idx}].endpoint"), &sink.endpoint)?;
            if sink.topic.is_empty() {
                return Err(ZenonError::InvalidArg(format!(
                    "stream.sinks[{idx}].topic must not be empty"
                )));
            }
            if !sink.outbound_only {
                return Err(ZenonError::InvalidArg(format!(
                    "stream.sinks[{idx}].outbound_only must be true (inbound sink packets are forbidden)"
                )));
            }
        }

        Ok(())
    }
}
