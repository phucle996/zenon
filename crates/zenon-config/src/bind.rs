use std::fs;
use std::path::{Path, PathBuf};

use zenon_core::{Result, ZenonError};

use crate::schema::{PeerConfigEntry, StreamSinkConfig, ZenonConfig};
use crate::toml_parser::{TomlEntry, TomlValue, parse_toml};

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

impl ZenonConfig {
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
                                cfg.topology.max_staleness_ms = expect_u64(entry)?;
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
}
