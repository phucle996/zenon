use std::net::SocketAddr;

use zenon_core::{BootstrapHardwareProfile, Result, ZenonError};

use crate::schema::ZenonConfig;

const MAX_WAL_SEGMENT_MB: u64 = 64 * 1024;

fn validate_socket_addr(field: &str, raw: &str) -> Result<()> {
    raw.parse::<SocketAddr>()
        .map_err(|e| ZenonError::InvalidArg(format!("invalid {field} '{raw}': {e}")))?;
    Ok(())
}

impl ZenonConfig {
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

        if self.wal.segment_size_mb < 1 || self.wal.segment_size_mb > MAX_WAL_SEGMENT_MB {
            return Err(ZenonError::InvalidArg(format!(
                "wal.segment_size_mb must be in 1..={MAX_WAL_SEGMENT_MB}"
            )));
        }
        let seg_bytes = self
            .wal
            .segment_size_mb
            .checked_mul(1024 * 1024)
            .ok_or_else(|| ZenonError::InvalidArg("wal.segment_size_mb byte overflow".into()))?;
        if self.wal.batch_buf_kb < 4 || !self.wal.batch_buf_kb.is_multiple_of(4) {
            return Err(ZenonError::InvalidArg(
                "wal.batch_buf_kb must be >= 4 and a multiple of 4".into(),
            ));
        }
        let batch_bytes = self
            .wal
            .batch_buf_kb
            .checked_mul(1024)
            .ok_or_else(|| ZenonError::InvalidArg("wal.batch_buf_kb byte overflow".into()))?;
        if (batch_bytes as u64) > seg_bytes {
            return Err(ZenonError::InvalidArg(
                "wal.batch_buf_kb must not exceed wal.segment_size_mb".into(),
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
        if self.storage.max_active_namespaces > self.storage.max_namespaces {
            return Err(ZenonError::InvalidArg(
                "storage.max_active_namespaces must not exceed storage.max_namespaces".into(),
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
        let mut seen_sink_names: Vec<&str> = Vec::with_capacity(self.stream.sinks.len());
        for (idx, sink) in self.stream.sinks.iter().enumerate() {
            if sink.name.is_empty() {
                return Err(ZenonError::InvalidArg(format!(
                    "stream.sinks[{idx}].name must not be empty"
                )));
            }
            if seen_sink_names.contains(&sink.name.as_str()) {
                return Err(ZenonError::InvalidArg(format!(
                    "duplicate sink name '{}' in stream.sinks",
                    sink.name
                )));
            }
            seen_sink_names.push(sink.name.as_str());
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
