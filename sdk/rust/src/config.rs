use std::path::PathBuf;

use zenon_core::{Result, ZenonError};

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub addr: String,
    pub ns_name: String,
    pub user: String,
    pub password: Option<String>,
    pub producer_id: String,
    pub tls_ca_pem: Option<PathBuf>,
    pub tls_cert_pem: Option<PathBuf>,
    pub tls_key_pem: Option<PathBuf>,
    pub server_name: Option<String>,
    pub max_conns: usize,
    pub use_crc_over_tls: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            addr: "127.0.0.1:5434".into(),
            ns_name: "default".into(),
            user: "zenon".into(),
            password: None,
            producer_id: String::new(),
            tls_ca_pem: None,
            tls_cert_pem: None,
            tls_key_pem: None,
            server_name: None,
            max_conns: 8,
            use_crc_over_tls: false,
        }
    }
}

impl ClientConfig {
    pub fn validate(&self) -> Result<()> {
        if self.addr.is_empty() {
            return Err(ZenonError::InvalidArg("addr must be non-empty".into()));
        }
        if self.ns_name.is_empty() {
            return Err(ZenonError::InvalidArg("ns_name must be non-empty".into()));
        }
        if self.user.is_empty() {
            return Err(ZenonError::InvalidArg("user must be non-empty".into()));
        }
        let pid = self.producer_id.trim();
        if pid.is_empty() || pid.len() > 32 {
            return Err(ZenonError::InvalidArg(
                "producer_id is required (1..=32 bytes)".into(),
            ));
        }
        if self.tls_cert_pem.is_some() != self.tls_key_pem.is_some() {
            return Err(ZenonError::InvalidArg(
                "tls_cert_pem and tls_key_pem must both be set or both omitted".into(),
            ));
        }
        if self.tls_cert_pem.is_some() && self.tls_ca_pem.is_none() {
            return Err(ZenonError::InvalidArg(
                "tls_ca_pem is required when mTLS client cert/key are set".into(),
            ));
        }
        Ok(())
    }

    pub fn seed_addrs(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .addr
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if out.is_empty() {
            out.push(self.addr.clone());
        }
        out
    }

    pub fn effective_max_conns(&self) -> usize {
        self.max_conns.clamp(1, 64)
    }

    pub fn resolved_server_name(&self) -> String {
        if let Some(ref sni) = self.server_name
            && !sni.is_empty()
        {
            return sni.clone();
        }
        if let Some(rest) = self.addr.strip_prefix('[')
            && let Some(end) = rest.find(']')
        {
            return rest[..end].to_owned();
        }
        match self.addr.rsplit_once(':') {
            Some((host, _)) if !host.is_empty() => host.to_owned(),
            _ => self.addr.clone(),
        }
    }
}
