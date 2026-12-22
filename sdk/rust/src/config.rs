use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use zenon_core::{CoreClock, Result, ZenonError};

static POOL_PRODUCER_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn generate_producer_id(prefix: &str) -> String {
    let pid = std::process::id();
    let seq = POOL_PRODUCER_SEQ.fetch_add(1, Ordering::Relaxed);
    let mix = CoreClock::now_ns() ^ ((pid as u64) << 32) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    format!(
        "{prefix}-{pid:x}-{seq:x}-{:08x}",
        (mix & 0xFFFF_FFFF) as u32
    )
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub addr: String,
    pub ns_name: String,
    pub user: String,
    pub password: Option<String>,
    pub producer_id: Option<String>,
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
            producer_id: None,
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
        if let Some(ref pid) = self.producer_id
            && (pid.is_empty() || pid.len() > 32)
        {
            return Err(ZenonError::InvalidArg(
                "producer_id length must be 1..=32 bytes".into(),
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
