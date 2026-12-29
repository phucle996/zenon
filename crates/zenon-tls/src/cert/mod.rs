pub(crate) mod der_parser;
pub mod pki_gen;

use zenon_core::{Result, ZenonError};

pub use der_parser::parse_peer_cert_der;

pub(crate) const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
pub(crate) const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CertSerial {
    pub len: u8,
    pub bytes: [u8; 20],
}

impl CertSerial {
    pub fn from_slice(src: &[u8]) -> Result<Self> {
        if src.is_empty() {
            return Err(ZenonError::InvalidArg("empty certificate serial".into()));
        }
        let mut trimmed = src;
        while trimmed.len() > 1 && trimmed[0] == 0 {
            trimmed = &trimmed[1..];
        }
        if trimmed.len() > 20 {
            return Err(ZenonError::InvalidArg(
                "certificate serial exceeds 20 bytes".into(),
            ));
        }
        let mut bytes = [0u8; 20];
        bytes[..trimmed.len()].copy_from_slice(trimmed);
        Ok(Self {
            len: trimmed.len() as u8,
            bytes,
        })
    }

    pub fn from_u64(val: u64) -> Self {
        let raw = val.to_be_bytes();
        let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
        let slice = &raw[start..];
        let mut bytes = [0u8; 20];
        bytes[..slice.len()].copy_from_slice(slice);
        Self {
            len: slice.len() as u8,
            bytes,
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..(self.len as usize).min(20)]
    }

    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let slice = self.as_slice();
        let mut out = String::with_capacity(slice.len() * 2);
        for &b in slice {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPeerCert {
    pub serial: CertSerial,
    pub common_name: Option<String>,
    pub san_uris: Vec<String>,
    pub san_dns: Vec<String>,
}

impl ParsedPeerCert {
    pub fn extract_node_id(&self) -> Option<u32> {
        for uri in &self.san_uris {
            if let Some(rest) = uri.strip_prefix("spiffe://zenon/node/")
                && let Ok(id) = rest.parse::<u32>()
            {
                return Some(id);
            }
        }
        for dns in &self.san_dns {
            if let Some(rest) = dns
                .strip_prefix("node-")
                .and_then(|s| s.strip_suffix(".zenon.internal"))
                && let Ok(id) = rest.parse::<u32>()
            {
                return Some(id);
            }
        }
        None
    }

    pub fn extract_identity_username(&self) -> Option<&str> {
        for uri in &self.san_uris {
            if let Some(user) = uri.strip_prefix("spiffe://zenon/user/")
                && !user.is_empty()
                && !user.contains('/')
            {
                return Some(user);
            }
        }
        self.common_name.as_deref().filter(|s| !s.is_empty())
    }
}
