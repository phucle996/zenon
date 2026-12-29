pub(crate) mod der_parser;
pub mod pki_gen;

use zenon_core::{Result, ZenonError};

pub use der_parser::parse_peer_cert_der;

pub(crate) const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
pub(crate) const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];
pub const MAX_CERT_IDENTITY_LEN: usize = 64;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedPeerCert {
    pub serial: CertSerial,
    pub node_id: Option<u32>,
    common_name_len: u8,
    common_name: [u8; MAX_CERT_IDENTITY_LEN],
    spiffe_user_len: u8,
    spiffe_user: [u8; MAX_CERT_IDENTITY_LEN],
}

impl ParsedPeerCert {
    #[inline]
    pub const fn with_serial(serial: CertSerial) -> Self {
        Self {
            serial,
            node_id: None,
            common_name_len: 0,
            common_name: [0u8; MAX_CERT_IDENTITY_LEN],
            spiffe_user_len: 0,
            spiffe_user: [0u8; MAX_CERT_IDENTITY_LEN],
        }
    }

    #[inline]
    pub(crate) fn set_common_name(&mut self, s: &str) {
        let b = s.as_bytes();
        if b.is_empty() || b.len() > MAX_CERT_IDENTITY_LEN {
            return;
        }
        self.common_name[..b.len()].copy_from_slice(b);
        self.common_name_len = b.len() as u8;
    }

    #[inline]
    pub(crate) fn set_spiffe_user(&mut self, s: &str) {
        let b = s.as_bytes();
        if b.is_empty() || b.len() > MAX_CERT_IDENTITY_LEN {
            return;
        }
        self.spiffe_user[..b.len()].copy_from_slice(b);
        self.spiffe_user_len = b.len() as u8;
    }

    #[inline]
    pub fn common_name(&self) -> Option<&str> {
        let n = (self.common_name_len as usize).min(MAX_CERT_IDENTITY_LEN);
        if n == 0 {
            return None;
        }
        // SAFETY: `set_common_name` only copies bytes from a valid `&str`.
        Some(unsafe { std::str::from_utf8_unchecked(&self.common_name[..n]) })
    }

    #[inline]
    pub const fn extract_node_id(&self) -> Option<u32> {
        self.node_id
    }

    #[inline]
    pub fn extract_identity_username(&self) -> Option<&str> {
        let u = (self.spiffe_user_len as usize).min(MAX_CERT_IDENTITY_LEN);
        if u > 0 {
            // SAFETY: `set_spiffe_user` only copies bytes from a valid `&str`.
            return Some(unsafe { std::str::from_utf8_unchecked(&self.spiffe_user[..u]) });
        }
        self.common_name()
    }
}
