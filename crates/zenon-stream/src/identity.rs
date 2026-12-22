use zenon_core::{NamespaceId, Result, ZenonError};
use zenon_identity::UserId;

pub const MAX_PRODUCER_ID_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProducerId {
    len: u8,
    bytes: [u8; MAX_PRODUCER_ID_LEN],
    hash: u64,
}

impl ProducerId {
    pub fn new(raw: &str) -> Result<Self> {
        let b = raw.as_bytes();
        if b.is_empty() || b.len() > MAX_PRODUCER_ID_LEN {
            return Err(ZenonError::InvalidArg(format!(
                "producer_id length must be 1..={MAX_PRODUCER_ID_LEN}"
            )));
        }
        let mut bytes = [0u8; MAX_PRODUCER_ID_LEN];
        bytes[..b.len()].copy_from_slice(b);
        Ok(Self {
            len: b.len() as u8,
            bytes,
            hash: fnv1a_64(b),
        })
    }

    #[inline(always)]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    #[inline(always)]
    pub fn as_str(&self) -> &str {
        // SAFETY: `ProducerId::new` only initializes `bytes[..len]` from a valid `&str`.
        unsafe { std::str::from_utf8_unchecked(self.as_bytes()) }
    }

    #[inline(always)]
    pub const fn hash_u64(&self) -> u64 {
        self.hash
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientSessionKey {
    pub ns_id: NamespaceId,
    pub user_id: UserId,
    pub producer_id: ProducerId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnStreamTarget {
    pub conn_id: u64,
    pub stream_id: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachState {
    Attached(ConnStreamTarget),
    Detached { since_ns: u64 },
}

impl AttachState {
    #[inline(always)]
    pub const fn target(self) -> Option<ConnStreamTarget> {
        match self {
            Self::Attached(t) => Some(t),
            Self::Detached { .. } => None,
        }
    }
}

#[inline(always)]
pub const fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    let mut i = 0usize;
    while i < bytes.len() {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    h
}
