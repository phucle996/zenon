use zenon_core::NamespaceId;
pub use zenon_core::{MAX_PRODUCER_ID_LEN, ProducerId};
use zenon_identity::UserId;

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
