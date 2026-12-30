use serde::{Deserialize, Serialize};

use crate::algo::hash::fnv1a_64;
use crate::{NamespaceId, Result, TxId, ZenonError};

pub const MAX_PRODUCER_ID_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProducerId {
    len: u8,
    bytes: [u8; MAX_PRODUCER_ID_LEN],
    hash: u64,
}

impl ProducerId {
    pub const UNASSIGNED: Self = Self {
        len: 0,
        bytes: [0u8; MAX_PRODUCER_ID_LEN],
        hash: 0,
    };

    pub const LOCAL: Self = {
        let mut bytes = [0u8; MAX_PRODUCER_ID_LEN];
        bytes[0] = b'l';
        bytes[1] = b'o';
        bytes[2] = b'c';
        bytes[3] = b'a';
        bytes[4] = b'l';
        Self {
            len: 5,
            bytes,
            hash: fnv1a_64(b"local"),
        }
    };

    pub const ZENON: Self = {
        let mut bytes = [0u8; MAX_PRODUCER_ID_LEN];
        bytes[0] = b'z';
        bytes[1] = b'e';
        bytes[2] = b'n';
        bytes[3] = b'o';
        bytes[4] = b'n';
        Self {
            len: 5,
            bytes,
            hash: fnv1a_64(b"zenon"),
        }
    };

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

pub const ROW_FLAG_LIVE: u8 = 1 << 0;
pub const ROW_FLAG_LOCK_EX: u8 = 1 << 1;
pub const ROW_FLAG_LOCK_SH: u8 = 1 << 2;
pub const ROW_FLAG_HAS_WAITERS: u8 = 1 << 3;
pub const ROW_FLAG_LOCK_MASK: u8 = ROW_FLAG_LOCK_EX | ROW_FLAG_LOCK_SH;

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RowMetaFlags(pub u8);

const _: () = assert!(std::mem::size_of::<RowMetaFlags>() == 1);

impl Default for RowMetaFlags {
    #[inline(always)]
    fn default() -> Self {
        Self::LIVE
    }
}

impl RowMetaFlags {
    pub const DEAD: Self = Self(0);
    pub const LIVE: Self = Self(ROW_FLAG_LIVE);

    #[inline(always)]
    pub const fn from_live(live: bool) -> Self {
        if live { Self::LIVE } else { Self::DEAD }
    }

    #[inline(always)]
    pub const fn from_deleted(deleted: bool) -> Self {
        if deleted { Self::DEAD } else { Self::LIVE }
    }

    #[inline(always)]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[inline(always)]
    pub const fn is_live(self) -> bool {
        (self.0 & ROW_FLAG_LIVE) != 0
    }

    #[inline(always)]
    pub const fn is_deleted(self) -> bool {
        (self.0 & ROW_FLAG_LIVE) == 0
    }

    #[inline(always)]
    pub fn set_live(&mut self, live: bool) {
        if live {
            self.0 |= ROW_FLAG_LIVE;
        } else {
            self.0 &= !ROW_FLAG_LIVE;
        }
    }

    #[inline(always)]
    pub const fn is_locked(self) -> bool {
        (self.0 & ROW_FLAG_LOCK_MASK) != 0
    }

    #[inline(always)]
    pub const fn is_locked_ex(self) -> bool {
        (self.0 & ROW_FLAG_LOCK_EX) != 0
    }

    #[inline(always)]
    pub const fn is_locked_sh(self) -> bool {
        (self.0 & ROW_FLAG_LOCK_SH) != 0
    }

    #[inline(always)]
    pub const fn has_waiters(self) -> bool {
        (self.0 & ROW_FLAG_HAS_WAITERS) != 0
    }

    #[inline(always)]
    pub fn set_lock_bits(&mut self, locked_ex: bool, locked_sh: bool, has_waiters: bool) {
        let mut v = self.0 & !(ROW_FLAG_LOCK_MASK | ROW_FLAG_HAS_WAITERS);
        if locked_ex {
            v |= ROW_FLAG_LOCK_EX;
        }
        if locked_sh {
            v |= ROW_FLAG_LOCK_SH;
        }
        if has_waiters {
            v |= ROW_FLAG_HAS_WAITERS;
        }
        self.0 = v;
    }

    #[inline(always)]
    pub fn clear_locks(&mut self) {
        self.0 &= !(ROW_FLAG_LOCK_MASK | ROW_FLAG_HAS_WAITERS);
    }

    #[inline(always)]
    pub const fn persistent_only(self) -> Self {
        Self(self.0 & ROW_FLAG_LIVE)
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct FenceToken(pub u64);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RowLockMode {
    Shared = 1,
    Exclusive = 2,
}

impl RowLockMode {
    #[inline(always)]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Shared),
            2 => Some(Self::Exclusive),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum RowLockPolicy {
    #[default]
    Wait = 0,
    NoWait = 1,
    SkipLocked = 2,
}

impl RowLockPolicy {
    #[inline(always)]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Wait),
            1 => Some(Self::NoWait),
            2 => Some(Self::SkipLocked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RowLockClause {
    pub mode: RowLockMode,
    pub policy: RowLockPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockOwner {
    Tx(TxId),
    Producer {
        ns_id: NamespaceId,
        producer_id: ProducerId,
    },
}
