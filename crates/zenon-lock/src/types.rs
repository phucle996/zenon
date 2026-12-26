use std::collections::VecDeque;
use std::hash::{Hash, Hasher};

use hashbrown::Equivalent;
use zenon_core::{
    FenceToken, LockOwner, NamespaceId, RowLockMode, RowLockPolicy, TableId,
};

pub const DEFAULT_LOCK_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_PRODUCER_GRACE_MS: u64 = 15_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockKey {
    Row { table_id: TableId, pk: Box<[u8]> },
    Advisory { ns_id: NamespaceId, key: i64 },
}

impl Hash for LockKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::Row { table_id, pk } => {
                0u8.hash(state);
                table_id.hash(state);
                pk.as_ref().hash(state);
            }
            Self::Advisory { ns_id, key } => {
                1u8.hash(state);
                ns_id.hash(state);
                key.hash(state);
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct RowLockKeyRef<'a> {
    pub(crate) table_id: TableId,
    pub(crate) pk: &'a [u8],
}

impl Hash for RowLockKeyRef<'_> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        0u8.hash(state);
        self.table_id.hash(state);
        self.pk.hash(state);
    }
}

impl Equivalent<LockKey> for RowLockKeyRef<'_> {
    #[inline]
    fn equivalent(&self, key: &LockKey) -> bool {
        matches!(
            key,
            LockKey::Row { table_id, pk } if *table_id == self.table_id && pk.as_ref() == self.pk
        )
    }
}

#[derive(Clone, Copy)]
pub(crate) struct RowModKeyRef<'a>(pub(crate) TableId, pub(crate) &'a [u8]);

impl Hash for RowModKeyRef<'_> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
        self.1.hash(state);
    }
}

impl Equivalent<(TableId, Vec<u8>)> for RowModKeyRef<'_> {
    #[inline]
    fn equivalent(&self, key: &(TableId, Vec<u8>)) -> bool {
        key.0 == self.0 && key.1.as_slice() == self.1
    }
}

impl LockKey {
    #[inline]
    pub fn row(table_id: TableId, pk: &[u8]) -> Self {
        Self::Row {
            table_id,
            pk: Box::from(pk),
        }
    }

    #[inline]
    pub const fn advisory(ns_id: NamespaceId, key: i64) -> Self {
        Self::Advisory { ns_id, key }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WaiterId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RowLockBits {
    pub locked_ex: bool,
    pub locked_sh: bool,
    pub has_waiters: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowBitUpdate {
    pub table_id: TableId,
    pub pk: Box<[u8]>,
    pub bits: RowLockBits,
}

#[derive(Debug, Clone)]
pub struct LockRequest {
    pub owner: LockOwner,
    pub key: LockKey,
    pub mode: RowLockMode,
    pub policy: RowLockPolicy,
    pub now_ns: u64,
    pub timeout_ms: u64,
    pub lease_ms: u64,
    pub auto_grant_on_wake: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockAcquireOutcome {
    Acquired {
        fence_token: FenceToken,
        row_bits: Option<RowLockBits>,
    },
    Skipped,
    Conflict,
    Deadlock,
    Queued {
        waiter_id: WaiterId,
        row_bits: Option<RowLockBits>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockWakeupKind {
    Retry,
    Granted {
        key: LockKey,
        fence_token: FenceToken,
        lease_ms: u64,
    },
    SerializationFailure,
    Timeout,
    Revoked {
        key: LockKey,
        fence_token: FenceToken,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockWakeup {
    pub waiter_id: WaiterId,
    pub owner: LockOwner,
    pub kind: LockWakeupKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockReleaseReport {
    pub wakeups: Vec<LockWakeup>,
    pub row_updates: Vec<RowBitUpdate>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockSnapshotEntry {
    pub ns_id: Option<NamespaceId>,
    pub table_id: Option<TableId>,
    pub advisory_key: Option<i64>,
    pub owner: LockOwner,
    pub mode: RowLockMode,
    pub granted: bool,
    pub fence_token: FenceToken,
    pub count: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct HolderSlot {
    pub(crate) owner: LockOwner,
    pub(crate) mode: RowLockMode,
    pub(crate) count: u32,
    pub(crate) fence_token: FenceToken,
    pub(crate) lease_ms: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct WaiterSlot {
    pub(crate) waiter_id: WaiterId,
    pub(crate) owner: LockOwner,
    pub(crate) mode: RowLockMode,
    pub(crate) deadline_ns: u64,
    pub(crate) lease_ms: u64,
    pub(crate) auto_grant: bool,
}

#[derive(Debug, Default)]
pub(crate) struct LockEntry {
    pub(crate) holders: Vec<HolderSlot>,
    pub(crate) waiters: VecDeque<WaiterSlot>,
}

impl LockEntry {
    #[inline]
    pub(crate) fn row_bits(&self) -> RowLockBits {
        let mut locked_ex = false;
        let mut locked_sh = false;
        for h in &self.holders {
            match h.mode {
                RowLockMode::Exclusive => locked_ex = true,
                RowLockMode::Shared => locked_sh = true,
            }
        }
        RowLockBits {
            locked_ex,
            locked_sh,
            has_waiters: !self.waiters.is_empty(),
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.holders.is_empty() && self.waiters.is_empty()
    }

    #[inline]
    pub(crate) fn can_grant_immediately(&self, owner: LockOwner, mode: RowLockMode) -> bool {
        if self.holders.is_empty() {
            return true;
        }
        match mode {
            RowLockMode::Shared => {
                let any_other_ex = self
                    .holders
                    .iter()
                    .any(|h| h.owner != owner && h.mode == RowLockMode::Exclusive);
                if any_other_ex {
                    return false;
                }
                let already_holder = self.holders.iter().any(|h| h.owner == owner);
                if already_holder {
                    return true;
                }
                !self
                    .waiters
                    .iter()
                    .any(|w| w.mode == RowLockMode::Exclusive)
            }
            RowLockMode::Exclusive => self.holders.iter().all(|h| h.owner == owner),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct ProducerPresence {
    pub(crate) active_conns: u32,
    pub(crate) detached_deadline_ns: Option<u64>,
    pub(crate) grace_ms: u64,
}

pub(crate) struct ContendedWaitReq {
    pub(crate) owner: LockOwner,
    pub(crate) key: LockKey,
    pub(crate) is_row: bool,
    pub(crate) mode: RowLockMode,
    pub(crate) now_ns: u64,
    pub(crate) timeout_ms: u64,
    pub(crate) lease_ms: u64,
    pub(crate) auto_grant_on_wake: bool,
}

