use std::collections::VecDeque;
use std::hash::{Hash, Hasher};

use hashbrown::hash_map::Entry;
use hashbrown::{Equivalent, HashMap, HashSet};
use zenon_core::{
    FenceToken, LockOwner, NamespaceId, ProducerId, RowLockMode, RowLockPolicy, TableId,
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
struct RowLockKeyRef<'a> {
    table_id: TableId,
    pk: &'a [u8],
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
struct RowModKeyRef<'a>(TableId, &'a [u8]);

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
struct HolderSlot {
    owner: LockOwner,
    mode: RowLockMode,
    count: u32,
    fence_token: FenceToken,
    lease_ms: u64,
}

#[derive(Debug, Clone)]
struct WaiterSlot {
    waiter_id: WaiterId,
    owner: LockOwner,
    mode: RowLockMode,
    deadline_ns: u64,
    lease_ms: u64,
    auto_grant: bool,
}

#[derive(Debug, Default)]
struct LockEntry {
    holders: Vec<HolderSlot>,
    waiters: VecDeque<WaiterSlot>,
}

impl LockEntry {
    #[inline]
    fn row_bits(&self) -> RowLockBits {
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
    fn is_empty(&self) -> bool {
        self.holders.is_empty() && self.waiters.is_empty()
    }

    #[inline]
    fn can_grant_immediately(&self, owner: LockOwner, mode: RowLockMode) -> bool {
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
struct ProducerPresence {
    active_conns: u32,
    detached_deadline_ns: Option<u64>,
    grace_ms: u64,
}

struct ContendedWaitReq {
    owner: LockOwner,
    key: LockKey,
    is_row: bool,
    mode: RowLockMode,
    now_ns: u64,
    timeout_ms: u64,
    lease_ms: u64,
    auto_grant_on_wake: bool,
}

#[inline(always)]
fn next_fence_token(next_fence: &mut u64) -> FenceToken {
    let f = *next_fence;
    *next_fence = f.wrapping_add(1).max(1);
    FenceToken(f)
}

#[inline]
fn grant_into_entry(
    entry: &mut LockEntry,
    next_fence: &mut u64,
    owner: LockOwner,
    mode: RowLockMode,
    lease_ms: u64,
) -> (FenceToken, bool) {
    if let Some(existing) = entry.holders.iter_mut().find(|h| h.owner == owner) {
        existing.count = existing.count.saturating_add(1);
        if mode == RowLockMode::Exclusive && existing.mode == RowLockMode::Shared {
            existing.mode = RowLockMode::Exclusive;
            let new_fence = next_fence_token(next_fence);
            existing.fence_token = new_fence;
            return (new_fence, false);
        }
        if lease_ms > 0 {
            existing.lease_ms = lease_ms;
        }
        return (existing.fence_token, false);
    }
    let fence = next_fence_token(next_fence);
    entry.holders.push(HolderSlot {
        owner,
        mode,
        count: 1,
        fence_token: fence,
        lease_ms,
    });
    (fence, true)
}

pub struct LockManager {
    entries: HashMap<LockKey, LockEntry>,
    by_owner: HashMap<LockOwner, HashSet<LockKey>>,
    waiter_index: HashMap<WaiterId, LockKey>,
    wait_for: HashMap<LockOwner, Vec<LockOwner>>,
    producers: HashMap<(NamespaceId, ProducerId), ProducerPresence>,
    next_waiter_id: u64,
    next_fence: u64,
    default_grace_ms: u64,
}

impl Default for LockManager {
    fn default() -> Self {
        Self::new()
    }
}

impl LockManager {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            by_owner: HashMap::new(),
            waiter_index: HashMap::new(),
            wait_for: HashMap::new(),
            producers: HashMap::new(),
            next_waiter_id: 1,
            next_fence: 1,
            default_grace_ms: DEFAULT_PRODUCER_GRACE_MS,
        }
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline(always)]
    pub fn set_default_producer_grace_ms(&mut self, grace_ms: u64) {
        self.default_grace_ms = grace_ms;
    }

    #[inline(always)]
    fn alloc_waiter_id(&mut self) -> WaiterId {
        let id = self.next_waiter_id;
        self.next_waiter_id = self.next_waiter_id.wrapping_add(1).max(1);
        WaiterId(id)
    }

    #[inline(never)]
    fn set_producer_lease(&mut self, ns_id: NamespaceId, producer_id: ProducerId, lease_ms: u64) {
        let p = self.producers.entry((ns_id, producer_id)).or_default();
        p.grace_ms = lease_ms;
    }

    pub fn on_producer_connect(&mut self, ns_id: NamespaceId, producer_id: ProducerId) {
        let p = self.producers.entry((ns_id, producer_id)).or_default();
        p.active_conns = p.active_conns.saturating_add(1);
        p.detached_deadline_ns = None;
        if p.grace_ms == 0 {
            p.grace_ms = self.default_grace_ms;
        }
    }

    pub fn on_producer_disconnect(
        &mut self,
        ns_id: NamespaceId,
        producer_id: ProducerId,
        now_ns: u64,
    ) -> LockReleaseReport {
        let key = (ns_id, producer_id);
        let owner = LockOwner::Producer { ns_id, producer_id };
        let Some(p) = self.producers.get_mut(&key) else {
            return LockReleaseReport {
                wakeups: Vec::new(),
                row_updates: Vec::new(),
            };
        };
        p.active_conns = p.active_conns.saturating_sub(1);
        if p.active_conns > 0 {
            return LockReleaseReport {
                wakeups: Vec::new(),
                row_updates: Vec::new(),
            };
        }
        let grace_ms = p.grace_ms;
        if !self.by_owner.contains_key(&owner) && !self.wait_for.contains_key(&owner) {
            self.producers.remove(&key);
            return LockReleaseReport {
                wakeups: Vec::new(),
                row_updates: Vec::new(),
            };
        }
        if grace_ms == 0 {
            self.producers.remove(&key);
            return self.revoke_producer_locks(owner);
        }
        p.detached_deadline_ns = Some(now_ns.saturating_add(grace_ms.saturating_mul(1_000_000)));
        LockReleaseReport {
            wakeups: Vec::new(),
            row_updates: Vec::new(),
        }
    }

    #[inline]
    pub fn check_row_locked_by_other(
        &self,
        table_id: TableId,
        pk: &[u8],
        owner: LockOwner,
        mode: RowLockMode,
    ) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        let key = RowLockKeyRef { table_id, pk };
        let Some(entry) = self.entries.get(&key) else {
            return false;
        };
        !entry.can_grant_immediately(owner, mode)
    }

    pub fn acquire(&mut self, req: LockRequest) -> LockAcquireOutcome {
        let LockRequest {
            owner,
            key,
            mode,
            policy,
            now_ns,
            timeout_ms,
            lease_ms,
            auto_grant_on_wake,
        } = req;
        let is_row = matches!(key, LockKey::Row { .. });
        if let LockOwner::Producer { ns_id, producer_id } = owner
            && lease_ms > 0
        {
            self.set_producer_lease(ns_id, producer_id, lease_ms);
        }

        match self.entries.entry(key) {
            Entry::Vacant(slot) => {
                let fence = next_fence_token(&mut self.next_fence);
                let mut entry = LockEntry::default();
                entry.holders.push(HolderSlot {
                    owner,
                    mode,
                    count: 1,
                    fence_token: fence,
                    lease_ms,
                });
                let row_bits = if is_row { Some(entry.row_bits()) } else { None };
                let owned_key = slot.key().clone();
                slot.insert(entry);
                self.by_owner.entry(owner).or_default().insert(owned_key);
                LockAcquireOutcome::Acquired {
                    fence_token: fence,
                    row_bits,
                }
            }
            Entry::Occupied(mut occ) => {
                let entry = occ.get_mut();
                if entry.can_grant_immediately(owner, mode) {
                    let (fence, is_new) =
                        grant_into_entry(entry, &mut self.next_fence, owner, mode, lease_ms);
                    let row_bits = if is_row { Some(entry.row_bits()) } else { None };
                    if is_new {
                        let owned_key = occ.key().clone();
                        self.by_owner.entry(owner).or_default().insert(owned_key);
                    }
                    return LockAcquireOutcome::Acquired {
                        fence_token: fence,
                        row_bits,
                    };
                }
                match policy {
                    RowLockPolicy::SkipLocked => return LockAcquireOutcome::Skipped,
                    RowLockPolicy::NoWait => return LockAcquireOutcome::Conflict,
                    RowLockPolicy::Wait => {}
                }
                let key = occ.key().clone();
                self.acquire_contended_wait(ContendedWaitReq {
                    owner,
                    key,
                    is_row,
                    mode,
                    now_ns,
                    timeout_ms,
                    lease_ms,
                    auto_grant_on_wake,
                })
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn acquire_contended_wait(&mut self, req: ContendedWaitReq) -> LockAcquireOutcome {
        let ContendedWaitReq {
            owner,
            key,
            is_row,
            mode,
            now_ns,
            timeout_ms,
            lease_ms,
            auto_grant_on_wake,
        } = req;
        let blockers: Vec<LockOwner> = self
            .entries
            .get(&key)
            .map(|e| {
                e.holders
                    .iter()
                    .filter(|h| h.owner != owner)
                    .map(|h| h.owner)
                    .collect()
            })
            .unwrap_or_default();

        if self.would_deadlock(owner, &blockers) {
            return LockAcquireOutcome::Deadlock;
        }

        let waiter_id = self.alloc_waiter_id();
        let deadline_ns = if timeout_ms == 0 {
            u64::MAX
        } else {
            now_ns.saturating_add(timeout_ms.saturating_mul(1_000_000))
        };
        let entry = self.entries.entry(key.clone()).or_default();
        entry.waiters.push_back(WaiterSlot {
            waiter_id,
            owner,
            mode,
            deadline_ns,
            lease_ms,
            auto_grant: auto_grant_on_wake,
        });
        let row_bits = if is_row { Some(entry.row_bits()) } else { None };
        self.waiter_index.insert(waiter_id, key);
        self.wait_for.insert(owner, blockers);
        LockAcquireOutcome::Queued {
            waiter_id,
            row_bits,
        }
    }

    fn grant_holder(
        &mut self,
        owner: LockOwner,
        key: &LockKey,
        mode: RowLockMode,
        lease_ms: u64,
    ) -> FenceToken {
        let (fence, is_new) = match self.entries.get_mut(key) {
            Some(entry) => grant_into_entry(entry, &mut self.next_fence, owner, mode, lease_ms),
            None => {
                let fence = next_fence_token(&mut self.next_fence);
                let mut entry = LockEntry::default();
                entry.holders.push(HolderSlot {
                    owner,
                    mode,
                    count: 1,
                    fence_token: fence,
                    lease_ms,
                });
                self.entries.insert(key.clone(), entry);
                (fence, true)
            }
        };
        if is_new {
            self.by_owner.entry(owner).or_default().insert(key.clone());
        }
        fence
    }

    fn would_deadlock(&self, waiter: LockOwner, blockers: &[LockOwner]) -> bool {
        let mut stack: Vec<LockOwner> = blockers.to_vec();
        let mut visited: HashSet<LockOwner> = HashSet::with_capacity(blockers.len() + 4);
        while let Some(cur) = stack.pop() {
            if cur == waiter {
                return true;
            }
            if !visited.insert(cur) {
                continue;
            }
            if let Some(nexts) = self.wait_for.get(&cur) {
                for &n in nexts {
                    if n == waiter {
                        return true;
                    }
                    if !visited.contains(&n) {
                        stack.push(n);
                    }
                }
            }
        }
        false
    }

    pub fn release_key(
        &mut self,
        owner: LockOwner,
        key: &LockKey,
        mode_filter: Option<RowLockMode>,
    ) -> (bool, LockReleaseReport) {
        let mut report = LockReleaseReport {
            wakeups: Vec::new(),
            row_updates: Vec::new(),
        };
        let Some(entry) = self.entries.get_mut(key) else {
            return (false, report);
        };
        let Some(pos) = entry
            .holders
            .iter()
            .position(|h| h.owner == owner && mode_filter.is_none_or(|m| h.mode == m))
        else {
            return (false, report);
        };
        if entry.holders[pos].count > 1 {
            entry.holders[pos].count -= 1;
            return (true, report);
        }
        entry.holders.swap_remove(pos);
        if let Some(owned) = self.by_owner.get_mut(&owner) {
            owned.remove(key);
            if owned.is_empty() {
                self.by_owner.remove(&owner);
            }
        }
        self.process_waiters_after_release(key, false, &mut report);
        (true, report)
    }

    pub fn release_owner(
        &mut self,
        owner: LockOwner,
        modified_rows: &HashSet<(TableId, Vec<u8>)>,
    ) -> LockReleaseReport {
        let mut report = LockReleaseReport {
            wakeups: Vec::new(),
            row_updates: Vec::new(),
        };
        self.wait_for.remove(&owner);
        let Some(keys) = self.by_owner.remove(&owner) else {
            return report;
        };
        for key in keys {
            if let Some(entry) = self.entries.get_mut(&key) {
                entry.holders.retain(|h| h.owner != owner);
            }
            let was_modified = match &key {
                LockKey::Row { table_id, pk } => {
                    !modified_rows.is_empty()
                        && modified_rows.contains(&RowModKeyRef(*table_id, pk.as_ref()))
                }
                LockKey::Advisory { .. } => false,
            };
            self.process_waiters_after_release(&key, was_modified, &mut report);
        }
        report
    }

    fn revoke_producer_locks(&mut self, owner: LockOwner) -> LockReleaseReport {
        let mut report = LockReleaseReport {
            wakeups: Vec::new(),
            row_updates: Vec::new(),
        };
        self.wait_for.remove(&owner);
        let Some(keys) = self.by_owner.remove(&owner) else {
            return report;
        };
        for key in keys {
            let mut revoked_fence = None;
            if let Some(entry) = self.entries.get_mut(&key)
                && let Some(pos) = entry.holders.iter().position(|h| h.owner == owner)
            {
                revoked_fence = Some(entry.holders[pos].fence_token);
                entry.holders.swap_remove(pos);
            }
            if let Some(fence_token) = revoked_fence {
                report.wakeups.push(LockWakeup {
                    waiter_id: WaiterId(0),
                    owner,
                    kind: LockWakeupKind::Revoked {
                        key: key.clone(),
                        fence_token,
                    },
                });
            }
            self.process_waiters_after_release(&key, false, &mut report);
        }
        report
    }

    pub fn cancel_waiter(&mut self, waiter_id: WaiterId) -> Option<RowBitUpdate> {
        let key = self.waiter_index.remove(&waiter_id)?;
        let mut canceled_owner = None;
        if let Some(entry) = self.entries.get_mut(&key)
            && let Some(pos) = entry.waiters.iter().position(|w| w.waiter_id == waiter_id)
        {
            canceled_owner = Some(entry.waiters[pos].owner);
            entry.waiters.remove(pos);
        }
        if let Some(owner) = canceled_owner {
            self.wait_for.remove(&owner);
        }
        let bits = self
            .entries
            .get(&key)
            .map(LockEntry::row_bits)
            .unwrap_or_default();
        if self.entries.get(&key).is_some_and(LockEntry::is_empty) {
            self.entries.remove(&key);
        }
        match key {
            LockKey::Row { table_id, pk } => Some(RowBitUpdate { table_id, pk, bits }),
            LockKey::Advisory { .. } => None,
        }
    }

    pub fn sweep_expired(&mut self, now_ns: u64) -> LockReleaseReport {
        let mut report = LockReleaseReport {
            wakeups: Vec::new(),
            row_updates: Vec::new(),
        };

        let expired_producers: Vec<(NamespaceId, ProducerId)> = self
            .producers
            .iter()
            .filter_map(|(&k, p)| {
                if p.active_conns == 0 && p.detached_deadline_ns.is_some_and(|d| now_ns >= d) {
                    Some(k)
                } else {
                    None
                }
            })
            .collect();
        for (ns_id, producer_id) in expired_producers {
            self.producers.remove(&(ns_id, producer_id));
            let r = self.revoke_producer_locks(LockOwner::Producer { ns_id, producer_id });
            report.wakeups.extend(r.wakeups);
            report.row_updates.extend(r.row_updates);
        }

        let mut expired_waiters: Vec<(WaiterId, LockOwner, LockKey)> = Vec::new();
        for (key, entry) in &mut self.entries {
            let mut idx = 0usize;
            while idx < entry.waiters.len() {
                if now_ns >= entry.waiters[idx].deadline_ns {
                    if let Some(w) = entry.waiters.remove(idx) {
                        expired_waiters.push((w.waiter_id, w.owner, key.clone()));
                    }
                } else {
                    idx += 1;
                }
            }
        }
        for (waiter_id, owner, key) in expired_waiters {
            self.waiter_index.remove(&waiter_id);
            self.wait_for.remove(&owner);
            report.wakeups.push(LockWakeup {
                waiter_id,
                owner,
                kind: LockWakeupKind::Timeout,
            });
            self.process_waiters_after_release(&key, false, &mut report);
        }
        report
    }

    fn process_waiters_after_release(
        &mut self,
        key: &LockKey,
        was_modified: bool,
        report: &mut LockReleaseReport,
    ) {
        let Some(entry) = self.entries.get(key) else {
            if let LockKey::Row { table_id, pk } = key {
                report.row_updates.push(RowBitUpdate {
                    table_id: *table_id,
                    pk: pk.clone(),
                    bits: RowLockBits::default(),
                });
            }
            return;
        };
        if entry.waiters.is_empty() {
            let bits = entry.row_bits();
            let empty = entry.holders.is_empty();
            if empty {
                self.entries.remove(key);
            }
            if let LockKey::Row { table_id, pk } = key {
                report.row_updates.push(RowBitUpdate {
                    table_id: *table_id,
                    pk: pk.clone(),
                    bits,
                });
            }
            return;
        }
        self.wake_waiters_cold(key, was_modified, report);
    }

    #[cold]
    #[inline(never)]
    fn wake_waiters_cold(
        &mut self,
        key: &LockKey,
        was_modified: bool,
        report: &mut LockReleaseReport,
    ) {
        if was_modified {
            let mut failed_waiters = Vec::new();
            if let Some(entry) = self.entries.get_mut(key) {
                while let Some(w) = entry.waiters.pop_front() {
                    failed_waiters.push(w);
                }
            }
            for w in failed_waiters {
                self.waiter_index.remove(&w.waiter_id);
                self.wait_for.remove(&w.owner);
                report.wakeups.push(LockWakeup {
                    waiter_id: w.waiter_id,
                    owner: w.owner,
                    kind: LockWakeupKind::SerializationFailure,
                });
            }
        } else {
            let mut to_wake: Vec<WaiterSlot> = Vec::new();
            if let Some(entry) = self.entries.get_mut(key) {
                let mut granted_any_exclusive = false;
                while let Some(front) = entry.waiters.front() {
                    if granted_any_exclusive {
                        break;
                    }
                    let compatible = match front.mode {
                        RowLockMode::Exclusive => {
                            entry.holders.iter().all(|h| h.owner == front.owner)
                                && to_wake.is_empty()
                        }
                        RowLockMode::Shared => !entry
                            .holders
                            .iter()
                            .any(|h| h.owner != front.owner && h.mode == RowLockMode::Exclusive),
                    };
                    if !compatible {
                        break;
                    }
                    let Some(w) = entry.waiters.pop_front() else {
                        break;
                    };
                    if w.mode == RowLockMode::Exclusive {
                        granted_any_exclusive = true;
                    }
                    to_wake.push(w);
                }
            }
            for w in to_wake {
                self.waiter_index.remove(&w.waiter_id);
                self.wait_for.remove(&w.owner);
                if w.auto_grant {
                    let fence = self.grant_holder(w.owner, key, w.mode, w.lease_ms);
                    report.wakeups.push(LockWakeup {
                        waiter_id: w.waiter_id,
                        owner: w.owner,
                        kind: LockWakeupKind::Granted {
                            key: key.clone(),
                            fence_token: fence,
                            lease_ms: w.lease_ms,
                        },
                    });
                } else {
                    report.wakeups.push(LockWakeup {
                        waiter_id: w.waiter_id,
                        owner: w.owner,
                        kind: LockWakeupKind::Retry,
                    });
                }
            }
        }

        let (bits, empty) = match self.entries.get(key) {
            Some(e) => (e.row_bits(), e.is_empty()),
            None => (RowLockBits::default(), false),
        };
        if empty {
            self.entries.remove(key);
        }
        if let LockKey::Row { table_id, pk } = key {
            report.row_updates.push(RowBitUpdate {
                table_id: *table_id,
                pk: pk.clone(),
                bits,
            });
        }
    }

    pub fn snapshot(&self, ns_filter: Option<NamespaceId>) -> Vec<LockSnapshotEntry> {
        let mut out = Vec::new();
        for (key, entry) in &self.entries {
            let (ns_id, table_id, advisory_key) = match key {
                LockKey::Row { table_id, .. } => (None, Some(*table_id), None),
                LockKey::Advisory { ns_id, key } => (Some(*ns_id), None, Some(*key)),
            };
            if let (Some(want), Some(actual)) = (ns_filter, ns_id)
                && want != actual
            {
                continue;
            }
            for h in &entry.holders {
                if let Some(want) = ns_filter
                    && let LockOwner::Producer { ns_id: p_ns, .. } = h.owner
                    && p_ns != want
                {
                    continue;
                }
                out.push(LockSnapshotEntry {
                    ns_id,
                    table_id,
                    advisory_key,
                    owner: h.owner,
                    mode: h.mode,
                    granted: true,
                    fence_token: h.fence_token,
                    count: h.count,
                });
            }
            for w in &entry.waiters {
                if let Some(want) = ns_filter
                    && let LockOwner::Producer { ns_id: p_ns, .. } = w.owner
                    && p_ns != want
                {
                    continue;
                }
                out.push(LockSnapshotEntry {
                    ns_id,
                    table_id,
                    advisory_key,
                    owner: w.owner,
                    mode: w.mode,
                    granted: false,
                    fence_token: FenceToken(0),
                    count: 0,
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use zenon_core::TxId;

    use super::*;

    #[test]
    fn row_lock_modes_and_si_wakeup() {
        let mut lm = LockManager::new();
        let tx1 = LockOwner::Tx(TxId(1));
        let tx2 = LockOwner::Tx(TxId(2));
        let k = LockKey::row(TableId(10), b"k1");

        let r1 = lm.acquire(LockRequest {
            owner: tx1,
            key: k.clone(),
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::Wait,
            now_ns: 100,
            timeout_ms: 5_000,
            lease_ms: 0,
            auto_grant_on_wake: false,
        });
        assert!(matches!(
            r1,
            LockAcquireOutcome::Acquired {
                row_bits: Some(RowLockBits {
                    locked_ex: true,
                    locked_sh: false,
                    has_waiters: false
                }),
                ..
            }
        ));

        assert_eq!(
            lm.acquire(LockRequest {
                owner: tx2,
                key: k.clone(),
                mode: RowLockMode::Exclusive,
                policy: RowLockPolicy::NoWait,
                now_ns: 100,
                timeout_ms: 0,
                lease_ms: 0,
                auto_grant_on_wake: false,
            }),
            LockAcquireOutcome::Conflict
        );
        assert_eq!(
            lm.acquire(LockRequest {
                owner: tx2,
                key: k.clone(),
                mode: RowLockMode::Exclusive,
                policy: RowLockPolicy::SkipLocked,
                now_ns: 100,
                timeout_ms: 0,
                lease_ms: 0,
                auto_grant_on_wake: false,
            }),
            LockAcquireOutcome::Skipped
        );

        let q = lm.acquire(LockRequest {
            owner: tx2,
            key: k,
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::Wait,
            now_ns: 100,
            timeout_ms: 5_000,
            lease_ms: 0,
            auto_grant_on_wake: false,
        });
        assert!(matches!(
            q,
            LockAcquireOutcome::Queued {
                row_bits: Some(RowLockBits {
                    locked_ex: true,
                    has_waiters: true,
                    ..
                }),
                ..
            }
        ));

        let mut modified = HashSet::new();
        modified.insert((TableId(10), b"k1".to_vec()));
        let rel = lm.release_owner(tx1, &modified);
        assert_eq!(rel.wakeups.len(), 1);
        assert_eq!(rel.wakeups[0].kind, LockWakeupKind::SerializationFailure);
        assert_eq!(rel.row_updates[0].bits, RowLockBits::default());
        assert!(lm.is_empty());
    }

    #[test]
    fn cross_deadlock_detection() {
        let mut lm = LockManager::new();
        let tx1 = LockOwner::Tx(TxId(1));
        let tx2 = LockOwner::Tx(TxId(2));
        let row_k = LockKey::row(TableId(1), b"a");
        let adv_k = LockKey::advisory(NamespaceId(2), 99);

        assert!(matches!(
            lm.acquire(LockRequest {
                owner: tx1,
                key: row_k.clone(),
                mode: RowLockMode::Exclusive,
                policy: RowLockPolicy::Wait,
                now_ns: 0,
                timeout_ms: 1000,
                lease_ms: 0,
                auto_grant_on_wake: false,
            }),
            LockAcquireOutcome::Acquired { .. }
        ));
        assert!(matches!(
            lm.acquire(LockRequest {
                owner: tx2,
                key: adv_k.clone(),
                mode: RowLockMode::Exclusive,
                policy: RowLockPolicy::Wait,
                now_ns: 0,
                timeout_ms: 1000,
                lease_ms: 0,
                auto_grant_on_wake: true,
            }),
            LockAcquireOutcome::Acquired { .. }
        ));
        assert!(matches!(
            lm.acquire(LockRequest {
                owner: tx1,
                key: adv_k,
                mode: RowLockMode::Exclusive,
                policy: RowLockPolicy::Wait,
                now_ns: 0,
                timeout_ms: 1000,
                lease_ms: 0,
                auto_grant_on_wake: true,
            }),
            LockAcquireOutcome::Queued { .. }
        ));
        assert_eq!(
            lm.acquire(LockRequest {
                owner: tx2,
                key: row_k,
                mode: RowLockMode::Exclusive,
                policy: RowLockPolicy::Wait,
                now_ns: 0,
                timeout_ms: 1000,
                lease_ms: 0,
                auto_grant_on_wake: false,
            }),
            LockAcquireOutcome::Deadlock
        );
    }

    #[test]
    fn producer_lock_grace_lease_and_fencing() {
        let mut lm = LockManager::new();
        let ns = NamespaceId(7);
        let p1 = ProducerId::new("pod-a").unwrap();
        let p2 = ProducerId::new("pod-b").unwrap();
        let o1 = LockOwner::Producer {
            ns_id: ns,
            producer_id: p1,
        };
        let o2 = LockOwner::Producer {
            ns_id: ns,
            producer_id: p2,
        };
        let key = LockKey::advisory(ns, 42);

        lm.on_producer_connect(ns, p1);
        lm.on_producer_connect(ns, p1);
        let f1 = match lm.acquire(LockRequest {
            owner: o1,
            key: key.clone(),
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::Wait,
            now_ns: 1_000,
            timeout_ms: 5_000,
            lease_ms: 100,
            auto_grant_on_wake: true,
        }) {
            LockAcquireOutcome::Acquired { fence_token, .. } => fence_token,
            other => panic!("expected acquired, got {other:?}"),
        };

        assert!(lm.on_producer_disconnect(ns, p1, 2_000).wakeups.is_empty());
        assert!(lm.on_producer_disconnect(ns, p1, 3_000).wakeups.is_empty());

        assert!(matches!(
            lm.acquire(LockRequest {
                owner: o2,
                key,
                mode: RowLockMode::Exclusive,
                policy: RowLockPolicy::Wait,
                now_ns: 3_000,
                timeout_ms: 5_000,
                lease_ms: 100,
                auto_grant_on_wake: true,
            }),
            LockAcquireOutcome::Queued { .. }
        ));

        assert!(lm.sweep_expired(50_000_000).wakeups.is_empty());

        let exp = lm.sweep_expired(200_000_000);
        assert_eq!(exp.wakeups.len(), 2);
        assert!(matches!(
            exp.wakeups[0].kind,
            LockWakeupKind::Revoked { fence_token, .. } if fence_token == f1
        ));
        match &exp.wakeups[1].kind {
            LockWakeupKind::Granted { fence_token, .. } => assert!(*fence_token > f1),
            other => panic!("expected Granted, got {other:?}"),
        }
    }
}
