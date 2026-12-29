mod advisory;
mod deadlock;
mod row;
mod slab;
#[cfg(test)]
mod tests;

use std::ops::Deref;

use zenon_core::{
    FenceToken, LockOwner, NamespaceId, ProducerId, RowLockMode, RowLockPolicy, TableId,
};

use crate::advisory::producer::DisconnectAction;
use crate::deadlock::DeadlockDetector;
use crate::slab::owner::OwnerTable;
use crate::slab::pool::WaiterNode;
use crate::slab::{
    NONE_IDX, NsDir, WAITER_GEN_MASK, mix_row_inline, mode_from_u8, pack_pk_u128, pack_waiter_id,
    unpack_waiter_id,
};

pub const DEFAULT_LOCK_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_PRODUCER_GRACE_MS: u64 = 15_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowPk {
    Inline { buf: [u8; 16], len: u8 },
    Heap(Box<[u8]>),
}

impl RowPk {
    #[inline(always)]
    pub const fn from_inline_u128(val: u128, len: u8) -> Self {
        Self::Inline {
            buf: val.to_le_bytes(),
            len,
        }
    }

    #[inline(always)]
    pub fn from_slice(pk: &[u8]) -> Self {
        if pk.len() <= 16 {
            let mut buf = [0u8; 16];
            buf[..pk.len()].copy_from_slice(pk);
            Self::Inline {
                buf,
                len: pk.len() as u8,
            }
        } else {
            Self::Heap(Box::from(pk))
        }
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { buf, len } => &buf[..(*len as usize).min(16)],
            Self::Heap(b) => b.as_ref(),
        }
    }
}

impl Deref for RowPk {
    type Target = [u8];

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockKey {
    Row {
        ns_id: NamespaceId,
        table_id: TableId,
        pk: Box<[u8]>,
    },
    Advisory {
        ns_id: NamespaceId,
        key: u64,
    },
}

impl LockKey {
    #[inline]
    pub fn row(ns_id: NamespaceId, table_id: TableId, pk: &[u8]) -> Self {
        Self::Row {
            ns_id,
            table_id,
            pk: Box::from(pk),
        }
    }

    #[inline]
    pub const fn advisory(ns_id: NamespaceId, key: u64) -> Self {
        Self::Advisory { ns_id, key }
    }

    #[inline]
    pub const fn advisory_i64(ns_id: NamespaceId, key: i64) -> Self {
        Self::Advisory {
            ns_id,
            key: key as u64,
        }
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
    pub pk: RowPk,
    pub bits: RowLockBits,
}

#[derive(Debug, Clone, Copy)]
pub struct RowLockReq<'a> {
    pub ns_id: NamespaceId,
    pub table_id: TableId,
    pub pk: &'a [u8],
    pub owner: LockOwner,
    pub mode: RowLockMode,
    pub policy: RowLockPolicy,
    pub now_ns: u64,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct AdvisoryLockReq {
    pub ns_id: NamespaceId,
    pub key: u64,
    pub owner: LockOwner,
    pub mode: RowLockMode,
    pub policy: RowLockPolicy,
    pub now_ns: u64,
    pub timeout_ms: u64,
    pub lease_ms: u64,
    pub auto_grant_on_wake: bool,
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockReleaseReport {
    pub wakeups: Vec<LockWakeup>,
    pub row_updates: Vec<RowBitUpdate>,
}

impl LockReleaseReport {
    #[inline(always)]
    pub fn clear(&mut self) {
        self.wakeups.clear();
        self.row_updates.clear();
    }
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

pub struct LockManager {
    ns_dir: NsDir,
    owners: OwnerTable,
    deadlock: DeadlockDetector,
    blocker_scratch: Vec<u32>,
    wake_scratch: Vec<(u32, WaiterNode)>,
    expired_producers_scratch: Vec<ProducerId>,
    expired_waiters_scratch: Vec<(u32, u32)>,
    next_waiter_gen: u32,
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
            ns_dir: NsDir::new(),
            owners: OwnerTable::new(),
            deadlock: DeadlockDetector::new(),
            blocker_scratch: Vec::new(),
            wake_scratch: Vec::new(),
            expired_producers_scratch: Vec::new(),
            expired_waiters_scratch: Vec::new(),
            next_waiter_gen: 1,
            next_fence: 1,
            default_grace_ms: DEFAULT_PRODUCER_GRACE_MS,
        }
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        for (_, reg) in self.ns_dir.iter_live() {
            if !reg.is_empty() {
                return false;
            }
        }
        true
    }

    #[inline(always)]
    pub fn active_namespace_count(&self) -> usize {
        self.ns_dir.active_count()
    }

    #[inline(always)]
    pub fn is_namespace_active(&self, ns_id: NamespaceId) -> bool {
        self.ns_dir.lookup(ns_id).is_some()
    }

    #[inline(always)]
    pub fn namespace_has_locks(&self, ns_id: NamespaceId) -> bool {
        self.ns_dir
            .lookup(ns_id)
            .and_then(|idx| self.ns_dir.get(idx))
            .is_some_and(|reg| !reg.is_empty())
    }

    #[inline]
    pub fn activate_namespace(&mut self, ns_id: NamespaceId) {
        let _ = self.ns_dir.ensure(ns_id);
    }

    pub fn hibernate_namespace(&mut self, ns_id: NamespaceId) -> bool {
        if self.namespace_has_locks(ns_id) {
            return false;
        }
        let _ = self.ns_dir.remove(ns_id);
        true
    }

    #[cold]
    #[inline(never)]
    pub fn drop_namespace(&mut self, ns_id: NamespaceId) {
        let Some((region_idx, reg)) = self.ns_dir.remove(ns_id) else {
            return;
        };
        for (slot_idx, slot) in reg.row.slots().iter().enumerate() {
            if !slot.is_occupied() {
                continue;
            }
            if slot.first_owner != NONE_IDX {
                self.owners
                    .remove_lock(slot.first_owner, region_idx, slot_idx as u32, true);
                let mut cur = slot.extra_holders;
                while cur != NONE_IDX {
                    let h = reg.holders.get(cur);
                    self.owners
                        .remove_lock(h.owner_idx, region_idx, slot_idx as u32, true);
                    cur = h.next_in_slot;
                }
            }
            let mut w = slot.waiter_head;
            while w != NONE_IDX {
                let wn = reg.waiters.get(w);
                self.deadlock.clear_wait_for(&mut self.owners, wn.owner_idx);
                self.owners.reclaim_if_idle(wn.owner_idx);
                w = wn.next;
            }
        }
        for (slot_idx, slot) in reg.advisory.slots().iter().enumerate() {
            if !slot.is_occupied() {
                continue;
            }
            if slot.first_owner != NONE_IDX {
                self.owners
                    .remove_lock(slot.first_owner, region_idx, slot_idx as u32, false);
                let mut cur = slot.extra_holders;
                while cur != NONE_IDX {
                    let h = reg.holders.get(cur);
                    self.owners
                        .remove_lock(h.owner_idx, region_idx, slot_idx as u32, false);
                    cur = h.next_in_slot;
                }
            }
            let mut w = slot.waiter_head;
            while w != NONE_IDX {
                let wn = reg.waiters.get(w);
                self.deadlock.clear_wait_for(&mut self.owners, wn.owner_idx);
                self.owners.reclaim_if_idle(wn.owner_idx);
                w = wn.next;
            }
        }
    }

    #[inline(always)]
    pub fn owner_has_locks(&self, owner: LockOwner) -> bool {
        self.owners.owner_has_locks(owner)
    }

    #[inline(always)]
    pub fn set_default_producer_grace_ms(&mut self, grace_ms: u64) {
        self.default_grace_ms = grace_ms;
    }

    #[inline(always)]
    fn alloc_waiter_gen(&mut self) -> u32 {
        let g = self.next_waiter_gen;
        let next = g.wrapping_add(1) & WAITER_GEN_MASK;
        self.next_waiter_gen = if next == 0 { 1 } else { next };
        g
    }

    pub fn on_producer_connect(&mut self, ns_id: NamespaceId, producer_id: ProducerId) {
        let region_idx = self.ns_dir.ensure(ns_id);
        let default_grace = self.default_grace_ms;
        if let Some(reg) = self.ns_dir.get_mut(region_idx) {
            reg.producers.on_connect(producer_id, default_grace);
        }
    }

    pub fn on_producer_disconnect(
        &mut self,
        ns_id: NamespaceId,
        producer_id: ProducerId,
        now_ns: u64,
    ) -> LockReleaseReport {
        let mut report = LockReleaseReport::default();
        self.on_producer_disconnect_into(ns_id, producer_id, now_ns, &mut report);
        report
    }

    pub fn on_producer_disconnect_into(
        &mut self,
        ns_id: NamespaceId,
        producer_id: ProducerId,
        now_ns: u64,
        report: &mut LockReleaseReport,
    ) {
        report.clear();
        let Some(region_idx) = self.ns_dir.lookup(ns_id) else {
            return;
        };
        let owner = LockOwner::Producer { ns_id, producer_id };
        let has_locks_or_waits = self.owners.lookup(owner).is_some_and(|idx| {
            let s = self.owners.get(idx);
            s.lock_count > 0 || s.wait_edge_head != NONE_IDX
        });
        let action = match self.ns_dir.get_mut(region_idx) {
            Some(reg) => reg
                .producers
                .on_disconnect(producer_id, now_ns, has_locks_or_waits),
            None => return,
        };
        if matches!(action, DisconnectAction::RevokeNow) {
            self.revoke_producer_locks_into(owner, report);
        }
    }

    #[inline]
    pub fn check_row_locked_by_other(
        &self,
        ns_id: NamespaceId,
        table_id: TableId,
        pk: &[u8],
        owner: LockOwner,
        mode: RowLockMode,
    ) -> bool {
        let Some(region_idx) = self.ns_dir.lookup(ns_id) else {
            return false;
        };
        let Some(reg) = self.ns_dir.get(region_idx) else {
            return false;
        };
        let Some(slot_idx) = reg.row.lookup(table_id, pk) else {
            return false;
        };
        let owner_idx = self.owners.lookup(owner).unwrap_or(NONE_IDX);
        !reg.row
            .get(slot_idx)
            .can_grant_immediately(owner_idx, mode, &reg.holders, &reg.waiters)
    }

    #[inline]
    pub fn acquire(&mut self, req: LockRequest) -> LockAcquireOutcome {
        match req.key {
            LockKey::Row {
                ns_id,
                table_id,
                pk,
            } => self.acquire_row(RowLockReq {
                ns_id,
                table_id,
                pk: &pk,
                owner: req.owner,
                mode: req.mode,
                policy: req.policy,
                now_ns: req.now_ns,
                timeout_ms: req.timeout_ms,
            }),
            LockKey::Advisory { ns_id, key } => self.acquire_advisory(AdvisoryLockReq {
                ns_id,
                key,
                owner: req.owner,
                mode: req.mode,
                policy: req.policy,
                now_ns: req.now_ns,
                timeout_ms: req.timeout_ms,
                lease_ms: req.lease_ms,
                auto_grant_on_wake: req.auto_grant_on_wake,
            }),
        }
    }

    pub fn acquire_row(&mut self, req: RowLockReq<'_>) -> LockAcquireOutcome {
        let (region_idx, reg) = self.ns_dir.ensure_mut(req.ns_id);
        let existing_owner = self.owners.lookup(req.owner);

        if req.pk.len() <= 16 {
            let pk_len = req.pk.len() as u16;
            let pk_u128 = pack_pk_u128(req.pk);
            let h = mix_row_inline(req.table_id.0, pk_len, pk_u128);
            if let Some(slot_idx) = reg.row.lookup_inline(req.table_id, pk_len, pk_u128, h) {
                return self.acquire_row_existing(region_idx, slot_idx, existing_owner, req);
            }
            let owner_idx = existing_owner.unwrap_or_else(|| self.owners.get_or_insert(req.owner));
            let fence_token = {
                let f = self.next_fence;
                self.next_fence = f.wrapping_add(1).max(1);
                FenceToken(f)
            };
            let slot_idx = reg
                .row
                .insert_fresh_inline(crate::row::table::InlineRowInsert {
                    table_id: req.table_id,
                    pk_len,
                    pk_u128,
                    hash: h,
                    owner_idx,
                    mode: req.mode,
                    fence: fence_token,
                });
            self.owners.add_lock(owner_idx, region_idx, slot_idx, true);
            return LockAcquireOutcome::Acquired {
                fence_token,
                row_bits: Some(RowLockBits {
                    locked_ex: req.mode == RowLockMode::Exclusive,
                    locked_sh: req.mode == RowLockMode::Shared,
                    has_waiters: false,
                }),
            };
        }

        if let Some(slot_idx) = reg.row.lookup_long_cold(req.table_id, req.pk) {
            return self.acquire_row_existing(region_idx, slot_idx, existing_owner, req);
        }
        let owner_idx = existing_owner.unwrap_or_else(|| self.owners.get_or_insert(req.owner));
        let fence_token = {
            let f = self.next_fence;
            self.next_fence = f.wrapping_add(1).max(1);
            FenceToken(f)
        };
        let slot_idx = reg
            .row
            .insert_fresh_long_cold(req.table_id, req.pk, owner_idx, req.mode, fence_token);
        self.owners.add_lock(owner_idx, region_idx, slot_idx, true);
        LockAcquireOutcome::Acquired {
            fence_token,
            row_bits: Some(RowLockBits {
                locked_ex: req.mode == RowLockMode::Exclusive,
                locked_sh: req.mode == RowLockMode::Shared,
                has_waiters: false,
            }),
        }
    }

    #[inline(never)]
    fn acquire_row_existing(
        &mut self,
        region_idx: u32,
        slot_idx: u32,
        existing_owner: Option<u32>,
        req: RowLockReq<'_>,
    ) -> LockAcquireOutcome {
        let probe_owner = existing_owner.unwrap_or(NONE_IDX);
        let can_grant = {
            let Some(reg) = self.ns_dir.get(region_idx) else {
                return LockAcquireOutcome::Conflict;
            };
            reg.row.get(slot_idx).can_grant_immediately(
                probe_owner,
                req.mode,
                &reg.holders,
                &reg.waiters,
            )
        };
        if !can_grant {
            return match req.policy {
                RowLockPolicy::SkipLocked => LockAcquireOutcome::Skipped,
                RowLockPolicy::NoWait => LockAcquireOutcome::Conflict,
                RowLockPolicy::Wait => self.queue_row_waiter_cold(region_idx, slot_idx, req),
            };
        }
        let owner_idx = existing_owner.unwrap_or_else(|| self.owners.get_or_insert(req.owner));
        let Some(reg) = self.ns_dir.get_mut(region_idx) else {
            return LockAcquireOutcome::Conflict;
        };
        let (fence_token, is_new) = reg.row.get_mut(slot_idx).grant_holder(
            owner_idx,
            req.mode,
            &mut self.next_fence,
            &mut reg.holders,
        );
        let row_bits = reg.row.get(slot_idx).row_bits(&reg.holders);
        if is_new {
            self.owners.add_lock(owner_idx, region_idx, slot_idx, true);
        }
        LockAcquireOutcome::Acquired {
            fence_token,
            row_bits: Some(row_bits),
        }
    }

    #[cold]
    #[inline(never)]
    fn queue_row_waiter_cold(
        &mut self,
        region_idx: u32,
        slot_idx: u32,
        req: RowLockReq<'_>,
    ) -> LockAcquireOutcome {
        let owner_idx = self.owners.get_or_insert(req.owner);
        {
            let reg = self.ns_dir.get(region_idx).expect("region exists");
            reg.row
                .get(slot_idx)
                .collect_blockers(owner_idx, &reg.holders, &mut self.blocker_scratch);
        }
        if self
            .deadlock
            .would_deadlock(&self.owners, owner_idx, &self.blocker_scratch)
        {
            self.owners.reclaim_if_idle(owner_idx);
            return LockAcquireOutcome::Deadlock;
        }
        let epoch = self.alloc_waiter_gen();
        let deadline_ns = if req.timeout_ms == 0 {
            u64::MAX
        } else {
            req.now_ns
                .saturating_add(req.timeout_ms.saturating_mul(1_000_000))
        };
        let (waiter_idx, row_bits) = {
            let reg = self.ns_dir.get_mut(region_idx).expect("region exists");
            let slot = reg.row.get_mut(slot_idx);
            let w_idx = reg.waiters.push_back(
                &mut slot.waiter_head,
                &mut slot.waiter_tail,
                WaiterNode {
                    deadline_ns,
                    lease_ms: 0,
                    owner_idx,
                    target_slot: slot_idx,
                    prev: NONE_IDX,
                    next: NONE_IDX,
                    epoch,
                    mode: req.mode as u8,
                    is_row: 1,
                    auto_grant: 0,
                    occupied: 1,
                },
            );
            let bits = reg.row.get(slot_idx).row_bits(&reg.holders);
            (w_idx, bits)
        };
        self.deadlock
            .set_wait_for(&mut self.owners, owner_idx, &self.blocker_scratch);
        LockAcquireOutcome::Queued {
            waiter_id: pack_waiter_id(region_idx, waiter_idx, epoch),
            row_bits: Some(row_bits),
        }
    }

    pub fn acquire_advisory(&mut self, req: AdvisoryLockReq) -> LockAcquireOutcome {
        let (region_idx, reg) = self.ns_dir.ensure_mut(req.ns_id);
        if let LockOwner::Producer { producer_id, .. } = req.owner
            && req.lease_ms > 0
        {
            reg.producers.set_lease(producer_id, req.lease_ms);
        }
        let existing_owner = self.owners.lookup(req.owner);

        if let Some(slot_idx) = reg.advisory.lookup(req.key) {
            return self.acquire_advisory_existing(region_idx, slot_idx, existing_owner, req);
        }

        let owner_idx = existing_owner.unwrap_or_else(|| self.owners.get_or_insert(req.owner));
        let fence_token = {
            let f = self.next_fence;
            self.next_fence = f.wrapping_add(1).max(1);
            FenceToken(f)
        };
        let slot_idx = reg
            .advisory
            .insert_fresh(req.key, owner_idx, req.mode, req.lease_ms, fence_token);
        self.owners.add_lock(owner_idx, region_idx, slot_idx, false);
        LockAcquireOutcome::Acquired {
            fence_token,
            row_bits: None,
        }
    }

    #[inline(never)]
    fn acquire_advisory_existing(
        &mut self,
        region_idx: u32,
        slot_idx: u32,
        existing_owner: Option<u32>,
        req: AdvisoryLockReq,
    ) -> LockAcquireOutcome {
        let probe_owner = existing_owner.unwrap_or(NONE_IDX);
        let can_grant = {
            let Some(reg) = self.ns_dir.get(region_idx) else {
                return LockAcquireOutcome::Conflict;
            };
            reg.advisory.get(slot_idx).can_grant_immediately(
                probe_owner,
                req.mode,
                &reg.holders,
                &reg.waiters,
            )
        };
        if !can_grant {
            return match req.policy {
                RowLockPolicy::SkipLocked => LockAcquireOutcome::Skipped,
                RowLockPolicy::NoWait => LockAcquireOutcome::Conflict,
                RowLockPolicy::Wait => self.queue_advisory_waiter_cold(region_idx, slot_idx, req),
            };
        }
        let owner_idx = existing_owner.unwrap_or_else(|| self.owners.get_or_insert(req.owner));
        let Some(reg) = self.ns_dir.get_mut(region_idx) else {
            return LockAcquireOutcome::Conflict;
        };
        let (fence_token, is_new) = reg.advisory.get_mut(slot_idx).grant_holder(
            owner_idx,
            req.mode,
            req.lease_ms,
            &mut self.next_fence,
            &mut reg.holders,
        );
        if is_new {
            self.owners.add_lock(owner_idx, region_idx, slot_idx, false);
        }
        LockAcquireOutcome::Acquired {
            fence_token,
            row_bits: None,
        }
    }

    #[cold]
    #[inline(never)]
    fn queue_advisory_waiter_cold(
        &mut self,
        region_idx: u32,
        slot_idx: u32,
        req: AdvisoryLockReq,
    ) -> LockAcquireOutcome {
        let owner_idx = self.owners.get_or_insert(req.owner);
        {
            let reg = self.ns_dir.get(region_idx).expect("region exists");
            reg.advisory
                .get(slot_idx)
                .collect_blockers(owner_idx, &reg.holders, &mut self.blocker_scratch);
        }
        if self
            .deadlock
            .would_deadlock(&self.owners, owner_idx, &self.blocker_scratch)
        {
            self.owners.reclaim_if_idle(owner_idx);
            return LockAcquireOutcome::Deadlock;
        }
        let epoch = self.alloc_waiter_gen();
        let deadline_ns = if req.timeout_ms == 0 {
            u64::MAX
        } else {
            req.now_ns
                .saturating_add(req.timeout_ms.saturating_mul(1_000_000))
        };
        let waiter_idx = {
            let reg = self.ns_dir.get_mut(region_idx).expect("region exists");
            let slot = reg.advisory.get_mut(slot_idx);
            reg.waiters.push_back(
                &mut slot.waiter_head,
                &mut slot.waiter_tail,
                WaiterNode {
                    deadline_ns,
                    lease_ms: req.lease_ms,
                    owner_idx,
                    target_slot: slot_idx,
                    prev: NONE_IDX,
                    next: NONE_IDX,
                    epoch,
                    mode: req.mode as u8,
                    is_row: 0,
                    auto_grant: u8::from(req.auto_grant_on_wake),
                    occupied: 1,
                },
            )
        };
        self.deadlock
            .set_wait_for(&mut self.owners, owner_idx, &self.blocker_scratch);
        LockAcquireOutcome::Queued {
            waiter_id: pack_waiter_id(region_idx, waiter_idx, epoch),
            row_bits: None,
        }
    }

    pub fn release_advisory(
        &mut self,
        owner: LockOwner,
        ns_id: NamespaceId,
        key: u64,
        mode_filter: Option<RowLockMode>,
    ) -> (bool, LockReleaseReport) {
        let mut report = LockReleaseReport::default();
        let released = self.release_advisory_into(owner, ns_id, key, mode_filter, &mut report);
        (released, report)
    }

    pub fn release_advisory_into(
        &mut self,
        owner: LockOwner,
        ns_id: NamespaceId,
        key: u64,
        mode_filter: Option<RowLockMode>,
        report: &mut LockReleaseReport,
    ) -> bool {
        report.clear();
        let Some(owner_idx) = self.owners.lookup(owner) else {
            return false;
        };
        let Some(region_idx) = self.ns_dir.lookup(ns_id) else {
            return false;
        };
        let (slot_idx, released, fully_removed, has_waiters) = {
            let Some(reg) = self.ns_dir.get_mut(region_idx) else {
                return false;
            };
            let Some(slot_idx) = reg.advisory.lookup(key) else {
                return false;
            };
            let (rel, fully) =
                reg.advisory
                    .get_mut(slot_idx)
                    .release_one(owner_idx, mode_filter, &mut reg.holders);
            let hw = reg.advisory.get(slot_idx).waiter_head != NONE_IDX;
            (slot_idx, rel, fully, hw)
        };
        if !released {
            return false;
        }
        if !fully_removed {
            return true;
        }
        self.owners.remove_lock(owner_idx, region_idx, slot_idx, false);
        if has_waiters {
            self.wake_advisory_waiters_cold(region_idx, slot_idx, report);
        } else if let Some(reg) = self.ns_dir.get_mut(region_idx) {
            reg.advisory.remove_if_empty(slot_idx);
            reg.maybe_reset_pools();
        }
        true
    }

    pub fn release_owner(
        &mut self,
        owner: LockOwner,
        modified_rows: &[(TableId, Vec<u8>)],
    ) -> LockReleaseReport {
        let mut report = LockReleaseReport::default();
        self.release_owner_into(owner, modified_rows, &mut report);
        report
    }

    pub fn release_owner_into(
        &mut self,
        owner: LockOwner,
        modified_rows: &[(TableId, Vec<u8>)],
        report: &mut LockReleaseReport,
    ) {
        report.clear();
        let Some(owner_idx) = self.owners.lookup(owner) else {
            return;
        };
        self.deadlock.clear_wait_for(&mut self.owners, owner_idx);
        let mut cur = self.owners.take_lock_list(owner_idx);
        while cur != NONE_IDX {
            let link = self.owners.pop_link(cur);
            cur = link.next;
            if link.is_row != 0 {
                let (has_waiters, table_id, pk, bits) = {
                    let Some(reg) = self.ns_dir.get_mut(link.region_idx) else {
                        continue;
                    };
                    if !reg.row.get(link.slot_idx).is_occupied() {
                        continue;
                    }
                    reg.row
                        .get_mut(link.slot_idx)
                        .remove_owner_all(owner_idx, &mut reg.holders);
                    let slot = reg.row.get(link.slot_idx);
                    if slot.waiter_head != NONE_IDX {
                        (true, TableId(slot.table_id), RowPk::Inline { buf: [0; 16], len: 0 }, RowLockBits::default())
                    } else {
                        let tid = TableId(slot.table_id);
                        let pk = reg.row.pk_of(slot);
                        let bits = slot.row_bits(&reg.holders);
                        reg.row.remove_if_empty(link.slot_idx);
                        reg.maybe_reset_pools();
                        (false, tid, pk, bits)
                    }
                };
                if has_waiters {
                    let was_modified = self.row_slot_was_modified(
                        link.region_idx,
                        link.slot_idx,
                        modified_rows,
                    );
                    self.wake_row_waiters_cold(link.region_idx, link.slot_idx, was_modified, report);
                } else {
                    report.row_updates.push(RowBitUpdate { table_id, pk, bits });
                }
            } else {
                let has_waiters = {
                    let Some(reg) = self.ns_dir.get_mut(link.region_idx) else {
                        continue;
                    };
                    if !reg.advisory.get(link.slot_idx).is_occupied() {
                        continue;
                    }
                    reg.advisory
                        .get_mut(link.slot_idx)
                        .remove_owner_all(owner_idx, &mut reg.holders);
                    let hw = reg.advisory.get(link.slot_idx).waiter_head != NONE_IDX;
                    if !hw {
                        reg.advisory.remove_if_empty(link.slot_idx);
                        reg.maybe_reset_pools();
                    }
                    hw
                };
                if has_waiters {
                    self.wake_advisory_waiters_cold(link.region_idx, link.slot_idx, report);
                }
            }
        }
        self.owners.reclaim_if_idle(owner_idx);
    }

    #[cold]
    #[inline(never)]
    fn row_slot_was_modified(
        &self,
        region_idx: u32,
        slot_idx: u32,
        modified_rows: &[(TableId, Vec<u8>)],
    ) -> bool {
        if modified_rows.is_empty() {
            return false;
        }
        let Some(reg) = self.ns_dir.get(region_idx) else {
            return false;
        };
        let slot = reg.row.get(slot_idx);
        for (tid, pk) in modified_rows {
            if reg.row.pk_matches_slice(slot, *tid, pk) {
                return true;
            }
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn revoke_producer_locks_into(&mut self, owner: LockOwner, report: &mut LockReleaseReport) {
        let Some(owner_idx) = self.owners.lookup(owner) else {
            return;
        };
        self.deadlock.clear_wait_for(&mut self.owners, owner_idx);
        let mut cur = self.owners.take_lock_list(owner_idx);
        while cur != NONE_IDX {
            let link = self.owners.pop_link(cur);
            cur = link.next;
            if link.is_row != 0 {
                let (has_waiters, table_id, pk, bits) = {
                    let Some(reg) = self.ns_dir.get_mut(link.region_idx) else {
                        continue;
                    };
                    if !reg.row.get(link.slot_idx).is_occupied() {
                        continue;
                    }
                    let slot = reg.row.get(link.slot_idx);
                    let tid = TableId(slot.table_id);
                    let pk = reg.row.pk_of(slot);
                    reg.row
                        .get_mut(link.slot_idx)
                        .remove_owner_all(owner_idx, &mut reg.holders);
                    let slot = reg.row.get(link.slot_idx);
                    if slot.waiter_head != NONE_IDX {
                        (true, tid, pk, RowLockBits::default())
                    } else {
                        let bits = slot.row_bits(&reg.holders);
                        reg.row.remove_if_empty(link.slot_idx);
                        reg.maybe_reset_pools();
                        (false, tid, pk, bits)
                    }
                };
                if has_waiters {
                    self.wake_row_waiters_cold(link.region_idx, link.slot_idx, false, report);
                } else {
                    report.row_updates.push(RowBitUpdate { table_id, pk, bits });
                }
            } else {
                let (ns_id, key, revoked_fence, has_waiters) = {
                    let Some(reg) = self.ns_dir.get_mut(link.region_idx) else {
                        continue;
                    };
                    if !reg.advisory.get(link.slot_idx).is_occupied() {
                        continue;
                    }
                    let ns_id = reg.ns_id;
                    let key = reg.advisory.get(link.slot_idx).key;
                    let fence = reg
                        .advisory
                        .get_mut(link.slot_idx)
                        .remove_owner_all(owner_idx, &mut reg.holders);
                    let hw = reg.advisory.get(link.slot_idx).waiter_head != NONE_IDX;
                    if !hw {
                        reg.advisory.remove_if_empty(link.slot_idx);
                        reg.maybe_reset_pools();
                    }
                    (ns_id, key, fence, hw)
                };
                if let Some(fence_token) = revoked_fence {
                    report.wakeups.push(LockWakeup {
                        waiter_id: WaiterId(0),
                        owner,
                        kind: LockWakeupKind::Revoked {
                            key: LockKey::Advisory { ns_id, key },
                            fence_token,
                        },
                    });
                }
                if has_waiters {
                    self.wake_advisory_waiters_cold(link.region_idx, link.slot_idx, report);
                }
            }
        }
        self.owners.reclaim_if_idle(owner_idx);
    }

    pub fn cancel_waiter(&mut self, waiter_id: WaiterId) -> Option<RowBitUpdate> {
        let (region_idx, waiter_idx, epoch) = unpack_waiter_id(waiter_id);
        if epoch == 0 {
            return None;
        }
        let (owner_idx, row_update) = {
            let reg = self.ns_dir.get_mut(region_idx)?;
            let w = *reg.waiters.get_checked(waiter_idx)?;
            if w.epoch != epoch {
                return None;
            }
            if w.is_row != 0 {
                let slot = reg.row.get_mut(w.target_slot);
                reg.waiters
                    .unlink(&mut slot.waiter_head, &mut slot.waiter_tail, waiter_idx);
                let slot = reg.row.get(w.target_slot);
                let table_id = TableId(slot.table_id);
                let pk = reg.row.pk_of(slot);
                let bits = slot.row_bits(&reg.holders);
                reg.row.remove_if_empty(w.target_slot);
                reg.maybe_reset_pools();
                (
                    w.owner_idx,
                    Some(RowBitUpdate { table_id, pk, bits }),
                )
            } else {
                let slot = reg.advisory.get_mut(w.target_slot);
                reg.waiters
                    .unlink(&mut slot.waiter_head, &mut slot.waiter_tail, waiter_idx);
                reg.advisory.remove_if_empty(w.target_slot);
                reg.maybe_reset_pools();
                (w.owner_idx, None)
            }
        };
        self.deadlock.clear_wait_for(&mut self.owners, owner_idx);
        self.owners.reclaim_if_idle(owner_idx);
        row_update
    }

    pub fn sweep_expired(&mut self, now_ns: u64) -> LockReleaseReport {
        let mut report = LockReleaseReport::default();
        self.sweep_expired_into(now_ns, &mut report);
        report
    }

    pub fn sweep_expired_into(&mut self, now_ns: u64, report: &mut LockReleaseReport) {
        report.clear();
        let region_len = self.ns_dir.len();
        for region_idx in 0..region_len {
            let region_idx = region_idx as u32;
            let (ns_id, has_detached, has_waiters) = match self.ns_dir.get(region_idx) {
                Some(r) => (r.ns_id, r.producers.detached_count() > 0, r.waiters.live() > 0),
                None => continue,
            };
            if has_detached {
                self.expired_producers_scratch.clear();
                if let Some(reg) = self.ns_dir.get_mut(region_idx) {
                    reg.producers
                        .drain_expired(now_ns, &mut self.expired_producers_scratch);
                }
                for i in 0..self.expired_producers_scratch.len() {
                    let producer_id = self.expired_producers_scratch[i];
                    self.revoke_producer_locks_into(
                        LockOwner::Producer { ns_id, producer_id },
                        report,
                    );
                }
            }
            if has_waiters {
                self.expired_waiters_scratch.clear();
                if let Some(reg) = self.ns_dir.get(region_idx) {
                    for w_idx in 0..reg.waiters.len() {
                        let w_idx = w_idx as u32;
                        if let Some(wn) = reg.waiters.get_checked(w_idx)
                            && now_ns >= wn.deadline_ns
                        {
                            self.expired_waiters_scratch.push((w_idx, wn.epoch));
                        }
                    }
                }
                for i in 0..self.expired_waiters_scratch.len() {
                    let (w_idx, expected_epoch) = self.expired_waiters_scratch[i];
                    let unlinked = {
                        let Some(reg) = self.ns_dir.get_mut(region_idx) else {
                            break;
                        };
                        let Some(wn) = reg.waiters.get_checked(w_idx).copied() else {
                            continue;
                        };
                        if wn.epoch != expected_epoch {
                            continue;
                        }
                        if wn.is_row != 0 {
                            let slot = reg.row.get_mut(wn.target_slot);
                            reg.waiters
                                .unlink(&mut slot.waiter_head, &mut slot.waiter_tail, w_idx);
                        } else {
                            let slot = reg.advisory.get_mut(wn.target_slot);
                            reg.waiters
                                .unlink(&mut slot.waiter_head, &mut slot.waiter_tail, w_idx);
                        }
                        Some(wn)
                    };
                    let Some(wn) = unlinked else {
                        continue;
                    };
                    let owner = self.owners.get(wn.owner_idx).owner;
                    self.deadlock.clear_wait_for(&mut self.owners, wn.owner_idx);
                    self.owners.reclaim_if_idle(wn.owner_idx);
                    report.wakeups.push(LockWakeup {
                        waiter_id: pack_waiter_id(region_idx, w_idx, wn.epoch),
                        owner,
                        kind: LockWakeupKind::Timeout,
                    });
                    if wn.is_row != 0 {
                        self.wake_row_waiters_cold(region_idx, wn.target_slot, false, report);
                    } else {
                        self.wake_advisory_waiters_cold(region_idx, wn.target_slot, report);
                    }
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn wake_row_waiters_cold(
        &mut self,
        region_idx: u32,
        slot_idx: u32,
        was_modified: bool,
        report: &mut LockReleaseReport,
    ) {
        self.wake_scratch.clear();
        let (ns_id, table_id) = {
            let Some(reg) = self.ns_dir.get_mut(region_idx) else {
                return;
            };
            if !reg.row.get(slot_idx).is_occupied() {
                return;
            }
            let ns_id = reg.ns_id;
            let table_id = TableId(reg.row.get(slot_idx).table_id);
            if was_modified {
                let slot = reg.row.get_mut(slot_idx);
                let mut head = slot.waiter_head;
                let mut tail = slot.waiter_tail;
                while let Some(pair) = reg.waiters.pop_front(&mut head, &mut tail) {
                    self.wake_scratch.push(pair);
                }
                slot.waiter_head = head;
                slot.waiter_tail = tail;
            } else {
                let mut granted_any_exclusive = false;
                loop {
                    if granted_any_exclusive {
                        break;
                    }
                    let slot = reg.row.get(slot_idx);
                    let front_idx = slot.waiter_head;
                    if front_idx == NONE_IDX {
                        break;
                    }
                    let front = *reg.waiters.get(front_idx);
                    let compatible = match front.mode_enum() {
                        RowLockMode::Exclusive => {
                            self.wake_scratch.is_empty()
                                && (slot.first_owner == NONE_IDX
                                    || (slot.first_owner == front.owner_idx
                                        && all_extra_owned_by(
                                            slot.extra_holders,
                                            front.owner_idx,
                                            &reg.holders,
                                        )))
                        }
                        RowLockMode::Shared => !has_other_exclusive_holder(
                            slot.first_owner,
                            slot.first_mode,
                            slot.extra_holders,
                            front.owner_idx,
                            &reg.holders,
                        ),
                    };
                    if !compatible {
                        break;
                    }
                    let slot = reg.row.get_mut(slot_idx);
                    let mut head = slot.waiter_head;
                    let mut tail = slot.waiter_tail;
                    let Some(pair) = reg.waiters.pop_front(&mut head, &mut tail) else {
                        break;
                    };
                    slot.waiter_head = head;
                    slot.waiter_tail = tail;
                    if pair.1.mode_enum() == RowLockMode::Exclusive {
                        granted_any_exclusive = true;
                    }
                    self.wake_scratch.push(pair);
                }
            }
            (ns_id, table_id)
        };

        for i in 0..self.wake_scratch.len() {
            let (w_idx, wn) = self.wake_scratch[i];
            let owner = self.owners.get(wn.owner_idx).owner;
            let waiter_id = pack_waiter_id(region_idx, w_idx, wn.epoch);
            self.deadlock.clear_wait_for(&mut self.owners, wn.owner_idx);
            if was_modified {
                self.owners.reclaim_if_idle(wn.owner_idx);
                report.wakeups.push(LockWakeup {
                    waiter_id,
                    owner,
                    kind: LockWakeupKind::SerializationFailure,
                });
            } else if wn.auto_grant != 0 {
                let (fence_token, is_new, pk_box) = {
                    let reg = self.ns_dir.get_mut(region_idx).expect("region exists");
                    let pk_box = Box::from(reg.row.pk_of(reg.row.get(slot_idx)).as_slice());
                    let (f, is_new) = reg.row.get_mut(slot_idx).grant_holder(
                        wn.owner_idx,
                        wn.mode_enum(),
                        &mut self.next_fence,
                        &mut reg.holders,
                    );
                    (f, is_new, pk_box)
                };
                if is_new {
                    self.owners
                        .add_lock(wn.owner_idx, region_idx, slot_idx, true);
                }
                report.wakeups.push(LockWakeup {
                    waiter_id,
                    owner,
                    kind: LockWakeupKind::Granted {
                        key: LockKey::Row {
                            ns_id,
                            table_id,
                            pk: pk_box,
                        },
                        fence_token,
                        lease_ms: wn.lease_ms,
                    },
                });
            } else {
                self.owners.reclaim_if_idle(wn.owner_idx);
                report.wakeups.push(LockWakeup {
                    waiter_id,
                    owner,
                    kind: LockWakeupKind::Retry,
                });
            }
        }

        if let Some(reg) = self.ns_dir.get_mut(region_idx) {
            let slot = reg.row.get(slot_idx);
            let pk = reg.row.pk_of(slot);
            let bits = slot.row_bits(&reg.holders);
            reg.row.remove_if_empty(slot_idx);
            reg.maybe_reset_pools();
            report.row_updates.push(RowBitUpdate { table_id, pk, bits });
        }
    }

    #[cold]
    #[inline(never)]
    fn wake_advisory_waiters_cold(
        &mut self,
        region_idx: u32,
        slot_idx: u32,
        report: &mut LockReleaseReport,
    ) {
        self.wake_scratch.clear();
        let (ns_id, adv_key) = {
            let Some(reg) = self.ns_dir.get_mut(region_idx) else {
                return;
            };
            if !reg.advisory.get(slot_idx).is_occupied() {
                return;
            }
            let ns_id = reg.ns_id;
            let adv_key = reg.advisory.get(slot_idx).key;
            let mut granted_any_exclusive = false;
            loop {
                if granted_any_exclusive {
                    break;
                }
                let slot = reg.advisory.get(slot_idx);
                let front_idx = slot.waiter_head;
                if front_idx == NONE_IDX {
                    break;
                }
                let front = *reg.waiters.get(front_idx);
                let compatible = match front.mode_enum() {
                    RowLockMode::Exclusive => {
                        self.wake_scratch.is_empty()
                            && (slot.first_owner == NONE_IDX
                                || (slot.first_owner == front.owner_idx
                                    && all_extra_owned_by(
                                        slot.extra_holders,
                                        front.owner_idx,
                                        &reg.holders,
                                    )))
                    }
                    RowLockMode::Shared => !has_other_exclusive_holder(
                        slot.first_owner,
                        slot.first_mode,
                        slot.extra_holders,
                        front.owner_idx,
                        &reg.holders,
                    ),
                };
                if !compatible {
                    break;
                }
                let slot = reg.advisory.get_mut(slot_idx);
                let mut head = slot.waiter_head;
                let mut tail = slot.waiter_tail;
                let Some(pair) = reg.waiters.pop_front(&mut head, &mut tail) else {
                    break;
                };
                slot.waiter_head = head;
                slot.waiter_tail = tail;
                if pair.1.mode_enum() == RowLockMode::Exclusive {
                    granted_any_exclusive = true;
                }
                self.wake_scratch.push(pair);
            }
            (ns_id, adv_key)
        };

        for i in 0..self.wake_scratch.len() {
            let (w_idx, wn) = self.wake_scratch[i];
            let owner = self.owners.get(wn.owner_idx).owner;
            let waiter_id = pack_waiter_id(region_idx, w_idx, wn.epoch);
            self.deadlock.clear_wait_for(&mut self.owners, wn.owner_idx);
            if wn.auto_grant != 0 {
                let (fence_token, is_new) = {
                    let reg = self.ns_dir.get_mut(region_idx).expect("region exists");
                    reg.advisory.get_mut(slot_idx).grant_holder(
                        wn.owner_idx,
                        wn.mode_enum(),
                        wn.lease_ms,
                        &mut self.next_fence,
                        &mut reg.holders,
                    )
                };
                if is_new {
                    self.owners
                        .add_lock(wn.owner_idx, region_idx, slot_idx, false);
                }
                report.wakeups.push(LockWakeup {
                    waiter_id,
                    owner,
                    kind: LockWakeupKind::Granted {
                        key: LockKey::Advisory {
                            ns_id,
                            key: adv_key,
                        },
                        fence_token,
                        lease_ms: wn.lease_ms,
                    },
                });
            } else {
                self.owners.reclaim_if_idle(wn.owner_idx);
                report.wakeups.push(LockWakeup {
                    waiter_id,
                    owner,
                    kind: LockWakeupKind::Retry,
                });
            }
        }

        if let Some(reg) = self.ns_dir.get_mut(region_idx) {
            reg.advisory.remove_if_empty(slot_idx);
            reg.maybe_reset_pools();
        }
    }

    pub fn snapshot(&self, ns_filter: Option<NamespaceId>) -> Vec<LockSnapshotEntry> {
        let mut out = Vec::new();
        for (_, reg) in self.ns_dir.iter_live() {
            if let Some(want) = ns_filter
                && reg.ns_id != want
            {
                continue;
            }
            for slot in reg.row.slots() {
                if !slot.is_occupied() {
                    continue;
                }
                let table_id = Some(TableId(slot.table_id));
                if slot.first_owner != NONE_IDX {
                    let owner = self.owners.get(slot.first_owner).owner;
                    out.push(LockSnapshotEntry {
                        ns_id: Some(reg.ns_id),
                        table_id,
                        advisory_key: None,
                        owner,
                        mode: mode_from_u8(slot.first_mode),
                        granted: true,
                        fence_token: FenceToken(slot.first_fence),
                        count: slot.first_count,
                    });
                    let mut cur = slot.extra_holders;
                    while cur != NONE_IDX {
                        let h = reg.holders.get(cur);
                        out.push(LockSnapshotEntry {
                            ns_id: Some(reg.ns_id),
                            table_id,
                            advisory_key: None,
                            owner: self.owners.get(h.owner_idx).owner,
                            mode: h.mode_enum(),
                            granted: true,
                            fence_token: FenceToken(h.fence_token),
                            count: h.count,
                        });
                        cur = h.next_in_slot;
                    }
                }
                let mut w = slot.waiter_head;
                while w != NONE_IDX {
                    let wn = reg.waiters.get(w);
                    out.push(LockSnapshotEntry {
                        ns_id: Some(reg.ns_id),
                        table_id,
                        advisory_key: None,
                        owner: self.owners.get(wn.owner_idx).owner,
                        mode: wn.mode_enum(),
                        granted: false,
                        fence_token: FenceToken(0),
                        count: 0,
                    });
                    w = wn.next;
                }
            }
            for slot in reg.advisory.slots() {
                if !slot.is_occupied() {
                    continue;
                }
                let adv_key = Some(slot.key as i64);
                if slot.first_owner != NONE_IDX {
                    let owner = self.owners.get(slot.first_owner).owner;
                    out.push(LockSnapshotEntry {
                        ns_id: Some(reg.ns_id),
                        table_id: None,
                        advisory_key: adv_key,
                        owner,
                        mode: mode_from_u8(slot.first_mode),
                        granted: true,
                        fence_token: FenceToken(slot.first_fence),
                        count: slot.first_count,
                    });
                    let mut cur = slot.extra_holders;
                    while cur != NONE_IDX {
                        let h = reg.holders.get(cur);
                        out.push(LockSnapshotEntry {
                            ns_id: Some(reg.ns_id),
                            table_id: None,
                            advisory_key: adv_key,
                            owner: self.owners.get(h.owner_idx).owner,
                            mode: h.mode_enum(),
                            granted: true,
                            fence_token: FenceToken(h.fence_token),
                            count: h.count,
                        });
                        cur = h.next_in_slot;
                    }
                }
                let mut w = slot.waiter_head;
                while w != NONE_IDX {
                    let wn = reg.waiters.get(w);
                    out.push(LockSnapshotEntry {
                        ns_id: Some(reg.ns_id),
                        table_id: None,
                        advisory_key: adv_key,
                        owner: self.owners.get(wn.owner_idx).owner,
                        mode: wn.mode_enum(),
                        granted: false,
                        fence_token: FenceToken(0),
                        count: 0,
                    });
                    w = wn.next;
                }
            }
        }
        out
    }
}

#[inline(always)]
fn all_extra_owned_by(
    mut cur: u32,
    owner_idx: u32,
    holders: &crate::slab::pool::HolderPool,
) -> bool {
    while cur != NONE_IDX {
        let h = holders.get(cur);
        if h.owner_idx != owner_idx {
            return false;
        }
        cur = h.next_in_slot;
    }
    true
}

#[inline(always)]
fn has_other_exclusive_holder(
    first_owner: u32,
    first_mode: u8,
    mut cur: u32,
    owner_idx: u32,
    holders: &crate::slab::pool::HolderPool,
) -> bool {
    if first_owner != NONE_IDX
        && first_owner != owner_idx
        && first_mode == RowLockMode::Exclusive as u8
    {
        return true;
    }
    while cur != NONE_IDX {
        let h = holders.get(cur);
        if h.owner_idx != owner_idx && h.mode == RowLockMode::Exclusive as u8 {
            return true;
        }
        cur = h.next_in_slot;
    }
    false
}
