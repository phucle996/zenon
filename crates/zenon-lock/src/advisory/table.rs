use zenon_core::{FenceToken, RowLockMode};

use crate::slab::lut::Lut;
use crate::slab::pool::{HolderNode, HolderPool, WaiterPool};
use crate::slab::{NONE_IDX, mix_advisory_key, mode_from_u8};

pub(crate) const ADV_OCCUPIED: u8 = 1 << 0;

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub(crate) struct AdvisorySlot {
    pub(crate) key: u64,
    pub(crate) first_fence: u64,
    pub(crate) first_lease_ms: u64,
    pub(crate) first_owner: u32,
    pub(crate) first_count: u32,
    pub(crate) extra_holders: u32,
    pub(crate) waiter_head: u32,
    pub(crate) waiter_tail: u32,
    pub(crate) next_free: u32,
    pub(crate) first_mode: u8,
    pub(crate) flags: u8,
    pub(crate) _pad: [u8; 14],
}

const _: () = assert!(std::mem::size_of::<AdvisorySlot>() == 64);
const _: () = assert!(std::mem::align_of::<AdvisorySlot>() == 64);

impl AdvisorySlot {
    const EMPTY: Self = Self {
        key: 0,
        first_fence: 0,
        first_lease_ms: 0,
        first_owner: NONE_IDX,
        first_count: 0,
        extra_holders: NONE_IDX,
        waiter_head: NONE_IDX,
        waiter_tail: NONE_IDX,
        next_free: NONE_IDX,
        first_mode: 0,
        flags: 0,
        _pad: [0; 14],
    };

    #[inline(always)]
    pub(crate) const fn is_occupied(&self) -> bool {
        (self.flags & ADV_OCCUPIED) != 0
    }

    #[inline(always)]
    pub(crate) const fn is_empty_lock(&self) -> bool {
        self.first_owner == NONE_IDX && self.waiter_head == NONE_IDX
    }

    #[inline]
    pub(crate) fn can_grant_immediately(
        &self,
        owner_idx: u32,
        mode: RowLockMode,
        holders: &HolderPool,
        waiters: &WaiterPool,
    ) -> bool {
        if self.first_owner == NONE_IDX {
            return true;
        }
        match mode {
            RowLockMode::Exclusive => {
                if self.first_owner != owner_idx {
                    return false;
                }
                let mut cur = self.extra_holders;
                while cur != NONE_IDX {
                    let h = holders.get(cur);
                    if h.owner_idx != owner_idx {
                        return false;
                    }
                    cur = h.next_in_slot;
                }
                true
            }
            RowLockMode::Shared => {
                let mut already_holder = false;
                if self.first_owner == owner_idx {
                    already_holder = true;
                } else if self.first_mode == RowLockMode::Exclusive as u8 {
                    return false;
                }
                let mut cur = self.extra_holders;
                while cur != NONE_IDX {
                    let h = holders.get(cur);
                    if h.owner_idx == owner_idx {
                        already_holder = true;
                    } else if h.mode == RowLockMode::Exclusive as u8 {
                        return false;
                    }
                    cur = h.next_in_slot;
                }
                if already_holder {
                    return true;
                }
                let mut w = self.waiter_head;
                while w != NONE_IDX {
                    let wn = waiters.get(w);
                    if wn.mode == RowLockMode::Exclusive as u8 {
                        return false;
                    }
                    w = wn.next;
                }
                true
            }
        }
    }

    #[inline]
    pub(crate) fn grant_holder(
        &mut self,
        owner_idx: u32,
        mode: RowLockMode,
        lease_ms: u64,
        next_fence: &mut u64,
        holders: &mut HolderPool,
    ) -> (FenceToken, bool) {
        if self.first_owner == NONE_IDX {
            let f = alloc_fence(next_fence);
            self.first_owner = owner_idx;
            self.first_count = 1;
            self.first_fence = f.0;
            self.first_lease_ms = lease_ms;
            self.first_mode = mode as u8;
            return (f, true);
        }
        if self.first_owner == owner_idx {
            self.first_count = self.first_count.saturating_add(1);
            if mode == RowLockMode::Exclusive && self.first_mode == RowLockMode::Shared as u8 {
                self.first_mode = RowLockMode::Exclusive as u8;
                let f = alloc_fence(next_fence);
                self.first_fence = f.0;
                return (f, false);
            }
            if lease_ms > 0 {
                self.first_lease_ms = lease_ms;
            }
            return (FenceToken(self.first_fence), false);
        }
        let mut cur = self.extra_holders;
        while cur != NONE_IDX {
            let h = holders.get_mut(cur);
            if h.owner_idx == owner_idx {
                h.count = h.count.saturating_add(1);
                if mode == RowLockMode::Exclusive && h.mode == RowLockMode::Shared as u8 {
                    h.mode = RowLockMode::Exclusive as u8;
                    let f = alloc_fence(next_fence);
                    h.fence_token = f.0;
                    return (f, false);
                }
                if lease_ms > 0 {
                    h.lease_ms = lease_ms;
                }
                return (FenceToken(h.fence_token), false);
            }
            cur = h.next_in_slot;
        }
        let f = alloc_fence(next_fence);
        let node_idx = holders.alloc(HolderNode {
            fence_token: f.0,
            lease_ms,
            owner_idx,
            count: 1,
            next_in_slot: self.extra_holders,
            mode: mode as u8,
            occupied: 1,
            _pad: [0; 2],
        });
        self.extra_holders = node_idx;
        (f, true)
    }

    #[inline]
    pub(crate) fn remove_owner_all(
        &mut self,
        owner_idx: u32,
        holders: &mut HolderPool,
    ) -> Option<FenceToken> {
        let mut revoked_fence = None;
        if self.first_owner == owner_idx {
            revoked_fence = Some(FenceToken(self.first_fence));
            if self.extra_holders != NONE_IDX {
                let next_idx = self.extra_holders;
                let promoted = *holders.get(next_idx);
                self.extra_holders = promoted.next_in_slot;
                holders.free(next_idx);
                self.first_owner = promoted.owner_idx;
                self.first_count = promoted.count;
                self.first_fence = promoted.fence_token;
                self.first_lease_ms = promoted.lease_ms;
                self.first_mode = promoted.mode;
            } else {
                self.first_owner = NONE_IDX;
                self.first_count = 0;
                self.first_fence = 0;
                self.first_lease_ms = 0;
                self.first_mode = 0;
            }
        }
        let mut prev = NONE_IDX;
        let mut cur = self.extra_holders;
        while cur != NONE_IDX {
            let next = holders.get(cur).next_in_slot;
            if holders.get(cur).owner_idx == owner_idx {
                if revoked_fence.is_none() {
                    revoked_fence = Some(FenceToken(holders.get(cur).fence_token));
                }
                if prev == NONE_IDX {
                    self.extra_holders = next;
                } else {
                    holders.get_mut(prev).next_in_slot = next;
                }
                holders.free(cur);
            } else {
                prev = cur;
            }
            cur = next;
        }
        revoked_fence
    }

    #[inline]
    pub(crate) fn release_one(
        &mut self,
        owner_idx: u32,
        mode_filter: Option<RowLockMode>,
        holders: &mut HolderPool,
    ) -> (bool, bool) {
        if self.first_owner == owner_idx
            && mode_filter.is_none_or(|m| m == mode_from_u8(self.first_mode))
        {
            if self.first_count > 1 {
                self.first_count -= 1;
                return (true, false);
            }
            if self.extra_holders != NONE_IDX {
                let next_idx = self.extra_holders;
                let promoted = *holders.get(next_idx);
                self.extra_holders = promoted.next_in_slot;
                holders.free(next_idx);
                self.first_owner = promoted.owner_idx;
                self.first_count = promoted.count;
                self.first_fence = promoted.fence_token;
                self.first_lease_ms = promoted.lease_ms;
                self.first_mode = promoted.mode;
            } else {
                self.first_owner = NONE_IDX;
                self.first_count = 0;
                self.first_fence = 0;
                self.first_lease_ms = 0;
                self.first_mode = 0;
            }
            return (true, true);
        }
        let mut prev = NONE_IDX;
        let mut cur = self.extra_holders;
        while cur != NONE_IDX {
            let h = *holders.get(cur);
            if h.owner_idx == owner_idx && mode_filter.is_none_or(|m| m == h.mode_enum()) {
                if h.count > 1 {
                    holders.get_mut(cur).count -= 1;
                    return (true, false);
                }
                if prev == NONE_IDX {
                    self.extra_holders = h.next_in_slot;
                } else {
                    holders.get_mut(prev).next_in_slot = h.next_in_slot;
                }
                holders.free(cur);
                return (true, true);
            }
            prev = cur;
            cur = h.next_in_slot;
        }
        (false, false)
    }

    pub(crate) fn collect_blockers(&self, requester: u32, holders: &HolderPool, out: &mut Vec<u32>) {
        out.clear();
        if self.first_owner != NONE_IDX && self.first_owner != requester {
            out.push(self.first_owner);
        }
        let mut cur = self.extra_holders;
        while cur != NONE_IDX {
            let h = holders.get(cur);
            if h.owner_idx != requester {
                out.push(h.owner_idx);
            }
            cur = h.next_in_slot;
        }
    }
}

#[inline(always)]
fn alloc_fence(next_fence: &mut u64) -> FenceToken {
    let f = *next_fence;
    *next_fence = f.wrapping_add(1).max(1);
    FenceToken(f)
}

pub(crate) struct AdvisoryTable {
    lut: Lut,
    slots: Vec<AdvisorySlot>,
    free_head: u32,
    baseline_cap: usize,
}

impl AdvisoryTable {
    pub(crate) fn with_capacity(lut_cap: usize) -> Self {
        let cap = lut_cap.max(16).next_power_of_two();
        Self {
            lut: Lut::with_capacity(cap),
            slots: Vec::with_capacity(cap / 2),
            free_head: NONE_IDX,
            baseline_cap: cap,
        }
    }

    #[inline(always)]
    pub(crate) fn live(&self) -> u32 {
        self.lut.live()
    }

    #[inline(always)]
    pub(crate) fn slots(&self) -> &[AdvisorySlot] {
        &self.slots
    }

    #[inline(always)]
    pub(crate) fn get(&self, idx: u32) -> &AdvisorySlot {
        &self.slots[idx as usize]
    }

    #[inline(always)]
    pub(crate) fn get_mut(&mut self, idx: u32) -> &mut AdvisorySlot {
        &mut self.slots[idx as usize]
    }

    #[inline(always)]
    pub(crate) fn lookup(&self, key: u64) -> Option<u32> {
        if self.lut.live() == 0 {
            return None;
        }
        let h = mix_advisory_key(key);
        self.lut.find(h, |idx| self.slots[idx as usize].key == key)
    }

    #[inline]
    pub(crate) fn insert_fresh(
        &mut self,
        key: u64,
        owner_idx: u32,
        mode: RowLockMode,
        lease_ms: u64,
        fence: FenceToken,
    ) -> u32 {
        let h = mix_advisory_key(key);
        if self.lut.needs_rehash() {
            self.rehash_cold();
        }
        let idx = if self.free_head != NONE_IDX {
            let i = self.free_head;
            self.free_head = self.slots[i as usize].next_free;
            i
        } else {
            let i = self.slots.len() as u32;
            self.slots.push(AdvisorySlot::EMPTY);
            i
        };
        self.slots[idx as usize] = AdvisorySlot {
            key,
            first_fence: fence.0,
            first_lease_ms: lease_ms,
            first_owner: owner_idx,
            first_count: 1,
            extra_holders: NONE_IDX,
            waiter_head: NONE_IDX,
            waiter_tail: NONE_IDX,
            next_free: NONE_IDX,
            first_mode: mode as u8,
            flags: ADV_OCCUPIED,
            _pad: [0; 14],
        };
        self.lut.insert_unique(h, idx);
        idx
    }

    #[inline]
    pub(crate) fn remove_if_empty(&mut self, slot_idx: u32) -> bool {
        let slot = &self.slots[slot_idx as usize];
        if !slot.is_occupied() || !slot.is_empty_lock() {
            return false;
        }
        let h = mix_advisory_key(slot.key);
        self.lut.remove_slot(h, slot_idx);
        let s = &mut self.slots[slot_idx as usize];
        s.flags = 0;
        s.next_free = self.free_head;
        self.free_head = slot_idx;
        if self.lut.live() == 0 {
            self.reset_when_empty_cold();
        }
        true
    }

    #[cold]
    #[inline(never)]
    fn rehash_cold(&mut self) {
        let slots = &self.slots;
        self.lut.rehash(|emit| {
            for (i, s) in slots.iter().enumerate() {
                if s.is_occupied() {
                    emit(mix_advisory_key(s.key), i as u32);
                }
            }
        });
    }

    #[cold]
    #[inline(never)]
    fn reset_when_empty_cold(&mut self) {
        if self.lut.cap() > self.baseline_cap.saturating_mul(4) {
            self.lut.reset_to_baseline();
            self.slots.clear();
            self.slots.shrink_to(self.baseline_cap / 2);
            self.free_head = NONE_IDX;
        }
    }
}
