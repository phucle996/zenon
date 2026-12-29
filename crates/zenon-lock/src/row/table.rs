use zenon_core::{FenceToken, RowLockMode, TableId};

use crate::slab::lut::Lut;
use crate::slab::pool::{HolderNode, HolderPool, WaiterPool};
use crate::slab::{NONE_IDX, mix_row_bytes, mix_row_inline, pack_pk_u128};
use crate::{RowLockBits, RowPk};

pub(crate) const SLOT_OCCUPIED: u8 = 1 << 0;

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub(crate) struct RowSlot {
    pub(crate) pk_inline: u128,
    pub(crate) first_fence: u64,
    pub(crate) table_id: u32,
    pub(crate) first_owner: u32,
    pub(crate) first_count: u32,
    pub(crate) extra_holders: u32,
    pub(crate) waiter_head: u32,
    pub(crate) waiter_tail: u32,
    pub(crate) next_free: u32,
    pub(crate) pk_len: u16,
    pub(crate) first_mode: u8,
    pub(crate) flags: u8,
    pub(crate) _pad: [u8; 8],
}

const _: () = assert!(std::mem::size_of::<RowSlot>() == 64);
const _: () = assert!(std::mem::align_of::<RowSlot>() == 64);

impl RowSlot {
    const EMPTY: Self = Self {
        pk_inline: 0,
        first_fence: 0,
        table_id: 0,
        first_owner: NONE_IDX,
        first_count: 0,
        extra_holders: NONE_IDX,
        waiter_head: NONE_IDX,
        waiter_tail: NONE_IDX,
        next_free: NONE_IDX,
        pk_len: 0,
        first_mode: 0,
        flags: 0,
        _pad: [0; 8],
    };

    #[inline(always)]
    pub(crate) const fn is_occupied(&self) -> bool {
        (self.flags & SLOT_OCCUPIED) != 0
    }

    #[inline(always)]
    pub(crate) const fn is_empty_lock(&self) -> bool {
        self.first_owner == NONE_IDX && self.waiter_head == NONE_IDX
    }

    #[inline(always)]
    pub(crate) const fn arena_offset(&self) -> usize {
        (self.pk_inline as u32) as usize
    }

    #[inline(always)]
    pub(crate) const fn hash64(&self) -> u64 {
        if self.pk_len <= 16 {
            mix_row_inline(self.table_id, self.pk_len, self.pk_inline)
        } else {
            (self.pk_inline >> 64) as u64
        }
    }

    #[inline(always)]
    pub(crate) fn row_bits(&self, holders: &HolderPool) -> RowLockBits {
        let mut locked_ex = false;
        let mut locked_sh = false;
        if self.first_owner != NONE_IDX {
            if self.first_mode == RowLockMode::Exclusive as u8 {
                locked_ex = true;
            } else {
                locked_sh = true;
            }
            let mut cur = self.extra_holders;
            while cur != NONE_IDX {
                let h = holders.get(cur);
                if h.mode == RowLockMode::Exclusive as u8 {
                    locked_ex = true;
                } else {
                    locked_sh = true;
                }
                cur = h.next_in_slot;
            }
        }
        RowLockBits {
            locked_ex,
            locked_sh,
            has_waiters: self.waiter_head != NONE_IDX,
        }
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
        next_fence: &mut u64,
        holders: &mut HolderPool,
    ) -> (FenceToken, bool) {
        if self.first_owner == NONE_IDX {
            let f = alloc_fence(next_fence);
            self.first_owner = owner_idx;
            self.first_count = 1;
            self.first_fence = f.0;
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
                return (FenceToken(h.fence_token), false);
            }
            cur = h.next_in_slot;
        }
        let f = alloc_fence(next_fence);
        let node_idx = holders.alloc(HolderNode {
            fence_token: f.0,
            lease_ms: 0,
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
    pub(crate) fn remove_owner_all(&mut self, owner_idx: u32, holders: &mut HolderPool) -> bool {
        let mut removed = false;
        if self.first_owner == owner_idx {
            removed = true;
            if self.extra_holders != NONE_IDX {
                let next_idx = self.extra_holders;
                let promoted = *holders.get(next_idx);
                self.extra_holders = promoted.next_in_slot;
                holders.free(next_idx);
                self.first_owner = promoted.owner_idx;
                self.first_count = promoted.count;
                self.first_fence = promoted.fence_token;
                self.first_mode = promoted.mode;
            } else {
                self.first_owner = NONE_IDX;
                self.first_count = 0;
                self.first_fence = 0;
                self.first_mode = 0;
            }
        }
        let mut prev = NONE_IDX;
        let mut cur = self.extra_holders;
        while cur != NONE_IDX {
            let next = holders.get(cur).next_in_slot;
            if holders.get(cur).owner_idx == owner_idx {
                removed = true;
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
        removed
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

pub(crate) struct RowTable {
    lut: Lut,
    slots: Vec<RowSlot>,
    free_head: u32,
    pk_arena: Vec<u8>,
    baseline_cap: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct InlineRowInsert {
    pub(crate) table_id: TableId,
    pub(crate) pk_len: u16,
    pub(crate) pk_u128: u128,
    pub(crate) hash: u64,
    pub(crate) owner_idx: u32,
    pub(crate) mode: RowLockMode,
    pub(crate) fence: FenceToken,
}

impl RowTable {
    pub(crate) fn with_capacity(lut_cap: usize) -> Self {
        let cap = lut_cap.max(16).next_power_of_two();
        Self {
            lut: Lut::with_capacity(cap),
            slots: Vec::with_capacity(cap / 2),
            free_head: NONE_IDX,
            pk_arena: Vec::new(),
            baseline_cap: cap,
        }
    }

    #[inline(always)]
    pub(crate) fn live(&self) -> u32 {
        self.lut.live()
    }

    #[inline(always)]
    pub(crate) fn slots(&self) -> &[RowSlot] {
        &self.slots
    }

    #[inline(always)]
    pub(crate) fn get(&self, idx: u32) -> &RowSlot {
        &self.slots[idx as usize]
    }

    #[inline(always)]
    pub(crate) fn get_mut(&mut self, idx: u32) -> &mut RowSlot {
        &mut self.slots[idx as usize]
    }

    #[inline(always)]
    pub(crate) fn pk_of(&self, slot: &RowSlot) -> RowPk {
        let len = slot.pk_len as usize;
        if len <= 16 {
            RowPk::from_inline_u128(slot.pk_inline, len as u8)
        } else {
            self.pk_of_long_cold(slot)
        }
    }

    #[cold]
    #[inline(never)]
    fn pk_of_long_cold(&self, slot: &RowSlot) -> RowPk {
        let len = slot.pk_len as usize;
        let off = slot.arena_offset();
        RowPk::from_slice(&self.pk_arena[off..off + len])
    }

    #[inline(always)]
    pub(crate) fn pk_matches_slice(&self, slot: &RowSlot, table_id: TableId, pk: &[u8]) -> bool {
        if slot.table_id != table_id.0 || (slot.pk_len as usize) != pk.len() {
            return false;
        }
        if pk.len() <= 16 {
            slot.pk_inline == pack_pk_u128(pk)
        } else {
            let off = slot.arena_offset();
            &self.pk_arena[off..off + pk.len()] == pk
        }
    }

    #[inline(always)]
    pub(crate) fn lookup_inline(&self, table_id: TableId, pk_len: u16, pk_u128: u128, h: u64) -> Option<u32> {
        if self.lut.live() == 0 {
            return None;
        }
        self.lut.find(h, |idx| {
            let s = &self.slots[idx as usize];
            s.table_id == table_id.0 && s.pk_len == pk_len && s.pk_inline == pk_u128
        })
    }

    #[inline(always)]
    pub(crate) fn insert_fresh_inline(&mut self, ins: InlineRowInsert) -> u32 {
        if self.lut.needs_rehash() {
            self.rehash_cold();
        }
        let idx = self.alloc_slot_granted(
            ins.table_id.0,
            ins.pk_len,
            ins.pk_u128,
            ins.owner_idx,
            ins.mode,
            ins.fence,
        );
        self.lut.insert_unique(ins.hash, idx);
        idx
    }

    #[inline]
    pub(crate) fn lookup(&self, table_id: TableId, pk: &[u8]) -> Option<u32> {
        if self.lut.live() == 0 {
            return None;
        }
        if pk.len() <= 16 {
            let pk_len = pk.len() as u16;
            let pk_u128 = pack_pk_u128(pk);
            let h = mix_row_inline(table_id.0, pk_len, pk_u128);
            self.lookup_inline(table_id, pk_len, pk_u128, h)
        } else {
            self.lookup_long_cold(table_id, pk)
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn lookup_long_cold(&self, table_id: TableId, pk: &[u8]) -> Option<u32> {
        let h = mix_row_bytes(table_id.0, pk);
        let pk_len = pk.len() as u16;
        self.lut.find(h, |idx| {
            let s = &self.slots[idx as usize];
            if s.table_id != table_id.0 || s.pk_len != pk_len {
                return false;
            }
            let off = s.arena_offset();
            &self.pk_arena[off..off + pk.len()] == pk
        })
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn insert_fresh_long_cold(
        &mut self,
        table_id: TableId,
        pk: &[u8],
        owner_idx: u32,
        mode: RowLockMode,
        fence: FenceToken,
    ) -> u32 {
        debug_assert!(pk.len() <= u16::MAX as usize);
        let h = mix_row_bytes(table_id.0, pk);
        let pk_len = pk.len() as u16;
        if self.lut.needs_rehash() {
            self.rehash_cold();
        }
        let off = self.pk_arena.len() as u32;
        self.pk_arena.extend_from_slice(pk);
        let packed = (off as u128) | ((h as u128) << 64);
        let idx = self.alloc_slot_granted(table_id.0, pk_len, packed, owner_idx, mode, fence);
        self.lut.insert_unique(h, idx);
        idx
    }

    #[inline(always)]
    fn alloc_slot_granted(
        &mut self,
        table_id: u32,
        pk_len: u16,
        pk_inline: u128,
        owner_idx: u32,
        mode: RowLockMode,
        fence: FenceToken,
    ) -> u32 {
        let idx = if self.free_head != NONE_IDX {
            let i = self.free_head;
            self.free_head = self.slots[i as usize].next_free;
            i
        } else {
            let i = self.slots.len() as u32;
            self.slots.push(RowSlot::EMPTY);
            i
        };
        self.slots[idx as usize] = RowSlot {
            pk_inline,
            first_fence: fence.0,
            table_id,
            first_owner: owner_idx,
            first_count: 1,
            extra_holders: NONE_IDX,
            waiter_head: NONE_IDX,
            waiter_tail: NONE_IDX,
            next_free: NONE_IDX,
            pk_len,
            first_mode: mode as u8,
            flags: SLOT_OCCUPIED,
            _pad: [0; 8],
        };
        idx
    }

    #[inline]
    pub(crate) fn remove_if_empty(&mut self, slot_idx: u32) -> bool {
        let slot = &self.slots[slot_idx as usize];
        if !slot.is_occupied() || !slot.is_empty_lock() {
            return false;
        }
        let h = slot.hash64();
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
                    emit(s.hash64(), i as u32);
                }
            }
        });
    }

    #[cold]
    #[inline(never)]
    fn reset_when_empty_cold(&mut self) {
        self.pk_arena.clear();
        if self.pk_arena.capacity() > 4096 {
            self.pk_arena.shrink_to(0);
        }
        if self.lut.cap() > self.baseline_cap.saturating_mul(4) {
            self.lut.reset_to_baseline();
            self.slots.clear();
            self.slots.shrink_to(self.baseline_cap / 2);
            self.free_head = NONE_IDX;
        }
    }
}
