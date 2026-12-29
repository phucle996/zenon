use zenon_core::{LockOwner, TxId};

use super::lut::Lut;
use super::{NONE_IDX, mix_u64};

#[inline(always)]
pub(crate) fn hash_owner(owner: LockOwner) -> u64 {
    match owner {
        LockOwner::Tx(tx) => mix_u64(tx.0 ^ 0x517C_C1B7_2722_0A95),
        LockOwner::Producer { ns_id, producer_id } => {
            mix_u64(producer_id.hash_u64() ^ ((ns_id.0 as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)))
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct OwnerLinkNode {
    pub(crate) region_idx: u32,
    pub(crate) slot_idx: u32,
    pub(crate) next: u32,
    pub(crate) is_row: u8,
    pub(crate) occupied: u8,
    pub(crate) _pad: [u8; 2],
}

const _: () = assert!(std::mem::size_of::<OwnerLinkNode>() == 16);
const _: () = assert!(std::mem::align_of::<OwnerLinkNode>() == 4);

#[derive(Clone, Copy)]
pub(crate) struct OwnerSlot {
    pub(crate) owner: LockOwner,
    pub(crate) hash: u64,
    pub(crate) lock_head: u32,
    pub(crate) lock_count: u32,
    pub(crate) wait_edge_head: u32,
    pub(crate) next_free: u32,
    pub(crate) occupied: u8,
}

impl OwnerSlot {
    const EMPTY: Self = Self {
        owner: LockOwner::Tx(TxId(0)),
        hash: 0,
        lock_head: NONE_IDX,
        lock_count: 0,
        wait_edge_head: NONE_IDX,
        next_free: NONE_IDX,
        occupied: 0,
    };
}

pub(crate) struct OwnerTable {
    lut: Lut,
    slots: Vec<OwnerSlot>,
    free_head: u32,
    links: Vec<OwnerLinkNode>,
    link_free_head: u32,
}

impl OwnerTable {
    pub(crate) fn new() -> Self {
        Self {
            lut: Lut::with_capacity(64),
            slots: Vec::with_capacity(64),
            free_head: NONE_IDX,
            links: Vec::with_capacity(256),
            link_free_head: NONE_IDX,
        }
    }

    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        self.slots.len()
    }

    #[inline(always)]
    pub(crate) fn get(&self, idx: u32) -> &OwnerSlot {
        &self.slots[idx as usize]
    }

    #[inline(always)]
    pub(crate) fn get_mut(&mut self, idx: u32) -> &mut OwnerSlot {
        &mut self.slots[idx as usize]
    }

    #[inline(always)]
    pub(crate) fn lookup(&self, owner: LockOwner) -> Option<u32> {
        if self.lut.live() == 0 {
            return None;
        }
        let h = hash_owner(owner);
        self.lut
            .find(h, |idx| self.slots[idx as usize].owner == owner)
    }

    #[inline(always)]
    pub(crate) fn owner_has_locks(&self, owner: LockOwner) -> bool {
        self.lookup(owner)
            .is_some_and(|idx| self.slots[idx as usize].lock_count > 0)
    }

    #[inline]
    pub(crate) fn get_or_insert(&mut self, owner: LockOwner) -> u32 {
        let h = hash_owner(owner);
        if let Some(idx) = self
            .lut
            .find(h, |idx| self.slots[idx as usize].owner == owner)
        {
            return idx;
        }
        self.insert_cold(owner, h)
    }

    #[cold]
    #[inline(never)]
    fn insert_cold(&mut self, owner: LockOwner, h: u64) -> u32 {
        if self.lut.needs_rehash() {
            let slots = &self.slots;
            self.lut.rehash(|emit| {
                for (i, s) in slots.iter().enumerate() {
                    if s.occupied != 0 {
                        emit(s.hash, i as u32);
                    }
                }
            });
        }
        let idx = if self.free_head != NONE_IDX {
            let i = self.free_head;
            self.free_head = self.slots[i as usize].next_free;
            i
        } else {
            let i = self.slots.len() as u32;
            self.slots.push(OwnerSlot::EMPTY);
            i
        };
        self.slots[idx as usize] = OwnerSlot {
            owner,
            hash: h,
            lock_head: NONE_IDX,
            lock_count: 0,
            wait_edge_head: NONE_IDX,
            next_free: NONE_IDX,
            occupied: 1,
        };
        self.lut.insert_unique(h, idx);
        idx
    }

    #[inline]
    pub(crate) fn add_lock(&mut self, owner_idx: u32, region_idx: u32, slot_idx: u32, is_row: bool) {
        let head = self.slots[owner_idx as usize].lock_head;
        let node = OwnerLinkNode {
            region_idx,
            slot_idx,
            next: head,
            is_row: u8::from(is_row),
            occupied: 1,
            _pad: [0; 2],
        };
        let link_idx = if self.link_free_head != NONE_IDX {
            let i = self.link_free_head;
            self.link_free_head = self.links[i as usize].next;
            self.links[i as usize] = node;
            i
        } else {
            let i = self.links.len() as u32;
            self.links.push(node);
            i
        };
        let slot = &mut self.slots[owner_idx as usize];
        slot.lock_head = link_idx;
        slot.lock_count += 1;
    }

    #[inline]
    pub(crate) fn remove_lock(
        &mut self,
        owner_idx: u32,
        region_idx: u32,
        slot_idx: u32,
        is_row: bool,
    ) {
        let target_row = u8::from(is_row);
        let mut prev = NONE_IDX;
        let mut cur = self.slots[owner_idx as usize].lock_head;
        while cur != NONE_IDX {
            let node = self.links[cur as usize];
            if node.region_idx == region_idx
                && node.slot_idx == slot_idx
                && node.is_row == target_row
            {
                if prev == NONE_IDX {
                    self.slots[owner_idx as usize].lock_head = node.next;
                } else {
                    self.links[prev as usize].next = node.next;
                }
                self.links[cur as usize].occupied = 0;
                self.links[cur as usize].next = self.link_free_head;
                self.link_free_head = cur;
                self.slots[owner_idx as usize].lock_count =
                    self.slots[owner_idx as usize].lock_count.saturating_sub(1);
                break;
            }
            prev = cur;
            cur = node.next;
        }
        self.reclaim_if_idle(owner_idx);
    }

    #[inline]
    pub(crate) fn take_lock_list(&mut self, owner_idx: u32) -> u32 {
        let slot = &mut self.slots[owner_idx as usize];
        let head = slot.lock_head;
        slot.lock_head = NONE_IDX;
        slot.lock_count = 0;
        head
    }

    #[inline(always)]
    pub(crate) fn pop_link(&mut self, link_idx: u32) -> OwnerLinkNode {
        let node = self.links[link_idx as usize];
        self.links[link_idx as usize].occupied = 0;
        self.links[link_idx as usize].next = self.link_free_head;
        self.link_free_head = link_idx;
        node
    }

    #[inline]
    pub(crate) fn reclaim_if_idle(&mut self, owner_idx: u32) {
        let slot = &self.slots[owner_idx as usize];
        if slot.occupied == 0 || slot.lock_count != 0 || slot.wait_edge_head != NONE_IDX {
            return;
        }
        let h = slot.hash;
        self.lut.remove_slot(h, owner_idx);
        let slot_mut = &mut self.slots[owner_idx as usize];
        slot_mut.occupied = 0;
        slot_mut.next_free = self.free_head;
        self.free_head = owner_idx;
    }
}
