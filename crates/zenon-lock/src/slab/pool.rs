use zenon_core::RowLockMode;

use super::NONE_IDX;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct HolderNode {
    pub(crate) fence_token: u64,
    pub(crate) lease_ms: u64,
    pub(crate) owner_idx: u32,
    pub(crate) count: u32,
    pub(crate) next_in_slot: u32,
    pub(crate) mode: u8,
    pub(crate) occupied: u8,
    pub(crate) _pad: [u8; 2],
}

const _: () = assert!(std::mem::size_of::<HolderNode>() == 32);
const _: () = assert!(std::mem::align_of::<HolderNode>() == 8);

impl HolderNode {
    #[inline(always)]
    pub(crate) const fn mode_enum(self) -> RowLockMode {
        if self.mode == RowLockMode::Exclusive as u8 {
            RowLockMode::Exclusive
        } else {
            RowLockMode::Shared
        }
    }
}

pub(crate) struct HolderPool {
    nodes: Vec<HolderNode>,
    free_head: u32,
    live: u32,
}

impl HolderPool {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            nodes: Vec::with_capacity(cap),
            free_head: NONE_IDX,
            live: 0,
        }
    }

    #[inline(always)]
    pub(crate) fn get(&self, idx: u32) -> &HolderNode {
        &self.nodes[idx as usize]
    }

    #[inline(always)]
    pub(crate) fn get_mut(&mut self, idx: u32) -> &mut HolderNode {
        &mut self.nodes[idx as usize]
    }

    #[inline]
    pub(crate) fn alloc(&mut self, node: HolderNode) -> u32 {
        self.live += 1;
        if self.free_head != NONE_IDX {
            let idx = self.free_head;
            self.free_head = self.nodes[idx as usize].next_in_slot;
            self.nodes[idx as usize] = node;
            return idx;
        }
        let idx = self.nodes.len() as u32;
        self.nodes.push(node);
        idx
    }

    #[inline]
    pub(crate) fn free(&mut self, idx: u32) {
        let slot = &mut self.nodes[idx as usize];
        slot.occupied = 0;
        slot.next_in_slot = self.free_head;
        self.free_head = idx;
        self.live -= 1;
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn reset_if_empty(&mut self, baseline: usize) {
        if self.live == 0 {
            self.nodes.clear();
            if self.nodes.capacity() > baseline.saturating_mul(4) {
                self.nodes.shrink_to(baseline);
            }
            self.free_head = NONE_IDX;
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct WaiterNode {
    pub(crate) deadline_ns: u64,
    pub(crate) lease_ms: u64,
    pub(crate) owner_idx: u32,
    pub(crate) target_slot: u32,
    pub(crate) prev: u32,
    pub(crate) next: u32,
    pub(crate) epoch: u32,
    pub(crate) mode: u8,
    pub(crate) is_row: u8,
    pub(crate) auto_grant: u8,
    pub(crate) occupied: u8,
}

const _: () = assert!(std::mem::size_of::<WaiterNode>() == 40);
const _: () = assert!(std::mem::align_of::<WaiterNode>() == 8);

impl WaiterNode {
    #[inline(always)]
    pub(crate) const fn mode_enum(self) -> RowLockMode {
        if self.mode == RowLockMode::Exclusive as u8 {
            RowLockMode::Exclusive
        } else {
            RowLockMode::Shared
        }
    }
}

pub(crate) struct WaiterPool {
    nodes: Vec<WaiterNode>,
    free_head: u32,
    live: u32,
}

impl WaiterPool {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            nodes: Vec::with_capacity(cap),
            free_head: NONE_IDX,
            live: 0,
        }
    }

    #[inline(always)]
    pub(crate) fn live(&self) -> u32 {
        self.live
    }

    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        self.nodes.len()
    }

    #[inline(always)]
    pub(crate) fn get(&self, idx: u32) -> &WaiterNode {
        &self.nodes[idx as usize]
    }

    #[inline(always)]
    pub(crate) fn get_checked(&self, idx: u32) -> Option<&WaiterNode> {
        self.nodes.get(idx as usize).filter(|n| n.occupied != 0)
    }

    #[inline]
    pub(crate) fn push_back(
        &mut self,
        head: &mut u32,
        tail: &mut u32,
        mut node: WaiterNode,
    ) -> u32 {
        node.prev = *tail;
        node.next = NONE_IDX;
        node.occupied = 1;
        let idx = self.alloc_raw(node);
        if *tail != NONE_IDX {
            self.nodes[*tail as usize].next = idx;
        } else {
            *head = idx;
        }
        *tail = idx;
        idx
    }

    #[inline]
    pub(crate) fn unlink(&mut self, head: &mut u32, tail: &mut u32, idx: u32) -> WaiterNode {
        let node = self.nodes[idx as usize];
        if node.prev != NONE_IDX {
            self.nodes[node.prev as usize].next = node.next;
        } else {
            *head = node.next;
        }
        if node.next != NONE_IDX {
            self.nodes[node.next as usize].prev = node.prev;
        } else {
            *tail = node.prev;
        }
        self.free_raw(idx);
        node
    }

    #[inline]
    pub(crate) fn pop_front(&mut self, head: &mut u32, tail: &mut u32) -> Option<(u32, WaiterNode)> {
        let idx = *head;
        if idx == NONE_IDX {
            return None;
        }
        let node = self.unlink(head, tail, idx);
        Some((idx, node))
    }

    #[inline]
    fn alloc_raw(&mut self, node: WaiterNode) -> u32 {
        self.live += 1;
        if self.free_head != NONE_IDX {
            let idx = self.free_head;
            self.free_head = self.nodes[idx as usize].next;
            self.nodes[idx as usize] = node;
            return idx;
        }
        let idx = self.nodes.len() as u32;
        self.nodes.push(node);
        idx
    }

    #[inline]
    fn free_raw(&mut self, idx: u32) {
        let slot = &mut self.nodes[idx as usize];
        slot.occupied = 0;
        slot.prev = NONE_IDX;
        slot.next = self.free_head;
        self.free_head = idx;
        self.live -= 1;
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn reset_if_empty(&mut self, baseline: usize) {
        if self.live == 0 {
            self.nodes.clear();
            if self.nodes.capacity() > baseline.saturating_mul(4) {
                self.nodes.shrink_to(baseline);
            }
            self.free_head = NONE_IDX;
        }
    }
}
