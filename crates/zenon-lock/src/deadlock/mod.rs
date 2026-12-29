use crate::slab::owner::OwnerTable;
use crate::slab::NONE_IDX;

#[repr(C)]
#[derive(Clone, Copy)]
struct WaitEdgeNode {
    blocker: u32,
    next: u32,
}

const _: () = assert!(std::mem::size_of::<WaitEdgeNode>() == 8);

pub(crate) struct DeadlockDetector {
    edges: Vec<WaitEdgeNode>,
    free_head: u32,
    dfs_stack: Vec<u32>,
    visited_epoch: Vec<u32>,
    epoch: u32,
}

impl DeadlockDetector {
    pub(crate) fn new() -> Self {
        Self {
            edges: Vec::new(),
            free_head: NONE_IDX,
            dfs_stack: Vec::new(),
            visited_epoch: Vec::new(),
            epoch: 0,
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn would_deadlock(
        &mut self,
        owners: &OwnerTable,
        waiter_idx: u32,
        blockers: &[u32],
    ) -> bool {
        let owner_len = owners.len();
        if self.visited_epoch.len() < owner_len {
            self.visited_epoch.resize(owner_len, 0);
        }
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.visited_epoch.fill(0);
            self.epoch = 1;
        }
        let ep = self.epoch;
        self.dfs_stack.clear();
        self.dfs_stack.extend_from_slice(blockers);

        while let Some(cur) = self.dfs_stack.pop() {
            if cur == waiter_idx {
                return true;
            }
            let idx = cur as usize;
            if idx >= self.visited_epoch.len() {
                continue;
            }
            if self.visited_epoch[idx] == ep {
                continue;
            }
            self.visited_epoch[idx] = ep;

            let mut edge = owners.get(cur).wait_edge_head;
            while edge != NONE_IDX {
                let node = self.edges[edge as usize];
                if node.blocker == waiter_idx {
                    return true;
                }
                let b_idx = node.blocker as usize;
                if b_idx < self.visited_epoch.len() && self.visited_epoch[b_idx] != ep {
                    self.dfs_stack.push(node.blocker);
                }
                edge = node.next;
            }
        }
        false
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn set_wait_for(&mut self, owners: &mut OwnerTable, waiter_idx: u32, blockers: &[u32]) {
        self.clear_wait_for(owners, waiter_idx);
        let mut head = NONE_IDX;
        for &b in blockers {
            let idx = if self.free_head != NONE_IDX {
                let i = self.free_head;
                self.free_head = self.edges[i as usize].next;
                self.edges[i as usize] = WaitEdgeNode {
                    blocker: b,
                    next: head,
                };
                i
            } else {
                let i = self.edges.len() as u32;
                self.edges.push(WaitEdgeNode {
                    blocker: b,
                    next: head,
                });
                i
            };
            head = idx;
        }
        owners.get_mut(waiter_idx).wait_edge_head = head;
    }

    #[inline]
    pub(crate) fn clear_wait_for(&mut self, owners: &mut OwnerTable, owner_idx: u32) {
        let mut cur = owners.get(owner_idx).wait_edge_head;
        if cur == NONE_IDX {
            return;
        }
        owners.get_mut(owner_idx).wait_edge_head = NONE_IDX;
        while cur != NONE_IDX {
            let next = self.edges[cur as usize].next;
            self.edges[cur as usize].next = self.free_head;
            self.free_head = cur;
            cur = next;
        }
    }
}
