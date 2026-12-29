use zenon_core::{SubTaskDesc, TASK_FLAG_HIGH_PRIORITY};

pub const SLOT_NONE: u32 = u32::MAX;
pub const DEFAULT_FUEL_QUANTUM: u32 = 64;
pub const DEFAULT_ANTI_STARVE_HIGH_STREAK: u32 = 16;

pub const SLOT_STATE_FREE: u8 = 0;
pub const SLOT_STATE_READY: u8 = 1;
pub const SLOT_STATE_RUNNING: u8 = 2;
pub const SLOT_STATE_YIELDED: u8 = 3;
pub const SLOT_STATE_DONE: u8 = 4;

#[inline(always)]
fn prefetch_meta_l1<T>(ptr: *const T) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `_mm_prefetch` is a non-faulting architectural hint on x86_64.
    unsafe {
        core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T0 }>(ptr.cast::<i8>());
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = ptr;
    }
}

#[inline(always)]
fn prefetch_workset_l3(ptr: *const u8) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `_mm_prefetch` is a non-faulting architectural hint on x86_64 targeting L3/LLC.
    unsafe {
        core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T2 }>(ptr.cast::<i8>());
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = ptr;
    }
}

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuelTaskSlot {
    pub task_id: u64,
    pub cursor: u64,
    pub target_len: u64,
    pub work_ptr: usize,
    pub plan_slot: u32,
    pub sub_idx: u32,
    pub fuel_remaining: u32,
    pub fuel_spent: u32,
    pub next_in_ring: u32,
    pub kind: u8,
    pub flags: u8,
    pub state: u8,
    _pad: [u8; 9],
}

const _: () = assert!(std::mem::size_of::<FuelTaskSlot>() == 64);
const _: () = assert!(std::mem::align_of::<FuelTaskSlot>() == 64);

impl FuelTaskSlot {
    const FREE: Self = Self {
        task_id: 0,
        cursor: 0,
        target_len: 0,
        work_ptr: 0,
        plan_slot: 0,
        sub_idx: 0,
        fuel_remaining: 0,
        fuel_spent: 0,
        next_in_ring: SLOT_NONE,
        kind: 0,
        flags: 0,
        state: SLOT_STATE_FREE,
        _pad: [0; 9],
    };

    #[inline(always)]
    pub const fn priority_bit(&self) -> usize {
        (self.flags & TASK_FLAG_HIGH_PRIORITY) as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuelStepOutcome {
    Completed {
        fuel_used: u32,
    },
    Yielded {
        new_cursor: u64,
        fuel_used: u32,
        next_work_ptr: usize,
    },
}

#[repr(C)]
pub struct FuelScheduler {
    slots: Vec<FuelTaskSlot>,
    ring_head: [u32; 2],
    ring_tail: [u32; 2],
    ring_len: [u32; 2],
    free_head: u32,
    quantum_fuel: u32,
    anti_starve_limit: u32,
    high_streak: u32,
}

const _: () = assert!(std::mem::size_of::<FuelScheduler>() == 64);

impl FuelScheduler {
    pub fn with_capacity(cap: usize, quantum_fuel: u32) -> Self {
        let cap = cap.max(8);
        Self {
            slots: Vec::with_capacity(cap),
            free_head: SLOT_NONE,
            ring_head: [SLOT_NONE, SLOT_NONE],
            ring_tail: [SLOT_NONE, SLOT_NONE],
            ring_len: [0, 0],
            quantum_fuel: quantum_fuel.max(1),
            anti_starve_limit: DEFAULT_ANTI_STARVE_HIGH_STREAK,
            high_streak: 0,
        }
    }

    #[inline(always)]
    pub fn set_anti_starve_limit(&mut self, limit: u32) {
        self.anti_starve_limit = limit.max(1);
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        (self.ring_len[0] + self.ring_len[1]) as usize
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.ring_len[0] == 0 && self.ring_len[1] == 0
    }

    #[inline(always)]
    pub fn len_high(&self) -> usize {
        self.ring_len[1] as usize
    }

    #[inline(always)]
    pub fn len_low(&self) -> usize {
        self.ring_len[0] as usize
    }

    #[inline]
    pub fn enqueue(&mut self, plan_slot: u32, sub_idx: u32, desc: &SubTaskDesc) -> u32 {
        let idx = if let Some(slot) = self.slots.get(self.free_head as usize) {
            let i = self.free_head;
            self.free_head = slot.next_in_ring;
            i
        } else {
            let i = self.slots.len() as u32;
            self.slots.push(FuelTaskSlot::FREE);
            i
        };
        let slot = FuelTaskSlot {
            task_id: desc.task_id,
            cursor: 0,
            target_len: desc.payload_len as u64,
            work_ptr: 0,
            plan_slot,
            sub_idx,
            fuel_remaining: desc.fuel_cost.min(self.quantum_fuel).max(1),
            fuel_spent: 0,
            next_in_ring: SLOT_NONE,
            kind: desc.kind,
            flags: desc.flags,
            state: SLOT_STATE_READY,
            _pad: [0; 9],
        };
        if let Some(dst) = self.slots.get_mut(idx as usize) {
            *dst = slot;
            self.push_ring(idx, desc.priority_bit());
        }
        idx
    }

    #[inline(always)]
    fn push_ring(&mut self, idx: u32, prio: usize) {
        if let Some(cur) = self.slots.get_mut(idx as usize) {
            cur.next_in_ring = SLOT_NONE;
        } else {
            return;
        }
        let tail = self.ring_tail[prio];
        if let Some(tail_slot) = self.slots.get_mut(tail as usize) {
            tail_slot.next_in_ring = idx;
        } else {
            self.ring_head[prio] = idx;
        }
        self.ring_tail[prio] = idx;
        self.ring_len[prio] += 1;
    }

    #[inline(always)]
    fn pop_ring(&mut self, prio: usize) -> Option<u32> {
        let head = self.ring_head[prio];
        let head_slot = self.slots.get_mut(head as usize)?;
        let next = head_slot.next_in_ring;
        head_slot.next_in_ring = SLOT_NONE;
        self.ring_head[prio] = next;
        if next == SLOT_NONE {
            self.ring_tail[prio] = SLOT_NONE;
        }
        self.ring_len[prio] -= 1;
        Some(head)
    }

    #[inline(always)]
    fn pick_prio(&self) -> Option<usize> {
        if self.ring_len[1] > 0 {
            if self.high_streak >= self.anti_starve_limit && self.ring_len[0] > 0 {
                return Some(0);
            }
            return Some(1);
        }
        if self.ring_len[0] > 0 {
            return Some(0);
        }
        None
    }

    #[inline(always)]
    fn peek_next_ready(&self) -> Option<u32> {
        let prio = self.pick_prio()?;
        let head = self.ring_head[prio];
        if head == SLOT_NONE { None } else { Some(head) }
    }

    #[inline]
    pub fn step_next<F>(&mut self, descs: Option<&[SubTaskDesc]>, mut runner: F) -> bool
    where
        F: FnMut(&FuelTaskSlot, u32) -> FuelStepOutcome,
    {
        let Some(prio) = self.pick_prio() else {
            return false;
        };
        let Some(cur_idx) = self.pop_ring(prio) else {
            return false;
        };
        if prio == 1 {
            self.high_streak = self.high_streak.saturating_add(1);
        } else {
            self.high_streak = 0;
        }

        if let Some(next_idx) = self.peek_next_ready()
            && let Some(next_slot) = self.slots.get(next_idx as usize)
        {
            prefetch_meta_l1(next_slot as *const FuelTaskSlot);
            if let Some(slice) = descs
                && let Some(desc) = slice.get(next_slot.sub_idx as usize)
            {
                prefetch_meta_l1(desc as *const SubTaskDesc);
            }
            if next_slot.work_ptr != 0 {
                prefetch_workset_l3(next_slot.work_ptr as *const u8);
            }
        }

        let quantum = self.quantum_fuel;
        let slot_copy = {
            let Some(s) = self.slots.get_mut(cur_idx as usize) else {
                return false;
            };
            s.state = SLOT_STATE_RUNNING;
            s.fuel_remaining = quantum;
            *s
        };

        match runner(&slot_copy, quantum) {
            FuelStepOutcome::Completed { fuel_used } => {
                if let Some(s) = self.slots.get_mut(cur_idx as usize) {
                    s.fuel_spent = s.fuel_spent.saturating_add(fuel_used);
                    s.state = SLOT_STATE_FREE;
                    s.work_ptr = 0;
                    s.next_in_ring = self.free_head;
                    self.free_head = cur_idx;
                }
            }
            FuelStepOutcome::Yielded {
                new_cursor,
                fuel_used,
                next_work_ptr,
            } => {
                let p = if let Some(s) = self.slots.get_mut(cur_idx as usize) {
                    s.cursor = new_cursor;
                    s.work_ptr = next_work_ptr;
                    s.fuel_spent = s.fuel_spent.saturating_add(fuel_used);
                    s.state = SLOT_STATE_YIELDED;
                    Some(s.priority_bit())
                } else {
                    None
                };
                if let Some(prio_bit) = p {
                    self.push_ring(cur_idx, prio_bit);
                }
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use zenon_core::{SubTaskKind, TARGET_CORE_ANY, TASK_FLAG_HIGH_PRIORITY};

    use super::*;

    fn make_desc(sub_id: u32, high: bool, len: u32) -> SubTaskDesc {
        SubTaskDesc {
            task_id: 1,
            offset: 0,
            arg0: 0,
            arg1: 0,
            sub_id,
            ns_id: 1,
            fuel_cost: 4,
            payload_len: len,
            source_idx: 0,
            part_index: sub_id,
            part_count: 1,
            kind: SubTaskKind::BackupChunk as u8,
            flags: if high { TASK_FLAG_HIGH_PRIORITY } else { 0 },
            target_core: TARGET_CORE_ANY,
        }
    }

    /// Verifies 1-bit priority routing (High before Low), cooperative fuel yielding,
    /// round-robin cursor resumption, and anti-starvation fairness for Low tasks.
    #[test]
    fn fuel_priority_yield_and_antistarve() {
        let mut sched = FuelScheduler::with_capacity(16, 4);
        sched.set_anti_starve_limit(2);

        let descs = [
            make_desc(0, false, 8),
            make_desc(1, true, 4),
            make_desc(2, true, 4),
            make_desc(3, true, 4),
        ];
        for (i, d) in descs.iter().enumerate() {
            sched.enqueue(0, i as u32, d);
        }
        assert_eq!(sched.len_high(), 3);
        assert_eq!(sched.len_low(), 1);

        let mut order = Vec::new();
        while sched.step_next(Some(&descs), |slot, fuel| {
            order.push((slot.sub_idx, slot.cursor));
            let next_cur = slot.cursor + (fuel as u64);
            if next_cur >= slot.target_len {
                FuelStepOutcome::Completed { fuel_used: fuel }
            } else {
                FuelStepOutcome::Yielded {
                    new_cursor: next_cur,
                    fuel_used: fuel,
                    next_work_ptr: 0,
                }
            }
        }) {}

        assert_eq!(order, vec![(1, 0), (2, 0), (0, 0), (3, 0), (0, 4)]);
        assert!(sched.is_empty());
    }
}
