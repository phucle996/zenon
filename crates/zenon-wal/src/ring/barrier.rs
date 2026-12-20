use zenon_core::{Result, ZenonError};

use super::{
    MAX_RING_SEGMENTS, RING_FIXED_SLOTS, TX_FLAG_ABORTED, TX_FLAG_DURABLE, TxDurabilityBits,
};

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PendingTxHandle {
    pub tx_id: u64,
    pub hlc_ts: u64,
    pub batch_seq: u64,
    pub flags: TxDurabilityBits,
}

impl PendingTxHandle {
    #[inline(always)]
    pub const fn is_durable(self) -> bool {
        (self.flags & TX_FLAG_DURABLE) != 0
    }

    #[inline(always)]
    pub const fn is_aborted(self) -> bool {
        (self.flags & TX_FLAG_ABORTED) != 0
    }

    #[inline(always)]
    pub fn mark_durable(&mut self) {
        self.flags |= TX_FLAG_DURABLE;
    }

    #[inline(always)]
    pub fn mark_aborted(&mut self) {
        self.flags |= TX_FLAG_ABORTED;
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RingWalSlotState {
    pub slot_idx: usize,
    pub segment_gen: u64,
    pub write_sector_seq: u32,
    pub max_lsn: u64,
    pub free: bool,
}

pub struct RingSlotPool {
    num_slots: usize,
    slot_free_mask: u64,
    active_slot: usize,
    active_gen: u64,
    states: [RingWalSlotState; MAX_RING_SEGMENTS],
}

impl RingSlotPool {
    pub fn new(num_slots: usize) -> Result<Self> {
        Self::with_initial_gen(num_slots, 0, 1)
    }

    pub fn with_initial_gen(
        num_slots: usize,
        initial_slot: usize,
        initial_gen: u64,
    ) -> Result<Self> {
        if num_slots == 0 || num_slots > MAX_RING_SEGMENTS {
            return Err(ZenonError::InvalidArg("num_slots must be in 1..=64".into()));
        }
        if initial_slot >= num_slots || initial_gen == 0 {
            return Err(ZenonError::InvalidArg(
                "invalid initial_slot or initial_gen".into(),
            ));
        }
        let all_mask = if num_slots == 64 {
            u64::MAX
        } else {
            (1u64 << num_slots) - 1
        };
        let mut states = [RingWalSlotState::default(); MAX_RING_SEGMENTS];
        for (i, st) in states.iter_mut().enumerate().take(num_slots) {
            st.slot_idx = i;
            st.free = i != initial_slot;
        }
        states[initial_slot].segment_gen = initial_gen;
        states[initial_slot].free = false;
        Ok(Self {
            num_slots,
            slot_free_mask: all_mask & !(1u64 << initial_slot),
            active_slot: initial_slot,
            active_gen: initial_gen,
            states,
        })
    }

    #[inline(always)]
    pub fn num_slots(&self) -> usize {
        self.num_slots
    }

    #[inline(always)]
    pub fn free_mask(&self) -> u64 {
        self.slot_free_mask
    }

    #[inline(always)]
    pub fn active_slot(&self) -> usize {
        self.active_slot
    }

    #[inline(always)]
    pub fn active_gen(&self) -> u64 {
        self.active_gen
    }

    #[inline(always)]
    pub fn slot_state(&self, slot: usize) -> RingWalSlotState {
        self.states[slot]
    }

    #[inline(always)]
    pub fn occupied_slots(&self) -> usize {
        self.num_slots - (self.slot_free_mask.count_ones() as usize)
    }

    #[inline(always)]
    pub fn needs_tail_checkpoint(&self) -> bool {
        self.occupied_slots() * 4 >= self.num_slots * 3
    }

    #[inline(always)]
    pub fn acquire_next_slot(&mut self) -> Option<(usize, u64)> {
        if self.slot_free_mask == 0 {
            return None;
        }
        let slot = self.slot_free_mask.trailing_zeros() as usize;
        self.slot_free_mask &= !(1u64 << slot);
        self.active_gen += 1;
        self.active_slot = slot;
        self.states[slot] = RingWalSlotState {
            slot_idx: slot,
            segment_gen: self.active_gen,
            write_sector_seq: 0,
            max_lsn: 0,
            free: false,
        };
        Some((slot, self.active_gen))
    }

    #[inline(always)]
    pub fn mark_slot_free(&mut self, slot: usize) {
        if slot < self.num_slots && slot != self.active_slot {
            self.slot_free_mask |= 1u64 << slot;
            self.states[slot].free = true;
        }
    }

    #[inline(always)]
    pub fn record_active_progress(&mut self, next_sector_seq: u32, max_lsn: u64) {
        let st = &mut self.states[self.active_slot];
        st.write_sector_seq = next_sector_seq;
        if max_lsn > st.max_lsn {
            st.max_lsn = max_lsn;
        }
    }

    pub fn reclaim_checkpointed(&mut self, checkpoint_lsn: u64) -> usize {
        let mut reclaimed = 0usize;
        for s in 0..self.num_slots {
            if s == self.active_slot || self.states[s].free {
                continue;
            }
            if self.states[s].max_lsn > 0 && self.states[s].max_lsn <= checkpoint_lsn {
                self.slot_free_mask |= 1u64 << s;
                self.states[s].free = true;
                reclaimed += 1;
            }
        }
        reclaimed
    }

    pub fn set_existing_occupied(&mut self, slot: usize, segment_gen: u64) {
        if slot >= self.num_slots || slot == self.active_slot || segment_gen == 0 {
            return;
        }
        self.slot_free_mask &= !(1u64 << slot);
        self.states[slot].segment_gen = segment_gen;
        self.states[slot].free = false;
    }

    pub fn oldest_occupied_non_active(
        &self,
        in_flight: &[u16; MAX_RING_SEGMENTS],
    ) -> Option<usize> {
        let mut best: Option<(usize, u64)> = None;
        for (s, &inflight_cnt) in in_flight.iter().enumerate().take(self.num_slots) {
            if s == self.active_slot || self.states[s].free || inflight_cnt != 0 {
                continue;
            }
            let seg_gen = self.states[s].segment_gen;
            if best.is_none_or(|(_, g)| seg_gen < g) {
                best = Some((s, seg_gen));
            }
        }
        best.map(|(s, _)| s)
    }
}

#[derive(Default)]
struct InFlightBatch {
    batch_seq: u64,
    buf_slot: u8,
    seg_slot: u8,
    occupied: bool,
    completed: bool,
    tx_handles: Vec<PendingTxHandle>,
}

pub struct InOrderCommitBarrier {
    slots: [InFlightBatch; RING_FIXED_SLOTS],
    head: usize,
    tail: usize,
    in_flight: usize,
    max_qd: usize,
    next_batch_seq: u64,
    durable_batch_seq: u64,
}

impl InOrderCommitBarrier {
    pub fn new(max_qd: usize) -> Self {
        let clamped = max_qd.clamp(1, RING_FIXED_SLOTS);
        Self {
            slots: std::array::from_fn(|_| InFlightBatch {
                tx_handles: Vec::with_capacity(32),
                ..InFlightBatch::default()
            }),
            head: 0,
            tail: 0,
            in_flight: 0,
            max_qd: clamped,
            next_batch_seq: 1,
            durable_batch_seq: 0,
        }
    }

    #[inline(always)]
    pub fn can_submit(&self) -> bool {
        self.in_flight < self.max_qd
    }

    #[inline(always)]
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    #[inline(always)]
    pub fn durable_batch_seq(&self) -> u64 {
        self.durable_batch_seq
    }

    #[inline(always)]
    pub fn next_batch_seq(&self) -> u64 {
        self.next_batch_seq
    }

    pub fn register_in_flight(
        &mut self,
        buf_slot: u8,
        seg_slot: u8,
        txs: &[PendingTxHandle],
    ) -> Result<u64> {
        if !self.can_submit() {
            return Err(ZenonError::Full("in-order commit barrier full".into()));
        }
        let batch_seq = self.next_batch_seq;
        self.next_batch_seq += 1;

        let entry = &mut self.slots[self.tail];
        entry.batch_seq = batch_seq;
        entry.buf_slot = buf_slot;
        entry.seg_slot = seg_slot;
        entry.occupied = true;
        entry.completed = false;
        entry.tx_handles.clear();
        for &tx in txs {
            let mut h = tx;
            h.batch_seq = batch_seq;
            entry.tx_handles.push(h);
        }

        self.tail = (self.tail + 1) & (RING_FIXED_SLOTS - 1);
        self.in_flight += 1;
        Ok(batch_seq)
    }

    pub fn complete_out_of_order(
        &mut self,
        batch_seq: u64,
        out_durable: &mut Vec<PendingTxHandle>,
        out_freed: &mut Vec<(u8, u8)>,
    ) -> Result<usize> {
        let mut found = false;
        let mut idx = self.head;
        for _ in 0..self.in_flight {
            if self.slots[idx].occupied && self.slots[idx].batch_seq == batch_seq {
                self.slots[idx].completed = true;
                found = true;
                break;
            }
            idx = (idx + 1) & (RING_FIXED_SLOTS - 1);
        }
        if !found {
            return Err(ZenonError::InvalidArg(format!(
                "unknown in-flight batch_seq {batch_seq}"
            )));
        }

        let mut committed = 0usize;
        while self.in_flight > 0 && self.slots[self.head].completed {
            let entry = &mut self.slots[self.head];
            self.durable_batch_seq = entry.batch_seq;
            for mut h in entry.tx_handles.drain(..) {
                h.flags |= TX_FLAG_DURABLE;
                out_durable.push(h);
            }
            out_freed.push((entry.buf_slot, entry.seg_slot));
            entry.occupied = false;
            entry.completed = false;
            self.head = (self.head + 1) & (RING_FIXED_SLOTS - 1);
            self.in_flight -= 1;
            committed += 1;
        }
        Ok(committed)
    }
}
