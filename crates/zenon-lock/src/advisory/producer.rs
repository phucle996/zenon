use zenon_core::ProducerId;

use crate::slab::lut::Lut;
use crate::slab::{NONE_IDX, mix_u64};

#[derive(Clone, Copy)]
struct ProducerSlot {
    producer_id: ProducerId,
    active_conns: u32,
    detached_deadline_ns: u64,
    grace_ms: u64,
    next_free: u32,
    occupied: u8,
}

impl ProducerSlot {
    const EMPTY: Self = Self {
        producer_id: ProducerId::UNASSIGNED,
        active_conns: 0,
        detached_deadline_ns: 0,
        grace_ms: 0,
        next_free: NONE_IDX,
        occupied: 0,
    };
}

pub(crate) enum DisconnectAction {
    None,
    RevokeNow,
}

pub(crate) struct ProducerTable {
    lut: Lut,
    slots: Vec<ProducerSlot>,
    free_head: u32,
    detached_count: u32,
}

impl ProducerTable {
    pub(crate) fn new() -> Self {
        Self {
            lut: Lut::with_capacity(16),
            slots: Vec::with_capacity(8),
            free_head: NONE_IDX,
            detached_count: 0,
        }
    }

    #[inline(always)]
    pub(crate) fn detached_count(&self) -> u32 {
        self.detached_count
    }

    #[inline]
    fn get_or_insert(&mut self, producer_id: ProducerId) -> u32 {
        let h = mix_u64(producer_id.hash_u64());
        if self.lut.live() > 0
            && let Some(idx) = self
                .lut
                .find(h, |idx| self.slots[idx as usize].producer_id == producer_id)
        {
            return idx;
        }
        if self.lut.needs_rehash() {
            let slots = &self.slots;
            self.lut.rehash(|emit| {
                for (i, s) in slots.iter().enumerate() {
                    if s.occupied != 0 {
                        emit(mix_u64(s.producer_id.hash_u64()), i as u32);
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
            self.slots.push(ProducerSlot::EMPTY);
            i
        };
        self.slots[idx as usize] = ProducerSlot {
            producer_id,
            active_conns: 0,
            detached_deadline_ns: 0,
            grace_ms: 0,
            next_free: NONE_IDX,
            occupied: 1,
        };
        self.lut.insert_unique(h, idx);
        idx
    }

    #[inline(never)]
    pub(crate) fn set_lease(&mut self, producer_id: ProducerId, lease_ms: u64) {
        let idx = self.get_or_insert(producer_id);
        self.slots[idx as usize].grace_ms = lease_ms;
    }

    pub(crate) fn on_connect(&mut self, producer_id: ProducerId, default_grace_ms: u64) {
        let idx = self.get_or_insert(producer_id);
        let p = &mut self.slots[idx as usize];
        p.active_conns = p.active_conns.saturating_add(1);
        if p.detached_deadline_ns != 0 {
            p.detached_deadline_ns = 0;
            self.detached_count = self.detached_count.saturating_sub(1);
        }
        if p.grace_ms == 0 {
            p.grace_ms = default_grace_ms;
        }
    }

    pub(crate) fn on_disconnect(
        &mut self,
        producer_id: ProducerId,
        now_ns: u64,
        has_locks_or_waits: bool,
    ) -> DisconnectAction {
        let h = mix_u64(producer_id.hash_u64());
        let Some(idx) = self
            .lut
            .find(h, |idx| self.slots[idx as usize].producer_id == producer_id)
        else {
            return DisconnectAction::None;
        };
        let p = &mut self.slots[idx as usize];
        p.active_conns = p.active_conns.saturating_sub(1);
        if p.active_conns > 0 {
            return DisconnectAction::None;
        }
        let grace_ms = p.grace_ms;
        if !has_locks_or_waits {
            self.remove_slot(idx, h);
            return DisconnectAction::None;
        }
        if grace_ms == 0 {
            self.remove_slot(idx, h);
            return DisconnectAction::RevokeNow;
        }
        let deadline = now_ns
            .saturating_add(grace_ms.saturating_mul(1_000_000))
            .max(1);
        if self.slots[idx as usize].detached_deadline_ns == 0 {
            self.detached_count += 1;
        }
        self.slots[idx as usize].detached_deadline_ns = deadline;
        DisconnectAction::None
    }

    pub(crate) fn drain_expired(&mut self, now_ns: u64, out: &mut Vec<ProducerId>) {
        if self.detached_count == 0 {
            return;
        }
        for i in 0..self.slots.len() {
            let s = self.slots[i];
            if s.occupied != 0
                && s.active_conns == 0
                && s.detached_deadline_ns != 0
                && now_ns >= s.detached_deadline_ns
            {
                let h = mix_u64(s.producer_id.hash_u64());
                self.remove_slot(i as u32, h);
                out.push(s.producer_id);
            }
        }
    }

    #[inline]
    fn remove_slot(&mut self, idx: u32, h: u64) {
        if self.slots[idx as usize].detached_deadline_ns != 0 {
            self.detached_count = self.detached_count.saturating_sub(1);
        }
        self.lut.remove_slot(h, idx);
        let s = &mut self.slots[idx as usize];
        s.occupied = 0;
        s.detached_deadline_ns = 0;
        s.next_free = self.free_head;
        self.free_head = idx;
    }
}
