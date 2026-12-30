use hashbrown::HashMap;
use zenon_core::TabletId;

use crate::mode::TopologyMode;

use super::state::{ActivityState, TabletRaftGroup};

pub(super) struct TabletSlab {
    slots: Vec<Option<TabletRaftGroup>>,
    index: HashMap<TabletId, u32>,
    free_slots: Vec<u32>,
    active_bits: Vec<u64>,
}

impl TabletSlab {
    pub(super) fn new() -> Self {
        Self {
            slots: Vec::with_capacity(16),
            index: HashMap::with_capacity(16),
            free_slots: Vec::new(),
            active_bits: Vec::with_capacity(1),
        }
    }

    #[inline(always)]
    pub(super) fn contains_key(&self, id: &TabletId) -> bool {
        self.index.contains_key(id)
    }

    #[inline(always)]
    pub(super) fn len(&self) -> usize {
        self.index.len()
    }

    #[inline(always)]
    pub(super) fn active_words(&self) -> &[u64] {
        &self.active_bits
    }

    #[inline(always)]
    pub(super) fn active_count(&self) -> usize {
        let mut total = 0usize;
        for &w in &self.active_bits {
            total += w.count_ones() as usize;
        }
        total
    }

    #[inline(always)]
    fn set_active_bit(&mut self, slot: usize) {
        let word = slot >> 6;
        if word < self.active_bits.len() {
            self.active_bits[word] |= 1u64 << (slot & 63);
        }
    }

    #[inline(always)]
    pub(super) fn clear_active_bit(&mut self, slot: usize) {
        let word = slot >> 6;
        if word < self.active_bits.len() {
            self.active_bits[word] &= !(1u64 << (slot & 63));
        }
    }

    #[inline]
    pub(super) fn mark_active(&mut self, id: TabletId) {
        if let Some(&slot) = self.index.get(&id) {
            let slot_idx = slot as usize;
            if self
                .slots
                .get(slot_idx)
                .and_then(Option::as_ref)
                .is_some_and(|g| g.mode != TopologyMode::Standalone)
            {
                self.set_active_bit(slot_idx);
            }
        }
    }

    #[inline]
    pub(super) fn mark_quiescent(&mut self, id: TabletId) {
        if let Some(&slot) = self.index.get(&id) {
            self.clear_active_bit(slot as usize);
        }
    }

    pub(super) fn insert(&mut self, id: TabletId, group: TabletRaftGroup) -> u32 {
        let is_active =
            group.mode != TopologyMode::Standalone && group.activity == ActivityState::Active;
        if let Some(&slot) = self.index.get(&id) {
            self.slots[slot as usize] = Some(group);
            if is_active {
                self.set_active_bit(slot as usize);
            } else {
                self.clear_active_bit(slot as usize);
            }
            return slot;
        }
        let slot = if let Some(s) = self.free_slots.pop() {
            self.slots[s as usize] = Some(group);
            s
        } else {
            let s = self.slots.len() as u32;
            self.slots.push(Some(group));
            let needed_words = self.slots.len().div_ceil(64);
            if self.active_bits.len() < needed_words {
                self.active_bits.resize(needed_words, 0);
            }
            s
        };
        self.index.insert(id, slot);
        if is_active {
            self.set_active_bit(slot as usize);
        } else {
            self.clear_active_bit(slot as usize);
        }
        slot
    }

    pub(super) fn remove(&mut self, id: &TabletId) -> Option<TabletRaftGroup> {
        let slot = self.index.remove(id)?;
        self.clear_active_bit(slot as usize);
        self.free_slots.push(slot);
        self.slots[slot as usize].take()
    }

    #[inline(always)]
    pub(super) fn get(&self, id: &TabletId) -> Option<&TabletRaftGroup> {
        let &slot = self.index.get(id)?;
        self.slots.get(slot as usize)?.as_ref()
    }

    #[inline(always)]
    pub(super) fn get_mut(&mut self, id: &TabletId) -> Option<&mut TabletRaftGroup> {
        let &slot = self.index.get(id)?;
        self.slots.get_mut(slot as usize)?.as_mut()
    }

    #[inline(always)]
    pub(super) fn get_mut_wake(
        &mut self,
        id: &TabletId,
        now_ns: u64,
    ) -> Option<&mut TabletRaftGroup> {
        let &slot = self.index.get(id)?;
        let slot_idx = slot as usize;
        let g = self.slots.get_mut(slot_idx)?.as_mut()?;
        g.wake(now_ns);
        if g.mode != TopologyMode::Standalone {
            self.active_bits[slot_idx >> 6] |= 1u64 << (slot_idx & 63);
        }
        Some(g)
    }

    #[inline(always)]
    pub(super) fn get_slot_mut(&mut self, slot: usize) -> Option<&mut TabletRaftGroup> {
        self.slots.get_mut(slot)?.as_mut()
    }

    #[inline]
    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut TabletRaftGroup> {
        self.slots.iter_mut().filter_map(Option::as_mut)
    }
}
