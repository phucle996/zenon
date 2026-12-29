use crate::ir::WriteCteStep;

pub const DEFAULT_MICRO_CACHE_CAP: usize = 256;
const MICRO_CACHE_MAX_PROBES: usize = 8;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MicroPlanCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub entries: usize,
    pub capacity: usize,
}

#[derive(Clone)]
struct MicroCacheSlot {
    hash: u64,
    last_used: u64,
    shape_sig: Vec<u8>,
    template: Option<WriteCteStep>,
}

impl MicroCacheSlot {
    fn empty() -> Self {
        Self {
            hash: 0,
            last_used: 0,
            shape_sig: Vec::new(),
            template: None,
        }
    }
}

pub struct MicroPlanCache {
    slots: Vec<MicroCacheSlot>,
    mask: usize,
    schema_epoch: u64,
    clock: u64,
    entries: usize,
    hits: u64,
    misses: u64,
}

impl MicroPlanCache {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16).next_power_of_two();
        Self {
            slots: vec![MicroCacheSlot::empty(); cap],
            mask: cap - 1,
            schema_epoch: 0,
            clock: 0,
            entries: 0,
            hits: 0,
            misses: 0,
        }
    }

    pub fn invalidate(&mut self, new_epoch: u64) {
        if self.entries > 0 {
            for slot in &mut self.slots {
                slot.template = None;
                slot.shape_sig.clear();
            }
            self.entries = 0;
        }
        self.schema_epoch = new_epoch;
    }

    pub fn lookup(
        &mut self,
        hash: u64,
        shape_sig: &[u8],
        schema_epoch: u64,
    ) -> Option<WriteCteStep> {
        if self.schema_epoch != schema_epoch {
            self.invalidate(schema_epoch);
            self.misses += 1;
            return None;
        }
        let base = (hash as usize) & self.mask;
        for probe in 0..MICRO_CACHE_MAX_PROBES {
            let idx = (base + probe) & self.mask;
            let slot = &mut self.slots[idx];
            if slot.template.is_none() {
                break;
            }
            if slot.hash == hash && slot.shape_sig.as_slice() == shape_sig {
                self.clock += 1;
                slot.last_used = self.clock;
                self.hits += 1;
                return slot.template.clone();
            }
        }
        self.misses += 1;
        None
    }

    pub fn insert(&mut self, hash: u64, shape_sig: Vec<u8>, step: WriteCteStep, schema_epoch: u64) {
        if self.schema_epoch != schema_epoch {
            self.invalidate(schema_epoch);
        }
        let base = (hash as usize) & self.mask;
        let mut target_idx = base;
        let mut oldest_tick = u64::MAX;
        for probe in 0..MICRO_CACHE_MAX_PROBES {
            let idx = (base + probe) & self.mask;
            let slot = &self.slots[idx];
            if slot.template.is_none() {
                target_idx = idx;
                break;
            }
            if slot.hash == hash && slot.shape_sig == shape_sig {
                target_idx = idx;
                break;
            }
            if slot.last_used < oldest_tick {
                oldest_tick = slot.last_used;
                target_idx = idx;
            }
        }
        self.clock += 1;
        let slot = &mut self.slots[target_idx];
        if slot.template.is_none() {
            self.entries += 1;
        }
        slot.hash = hash;
        slot.last_used = self.clock;
        slot.shape_sig = shape_sig;
        slot.template = Some(step);
    }

    #[inline]
    pub fn stats(&self) -> MicroPlanCacheStats {
        MicroPlanCacheStats {
            hits: self.hits,
            misses: self.misses,
            entries: self.entries,
            capacity: self.slots.len(),
        }
    }

    #[inline]
    pub fn hits(&self) -> u64 {
        self.hits
    }

    #[inline]
    pub fn misses(&self) -> u64 {
        self.misses
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }
}
