const DEDUP_EMPTY_SLOT: u32 = u32::MAX;
const DEDUP_INIT_CAP: usize = 64;

const _: () = assert!(std::mem::size_of::<DedupSlot>() == 16);
const _: () = assert!(std::mem::align_of::<DedupSlot>() == 8);

#[repr(C)]
#[derive(Clone, Copy)]
struct DedupSlot {
    hash: u64,
    slot: u32,
    _pad: u32,
}

impl DedupSlot {
    const EMPTY: Self = Self {
        hash: 0,
        slot: DEDUP_EMPTY_SLOT,
        _pad: 0,
    };
}

#[inline(always)]
pub(crate) const fn dedup_bloom_mask(hash: u64) -> u64 {
    (1u64 << (hash & 63)) | (1u64 << ((hash >> 6) & 63))
}

pub(crate) struct SlabDedupTable {
    slots: Vec<DedupSlot>,
    bloom: u64,
    len: u32,
    mask: u32,
}

impl SlabDedupTable {
    pub(crate) const fn new() -> Self {
        Self {
            slots: Vec::new(),
            bloom: 0,
            len: 0,
            mask: 0,
        }
    }

    #[inline(always)]
    pub(crate) fn may_contain_bloom(&self, hash: u64) -> bool {
        if self.bloom == 0 {
            return false;
        }
        let m = dedup_bloom_mask(hash);
        (self.bloom & m) == m
    }

    #[inline(always)]
    pub(crate) fn resident_bytes(&self) -> u64 {
        (self.slots.capacity() * std::mem::size_of::<DedupSlot>()) as u64
    }

    pub(crate) fn clear_slots_keep_bloom(&mut self) {
        self.slots = Vec::new();
        self.len = 0;
        self.mask = 0;
    }

    pub(crate) fn insert(&mut self, hash: u64, slot: u32) {
        if self.slots.is_empty() || ((self.len as usize) + 1) * 2 > self.slots.len() {
            self.grow();
        }
        self.bloom |= dedup_bloom_mask(hash);
        self.insert_no_grow(hash, slot);
    }

    #[inline]
    pub(crate) fn probe_matches(&self, hash: u64, mut matches_slot: impl FnMut(u32) -> bool) -> bool {
        if self.len == 0 || !self.may_contain_bloom(hash) {
            return false;
        }
        let mask = self.mask as usize;
        let mut idx = (hash as usize) & mask;
        loop {
            let Some(entry) = self.slots.get(idx) else {
                return false;
            };
            if entry.slot == DEDUP_EMPTY_SLOT {
                return false;
            }
            if entry.hash == hash && matches_slot(entry.slot) {
                return true;
            }
            idx = (idx + 1) & mask;
        }
    }

    #[inline]
    fn insert_no_grow(&mut self, hash: u64, slot: u32) {
        let mask = self.mask as usize;
        let mut idx = (hash as usize) & mask;
        while let Some(entry) = self.slots.get_mut(idx) {
            if entry.slot == DEDUP_EMPTY_SLOT {
                entry.hash = hash;
                entry.slot = slot;
                self.len += 1;
                return;
            }
            idx = (idx + 1) & mask;
        }
    }

    #[cold]
    #[inline(never)]
    fn grow(&mut self) {
        let new_cap = if self.slots.is_empty() {
            DEDUP_INIT_CAP
        } else {
            self.slots.len().saturating_mul(2)
        };
        let old_slots = std::mem::replace(&mut self.slots, vec![DedupSlot::EMPTY; new_cap]);
        self.mask = (new_cap - 1) as u32;
        self.len = 0;
        for entry in old_slots {
            if entry.slot != DEDUP_EMPTY_SLOT {
                self.insert_no_grow(entry.hash, entry.slot);
            }
        }
    }
}
