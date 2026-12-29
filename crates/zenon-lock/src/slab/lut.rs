pub(crate) const LUT_EMPTY: u32 = u32::MAX;
pub(crate) const LUT_TOMB: u32 = u32::MAX - 1;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct LutSlot {
    pub(crate) tag: u32,
    pub(crate) slot_idx: u32,
}

const _: () = assert!(std::mem::size_of::<LutSlot>() == 8);
const _: () = assert!(std::mem::align_of::<LutSlot>() == 4);

impl LutSlot {
    pub(crate) const EMPTY: Self = Self {
        tag: 0,
        slot_idx: LUT_EMPTY,
    };

    #[inline(always)]
    pub(crate) const fn is_empty(self) -> bool {
        self.slot_idx == LUT_EMPTY
    }

    #[inline(always)]
    pub(crate) const fn is_tomb(self) -> bool {
        self.slot_idx == LUT_TOMB
    }

    #[inline(always)]
    pub(crate) const fn is_occupied(self) -> bool {
        self.slot_idx < LUT_TOMB
    }
}

#[inline(always)]
pub(crate) const fn hash_tag(hash: u64) -> u32 {
    (hash >> 32) as u32
}

pub(crate) struct Lut {
    slots: Vec<LutSlot>,
    live: u32,
    tombstones: u32,
    min_cap: usize,
}

impl Lut {
    pub(crate) fn with_capacity(min_cap: usize) -> Self {
        let cap = min_cap.max(8).next_power_of_two();
        Self {
            slots: vec![LutSlot::EMPTY; cap],
            live: 0,
            tombstones: 0,
            min_cap: cap,
        }
    }

    #[inline(always)]
    pub(crate) fn cap(&self) -> usize {
        self.slots.len()
    }

    #[inline(always)]
    pub(crate) fn live(&self) -> u32 {
        self.live
    }

    #[inline(always)]
    pub(crate) fn needs_rehash(&self) -> bool {
        let used = (self.live as usize) + (self.tombstones as usize);
        used * 10 >= self.slots.len() * 7
    }

    #[inline(always)]
    pub(crate) fn find<F>(&self, hash: u64, mut eq: F) -> Option<u32>
    where
        F: FnMut(u32) -> bool,
    {
        let slots = self.slots.as_slice();
        let len = slots.len();
        if len == 0 || !len.is_power_of_two() {
            return None;
        }
        let tag = hash_tag(hash);
        let mask = len - 1;
        let mut idx = (hash as usize) & mask;
        for _ in 0..len {
            let entry = slots[idx];
            if entry.is_empty() {
                return None;
            }
            if entry.is_occupied() && entry.tag == tag && eq(entry.slot_idx) {
                return Some(entry.slot_idx);
            }
            idx = (idx + 1) & mask;
        }
        None
    }

    #[inline(always)]
    pub(crate) fn insert_unique(&mut self, hash: u64, slot_idx: u32) {
        debug_assert!(slot_idx < LUT_TOMB);
        let slots = self.slots.as_mut_slice();
        let len = slots.len();
        if len == 0 || !len.is_power_of_two() {
            return;
        }
        let tag = hash_tag(hash);
        let mask = len - 1;
        let mut idx = (hash as usize) & mask;
        for _ in 0..len {
            let entry = slots[idx];
            if entry.is_empty() {
                slots[idx] = LutSlot { tag, slot_idx };
                self.live += 1;
                return;
            }
            if entry.is_tomb() {
                slots[idx] = LutSlot { tag, slot_idx };
                self.live += 1;
                self.tombstones -= 1;
                return;
            }
            idx = (idx + 1) & mask;
        }
    }

    #[inline(always)]
    pub(crate) fn remove_slot(&mut self, hash: u64, target_slot: u32) -> bool {
        let slots = self.slots.as_mut_slice();
        let len = slots.len();
        if len == 0 || !len.is_power_of_two() {
            return false;
        }
        let tag = hash_tag(hash);
        let mask = len - 1;
        let mut idx = (hash as usize) & mask;
        for _ in 0..len {
            let entry = slots[idx];
            if entry.is_empty() {
                return false;
            }
            if entry.slot_idx == target_slot && entry.tag == tag {
                slots[idx] = LutSlot {
                    tag: 0,
                    slot_idx: LUT_TOMB,
                };
                self.live -= 1;
                self.tombstones += 1;
                return true;
            }
            idx = (idx + 1) & mask;
        }
        false
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn rehash<F>(&mut self, mut for_each_live: F)
    where
        F: FnMut(&mut dyn FnMut(u64, u32)),
    {
        let cur_cap = self.slots.len();
        let next_cap = if (self.live as usize) * 10 >= cur_cap * 4 {
            cur_cap.checked_mul(2).expect("Lut capacity overflow")
        } else {
            cur_cap
        };
        self.rebuild(next_cap, &mut for_each_live);
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn reset_to_baseline(&mut self) {
        if self.slots.len() > self.min_cap.saturating_mul(4) {
            self.slots = vec![LutSlot::EMPTY; self.min_cap];
        } else {
            self.slots.fill(LutSlot::EMPTY);
        }
        self.live = 0;
        self.tombstones = 0;
    }

    fn rebuild<F>(&mut self, new_cap: usize, for_each_live: &mut F)
    where
        F: FnMut(&mut dyn FnMut(u64, u32)),
    {
        let cap = new_cap.max(self.min_cap).next_power_of_two();
        self.slots = vec![LutSlot::EMPTY; cap];
        self.live = 0;
        self.tombstones = 0;
        for_each_live(&mut |hash, slot_idx| {
            self.insert_unique(hash, slot_idx);
        });
    }
}
