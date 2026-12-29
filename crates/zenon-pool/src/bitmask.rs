use std::sync::atomic::{AtomicU32, Ordering};

pub const CLUSTER_SLOT_IDX: u16 = 0;
pub const DEFAULT_MAX_CONNS_PER_CORE: usize = 1_024;
pub const HARD_MAX_CONNS_PER_CORE: usize = 4_096;
pub const DEFAULT_CONN_IDLE_TIMEOUT_MS: u64 = 15_000;

#[repr(C, align(64))]
pub struct ConnBitmask {
    words: Box<[u64]>,
    max_slots: u16,
    ingress_active: u16,
    cluster_active: bool,
}

impl ConnBitmask {
    pub fn new(max_conns: usize) -> Self {
        let clamped = max_conns.clamp(2, HARD_MAX_CONNS_PER_CORE);
        let word_count = clamped.div_ceil(64);
        Self {
            words: vec![0u64; word_count].into_boxed_slice(),
            max_slots: clamped as u16,
            ingress_active: 0,
            cluster_active: false,
        }
    }

    #[inline(always)]
    pub fn capacity(&self) -> usize {
        self.max_slots as usize
    }

    #[inline(always)]
    pub fn word_count(&self) -> usize {
        self.words.len()
    }

    #[inline(always)]
    pub fn ingress_count(&self) -> usize {
        self.ingress_active as usize
    }

    #[inline(always)]
    pub fn total_active(&self) -> usize {
        self.ingress_active as usize + usize::from(self.cluster_active)
    }

    #[inline(always)]
    pub fn is_cluster_active(&self) -> bool {
        self.cluster_active
    }

    #[inline(always)]
    pub fn set_cluster_active(&mut self, active: bool) {
        self.cluster_active = active;
        if let Some(w0) = self.words.first_mut() {
            if active {
                *w0 |= 1u64;
            } else {
                *w0 &= !1u64;
            }
        }
    }

    #[inline(always)]
    pub fn is_active(&self, slot: u16) -> bool {
        if slot >= self.max_slots {
            return false;
        }
        let wi = (slot >> 6) as usize;
        let bit = 1u64 << (slot & 63);
        self.words.get(wi).is_some_and(|w| (*w & bit) != 0)
    }

    #[inline]
    pub fn alloc_ingress_slot(&mut self) -> Option<u16> {
        let limit = self.max_slots as usize;
        for (wi, word) in self.words.iter_mut().enumerate() {
            let masked = if wi == 0 { *word | 1u64 } else { *word };
            if masked == u64::MAX {
                continue;
            }
            let bit = (!masked).trailing_zeros() as usize;
            let slot = (wi << 6) | bit;
            if slot >= limit {
                return None;
            }
            *word |= 1u64 << bit;
            self.ingress_active += 1;
            return Some(slot as u16);
        }
        None
    }

    #[inline]
    pub fn free_ingress_slot(&mut self, slot: u16) -> bool {
        if slot == CLUSTER_SLOT_IDX || slot >= self.max_slots {
            return false;
        }
        let wi = (slot >> 6) as usize;
        let bit = 1u64 << (slot & 63);
        let Some(word) = self.words.get_mut(wi) else {
            return false;
        };
        if (*word & bit) == 0 {
            return false;
        }
        *word &= !bit;
        self.ingress_active = self.ingress_active.saturating_sub(1);
        true
    }

    #[inline]
    pub fn for_each_ingress_active(&self, mut f: impl FnMut(u16)) {
        for (wi, &raw) in self.words.iter().enumerate() {
            let mut w = if wi == 0 { raw & !1u64 } else { raw };
            let base = (wi << 6) as u16;
            while w != 0 {
                let b = w.trailing_zeros() as u16;
                f(base + b);
                w &= w - 1;
            }
        }
    }
}

#[repr(align(64))]
struct CoreLoadSlot {
    active: AtomicU32,
}

const _: () = assert!(std::mem::size_of::<CoreLoadSlot>() == 64);

pub struct CoreLoadBalancer {
    cores: Box<[CoreLoadSlot]>,
    max_per_core: u32,
}

impl CoreLoadBalancer {
    pub fn new(num_cores: usize, max_per_core: usize) -> Self {
        let count = num_cores.max(1);
        let cap = max_per_core.clamp(2, HARD_MAX_CONNS_PER_CORE) as u32;
        let cores = (0..count)
            .map(|_| CoreLoadSlot {
                active: AtomicU32::new(0),
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            cores,
            max_per_core: cap,
        }
    }

    #[inline(always)]
    pub fn core_count(&self) -> usize {
        self.cores.len()
    }

    #[inline(always)]
    pub fn max_per_core(&self) -> u32 {
        self.max_per_core
    }

    #[inline(always)]
    pub fn set_core_active(&self, core_idx: usize, count: u32) {
        if let Some(slot) = self.cores.get(core_idx) {
            slot.active.store(count, Ordering::Relaxed);
        }
    }

    #[inline(always)]
    pub fn core_active(&self, core_idx: usize) -> u32 {
        self.cores
            .get(core_idx)
            .map_or(0, |s| s.active.load(Ordering::Relaxed))
    }

    #[inline]
    pub fn select_least_loaded_lane(&self) -> usize {
        let mut best_idx = 0usize;
        let mut best_load = u32::MAX;
        for (idx, slot) in self.cores.iter().enumerate() {
            let load = slot.active.load(Ordering::Relaxed);
            if load < best_load {
                best_load = load;
                best_idx = idx;
                if load == 0 {
                    break;
                }
            }
        }
        best_idx
    }

    #[inline]
    pub fn core_within_balance_budget(&self, core_idx: usize, cur_active: u32) -> bool {
        if cur_active >= self.max_per_core {
            return false;
        }
        if self.cores.len() <= 1 || cur_active < 16 {
            return true;
        }
        let mut min_load = cur_active;
        for (idx, slot) in self.cores.iter().enumerate() {
            if idx != core_idx {
                min_load = min_load.min(slot.active.load(Ordering::Relaxed));
            }
        }
        let skew_cap = min_load.saturating_mul(2).saturating_add(16);
        cur_active < skew_cap
    }
}
