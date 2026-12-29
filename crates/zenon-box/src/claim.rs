use zenon_core::ProducerId;

const _: () = assert!(std::mem::size_of::<ClaimMeta>() == 16);
const _: () = assert!(std::mem::size_of::<ClaimTarget>() == 64);

#[repr(C)]
#[derive(Clone, Copy)]
struct ClaimMeta {
    seq: u64,
    deadline_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct ClaimTarget {
    pub(crate) owner: ProducerId,
    pub(crate) slab_first_seq: u64,
    pub(crate) slot: u32,
    pub(crate) _pad: u32,
}

pub(crate) struct ClaimTable {
    meta: Vec<ClaimMeta>,
    targets: Vec<ClaimTarget>,
    min_deadline_ns: u64,
}

impl ClaimTable {
    pub(crate) const fn new() -> Self {
        Self {
            meta: Vec::new(),
            targets: Vec::new(),
            min_deadline_ns: u64::MAX,
        }
    }

    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.meta.is_empty()
    }

    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        self.meta.len()
    }

    #[inline(always)]
    pub(crate) fn has_expired(&self, now_ns: u64) -> bool {
        self.min_deadline_ns <= now_ns
    }

    #[inline]
    pub(crate) fn insert(
        &mut self,
        seq: u64,
        owner: ProducerId,
        deadline_ns: u64,
        slab_first_seq: u64,
        slot: u32,
    ) {
        self.meta.push(ClaimMeta { seq, deadline_ns });
        self.targets.push(ClaimTarget {
            owner,
            slab_first_seq,
            slot,
            _pad: 0,
        });
        if deadline_ns < self.min_deadline_ns {
            self.min_deadline_ns = deadline_ns;
        }
    }

    pub(crate) fn remove_by_seq(&mut self, seq: u64) -> Option<ClaimTarget> {
        let n = self.meta.len().min(self.targets.len());
        let pos = self.meta[..n].iter().position(|m| m.seq == seq)?;
        if pos >= self.meta.len() || pos >= self.targets.len() {
            return None;
        }
        let removed_meta = self.meta.swap_remove(pos);
        let removed_target = self.targets.swap_remove(pos);
        if removed_meta.deadline_ns == self.min_deadline_ns {
            self.recompute_min_deadline();
        }
        Some(removed_target)
    }

    pub(crate) fn remove_by_seq_and_owner(
        &mut self,
        seq: u64,
        owner: ProducerId,
    ) -> Option<ClaimTarget> {
        let n = self.meta.len().min(self.targets.len());
        let pos = self.meta[..n].iter().position(|m| m.seq == seq)?;
        let target = self.targets.get(pos)?;
        if target.owner != owner || pos >= self.meta.len() || pos >= self.targets.len() {
            return None;
        }
        let removed_meta = self.meta.swap_remove(pos);
        let removed_target = self.targets.swap_remove(pos);
        if removed_meta.deadline_ns == self.min_deadline_ns {
            self.recompute_min_deadline();
        }
        Some(removed_target)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn drain_expired(
        &mut self,
        now_ns: u64,
        mut on_expired: impl FnMut(u64, ClaimTarget),
    ) -> bool {
        if self.min_deadline_ns > now_ns {
            return false;
        }
        let mut removed_any = false;
        let mut new_min = u64::MAX;
        let mut i = 0usize;
        while i < self.meta.len() {
            let m = self.meta[i];
            if m.deadline_ns <= now_ns {
                self.meta.swap_remove(i);
                let target = self.targets.swap_remove(i);
                on_expired(m.seq, target);
                removed_any = true;
            } else {
                if m.deadline_ns < new_min {
                    new_min = m.deadline_ns;
                }
                i += 1;
            }
        }
        self.min_deadline_ns = new_min;
        removed_any
    }

    pub(crate) fn drain_for_owner(
        &mut self,
        owner: ProducerId,
        mut on_released: impl FnMut(u64, ClaimTarget),
    ) -> bool {
        if self.meta.is_empty() {
            return false;
        }
        let mut removed_any = false;
        let mut new_min = u64::MAX;
        let mut i = 0usize;
        while i < self.targets.len() {
            if self.targets[i].owner == owner {
                let m = self.meta.swap_remove(i);
                let target = self.targets.swap_remove(i);
                on_released(m.seq, target);
                removed_any = true;
            } else {
                if self.meta[i].deadline_ns < new_min {
                    new_min = self.meta[i].deadline_ns;
                }
                i += 1;
            }
        }
        if removed_any {
            self.min_deadline_ns = new_min;
        }
        removed_any
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn drop_seq_range(&mut self, first_seq: u64, last_seq: u64) {
        if self.meta.is_empty() {
            return;
        }
        let mut new_min = u64::MAX;
        let mut i = 0usize;
        while i < self.meta.len() {
            let m = self.meta[i];
            if m.seq >= first_seq && m.seq <= last_seq {
                self.meta.swap_remove(i);
                self.targets.swap_remove(i);
            } else {
                if m.deadline_ns < new_min {
                    new_min = m.deadline_ns;
                }
                i += 1;
            }
        }
        self.min_deadline_ns = new_min;
    }

    #[cold]
    #[inline(never)]
    fn recompute_min_deadline(&mut self) {
        let mut min_d = u64::MAX;
        for m in &self.meta {
            if m.deadline_ns < min_d {
                min_d = m.deadline_ns;
            }
        }
        self.min_deadline_ns = min_d;
    }
}
