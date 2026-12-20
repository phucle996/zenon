use hashbrown::HashMap;
use zenon_core::{LSN_NONE, Lsn, PAGE_ID_NONE, PAGE_SIZE, PageId, Result, TabletId, ZenonError};
use zenon_env::HugeSlab;

const RUNWAY_LOW_WATERMARK: f64 = 0.10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameMeta {
    pub page_id: PageId,
    pub tablet_id: TabletId,
    pub dirty: bool,
    pub pin_count: u32,
    pub ref_bit: bool,
    pub lsn: Lsn,
}

impl Default for FrameMeta {
    fn default() -> Self {
        Self {
            page_id: PageId(PAGE_ID_NONE),
            tablet_id: TabletId(0),
            dirty: false,
            pin_count: 0,
            ref_bit: false,
            lsn: Lsn(LSN_NONE),
        }
    }
}

impl FrameMeta {
    #[inline(always)]
    fn is_clean_evictable(&self) -> bool {
        !self.dirty && self.pin_count == 0
    }
}

pub struct BufferPool {
    slab: HugeSlab,
    capacity: usize,
    frames: Vec<FrameMeta>,
    free_list: Vec<u32>,
    page_table: HashMap<PageId, u32>,
    clock_hand: usize,
    dirty_count: usize,
    clean_evictable_count: usize,
}

impl BufferPool {
    pub fn new(frame_count: usize) -> Result<Self> {
        if frame_count == 0 || frame_count > u32::MAX as usize {
            return Err(ZenonError::InvalidArg(
                "buffer pool frame_count must be in 1..=u32::MAX".into(),
            ));
        }
        let bytes = frame_count
            .checked_mul(PAGE_SIZE)
            .ok_or_else(|| ZenonError::InvalidArg("buffer pool size overflow".into()))?;
        let slab = HugeSlab::allocate(bytes)?;
        let frames = vec![FrameMeta::default(); frame_count];
        let mut free_list = Vec::with_capacity(frame_count);
        for i in (0..frame_count as u32).rev() {
            free_list.push(i);
        }
        Ok(Self {
            slab,
            capacity: frame_count,
            frames,
            free_list,
            page_table: HashMap::with_capacity(frame_count),
            clock_hand: 0,
            dirty_count: 0,
            clean_evictable_count: frame_count,
        })
    }

    #[inline(always)]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline(always)]
    pub fn dirty_count(&self) -> usize {
        self.dirty_count
    }

    #[inline(always)]
    pub fn used_count(&self) -> usize {
        self.page_table.len()
    }

    #[inline(always)]
    pub fn is_explicit_hugetlb(&self) -> bool {
        self.slab.is_explicit_hugetlb()
    }

    #[inline(always)]
    pub fn free_ratio(&self) -> f64 {
        (self.clean_evictable_count as f64) / (self.capacity as f64)
    }

    #[inline(always)]
    pub fn needs_shadow_flush(&self) -> bool {
        self.dirty_count > 0 && self.free_ratio() < RUNWAY_LOW_WATERMARK
    }

    pub fn fetch_page(&mut self, page_id: PageId) -> Option<u32> {
        let &frame_idx = self.page_table.get(&page_id)?;
        let meta = &mut self.frames[frame_idx as usize];
        let was_clean_evict = meta.is_clean_evictable();
        meta.pin_count += 1;
        meta.ref_bit = true;
        if was_clean_evict && !meta.is_clean_evictable() {
            self.clean_evictable_count -= 1;
        }
        Some(frame_idx)
    }

    pub fn allocate_frame(
        &mut self,
        page_id: PageId,
        tablet_id: TabletId,
        lsn: Lsn,
    ) -> Result<u32> {
        if page_id.0 == PAGE_ID_NONE {
            return Err(ZenonError::InvalidArg("page_id must be non-zero".into()));
        }
        if let Some(existing) = self.fetch_page(page_id) {
            return Ok(existing);
        }

        let frame_idx = if let Some(idx) = self.free_list.pop() {
            idx
        } else {
            self.evict_clean_clock()?
        };

        let meta = &mut self.frames[frame_idx as usize];
        let was_clean_evict = meta.is_clean_evictable();
        *meta = FrameMeta {
            page_id,
            tablet_id,
            dirty: false,
            pin_count: 1,
            ref_bit: true,
            lsn,
        };
        if was_clean_evict {
            self.clean_evictable_count -= 1;
        }
        self.page_table.insert(page_id, frame_idx);
        Ok(frame_idx)
    }

    pub fn pin(&mut self, frame_idx: u32) {
        let meta = &mut self.frames[frame_idx as usize];
        let was_clean_evict = meta.is_clean_evictable();
        meta.pin_count += 1;
        meta.ref_bit = true;
        if was_clean_evict {
            self.clean_evictable_count -= 1;
        }
    }

    pub fn unpin(&mut self, frame_idx: u32, dirty: bool, lsn: Option<Lsn>) {
        let meta = &mut self.frames[frame_idx as usize];
        let was_clean_evict = meta.is_clean_evictable();
        if dirty && !meta.dirty {
            meta.dirty = true;
            self.dirty_count += 1;
        }
        if let Some(new_lsn) = lsn
            && new_lsn > meta.lsn
        {
            meta.lsn = new_lsn;
        }
        meta.pin_count = meta.pin_count.saturating_sub(1);
        let now_clean_evict = meta.is_clean_evictable();
        if !was_clean_evict && now_clean_evict {
            self.clean_evictable_count += 1;
        } else if was_clean_evict && !now_clean_evict {
            self.clean_evictable_count -= 1;
        }
    }

    pub fn mark_dirty(&mut self, frame_idx: u32, lsn: Lsn) {
        let meta = &mut self.frames[frame_idx as usize];
        let was_clean_evict = meta.is_clean_evictable();
        if !meta.dirty {
            meta.dirty = true;
            self.dirty_count += 1;
        }
        if lsn > meta.lsn {
            meta.lsn = lsn;
        }
        if was_clean_evict {
            self.clean_evictable_count -= 1;
        }
    }

    pub fn collect_dirty_frames(&self, max_batch: usize) -> Vec<u32> {
        if max_batch == 0 || self.dirty_count == 0 {
            return Vec::new();
        }
        let mut candidates: Vec<(Lsn, u32)> = self
            .frames
            .iter()
            .enumerate()
            .filter_map(|(idx, m)| {
                if m.dirty && m.page_id.0 != PAGE_ID_NONE {
                    Some((m.lsn, idx as u32))
                } else {
                    None
                }
            })
            .collect();
        candidates.sort_unstable_by_key(|&(lsn, idx)| (lsn, idx));
        candidates
            .into_iter()
            .take(max_batch)
            .map(|(_, idx)| idx)
            .collect()
    }

    pub fn mark_flushed(&mut self, frame_idx: u32) {
        let meta = &mut self.frames[frame_idx as usize];
        if !meta.dirty {
            return;
        }
        let was_clean_evict = meta.is_clean_evictable();
        meta.dirty = false;
        self.dirty_count -= 1;
        if !was_clean_evict && meta.is_clean_evictable() {
            self.clean_evictable_count += 1;
        }
    }

    pub fn invalidate_page(&mut self, page_id: PageId) -> bool {
        let Some(&frame_idx) = self.page_table.get(&page_id) else {
            return false;
        };
        if self.frames[frame_idx as usize].pin_count > 0 {
            return false;
        }
        self.page_table.remove(&page_id);
        let meta = &mut self.frames[frame_idx as usize];
        let was_clean_evict = meta.is_clean_evictable();
        if meta.dirty {
            self.dirty_count -= 1;
        }
        *meta = FrameMeta::default();
        if !was_clean_evict {
            self.clean_evictable_count += 1;
        }
        self.free_list.push(frame_idx);
        true
    }

    pub fn invalidate_tablet(&mut self, tablet_id: TabletId) -> usize {
        let mut removed = 0usize;
        for idx in 0..self.capacity {
            let m = self.frames[idx];
            if m.page_id.0 != PAGE_ID_NONE && m.tablet_id == tablet_id && m.pin_count == 0 {
                self.page_table.remove(&m.page_id);
                let was_clean_evict = m.is_clean_evictable();
                if m.dirty {
                    self.dirty_count -= 1;
                }
                self.frames[idx] = FrameMeta::default();
                if !was_clean_evict {
                    self.clean_evictable_count += 1;
                }
                self.free_list.push(idx as u32);
                removed += 1;
            }
        }
        removed
    }

    #[inline(always)]
    pub fn frame_meta(&self, frame_idx: u32) -> &FrameMeta {
        &self.frames[frame_idx as usize]
    }

    #[inline(always)]
    pub fn frame_bytes(&self, frame_idx: u32) -> &[u8; PAGE_SIZE] {
        let start = (frame_idx as usize) * PAGE_SIZE;
        self.slab[start..start + PAGE_SIZE].try_into().unwrap()
    }

    #[inline(always)]
    pub fn frame_bytes_mut(&mut self, frame_idx: u32) -> &mut [u8; PAGE_SIZE] {
        let start = (frame_idx as usize) * PAGE_SIZE;
        (&mut self.slab[start..start + PAGE_SIZE])
            .try_into()
            .unwrap()
    }

    fn evict_clean_clock(&mut self) -> Result<u32> {
        let max_probes = self.capacity * 2;
        for _ in 0..max_probes {
            let idx = self.clock_hand;
            self.clock_hand += 1;
            if self.clock_hand == self.capacity {
                self.clock_hand = 0;
            }
            let meta = &mut self.frames[idx];
            if meta.pin_count > 0 || meta.dirty {
                continue;
            }
            if meta.ref_bit {
                meta.ref_bit = false;
                continue;
            }
            let old_page = meta.page_id;
            if old_page.0 != PAGE_ID_NONE {
                self.page_table.remove(&old_page);
            }
            *meta = FrameMeta::default();
            return Ok(idx as u32);
        }
        Err(ZenonError::Full(
            "no clean unpinned buffer pool frame available".into(),
        ))
    }
}
