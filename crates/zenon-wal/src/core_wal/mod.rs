mod append;
mod recover;

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

use zenon_core::{
    AlignedBuf, BlockFileId, Lsn, Result, SECTOR_SIZE, StorageEnv, TabletId, WAL_SEGMENT_SIZE,
    ZenonError,
};

use crate::format::{WalRecord, decode_record};

pub(super) const MAX_OPEN_SEALED: usize = 64;
pub(super) const MAX_RECYCLED_SLOTS: usize = 64;
pub(super) const READ_WINDOW_SIZE: usize = 64 * 1024;
const DEFAULT_BATCH_BUF_SIZE: usize = 256 * 1024;
pub(super) static ZERO_SECTOR: [u8; SECTOR_SIZE] = [0u8; SECTOR_SIZE];

#[derive(Debug, Clone, Copy)]
pub struct WalConfig {
    pub segment_size: u64,
    pub batch_buf_size: usize,
    pub gc_live_ratio_threshold: f64,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            segment_size: WAL_SEGMENT_SIZE,
            batch_buf_size: DEFAULT_BATCH_BUF_SIZE,
            gc_live_ratio_threshold: 0.5,
        }
    }
}

impl WalConfig {
    pub fn validate(&self) -> Result<()> {
        let min_seg = (SECTOR_SIZE as u64) * 2;
        if self.segment_size < min_seg || !self.segment_size.is_multiple_of(SECTOR_SIZE as u64) {
            return Err(ZenonError::InvalidArg(
                "segment_size must be >= 8192 and sector-aligned".into(),
            ));
        }
        if self.batch_buf_size < SECTOR_SIZE || !self.batch_buf_size.is_multiple_of(SECTOR_SIZE) {
            return Err(ZenonError::InvalidArg(
                "batch_buf_size must be >= 4096 and sector-aligned".into(),
            ));
        }
        if self.gc_live_ratio_threshold.is_nan()
            || self.gc_live_ratio_threshold <= 0.0
            || self.gc_live_ratio_threshold > 1.0
        {
            return Err(ZenonError::InvalidArg(
                "gc_live_ratio_threshold must be in (0.0, 1.0]".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalLocation {
    pub segment_id: u64,
    pub offset: u64,
    pub len: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WalIndexEntry {
    pub(super) lsn: Lsn,
    pub(super) segment_id: u64,
    pub(super) offset: u64,
    pub(super) len: u32,
}

const _: () = assert!(std::mem::size_of::<WalIndexEntry>() == 32);

impl WalIndexEntry {
    #[inline(always)]
    const fn new(lsn: Lsn, loc: WalLocation) -> Self {
        Self {
            lsn,
            segment_id: loc.segment_id,
            offset: loc.offset,
            len: loc.len,
        }
    }

    #[inline(always)]
    pub(super) const fn location(&self) -> WalLocation {
        WalLocation {
            segment_id: self.segment_id,
            offset: self.offset,
            len: self.len,
        }
    }
}

#[derive(Default)]
pub(super) struct TabletIndex {
    entries: VecDeque<WalIndexEntry>,
}

impl TabletIndex {
    #[inline]
    pub(super) fn upsert(&mut self, lsn: Lsn, loc: WalLocation) -> Option<WalLocation> {
        let entry = WalIndexEntry::new(lsn, loc);
        match self.entries.back_mut() {
            None => {
                self.entries.push_back(entry);
                None
            }
            Some(last) if lsn > last.lsn => {
                self.entries.push_back(entry);
                None
            }
            Some(last) if lsn == last.lsn => {
                let prev = last.location();
                *last = entry;
                Some(prev)
            }
            Some(_) => self.upsert_out_of_order(entry),
        }
    }

    #[cold]
    #[inline(never)]
    fn upsert_out_of_order(&mut self, entry: WalIndexEntry) -> Option<WalLocation> {
        let pos = self.entries.partition_point(|e| e.lsn < entry.lsn);
        if let Some(existing) = self.entries.get_mut(pos)
            && existing.lsn == entry.lsn
        {
            let prev = existing.location();
            *existing = entry;
            return Some(prev);
        }
        self.entries.insert(pos, entry);
        None
    }

    #[inline]
    pub(super) fn get(&self, lsn: Lsn) -> Option<WalLocation> {
        let pos = self.entries.partition_point(|e| e.lsn < lsn);
        self.entries
            .get(pos)
            .filter(|e| e.lsn == lsn)
            .map(WalIndexEntry::location)
    }

    pub(super) fn collect_range(&self, from_lsn: Lsn, to_lsn: Lsn, out: &mut Vec<WalLocation>) {
        let start = self.entries.partition_point(|e| e.lsn < from_lsn);
        for entry in self.entries.range(start..) {
            if entry.lsn > to_lsn {
                break;
            }
            out.push(entry.location());
        }
    }

    pub(super) fn prune_up_to(
        &mut self,
        ckpt_lsn: Lsn,
        active: &mut ActiveSegment,
        sealed: &mut BTreeMap<u64, SealedSegment>,
    ) {
        while self.entries.front().is_some_and(|e| e.lsn <= ckpt_lsn) {
            if let Some(entry) = self.entries.pop_front() {
                decrement_live(active, sealed, entry.segment_id, u64::from(entry.len));
            }
        }
    }

    #[inline(always)]
    pub(super) fn iter(&self) -> std::collections::vec_deque::Iter<'_, WalIndexEntry> {
        self.entries.iter()
    }

    #[inline(always)]
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

pub(super) struct ActiveSegment {
    pub(super) id: u64,
    pub(super) file_id: BlockFileId,
    pub(super) path: PathBuf,
    pub(super) write_offset: u64,
    pub(super) total_bytes: u64,
    pub(super) live_bytes: u64,
    pub(super) live_records: u32,
}

pub(super) struct PreallocSegment {
    pub(super) id: u64,
    pub(super) file_id: BlockFileId,
    pub(super) path: PathBuf,
}

pub(super) struct SealedSegment {
    pub(super) id: u64,
    pub(super) file_id: Option<BlockFileId>,
    pub(super) path: PathBuf,
    pub(super) total_bytes: u64,
    pub(super) live_bytes: u64,
    pub(super) live_records: u32,
}

#[derive(Clone, Copy)]
pub(super) struct PendingEntry {
    pub(super) tablet_lsn: Lsn,
    pub(super) tablet_id: TabletId,
    pub(super) rel_offset: u32,
    pub(super) len: u32,
}

pub struct CoreWal<E: StorageEnv> {
    pub(super) env: E,
    pub(super) dir: PathBuf,
    pub(super) config: WalConfig,
    pub(super) active_segment: ActiveSegment,
    pub(super) next_prealloc_segment: Option<PreallocSegment>,
    pub(super) sealed_segments: BTreeMap<u64, SealedSegment>,
    pub(super) open_sealed_order: VecDeque<u64>,
    pub(super) recycled_slots: Vec<Option<(BlockFileId, PathBuf)>>,
    pub(super) slot_free_mask: u64,
    pub(super) next_segment_id: u64,
    pub(super) next_batch_seq: u64,
    pub(super) next_lsn: u64,
    pub(super) pending_max_lsn: u64,
    pub(super) flushed_lsn: u64,
    pub(super) synced_lsn: u64,
    pub(super) has_unsynced_active: bool,
    pub(super) batch_buf: AlignedBuf,
    pub(super) batch_pos: usize,
    pub(super) pending_entries: Vec<PendingEntry>,
    pub(super) read_buf: AlignedBuf,
    pub(super) tablet_index: BTreeMap<TabletId, TabletIndex>,
    pub(super) tablet_checkpoints: BTreeMap<TabletId, Lsn>,
}

impl<E: StorageEnv> CoreWal<E> {
    pub fn open(env: E, dir: impl Into<PathBuf>, config: WalConfig) -> Result<Self> {
        let (wal, _) = Self::recover(env, dir, config)?;
        Ok(wal)
    }

    pub fn read_tablet_range(
        &mut self,
        tablet: TabletId,
        from_lsn: Lsn,
        to_lsn: Lsn,
    ) -> Result<Vec<WalRecord>> {
        if from_lsn > to_lsn {
            return Ok(Vec::new());
        }
        let mut locs = Vec::new();
        let Some(index) = self.tablet_index.get(&tablet) else {
            return Ok(Vec::new());
        };
        index.collect_range(from_lsn, to_lsn, &mut locs);

        let mut out = Vec::with_capacity(locs.len());
        let mut cache_seg = 0u64;
        let mut cache_start = 0u64;
        let mut cache_len = 0usize;

        for loc in locs {
            let rec_len = loc.len as usize;
            let aligned_start = loc.offset & !((SECTOR_SIZE as u64) - 1);
            let lead = (loc.offset - aligned_start) as usize;
            let need_end = lead + rec_len;

            if need_end <= self.read_buf.len() {
                let in_cache = cache_seg == loc.segment_id
                    && loc.offset >= cache_start
                    && (loc.offset - cache_start) as usize + rec_len <= cache_len;
                if !in_cache {
                    let fid = self.ensure_segment_open(loc.segment_id)?;
                    let n = self.env.read_at(fid, aligned_start, &mut self.read_buf)?;
                    cache_seg = loc.segment_id;
                    cache_start = aligned_start;
                    cache_len = n;
                }
                let start = (loc.offset - cache_start) as usize;
                let end = start + rec_len;
                if end > cache_len {
                    return Err(ZenonError::Corruption(
                        "wal record out of segment bounds".into(),
                    ));
                }
                let (rec, _) = decode_record(&self.read_buf[start..end])?;
                out.push(rec);
            } else {
                let fid = self.ensure_segment_open(loc.segment_id)?;
                let mut large_buf = AlignedBuf::new_zeroed(need_end, SECTOR_SIZE);
                let n = self.env.read_at(fid, aligned_start, &mut large_buf)?;
                if need_end > n {
                    return Err(ZenonError::Corruption(
                        "wal large record out of segment bounds".into(),
                    ));
                }
                let (rec, _) = decode_record(&large_buf[lead..lead + rec_len])?;
                out.push(rec);
            }
        }

        Ok(out)
    }

    pub fn close(mut self) -> Result<E> {
        if !self.pending_entries.is_empty() || self.has_unsynced_active {
            self.flush_group_commit(true)?;
        }
        self.env.close(self.active_segment.file_id)?;
        if let Some(pre) = self.next_prealloc_segment.take() {
            self.env.close(pre.file_id)?;
        }
        for seg in self.sealed_segments.values_mut() {
            if let Some(fid) = seg.file_id.take() {
                self.env.close(fid)?;
            }
        }
        for slot in &mut self.recycled_slots {
            if let Some((fid, _)) = slot.take() {
                self.env.close(fid)?;
            }
        }
        self.slot_free_mask = 0;
        Ok(self.env)
    }

    #[inline(always)]
    pub fn into_env(self) -> E {
        self.env
    }

    #[inline(always)]
    pub fn env(&self) -> &E {
        &self.env
    }

    #[inline(always)]
    pub fn env_mut(&mut self) -> &mut E {
        &mut self.env
    }

    #[inline(always)]
    pub fn active_segment_id(&self) -> u64 {
        self.active_segment.id
    }

    #[inline(always)]
    pub fn active_segment_path(&self) -> &Path {
        &self.active_segment.path
    }

    #[inline(always)]
    pub fn active_offset(&self) -> u64 {
        self.active_segment.write_offset
    }

    #[inline(always)]
    pub fn has_prealloc_segment(&self) -> bool {
        self.next_prealloc_segment.is_some()
    }

    #[inline(always)]
    pub fn sealed_segment_count(&self) -> usize {
        self.sealed_segments.len()
    }

    #[inline(always)]
    pub fn recycled_slot_count(&self) -> usize {
        self.slot_free_mask.count_ones() as usize
    }

    #[inline(always)]
    pub fn flushed_lsn(&self) -> Lsn {
        Lsn(self.flushed_lsn)
    }

    #[inline(always)]
    pub fn synced_lsn(&self) -> Lsn {
        Lsn(self.synced_lsn)
    }

    #[inline]
    pub fn get_location(&self, tablet: TabletId, lsn: Lsn) -> Option<WalLocation> {
        self.tablet_index.get(&tablet)?.get(lsn)
    }

    pub fn indexed_tablets(&self) -> Vec<TabletId> {
        self.tablet_index.keys().copied().collect()
    }

    pub fn next_prealloc_target(&self) -> Option<(PathBuf, u64)> {
        if self.next_prealloc_segment.is_some()
            || self.slot_free_mask != 0
            || self.active_segment.write_offset < self.config.segment_size / 2
        {
            return None;
        }
        Some((
            segment_path(&self.dir, self.next_segment_id),
            self.config.segment_size,
        ))
    }

    pub(super) fn ensure_segment_open(&mut self, segment_id: u64) -> Result<BlockFileId> {
        if self.active_segment.id == segment_id {
            return Ok(self.active_segment.file_id);
        }
        if let Some(seg) = self.sealed_segments.get(&segment_id)
            && let Some(fid) = seg.file_id
        {
            return Ok(fid);
        }

        while self.open_sealed_order.len() >= MAX_OPEN_SEALED {
            if let Some(evict_id) = self.open_sealed_order.pop_front()
                && let Some(evict_seg) = self.sealed_segments.get_mut(&evict_id)
                && let Some(fid) = evict_seg.file_id.take()
            {
                self.env.close(fid)?;
            }
        }

        let Some(seg) = self.sealed_segments.get_mut(&segment_id) else {
            return Err(ZenonError::NotFound(format!(
                "wal segment {segment_id} not found"
            )));
        };
        let fid = self.env.open_direct(&seg.path, 0)?;
        seg.file_id = Some(fid);
        self.open_sealed_order.push_back(segment_id);
        Ok(fid)
    }

    pub(super) fn read_location(&mut self, loc: WalLocation) -> Result<WalRecord> {
        let fid = self.ensure_segment_open(loc.segment_id)?;
        let rec_len = loc.len as usize;
        let aligned_start = loc.offset & !((SECTOR_SIZE as u64) - 1);
        let lead = (loc.offset - aligned_start) as usize;
        let need_end = lead + rec_len;

        if need_end <= self.read_buf.len() {
            let n = self.env.read_at(fid, aligned_start, &mut self.read_buf)?;
            if need_end > n {
                return Err(ZenonError::Corruption(
                    "wal record read past segment end".into(),
                ));
            }
            let (rec, _) = decode_record(&self.read_buf[lead..lead + rec_len])?;
            Ok(rec)
        } else {
            let mut large_buf = AlignedBuf::new_zeroed(need_end, SECTOR_SIZE);
            let n = self.env.read_at(fid, aligned_start, &mut large_buf)?;
            if need_end > n {
                return Err(ZenonError::Corruption(
                    "wal large record read past segment end".into(),
                ));
            }
            let (rec, _) = decode_record(&large_buf[lead..lead + rec_len])?;
            Ok(rec)
        }
    }
}

pub(super) fn decrement_live(
    active: &mut ActiveSegment,
    sealed: &mut BTreeMap<u64, SealedSegment>,
    segment_id: u64,
    bytes: u64,
) {
    if active.id == segment_id {
        active.live_bytes = active.live_bytes.saturating_sub(bytes);
        active.live_records = active.live_records.saturating_sub(1);
        return;
    }
    if let Some(seg) = sealed.get_mut(&segment_id) {
        seg.live_bytes = seg.live_bytes.saturating_sub(bytes);
        seg.live_records = seg.live_records.saturating_sub(1);
    }
}

pub(super) fn segment_path(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("wal-{id:016x}.seg"))
}
