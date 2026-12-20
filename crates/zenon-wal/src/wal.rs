use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

use zenon_core::{
    AlignedBuf, BlockFileId, Lsn, Result, SECTOR_SIZE, StorageEnv, TabletId, WAL_SEGMENT_SIZE,
    ZenonError, align_up,
};

use crate::format::{
    BATCH_HEADER_SIZE, BatchCheck, WalRecord, check_batch, decode_record, encode_record_into,
    encoded_record_len, finalize_batch, peek_batch_aligned_len,
};

const MAX_OPEN_SEALED: usize = 64;
const MAX_RECYCLED_SLOTS: usize = 64;
const READ_WINDOW_SIZE: usize = 64 * 1024;
const DEFAULT_BATCH_BUF_SIZE: usize = 256 * 1024;
static ZERO_SECTOR: [u8; SECTOR_SIZE] = [0u8; SECTOR_SIZE];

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

struct ActiveSegment {
    id: u64,
    file_id: BlockFileId,
    path: PathBuf,
    write_offset: u64,
    total_bytes: u64,
    live_bytes: u64,
    live_records: u32,
}

struct PreallocSegment {
    id: u64,
    file_id: BlockFileId,
    path: PathBuf,
}

struct SealedSegment {
    id: u64,
    file_id: Option<BlockFileId>,
    path: PathBuf,
    total_bytes: u64,
    live_bytes: u64,
    live_records: u32,
}

#[derive(Clone, Copy)]
struct PendingEntry {
    tablet_id: TabletId,
    tablet_lsn: Lsn,
    rel_offset: usize,
    len: u32,
}

struct ScannedSegment {
    id: u64,
    path: PathBuf,
    valid_end_offset: u64,
    had_torn_tail: bool,
    total_bytes: u64,
    live_bytes: u64,
    live_records: u32,
}

pub struct CoreWal<E: StorageEnv> {
    env: E,
    dir: PathBuf,
    config: WalConfig,
    active_segment: ActiveSegment,
    next_prealloc_segment: Option<PreallocSegment>,
    sealed_segments: BTreeMap<u64, SealedSegment>,
    open_sealed_order: VecDeque<u64>,
    recycled_slots: Vec<Option<(BlockFileId, PathBuf)>>,
    slot_free_mask: u64,
    next_segment_id: u64,
    next_batch_seq: u64,
    next_lsn: u64,
    pending_max_lsn: u64,
    flushed_lsn: u64,
    synced_lsn: u64,
    has_unsynced_active: bool,
    batch_buf: AlignedBuf,
    batch_pos: usize,
    pending_entries: Vec<PendingEntry>,
    read_buf: AlignedBuf,
    tablet_index: BTreeMap<TabletId, BTreeMap<Lsn, WalLocation>>,
    tablet_checkpoints: BTreeMap<TabletId, Lsn>,
}

impl<E: StorageEnv> CoreWal<E> {
    pub fn open(env: E, dir: impl Into<PathBuf>, config: WalConfig) -> Result<Self> {
        let (wal, _) = Self::recover(env, dir, config)?;
        Ok(wal)
    }

    pub fn recover(
        mut env: E,
        dir: impl Into<PathBuf>,
        config: WalConfig,
    ) -> Result<(Self, Vec<WalRecord>)> {
        config.validate()?;
        let dir = dir.into();
        env.create_dir_all(&dir)?;

        let names = env.list_dir(&dir)?;
        let mut segment_files = Vec::new();
        for name in names {
            if let Some(id) = parse_segment_id(&name) {
                segment_files.push((id, dir.join(name)));
            }
        }
        segment_files.sort_by_key(|(id, _)| *id);

        let mut read_buf = AlignedBuf::new_zeroed(READ_WINDOW_SIZE, SECTOR_SIZE);

        if segment_files.is_empty() {
            let path = segment_path(&dir, 1);
            let file_id = env.open_direct(&path, config.segment_size)?;
            let wal = Self {
                env,
                dir,
                config,
                active_segment: ActiveSegment {
                    id: 1,
                    file_id,
                    path,
                    write_offset: 0,
                    total_bytes: 0,
                    live_bytes: 0,
                    live_records: 0,
                },
                next_prealloc_segment: None,
                sealed_segments: BTreeMap::new(),
                open_sealed_order: VecDeque::new(),
                recycled_slots: vec![None; MAX_RECYCLED_SLOTS],
                slot_free_mask: 0,
                next_segment_id: 2,
                next_batch_seq: 1,
                next_lsn: 1,
                pending_max_lsn: 0,
                flushed_lsn: 0,
                synced_lsn: 0,
                has_unsynced_active: false,
                batch_buf: AlignedBuf::new_zeroed(config.batch_buf_size, SECTOR_SIZE),
                batch_pos: BATCH_HEADER_SIZE,
                pending_entries: Vec::with_capacity(256),
                read_buf,
                tablet_index: BTreeMap::new(),
                tablet_checkpoints: BTreeMap::new(),
            };
            return Ok((wal, Vec::new()));
        }

        let mut max_seen_seg_id = segment_files.iter().map(|(id, _)| *id).max().unwrap_or(0);
        let mut non_empty_files: Vec<(u64, u64, u64, PathBuf)> = Vec::new();
        let mut clean_empty: Vec<PathBuf> = Vec::new();
        let mut torn_empty: Vec<PathBuf> = Vec::new();
        let mut seg_bytes = Vec::new();

        for (file_id_hint, path) in segment_files {
            let fid = env.open_direct(&path, 0)?;
            let file_len = env.file_len(fid)? as usize;
            if file_len == 0 {
                env.close(fid)?;
                clean_empty.push(path);
                continue;
            }
            seg_bytes.clear();
            let mut read_off = 0u64;
            read_more(
                &mut env,
                fid,
                file_len,
                SECTOR_SIZE.min(file_len),
                &mut read_off,
                &mut read_buf,
                &mut seg_bytes,
            )?;
            if let Some(need) = peek_batch_aligned_len(&seg_bytes)
                && need <= file_len
            {
                read_more(
                    &mut env,
                    fid,
                    file_len,
                    need,
                    &mut read_off,
                    &mut read_buf,
                    &mut seg_bytes,
                )?;
            }
            env.close(fid)?;

            match check_batch(&seg_bytes, None, 1) {
                BatchCheck::Valid { header, .. } => {
                    max_seen_seg_id = max_seen_seg_id.max(header.segment_id);
                    non_empty_files.push((header.batch_seq, header.segment_id, file_id_hint, path));
                }
                BatchCheck::EmptyTail => clean_empty.push(path),
                BatchCheck::StaleTail | BatchCheck::TornTail => torn_empty.push(path),
            }
        }
        non_empty_files.sort_by_key(|(bseq, sid, hint, _)| (*bseq, *sid, *hint));

        let mut recovered_records: Vec<WalRecord> = Vec::new();
        let mut record_pos: BTreeMap<(TabletId, Lsn), usize> = BTreeMap::new();
        let mut tablet_index: BTreeMap<TabletId, BTreeMap<Lsn, WalLocation>> = BTreeMap::new();
        let mut scanned: BTreeMap<u64, ScannedSegment> = BTreeMap::new();
        let mut last_batch_seq = 0u64;
        let mut max_lsn = 0u64;

        for (_, seg_id, _, path) in non_empty_files {
            let fid = env.open_direct(&path, 0)?;
            let file_len = env.file_len(fid)? as usize;
            seg_bytes.clear();
            let mut read_off = 0u64;

            let mut seg = ScannedSegment {
                id: seg_id,
                path,
                valid_end_offset: 0,
                had_torn_tail: false,
                total_bytes: 0,
                live_bytes: 0,
                live_records: 0,
            };

            let mut cursor = 0usize;
            let mut batch_decoded = Vec::new();
            while cursor < file_len {
                let min_target = (cursor + SECTOR_SIZE).min(file_len);
                read_more(
                    &mut env,
                    fid,
                    file_len,
                    min_target,
                    &mut read_off,
                    &mut read_buf,
                    &mut seg_bytes,
                )?;
                if cursor >= seg_bytes.len() {
                    break;
                }
                if let Some(need) = peek_batch_aligned_len(&seg_bytes[cursor..])
                    && cursor + need <= file_len
                {
                    read_more(
                        &mut env,
                        fid,
                        file_len,
                        cursor + need,
                        &mut read_off,
                        &mut read_buf,
                        &mut seg_bytes,
                    )?;
                }

                match check_batch(&seg_bytes[cursor..], Some(seg_id), last_batch_seq + 1) {
                    BatchCheck::EmptyTail | BatchCheck::StaleTail => break,
                    BatchCheck::TornTail => {
                        seg.had_torn_tail = true;
                        break;
                    }
                    BatchCheck::Valid {
                        header,
                        total_aligned_len,
                    } => {
                        batch_decoded.clear();
                        let body_start = cursor + BATCH_HEADER_SIZE;
                        let body_end = body_start + header.byte_len as usize;
                        let body = &seg_bytes[body_start..body_end];
                        let mut rel = 0usize;
                        let mut batch_ok = true;
                        for _ in 0..header.record_count {
                            match decode_record(&body[rel..]) {
                                Ok((rec, stride)) => {
                                    batch_decoded.push((rec, rel, stride));
                                    rel += stride;
                                }
                                Err(_) => {
                                    batch_ok = false;
                                    break;
                                }
                            }
                        }
                        if !batch_ok || rel != body.len() {
                            seg.had_torn_tail = true;
                            break;
                        }

                        last_batch_seq = header.batch_seq;
                        for (rec, rel_off, stride) in batch_decoded.drain(..) {
                            max_lsn = max_lsn.max(rec.tablet_lsn.0);
                            let loc = WalLocation {
                                segment_id: seg_id,
                                offset: (body_start + rel_off) as u64,
                                len: stride as u32,
                            };
                            seg.total_bytes += stride as u64;
                            seg.live_bytes += stride as u64;
                            seg.live_records += 1;

                            let prev = tablet_index
                                .entry(rec.tablet_id)
                                .or_default()
                                .insert(rec.tablet_lsn, loc);
                            if let Some(old_loc) = prev {
                                if old_loc.segment_id == seg_id {
                                    seg.live_bytes =
                                        seg.live_bytes.saturating_sub(old_loc.len as u64);
                                    seg.live_records = seg.live_records.saturating_sub(1);
                                } else if let Some(old_seg) = scanned.get_mut(&old_loc.segment_id) {
                                    old_seg.live_bytes =
                                        old_seg.live_bytes.saturating_sub(old_loc.len as u64);
                                    old_seg.live_records = old_seg.live_records.saturating_sub(1);
                                }
                            }

                            let key = (rec.tablet_id, rec.tablet_lsn);
                            if let Some(&idx) = record_pos.get(&key) {
                                recovered_records[idx] = rec;
                            } else {
                                record_pos.insert(key, recovered_records.len());
                                recovered_records.push(rec);
                            }
                        }

                        cursor += total_aligned_len;
                        seg.valid_end_offset = cursor as u64;
                    }
                }
            }
            env.close(fid)?;

            scanned.insert(seg_id, seg);
        }

        for bad_path in torn_empty {
            env.unlink(&bad_path)?;
        }

        let mut ordered: Vec<ScannedSegment> = scanned.into_values().collect();
        while let Some(last) = ordered.last() {
            if last.valid_end_offset == 0 {
                let empty = ordered.pop().unwrap();
                if !empty.had_torn_tail {
                    clean_empty.push(empty.path);
                } else {
                    env.unlink(&empty.path)?;
                }
            } else {
                break;
            }
        }

        let mut sealed_segments = BTreeMap::new();
        let mut active_segment: Option<ActiveSegment> = None;
        let mut next_segment_id = max_seen_seg_id + 1;

        if let Some(last) = ordered.pop() {
            for seg in ordered {
                if seg.valid_end_offset == 0 {
                    env.unlink(&seg.path)?;
                    continue;
                }
                sealed_segments.insert(
                    seg.id,
                    SealedSegment {
                        id: seg.id,
                        file_id: None,
                        path: seg.path,
                        total_bytes: seg.total_bytes,
                        live_bytes: seg.live_bytes,
                        live_records: seg.live_records,
                    },
                );
            }
            if !last.had_torn_tail && last.valid_end_offset < config.segment_size {
                let fid = env.open_direct(&last.path, config.segment_size)?;
                active_segment = Some(ActiveSegment {
                    id: last.id,
                    file_id: fid,
                    path: last.path,
                    write_offset: last.valid_end_offset,
                    total_bytes: last.total_bytes,
                    live_bytes: last.live_bytes,
                    live_records: last.live_records,
                });
            } else {
                sealed_segments.insert(
                    last.id,
                    SealedSegment {
                        id: last.id,
                        file_id: None,
                        path: last.path,
                        total_bytes: last.total_bytes,
                        live_bytes: last.live_bytes,
                        live_records: last.live_records,
                    },
                );
            }
        }

        let active_segment = match active_segment {
            Some(seg) => seg,
            None => {
                let id = next_segment_id;
                next_segment_id += 1;
                let path = clean_empty.pop().unwrap_or_else(|| segment_path(&dir, id));
                let file_id = env.open_direct(&path, config.segment_size)?;
                ActiveSegment {
                    id,
                    file_id,
                    path,
                    write_offset: 0,
                    total_bytes: 0,
                    live_bytes: 0,
                    live_records: 0,
                }
            }
        };

        let mut recycled_slots: Vec<Option<(BlockFileId, PathBuf)>> =
            vec![None; MAX_RECYCLED_SLOTS];
        let mut slot_free_mask = 0u64;
        for empty_path in clean_empty {
            let slot = (!slot_free_mask).trailing_zeros() as usize;
            if slot < MAX_RECYCLED_SLOTS {
                let fid = env.open_direct(&empty_path, config.segment_size)?;
                recycled_slots[slot] = Some((fid, empty_path));
                slot_free_mask |= 1u64 << slot;
            } else {
                env.unlink(&empty_path)?;
            }
        }

        let mut wal = Self {
            env,
            dir,
            config,
            active_segment,
            next_prealloc_segment: None,
            sealed_segments,
            open_sealed_order: VecDeque::new(),
            recycled_slots,
            slot_free_mask,
            next_segment_id,
            next_batch_seq: last_batch_seq + 1,
            next_lsn: max_lsn + 1,
            pending_max_lsn: max_lsn,
            flushed_lsn: max_lsn,
            synced_lsn: max_lsn,
            has_unsynced_active: false,
            batch_buf: AlignedBuf::new_zeroed(config.batch_buf_size, SECTOR_SIZE),
            batch_pos: BATCH_HEADER_SIZE,
            pending_entries: Vec::with_capacity(256),
            read_buf,
            tablet_index,
            tablet_checkpoints: BTreeMap::new(),
        };

        if wal.active_segment.write_offset >= (wal.config.segment_size * 4) / 5 {
            wal.preallocate_next_segment()?;
        }

        Ok((wal, recovered_records))
    }

    pub fn append_record(&mut self, rec: &WalRecord) -> Lsn {
        let effective_lsn = if rec.tablet_lsn.0 == 0 {
            let assigned = Lsn(self.next_lsn);
            self.next_lsn += 1;
            assigned
        } else {
            if rec.tablet_lsn.0 >= self.next_lsn {
                self.next_lsn = rec.tablet_lsn.0 + 1;
            }
            rec.tablet_lsn
        };

        let stride = encoded_record_len(rec.payload.len());
        let needed = align_up(self.batch_pos + stride, SECTOR_SIZE);
        if needed > self.batch_buf.len() {
            let new_cap = needed.max(self.batch_buf.len() * 2);
            let mut grown = AlignedBuf::new_zeroed(new_cap, SECTOR_SIZE);
            grown[..self.batch_pos].copy_from_slice(&self.batch_buf[..self.batch_pos]);
            self.batch_buf = grown;
        }

        let rel_offset = self.batch_pos;
        let written = encode_record_into(&mut self.batch_buf[rel_offset..], rec, effective_lsn);
        debug_assert_eq!(written, stride);
        self.batch_pos += written;

        self.pending_entries.push(PendingEntry {
            tablet_id: rec.tablet_id,
            tablet_lsn: effective_lsn,
            rel_offset,
            len: written as u32,
        });
        if effective_lsn.0 > self.pending_max_lsn {
            self.pending_max_lsn = effective_lsn.0;
        }

        effective_lsn
    }

    pub fn flush_group_commit(&mut self, sync: bool) -> Result<Lsn> {
        if self.pending_entries.is_empty() {
            if sync && self.has_unsynced_active {
                self.env.fdatasync(self.active_segment.file_id)?;
                self.has_unsynced_active = false;
                self.synced_lsn = self.synced_lsn.max(self.flushed_lsn);
            }
            return Ok(Lsn(self.flushed_lsn));
        }

        let body_len = self.batch_pos - BATCH_HEADER_SIZE;
        let record_count = self.pending_entries.len() as u32;
        let write_len = align_up(self.batch_pos, SECTOR_SIZE);

        if self.active_segment.write_offset > 0
            && self.active_segment.write_offset + (write_len as u64) > self.config.segment_size
        {
            self.rollover_segment()?;
        }

        let batch_seq = self.next_batch_seq;
        let aligned_len = finalize_batch(
            &mut self.batch_buf[..write_len],
            self.active_segment.id,
            batch_seq,
            body_len,
            record_count,
        );
        debug_assert_eq!(aligned_len, write_len);

        let batch_offset = self.active_segment.write_offset;
        if sync {
            self.env.write_batch_and_sync(
                self.active_segment.file_id,
                &[(batch_offset, &self.batch_buf[..write_len])],
            )?;
            self.has_unsynced_active = false;
        } else {
            self.env.write_at(
                self.active_segment.file_id,
                batch_offset,
                &self.batch_buf,
                write_len,
            )?;
            self.has_unsynced_active = true;
        }

        self.next_batch_seq += 1;
        self.active_segment.write_offset += write_len as u64;
        let active_id = self.active_segment.id;

        for entry in self.pending_entries.drain(..) {
            let loc = WalLocation {
                segment_id: active_id,
                offset: batch_offset + entry.rel_offset as u64,
                len: entry.len,
            };
            self.active_segment.total_bytes += entry.len as u64;
            self.active_segment.live_bytes += entry.len as u64;
            self.active_segment.live_records += 1;

            let prev = self
                .tablet_index
                .entry(entry.tablet_id)
                .or_default()
                .insert(entry.tablet_lsn, loc);
            if let Some(old_loc) = prev {
                decrement_live(
                    &mut self.active_segment,
                    &mut self.sealed_segments,
                    old_loc.segment_id,
                    old_loc.len as u64,
                );
            }
        }

        self.batch_pos = BATCH_HEADER_SIZE;
        self.flushed_lsn = self.flushed_lsn.max(self.pending_max_lsn);
        if sync {
            self.synced_lsn = self.synced_lsn.max(self.flushed_lsn);
        }

        if self.next_prealloc_segment.is_none()
            && self.active_segment.write_offset >= (self.config.segment_size * 4) / 5
        {
            self.preallocate_next_segment()?;
        }

        Ok(Lsn(self.flushed_lsn))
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
        let locs: Vec<WalLocation> = match self.tablet_index.get(&tablet) {
            Some(map) => map.range(from_lsn..=to_lsn).map(|(_, loc)| *loc).collect(),
            None => return Ok(Vec::new()),
        };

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

    pub fn gc_before(&mut self, checkpoints: &[(TabletId, Lsn)]) -> Result<usize> {
        if !self.pending_entries.is_empty() {
            self.flush_group_commit(true)?;
        }

        for &(tablet_id, ckpt_lsn) in checkpoints {
            let entry = self.tablet_checkpoints.entry(tablet_id).or_insert(Lsn(0));
            if ckpt_lsn > *entry {
                *entry = ckpt_lsn;
            }
            let effective_ckpt = *entry;
            if let Some(map) = self.tablet_index.get_mut(&tablet_id) {
                let keep = if effective_ckpt.0 == u64::MAX {
                    BTreeMap::new()
                } else {
                    map.split_off(&Lsn(effective_ckpt.0 + 1))
                };
                let pruned = std::mem::replace(map, keep);
                let is_empty = map.is_empty();
                for (_, loc) in pruned {
                    decrement_live(
                        &mut self.active_segment,
                        &mut self.sealed_segments,
                        loc.segment_id,
                        loc.len as u64,
                    );
                }
                if is_empty {
                    self.tablet_index.remove(&tablet_id);
                }
            }
        }

        let candidates: Vec<u64> = self
            .sealed_segments
            .values()
            .filter(|seg| {
                seg.live_records == 0
                    || (seg.live_bytes as f64) / (seg.total_bytes.max(1) as f64)
                        < self.config.gc_live_ratio_threshold
            })
            .map(|seg| seg.id)
            .collect();

        let mut reclaimed = 0usize;
        for seg_id in candidates {
            let mut survivors: Vec<WalLocation> = Vec::new();
            for map in self.tablet_index.values() {
                for &loc in map.values() {
                    if loc.segment_id == seg_id {
                        survivors.push(loc);
                    }
                }
            }
            survivors.sort_by_key(|loc| loc.offset);

            if !survivors.is_empty() {
                let mut records = Vec::with_capacity(survivors.len());
                for loc in survivors {
                    records.push(self.read_location(loc)?);
                }
                for rec in &records {
                    let next_len = encoded_record_len(rec.payload.len());
                    let projected = align_up(self.batch_pos + next_len, SECTOR_SIZE);
                    if !self.pending_entries.is_empty()
                        && (projected > self.config.batch_buf_size
                            || (self.active_segment.write_offset > 0
                                && self.active_segment.write_offset + projected as u64
                                    > self.config.segment_size))
                    {
                        self.flush_group_commit(true)?;
                    }
                    self.append_record(rec);
                }
                self.flush_group_commit(true)?;
            }

            if let Some(old_seg) = self.sealed_segments.remove(&seg_id) {
                let free_slot = (!self.slot_free_mask).trailing_zeros() as usize;
                if free_slot < MAX_RECYCLED_SLOTS {
                    let fid = match old_seg.file_id {
                        Some(fid) => {
                            if let Some(pos) =
                                self.open_sealed_order.iter().position(|&id| id == seg_id)
                            {
                                self.open_sealed_order.remove(pos);
                            }
                            fid
                        }
                        None => self.env.open_direct(&old_seg.path, 0)?,
                    };
                    self.env.write_batch_and_sync(fid, &[(0, &ZERO_SECTOR)])?;
                    self.recycled_slots[free_slot] = Some((fid, old_seg.path));
                    self.slot_free_mask |= 1u64 << free_slot;
                } else {
                    if let Some(fid) = old_seg.file_id {
                        self.env.close(fid)?;
                        if let Some(pos) =
                            self.open_sealed_order.iter().position(|&id| id == seg_id)
                        {
                            self.open_sealed_order.remove(pos);
                        }
                    }
                    self.env.unlink(&old_seg.path)?;
                }
                reclaimed += 1;
            }
        }

        Ok(reclaimed)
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
        self.tablet_index.get(&tablet)?.get(&lsn).copied()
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

    fn acquire_or_create_segment(&mut self) -> Result<PreallocSegment> {
        let id = self.next_segment_id;
        self.next_segment_id += 1;
        if self.slot_free_mask != 0 {
            let slot = self.slot_free_mask.trailing_zeros() as usize;
            self.slot_free_mask &= !(1u64 << slot);
            if let Some((file_id, path)) = self.recycled_slots[slot].take() {
                return Ok(PreallocSegment { id, file_id, path });
            }
        }
        let path = segment_path(&self.dir, id);
        let file_id = self.env.open_direct(&path, self.config.segment_size)?;
        Ok(PreallocSegment { id, file_id, path })
    }

    fn preallocate_next_segment(&mut self) -> Result<()> {
        let pre = self.acquire_or_create_segment()?;
        self.next_prealloc_segment = Some(pre);
        Ok(())
    }

    fn rollover_segment(&mut self) -> Result<()> {
        if self.has_unsynced_active {
            self.env.fdatasync(self.active_segment.file_id)?;
            self.has_unsynced_active = false;
            self.synced_lsn = self.synced_lsn.max(self.flushed_lsn);
        }

        let next = match self.next_prealloc_segment.take() {
            Some(pre) => pre,
            None => self.acquire_or_create_segment()?,
        };

        let new_active = ActiveSegment {
            id: next.id,
            file_id: next.file_id,
            path: next.path,
            write_offset: 0,
            total_bytes: 0,
            live_bytes: 0,
            live_records: 0,
        };
        let old = std::mem::replace(&mut self.active_segment, new_active);

        let keep_open = if self.open_sealed_order.len() < MAX_OPEN_SEALED {
            self.open_sealed_order.push_back(old.id);
            Some(old.file_id)
        } else {
            self.env.close(old.file_id)?;
            None
        };

        self.sealed_segments.insert(
            old.id,
            SealedSegment {
                id: old.id,
                file_id: keep_open,
                path: old.path,
                total_bytes: old.total_bytes,
                live_bytes: old.live_bytes,
                live_records: old.live_records,
            },
        );
        Ok(())
    }

    fn ensure_segment_open(&mut self, segment_id: u64) -> Result<BlockFileId> {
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

    fn read_location(&mut self, loc: WalLocation) -> Result<WalRecord> {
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

fn read_more<E: StorageEnv>(
    env: &mut E,
    fid: BlockFileId,
    file_len: usize,
    target_len: usize,
    read_off: &mut u64,
    read_buf: &mut AlignedBuf,
    out: &mut Vec<u8>,
) -> Result<()> {
    let want = target_len.min(file_len);
    while out.len() < want && (*read_off as usize) < file_len {
        let n = env.read_at(fid, *read_off, read_buf)?;
        if n == 0 {
            break;
        }
        let take = n.min(file_len - (*read_off as usize));
        out.extend_from_slice(&read_buf[..take]);
        *read_off += take as u64;
        if take < read_buf.len() {
            break;
        }
    }
    Ok(())
}

fn decrement_live(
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

fn segment_path(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("wal-{id:016x}.seg"))
}

fn parse_segment_id(name: &str) -> Option<u64> {
    if let Some(hex) = name
        .strip_prefix("wal-")
        .and_then(|s| s.strip_suffix(".seg"))
    {
        if hex.len() != 16 {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    if let Some(slot_str) = name
        .strip_prefix("wal_slot_")
        .and_then(|s| s.strip_suffix(".seg"))
        && slot_str.parse::<u32>().is_ok()
    {
        return Some(0);
    }
    None
}
