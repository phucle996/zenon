use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;

use zenon_core::{AlignedBuf, BlockFileId, Lsn, Result, SECTOR_SIZE, StorageEnv, TabletId};

use crate::format::{
    BATCH_HEADER_SIZE, BatchCheck, WalRecord, check_batch, decode_record, peek_batch_aligned_len,
};

use super::{
    ActiveSegment, CoreWal, MAX_RECYCLED_SLOTS, READ_WINDOW_SIZE, SealedSegment, WalConfig,
    WalLocation, segment_path,
};

struct ScannedSegment {
    id: u64,
    path: PathBuf,
    valid_end_offset: u64,
    had_torn_tail: bool,
    total_bytes: u64,
    live_bytes: u64,
    live_records: u32,
}

impl<E: StorageEnv> CoreWal<E> {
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
