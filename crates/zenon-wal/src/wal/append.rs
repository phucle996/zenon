use std::collections::BTreeMap;

use zenon_core::{AlignedBuf, Lsn, Result, SECTOR_SIZE, StorageEnv, TabletId, align_up};

use crate::format::{
    BATCH_HEADER_SIZE, WalRecord, WalRecordMeta, encode_record_parts_into, encoded_record_len,
    finalize_batch,
};

use super::{
    ActiveSegment, CoreWal, MAX_OPEN_SEALED, MAX_RECYCLED_SLOTS, PendingEntry, PreallocSegment,
    SealedSegment, WalLocation, ZERO_SECTOR, decrement_live, segment_path,
};

impl<E: StorageEnv> CoreWal<E> {
    pub fn append_record(&mut self, rec: &WalRecord) -> Lsn {
        self.append_record_parts(
            WalRecordMeta {
                kind: rec.kind,
                tablet_id: rec.tablet_id,
                raft_term: rec.raft_term,
                tablet_lsn: rec.tablet_lsn,
                tx_id: rec.tx_id,
            },
            &[],
            &rec.payload,
        )
    }

    pub(crate) fn append_record_parts(
        &mut self,
        meta: WalRecordMeta,
        prefix: &[u8],
        payload: &[u8],
    ) -> Lsn {
        let effective_lsn = if meta.tablet_lsn.0 == 0 {
            let assigned = Lsn(self.next_lsn);
            self.next_lsn += 1;
            assigned
        } else {
            if meta.tablet_lsn.0 >= self.next_lsn {
                self.next_lsn = meta.tablet_lsn.0 + 1;
            }
            meta.tablet_lsn
        };

        let stride = encoded_record_len(prefix.len() + payload.len());
        if self.batch_pos + stride > self.batch_buf.len() {
            let needed = align_up(self.batch_pos + stride, SECTOR_SIZE);
            let new_cap = needed.max(self.batch_buf.len() * 2);
            let mut grown = AlignedBuf::new_zeroed(new_cap, SECTOR_SIZE);
            grown[..self.batch_pos].copy_from_slice(&self.batch_buf[..self.batch_pos]);
            self.batch_buf = grown;
        }

        let rel_offset = self.batch_pos;
        let written = encode_record_parts_into(
            &mut self.batch_buf[rel_offset..],
            meta,
            effective_lsn,
            prefix,
            payload,
        );
        debug_assert_eq!(written, stride);
        self.batch_pos += written;

        self.pending_entries.push(PendingEntry {
            tablet_lsn: effective_lsn,
            tablet_id: meta.tablet_id,
            rel_offset: rel_offset as u32,
            len: written as u32,
        });
        if effective_lsn.0 > self.pending_max_lsn {
            self.pending_max_lsn = effective_lsn.0;
        }

        effective_lsn
    }

    pub fn discard_pending(&mut self) {
        self.pending_entries.clear();
        self.batch_pos = BATCH_HEADER_SIZE;
        self.pending_max_lsn = self.flushed_lsn;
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

    pub(super) fn acquire_or_create_segment(&mut self) -> Result<PreallocSegment> {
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

    pub(super) fn preallocate_next_segment(&mut self) -> Result<()> {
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
}
