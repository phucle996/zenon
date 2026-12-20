use std::collections::BTreeMap;
use std::path::Path;

use zenon_core::{Result, SECTOR_SIZE};

use super::sector::{RingRecordKind, parse_sector_header};
use super::{
    CHUNK_FLAG_FIRST, CHUNK_FLAG_LAST, REC_CHECKPOINT_SIZE, REC_CHUNK_HDR_SIZE, REC_DATA_HDR_SIZE,
    REC_TAG_CHECKPOINT, REC_TAG_DATA, REC_TAG_RAFT_TRUNCATE, REC_TAG_WAL_CHUNK, REC_TRUNCATE_SIZE,
    RING_SECTOR_HEADER_SIZE, SEC_FLAG_BATCH_END, SEC_FLAG_BATCH_START,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveredSlot {
    pub segment_gen: u64,
    pub valid_sectors: u32,
    pub had_torn_tail: bool,
    pub raw_records: Vec<RingRecordKind>,
    pub records: Vec<RingRecordKind>,
    pub checkpoints: Vec<(u64, u64)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveredCoreWal {
    pub max_segment_gen: u64,
    pub recovered_slots: usize,
    pub had_torn_tail: bool,
    pub records: Vec<RingRecordKind>,
    pub checkpoints: Vec<(u64, u64)>,
}

fn decode_batch_records(buf: &[u8], out: &mut Vec<RingRecordKind>) -> bool {
    let mut off = 0usize;
    let start_len = out.len();
    while off < buf.len() {
        let tag = buf[off];
        match tag {
            REC_TAG_DATA => {
                if off + REC_DATA_HDR_SIZE > buf.len() {
                    out.truncate(start_len);
                    return false;
                }
                let tablet_id = u64::from_le_bytes(buf[off + 1..off + 9].try_into().unwrap());
                let raft_term = u64::from_le_bytes(buf[off + 9..off + 17].try_into().unwrap());
                let tablet_lsn = u64::from_le_bytes(buf[off + 17..off + 25].try_into().unwrap());
                let hlc_ts = u64::from_le_bytes(buf[off + 25..off + 33].try_into().unwrap());
                let tx_id = u64::from_le_bytes(buf[off + 33..off + 41].try_into().unwrap());
                let plen = u32::from_le_bytes(buf[off + 41..off + 45].try_into().unwrap()) as usize;
                let pstart = off + REC_DATA_HDR_SIZE;
                let pend = match pstart.checked_add(plen) {
                    Some(end) if end <= buf.len() => end,
                    _ => {
                        out.truncate(start_len);
                        return false;
                    }
                };
                out.push(RingRecordKind::Data {
                    tablet_id,
                    raft_term,
                    tablet_lsn,
                    hlc_ts,
                    tx_id,
                    payload: buf[pstart..pend].to_vec(),
                });
                off = pend;
            }
            REC_TAG_WAL_CHUNK => {
                if off + REC_CHUNK_HDR_SIZE > buf.len() {
                    out.truncate(start_len);
                    return false;
                }
                let tx_id = u64::from_le_bytes(buf[off + 1..off + 9].try_into().unwrap());
                let hlc_ts = u64::from_le_bytes(buf[off + 9..off + 17].try_into().unwrap());
                let chunk_idx = u32::from_le_bytes(buf[off + 17..off + 21].try_into().unwrap());
                let chunk_flags = buf[off + 21];
                let plen = u32::from_le_bytes(buf[off + 22..off + 26].try_into().unwrap()) as usize;
                let pstart = off + REC_CHUNK_HDR_SIZE;
                let pend = match pstart.checked_add(plen) {
                    Some(end) if end <= buf.len() => end,
                    _ => {
                        out.truncate(start_len);
                        return false;
                    }
                };
                out.push(RingRecordKind::WalChunk {
                    tx_id,
                    hlc_ts,
                    chunk_idx,
                    chunk_flags,
                    payload: buf[pstart..pend].to_vec(),
                });
                off = pend;
            }
            REC_TAG_RAFT_TRUNCATE => {
                if off + REC_TRUNCATE_SIZE > buf.len() {
                    out.truncate(start_len);
                    return false;
                }
                let tablet_id = u64::from_le_bytes(buf[off + 1..off + 9].try_into().unwrap());
                let new_term = u64::from_le_bytes(buf[off + 9..off + 17].try_into().unwrap());
                let keep_lsn = u64::from_le_bytes(buf[off + 17..off + 25].try_into().unwrap());
                let hlc_ts = u64::from_le_bytes(buf[off + 25..off + 33].try_into().unwrap());
                out.push(RingRecordKind::RaftTruncate {
                    tablet_id,
                    new_term,
                    keep_lsn,
                    hlc_ts,
                });
                off += REC_TRUNCATE_SIZE;
            }
            REC_TAG_CHECKPOINT => {
                if off + REC_CHECKPOINT_SIZE > buf.len() {
                    out.truncate(start_len);
                    return false;
                }
                let tablet_id = u64::from_le_bytes(buf[off + 1..off + 9].try_into().unwrap());
                let durable_lsn = u64::from_le_bytes(buf[off + 9..off + 17].try_into().unwrap());
                out.push(RingRecordKind::CheckpointMarker {
                    tablet_id,
                    durable_lsn,
                });
                off += REC_CHECKPOINT_SIZE;
            }
            _ => {
                out.truncate(start_len);
                return false;
            }
        }
    }
    true
}

fn finalize_recovered_records(raw: &[RingRecordKind]) -> (Vec<RingRecordKind>, Vec<(u64, u64)>) {
    struct ChunkAssembly {
        hlc_ts: u64,
        next_idx: u32,
        buf: Vec<u8>,
    }

    let mut out: Vec<RingRecordKind> = Vec::with_capacity(raw.len());
    let mut checkpoints: Vec<(u64, u64)> = Vec::new();
    let mut pending_chunks: BTreeMap<u64, ChunkAssembly> = BTreeMap::new();

    for rec in raw {
        match rec {
            RingRecordKind::Data { .. } => {
                out.push(rec.clone());
            }
            RingRecordKind::WalChunk {
                tx_id,
                hlc_ts,
                chunk_idx,
                chunk_flags,
                payload,
            } => {
                let is_first = (*chunk_flags & CHUNK_FLAG_FIRST) != 0;
                let is_last = (*chunk_flags & CHUNK_FLAG_LAST) != 0;
                if is_first && is_last {
                    if *chunk_idx == 0 {
                        pending_chunks.remove(tx_id);
                        out.push(RingRecordKind::WalChunk {
                            tx_id: *tx_id,
                            hlc_ts: *hlc_ts,
                            chunk_idx: 0,
                            chunk_flags: CHUNK_FLAG_FIRST | CHUNK_FLAG_LAST,
                            payload: payload.clone(),
                        });
                    }
                    continue;
                }
                if is_first {
                    if *chunk_idx == 0 {
                        pending_chunks.insert(
                            *tx_id,
                            ChunkAssembly {
                                hlc_ts: *hlc_ts,
                                next_idx: 1,
                                buf: payload.clone(),
                            },
                        );
                    }
                    continue;
                }
                if let Some(asm) = pending_chunks.get_mut(tx_id) {
                    if asm.next_idx != *chunk_idx {
                        pending_chunks.remove(tx_id);
                        continue;
                    }
                    asm.buf.extend_from_slice(payload);
                    asm.next_idx += 1;
                    if is_last && let Some(done) = pending_chunks.remove(tx_id) {
                        out.push(RingRecordKind::WalChunk {
                            tx_id: *tx_id,
                            hlc_ts: done.hlc_ts,
                            chunk_idx: 0,
                            chunk_flags: CHUNK_FLAG_FIRST | CHUNK_FLAG_LAST,
                            payload: done.buf,
                        });
                    }
                }
            }
            RingRecordKind::RaftTruncate {
                tablet_id,
                keep_lsn,
                ..
            } => {
                out.retain(|r| match r {
                    RingRecordKind::Data {
                        tablet_id: tid,
                        tablet_lsn,
                        ..
                    } => !(*tid == *tablet_id && *tablet_lsn > *keep_lsn),
                    _ => true,
                });
            }
            RingRecordKind::CheckpointMarker {
                tablet_id,
                durable_lsn,
            } => {
                checkpoints.push((*tablet_id, *durable_lsn));
                out.push(rec.clone());
            }
        }
    }

    (out, checkpoints)
}

pub fn recover_ring_slot_bytes(slot_bytes: &[u8], expected_min_gen: u64) -> RecoveredSlot {
    if slot_bytes.len() < SECTOR_SIZE {
        return RecoveredSlot::default();
    }
    let sec0 = &slot_bytes[0..SECTOR_SIZE];
    let Some((active_gen, seq0, _, _)) = parse_sector_header(sec0) else {
        let had_torn_tail = sec0.iter().any(|&b| b != 0);
        return RecoveredSlot {
            had_torn_tail,
            ..RecoveredSlot::default()
        };
    };
    if seq0 != 0 || active_gen < expected_min_gen {
        return RecoveredSlot::default();
    }

    let max_sectors = slot_bytes.len() / SECTOR_SIZE;
    let mut raw_records = Vec::new();
    let mut batch_buf = Vec::new();
    let mut in_batch = false;
    let mut valid_sectors = 0u32;
    let mut had_torn_tail = false;

    for seq in 0..max_sectors {
        let off = seq * SECTOR_SIZE;
        let sec = &slot_bytes[off..off + SECTOR_SIZE];
        let Some((seg_gen, sec_seq, used_bytes, flags)) = parse_sector_header(sec) else {
            if in_batch || sec.iter().any(|&b| b != 0) {
                had_torn_tail = true;
            }
            break;
        };
        if seg_gen != active_gen || sec_seq != (seq as u32) {
            if in_batch {
                had_torn_tail = true;
            }
            break;
        }

        let is_start = (flags & SEC_FLAG_BATCH_START) != 0;
        let is_end = (flags & SEC_FLAG_BATCH_END) != 0;
        if is_start {
            if in_batch {
                had_torn_tail = true;
                break;
            }
            in_batch = true;
            batch_buf.clear();
        } else if !in_batch {
            had_torn_tail = true;
            break;
        }

        batch_buf.extend_from_slice(
            &sec[RING_SECTOR_HEADER_SIZE..RING_SECTOR_HEADER_SIZE + (used_bytes as usize)],
        );

        if is_end {
            if !decode_batch_records(&batch_buf, &mut raw_records) {
                had_torn_tail = true;
                break;
            }
            valid_sectors = (seq as u32) + 1;
            in_batch = false;
            batch_buf.clear();
        }
    }

    if in_batch {
        had_torn_tail = true;
    }

    let (records, checkpoints) = finalize_recovered_records(&raw_records);
    RecoveredSlot {
        segment_gen: active_gen,
        valid_sectors,
        had_torn_tail,
        raw_records,
        records,
        checkpoints,
    }
}

pub fn recover_ring_slots(slots: &[&[u8]]) -> RecoveredCoreWal {
    let mut per_slot: Vec<RecoveredSlot> = Vec::with_capacity(slots.len());
    let mut had_torn_tail = false;
    for &bytes in slots {
        let r = recover_ring_slot_bytes(bytes, 1);
        had_torn_tail |= r.had_torn_tail;
        if r.segment_gen > 0 {
            per_slot.push(r);
        }
    }
    per_slot.sort_by_key(|s| s.segment_gen);

    let max_segment_gen = per_slot.last().map_or(0, |s| s.segment_gen);
    let recovered_slots = per_slot.len();
    let mut combined_raw = Vec::new();
    for s in per_slot {
        combined_raw.extend(s.raw_records);
    }
    let (records, checkpoints) = finalize_recovered_records(&combined_raw);
    RecoveredCoreWal {
        max_segment_gen,
        recovered_slots,
        had_torn_tail,
        records,
        checkpoints,
    }
}

pub fn recover_ring_wal_dir(
    dir: &Path,
    core_id: u16,
    num_segments: usize,
) -> Result<RecoveredCoreWal> {
    let mut buffers = Vec::with_capacity(num_segments);
    for idx in 0..num_segments {
        let path = dir.join(format!("wal_core_{core_id}_slot_{idx}.seg"));
        if !path.exists() {
            continue;
        }
        buffers.push(std::fs::read(&path)?);
    }
    let slices: Vec<&[u8]> = buffers.iter().map(Vec::as_slice).collect();
    Ok(recover_ring_slots(&slices))
}

#[inline]
fn hlc_sort_key(rec: &RingRecordKind) -> (u64, u64, u64, u8) {
    match rec {
        RingRecordKind::Data {
            tablet_lsn,
            hlc_ts,
            tx_id,
            ..
        } => (*hlc_ts, *tx_id, *tablet_lsn, 0),
        RingRecordKind::WalChunk {
            tx_id,
            hlc_ts,
            chunk_idx,
            ..
        } => (*hlc_ts, *tx_id, *chunk_idx as u64, 1),
        RingRecordKind::RaftTruncate {
            tablet_id,
            keep_lsn,
            hlc_ts,
            ..
        } => (*hlc_ts, *tablet_id, *keep_lsn, 2),
        RingRecordKind::CheckpointMarker {
            tablet_id,
            durable_lsn,
        } => (u64::MAX, *tablet_id, *durable_lsn, 3),
    }
}

pub fn recover_multi_core_hlc_ordered(
    per_core_records: Vec<Vec<RingRecordKind>>,
) -> Vec<RingRecordKind> {
    let total: usize = per_core_records.iter().map(Vec::len).sum();
    let mut merged = Vec::with_capacity(total);
    for core_recs in per_core_records {
        merged.extend(core_recs);
    }
    merged.sort_by_key(hlc_sort_key);
    merged
}

pub fn recover_ring_wal_multi_core(per_core_slots: &[Vec<Vec<u8>>]) -> Vec<RingRecordKind> {
    let mut per_core = Vec::with_capacity(per_core_slots.len());
    for core_slots in per_core_slots {
        let slices: Vec<&[u8]> = core_slots.iter().map(Vec::as_slice).collect();
        let rec = recover_ring_slots(&slices);
        per_core.push(rec.records);
    }
    recover_multi_core_hlc_ordered(per_core)
}
