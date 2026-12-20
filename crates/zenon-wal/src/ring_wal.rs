use std::collections::BTreeMap;
use std::ffi::CString;
use std::os::fd::RawFd;
use std::path::Path;

use io_uring::{IoUring, opcode, squeue, types};
use zenon_core::{AlignedBuf, Result, SECTOR_SIZE, ZenonError, crc32c, crc32c_append};

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn stream_sector_nt_avx2(dst: *mut u8, src: *const u8) {
    use std::arch::x86_64::{__m256i, _mm256_loadu_si256, _mm256_stream_si256};

    let mut offset = 0usize;
    while offset < SECTOR_SIZE {
        // SAFETY: caller verified dst/src cover SECTOR_SIZE bytes and dst is 32-byte aligned.
        unsafe {
            let v0 = _mm256_loadu_si256(src.add(offset).cast::<__m256i>());
            let v1 = _mm256_loadu_si256(src.add(offset + 32).cast::<__m256i>());
            let v2 = _mm256_loadu_si256(src.add(offset + 64).cast::<__m256i>());
            let v3 = _mm256_loadu_si256(src.add(offset + 96).cast::<__m256i>());
            _mm256_stream_si256(dst.add(offset).cast::<__m256i>(), v0);
            _mm256_stream_si256(dst.add(offset + 32).cast::<__m256i>(), v1);
            _mm256_stream_si256(dst.add(offset + 64).cast::<__m256i>(), v2);
            _mm256_stream_si256(dst.add(offset + 96).cast::<__m256i>(), v3);
        }
        offset += 128;
    }
}

#[inline(never)]
pub fn stream_sector_nt(dst_4k_aligned: &mut [u8], src_4k: &[u8]) {
    assert!(dst_4k_aligned.len() == SECTOR_SIZE && src_4k.len() == SECTOR_SIZE);
    assert!((dst_4k_aligned.as_ptr() as usize).is_multiple_of(32));

    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: lengths == SECTOR_SIZE, dst is 32B-aligned, AVX2 is enabled at compile time.
        unsafe {
            stream_sector_nt_avx2(dst_4k_aligned.as_mut_ptr(), src_4k.as_ptr());
        }
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "avx2")))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: lengths == SECTOR_SIZE, dst is 32B-aligned, runtime check confirmed AVX2.
            unsafe {
                stream_sector_nt_avx2(dst_4k_aligned.as_mut_ptr(), src_4k.as_ptr());
            }
        } else {
            dst_4k_aligned.copy_from_slice(src_4k);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        dst_4k_aligned.copy_from_slice(src_4k);
    }
}

#[inline(never)]
pub fn stream_sector_regular(dst: &mut [u8], src: &[u8]) {
    assert!(dst.len() == SECTOR_SIZE && src.len() == SECTOR_SIZE);
    dst.copy_from_slice(src);
}

#[inline(always)]
pub fn nt_sfence() {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: _mm_sfence is baseline SSE2 on all x86_64 processors.
    unsafe {
        std::arch::x86_64::_mm_sfence();
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
    }
}

pub const RING_SECTOR_MAGIC: u32 = 0x5A52_5737;
pub const RING_SECTOR_HEADER_SIZE: usize = 24;
pub const RING_SECTOR_PAYLOAD_CAP: usize = SECTOR_SIZE - RING_SECTOR_HEADER_SIZE;
pub const RING_FIXED_SLOTS: usize = 8;
pub const RING_SLOT_BUF_BYTES: usize = 512 * 1024;
pub const MAX_WAL_CHUNK_BYTES: usize = 256 * 1024;

pub const SEC_FLAG_BATCH_START: u16 = 1 << 0;
pub const SEC_FLAG_BATCH_END: u16 = 1 << 1;
pub const SEC_FLAG_HAS_TRUNCATE: u16 = 1 << 2;
pub const SEC_FLAG_HAS_CHUNK: u16 = 1 << 3;

pub const CHUNK_FLAG_FIRST: u8 = 1 << 0;
pub const CHUNK_FLAG_CONT: u8 = 1 << 1;
pub const CHUNK_FLAG_LAST: u8 = 1 << 2;

pub const TX_FLAG_DURABLE: u8 = 1 << 0;
pub const TX_FLAG_ABORTED: u8 = 1 << 1;

pub type TxDurabilityBits = u8;

const MAX_RING_SEGMENTS: usize = 64;
const RING_SQ_ENTRIES: u32 = 128;
const USER_DATA_LINKED_WRITE: u64 = 1u64 << 63;

const REC_TAG_DATA: u8 = 1;
const REC_TAG_WAL_CHUNK: u8 = 2;
const REC_TAG_RAFT_TRUNCATE: u8 = 3;
const REC_TAG_CHECKPOINT: u8 = 4;

const REC_DATA_HDR_SIZE: usize = 45;
const REC_CHUNK_HDR_SIZE: usize = 26;
const REC_TRUNCATE_SIZE: usize = 33;
const REC_CHECKPOINT_SIZE: usize = 17;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PendingTxHandle {
    pub tx_id: u64,
    pub hlc_ts: u64,
    pub batch_seq: u64,
    pub flags: TxDurabilityBits,
}

impl PendingTxHandle {
    #[inline(always)]
    pub const fn is_durable(self) -> bool {
        (self.flags & TX_FLAG_DURABLE) != 0
    }

    #[inline(always)]
    pub const fn is_aborted(self) -> bool {
        (self.flags & TX_FLAG_ABORTED) != 0
    }

    #[inline(always)]
    pub fn mark_durable(&mut self) {
        self.flags |= TX_FLAG_DURABLE;
    }

    #[inline(always)]
    pub fn mark_aborted(&mut self) {
        self.flags |= TX_FLAG_ABORTED;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RingRecordKind {
    Data {
        tablet_id: u64,
        raft_term: u64,
        tablet_lsn: u64,
        hlc_ts: u64,
        tx_id: u64,
        payload: Vec<u8>,
    },
    WalChunk {
        tx_id: u64,
        hlc_ts: u64,
        chunk_idx: u32,
        chunk_flags: u8,
        payload: Vec<u8>,
    },
    RaftTruncate {
        tablet_id: u64,
        new_term: u64,
        keep_lsn: u64,
        hlc_ts: u64,
    },
    CheckpointMarker {
        tablet_id: u64,
        durable_lsn: u64,
    },
}

pub fn encode_oversized_as_chunks(tx_id: u64, hlc_ts: u64, payload: &[u8]) -> Vec<RingRecordKind> {
    if payload.len() <= MAX_WAL_CHUNK_BYTES {
        return vec![RingRecordKind::WalChunk {
            tx_id,
            hlc_ts,
            chunk_idx: 0,
            chunk_flags: CHUNK_FLAG_FIRST | CHUNK_FLAG_LAST,
            payload: payload.to_vec(),
        }];
    }
    let total = payload.len().div_ceil(MAX_WAL_CHUNK_BYTES);
    let mut out = Vec::with_capacity(total);
    for (idx, slice) in payload.chunks(MAX_WAL_CHUNK_BYTES).enumerate() {
        let chunk_flags = if idx == 0 {
            CHUNK_FLAG_FIRST
        } else if idx + 1 == total {
            CHUNK_FLAG_LAST
        } else {
            CHUNK_FLAG_CONT
        };
        out.push(RingRecordKind::WalChunk {
            tx_id,
            hlc_ts,
            chunk_idx: idx as u32,
            chunk_flags,
            payload: slice.to_vec(),
        });
    }
    out
}

#[inline(always)]
fn encoded_ring_record_len(rec: &RingRecordKind) -> usize {
    match rec {
        RingRecordKind::Data { payload, .. } => REC_DATA_HDR_SIZE + payload.len(),
        RingRecordKind::WalChunk { payload, .. } => REC_CHUNK_HDR_SIZE + payload.len(),
        RingRecordKind::RaftTruncate { .. } => REC_TRUNCATE_SIZE,
        RingRecordKind::CheckpointMarker { .. } => REC_CHECKPOINT_SIZE,
    }
}

#[inline(always)]
pub fn batch_encoded_sectors(records: &[RingRecordKind]) -> usize {
    let mut total_bytes = 0usize;
    for rec in records {
        total_bytes += encoded_ring_record_len(rec);
    }
    total_bytes.div_ceil(RING_SECTOR_PAYLOAD_CAP).max(1)
}

pub fn encode_batch_into_sectors(
    segment_gen: u64,
    start_sector_seq: u32,
    records: &[RingRecordKind],
    l1_scratch: &mut [u8; SECTOR_SIZE],
    dst_buf: &mut [u8],
    use_nt: bool,
) -> Result<usize> {
    if segment_gen == 0 {
        return Err(ZenonError::InvalidArg("segment_gen must be > 0".into()));
    }
    if records.is_empty() {
        return Err(ZenonError::InvalidArg(
            "cannot encode empty ring wal batch".into(),
        ));
    }

    let mut total_payload_bytes = 0usize;
    let mut extra_flags = 0u16;
    for rec in records {
        total_payload_bytes += encoded_ring_record_len(rec);
        match rec {
            RingRecordKind::RaftTruncate { .. } => extra_flags |= SEC_FLAG_HAS_TRUNCATE,
            RingRecordKind::WalChunk { .. } => extra_flags |= SEC_FLAG_HAS_CHUNK,
            _ => {}
        }
    }

    let total_sectors = total_payload_bytes.div_ceil(RING_SECTOR_PAYLOAD_CAP).max(1);
    let total_disk_bytes = total_sectors
        .checked_mul(SECTOR_SIZE)
        .ok_or_else(|| ZenonError::InvalidArg("batch byte size overflow".into()))?;
    if total_disk_bytes > dst_buf.len() {
        return Err(ZenonError::Full(
            "batch exceeds destination fixed buffer capacity".into(),
        ));
    }
    if use_nt && !(dst_buf.as_ptr() as usize).is_multiple_of(32) {
        return Err(ZenonError::InvalidArg(
            "NT destination buffer must be 32-byte aligned".into(),
        ));
    }

    let mut sector_idx = 0usize;
    let mut pos = 0usize;

    let flush_sector = |sector_idx: &mut usize,
                        pos: &mut usize,
                        l1_scratch: &mut [u8; SECTOR_SIZE],
                        dst_buf: &mut [u8]| {
        let used = *pos;
        if used < RING_SECTOR_PAYLOAD_CAP {
            l1_scratch[RING_SECTOR_HEADER_SIZE + used..SECTOR_SIZE].fill(0);
        }
        let mut flags = extra_flags;
        if *sector_idx == 0 {
            flags |= SEC_FLAG_BATCH_START;
        }
        if *sector_idx + 1 == total_sectors {
            flags |= SEC_FLAG_BATCH_END;
        }
        let seq = start_sector_seq.wrapping_add(*sector_idx as u32);
        l1_scratch[0..4].copy_from_slice(&RING_SECTOR_MAGIC.to_le_bytes());
        l1_scratch[4..12].copy_from_slice(&segment_gen.to_le_bytes());
        l1_scratch[12..16].copy_from_slice(&seq.to_le_bytes());
        l1_scratch[16..18].copy_from_slice(&(used as u16).to_le_bytes());
        l1_scratch[18..20].copy_from_slice(&flags.to_le_bytes());
        let csum = crc32c_append(
            crc32c(&l1_scratch[0..20]),
            &l1_scratch[RING_SECTOR_HEADER_SIZE..RING_SECTOR_HEADER_SIZE + used],
        );
        l1_scratch[20..24].copy_from_slice(&csum.to_le_bytes());

        let dst_off = (*sector_idx) * SECTOR_SIZE;
        let dst_sec = &mut dst_buf[dst_off..dst_off + SECTOR_SIZE];
        if use_nt {
            stream_sector_nt(dst_sec, l1_scratch);
        } else {
            stream_sector_regular(dst_sec, l1_scratch);
        }
        *sector_idx += 1;
        *pos = 0;
    };

    let push_bytes = |mut src: &[u8],
                      sector_idx: &mut usize,
                      pos: &mut usize,
                      l1_scratch: &mut [u8; SECTOR_SIZE],
                      dst_buf: &mut [u8]| {
        while !src.is_empty() {
            let avail = RING_SECTOR_PAYLOAD_CAP - *pos;
            let take = avail.min(src.len());
            let dst_start = RING_SECTOR_HEADER_SIZE + *pos;
            l1_scratch[dst_start..dst_start + take].copy_from_slice(&src[..take]);
            *pos += take;
            src = &src[take..];
            if *pos == RING_SECTOR_PAYLOAD_CAP {
                flush_sector(sector_idx, pos, l1_scratch, dst_buf);
            }
        }
    };

    let mut hdr = [0u8; REC_DATA_HDR_SIZE];
    for rec in records {
        match rec {
            RingRecordKind::Data {
                tablet_id,
                raft_term,
                tablet_lsn,
                hlc_ts,
                tx_id,
                payload,
            } => {
                hdr[0] = REC_TAG_DATA;
                hdr[1..9].copy_from_slice(&tablet_id.to_le_bytes());
                hdr[9..17].copy_from_slice(&raft_term.to_le_bytes());
                hdr[17..25].copy_from_slice(&tablet_lsn.to_le_bytes());
                hdr[25..33].copy_from_slice(&hlc_ts.to_le_bytes());
                hdr[33..41].copy_from_slice(&tx_id.to_le_bytes());
                hdr[41..45].copy_from_slice(&(payload.len() as u32).to_le_bytes());
                push_bytes(
                    &hdr[..REC_DATA_HDR_SIZE],
                    &mut sector_idx,
                    &mut pos,
                    l1_scratch,
                    dst_buf,
                );
                push_bytes(payload, &mut sector_idx, &mut pos, l1_scratch, dst_buf);
            }
            RingRecordKind::WalChunk {
                tx_id,
                hlc_ts,
                chunk_idx,
                chunk_flags,
                payload,
            } => {
                hdr[0] = REC_TAG_WAL_CHUNK;
                hdr[1..9].copy_from_slice(&tx_id.to_le_bytes());
                hdr[9..17].copy_from_slice(&hlc_ts.to_le_bytes());
                hdr[17..21].copy_from_slice(&chunk_idx.to_le_bytes());
                hdr[21] = *chunk_flags;
                hdr[22..26].copy_from_slice(&(payload.len() as u32).to_le_bytes());
                push_bytes(
                    &hdr[..REC_CHUNK_HDR_SIZE],
                    &mut sector_idx,
                    &mut pos,
                    l1_scratch,
                    dst_buf,
                );
                push_bytes(payload, &mut sector_idx, &mut pos, l1_scratch, dst_buf);
            }
            RingRecordKind::RaftTruncate {
                tablet_id,
                new_term,
                keep_lsn,
                hlc_ts,
            } => {
                hdr[0] = REC_TAG_RAFT_TRUNCATE;
                hdr[1..9].copy_from_slice(&tablet_id.to_le_bytes());
                hdr[9..17].copy_from_slice(&new_term.to_le_bytes());
                hdr[17..25].copy_from_slice(&keep_lsn.to_le_bytes());
                hdr[25..33].copy_from_slice(&hlc_ts.to_le_bytes());
                push_bytes(
                    &hdr[..REC_TRUNCATE_SIZE],
                    &mut sector_idx,
                    &mut pos,
                    l1_scratch,
                    dst_buf,
                );
            }
            RingRecordKind::CheckpointMarker {
                tablet_id,
                durable_lsn,
            } => {
                hdr[0] = REC_TAG_CHECKPOINT;
                hdr[1..9].copy_from_slice(&tablet_id.to_le_bytes());
                hdr[9..17].copy_from_slice(&durable_lsn.to_le_bytes());
                push_bytes(
                    &hdr[..REC_CHECKPOINT_SIZE],
                    &mut sector_idx,
                    &mut pos,
                    l1_scratch,
                    dst_buf,
                );
            }
        }
    }

    if pos > 0 || sector_idx < total_sectors {
        flush_sector(&mut sector_idx, &mut pos, l1_scratch, dst_buf);
    }

    if use_nt {
        nt_sfence();
    }
    Ok(total_disk_bytes)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RingWalSlotState {
    pub slot_idx: usize,
    pub segment_gen: u64,
    pub write_sector_seq: u32,
    pub max_lsn: u64,
    pub free: bool,
}

pub struct RingSlotPool {
    num_slots: usize,
    slot_free_mask: u64,
    active_slot: usize,
    active_gen: u64,
    states: [RingWalSlotState; MAX_RING_SEGMENTS],
}

impl RingSlotPool {
    pub fn new(num_slots: usize) -> Result<Self> {
        Self::with_initial_gen(num_slots, 0, 1)
    }

    pub fn with_initial_gen(
        num_slots: usize,
        initial_slot: usize,
        initial_gen: u64,
    ) -> Result<Self> {
        if num_slots == 0 || num_slots > MAX_RING_SEGMENTS {
            return Err(ZenonError::InvalidArg("num_slots must be in 1..=64".into()));
        }
        if initial_slot >= num_slots || initial_gen == 0 {
            return Err(ZenonError::InvalidArg(
                "invalid initial_slot or initial_gen".into(),
            ));
        }
        let all_mask = if num_slots == 64 {
            u64::MAX
        } else {
            (1u64 << num_slots) - 1
        };
        let mut states = [RingWalSlotState::default(); MAX_RING_SEGMENTS];
        for (i, st) in states.iter_mut().enumerate().take(num_slots) {
            st.slot_idx = i;
            st.free = i != initial_slot;
        }
        states[initial_slot].segment_gen = initial_gen;
        states[initial_slot].free = false;
        Ok(Self {
            num_slots,
            slot_free_mask: all_mask & !(1u64 << initial_slot),
            active_slot: initial_slot,
            active_gen: initial_gen,
            states,
        })
    }

    #[inline(always)]
    pub fn num_slots(&self) -> usize {
        self.num_slots
    }

    #[inline(always)]
    pub fn free_mask(&self) -> u64 {
        self.slot_free_mask
    }

    #[inline(always)]
    pub fn active_slot(&self) -> usize {
        self.active_slot
    }

    #[inline(always)]
    pub fn active_gen(&self) -> u64 {
        self.active_gen
    }

    #[inline(always)]
    pub fn slot_state(&self, slot: usize) -> RingWalSlotState {
        self.states[slot]
    }

    #[inline(always)]
    pub fn occupied_slots(&self) -> usize {
        self.num_slots - (self.slot_free_mask.count_ones() as usize)
    }

    #[inline(always)]
    pub fn needs_tail_checkpoint(&self) -> bool {
        self.occupied_slots() * 4 >= self.num_slots * 3
    }

    #[inline(always)]
    pub fn acquire_next_slot(&mut self) -> Option<(usize, u64)> {
        if self.slot_free_mask == 0 {
            return None;
        }
        let slot = self.slot_free_mask.trailing_zeros() as usize;
        self.slot_free_mask &= !(1u64 << slot);
        self.active_gen += 1;
        self.active_slot = slot;
        self.states[slot] = RingWalSlotState {
            slot_idx: slot,
            segment_gen: self.active_gen,
            write_sector_seq: 0,
            max_lsn: 0,
            free: false,
        };
        Some((slot, self.active_gen))
    }

    #[inline(always)]
    pub fn mark_slot_free(&mut self, slot: usize) {
        if slot < self.num_slots && slot != self.active_slot {
            self.slot_free_mask |= 1u64 << slot;
            self.states[slot].free = true;
        }
    }

    #[inline(always)]
    pub fn record_active_progress(&mut self, next_sector_seq: u32, max_lsn: u64) {
        let st = &mut self.states[self.active_slot];
        st.write_sector_seq = next_sector_seq;
        if max_lsn > st.max_lsn {
            st.max_lsn = max_lsn;
        }
    }

    pub fn reclaim_checkpointed(&mut self, checkpoint_lsn: u64) -> usize {
        let mut reclaimed = 0usize;
        for s in 0..self.num_slots {
            if s == self.active_slot || self.states[s].free {
                continue;
            }
            if self.states[s].max_lsn > 0 && self.states[s].max_lsn <= checkpoint_lsn {
                self.slot_free_mask |= 1u64 << s;
                self.states[s].free = true;
                reclaimed += 1;
            }
        }
        reclaimed
    }

    pub fn set_existing_occupied(&mut self, slot: usize, segment_gen: u64) {
        if slot >= self.num_slots || slot == self.active_slot || segment_gen == 0 {
            return;
        }
        self.slot_free_mask &= !(1u64 << slot);
        self.states[slot].segment_gen = segment_gen;
        self.states[slot].free = false;
    }

    pub fn oldest_occupied_non_active(
        &self,
        in_flight: &[u16; MAX_RING_SEGMENTS],
    ) -> Option<usize> {
        let mut best: Option<(usize, u64)> = None;
        for (s, &inflight_cnt) in in_flight.iter().enumerate().take(self.num_slots) {
            if s == self.active_slot || self.states[s].free || inflight_cnt != 0 {
                continue;
            }
            let seg_gen = self.states[s].segment_gen;
            if best.is_none_or(|(_, g)| seg_gen < g) {
                best = Some((s, seg_gen));
            }
        }
        best.map(|(s, _)| s)
    }
}

#[derive(Default)]
struct InFlightBatch {
    batch_seq: u64,
    buf_slot: u8,
    seg_slot: u8,
    occupied: bool,
    completed: bool,
    tx_handles: Vec<PendingTxHandle>,
}

pub struct InOrderCommitBarrier {
    slots: [InFlightBatch; RING_FIXED_SLOTS],
    head: usize,
    tail: usize,
    in_flight: usize,
    max_qd: usize,
    next_batch_seq: u64,
    durable_batch_seq: u64,
}

impl InOrderCommitBarrier {
    pub fn new(max_qd: usize) -> Self {
        let clamped = max_qd.clamp(1, RING_FIXED_SLOTS);
        Self {
            slots: std::array::from_fn(|_| InFlightBatch {
                tx_handles: Vec::with_capacity(32),
                ..InFlightBatch::default()
            }),
            head: 0,
            tail: 0,
            in_flight: 0,
            max_qd: clamped,
            next_batch_seq: 1,
            durable_batch_seq: 0,
        }
    }

    #[inline(always)]
    pub fn can_submit(&self) -> bool {
        self.in_flight < self.max_qd
    }

    #[inline(always)]
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    #[inline(always)]
    pub fn durable_batch_seq(&self) -> u64 {
        self.durable_batch_seq
    }

    #[inline(always)]
    pub fn next_batch_seq(&self) -> u64 {
        self.next_batch_seq
    }

    pub fn register_in_flight(
        &mut self,
        buf_slot: u8,
        seg_slot: u8,
        txs: &[PendingTxHandle],
    ) -> Result<u64> {
        if !self.can_submit() {
            return Err(ZenonError::Full("in-order commit barrier full".into()));
        }
        let batch_seq = self.next_batch_seq;
        self.next_batch_seq += 1;

        let entry = &mut self.slots[self.tail];
        entry.batch_seq = batch_seq;
        entry.buf_slot = buf_slot;
        entry.seg_slot = seg_slot;
        entry.occupied = true;
        entry.completed = false;
        entry.tx_handles.clear();
        for &tx in txs {
            let mut h = tx;
            h.batch_seq = batch_seq;
            entry.tx_handles.push(h);
        }

        self.tail = (self.tail + 1) & (RING_FIXED_SLOTS - 1);
        self.in_flight += 1;
        Ok(batch_seq)
    }

    pub fn complete_out_of_order(
        &mut self,
        batch_seq: u64,
        out_durable: &mut Vec<PendingTxHandle>,
        out_freed: &mut Vec<(u8, u8)>,
    ) -> Result<usize> {
        let mut found = false;
        let mut idx = self.head;
        for _ in 0..self.in_flight {
            if self.slots[idx].occupied && self.slots[idx].batch_seq == batch_seq {
                self.slots[idx].completed = true;
                found = true;
                break;
            }
            idx = (idx + 1) & (RING_FIXED_SLOTS - 1);
        }
        if !found {
            return Err(ZenonError::InvalidArg(format!(
                "unknown in-flight batch_seq {batch_seq}"
            )));
        }

        let mut committed = 0usize;
        while self.in_flight > 0 && self.slots[self.head].completed {
            let entry = &mut self.slots[self.head];
            self.durable_batch_seq = entry.batch_seq;
            for mut h in entry.tx_handles.drain(..) {
                h.flags |= TX_FLAG_DURABLE;
                out_durable.push(h);
            }
            out_freed.push((entry.buf_slot, entry.seg_slot));
            entry.occupied = false;
            entry.completed = false;
            self.head = (self.head + 1) & (RING_FIXED_SLOTS - 1);
            self.in_flight -= 1;
            committed += 1;
        }
        Ok(committed)
    }
}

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

#[inline]
fn parse_sector_header(sec: &[u8]) -> Option<(u64, u32, u16, u16)> {
    if sec.len() < SECTOR_SIZE {
        return None;
    }
    let magic = u32::from_le_bytes([sec[0], sec[1], sec[2], sec[3]]);
    if magic != RING_SECTOR_MAGIC {
        return None;
    }
    let segment_gen = u64::from_le_bytes(sec[4..12].try_into().ok()?);
    let sector_seq = u32::from_le_bytes(sec[12..16].try_into().ok()?);
    let used_bytes = u16::from_le_bytes([sec[16], sec[17]]);
    let flags = u16::from_le_bytes([sec[18], sec[19]]);
    let stored_crc = u32::from_le_bytes([sec[20], sec[21], sec[22], sec[23]]);
    if segment_gen == 0 || (used_bytes as usize) > RING_SECTOR_PAYLOAD_CAP {
        return None;
    }
    let computed = crc32c_append(
        crc32c(&sec[0..20]),
        &sec[RING_SECTOR_HEADER_SIZE..RING_SECTOR_HEADER_SIZE + (used_bytes as usize)],
    );
    if computed != stored_crc {
        return None;
    }
    Some((segment_gen, sector_seq, used_bytes, flags))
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

#[derive(Debug, Clone, Copy)]
pub struct PerCoreRingWalConfig {
    pub core_id: u16,
    pub num_segments: usize,
    pub segment_bytes: u64,
    pub queue_depth: usize,
    pub use_nt_store: bool,
    pub use_rwf_dsync: bool,
}

impl Default for PerCoreRingWalConfig {
    fn default() -> Self {
        Self {
            core_id: 0,
            num_segments: 8,
            segment_bytes: 16 * 1024 * 1024,
            queue_depth: RING_FIXED_SLOTS,
            use_nt_store: true,
            use_rwf_dsync: true,
        }
    }
}

impl PerCoreRingWalConfig {
    pub fn validate(&self) -> Result<()> {
        if self.num_segments == 0 || self.num_segments > MAX_RING_SEGMENTS {
            return Err(ZenonError::InvalidArg(
                "num_segments must be in 1..=64".into(),
            ));
        }
        let min_bytes = (SECTOR_SIZE as u64) * 2;
        if self.segment_bytes < min_bytes || !self.segment_bytes.is_multiple_of(SECTOR_SIZE as u64)
        {
            return Err(ZenonError::InvalidArg(
                "segment_bytes must be >= 8192 and sector-aligned".into(),
            ));
        }
        if self.queue_depth == 0 || self.queue_depth > RING_FIXED_SLOTS {
            return Err(ZenonError::InvalidArg(
                "queue_depth must be in 1..=8".into(),
            ));
        }
        Ok(())
    }
}

pub struct PerCoreRingWal {
    ring: IoUring,
    cfg: PerCoreRingWalConfig,
    fds: Vec<RawFd>,
    arena: AlignedBuf,
    l1_scratch: AlignedBuf,
    slots: RingSlotPool,
    barrier: InOrderCommitBarrier,
    buf_free_mask: u8,
    in_flight_per_slot: [u16; MAX_RING_SEGMENTS],
    write_offset: u64,
    sector_seq: u32,
    buffers_registered: bool,
    rwf_dsync_active: bool,
    scratch_txs: Vec<PendingTxHandle>,
    scratch_durable: Vec<PendingTxHandle>,
    scratch_freed: Vec<(u8, u8)>,
    pending_rotated_txs: Vec<u64>,
}

fn open_and_init_segment(
    path: &Path,
    segment_bytes: u64,
    zero_buf: &AlignedBuf,
) -> Result<(RawFd, u64)> {
    let c_path = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| ZenonError::InvalidArg("nul byte in wal path".into()))?;
    // SAFETY: c_path is NUL-terminated; O_DIRECT bypasses kernel page cache.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_DIRECT | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }

    // SAFETY: libc::stat is POD and initialized before fstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd and writable stat buffer.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: closing uniquely owned fd on error.
        unsafe { libc::close(fd) };
        return Err(ZenonError::Io(err));
    }

    if (st.st_size as u64) < segment_bytes {
        // QUIRK: pre-writing zeroed extents converts ext4/xfs unwritten extents once so hot-path RWF_DSYNC overwrites incur zero metadata journal syncs.
        // SAFETY: valid fd, mode 0 allocates and extends file to segment_bytes.
        let rc = unsafe { libc::fallocate(fd, 0, 0, segment_bytes as libc::off_t) };
        if rc != 0 {
            // SAFETY: fallback to ftruncate when filesystem rejects fallocate.
            let _ = unsafe { libc::ftruncate(fd, segment_bytes as libc::off_t) };
        }
        let mut off = 0u64;
        while off < segment_bytes {
            let chunk = ((segment_bytes - off) as usize).min(zero_buf.len());
            // SAFETY: zero_buf is 4 KiB-aligned and chunk is sector-aligned.
            let written = unsafe {
                libc::pwrite(
                    fd,
                    zero_buf.as_ptr().cast::<libc::c_void>(),
                    chunk,
                    off as libc::off_t,
                )
            };
            if written != chunk as isize {
                let err = std::io::Error::last_os_error();
                // SAFETY: closing uniquely owned fd on error.
                unsafe { libc::close(fd) };
                return Err(ZenonError::Io(err));
            }
            off += chunk as u64;
        }
        // SAFETY: valid fd, persists initial converted extents once during bootstrap.
        if unsafe { libc::fdatasync(fd) } != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: closing uniquely owned fd on error.
            unsafe { libc::close(fd) };
            return Err(ZenonError::Io(err));
        }
        return Ok((fd, 0));
    }

    let mut sec0 = AlignedBuf::new_zeroed(SECTOR_SIZE, SECTOR_SIZE);
    // SAFETY: sec0 is 4 KiB-aligned for O_DIRECT pread of sector 0.
    let n = unsafe { libc::pread(fd, sec0.as_mut_ptr().cast::<libc::c_void>(), SECTOR_SIZE, 0) };
    let existing_gen = if n == SECTOR_SIZE as isize {
        parse_sector_header(&sec0)
            .map_or(0, |(seg_gen, seq, _, _)| if seq == 0 { seg_gen } else { 0 })
    } else {
        0
    };
    Ok((fd, existing_gen))
}

fn probe_rwf_dsync(
    ring: &mut IoUring,
    file_idx: u32,
    arena_ptr: *const u8,
    probe_len: u32,
    buffers_registered: bool,
) -> Result<bool> {
    let entry = if buffers_registered {
        opcode::WriteFixed::new(types::Fixed(file_idx), arena_ptr, probe_len, 0)
            .offset(0)
            .rw_flags(libc::RWF_DSYNC)
            .build()
            .user_data(0)
    } else {
        opcode::Write::new(types::Fixed(file_idx), arena_ptr, probe_len)
            .offset(0)
            .rw_flags(libc::RWF_DSYNC)
            .build()
            .user_data(0)
    };
    // SAFETY: arena_ptr points to registered buffer 0 and outlives completion reaping.
    unsafe {
        ring.submission()
            .push(&entry)
            .map_err(|_| ZenonError::Full("sq full during RWF_DSYNC probe".into()))?;
    }
    ring.submit_and_wait(1)?;
    let cqe = ring
        .completion()
        .next()
        .ok_or_else(|| ZenonError::Io(std::io::Error::other("missing probe cqe")))?;
    let res = cqe.result();
    if res >= 0 {
        return Ok(true);
    }
    let errno = -res;
    if errno == libc::EOPNOTSUPP || errno == libc::EINVAL {
        return Ok(false);
    }
    Err(ZenonError::Io(std::io::Error::from_raw_os_error(errno)))
}

impl PerCoreRingWal {
    pub fn open(dir: &Path, cfg: PerCoreRingWalConfig) -> Result<Self> {
        cfg.validate()?;
        std::fs::create_dir_all(dir)?;

        let mut ring: IoUring = IoUring::builder()
            .setup_single_issuer()
            .setup_defer_taskrun()
            .setup_coop_taskrun()
            .build(RING_SQ_ENTRIES)
            .map_err(|e| {
                ZenonError::KernelUnsupported(format!("io_uring ring wal init failed: {e}"))
            })?;

        let arena = AlignedBuf::new_zeroed(RING_FIXED_SLOTS * RING_SLOT_BUF_BYTES, SECTOR_SIZE);
        let l1_scratch = AlignedBuf::new_zeroed(SECTOR_SIZE, SECTOR_SIZE);

        let mut fds = Vec::with_capacity(cfg.num_segments);
        let mut existing_gens = Vec::with_capacity(cfg.num_segments);
        for idx in 0..cfg.num_segments {
            let path = dir.join(format!("wal_core_{}_slot_{idx}.seg", cfg.core_id));
            match open_and_init_segment(&path, cfg.segment_bytes, &arena) {
                Ok((fd, seg_gen)) => {
                    fds.push(fd);
                    existing_gens.push(seg_gen);
                }
                Err(e) => {
                    for opened in fds {
                        // SAFETY: closing uniquely owned fds on open failure.
                        unsafe { libc::close(opened) };
                    }
                    return Err(e);
                }
            }
        }

        if let Err(e) = ring.submitter().register_files(&fds) {
            for fd in fds {
                // SAFETY: closing uniquely owned fds on registration failure.
                unsafe { libc::close(fd) };
            }
            return Err(ZenonError::KernelUnsupported(format!(
                "register_files failed: {e}"
            )));
        }

        let mut iovs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; RING_FIXED_SLOTS];
        for (i, iov) in iovs.iter_mut().enumerate() {
            // SAFETY: arena holds RING_FIXED_SLOTS * RING_SLOT_BUF_BYTES contiguous bytes.
            iov.iov_base = unsafe { arena.as_ptr().add(i * RING_SLOT_BUF_BYTES) }
                .cast::<libc::c_void>()
                .cast_mut();
            iov.iov_len = RING_SLOT_BUF_BYTES;
        }
        // QUIRK: unprivileged Linux hosts often cap RLIMIT_MEMLOCK to 8 MiB; fall back to unpinned Write on ENOMEM across multi-core rings.
        // SAFETY: arena outlives io_uring registration (unregistered explicitly in Drop when buffers_registered).
        let buffers_registered = match unsafe { ring.submitter().register_buffers(&iovs) } {
            Ok(()) => true,
            Err(e) if e.raw_os_error() == Some(libc::ENOMEM) => false,
            Err(e) => {
                let _ = ring.submitter().unregister_files();
                for fd in fds {
                    // SAFETY: closing uniquely owned fds on registration failure.
                    unsafe { libc::close(fd) };
                }
                return Err(ZenonError::KernelUnsupported(format!(
                    "register_buffers failed: {e}"
                )));
            }
        };

        let max_gen = existing_gens.iter().copied().max().unwrap_or(0);
        let empty_slot = existing_gens.iter().position(|&g| g == 0);
        let initial_slot = empty_slot.unwrap_or_else(|| {
            existing_gens
                .iter()
                .enumerate()
                .min_by_key(|&(_, g)| g)
                .map_or(0, |(idx, _)| idx)
        });
        let initial_gen = max_gen + 1;
        let mut slots =
            RingSlotPool::with_initial_gen(cfg.num_segments, initial_slot, initial_gen)?;
        for (idx, &seg_gen) in existing_gens.iter().enumerate() {
            if idx != initial_slot && seg_gen > 0 {
                slots.set_existing_occupied(idx, seg_gen);
            }
        }

        let rwf_dsync_active = if cfg.use_rwf_dsync {
            let probe_len = if empty_slot.is_some() {
                SECTOR_SIZE as u32
            } else {
                0
            };
            probe_rwf_dsync(
                &mut ring,
                initial_slot as u32,
                arena.as_ptr(),
                probe_len,
                buffers_registered,
            )?
        } else {
            false
        };

        Ok(Self {
            ring,
            cfg,
            fds,
            arena,
            l1_scratch,
            slots,
            barrier: InOrderCommitBarrier::new(cfg.queue_depth),
            buf_free_mask: u8::MAX,
            in_flight_per_slot: [0u16; MAX_RING_SEGMENTS],
            write_offset: 0,
            sector_seq: 0,
            buffers_registered,
            rwf_dsync_active,
            scratch_txs: Vec::with_capacity(64),
            scratch_durable: Vec::with_capacity(64),
            scratch_freed: Vec::with_capacity(RING_FIXED_SLOTS),
            pending_rotated_txs: Vec::new(),
        })
    }

    #[inline(always)]
    pub fn buffers_registered(&self) -> bool {
        self.buffers_registered
    }

    #[inline(always)]
    pub fn rwf_dsync_active(&self) -> bool {
        self.rwf_dsync_active
    }

    #[inline(always)]
    pub fn in_flight(&self) -> usize {
        self.barrier.in_flight()
    }

    #[inline(always)]
    pub fn can_submit(&self) -> bool {
        self.barrier.can_submit() && self.buf_free_mask != 0
    }

    #[inline(always)]
    pub fn durable_batch_seq(&self) -> u64 {
        self.barrier.durable_batch_seq()
    }

    #[inline(always)]
    pub fn active_slot(&self) -> usize {
        self.slots.active_slot()
    }

    #[inline(always)]
    pub fn active_gen(&self) -> u64 {
        self.slots.active_gen()
    }

    #[inline(always)]
    pub fn slot_pool(&self) -> &RingSlotPool {
        &self.slots
    }

    #[inline(always)]
    pub fn mark_slot_free(&mut self, slot: usize) {
        self.slots.mark_slot_free(slot);
    }

    #[inline(always)]
    pub fn reclaim_checkpointed(&mut self, checkpoint_lsn: u64) -> usize {
        self.slots.reclaim_checkpointed(checkpoint_lsn)
    }

    #[inline(always)]
    pub fn needs_tail_checkpoint(&self) -> bool {
        self.slots.needs_tail_checkpoint()
    }

    fn rotate_segment(&mut self) -> Result<()> {
        if self.barrier.in_flight() > 0 {
            let drained = self.flush_all()?;
            self.pending_rotated_txs.extend_from_slice(&drained);
        }
        if self.slots.acquire_next_slot().is_none() {
            let Some(oldest) = self
                .slots
                .oldest_occupied_non_active(&self.in_flight_per_slot)
            else {
                if self.cfg.num_segments == 1 && self.in_flight_per_slot[0] == 0 {
                    let next_gen = self.slots.active_gen() + 1;
                    self.slots = RingSlotPool::with_initial_gen(1, 0, next_gen)?;
                    self.write_offset = 0;
                    self.sector_seq = 0;
                    return Ok(());
                }
                return Err(ZenonError::Full(
                    "all ring wal segments occupied or have in-flight I/O".into(),
                ));
            };
            self.slots.mark_slot_free(oldest);
            let _ = self.slots.acquire_next_slot();
        }
        self.write_offset = 0;
        self.sector_seq = 0;
        Ok(())
    }

    pub fn submit_batch_async(
        &mut self,
        records: &[RingRecordKind],
        tx_ids: &[u64],
    ) -> Result<u64> {
        if !self.barrier.can_submit() || self.buf_free_mask == 0 {
            return Err(ZenonError::Full("ring wal queue depth full".into()));
        }

        let needed_sectors = batch_encoded_sectors(records);
        let needed_bytes = (needed_sectors * SECTOR_SIZE) as u64;
        if needed_bytes > RING_SLOT_BUF_BYTES as u64 || needed_bytes > self.cfg.segment_bytes {
            return Err(ZenonError::InvalidArg(
                "batch exceeds fixed buffer or segment capacity".into(),
            ));
        }

        if self.write_offset + needed_bytes > self.cfg.segment_bytes {
            self.rotate_segment()?;
        }

        let buf_slot = self.buf_free_mask.trailing_zeros() as u8;
        let seg_slot = self.slots.active_slot();
        let seg_gen = self.slots.active_gen();
        let write_off = self.write_offset;
        let start_seq = self.sector_seq;

        let buf_off = (buf_slot as usize) * RING_SLOT_BUF_BYTES;
        let dst_buf = &mut self.arena[buf_off..buf_off + RING_SLOT_BUF_BYTES];
        // SAFETY: l1_scratch is uniquely owned and has exact length SECTOR_SIZE.
        let scratch_arr: &mut [u8; SECTOR_SIZE] =
            unsafe { &mut *self.l1_scratch.as_mut_ptr().cast::<[u8; SECTOR_SIZE]>() };

        let written_bytes = encode_batch_into_sectors(
            seg_gen,
            start_seq,
            records,
            scratch_arr,
            dst_buf,
            self.cfg.use_nt_store,
        )?;

        self.scratch_txs.clear();
        for &tx_id in tx_ids {
            self.scratch_txs.push(PendingTxHandle {
                tx_id,
                hlc_ts: 0,
                batch_seq: 0,
                flags: 0,
            });
        }
        let needed_sqes = if self.rwf_dsync_active { 1 } else { 2 };
        {
            let sq = self.ring.submission();
            if sq.len() + needed_sqes > sq.capacity() {
                return Err(ZenonError::Full("io_uring sq full".into()));
            }
        }
        let batch_seq =
            self.barrier
                .register_in_flight(buf_slot, seg_slot as u8, &self.scratch_txs)?;

        let buf_ptr = self.arena[buf_off..buf_off + written_bytes].as_ptr();
        if self.rwf_dsync_active {
            let sqe = if self.buffers_registered {
                opcode::WriteFixed::new(
                    types::Fixed(seg_slot as u32),
                    buf_ptr,
                    written_bytes as u32,
                    buf_slot as u16,
                )
                .offset(write_off)
                .rw_flags(libc::RWF_DSYNC)
                .build()
                .user_data(batch_seq)
            } else {
                opcode::Write::new(types::Fixed(seg_slot as u32), buf_ptr, written_bytes as u32)
                    .offset(write_off)
                    .rw_flags(libc::RWF_DSYNC)
                    .build()
                    .user_data(batch_seq)
            };
            // SAFETY: arena buffer `buf_slot` stays pinned until CQE releases it via barrier.
            unsafe {
                self.ring
                    .submission()
                    .push(&sqe)
                    .map_err(|_| ZenonError::Full("io_uring sq full".into()))?;
            }
        } else {
            let write_sqe = if self.buffers_registered {
                opcode::WriteFixed::new(
                    types::Fixed(seg_slot as u32),
                    buf_ptr,
                    written_bytes as u32,
                    buf_slot as u16,
                )
                .offset(write_off)
                .build()
                .flags(squeue::Flags::IO_LINK)
                .user_data(USER_DATA_LINKED_WRITE | batch_seq)
            } else {
                opcode::Write::new(types::Fixed(seg_slot as u32), buf_ptr, written_bytes as u32)
                    .offset(write_off)
                    .build()
                    .flags(squeue::Flags::IO_LINK)
                    .user_data(USER_DATA_LINKED_WRITE | batch_seq)
            };
            let fsync_sqe = opcode::Fsync::new(types::Fixed(seg_slot as u32))
                .flags(types::FsyncFlags::DATASYNC)
                .build()
                .user_data(batch_seq);
            // SAFETY: registered buffer `buf_slot` stays pinned until linked fsync CQE completes.
            unsafe {
                let mut sq = self.ring.submission();
                sq.push(&write_sqe)
                    .map_err(|_| ZenonError::Full("io_uring sq full".into()))?;
                sq.push(&fsync_sqe)
                    .map_err(|_| ZenonError::Full("io_uring sq full".into()))?;
            }
        }

        self.buf_free_mask &= !(1u8 << buf_slot);
        self.in_flight_per_slot[seg_slot] += 1;
        self.write_offset += written_bytes as u64;
        self.sector_seq += (written_bytes / SECTOR_SIZE) as u32;

        let mut max_lsn = 0u64;
        for rec in records {
            if let RingRecordKind::Data { tablet_lsn, .. } = rec {
                max_lsn = max_lsn.max(*tablet_lsn);
            }
        }
        self.slots.record_active_progress(self.sector_seq, max_lsn);

        self.ring.submit()?;
        Ok(batch_seq)
    }

    pub fn poll_completions_into(
        &mut self,
        wait_min: usize,
        out_tx_ids: &mut Vec<u64>,
    ) -> Result<usize> {
        let mut rotated_bonus = 0usize;
        if !self.pending_rotated_txs.is_empty() {
            out_tx_ids.append(&mut self.pending_rotated_txs);
            rotated_bonus = 1;
        }
        if self.barrier.in_flight() == 0 {
            return Ok(rotated_bonus);
        }
        let target_batches = wait_min.min(self.barrier.in_flight());
        let mut committed_batches = 0usize;

        loop {
            let want_cqe = if target_batches > committed_batches {
                1
            } else {
                0
            };
            self.ring.submit_and_wait(want_cqe)?;

            let mut ready = [0u64; RING_FIXED_SLOTS * 4];
            let mut ready_len = 0usize;
            let mut first_err: Option<i32> = None;

            for cqe in self.ring.completion() {
                let res = cqe.result();
                if res < 0 && first_err.is_none() {
                    first_err = Some(-res);
                }
                let ud = cqe.user_data();
                if (ud & USER_DATA_LINKED_WRITE) != 0 {
                    continue;
                }
                if ready_len < ready.len() {
                    ready[ready_len] = ud;
                    ready_len += 1;
                }
            }
            if let Some(errno) = first_err {
                return Err(ZenonError::Io(std::io::Error::from_raw_os_error(errno)));
            }

            for &batch_seq in &ready[..ready_len] {
                self.scratch_durable.clear();
                self.scratch_freed.clear();
                committed_batches += self.barrier.complete_out_of_order(
                    batch_seq,
                    &mut self.scratch_durable,
                    &mut self.scratch_freed,
                )?;
                for handle in &self.scratch_durable {
                    debug_assert!(handle.is_durable());
                    out_tx_ids.push(handle.tx_id);
                }
                for &(buf_slot, seg_slot) in &self.scratch_freed {
                    self.buf_free_mask |= 1u8 << buf_slot;
                    self.in_flight_per_slot[seg_slot as usize] -= 1;
                }
            }

            if committed_batches >= target_batches || self.barrier.in_flight() == 0 {
                break;
            }
        }

        Ok(committed_batches)
    }

    pub fn poll_completions(&mut self, wait_min: usize) -> Result<Vec<u64>> {
        let mut out = Vec::new();
        self.poll_completions_into(wait_min, &mut out)?;
        Ok(out)
    }

    pub fn flush_all(&mut self) -> Result<Vec<u64>> {
        let remaining = self.barrier.in_flight();
        if remaining == 0 {
            return Ok(Vec::new());
        }
        self.poll_completions(remaining)
    }
}

impl Drop for PerCoreRingWal {
    fn drop(&mut self) {
        let _ = self.flush_all();
        if self.buffers_registered {
            let _ = self.ring.submitter().unregister_buffers();
        }
        let _ = self.ring.submitter().unregister_files();
        for &fd in &self.fds {
            // SAFETY: each fd in self.fds is uniquely owned by PerCoreRingWal.
            unsafe {
                libc::close(fd);
            }
        }
    }
}
