use std::collections::VecDeque;

use ahash::RandomState;
use hashbrown::HashMap;
use zenon_core::{CoreId, Result, ZenonError, crc32c, crc32c_append};

use crate::arena::CHUNK_SLOT_BYTES;

pub const CHUNK_MAGIC: u32 = 0x5A43_484B;
pub const CHUNK_HEADER_SIZE: usize = 20;
pub const CHUNK_MAX_PAYLOAD: usize = CHUNK_SLOT_BYTES - CHUNK_HEADER_SIZE;

pub const CHUNK_FLAG_MORE: u16 = 0x01;
pub const CHUNK_FLAG_EOS_OK: u16 = 0x02;
pub const CHUNK_FLAG_EOS_ABORT: u16 = 0x04;
pub const CHUNK_FLAG_CREDIT_ACK: u16 = 0x08;
pub const CHUNK_FLAG_PRIORITY_OLTP: u16 = 0x10;

pub const DEFAULT_INITIAL_CREDITS: u16 = 4;
pub const MAX_INITIAL_CREDITS: u16 = 8;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkHeader {
    pub magic: u32,
    pub req_id: u32,
    pub chunk_seq: u32,
    pub flags: u16,
    pub payload_len: u16,
    pub crc32c: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkSlotRef {
    pub worker_id: CoreId,
    pub slot_id: u16,
    pub req_id: u32,
    pub chunk_seq: u32,
    pub frame_len: u32,
    pub flags: u16,
}

#[inline(never)]
pub fn encode_chunk_frame(
    req_id: u32,
    chunk_seq: u32,
    flags: u16,
    payload: &[u8],
    out_slot: &mut [u8],
) -> Result<usize> {
    if payload.len() > CHUNK_MAX_PAYLOAD {
        return Err(ZenonError::InvalidArg(format!(
            "chunk payload {} exceeds max {}",
            payload.len(),
            CHUNK_MAX_PAYLOAD
        )));
    }
    let frame_len = CHUNK_HEADER_SIZE + payload.len();
    if out_slot.len() < frame_len {
        return Err(ZenonError::InvalidArg(format!(
            "output slot {} smaller than frame {}",
            out_slot.len(),
            frame_len
        )));
    }

    out_slot[0..4].copy_from_slice(&CHUNK_MAGIC.to_le_bytes());
    out_slot[4..8].copy_from_slice(&req_id.to_le_bytes());
    out_slot[8..12].copy_from_slice(&chunk_seq.to_le_bytes());
    out_slot[12..14].copy_from_slice(&flags.to_le_bytes());
    out_slot[14..16].copy_from_slice(&(payload.len() as u16).to_le_bytes());

    let csum = crc32c_append(crc32c(&out_slot[0..16]), payload);
    out_slot[16..20].copy_from_slice(&csum.to_le_bytes());
    out_slot[CHUNK_HEADER_SIZE..frame_len].copy_from_slice(payload);
    Ok(frame_len)
}

pub fn decode_chunk_frame(buf: &[u8]) -> Result<(ChunkHeader, &[u8])> {
    if buf.len() < CHUNK_HEADER_SIZE {
        return Err(ZenonError::Corruption(format!(
            "truncated chunk frame header: {} bytes",
            buf.len()
        )));
    }
    let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    if magic != CHUNK_MAGIC {
        return Err(ZenonError::Corruption(format!(
            "invalid chunk magic: 0x{magic:08X}"
        )));
    }
    let req_id = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    let chunk_seq = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    let flags = u16::from_le_bytes(buf[12..14].try_into().unwrap());
    let payload_len = u16::from_le_bytes(buf[14..16].try_into().unwrap());
    let expected_crc = u32::from_le_bytes(buf[16..20].try_into().unwrap());

    if (payload_len as usize) > CHUNK_MAX_PAYLOAD {
        return Err(ZenonError::Corruption(format!(
            "chunk payload_len {} exceeds max {}",
            payload_len, CHUNK_MAX_PAYLOAD
        )));
    }
    let frame_len = CHUNK_HEADER_SIZE + (payload_len as usize);
    if buf.len() < frame_len {
        return Err(ZenonError::Corruption(format!(
            "truncated chunk payload: need {}, got {}",
            frame_len,
            buf.len()
        )));
    }

    let payload = &buf[CHUNK_HEADER_SIZE..frame_len];
    let actual_crc = crc32c_append(crc32c(&buf[0..16]), payload);
    if actual_crc != expected_crc {
        return Err(ZenonError::Corruption(format!(
            "chunk crc32c mismatch: expected 0x{expected_crc:08X}, got 0x{actual_crc:08X}"
        )));
    }

    Ok((
        ChunkHeader {
            magic,
            req_id,
            chunk_seq,
            flags,
            payload_len,
            crc32c: actual_crc,
        },
        payload,
    ))
}

#[derive(Debug, Clone, Copy)]
struct CreditEntry {
    available: u16,
    max_credits: u16,
    in_flight: u16,
}

#[derive(Debug)]
pub struct CreditTracker {
    default_initial: u16,
    entries: HashMap<u32, CreditEntry, RandomState>,
}

impl CreditTracker {
    pub fn new(default_initial: u16) -> Self {
        Self {
            default_initial: default_initial.max(1),
            entries: HashMap::with_hasher(RandomState::default()),
        }
    }

    pub fn register(&mut self, req_id: u32, initial_credits: u16) {
        let max_c = if initial_credits == 0 {
            self.default_initial
        } else {
            initial_credits
        };
        self.entries.entry(req_id).or_insert(CreditEntry {
            available: max_c,
            max_credits: max_c,
            in_flight: 0,
        });
    }

    pub fn unregister(&mut self, req_id: u32) {
        self.entries.remove(&req_id);
    }

    #[inline]
    pub fn available(&self, req_id: u32) -> u16 {
        self.entries.get(&req_id).map_or(0, |e| e.available)
    }

    #[inline]
    pub fn in_flight(&self, req_id: u32) -> u16 {
        self.entries.get(&req_id).map_or(0, |e| e.in_flight)
    }

    #[inline]
    pub fn try_consume_credit(&mut self, req_id: u32) -> bool {
        let Some(entry) = self.entries.get_mut(&req_id) else {
            return false;
        };
        if entry.available == 0 {
            return false;
        }
        entry.available -= 1;
        entry.in_flight = entry.in_flight.saturating_add(1);
        true
    }

    #[inline]
    pub fn replenish(&mut self, req_id: u32, credits: u16) -> u16 {
        let Some(entry) = self.entries.get_mut(&req_id) else {
            return 0;
        };
        entry.in_flight = entry.in_flight.saturating_sub(credits);
        entry.available = entry
            .available
            .saturating_add(credits)
            .min(entry.max_credits);
        entry.available
    }
}

impl Default for CreditTracker {
    fn default() -> Self {
        Self::new(DEFAULT_INITIAL_CREDITS)
    }
}

struct DrrStream {
    queue: VecDeque<ChunkSlotRef>,
    deficit: u32,
}

pub struct DrrChunkScheduler {
    quantum_bytes: u32,
    priority_lane: VecDeque<ChunkSlotRef>,
    active_order: VecDeque<u32>,
    streams: HashMap<u32, DrrStream, RandomState>,
    drr_queued: usize,
}

impl DrrChunkScheduler {
    pub fn new(quantum_bytes: u32) -> Self {
        Self {
            quantum_bytes: quantum_bytes.max(CHUNK_SLOT_BYTES as u32),
            priority_lane: VecDeque::new(),
            active_order: VecDeque::new(),
            streams: HashMap::with_hasher(RandomState::default()),
            drr_queued: 0,
        }
    }

    pub fn enqueue(&mut self, chunk: ChunkSlotRef) {
        if (chunk.flags & CHUNK_FLAG_PRIORITY_OLTP) != 0 {
            self.priority_lane.push_back(chunk);
            return;
        }
        if let Some(stream) = self.streams.get_mut(&chunk.req_id) {
            stream.queue.push_back(chunk);
        } else {
            let mut queue = VecDeque::with_capacity(4);
            queue.push_back(chunk);
            self.streams
                .insert(chunk.req_id, DrrStream { queue, deficit: 0 });
            self.active_order.push_back(chunk.req_id);
        }
        self.drr_queued += 1;
    }

    pub fn dequeue(&mut self) -> Option<ChunkSlotRef> {
        if let Some(oltp) = self.priority_lane.pop_front() {
            return Some(oltp);
        }
        while let Some(req_id) = self.active_order.pop_front() {
            let Some(stream) = self.streams.get_mut(&req_id) else {
                continue;
            };
            let Some(front) = stream.queue.front().copied() else {
                self.streams.remove(&req_id);
                continue;
            };
            stream.deficit = stream.deficit.saturating_add(self.quantum_bytes);
            let cost = front.frame_len.clamp(1, CHUNK_SLOT_BYTES as u32);
            if stream.deficit >= cost {
                let chunk = stream.queue.pop_front().unwrap();
                stream.deficit = stream.deficit.saturating_sub(cost);
                self.drr_queued -= 1;
                if stream.queue.is_empty() {
                    self.streams.remove(&req_id);
                } else {
                    self.active_order.push_back(req_id);
                }
                return Some(chunk);
            }
            self.active_order.push_back(req_id);
        }
        None
    }

    pub fn cancel_req(&mut self, req_id: u32) -> Vec<ChunkSlotRef> {
        let mut drained = Vec::new();
        let mut idx = 0;
        while idx < self.priority_lane.len() {
            if self.priority_lane[idx].req_id == req_id {
                drained.push(self.priority_lane.remove(idx).unwrap());
            } else {
                idx += 1;
            }
        }
        if let Some(stream) = self.streams.remove(&req_id) {
            self.drr_queued -= stream.queue.len();
            drained.extend(stream.queue);
        }
        drained
    }

    #[inline(always)]
    pub fn priority_len(&self) -> usize {
        self.priority_lane.len()
    }

    #[inline(always)]
    pub fn drr_len(&self) -> usize {
        self.drr_queued
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.priority_lane.len() + self.drr_queued
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for DrrChunkScheduler {
    fn default() -> Self {
        Self::new(CHUNK_SLOT_BYTES as u32)
    }
}
