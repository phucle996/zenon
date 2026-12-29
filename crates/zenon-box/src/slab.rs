use zenon_core::{TableId, fast_hash_bytes_asm};

use crate::dedup::SlabDedupTable;
use crate::schema::BoxOpKind;

pub const BOX_SLAB_TARGET_BYTES: usize = 64 * 1024;
pub const BOX_RECORD_HEADER_SIZE: usize = 32;

const _: () = assert!(std::mem::size_of::<BoxRecordHeader>() == BOX_RECORD_HEADER_SIZE);
const _: () = assert!(std::mem::align_of::<BoxRecordHeader>() == 8);

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxRecordHeader {
    pub seq: u64,
    pub created_ms: u64,
    pub source_table: u32,
    pub payload_len: u32,
    pub key_len: u16,
    pub op_flags: u8,
    pub _pad: [u8; 5],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxRecordOwned {
    pub seq: u64,
    pub created_ms: u64,
    pub source_table: TableId,
    pub op: BoxOpKind,
    pub key: Vec<u8>,
    pub payload: Vec<u8>,
}

#[inline(always)]
pub const fn retention_window_ms(retention_ms: u64) -> u64 {
    if retention_ms < 60_000 {
        let w = retention_ms >> 1;
        if w == 0 { 1 } else { w }
    } else if retention_ms < 3_600_000 {
        retention_ms >> 2
    } else if retention_ms < 86_400_000 {
        retention_ms >> 3
    } else if retention_ms < 604_800_000 {
        retention_ms >> 4
    } else {
        retention_ms >> 5
    }
}

pub(crate) struct BoxSlab {
    pub(crate) data: Vec<u8>,
    pub(crate) offsets: Vec<u32>,
    pub(crate) acked_bits: Vec<u64>,
    pub(crate) claimed_bits: Vec<u64>,
    pub(crate) dedup: Option<SlabDedupTable>,
    pub(crate) first_seq: u64,
    pub(crate) last_seq: u64,
    pub(crate) time_bucket: u64,
    pub(crate) window_end_ms: u64,
    pub(crate) expires_ms: u64,
    pub(crate) disk_seg: Option<(u64, u64)>,
    pub(crate) record_count: u32,
    pub(crate) data_bytes: u32,
    pub(crate) live_count: u32,
    pub(crate) unclaimed_live: u32,
    pub(crate) dirty: bool,
    pub(crate) evicted: bool,
}

impl BoxSlab {
    pub(crate) fn new(
        dedup_enabled: bool,
        capacity: usize,
        time_bucket: u64,
        window_end_ms: u64,
        retention_ms: u64,
    ) -> Self {
        Self {
            data: Vec::with_capacity(capacity.max(BOX_SLAB_TARGET_BYTES)),
            offsets: Vec::with_capacity(256),
            acked_bits: Vec::with_capacity(4),
            claimed_bits: Vec::with_capacity(4),
            dedup: if dedup_enabled {
                Some(SlabDedupTable::new())
            } else {
                None
            },
            first_seq: 0,
            last_seq: 0,
            time_bucket,
            window_end_ms,
            expires_ms: window_end_ms.saturating_add(retention_ms),
            disk_seg: None,
            record_count: 0,
            data_bytes: 0,
            live_count: 0,
            unclaimed_live: 0,
            dirty: false,
            evicted: false,
        }
    }

    #[inline(always)]
    pub(crate) fn can_fit(&self, key_len: usize, payload_len: usize, created_ms: u64) -> bool {
        if self.evicted {
            return false;
        }
        if self.record_count == 0 {
            return true;
        }
        if created_ms >= self.window_end_ms {
            return false;
        }
        let rec_len = BOX_RECORD_HEADER_SIZE + key_len + payload_len;
        self.data.len() + rec_len <= BOX_SLAB_TARGET_BYTES
    }

    #[inline(always)]
    pub(crate) fn record_count(&self) -> usize {
        self.record_count as usize
    }

    #[inline(always)]
    pub(crate) fn resident_bytes(&self) -> u64 {
        if self.evicted {
            return 0;
        }
        let dedup_bytes = self.dedup.as_ref().map_or(0, SlabDedupTable::resident_bytes);
        (self.data.len() as u64)
            .saturating_add((self.offsets.len() * std::mem::size_of::<u32>()) as u64)
            .saturating_add(dedup_bytes)
    }

    #[inline(always)]
    pub(crate) fn may_contain_dedup_bloom(&self, hash: u64) -> bool {
        self.dedup
            .as_ref()
            .is_some_and(|d| d.may_contain_bloom(hash))
    }

    pub(crate) fn evict_body(&mut self) -> u64 {
        if self.evicted {
            return 0;
        }
        let freed = self.resident_bytes();
        self.data = Vec::new();
        self.offsets = Vec::new();
        if let Some(d) = self.dedup.as_mut() {
            d.clear_slots_keep_bloom();
        }
        self.evicted = true;
        freed
    }

    pub(crate) fn reload_body(&mut self, data: Vec<u8>, dedup_enabled: bool) -> u64 {
        self.data = data;
        self.offsets.clear();
        let mut dedup = if dedup_enabled {
            Some(SlabDedupTable::new())
        } else {
            None
        };
        let mut cursor = 0usize;
        while cursor + BOX_RECORD_HEADER_SIZE <= self.data.len() {
            let Some(hdr) = read_hdr_le(&self.data[cursor..cursor + BOX_RECORD_HEADER_SIZE]) else {
                break;
            };
            let key_start = cursor + BOX_RECORD_HEADER_SIZE;
            let key_end = key_start + hdr.key_len as usize;
            let end = key_end + hdr.payload_len as usize;
            if end > self.data.len() {
                break;
            }
            let slot = self.offsets.len();
            self.offsets.push(cursor as u32);
            if let Some(d) = dedup.as_mut()
                && hdr.key_len > 0
            {
                let h = fast_hash_bytes_asm(&self.data[key_start..key_end]);
                d.insert(h, slot as u32);
            }
            cursor = end;
        }
        self.record_count = self.offsets.len() as u32;
        self.data_bytes = self.data.len() as u32;
        self.dedup = dedup;
        self.evicted = false;
        self.resident_bytes()
    }

    #[inline(always)]
    pub(crate) fn is_acked(&self, slot: usize) -> bool {
        let word = slot >> 6;
        let bit = slot & 63;
        self.acked_bits
            .get(word)
            .is_some_and(|&w| (w & (1u64 << bit)) != 0)
    }

    #[inline(always)]
    pub(crate) fn mark_claimed_word(&mut self, word: usize, bit: usize) {
        let mask = 1u64 << bit;
        if let Some(c) = self.claimed_bits.get_mut(word)
            && (*c & mask) == 0
        {
            *c |= mask;
            self.unclaimed_live = self.unclaimed_live.saturating_sub(1);
        }
    }

    #[inline(always)]
    pub(crate) fn clear_claimed(&mut self, slot: usize) -> bool {
        let word = slot >> 6;
        let bit = slot & 63;
        let mask = 1u64 << bit;
        let Some(c) = self.claimed_bits.get_mut(word) else {
            return false;
        };
        if (*c & mask) == 0 {
            return false;
        }
        *c &= !mask;
        let acked = self.acked_bits.get(word).is_some_and(|&a| (a & mask) != 0);
        if !acked {
            self.unclaimed_live += 1;
        }
        true
    }

    #[inline]
    pub(crate) fn mark_acked(&mut self, slot: usize) -> bool {
        let word = slot >> 6;
        let bit = slot & 63;
        let mask = 1u64 << bit;
        let Some(a) = self.acked_bits.get_mut(word) else {
            return false;
        };
        if (*a & mask) != 0 {
            return false;
        }
        *a |= mask;
        self.live_count = self.live_count.saturating_sub(1);
        let was_claimed = if let Some(c) = self.claimed_bits.get_mut(word) {
            let had = (*c & mask) != 0;
            *c &= !mask;
            had
        } else {
            false
        };
        if !was_claimed {
            self.unclaimed_live = self.unclaimed_live.saturating_sub(1);
        }
        self.dirty = true;
        true
    }

    pub(crate) fn append(
        &mut self,
        seq: u64,
        created_ms: u64,
        source_table: TableId,
        op: BoxOpKind,
        key: &[u8],
        payload: &[u8],
    ) {
        let offset = self.data.len() as u32;
        let slot = self.offsets.len();
        let hdr = BoxRecordHeader {
            seq,
            created_ms,
            source_table: source_table.0,
            payload_len: payload.len() as u32,
            key_len: key.len() as u16,
            op_flags: op as u8,
            _pad: [0u8; 5],
        };
        let hdr_bytes = encode_hdr_le(&hdr);
        append_record_bytes(&mut self.data, &hdr_bytes, key, payload);

        self.offsets.push(offset);
        let word = slot >> 6;
        if word >= self.acked_bits.len() {
            self.acked_bits.push(0);
            self.claimed_bits.push(0);
        }
        if self.first_seq == 0 {
            self.first_seq = seq;
        }
        self.last_seq = seq;
        self.record_count = self.offsets.len() as u32;
        self.data_bytes = self.data.len() as u32;
        self.live_count += 1;
        self.unclaimed_live += 1;
        self.dirty = true;

        if self.dedup.is_some() && !key.is_empty() {
            self.insert_dedup(key, slot as u32);
        }
    }

    #[inline(never)]
    fn insert_dedup(&mut self, key: &[u8], slot: u32) {
        if let Some(dedup) = self.dedup.as_mut() {
            let h = fast_hash_bytes_asm(key);
            dedup.insert(h, slot);
        }
    }

    #[inline(always)]
    pub(crate) fn read_seq(&self, slot: usize) -> Option<u64> {
        let off = *self.offsets.get(slot)? as usize;
        let bytes: [u8; 8] = self.data.get(off..off + 8)?.try_into().ok()?;
        Some(u64::from_le_bytes(bytes))
    }

    #[inline]
    pub(crate) fn read_slot(&self, slot: usize) -> Option<(BoxRecordHeader, &[u8], &[u8])> {
        let off = *self.offsets.get(slot)? as usize;
        let hdr_slice = self.data.get(off..off + BOX_RECORD_HEADER_SIZE)?;
        let hdr = read_hdr_le(hdr_slice)?;
        let key_start = off + BOX_RECORD_HEADER_SIZE;
        let key_end = key_start + hdr.key_len as usize;
        let pay_end = key_end + hdr.payload_len as usize;
        let key = self.data.get(key_start..key_end)?;
        let payload = self.data.get(key_end..pay_end)?;
        Some((hdr, key, payload))
    }

    #[inline]
    pub(crate) fn read_owned(&self, slot: usize) -> Option<BoxRecordOwned> {
        let (hdr, key, payload) = self.read_slot(slot)?;
        Some(BoxRecordOwned {
            seq: hdr.seq,
            created_ms: hdr.created_ms,
            source_table: TableId(hdr.source_table),
            op: BoxOpKind::from_u8(hdr.op_flags).unwrap_or(BoxOpKind::Manual),
            key: key.to_vec(),
            payload: payload.to_vec(),
        })
    }

    pub(crate) fn find_slot_by_seq(&self, seq: u64) -> Option<usize> {
        if self.offsets.is_empty() || seq < self.first_seq || seq > self.last_seq {
            return None;
        }
        let guess = (seq - self.first_seq) as usize;
        if let Some(s) = self.read_seq(guess)
            && s == seq
        {
            return Some(guess);
        }
        self.offsets
            .binary_search_by_key(&seq, |&off| {
                let o = off as usize;
                self.data
                    .get(o..o + 8)
                    .and_then(|s| <[u8; 8]>::try_from(s).ok())
                    .map_or(0, u64::from_le_bytes)
            })
            .ok()
    }

    pub(crate) fn contains_dedup_key(&self, key_hash: u64, key: &[u8]) -> bool {
        let Some(dedup) = self.dedup.as_ref() else {
            return false;
        };
        dedup.probe_matches(key_hash, |slot| {
            let Some(&off) = self.offsets.get(slot as usize) else {
                return false;
            };
            let o = off as usize;
            let Some(len_bytes) = self.data.get(o + 24..o + 26) else {
                return false;
            };
            let key_len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
            if key_len != key.len() {
                return false;
            }
            let key_start = o + BOX_RECORD_HEADER_SIZE;
            self.data.get(key_start..key_start + key_len) == Some(key)
        })
    }

    pub(crate) fn rebuild_indexes(&mut self, dedup_enabled: bool) {
        self.offsets.clear();
        let mut dedup = if dedup_enabled {
            Some(SlabDedupTable::new())
        } else {
            None
        };
        self.first_seq = 0;
        self.last_seq = 0;
        let mut cursor = 0usize;
        while cursor + BOX_RECORD_HEADER_SIZE <= self.data.len() {
            let Some(hdr) = read_hdr_le(&self.data[cursor..cursor + BOX_RECORD_HEADER_SIZE]) else {
                break;
            };
            let key_start = cursor + BOX_RECORD_HEADER_SIZE;
            let key_end = key_start + hdr.key_len as usize;
            let end = key_end + hdr.payload_len as usize;
            if end > self.data.len() {
                break;
            }
            let slot = self.offsets.len();
            self.offsets.push(cursor as u32);
            if self.first_seq == 0 {
                self.first_seq = hdr.seq;
            }
            self.last_seq = hdr.seq;
            if let Some(d) = dedup.as_mut()
                && hdr.key_len > 0
            {
                let h = fast_hash_bytes_asm(&self.data[key_start..key_end]);
                d.insert(h, slot as u32);
            }
            cursor = end;
        }
        self.record_count = self.offsets.len() as u32;
        self.data_bytes = self.data.len() as u32;
        let words_needed = self.offsets.len().div_ceil(64);
        if self.acked_bits.len() < words_needed {
            self.acked_bits.resize(words_needed, 0);
        }
        self.claimed_bits.clear();
        self.claimed_bits.resize(self.acked_bits.len(), 0);

        let mut live = 0u32;
        for slot in 0..self.offsets.len() {
            if !self.is_acked(slot) {
                live += 1;
            }
        }
        self.live_count = live;
        self.unclaimed_live = live;
        self.dedup = dedup;
        self.evicted = false;
    }
}

#[inline(always)]
fn append_record_bytes(
    buf: &mut Vec<u8>,
    hdr: &[u8; BOX_RECORD_HEADER_SIZE],
    key: &[u8],
    payload: &[u8],
) {
    let total = BOX_RECORD_HEADER_SIZE + key.len() + payload.len();
    buf.reserve(total);
    let old_len = buf.len();
    // SAFETY: `buf.reserve(total)` guarantees `buf.capacity() - old_len >= total` and a non-null
    // buffer pointer; `&mut Vec<u8>` guarantees `buf` does not alias `hdr`, `key`, or `payload`.
    unsafe {
        let mut dst = buf.as_mut_ptr().add(old_len);
        std::ptr::copy_nonoverlapping(hdr.as_ptr(), dst, BOX_RECORD_HEADER_SIZE);
        dst = dst.add(BOX_RECORD_HEADER_SIZE);
        std::ptr::copy_nonoverlapping(key.as_ptr(), dst, key.len());
        dst = dst.add(key.len());
        std::ptr::copy_nonoverlapping(payload.as_ptr(), dst, payload.len());
        buf.set_len(old_len + total);
    }
}

#[inline(always)]
fn encode_hdr_le(hdr: &BoxRecordHeader) -> [u8; BOX_RECORD_HEADER_SIZE] {
    let mut dst = [0u8; BOX_RECORD_HEADER_SIZE];
    dst[0..8].copy_from_slice(&hdr.seq.to_le_bytes());
    dst[8..16].copy_from_slice(&hdr.created_ms.to_le_bytes());
    dst[16..20].copy_from_slice(&hdr.source_table.to_le_bytes());
    dst[20..24].copy_from_slice(&hdr.payload_len.to_le_bytes());
    dst[24..26].copy_from_slice(&hdr.key_len.to_le_bytes());
    dst[26] = hdr.op_flags;
    dst
}

#[inline(always)]
fn read_hdr_le(src: &[u8]) -> Option<BoxRecordHeader> {
    let hdr: &[u8; BOX_RECORD_HEADER_SIZE] = src.try_into().ok()?;
    Some(BoxRecordHeader {
        seq: u64::from_le_bytes([
            hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
        ]),
        created_ms: u64::from_le_bytes([
            hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
        ]),
        source_table: u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]),
        payload_len: u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]),
        key_len: u16::from_le_bytes([hdr[24], hdr[25]]),
        op_flags: hdr[26],
        _pad: [0u8; 5],
    })
}
