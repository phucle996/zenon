use std::sync::Arc;

use zenon_core::wyhash_bytes;

use crate::OVERLAY_SHARDS;

const OVERLAY_TOMBSTONE: u32 = u32::MAX;
const OVERLAY_INITIAL_CAP: usize = 8;
const OVERLAY_INLINE_PK_MAX: usize = 12;

const _: () = assert!(OVERLAY_SHARDS.is_power_of_two());

#[inline(always)]
fn overlay_hash_tag(hash: u64) -> u8 {
    let t = (hash >> 56) as u8;
    if t == 0 { 1 } else { t }
}

#[inline(always)]
fn overlay_bucket_start(hash: u64, mask: usize) -> usize {
    ((hash >> OVERLAY_SHARDS.trailing_zeros()) as usize) & mask
}

#[repr(C)]
#[derive(Clone, Copy)]
struct OverlaySlot {
    hash: u64,
    pk_inline: [u8; OVERLAY_INLINE_PK_MAX],
    pk_len: u32,
    val_off: u32,
    val_len: u32,
}

impl OverlaySlot {
    const EMPTY: Self = Self {
        hash: 0,
        pk_inline: [0; OVERLAY_INLINE_PK_MAX],
        pk_len: 0,
        val_off: 0,
        val_len: OVERLAY_TOMBSTONE,
    };

    #[inline(always)]
    fn pk_oob_off(&self) -> u32 {
        u32::from_le_bytes([
            self.pk_inline[0],
            self.pk_inline[1],
            self.pk_inline[2],
            self.pk_inline[3],
        ])
    }

    #[inline(always)]
    fn set_pk_oob_off(&mut self, off: u32) {
        let bytes = off.to_le_bytes();
        self.pk_inline[0] = bytes[0];
        self.pk_inline[1] = bytes[1];
        self.pk_inline[2] = bytes[2];
        self.pk_inline[3] = bytes[3];
    }
}

const _: () = assert!(std::mem::size_of::<OverlaySlot>() == 32);
const _: () = assert!(std::mem::align_of::<OverlaySlot>() == 8);

#[derive(Clone, Default)]
pub(crate) struct OverlayShard {
    tags: Vec<u8>,
    buckets: Vec<OverlaySlot>,
    arena: Vec<u8>,
    entries: usize,
    dead_bytes: usize,
}

impl OverlayShard {
    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        self.buckets.len()
    }

    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries == 0
    }

    #[inline(always)]
    fn pk_slice<'a>(&'a self, slot: &'a OverlaySlot) -> &'a [u8] {
        let len = slot.pk_len as usize;
        if len <= OVERLAY_INLINE_PK_MAX {
            &slot.pk_inline[..len]
        } else {
            let start = slot.pk_oob_off() as usize;
            let end = start + len;
            self.arena.get(start..end).unwrap_or(&[])
        }
    }

    #[inline(always)]
    fn pk_matches(&self, slot: &OverlaySlot, pk: &[u8]) -> bool {
        let len = pk.len();
        if len == 9 {
            let a = u64::from_ne_bytes([
                slot.pk_inline[0],
                slot.pk_inline[1],
                slot.pk_inline[2],
                slot.pk_inline[3],
                slot.pk_inline[4],
                slot.pk_inline[5],
                slot.pk_inline[6],
                slot.pk_inline[7],
            ]);
            let b = u64::from_ne_bytes([pk[0], pk[1], pk[2], pk[3], pk[4], pk[5], pk[6], pk[7]]);
            return a == b && slot.pk_inline[8] == pk[8];
        }
        if len <= OVERLAY_INLINE_PK_MAX {
            return &slot.pk_inline[..len] == pk;
        }
        let start = slot.pk_oob_off() as usize;
        let end = start + len;
        self.arena.get(start..end) == Some(pk)
    }

    #[inline(always)]
    fn val_slice(&self, slot: &OverlaySlot) -> Option<&[u8]> {
        if slot.val_len == OVERLAY_TOMBSTONE {
            return None;
        }
        let start = slot.val_off as usize;
        let end = start + slot.val_len as usize;
        Some(self.arena.get(start..end).unwrap_or(&[]))
    }

    #[inline(always)]
    pub(crate) fn value_at(&self, idx: usize) -> Option<&[u8]> {
        if *self.tags.get(idx)? == 0 {
            return None;
        }
        let slot = self.buckets.get(idx)?;
        self.val_slice(slot)
    }

    #[inline]
    fn get_with_hash(&self, pk: &[u8], hash: u64) -> Option<Option<&[u8]>> {
        let tags = self.tags.as_slice();
        let buckets = self.buckets.as_slice();
        let cap = tags.len();
        if cap == 0 || cap != buckets.len() || !cap.is_power_of_two() {
            return None;
        }
        let mask = cap - 1;
        let tag = overlay_hash_tag(hash);
        let mut i = overlay_bucket_start(hash, mask);
        loop {
            let &t = tags.get(i)?;
            if t == 0 {
                return None;
            }
            if t == tag {
                let slot = buckets.get(i)?;
                if slot.hash == hash
                    && slot.pk_len as usize == pk.len()
                    && self.pk_matches(slot, pk)
                {
                    return Some(self.val_slice(slot));
                }
            }
            i = (i + 1) & mask;
        }
    }

    #[cold]
    #[inline(never)]
    fn grow_index_cold(&mut self) {
        let min_cap = (self.entries + 1)
            .saturating_mul(10)
            .div_ceil(7)
            .next_power_of_two()
            .max(OVERLAY_INITIAL_CAP);
        let new_cap = self.tags.len().saturating_mul(2).max(min_cap);
        let mut new_tags = vec![0u8; new_cap];
        let mut new_buckets = vec![OverlaySlot::EMPTY; new_cap];
        let mask = new_cap - 1;
        for (&old_tag, &slot) in self.tags.iter().zip(self.buckets.iter()) {
            if old_tag == 0 {
                continue;
            }
            let mut i = overlay_bucket_start(slot.hash, mask);
            while new_tags[i] != 0 {
                i = (i + 1) & mask;
            }
            new_tags[i] = old_tag;
            new_buckets[i] = slot;
        }
        self.tags = new_tags;
        self.buckets = new_buckets;
    }

    #[cold]
    #[inline(never)]
    fn compact_arena_cold(&mut self) {
        let live_est = self.arena.len().saturating_sub(self.dead_bytes);
        let mut new_arena = Vec::with_capacity(live_est);
        for (&tag, slot) in self.tags.iter().zip(self.buckets.iter_mut()) {
            if tag == 0 {
                continue;
            }
            let pk_len = slot.pk_len as usize;
            if pk_len > OVERLAY_INLINE_PK_MAX {
                let pk_start = slot.pk_oob_off() as usize;
                let pk_end = pk_start + pk_len;
                let new_pk_off = new_arena.len() as u32;
                if let Some(pk_bytes) = self.arena.get(pk_start..pk_end) {
                    new_arena.extend_from_slice(pk_bytes);
                }
                slot.set_pk_oob_off(new_pk_off);
            }
            if slot.val_len != OVERLAY_TOMBSTONE {
                let val_start = slot.val_off as usize;
                let val_end = val_start + slot.val_len as usize;
                let new_val_off = new_arena.len() as u32;
                if let Some(val_bytes) = self.arena.get(val_start..val_end) {
                    new_arena.extend_from_slice(val_bytes);
                }
                slot.val_off = new_val_off;
            }
        }
        self.arena = new_arena;
        self.dead_bytes = 0;
    }

    fn upsert_with_hash(&mut self, pk: &[u8], hash: u64, val: Option<&[u8]>) -> (bool, bool) {
        let tag = overlay_hash_tag(hash);
        let mut insert_bucket = 0usize;
        let cap = self.tags.len();
        if cap > 0 && cap == self.buckets.len() {
            let mask = cap - 1;
            let mut i = overlay_bucket_start(hash, mask);
            loop {
                let t = self.tags[i];
                if t == 0 {
                    insert_bucket = i;
                    break;
                }
                if t == tag {
                    let slot = self.buckets[i];
                    if slot.hash == hash
                        && slot.pk_len as usize == pk.len()
                        && self.pk_matches(&slot, pk)
                    {
                        let (val_off, val_len) = match val {
                            Some(bytes) => {
                                let off = self.arena.len() as u32;
                                self.arena.extend_from_slice(bytes);
                                (off, bytes.len() as u32)
                            }
                            None => (0u32, OVERLAY_TOMBSTONE),
                        };
                        let was_live = slot.val_len != OVERLAY_TOMBSTONE;
                        if was_live {
                            self.dead_bytes += slot.val_len as usize;
                        }
                        if let Some(slot_mut) = self.buckets.get_mut(i) {
                            slot_mut.val_off = val_off;
                            slot_mut.val_len = val_len;
                        }
                        if self.dead_bytes >= 4096 && self.dead_bytes * 2 > self.arena.len() {
                            self.compact_arena_cold();
                        }
                        return (false, was_live);
                    }
                }
                i = (i + 1) & mask;
            }
        }

        if (self.entries + 1) * 10 > self.tags.len() * 7 {
            self.grow_index_cold();
            let mask = self.tags.len() - 1;
            let mut i = overlay_bucket_start(hash, mask);
            while self.tags[i] != 0 {
                i = (i + 1) & mask;
            }
            insert_bucket = i;
        }

        let mut new_slot = OverlaySlot {
            hash,
            pk_inline: [0; OVERLAY_INLINE_PK_MAX],
            pk_len: pk.len() as u32,
            val_off: 0,
            val_len: OVERLAY_TOMBSTONE,
        };
        if pk.len() <= OVERLAY_INLINE_PK_MAX {
            new_slot.pk_inline[..pk.len()].copy_from_slice(pk);
        } else {
            let pk_off = self.arena.len() as u32;
            self.arena.extend_from_slice(pk);
            new_slot.set_pk_oob_off(pk_off);
        }
        if let Some(bytes) = val {
            new_slot.val_off = self.arena.len() as u32;
            new_slot.val_len = bytes.len() as u32;
            self.arena.extend_from_slice(bytes);
        }
        if let (Some(t), Some(b)) = (
            self.tags.get_mut(insert_bucket),
            self.buckets.get_mut(insert_bucket),
        ) {
            *t = tag;
            *b = new_slot;
            self.entries += 1;
        }
        (true, false)
    }
}

#[derive(Clone)]
pub(crate) struct HotOverlayMap {
    shards: Box<[Arc<OverlayShard>; OVERLAY_SHARDS]>,
    live_count: usize,
    total_entries: usize,
}

const _: () = assert!(std::mem::size_of::<HotOverlayMap>() == 24);

impl HotOverlayMap {
    pub(crate) fn empty() -> Self {
        let empty_shard = Arc::new(OverlayShard::default());
        let shards = Box::new(std::array::from_fn(|_| Arc::clone(&empty_shard)));
        Self {
            shards,
            live_count: 0,
            total_entries: 0,
        }
    }

    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.total_entries == 0
    }

    #[inline(always)]
    pub(crate) fn has_live(&self) -> bool {
        self.live_count > 0
    }

    #[inline(always)]
    pub(crate) fn live_count(&self) -> usize {
        self.live_count
    }

    #[inline]
    pub(crate) fn get_with_hash(&self, pk: &[u8], hash: u64) -> Option<Option<&[u8]>> {
        if self.total_entries == 0 {
            return None;
        }
        let shard_idx = (hash as usize) & (OVERLAY_SHARDS - 1);
        self.shards[shard_idx].get_with_hash(pk, hash)
    }

    pub(crate) fn upsert(&mut self, pk: &[u8], val: Option<&[u8]>) {
        let hash = wyhash_bytes(pk);
        let shard_idx = (hash as usize) & (OVERLAY_SHARDS - 1);
        let shard = Arc::make_mut(&mut self.shards[shard_idx]);
        let now_live = val.is_some();
        let (inserted, was_live) = shard.upsert_with_hash(pk, hash, val);
        if inserted {
            self.total_entries += 1;
            if now_live {
                self.live_count += 1;
            }
        } else if !was_live && now_live {
            self.live_count += 1;
        } else if was_live && !now_live {
            self.live_count = self.live_count.saturating_sub(1);
        }
    }

    pub(crate) fn shards(&self) -> &[Arc<OverlayShard>] {
        self.shards.as_slice()
    }

    pub(crate) fn for_each_live<F>(&self, mut f: F)
    where
        F: FnMut(&[u8], &[u8]),
    {
        if self.live_count == 0 {
            return;
        }
        for shard in self.shards.iter() {
            if shard.is_empty() {
                continue;
            }
            for (&tag, slot) in shard.tags.iter().zip(shard.buckets.iter()) {
                if tag != 0
                    && let Some(payload) = shard.val_slice(slot)
                {
                    f(shard.pk_slice(slot), payload);
                }
            }
        }
    }
}
