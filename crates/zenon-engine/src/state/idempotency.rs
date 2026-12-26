use zenon_core::wyhash_u64;

pub const IDEMPOTENCY_BUCKETS: usize = 1024;
const WAYS: usize = 4;
const TOTAL_SLOTS: usize = IDEMPOTENCY_BUCKETS * WAYS;

#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
struct IdempotencySlot {
    producer_hash: u64,
    req_seq: u64,
    rows_affected: u64,
    stamp: u64,
}

pub struct IdempotencyCache {
    slots: Box<[IdempotencySlot; TOTAL_SLOTS]>,
    clock: u64,
}

impl Default for IdempotencyCache {
    fn default() -> Self {
        Self::new()
    }
}

impl IdempotencyCache {
    pub fn new() -> Self {
        Self {
            slots: Box::new([IdempotencySlot::default(); TOTAL_SLOTS]),
            clock: 1,
        }
    }

    #[inline(always)]
    fn bucket_base(producer_hash: u64, req_seq: u64) -> usize {
        let h = wyhash_u64(producer_hash ^ req_seq.rotate_left(17));
        ((h as usize) & (IDEMPOTENCY_BUCKETS - 1)) * WAYS
    }

    #[inline]
    pub fn lookup(&self, producer_hash: u64, req_seq: u64) -> Option<u64> {
        if req_seq == 0 {
            return None;
        }
        let base = Self::bucket_base(producer_hash, req_seq);
        let way = &self.slots[base..base + WAYS];
        for s in way {
            if s.req_seq == req_seq && s.producer_hash == producer_hash {
                return Some(s.rows_affected);
            }
        }
        None
    }

    #[inline]
    pub fn record(&mut self, producer_hash: u64, req_seq: u64, rows_affected: u64) {
        if req_seq == 0 {
            return;
        }
        let stamp = self.clock;
        self.clock = self.clock.wrapping_add(1).max(1);
        let base = Self::bucket_base(producer_hash, req_seq);
        let way = &mut self.slots[base..base + WAYS];
        let mut victim = 0usize;
        let mut oldest = u64::MAX;
        for (i, s) in way.iter_mut().enumerate() {
            if s.req_seq == req_seq && s.producer_hash == producer_hash {
                s.rows_affected = rows_affected;
                s.stamp = stamp;
                return;
            }
            if s.req_seq == 0 {
                *s = IdempotencySlot {
                    producer_hash,
                    req_seq,
                    rows_affected,
                    stamp,
                };
                return;
            }
            if s.stamp < oldest {
                oldest = s.stamp;
                victim = i;
            }
        }
        way[victim] = IdempotencySlot {
            producer_hash,
            req_seq,
            rows_affected,
            stamp,
        };
    }
}

#[inline(never)]
pub fn idempotency_lookup_asm(
    cache: &IdempotencyCache,
    producer_hash: u64,
    req_seq: u64,
) -> Option<u64> {
    cache.lookup(producer_hash, req_seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idempotency_cache_dedup() {
        let mut cache = IdempotencyCache::new();
        assert_eq!(cache.lookup(11, 0), None);
        assert_eq!(cache.lookup(11, 1), None);
        cache.record(11, 1, 3);
        assert_eq!(cache.lookup(11, 1), Some(3));
        assert_eq!(cache.lookup(12, 1), None);
        assert_eq!(idempotency_lookup_asm(&cache, 11, 1), Some(3));
        for seq in 2u64..128 {
            cache.record(11, seq, seq * 2);
            assert_eq!(cache.lookup(11, seq), Some(seq * 2));
        }
    }
}
