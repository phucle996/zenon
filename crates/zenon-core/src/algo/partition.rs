use crate::types::vocab::{fast_hash_bytes, fast_hash_u64, fast_range};

pub const MAX_BATCH_WORKERS: usize = 64;

const GOLDEN_RATIO_64: u64 = 0x9E37_79B9_7F4A_7C15;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchSlice {
    pub worker_idx: u16,
    pub start: usize,
    pub len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchPartitionPlan {
    slices: [BatchSlice; MAX_BATCH_WORKERS],
    active_workers: usize,
}

impl BatchPartitionPlan {
    pub fn build(total_items: usize, num_workers: usize) -> Self {
        let mut slices = [BatchSlice::default(); MAX_BATCH_WORKERS];
        let active_workers = total_items.min(num_workers.min(MAX_BATCH_WORKERS));
        if active_workers == 0 {
            return Self {
                slices,
                active_workers: 0,
            };
        }
        let base = total_items / active_workers;
        let rem = total_items % active_workers;
        let mut start = 0usize;
        let mut worker_idx = 0usize;
        while worker_idx < active_workers {
            let len = base + usize::from(worker_idx < rem);
            slices[worker_idx] = BatchSlice {
                worker_idx: worker_idx as u16,
                start,
                len,
            };
            start += len;
            worker_idx += 1;
        }
        Self {
            slices,
            active_workers,
        }
    }

    #[inline(always)]
    pub fn active_slices(&self) -> &[BatchSlice] {
        &self.slices[..self.active_workers]
    }
}

#[inline(always)]
pub const fn route_core_by_key(table_id: u32, key_hash: u64, num_cores: u64) -> u64 {
    if num_cores <= 1 {
        return 0;
    }
    let mixed = fast_hash_u64(((table_id as u64).wrapping_mul(GOLDEN_RATIO_64)) ^ key_hash);
    fast_range(mixed, num_cores)
}

#[inline(always)]
pub fn route_core_by_bytes(table_id: u32, key_bytes: &[u8], num_cores: u64) -> u64 {
    if num_cores <= 1 {
        return 0;
    }
    let key_hash = fast_hash_bytes(key_bytes);
    route_core_by_key(table_id, key_hash, num_cores)
}

#[inline(always)]
pub fn compute_batch_slice(
    total_items: usize,
    num_workers: usize,
    worker_idx: usize,
) -> (usize, usize) {
    if num_workers == 0 || worker_idx >= num_workers || total_items == 0 {
        return (total_items, 0);
    }
    let base = total_items / num_workers;
    let rem = total_items % num_workers;
    let len = base + usize::from(worker_idx < rem);
    let start = worker_idx * base + worker_idx.min(rem);
    (start, len)
}

#[inline(always)]
pub fn route_core_by_key_asm(table_id: u32, key_hash: u64, num_cores: u64) -> u64 {
    route_core_by_key(table_id, key_hash, num_cores)
}

#[inline(always)]
pub fn route_core_by_bytes_asm(table_id: u32, key_bytes: &[u8], num_cores: u64) -> u64 {
    route_core_by_bytes(table_id, key_bytes, num_cores)
}

#[inline(always)]
pub fn compute_batch_slice_asm(
    total_items: usize,
    num_workers: usize,
    worker_idx: usize,
) -> (usize, usize) {
    compute_batch_slice(total_items, num_workers, worker_idx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_core_deterministic_and_bounded() {
        assert_eq!(route_core_by_key_asm(1, 0xDEAD_BEEF, 0), 0);
        assert_eq!(route_core_by_key_asm(1, 0xDEAD_BEEF, 1), 0);
        assert_eq!(route_core_by_bytes_asm(1, b"pk:1", 0), 0);
        assert_eq!(route_core_by_bytes_asm(1, b"pk:1", 1), 0);

        for num_cores in [2u64, 3, 4, 7, 12, 16, 24] {
            let mut seen_key = vec![false; num_cores as usize];
            let mut seen_bytes = vec![false; num_cores as usize];
            for k in 0u64..1024 {
                let c1 = route_core_by_key_asm(7, k, num_cores);
                let c2 = route_core_by_key_asm(7, k, num_cores);
                assert_eq!(c1, c2);
                assert!(c1 < num_cores);
                seen_key[c1 as usize] = true;

                let key_bytes = k.to_le_bytes();
                let b1 = route_core_by_bytes_asm(7, &key_bytes, num_cores);
                let b2 = route_core_by_bytes_asm(7, &key_bytes, num_cores);
                assert_eq!(b1, b2);
                assert!(b1 < num_cores);
                seen_bytes[b1 as usize] = true;
            }
            assert!(seen_key.iter().all(|&hit| hit));
            assert!(seen_bytes.iter().all(|&hit| hit));
        }
    }

    #[test]
    fn batch_partition_disjoint_cover() {
        assert!(BatchPartitionPlan::build(0, 4).active_slices().is_empty());
        assert!(BatchPartitionPlan::build(10, 0).active_slices().is_empty());
        assert_eq!(compute_batch_slice_asm(10, 0, 0), (10, 0));
        assert_eq!(compute_batch_slice_asm(10, 4, 4), (10, 0));
        assert_eq!(compute_batch_slice_asm(0, 4, 0), (0, 0));

        for total in [1usize, 2, 3, 7, 16, 63, 64, 65, 1000] {
            for workers in [1usize, 2, 3, 4, 7, 16, 64, 128] {
                let plan = BatchPartitionPlan::build(total, workers);
                let slices = plan.active_slices();
                assert_eq!(slices.len(), total.min(workers.min(MAX_BATCH_WORKERS)));

                let mut cursor = 0usize;
                let mut min_len = usize::MAX;
                let mut max_len = 0usize;
                for (i, s) in slices.iter().enumerate() {
                    assert_eq!(s.worker_idx as usize, i);
                    assert_eq!(s.start, cursor);
                    assert!(s.len > 0);
                    cursor += s.len;
                    min_len = min_len.min(s.len);
                    max_len = max_len.max(s.len);
                }
                assert_eq!(cursor, total);
                assert!(max_len - min_len <= 1);
            }
        }
    }
}
