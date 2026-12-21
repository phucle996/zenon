use zenon_core::{
    BatchPartitionPlan, CoreId, MAX_BATCH_WORKERS, Result, TableId, bootstrap_probe,
    pin_thread_to_core, route_core_by_bytes_asm,
};

pub const PARALLEL_SCAN_MIN_PAGES: usize = 2;
pub const PARALLEL_SCAN_MIN_ROWS: usize = 4_096;
pub const PARALLEL_WRITE_MIN_ROWS: usize = 64;

#[inline]
pub fn batch_worker_count() -> usize {
    // QUIRK: Linux available_parallelism() reads sched_getaffinity(0), which returns 1 on pinned frontline/writer threads; use boot-probed logical_cpus instead.
    let probed = bootstrap_probe()
        .map(|p| p.cpu.logical_cpus as usize)
        .unwrap_or_else(|_| std::thread::available_parallelism().map_or(1, |n| n.get()));
    probed.clamp(1, MAX_BATCH_WORKERS)
}

pub fn parallel_map_pages<T, R, F>(pages: &[T], num_workers: usize, map_slice: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&[T]) -> R + Sync,
{
    let plan = BatchPartitionPlan::build(pages.len(), num_workers);
    let slices = plan.active_slices();
    if slices.is_empty() {
        return Vec::new();
    }
    if slices.len() == 1 {
        let s = slices[0];
        return vec![map_slice(&pages[s.start..s.start + s.len])];
    }

    let online_cpus = batch_worker_count();
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(slices.len() - 1);
        for s in &slices[1..] {
            let sub = &pages[s.start..s.start + s.len];
            let target_core = CoreId((s.worker_idx as usize % online_cpus) as u16);
            let f = &map_slice;
            handles.push(scope.spawn(move || {
                // QUIRK: child threads inherit the parent's single-core affinity mask; re-pin across online cores for true N-core parallelism.
                let _ = pin_thread_to_core(target_core);
                f(sub)
            }));
        }
        let first = map_slice(&pages[slices[0].start..slices[0].start + slices[0].len]);
        let mut out = Vec::with_capacity(slices.len());
        out.push(first);
        for h in handles {
            out.push(h.join().expect("parallel_map_pages worker panicked"));
        }
        out
    })
}

pub fn partition_indices_by_key(
    table_id: TableId,
    encoded_keys: &[Vec<u8>],
    num_cores: usize,
) -> Vec<Vec<usize>> {
    let cores = num_cores.max(1);
    if cores == 1 {
        return vec![(0..encoded_keys.len()).collect()];
    }
    let mut shards: Vec<Vec<usize>> = (0..cores).map(|_| Vec::new()).collect();
    let cores_u64 = cores as u64;
    for (idx, key) in encoded_keys.iter().enumerate() {
        let core = route_core_by_bytes_asm(table_id.0, key, cores_u64) as usize;
        shards[core].push(idx);
    }
    shards
}

pub fn parallel_encode_write_shards<R, T, F>(
    shards: &[Vec<usize>],
    rows: &[R],
    encode_shard: F,
) -> Result<Vec<T>>
where
    R: Sync,
    T: Send,
    F: Fn(usize, &[usize], &[R]) -> Result<T> + Sync,
{
    let non_empty: Vec<(usize, &[usize])> = shards
        .iter()
        .enumerate()
        .filter(|(_, indices)| !indices.is_empty())
        .map(|(core_idx, indices)| (core_idx, indices.as_slice()))
        .collect();
    if non_empty.is_empty() {
        return Ok(Vec::new());
    }
    if non_empty.len() == 1 {
        let (core_idx, indices) = non_empty[0];
        return Ok(vec![encode_shard(core_idx, indices, rows)?]);
    }

    let online_cpus = batch_worker_count();
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(non_empty.len() - 1);
        for &(core_idx, indices) in &non_empty[1..] {
            let target_core = CoreId((core_idx % online_cpus) as u16);
            let f = &encode_shard;
            handles.push(scope.spawn(move || {
                // QUIRK: child threads inherit the writer's single-core affinity mask; re-pin to shard core for true N-core parallelism.
                let _ = pin_thread_to_core(target_core);
                f(core_idx, indices, rows)
            }));
        }
        let first = encode_shard(non_empty[0].0, non_empty[0].1, rows);
        let mut out = Vec::with_capacity(non_empty.len());
        let mut first_err = None;
        match first {
            Ok(v) => out.push(v),
            Err(e) => first_err = Some(e),
        }
        for h in handles {
            match h
                .join()
                .expect("parallel_encode_write_shards worker panicked")
            {
                Ok(v) => out.push(v),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(out),
        }
    })
}

#[cfg(test)]
mod tests {
    use zenon_core::ZenonError;

    use super::*;

    #[test]
    fn parallel_map_pages_deterministic() {
        let empty: &[u64] = &[];
        assert!(parallel_map_pages(empty, 4, |s| s.len()).is_empty());

        let pages: Vec<u64> = (1..=37).collect();
        let single = parallel_map_pages(&pages, 1, |s| s.to_vec());
        assert_eq!(single.len(), 1);
        assert_eq!(single[0], pages);

        let mapped = parallel_map_pages(&pages, 4, |s| (s[0], s.len(), s.iter().sum::<u64>()));
        assert_eq!(mapped.len(), 4);
        assert_eq!(mapped[0].0, 1);
        assert!(mapped.windows(2).all(|w| w[0].0 < w[1].0));
        let total_len: usize = mapped.iter().map(|m| m.1).sum();
        let total_sum: u64 = mapped.iter().map(|m| m.2).sum();
        assert_eq!(total_len, pages.len());
        assert_eq!(total_sum, pages.iter().sum::<u64>());
    }

    #[test]
    fn partition_indices_key_affinity() {
        let table_id = TableId(9);
        let mut keys: Vec<Vec<u8>> = (0..128u64).map(|k| k.to_le_bytes().to_vec()).collect();
        keys.push(42u64.to_le_bytes().to_vec());
        keys.push(7u64.to_le_bytes().to_vec());

        let shards = partition_indices_by_key(table_id, &keys, 4);
        assert_eq!(shards.len(), 4);
        let mut seen = vec![false; keys.len()];
        let mut dup42_shard = None;
        let mut dup7_shard = None;
        for (core_idx, idxs) in shards.iter().enumerate() {
            for &i in idxs {
                assert!(!seen[i]);
                seen[i] = true;
                if i == 42 || i == 128 {
                    match dup42_shard {
                        None => dup42_shard = Some(core_idx),
                        Some(prev) => assert_eq!(prev, core_idx),
                    }
                }
                if i == 7 || i == 129 {
                    match dup7_shard {
                        None => dup7_shard = Some(core_idx),
                        Some(prev) => assert_eq!(prev, core_idx),
                    }
                }
            }
        }
        assert!(seen.into_iter().all(|v| v));

        let encoded = parallel_encode_write_shards(&shards, &keys, |core_idx, indices, rows| {
            Ok((
                core_idx,
                indices.iter().map(|&i| rows[i].len()).sum::<usize>(),
            ))
        })
        .unwrap();
        assert!(encoded.windows(2).all(|w| w[0].0 < w[1].0));
        let total_bytes: usize = encoded.iter().map(|(_, b)| *b).sum();
        assert_eq!(total_bytes, keys.len() * 8);

        let err = parallel_encode_write_shards(&shards, &keys, |core_idx, _, _| {
            if core_idx == dup42_shard.unwrap() {
                Err(ZenonError::DuplicateKey("dup".into()))
            } else {
                Ok(core_idx)
            }
        });
        assert!(matches!(err, Err(ZenonError::DuplicateKey(_))));
    }
}
