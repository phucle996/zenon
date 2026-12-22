use std::sync::atomic::{AtomicU64, Ordering};

use zenon_core::{Result, ZenonError, fast_hash_bytes_asm, vocab::fast_hash_u64};

use super::flat_table::{EMPTY_ROW_IDX, FlatTableBuffer};

pub const EMPTY_SLOT: u32 = EMPTY_ROW_IDX;
pub const PREFETCH_DIST: usize = 16;

pub const PROBE_MODE_INNER: u8 = 0;
pub const PROBE_MODE_LEFT: u8 = 1;
pub const PROBE_MODE_SEMI: u8 = 2;
pub const PROBE_MODE_ANTI: u8 = 3;

#[unsafe(no_mangle)]
#[inline(never)]
pub fn hash_join_keys_i64_asm(keys: &[i64], out_hashes: &mut [u64]) {
    let n = keys.len().min(out_hashes.len());
    let mut i = 0usize;
    let kp = keys.as_ptr();
    let op = out_hashes.as_mut_ptr();
    while i + 4 <= n {
        // SAFETY: i + 4 <= n <= keys.len() and n <= out_hashes.len().
        unsafe {
            let k0 = *kp.add(i) as u64;
            let k1 = *kp.add(i + 1) as u64;
            let k2 = *kp.add(i + 2) as u64;
            let k3 = *kp.add(i + 3) as u64;
            *op.add(i) = fast_hash_u64(k0);
            *op.add(i + 1) = fast_hash_u64(k1);
            *op.add(i + 2) = fast_hash_u64(k2);
            *op.add(i + 3) = fast_hash_u64(k3);
        }
        i += 4;
    }
    while i < n {
        // SAFETY: i < n <= keys.len() and n <= out_hashes.len().
        unsafe {
            *op.add(i) = fast_hash_u64(*kp.add(i) as u64);
        }
        i += 1;
    }
}

#[derive(Clone, Copy)]
pub struct FlatHashBuildI64<'a> {
    pub slots: &'a [u32],
    pub next: &'a [u32],
    pub hashes: &'a [u64],
    pub keys: &'a [i64],
}

#[derive(Clone, Copy)]
pub struct FlatHashProbeI64<'a> {
    pub hashes: &'a [u64],
    pub keys: &'a [i64],
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn probe_flat_hash_i64_l2_asm(
    build: &FlatHashBuildI64<'_>,
    probe: &FlatHashProbeI64<'_>,
    out_probe: &mut [u32],
    out_build: &mut [u32],
    in_out_state: &mut [usize; 3],
    mode: u8,
) -> usize {
    let slots = build.slots;
    let next = build.next;
    let build_hashes = build.hashes;
    let build_keys = build.keys;
    let probe_hashes = probe.hashes;
    let probe_keys = probe.keys;
    let slot_count = slots.len();
    let build_len = build_hashes.len();
    let n = probe_hashes.len().min(probe_keys.len());
    let cap = out_probe.len().min(out_build.len());
    if slot_count == 0
        || !slot_count.is_power_of_two()
        || next.len() < build_len
        || build_keys.len() < build_len
        || cap == 0
    {
        return 0;
    }

    let mask = slot_count - 1;
    let slots_ptr = slots.as_ptr();
    let next_ptr = next.as_ptr();
    let bh_ptr = build_hashes.as_ptr();
    let bk_ptr = build_keys.as_ptr();
    let ph_ptr = probe_hashes.as_ptr();
    let pk_ptr = probe_keys.as_ptr();
    let out_p = out_probe.as_mut_ptr();
    let out_b = out_build.as_mut_ptr();

    let mut i = in_out_state[0];
    let mut cur = in_out_state[1] as u32;
    let mut matched = in_out_state[2] != 0;
    let mut written = 0usize;

    while i < n {
        // SAFETY: i < n <= probe_hashes.len() and probe_keys.len().
        let ph = unsafe { *ph_ptr.add(i) };
        // SAFETY: i < n <= probe_keys.len().
        let pk = unsafe { *pk_ptr.add(i) };

        if cur == EMPTY_SLOT && !matched {
            #[cfg(target_arch = "x86_64")]
            if i + PREFETCH_DIST < n {
                // SAFETY: i + PREFETCH_DIST < n <= probe_hashes.len(), and pf_bucket <= mask < slot_count.
                unsafe {
                    let pf_h = *ph_ptr.add(i + PREFETCH_DIST);
                    let pf_bucket = (pf_h as usize) & mask;
                    core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T1 }>(
                        slots_ptr.add(pf_bucket).cast::<i8>(),
                    );
                }
            }
            let bucket = (ph as usize) & mask;
            // SAFETY: bucket <= mask < slot_count.
            cur = unsafe { *slots_ptr.add(bucket) };
        }

        while cur != EMPTY_SLOT {
            let bidx = cur as usize;
            if bidx >= build_len {
                break;
            }
            // SAFETY: bidx < build_len <= build_hashes.len(), build_keys.len(), next.len().
            let bh = unsafe { *bh_ptr.add(bidx) };
            // SAFETY: bidx < build_len <= build_keys.len().
            let bk = unsafe { *bk_ptr.add(bidx) };
            // SAFETY: bidx < build_len <= next.len().
            let nxt = unsafe { *next_ptr.add(bidx) };

            if bh == ph && bk == pk {
                matched = true;
                if mode == PROBE_MODE_ANTI {
                    break;
                }
                if written == cap {
                    in_out_state[0] = i;
                    in_out_state[1] = bidx;
                    in_out_state[2] = 1;
                    return written;
                }
                // SAFETY: written < cap <= out_probe.len() and out_build.len().
                unsafe {
                    *out_p.add(written) = i as u32;
                    *out_b.add(written) = cur;
                }
                written += 1;
                if mode == PROBE_MODE_SEMI {
                    break;
                }
            }
            cur = nxt;
        }

        if !matched && (mode == PROBE_MODE_LEFT || mode == PROBE_MODE_ANTI) {
            if written == cap {
                in_out_state[0] = i;
                in_out_state[1] = EMPTY_SLOT as usize;
                in_out_state[2] = 0;
                return written;
            }
            // SAFETY: written < cap <= out_probe.len() and out_build.len().
            unsafe {
                *out_p.add(written) = i as u32;
                *out_b.add(written) = EMPTY_SLOT;
            }
            written += 1;
        }

        i += 1;
        cur = EMPTY_SLOT;
        matched = false;
    }

    in_out_state[0] = i;
    in_out_state[1] = EMPTY_SLOT as usize;
    in_out_state[2] = 0;
    written
}

#[derive(Debug)]
pub enum FlatJoinKeys {
    SingleI64 { keys: Vec<i64> },
    CompositeBytes { data: Vec<u8>, offsets: Vec<u32> },
}

impl FlatJoinKeys {
    pub fn estimated_bytes(&self) -> usize {
        match self {
            Self::SingleI64 { keys } => keys.capacity() * 8,
            Self::CompositeBytes { data, offsets } => data.capacity() + offsets.capacity() * 4,
        }
    }
}

#[repr(C, align(64))]
#[derive(Debug)]
pub struct FlatJoinBuildArena {
    pub slots: Vec<u32>,
    pub next: Vec<u32>,
    pub hashes: Vec<u64>,
    pub keys: FlatJoinKeys,
    pub build_table: FlatTableBuffer,
    pub matched_bits: Vec<AtomicU64>,
    pub max_build_bytes: usize,
}

#[derive(Clone, Copy)]
pub struct FlatHashProbeBytes<'a> {
    pub hashes: &'a [u64],
    pub data: &'a [u8],
    pub offsets: &'a [u32],
}

impl FlatJoinBuildArena {
    pub fn build_i64(
        build_table: FlatTableBuffer,
        keys: Vec<i64>,
        is_null: &[bool],
        max_build_bytes: usize,
    ) -> Result<Self> {
        Self::build_i64_opt(build_table, keys, is_null, false, max_build_bytes)
    }

    pub fn build_i64_opt(
        build_table: FlatTableBuffer,
        keys: Vec<i64>,
        is_null: &[bool],
        track_matched: bool,
        max_build_bytes: usize,
    ) -> Result<Self> {
        let row_count = keys.len();
        let slot_count = (row_count.saturating_mul(2)).max(8).next_power_of_two();
        let mask = slot_count - 1;
        let mut hashes = vec![0u64; row_count];
        hash_join_keys_i64_asm(&keys, &mut hashes);
        let matched_bits = if track_matched {
            (0..row_count.div_ceil(64))
                .map(|_| AtomicU64::new(0))
                .collect()
        } else {
            Vec::new()
        };

        let mut arena = Self {
            slots: vec![EMPTY_SLOT; slot_count],
            next: vec![EMPTY_SLOT; row_count],
            hashes,
            keys: FlatJoinKeys::SingleI64 { keys },
            build_table,
            matched_bits,
            max_build_bytes,
        };
        arena.check_budget()?;

        if is_null.is_empty() {
            for ri in 0..row_count {
                let bucket = (arena.hashes[ri] as usize) & mask;
                arena.next[ri] = arena.slots[bucket];
                arena.slots[bucket] = ri as u32;
            }
        } else {
            for (ri, &null) in is_null.iter().enumerate().take(row_count) {
                if null {
                    continue;
                }
                let bucket = (arena.hashes[ri] as usize) & mask;
                arena.next[ri] = arena.slots[bucket];
                arena.slots[bucket] = ri as u32;
            }
        }
        Ok(arena)
    }

    pub fn build_i64_from_table(
        build_table: FlatTableBuffer,
        key_col: usize,
        track_matched: bool,
        max_build_bytes: usize,
    ) -> Result<Self> {
        let row_count = build_table.row_count;
        let mut keys = Vec::with_capacity(row_count);
        let col = &build_table.cols[key_col];
        let has_nulls = col.has_nulls();
        let mut is_null = if has_nulls {
            Vec::with_capacity(row_count)
        } else {
            Vec::new()
        };
        if let Some(vals) = col.as_i64_slice() {
            if !has_nulls {
                keys.extend_from_slice(&vals[..row_count]);
            } else {
                for (r, &v) in vals.iter().take(row_count).enumerate() {
                    if col.is_null(r) {
                        keys.push(0);
                        is_null.push(true);
                    } else {
                        keys.push(v);
                        is_null.push(false);
                    }
                }
            }
        } else if let Some(vals) = col.as_i32_slice() {
            if !has_nulls {
                keys.extend(vals.iter().take(row_count).map(|&v| v as i64));
            } else {
                for (r, &v) in vals.iter().take(row_count).enumerate() {
                    if col.is_null(r) {
                        keys.push(0);
                        is_null.push(true);
                    } else {
                        keys.push(v as i64);
                        is_null.push(false);
                    }
                }
            }
        } else {
            return Err(ZenonError::InvalidArg(
                "build_i64_from_table expects integer col".into(),
            ));
        }
        Self::build_i64_opt(build_table, keys, &is_null, track_matched, max_build_bytes)
    }

    pub fn build_bytes(
        build_table: FlatTableBuffer,
        data: Vec<u8>,
        offsets: Vec<u32>,
        is_null: &[bool],
        max_build_bytes: usize,
    ) -> Result<Self> {
        Self::build_bytes_opt(build_table, data, offsets, is_null, false, max_build_bytes)
    }

    pub fn build_bytes_opt(
        build_table: FlatTableBuffer,
        data: Vec<u8>,
        offsets: Vec<u32>,
        is_null: &[bool],
        track_matched: bool,
        max_build_bytes: usize,
    ) -> Result<Self> {
        let row_count = offsets.len().saturating_sub(1);
        let slot_count = (row_count.saturating_mul(2)).max(8).next_power_of_two();
        let mask = slot_count - 1;
        let mut hashes = Vec::with_capacity(row_count);
        for ri in 0..row_count {
            if is_null[ri] {
                hashes.push(0);
            } else {
                let s = offsets[ri] as usize;
                let e = offsets[ri + 1] as usize;
                hashes.push(fast_hash_bytes_asm(&data[s..e]));
            }
        }
        let matched_bits = if track_matched {
            (0..row_count.div_ceil(64))
                .map(|_| AtomicU64::new(0))
                .collect()
        } else {
            Vec::new()
        };

        let mut arena = Self {
            slots: vec![EMPTY_SLOT; slot_count],
            next: vec![EMPTY_SLOT; row_count],
            hashes,
            keys: FlatJoinKeys::CompositeBytes { data, offsets },
            build_table,
            matched_bits,
            max_build_bytes,
        };
        arena.check_budget()?;

        for (ri, &null) in is_null.iter().enumerate().take(row_count) {
            if null {
                continue;
            }
            let bucket = (arena.hashes[ri] as usize) & mask;
            arena.next[ri] = arena.slots[bucket];
            arena.slots[bucket] = ri as u32;
        }
        Ok(arena)
    }

    #[inline(always)]
    pub fn mark_matched(&self, build_idx: u32) {
        if self.matched_bits.is_empty() || build_idx == EMPTY_SLOT {
            return;
        }
        let bi = build_idx as usize;
        let word = bi >> 6;
        let bit = 1u64 << (bi & 63);
        let slot = &self.matched_bits[word];
        if (slot.load(Ordering::Relaxed) & bit) == 0 {
            slot.fetch_or(bit, Ordering::Relaxed);
        }
    }

    pub fn unmatched_build_indices(&self) -> Vec<u32> {
        let mut out = Vec::new();
        let row_count = self.build_table.row_count;
        for (wi, slot) in self.matched_bits.iter().enumerate() {
            let word = slot.load(Ordering::Relaxed);
            let base = wi << 6;
            let limit = (row_count.saturating_sub(base)).min(64);
            let valid_mask = if limit == 64 {
                u64::MAX
            } else {
                (1u64 << limit) - 1
            };
            let mut missing = (!word) & valid_mask;
            while missing != 0 {
                let tz = missing.trailing_zeros() as usize;
                out.push((base + tz) as u32);
                missing &= missing - 1;
            }
        }
        out
    }

    pub fn estimated_bytes(&self) -> usize {
        self.slots.capacity() * 4
            + self.next.capacity() * 4
            + self.hashes.capacity() * 8
            + self.keys.estimated_bytes()
            + self.build_table.estimated_bytes()
            + self.matched_bits.capacity() * 8
    }

    fn check_budget(&self) -> Result<()> {
        let bytes = self.estimated_bytes();
        if bytes > self.max_build_bytes {
            return Err(ZenonError::QuotaExceeded(format!(
                "flat join build arena ({bytes} bytes) exceeds limit ({} bytes)",
                self.max_build_bytes
            )));
        }
        Ok(())
    }

    #[inline]
    pub fn probe_bytes_l2(
        &self,
        probe: &FlatHashProbeBytes<'_>,
        out_probe: &mut [u32],
        out_build: &mut [u32],
        in_out_state: &mut [usize; 3],
        mode: u8,
    ) -> usize {
        let probe_hashes = probe.hashes;
        let probe_data = probe.data;
        let probe_offsets = probe.offsets;
        let FlatJoinKeys::CompositeBytes {
            data: build_data,
            offsets: build_offsets,
        } = &self.keys
        else {
            return 0;
        };
        let slot_count = self.slots.len();
        let build_len = self.hashes.len();
        let n = probe_hashes
            .len()
            .min(probe_offsets.len().saturating_sub(1));
        let cap = out_probe.len().min(out_build.len());
        if slot_count == 0 || !slot_count.is_power_of_two() || cap == 0 {
            return 0;
        }

        let mask = slot_count - 1;
        let mut i = in_out_state[0];
        let mut cur = in_out_state[1] as u32;
        let mut matched = in_out_state[2] != 0;
        let mut written = 0usize;

        while i < n {
            let ph = probe_hashes[i];
            let ps = probe_offsets[i] as usize;
            let pe = probe_offsets[i + 1] as usize;
            let pkey = &probe_data[ps..pe];

            if cur == EMPTY_SLOT && !matched {
                #[cfg(target_arch = "x86_64")]
                if i + PREFETCH_DIST < n {
                    let pf_bucket = (probe_hashes[i + PREFETCH_DIST] as usize) & mask;
                    // SAFETY: pf_bucket <= mask < self.slots.len().
                    unsafe {
                        core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T1 }>(
                            self.slots.as_ptr().add(pf_bucket).cast::<i8>(),
                        );
                    }
                }
                cur = self.slots[(ph as usize) & mask];
            }

            while cur != EMPTY_SLOT {
                let bidx = cur as usize;
                if bidx >= build_len {
                    break;
                }
                if self.hashes[bidx] == ph {
                    let bs = build_offsets[bidx] as usize;
                    let be = build_offsets[bidx + 1] as usize;
                    if &build_data[bs..be] == pkey {
                        matched = true;
                        if mode == PROBE_MODE_ANTI {
                            break;
                        }
                        if written == cap {
                            in_out_state[0] = i;
                            in_out_state[1] = bidx;
                            in_out_state[2] = 1;
                            return written;
                        }
                        out_probe[written] = i as u32;
                        out_build[written] = cur;
                        written += 1;
                        if mode == PROBE_MODE_SEMI {
                            break;
                        }
                    }
                }
                cur = self.next[bidx];
            }

            if !matched && (mode == PROBE_MODE_LEFT || mode == PROBE_MODE_ANTI) {
                if written == cap {
                    in_out_state[0] = i;
                    in_out_state[1] = EMPTY_SLOT as usize;
                    in_out_state[2] = 0;
                    return written;
                }
                out_probe[written] = i as u32;
                out_build[written] = EMPTY_SLOT;
                written += 1;
            }

            i += 1;
            cur = EMPTY_SLOT;
            matched = false;
        }

        in_out_state[0] = i;
        in_out_state[1] = EMPTY_SLOT as usize;
        in_out_state[2] = 0;
        written
    }
}
