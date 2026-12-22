use std::cmp::Ordering;

#[inline(always)]
pub(crate) fn extract_head_i32(key: &[u8], prefix_len: usize) -> i32 {
    let rem = key.len().saturating_sub(prefix_len);
    let raw = if rem >= 4 {
        let p = &key[prefix_len..prefix_len + 4];
        u32::from_be_bytes([p[0], p[1], p[2], p[3]])
    } else if rem == 0 {
        0
    } else {
        let tail = &key[prefix_len..];
        let b0 = (tail[0] as u32) << 24;
        let b1 = if rem >= 2 { (tail[1] as u32) << 16 } else { 0 };
        let b2 = if rem >= 3 { (tail[2] as u32) << 8 } else { 0 };
        b0 | b1 | b2
    };
    (raw ^ 0x8000_0000) as i32
}

#[inline(always)]
pub(crate) fn pack_prefix_u64(bytes: &[u8]) -> u64 {
    let n = bytes.len();
    if n >= 8 {
        return u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
    }
    let mut acc = 0u64;
    let mut i = 0usize;
    let mut shift = 56u32;
    if n >= 4 {
        acc = (u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64) << 32;
        i = 4;
        shift = 24;
    }
    if n - i >= 2 {
        acc |= (u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u64) << (shift - 8);
        i += 2;
        shift = shift.saturating_sub(16);
    }
    if i < n {
        acc |= (bytes[i] as u64) << shift;
    }
    acc
}

#[inline(always)]
pub(crate) fn lcp_len(a: &[u8], b: &[u8]) -> usize {
    let limit = a.len().min(b.len());
    let mut i = 0;
    while i + 8 <= limit {
        let wa = u64::from_be_bytes([
            a[i],
            a[i + 1],
            a[i + 2],
            a[i + 3],
            a[i + 4],
            a[i + 5],
            a[i + 6],
            a[i + 7],
        ]);
        let wb = u64::from_be_bytes([
            b[i],
            b[i + 1],
            b[i + 2],
            b[i + 3],
            b[i + 4],
            b[i + 5],
            b[i + 6],
            b[i + 7],
        ]);
        let diff = wa ^ wb;
        if diff != 0 {
            return i + (diff.leading_zeros() as usize >> 3);
        }
        i += 8;
    }
    while i < limit && a[i] == b[i] {
        i += 1;
    }
    i
}

const PREFIX_MASKS: [u64; 9] = [
    0x0000_0000_0000_0000,
    0xFF00_0000_0000_0000,
    0xFFFF_0000_0000_0000,
    0xFFFF_FF00_0000_0000,
    0xFFFF_FFFF_0000_0000,
    0xFFFF_FFFF_FF00_0000,
    0xFFFF_FFFF_FFFF_0000,
    0xFFFF_FFFF_FFFF_FF00,
    0xFFFF_FFFF_FFFF_FFFF,
];

#[cold]
#[inline(never)]
pub(crate) fn compare_prefix_long(
    needle: &[u8],
    prefix_inline: u64,
    prefix_len: usize,
    prefix_full: &[u8],
) -> Ordering {
    let cmp8 = needle.len().min(8);
    let mask = PREFIX_MASKS[cmp8];
    let n_word = pack_prefix_u64(needle) & mask;
    let p_word = prefix_inline & mask;
    match n_word.cmp(&p_word) {
        Ordering::Equal => {
            if needle.len() < 8 {
                return Ordering::Less;
            }
        }
        ord => return ord,
    }
    let rem = needle.len().min(prefix_len);
    match needle[8..rem].cmp(&prefix_full[8..rem]) {
        Ordering::Equal => {
            if needle.len() < prefix_len {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        }
        ord => ord,
    }
}

#[inline(always)]
pub(crate) fn compare_prefix_short(
    needle: &[u8],
    prefix_inline: u64,
    prefix_len: usize,
) -> Ordering {
    debug_assert!(prefix_len > 0 && prefix_len <= 8);
    let cmp_len = needle.len().min(prefix_len);
    let mask = PREFIX_MASKS[cmp_len];
    let n_word = pack_prefix_u64(needle) & mask;
    let p_word = prefix_inline & mask;
    match n_word.cmp(&p_word) {
        Ordering::Equal => {
            if needle.len() < prefix_len {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        }
        ord => ord,
    }
}

#[cfg(test)]
#[inline(always)]
pub(crate) fn compare_prefix(
    needle: &[u8],
    prefix_inline: u64,
    prefix_len: usize,
    prefix_full: &[u8],
) -> Ordering {
    if prefix_len == 0 {
        return Ordering::Equal;
    }
    if prefix_len <= 8 {
        compare_prefix_short(needle, prefix_inline, prefix_len)
    } else {
        compare_prefix_long(needle, prefix_inline, prefix_len, prefix_full)
    }
}

#[inline(always)]
pub(crate) fn simd_lower_bound_16(heads: &[i32; 16], len: usize, needle: i32) -> usize {
    debug_assert!(len <= 16);
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: compile-time target_feature = "avx2" guarantees AVX2 support.
        return unsafe { avx2_lower_bound_16(heads, len, needle) };
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "avx2")))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime is_x86_feature_detected!("avx2") confirmed AVX2 support.
            return unsafe { avx2_lower_bound_16(heads, len, needle) };
        }
        scalar_lower_bound_16(heads, len, needle)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        scalar_lower_bound_16(heads, len, needle)
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn avx2_lower_bound_16(heads: &[i32; 16], len: usize, needle: i32) -> usize {
    use core::arch::x86_64::{
        __m256i, _mm256_castsi256_ps, _mm256_cmpgt_epi32, _mm256_loadu_si256, _mm256_movemask_ps,
        _mm256_set1_epi32,
    };

    let v_needle = _mm256_set1_epi32(needle);
    let ptr = heads.as_ptr();
    // SAFETY: heads has exactly 16 contiguous i32 elements (64 bytes).
    let v_lo = unsafe { _mm256_loadu_si256(ptr.cast::<__m256i>()) };
    // SAFETY: ptr.add(8) points to elements 8..16 within the 16-element array.
    let v_hi = unsafe { _mm256_loadu_si256(ptr.add(8).cast::<__m256i>()) };

    let cmp_lo = _mm256_cmpgt_epi32(v_needle, v_lo);
    let cmp_hi = _mm256_cmpgt_epi32(v_needle, v_hi);
    let m_lo = _mm256_movemask_ps(_mm256_castsi256_ps(cmp_lo)) as u32;
    let m_hi = _mm256_movemask_ps(_mm256_castsi256_ps(cmp_hi)) as u32;
    let valid_mask = (1u32 << len) - 1;
    let lt_mask = ((m_hi << 8) | m_lo) & valid_mask;
    (!lt_mask).trailing_zeros() as usize
}

#[cfg(any(test, not(all(target_arch = "x86_64", target_feature = "avx2"))))]
#[inline]
pub(crate) fn scalar_lower_bound_16(heads: &[i32; 16], len: usize, needle: i32) -> usize {
    let mut lo = 0usize;
    let mut hi = len;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        if heads[mid] < needle {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}
