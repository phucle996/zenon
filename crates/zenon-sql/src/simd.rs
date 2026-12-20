#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;

#[cfg(target_arch = "x86_64")]
static MASK4_LUT: [[u16; 4]; 16] = [
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [1, 0, 0, 0],
    [0, 1, 0, 0],
    [2, 0, 0, 0],
    [0, 2, 0, 0],
    [1, 2, 0, 0],
    [0, 1, 2, 0],
    [3, 0, 0, 0],
    [0, 3, 0, 0],
    [1, 3, 0, 0],
    [0, 1, 3, 0],
    [2, 3, 0, 0],
    [0, 2, 3, 0],
    [1, 2, 3, 0],
    [0, 1, 2, 3],
];

#[inline(never)]
pub fn simd_filter_eq_i64(data: &[i64], target: i64, out_sel: &mut [u16]) -> usize {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: compile-time target_feature = "avx2" guarantees AVX2 support.
        return unsafe { avx2_filter_eq_i64(data, target, out_sel) };
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "avx2")))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime feature check confirmed AVX2 support.
            return unsafe { avx2_filter_eq_i64(data, target, out_sel) };
        }
        scalar_filter_eq_i64(data, target, out_sel)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        scalar_filter_eq_i64(data, target, out_sel)
    }
}

#[inline(never)]
pub fn simd_filter_gt_i64(data: &[i64], target: i64, out_sel: &mut [u16]) -> usize {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: compile-time target_feature = "avx2" guarantees AVX2 support.
        return unsafe { avx2_filter_gt_i64(data, target, out_sel) };
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "avx2")))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime feature check confirmed AVX2 support.
            return unsafe { avx2_filter_gt_i64(data, target, out_sel) };
        }
        scalar_filter_gt_i64(data, target, out_sel)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        scalar_filter_gt_i64(data, target, out_sel)
    }
}

#[inline(never)]
pub fn simd_filter_ge_i64(data: &[i64], target: i64, out_sel: &mut [u16]) -> usize {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: compile-time target_feature = "avx2" guarantees AVX2 support.
        return unsafe { avx2_filter_ge_i64(data, target, out_sel) };
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "avx2")))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime feature check confirmed AVX2 support.
            return unsafe { avx2_filter_ge_i64(data, target, out_sel) };
        }
        scalar_filter_ge_i64(data, target, out_sel)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        scalar_filter_ge_i64(data, target, out_sel)
    }
}

#[inline(never)]
pub fn simd_filter_lt_i64(data: &[i64], target: i64, out_sel: &mut [u16]) -> usize {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: compile-time target_feature = "avx2" guarantees AVX2 support.
        return unsafe { avx2_filter_lt_i64(data, target, out_sel) };
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "avx2")))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime feature check confirmed AVX2 support.
            return unsafe { avx2_filter_lt_i64(data, target, out_sel) };
        }
        scalar_filter_lt_i64(data, target, out_sel)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        scalar_filter_lt_i64(data, target, out_sel)
    }
}

#[inline(never)]
pub fn simd_filter_between_i64(data: &[i64], lo: i64, hi: i64, out_sel: &mut [u16]) -> usize {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: compile-time target_feature = "avx2" guarantees AVX2 support.
        return unsafe { avx2_filter_between_i64(data, lo, hi, out_sel) };
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "avx2")))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime feature check confirmed AVX2 support.
            return unsafe { avx2_filter_between_i64(data, lo, hi, out_sel) };
        }
        scalar_filter_between_i64(data, lo, hi, out_sel)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        scalar_filter_between_i64(data, lo, hi, out_sel)
    }
}

#[inline(never)]
pub fn simd_sum_i64(data: &[i64]) -> i128 {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: compile-time target_feature = "avx2" guarantees AVX2 support.
        return unsafe { avx2_sum_i64(data) };
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "avx2")))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime feature check confirmed AVX2 support.
            return unsafe { avx2_sum_i64(data) };
        }
        scalar_sum_i64(data)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        scalar_sum_i64(data)
    }
}

#[inline(never)]
pub fn simd_min_max_i64(data: &[i64]) -> Option<(i64, i64)> {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: compile-time target_feature = "avx2" guarantees AVX2 support.
        return unsafe { avx2_min_max_i64(data) };
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "avx2")))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime feature check confirmed AVX2 support.
            return unsafe { avx2_min_max_i64(data) };
        }
        scalar_min_max_i64(data)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        scalar_min_max_i64(data)
    }
}

#[inline(never)]
pub fn simd_sum_f64(data: &[f64]) -> f64 {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: compile-time target_feature = "avx2" guarantees AVX2 support.
        return unsafe { avx2_sum_f64(data) };
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "avx2")))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime feature check confirmed AVX2 support.
            return unsafe { avx2_sum_f64(data) };
        }
        scalar_sum_f64(data)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        scalar_sum_f64(data)
    }
}

pub fn scalar_filter_eq_i64(data: &[i64], target: i64, out_sel: &mut [u16]) -> usize {
    let n = data.len().min(u16::MAX as usize + 1);
    let cap = out_sel.len();
    let mut written = 0usize;
    for (i, &v) in data[..n].iter().enumerate() {
        if v == target {
            if written >= cap {
                break;
            }
            out_sel[written] = i as u16;
            written += 1;
        }
    }
    written
}

pub fn scalar_filter_gt_i64(data: &[i64], target: i64, out_sel: &mut [u16]) -> usize {
    let n = data.len().min(u16::MAX as usize + 1);
    let cap = out_sel.len();
    let mut written = 0usize;
    for (i, &v) in data[..n].iter().enumerate() {
        if v > target {
            if written >= cap {
                break;
            }
            out_sel[written] = i as u16;
            written += 1;
        }
    }
    written
}

pub fn scalar_filter_ge_i64(data: &[i64], target: i64, out_sel: &mut [u16]) -> usize {
    let n = data.len().min(u16::MAX as usize + 1);
    let cap = out_sel.len();
    let mut written = 0usize;
    for (i, &v) in data[..n].iter().enumerate() {
        if v >= target {
            if written >= cap {
                break;
            }
            out_sel[written] = i as u16;
            written += 1;
        }
    }
    written
}

pub fn scalar_filter_lt_i64(data: &[i64], target: i64, out_sel: &mut [u16]) -> usize {
    let n = data.len().min(u16::MAX as usize + 1);
    let cap = out_sel.len();
    let mut written = 0usize;
    for (i, &v) in data[..n].iter().enumerate() {
        if v < target {
            if written >= cap {
                break;
            }
            out_sel[written] = i as u16;
            written += 1;
        }
    }
    written
}

pub fn scalar_filter_between_i64(data: &[i64], lo: i64, hi: i64, out_sel: &mut [u16]) -> usize {
    let n = data.len().min(u16::MAX as usize + 1);
    let cap = out_sel.len();
    let mut written = 0usize;
    for (i, &v) in data[..n].iter().enumerate() {
        if v >= lo && v <= hi {
            if written >= cap {
                break;
            }
            out_sel[written] = i as u16;
            written += 1;
        }
    }
    written
}

pub fn scalar_sum_i64(data: &[i64]) -> i128 {
    let mut acc = 0i128;
    for &v in data {
        acc += v as i128;
    }
    acc
}

pub fn scalar_min_max_i64(data: &[i64]) -> Option<(i64, i64)> {
    let first = *data.first()?;
    let mut min_v = first;
    let mut max_v = first;
    for &v in &data[1..] {
        if v < min_v {
            min_v = v;
        }
        if v > max_v {
            max_v = v;
        }
    }
    Some((min_v, max_v))
}

pub fn scalar_sum_f64(data: &[f64]) -> f64 {
    let mut acc = 0.0f64;
    for &v in data {
        acc += v;
    }
    acc
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn emit_mask4(out_ptr: *mut u16, written: &mut usize, base_idx: usize, mask: usize) {
    // SAFETY: caller guarantees written + 4 <= out_sel.len() and mask < 16.
    unsafe {
        let lut_ptr = MASK4_LUT.as_ptr().add(mask) as *const __m128i;
        let offsets = _mm_loadl_epi64(lut_ptr);
        let base = _mm_set1_epi16(base_idx as i16);
        let idxs = _mm_add_epi16(base, offsets);
        _mm_storel_epi64(out_ptr.add(*written) as *mut __m128i, idxs);
        *written += mask.count_ones() as usize;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn avx2_filter_eq_i64(data: &[i64], target: i64, out_sel: &mut [u16]) -> usize {
    let n = data.len().min(u16::MAX as usize + 1);
    if out_sel.len() < n {
        return scalar_filter_eq_i64(data, target, out_sel);
    }
    let ptr = data.as_ptr();
    let out_ptr = out_sel.as_mut_ptr();
    let target_v = _mm256_set1_epi64x(target);
    let mut written = 0usize;
    let mut i = 0usize;
    let vec_end = n & !3;

    while i < vec_end {
        // SAFETY: i + 4 <= vec_end <= n <= data.len() and written <= i implies written + 4 <= out_sel.len().
        unsafe {
            let v = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
            let cmp = _mm256_cmpeq_epi64(v, target_v);
            let m = _mm256_movemask_pd(_mm256_castsi256_pd(cmp)) as usize;
            emit_mask4(out_ptr, &mut written, i, m);
        }
        i += 4;
    }
    while i < n {
        // SAFETY: i < n <= data.len() and written <= i < out_sel.len().
        unsafe {
            if *ptr.add(i) == target {
                *out_ptr.add(written) = i as u16;
                written += 1;
            }
        }
        i += 1;
    }
    written
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn avx2_filter_gt_i64(data: &[i64], target: i64, out_sel: &mut [u16]) -> usize {
    let n = data.len().min(u16::MAX as usize + 1);
    if out_sel.len() < n {
        return scalar_filter_gt_i64(data, target, out_sel);
    }
    let ptr = data.as_ptr();
    let out_ptr = out_sel.as_mut_ptr();
    let target_v = _mm256_set1_epi64x(target);
    let mut written = 0usize;
    let mut i = 0usize;
    let vec_end = n & !3;

    while i < vec_end {
        // SAFETY: i + 4 <= vec_end <= n <= data.len() and written <= i implies written + 4 <= out_sel.len().
        unsafe {
            let v = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
            let cmp = _mm256_cmpgt_epi64(v, target_v);
            let m = _mm256_movemask_pd(_mm256_castsi256_pd(cmp)) as usize;
            emit_mask4(out_ptr, &mut written, i, m);
        }
        i += 4;
    }
    while i < n {
        // SAFETY: i < n <= data.len() and written <= i < out_sel.len().
        unsafe {
            if *ptr.add(i) > target {
                *out_ptr.add(written) = i as u16;
                written += 1;
            }
        }
        i += 1;
    }
    written
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn avx2_filter_ge_i64(data: &[i64], target: i64, out_sel: &mut [u16]) -> usize {
    let n = data.len().min(u16::MAX as usize + 1);
    if out_sel.len() < n {
        return scalar_filter_ge_i64(data, target, out_sel);
    }
    let ptr = data.as_ptr();
    let out_ptr = out_sel.as_mut_ptr();
    let target_v = _mm256_set1_epi64x(target);
    let mut written = 0usize;
    let mut i = 0usize;
    let vec_end = n & !3;

    while i < vec_end {
        // SAFETY: i + 4 <= vec_end <= n <= data.len() and written <= i implies written + 4 <= out_sel.len().
        unsafe {
            let v = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
            let lt = _mm256_cmpgt_epi64(target_v, v);
            let m = (!_mm256_movemask_pd(_mm256_castsi256_pd(lt)) as usize) & 0xF;
            emit_mask4(out_ptr, &mut written, i, m);
        }
        i += 4;
    }
    while i < n {
        // SAFETY: i < n <= data.len() and written <= i < out_sel.len().
        unsafe {
            if *ptr.add(i) >= target {
                *out_ptr.add(written) = i as u16;
                written += 1;
            }
        }
        i += 1;
    }
    written
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn avx2_filter_lt_i64(data: &[i64], target: i64, out_sel: &mut [u16]) -> usize {
    let n = data.len().min(u16::MAX as usize + 1);
    if out_sel.len() < n {
        return scalar_filter_lt_i64(data, target, out_sel);
    }
    let ptr = data.as_ptr();
    let out_ptr = out_sel.as_mut_ptr();
    let target_v = _mm256_set1_epi64x(target);
    let mut written = 0usize;
    let mut i = 0usize;
    let vec_end = n & !3;

    while i < vec_end {
        // SAFETY: i + 4 <= vec_end <= n <= data.len() and written <= i implies written + 4 <= out_sel.len().
        unsafe {
            let v = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
            let cmp = _mm256_cmpgt_epi64(target_v, v);
            let m = _mm256_movemask_pd(_mm256_castsi256_pd(cmp)) as usize;
            emit_mask4(out_ptr, &mut written, i, m);
        }
        i += 4;
    }
    while i < n {
        // SAFETY: i < n <= data.len() and written <= i < out_sel.len().
        unsafe {
            if *ptr.add(i) < target {
                *out_ptr.add(written) = i as u16;
                written += 1;
            }
        }
        i += 1;
    }
    written
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn avx2_filter_between_i64(data: &[i64], lo: i64, hi: i64, out_sel: &mut [u16]) -> usize {
    if lo > hi {
        return 0;
    }
    let n = data.len().min(u16::MAX as usize + 1);
    if out_sel.len() < n {
        return scalar_filter_between_i64(data, lo, hi, out_sel);
    }
    let ptr = data.as_ptr();
    let out_ptr = out_sel.as_mut_ptr();
    let lo_v = _mm256_set1_epi64x(lo);
    let hi_v = _mm256_set1_epi64x(hi);
    let mut written = 0usize;
    let mut i = 0usize;
    let vec_end = n & !3;

    while i < vec_end {
        // SAFETY: i + 4 <= vec_end <= n <= data.len() and written <= i implies written + 4 <= out_sel.len().
        unsafe {
            let v = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
            let lt_lo = _mm256_cmpgt_epi64(lo_v, v);
            let gt_hi = _mm256_cmpgt_epi64(v, hi_v);
            let out_of_range = _mm256_or_si256(lt_lo, gt_hi);
            let m = (!_mm256_movemask_pd(_mm256_castsi256_pd(out_of_range)) as usize) & 0xF;
            emit_mask4(out_ptr, &mut written, i, m);
        }
        i += 4;
    }
    while i < n {
        // SAFETY: i < n <= data.len() and written <= i < out_sel.len().
        unsafe {
            let val = *ptr.add(i);
            if val >= lo && val <= hi {
                *out_ptr.add(written) = i as u16;
                written += 1;
            }
        }
        i += 1;
    }
    written
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn avx2_sum_i64(data: &[i64]) -> i128 {
    let lo_mask = _mm256_set1_epi64x(0x0000_0000_FFFF_FFFFu64 as i64);
    let sign_bit = _mm256_set1_epi64x(0x0000_0000_8000_0000u64 as i64);
    let mut total = 0i128;

    const CHUNK_ELEMS: usize = 1 << 24;
    let mut offset = 0usize;
    let len = data.len();

    while offset < len {
        let chunk_end = (offset + CHUNK_ELEMS).min(len);
        let vec_end = offset + ((chunk_end - offset) & !3);
        let mut acc_lo = _mm256_setzero_si256();
        let mut acc_hi = _mm256_setzero_si256();
        let mut i = offset;
        let ptr = data.as_ptr();

        while i < vec_end {
            // SAFETY: i + 4 <= vec_end <= len.
            unsafe {
                let v = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
                let lo = _mm256_and_si256(v, lo_mask);
                let hi_u = _mm256_srli_epi64(v, 32);
                let hi_s = _mm256_sub_epi64(_mm256_xor_si256(hi_u, sign_bit), sign_bit);
                acc_lo = _mm256_add_epi64(acc_lo, lo);
                acc_hi = _mm256_add_epi64(acc_hi, hi_s);
            }
            i += 4;
        }

        let mut lo_lanes = [0u64; 4];
        let mut hi_lanes = [0i64; 4];
        // SAFETY: lo_lanes and hi_lanes are 32-byte stack arrays.
        unsafe {
            _mm256_storeu_si256(lo_lanes.as_mut_ptr() as *mut __m256i, acc_lo);
            _mm256_storeu_si256(hi_lanes.as_mut_ptr() as *mut __m256i, acc_hi);
        }
        let sum_lo = (lo_lanes[0] as i128)
            + (lo_lanes[1] as i128)
            + (lo_lanes[2] as i128)
            + (lo_lanes[3] as i128);
        let sum_hi = (hi_lanes[0] as i128)
            + (hi_lanes[1] as i128)
            + (hi_lanes[2] as i128)
            + (hi_lanes[3] as i128);
        total += sum_lo + (sum_hi << 32);

        while i < chunk_end {
            // SAFETY: i < chunk_end <= len.
            unsafe {
                total += *ptr.add(i) as i128;
            }
            i += 1;
        }
        offset = chunk_end;
    }

    total
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn avx2_min_max_i64(data: &[i64]) -> Option<(i64, i64)> {
    let len = data.len();
    if len == 0 {
        return None;
    }
    if len < 4 {
        return scalar_min_max_i64(data);
    }
    let ptr = data.as_ptr();
    // SAFETY: len >= 4 guarantees first 4 elements are readable.
    let first = unsafe { _mm256_loadu_si256(ptr as *const __m256i) };
    let mut min_v = first;
    let mut max_v = first;
    let vec_end = len & !3;
    let mut i = 4usize;

    while i < vec_end {
        // SAFETY: i + 4 <= vec_end <= len.
        unsafe {
            let v = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
            let lt = _mm256_cmpgt_epi64(min_v, v);
            min_v = _mm256_blendv_epi8(min_v, v, lt);
            let gt = _mm256_cmpgt_epi64(v, max_v);
            max_v = _mm256_blendv_epi8(max_v, v, gt);
        }
        i += 4;
    }

    let mut min_lanes = [0i64; 4];
    let mut max_lanes = [0i64; 4];
    // SAFETY: min_lanes and max_lanes are 32-byte stack arrays.
    unsafe {
        _mm256_storeu_si256(min_lanes.as_mut_ptr() as *mut __m256i, min_v);
        _mm256_storeu_si256(max_lanes.as_mut_ptr() as *mut __m256i, max_v);
    }
    let mut min_out = min_lanes[0]
        .min(min_lanes[1])
        .min(min_lanes[2])
        .min(min_lanes[3]);
    let mut max_out = max_lanes[0]
        .max(max_lanes[1])
        .max(max_lanes[2])
        .max(max_lanes[3]);

    while i < len {
        // SAFETY: i < len.
        let v = unsafe { *ptr.add(i) };
        if v < min_out {
            min_out = v;
        }
        if v > max_out {
            max_out = v;
        }
        i += 1;
    }
    Some((min_out, max_out))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn avx2_sum_f64(data: &[f64]) -> f64 {
    let len = data.len();
    let ptr = data.as_ptr();
    let mut acc0 = _mm256_setzero_pd();
    let mut acc1 = _mm256_setzero_pd();
    let mut i = 0usize;
    let vec8_end = len & !7;

    while i < vec8_end {
        // SAFETY: i + 8 <= vec8_end <= len.
        unsafe {
            let v0 = _mm256_loadu_pd(ptr.add(i));
            let v1 = _mm256_loadu_pd(ptr.add(i + 4));
            acc0 = _mm256_add_pd(acc0, v0);
            acc1 = _mm256_add_pd(acc1, v1);
        }
        i += 8;
    }

    let vec4_end = len & !3;
    while i < vec4_end {
        // SAFETY: i + 4 <= vec4_end <= len.
        unsafe {
            let v = _mm256_loadu_pd(ptr.add(i));
            acc0 = _mm256_add_pd(acc0, v);
        }
        i += 4;
    }

    let combined = _mm256_add_pd(acc0, acc1);
    let mut lanes = [0.0f64; 4];
    // SAFETY: lanes is a 32-byte stack array.
    unsafe {
        _mm256_storeu_pd(lanes.as_mut_ptr(), combined);
    }
    let mut sum = (lanes[0] + lanes[1]) + (lanes[2] + lanes[3]);

    while i < len {
        // SAFETY: i < len.
        sum += unsafe { *ptr.add(i) };
        i += 1;
    }
    sum
}
