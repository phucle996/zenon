use crate::{SECTOR_SIZE, align_up};

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline(never)]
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

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline(never)]
unsafe fn stream_bytes_nt_avx2(dst: *mut u8, src: *const u8, src_len: usize, aligned_len: usize) {
    use std::arch::x86_64::{
        __m256i, _mm256_loadu_si256, _mm256_setzero_si256, _mm256_stream_si256,
    };

    let mut offset = 0usize;
    while offset + 128 <= src_len {
        // SAFETY: offset + 128 <= src_len <= aligned_len; dst is 32-byte aligned.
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

    if offset < src_len {
        let mut tail = [0u8; 128];
        let rem = src_len - offset;
        // SAFETY: rem < 128 and offset + 128 <= aligned_len since aligned_len is a multiple of SECTOR_SIZE.
        unsafe {
            std::ptr::copy_nonoverlapping(src.add(offset), tail.as_mut_ptr(), rem);
            let tp = tail.as_ptr();
            let v0 = _mm256_loadu_si256(tp.cast::<__m256i>());
            let v1 = _mm256_loadu_si256(tp.add(32).cast::<__m256i>());
            let v2 = _mm256_loadu_si256(tp.add(64).cast::<__m256i>());
            let v3 = _mm256_loadu_si256(tp.add(96).cast::<__m256i>());
            _mm256_stream_si256(dst.add(offset).cast::<__m256i>(), v0);
            _mm256_stream_si256(dst.add(offset + 32).cast::<__m256i>(), v1);
            _mm256_stream_si256(dst.add(offset + 64).cast::<__m256i>(), v2);
            _mm256_stream_si256(dst.add(offset + 96).cast::<__m256i>(), v3);
        }
        offset += 128;
    }

    if offset < aligned_len {
        let z = _mm256_setzero_si256();
        while offset < aligned_len {
            // SAFETY: offset and aligned_len are multiples of 128; dst is 32-byte aligned.
            unsafe {
                _mm256_stream_si256(dst.add(offset).cast::<__m256i>(), z);
                _mm256_stream_si256(dst.add(offset + 32).cast::<__m256i>(), z);
                _mm256_stream_si256(dst.add(offset + 64).cast::<__m256i>(), z);
                _mm256_stream_si256(dst.add(offset + 96).cast::<__m256i>(), z);
            }
            offset += 128;
        }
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
pub fn stream_bytes_nt_aligned(dst: &mut [u8], src: &[u8]) {
    if src.is_empty() {
        return;
    }
    let aligned_len = align_up(src.len(), SECTOR_SIZE);
    assert!(dst.len() >= aligned_len);
    assert!((dst.as_ptr() as usize).is_multiple_of(32));

    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: dst covers aligned_len bytes, is 32B-aligned, AVX2 is enabled at compile time.
        unsafe {
            stream_bytes_nt_avx2(dst.as_mut_ptr(), src.as_ptr(), src.len(), aligned_len);
        }
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "avx2")))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: dst covers aligned_len bytes, is 32B-aligned, runtime check confirmed AVX2.
            unsafe {
                stream_bytes_nt_avx2(dst.as_mut_ptr(), src.as_ptr(), src.len(), aligned_len);
            }
        } else {
            dst[..src.len()].copy_from_slice(src);
            if aligned_len > src.len() {
                dst[src.len()..aligned_len].fill(0);
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        dst[..src.len()].copy_from_slice(src);
        if aligned_len > src.len() {
            dst[src.len()..aligned_len].fill(0);
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AlignedBuf;

    #[test]
    fn stream_nt_copy() {
        let mut src = vec![0u8; SECTOR_SIZE + 137];
        for (i, b) in src.iter_mut().enumerate() {
            *b = ((i * 31) ^ 0xA5) as u8;
        }
        let aligned_len = align_up(src.len(), SECTOR_SIZE);
        let mut dst = AlignedBuf::new_zeroed(aligned_len, SECTOR_SIZE);
        dst.fill(0xEE);

        stream_bytes_nt_aligned(&mut dst[..aligned_len], &src);
        nt_sfence();

        assert_eq!(&dst[..src.len()], src.as_slice());
        assert!(dst[src.len()..aligned_len].iter().all(|&b| b == 0));

        let mut sec_dst = AlignedBuf::new_zeroed(SECTOR_SIZE, SECTOR_SIZE);
        stream_sector_nt(&mut sec_dst[..SECTOR_SIZE], &src[..SECTOR_SIZE]);
        nt_sfence();
        assert_eq!(&sec_dst[..SECTOR_SIZE], &src[..SECTOR_SIZE]);
    }
}
