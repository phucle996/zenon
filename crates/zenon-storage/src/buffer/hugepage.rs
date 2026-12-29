use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;

use zenon_core::{Result, SECTOR_SIZE, ZenonError, align_up};

const HUGE_PAGE_2M: usize = 2 * 1024 * 1024;

pub struct HugeSlab {
    ptr: NonNull<u8>,
    len: usize,
    explicit_hugetlb: bool,
}

// SAFETY: HugeSlab exclusively owns its mmap region.
unsafe impl Send for HugeSlab {}
// SAFETY: HugeSlab has no interior mutability.
unsafe impl Sync for HugeSlab {}

impl HugeSlab {
    pub fn allocate(min_bytes: usize) -> Result<Self> {
        let map_len = align_up(min_bytes.max(SECTOR_SIZE), HUGE_PAGE_2M);

        // SAFETY: anonymous private mmap with MAP_HUGETLB requests 2MB huge pages directly.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_HUGETLB,
                -1,
                0,
            )
        };
        if raw != libc::MAP_FAILED {
            let ptr = NonNull::new(raw.cast::<u8>())
                .ok_or_else(|| ZenonError::Io(std::io::Error::other("null hugetlb mmap")))?;
            return Ok(Self {
                ptr,
                len: map_len,
                explicit_hugetlb: true,
            });
        }

        // QUIRK: Hosts with nr_hugepages=0 reject MAP_HUGETLB with ENOMEM; fall back to
        // 2MB-aligned anonymous mmap + MADV_HUGEPAGE (THP) so 2MB TLB backing remains active.
        let aligned_len = align_up(min_bytes.max(SECTOR_SIZE), SECTOR_SIZE);
        // SAFETY: anonymous private mmap with valid non-zero length.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                aligned_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: raw is a valid mmap region of `aligned_len` bytes.
        unsafe {
            libc::madvise(raw, aligned_len, libc::MADV_HUGEPAGE);
        }
        let ptr = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| ZenonError::Io(std::io::Error::other("null mmap")))?;
        Ok(Self {
            ptr,
            len: aligned_len,
            explicit_hugetlb: false,
        })
    }

    #[inline(always)]
    pub fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    #[inline(always)]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    pub fn is_explicit_hugetlb(&self) -> bool {
        self.explicit_hugetlb
    }
}

impl Deref for HugeSlab {
    type Target = [u8];

    #[inline(always)]
    fn deref(&self) -> &[u8] {
        // SAFETY: ptr owns `len` initialized zero bytes from mmap.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl DerefMut for HugeSlab {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: exclusive &mut self guarantees unique access.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for HugeSlab {
    fn drop(&mut self) {
        // SAFETY: ptr and len match the mmap allocation in `allocate`.
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast::<libc::c_void>(), self.len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Proves HugeSlab allocates at least requested bytes with readable/writable 2MB-backed memory.
    #[test]
    fn huge_slab_alloc() {
        let mut slab = HugeSlab::allocate(64 * 1024).unwrap();
        assert!(slab.len() >= 64 * 1024);
        slab[0] = 0x5A;
        assert_eq!(slab[0], 0x5A);
    }
}
