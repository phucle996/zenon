use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;

use crate::{SECTOR_SIZE, align_up};

pub struct AlignedBuf {
    ptr: NonNull<u8>,
    len: usize,
    align: usize,
}

// SAFETY: AlignedBuf uniquely owns its heap allocation.
unsafe impl Send for AlignedBuf {}
// SAFETY: AlignedBuf has no interior mutability.
unsafe impl Sync for AlignedBuf {}

impl AlignedBuf {
    pub fn new_zeroed(len: usize, align: usize) -> Self {
        let align = align.max(SECTOR_SIZE).next_power_of_two();
        let alloc_len = align_up(len.max(align), align);
        let layout = Layout::from_size_align(alloc_len, align).expect("valid aligned layout");
        // SAFETY: alloc_len > 0 and align is a power of two.
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).expect("aligned allocation failed");
        Self {
            ptr,
            len: alloc_len,
            align,
        }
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
}

impl Deref for AlignedBuf {
    type Target = [u8];

    #[inline(always)]
    fn deref(&self) -> &[u8] {
        // SAFETY: ptr is valid for `len` initialized bytes.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl DerefMut for AlignedBuf {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: exclusive &mut self guarantees unique access to `len` initialized bytes.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        let layout = Layout::from_size_align(self.len, self.align).expect("valid layout");
        // SAFETY: matches allocation in `new_zeroed`.
        unsafe { dealloc(self.ptr.as_ptr(), layout) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligned_buf_alignment() {
        let buf = AlignedBuf::new_zeroed(4096, SECTOR_SIZE);
        assert_eq!(buf.as_ptr() as usize % SECTOR_SIZE, 0);
        assert_eq!(buf.len(), 4096);
    }
}
