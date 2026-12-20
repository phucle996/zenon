use std::marker::PhantomData;
use std::mem::{align_of, size_of};

use zenon_core::{AlignedBuf, SECTOR_SIZE};

pub const SLAB_PAGE_SIZE: usize = 4096;

const _: () = assert!(SLAB_PAGE_SIZE == SECTOR_SIZE);

pub struct PageAlignedSlab<T> {
    buf: AlignedBuf,
    cap: usize,
    len: usize,
    _marker: PhantomData<T>,
}

// SAFETY: `PageAlignedSlab<T>` uniquely owns its backing `AlignedBuf` and initialized `T` elements.
unsafe impl<T: Send> Send for PageAlignedSlab<T> {}
// SAFETY: Shared references only expose immutable `&[T]` access, which is `Sync` when `T: Sync`.
unsafe impl<T: Sync> Sync for PageAlignedSlab<T> {}

impl<T> PageAlignedSlab<T> {
    pub fn with_pages(min_pages: usize) -> Self {
        assert!(size_of::<T>() > 0, "PageAlignedSlab does not support ZST");
        assert!(
            align_of::<T>() <= SLAB_PAGE_SIZE,
            "Element alignment exceeds 4096-byte page"
        );

        let min_pages_for_one = size_of::<T>().div_ceil(SLAB_PAGE_SIZE).max(1);
        let pages = min_pages.max(min_pages_for_one);
        let byte_size = pages
            .checked_mul(SLAB_PAGE_SIZE)
            .expect("PageAlignedSlab byte size overflow");
        let buf = AlignedBuf::new_zeroed(byte_size, SLAB_PAGE_SIZE);
        let cap = buf.len() / size_of::<T>();

        Self {
            buf,
            cap,
            len: 0,
            _marker: PhantomData,
        }
    }

    pub fn new() -> Self {
        Self::with_pages(1)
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
    pub fn capacity(&self) -> usize {
        self.cap
    }

    #[inline(always)]
    pub fn page_count(&self) -> usize {
        self.buf.len() / SLAB_PAGE_SIZE
    }

    #[inline(always)]
    pub fn byte_len(&self) -> usize {
        self.buf.len()
    }

    #[inline(always)]
    pub fn as_ptr(&self) -> *const T {
        self.buf.as_ptr().cast::<T>()
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[T] {
        // SAFETY: `buf` is 4096-byte aligned (`>= align_of::<T>()`) and `0..self.len` are initialized.
        unsafe { std::slice::from_raw_parts(self.buf.as_ptr().cast::<T>(), self.len) }
    }

    #[inline(always)]
    pub fn as_mut_slice(&mut self) -> &mut [T] {
        // SAFETY: `&mut self` grants exclusive access to `0..self.len` initialized elements in page-aligned `buf`.
        unsafe { std::slice::from_raw_parts_mut(self.buf.as_mut_ptr().cast::<T>(), self.len) }
    }

    #[inline]
    pub fn push(&mut self, value: T) {
        if self.len == self.cap {
            self.grow_pages();
        }
        // SAFETY: `self.len < self.cap`, so slot `self.len` is in-bounds and aligned for `T`.
        unsafe {
            self.buf.as_mut_ptr().cast::<T>().add(self.len).write(value);
        }
        self.len += 1;
    }

    #[inline]
    pub fn swap_remove(&mut self, index: usize) -> Option<T> {
        if index >= self.len {
            return None;
        }
        self.len -= 1;
        // SAFETY: Both `index` and former last index `self.len` are initialized and in-bounds.
        unsafe {
            let base = self.buf.as_mut_ptr().cast::<T>();
            let removed = base.add(index).read();
            if index != self.len {
                let last = base.add(self.len).read();
                base.add(index).write(last);
            }
            Some(removed)
        }
    }

    pub fn clear(&mut self) {
        let len = self.len;
        self.len = 0;
        let base = self.buf.as_mut_ptr().cast::<T>();
        for i in 0..len {
            // SAFETY: Elements `0..len` are initialized; `self.len` is already zeroed for unwind safety.
            unsafe {
                std::ptr::drop_in_place(base.add(i));
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn grow_pages(&mut self) {
        let new_bytes = self
            .buf
            .len()
            .checked_mul(2)
            .expect("PageAlignedSlab growth overflow");
        let mut new_buf = AlignedBuf::new_zeroed(new_bytes, SLAB_PAGE_SIZE);
        if self.len > 0 {
            // SAFETY: `self.buf` and `new_buf` are disjoint 4096-byte aligned allocations holding `self.len` initialized `T`s.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.buf.as_ptr().cast::<T>(),
                    new_buf.as_mut_ptr().cast::<T>(),
                    self.len,
                );
            }
        }
        self.cap = new_buf.len() / size_of::<T>();
        self.buf = new_buf;
    }
}

impl<T> Default for PageAlignedSlab<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for PageAlignedSlab<T> {
    fn drop(&mut self) {
        self.clear();
    }
}
