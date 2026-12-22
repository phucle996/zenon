use std::ptr::NonNull;

use zenon_core::{Result, ZenonError, align_up};

pub const GUARD_PAGE_BYTES: usize = 4096;
pub const CHUNK_SLOT_BYTES: usize = 32 * 1024;
pub const DEFAULT_SLOTS_PER_WORKER: u16 = 32;
pub const DEFAULT_SCRATCH_BYTES: usize = 512 * 1024;

pub struct IsolatedWorkerArena {
    map_ptr: NonNull<u8>,
    map_len: usize,
    usable_ptr: NonNull<u8>,
    usable_bytes: usize,
    slot_count: u16,
    scratch_offset: usize,
    scratch_cap: usize,
    scratch_pos: usize,
}

// SAFETY: IsolatedWorkerArena uniquely owns its mmap allocation and only exposes
// disjoint slot slices under caller-enforced ownership.
unsafe impl Send for IsolatedWorkerArena {}
// SAFETY: Concurrent access is restricted to disjoint chunk slots coordinated by SPSC rings.
unsafe impl Sync for IsolatedWorkerArena {}

impl IsolatedWorkerArena {
    pub fn new(slot_count: u16, scratch_bytes: usize) -> Result<Self> {
        if slot_count == 0 {
            return Err(ZenonError::InvalidArg(
                "worker arena requires at least 1 chunk slot".into(),
            ));
        }
        let slots_bytes = (slot_count as usize)
            .checked_mul(CHUNK_SLOT_BYTES)
            .ok_or_else(|| ZenonError::InvalidArg("arena slot size overflow".into()))?;
        let min_scratch = align_up(scratch_bytes.max(GUARD_PAGE_BYTES), GUARD_PAGE_BYTES);
        let usable_bytes = slots_bytes
            .checked_add(min_scratch)
            .map(|n| align_up(n, GUARD_PAGE_BYTES))
            .ok_or_else(|| ZenonError::InvalidArg("arena usable size overflow".into()))?;
        let map_len = usable_bytes
            .checked_add(GUARD_PAGE_BYTES * 2)
            .ok_or_else(|| ZenonError::InvalidArg("arena map size overflow".into()))?;

        // SAFETY: anonymous private mmap with non-zero page-aligned length.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }

        // SAFETY: front guard page spans [raw, raw + GUARD_PAGE_BYTES) inside the mapping.
        let front_rc = unsafe { libc::mprotect(raw, GUARD_PAGE_BYTES, libc::PROT_NONE) };
        if front_rc != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: raw and map_len match the mmap call above.
            unsafe {
                libc::munmap(raw, map_len);
            }
            return Err(ZenonError::Io(err));
        }

        // SAFETY: rear guard page starts at raw + GUARD_PAGE_BYTES + usable_bytes inside the mapping.
        let rear_ptr = unsafe { raw.cast::<u8>().add(GUARD_PAGE_BYTES + usable_bytes) };
        // SAFETY: rear guard page spans GUARD_PAGE_BYTES inside the mapping.
        let rear_rc = unsafe { libc::mprotect(rear_ptr.cast(), GUARD_PAGE_BYTES, libc::PROT_NONE) };
        if rear_rc != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: raw and map_len match the mmap call above.
            unsafe {
                libc::munmap(raw, map_len);
            }
            return Err(ZenonError::Io(err));
        }

        // SAFETY: usable_raw starts at raw + GUARD_PAGE_BYTES inside the mapping.
        let usable_raw = unsafe { raw.cast::<u8>().add(GUARD_PAGE_BYTES) };
        // SAFETY: usable_raw spans usable_bytes of RW anonymous pages.
        unsafe {
            let _ = libc::madvise(usable_raw.cast(), usable_bytes, libc::MADV_HUGEPAGE);
        }

        let map_ptr = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| ZenonError::Io(std::io::Error::other("null guarded arena mmap")))?;
        let usable_ptr = NonNull::new(usable_raw)
            .ok_or_else(|| ZenonError::Io(std::io::Error::other("null arena usable ptr")))?;

        Ok(Self {
            map_ptr,
            map_len,
            usable_ptr,
            usable_bytes,
            slot_count,
            scratch_offset: slots_bytes,
            scratch_cap: usable_bytes - slots_bytes,
            scratch_pos: 0,
        })
    }

    pub fn with_defaults() -> Result<Self> {
        Self::new(DEFAULT_SLOTS_PER_WORKER, DEFAULT_SCRATCH_BYTES)
    }

    #[inline(always)]
    pub fn slot_count(&self) -> u16 {
        self.slot_count
    }

    #[inline(always)]
    pub fn base_ptr(&self) -> *const u8 {
        self.usable_ptr.as_ptr()
    }

    #[inline(always)]
    pub fn base_mut_ptr(&mut self) -> *mut u8 {
        self.usable_ptr.as_ptr()
    }

    #[inline(always)]
    pub fn front_guard_ptr(&self) -> *const u8 {
        self.map_ptr.as_ptr()
    }

    #[inline(always)]
    pub fn rear_guard_ptr(&self) -> *const u8 {
        // SAFETY: offset equals GUARD_PAGE_BYTES + usable_bytes, within map_len.
        unsafe {
            self.map_ptr
                .as_ptr()
                .add(GUARD_PAGE_BYTES + self.usable_bytes)
        }
    }

    #[inline(always)]
    pub fn usable_bytes(&self) -> usize {
        self.usable_bytes
    }

    #[inline(always)]
    pub fn total_mapped_bytes(&self) -> usize {
        self.map_len
    }

    #[inline(always)]
    pub fn has_guard_pages(&self) -> bool {
        true
    }

    #[inline(always)]
    pub fn slot_slice(&self, slot_id: u16) -> Result<&[u8]> {
        if slot_id >= self.slot_count {
            return Err(ZenonError::InvalidArg(format!(
                "slot_id {} out of range (count {})",
                slot_id, self.slot_count
            )));
        }
        let offset = (slot_id as usize) * CHUNK_SLOT_BYTES;
        // SAFETY: slot_id < slot_count guarantees [offset, offset + CHUNK_SLOT_BYTES) lies within usable_bytes.
        Ok(unsafe {
            std::slice::from_raw_parts(self.usable_ptr.as_ptr().add(offset), CHUNK_SLOT_BYTES)
        })
    }

    #[inline(always)]
    pub fn slot_mut(&mut self, slot_id: u16) -> Result<&mut [u8]> {
        if slot_id >= self.slot_count {
            return Err(ZenonError::InvalidArg(format!(
                "slot_id {} out of range (count {})",
                slot_id, self.slot_count
            )));
        }
        let offset = (slot_id as usize) * CHUNK_SLOT_BYTES;
        // SAFETY: &mut self guarantees exclusive access and offset + CHUNK_SLOT_BYTES <= usable_bytes.
        Ok(unsafe {
            std::slice::from_raw_parts_mut(self.usable_ptr.as_ptr().add(offset), CHUNK_SLOT_BYTES)
        })
    }

    #[inline(always)]
    pub(crate) fn shared_slot_ptr(&self, slot_id: u16) -> Result<NonNull<u8>> {
        if slot_id >= self.slot_count {
            return Err(ZenonError::InvalidArg(format!(
                "slot_id {} out of range (count {})",
                slot_id, self.slot_count
            )));
        }
        let offset = (slot_id as usize) * CHUNK_SLOT_BYTES;
        // SAFETY: slot_id < slot_count guarantees [offset, offset + CHUNK_SLOT_BYTES) lies within usable_bytes.
        let ptr = unsafe { self.usable_ptr.as_ptr().add(offset) };
        // SAFETY: usable_ptr is non-null and offset stays within the mapped region.
        Ok(unsafe { NonNull::new_unchecked(ptr) })
    }

    #[inline(always)]
    pub fn scratch_capacity(&self) -> usize {
        self.scratch_cap
    }

    #[inline(always)]
    pub fn scratch_used(&self) -> usize {
        self.scratch_pos
    }

    #[inline(always)]
    pub fn reset_scratch(&mut self) {
        self.scratch_pos = 0;
    }

    #[inline(always)]
    pub fn alloc_scratch(&mut self, len: usize, align: usize) -> Option<&mut [u8]> {
        let start = align_up(self.scratch_pos, align.max(1));
        let end = start.checked_add(len)?;
        if end > self.scratch_cap {
            return None;
        }
        self.scratch_pos = end;
        let offset = self.scratch_offset + start;
        // SAFETY: &mut self guarantees exclusive access and offset + len <= usable_bytes.
        Some(unsafe { std::slice::from_raw_parts_mut(self.usable_ptr.as_ptr().add(offset), len) })
    }

    #[inline(always)]
    pub fn scratch_scope(&mut self) -> ScratchScope<'_> {
        let saved_pos = self.scratch_pos;
        // SAFETY: scratch_offset <= usable_bytes keeps base_ptr within the mapped region.
        let base_ptr =
            unsafe { NonNull::new_unchecked(self.usable_ptr.as_ptr().add(self.scratch_offset)) };
        ScratchScope {
            base_ptr,
            scratch_cap: self.scratch_cap,
            scratch_pos: &mut self.scratch_pos,
            saved_pos,
        }
    }

    #[inline(always)]
    pub fn slot_and_scratch_scope(
        &mut self,
        slot_id: u16,
    ) -> Result<(&mut [u8], ScratchScope<'_>)> {
        if slot_id >= self.slot_count {
            return Err(ZenonError::InvalidArg(format!(
                "slot_id {} out of range (count {})",
                slot_id, self.slot_count
            )));
        }
        let slot_offset = (slot_id as usize) * CHUNK_SLOT_BYTES;
        let saved_pos = self.scratch_pos;
        // SAFETY: slot_id < slot_count guarantees [slot_offset, slot_offset + CHUNK_SLOT_BYTES) is disjoint from [scratch_offset, usable_bytes).
        let slot = unsafe {
            std::slice::from_raw_parts_mut(
                self.usable_ptr.as_ptr().add(slot_offset),
                CHUNK_SLOT_BYTES,
            )
        };
        // SAFETY: scratch_offset <= usable_bytes and disjoint from all chunk slots.
        let base_ptr =
            unsafe { NonNull::new_unchecked(self.usable_ptr.as_ptr().add(self.scratch_offset)) };
        let scope = ScratchScope {
            base_ptr,
            scratch_cap: self.scratch_cap,
            scratch_pos: &mut self.scratch_pos,
            saved_pos,
        };
        Ok((slot, scope))
    }
}

pub struct ScratchScope<'a> {
    base_ptr: NonNull<u8>,
    scratch_cap: usize,
    scratch_pos: &'a mut usize,
    saved_pos: usize,
}

impl ScratchScope<'_> {
    #[inline(always)]
    pub fn sub_scope(&mut self) -> ScratchScope<'_> {
        let saved_pos = *self.scratch_pos;
        ScratchScope {
            base_ptr: self.base_ptr,
            scratch_cap: self.scratch_cap,
            scratch_pos: self.scratch_pos,
            saved_pos,
        }
    }

    #[inline(always)]
    pub fn alloc_bytes(&mut self, len: usize, align: usize) -> Option<&mut [u8]> {
        let start = align_up(*self.scratch_pos, align.max(1));
        let end = start.checked_add(len)?;
        if end > self.scratch_cap {
            return None;
        }
        *self.scratch_pos = end;
        // SAFETY: &mut self guarantees exclusive access and end <= scratch_cap.
        Some(unsafe { std::slice::from_raw_parts_mut(self.base_ptr.as_ptr().add(start), len) })
    }

    #[inline(always)]
    pub fn alloc_zeroed(&mut self, len: usize, align: usize) -> Option<&mut [u8]> {
        let buf = self.alloc_bytes(len, align)?;
        buf.fill(0);
        Some(buf)
    }

    #[inline(always)]
    pub fn alloc_slice_copy(&mut self, src: &[u8], align: usize) -> Option<&mut [u8]> {
        let buf = self.alloc_bytes(src.len(), align)?;
        buf.copy_from_slice(src);
        Some(buf)
    }

    #[inline(always)]
    pub fn used(&self) -> usize {
        self.scratch_pos.saturating_sub(self.saved_pos)
    }

    #[inline(always)]
    pub fn remaining(&self) -> usize {
        self.scratch_cap.saturating_sub(*self.scratch_pos)
    }
}

impl Drop for ScratchScope<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        *self.scratch_pos = self.saved_pos;
    }
}

impl Drop for IsolatedWorkerArena {
    fn drop(&mut self) {
        // SAFETY: map_ptr and map_len match the full guarded mmap allocation in `new`.
        unsafe {
            libc::munmap(self.map_ptr.as_ptr().cast(), self.map_len);
        }
    }
}
