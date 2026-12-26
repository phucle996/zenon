use std::mem::{align_of, size_of};

use zenon_core::{AlignedBuf, Result, ZenonError};

pub const DEFAULT_SYNC_SLOT_BYTES: usize = 256 * 1024;
pub const DEFAULT_SYNC_WINDOW_SLOTS: usize = 16;

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncWindow {
    pub bytes_sent: u64,
    pub chunks_sent: u64,
    pub next_seq: u32,
    pub acked_seq: u32,
    pub in_flight: u16,
    pub window_cap: u16,
    pub slot_mask: u16,
    pub _pad: u16,
}

const _: () = assert!(size_of::<SyncWindow>() == 64);
const _: () = assert!(align_of::<SyncWindow>() == 64);

impl SyncWindow {
    pub fn new(window_slots: usize) -> Result<Self> {
        if window_slots == 0 || !window_slots.is_power_of_two() || window_slots > 256 {
            return Err(ZenonError::InvalidArg(
                "sync window_slots must be a power of two in 1..=256".into(),
            ));
        }
        Ok(Self {
            bytes_sent: 0,
            chunks_sent: 0,
            next_seq: 1,
            acked_seq: 0,
            in_flight: 0,
            window_cap: window_slots as u16,
            slot_mask: (window_slots - 1) as u16,
            _pad: 0,
        })
    }

    #[inline(always)]
    pub const fn available_credits(&self) -> u16 {
        self.window_cap.saturating_sub(self.in_flight)
    }

    #[inline(always)]
    pub const fn peek_next_slot(&self) -> Option<(u32, usize)> {
        if self.in_flight >= self.window_cap {
            return None;
        }
        let seq = self.next_seq;
        let slot_idx = ((seq.wrapping_sub(1)) as usize) & (self.slot_mask as usize);
        Some((seq, slot_idx))
    }

    #[inline(always)]
    pub fn commit_slot(&mut self, payload_bytes: u64) {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.in_flight += 1;
        self.chunks_sent = self.chunks_sent.wrapping_add(1);
        self.bytes_sent = self.bytes_sent.wrapping_add(payload_bytes);
    }

    #[inline(always)]
    pub fn try_reserve_slot(&mut self, payload_bytes: u64) -> Option<(u32, usize)> {
        let res = self.peek_next_slot()?;
        self.commit_slot(payload_bytes);
        Some(res)
    }

    #[inline(always)]
    pub fn on_credit(&mut self, acked_seq: u32) {
        if acked_seq <= self.acked_seq {
            return;
        }
        let latest_sent = self.next_seq.wrapping_sub(1);
        let clamped_ack = if acked_seq > latest_sent {
            latest_sent
        } else {
            acked_seq
        };
        let delta = clamped_ack.wrapping_sub(self.acked_seq);
        self.acked_seq = clamped_ack;
        self.in_flight = self.in_flight.saturating_sub(delta as u16);
    }
}

#[inline(never)]
pub fn sync_window_reserve_asm(win: &mut SyncWindow, payload_bytes: u64) -> Option<(u32, usize)> {
    win.try_reserve_slot(payload_bytes)
}

#[inline(never)]
pub fn sync_window_on_credit_asm(win: &mut SyncWindow, acked_seq: u32) {
    win.on_credit(acked_seq);
}

pub struct SyncSlotRing {
    buf: AlignedBuf,
    slot_bytes: usize,
    slot_count: usize,
    slot_mask: usize,
}

impl SyncSlotRing {
    pub fn new(slot_count: usize, slot_bytes: usize) -> Result<Self> {
        if slot_count == 0 || !slot_count.is_power_of_two() || slot_count > 256 {
            return Err(ZenonError::InvalidArg(
                "sync slot_count must be a power of two in 1..=256".into(),
            ));
        }
        if slot_bytes < 4096 || (slot_bytes & 4095) != 0 {
            return Err(ZenonError::InvalidArg(
                "sync slot_bytes must be a non-zero multiple of 4096".into(),
            ));
        }
        let total = slot_count
            .checked_mul(slot_bytes)
            .ok_or_else(|| ZenonError::InvalidArg("sync ring size overflow".into()))?;
        let buf = AlignedBuf::new_zeroed(total, 4096);
        Ok(Self {
            buf,
            slot_bytes,
            slot_count,
            slot_mask: slot_count - 1,
        })
    }

    #[inline(always)]
    pub fn base_ptr(&self) -> *mut u8 {
        self.buf.as_ptr() as *mut u8
    }

    #[inline(always)]
    pub fn total_bytes(&self) -> usize {
        self.buf.len()
    }

    #[inline(always)]
    pub fn slot_bytes(&self) -> usize {
        self.slot_bytes
    }

    #[inline(always)]
    pub fn slot_count(&self) -> usize {
        self.slot_count
    }

    #[inline(always)]
    pub fn slot_slice(&self, idx: usize) -> &[u8] {
        let start = (idx & self.slot_mask) * self.slot_bytes;
        &self.buf[start..start + self.slot_bytes]
    }

    #[inline(always)]
    pub fn slot_slice_mut(&mut self, idx: usize) -> &mut [u8] {
        let start = (idx & self.slot_mask) * self.slot_bytes;
        &mut self.buf[start..start + self.slot_bytes]
    }
}
