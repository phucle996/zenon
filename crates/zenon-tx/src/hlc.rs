use std::sync::atomic::{AtomicU64, Ordering};

use zenon_core::TxId;

pub const HLC_LOGICAL_BITS: u32 = 16;
pub const HLC_LOGICAL_MASK: u64 = (1u64 << HLC_LOGICAL_BITS) - 1;
pub const HLC_PHYSICAL_MASK: u64 = (1u64 << 48) - 1;

#[inline(always)]
pub const fn pack_hlc(physical_ms: u64, logical: u16) -> TxId {
    TxId(((physical_ms & HLC_PHYSICAL_MASK) << HLC_LOGICAL_BITS) | (logical as u64))
}

#[inline(always)]
pub const fn hlc_physical_ms(ts: TxId) -> u64 {
    ts.0 >> HLC_LOGICAL_BITS
}

#[inline(always)]
pub const fn hlc_logical(ts: TxId) -> u16 {
    (ts.0 & HLC_LOGICAL_MASK) as u16
}

#[derive(Debug)]
pub struct HlcClock {
    state: AtomicU64,
}

impl Default for HlcClock {
    fn default() -> Self {
        Self::new(0)
    }
}

impl HlcClock {
    #[inline]
    pub const fn new(initial_wall_ms: u64) -> Self {
        Self {
            state: AtomicU64::new((initial_wall_ms & HLC_PHYSICAL_MASK) << HLC_LOGICAL_BITS),
        }
    }

    #[inline(always)]
    pub fn current(&self) -> TxId {
        TxId(self.state.load(Ordering::Acquire))
    }

    #[inline]
    pub fn next_ts(&self, wall_ms: u64) -> TxId {
        let wall = wall_ms & HLC_PHYSICAL_MASK;
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let cur_phys = cur >> HLC_LOGICAL_BITS;
            let cur_log = cur & HLC_LOGICAL_MASK;
            let next = if wall > cur_phys {
                wall << HLC_LOGICAL_BITS
            } else if cur_log < HLC_LOGICAL_MASK {
                (cur_phys << HLC_LOGICAL_BITS) | (cur_log + 1)
            } else {
                (cur_phys.wrapping_add(1) & HLC_PHYSICAL_MASK) << HLC_LOGICAL_BITS
            };
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return TxId(next),
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    pub fn observe_remote(&self, remote_ts: TxId, wall_ms: u64) -> TxId {
        let wall = wall_ms & HLC_PHYSICAL_MASK;
        let rem_phys = remote_ts.0 >> HLC_LOGICAL_BITS;
        let rem_log = remote_ts.0 & HLC_LOGICAL_MASK;
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let cur_phys = cur >> HLC_LOGICAL_BITS;
            let cur_log = cur & HLC_LOGICAL_MASK;
            let max_phys = wall.max(cur_phys).max(rem_phys);
            let next = if max_phys == cur_phys && max_phys == rem_phys {
                let max_log = cur_log.max(rem_log);
                if max_log < HLC_LOGICAL_MASK {
                    (max_phys << HLC_LOGICAL_BITS) | (max_log + 1)
                } else {
                    (max_phys.wrapping_add(1) & HLC_PHYSICAL_MASK) << HLC_LOGICAL_BITS
                }
            } else if max_phys == cur_phys {
                if cur_log < HLC_LOGICAL_MASK {
                    (max_phys << HLC_LOGICAL_BITS) | (cur_log + 1)
                } else {
                    (max_phys.wrapping_add(1) & HLC_PHYSICAL_MASK) << HLC_LOGICAL_BITS
                }
            } else if max_phys == rem_phys {
                if rem_log < HLC_LOGICAL_MASK {
                    (max_phys << HLC_LOGICAL_BITS) | (rem_log + 1)
                } else {
                    (max_phys.wrapping_add(1) & HLC_PHYSICAL_MASK) << HLC_LOGICAL_BITS
                }
            } else {
                max_phys << HLC_LOGICAL_BITS
            };
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return TxId(next),
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    pub fn advance_to(&self, ts: TxId) {
        let mut cur = self.state.load(Ordering::Acquire);
        while ts.0 > cur {
            match self
                .state
                .compare_exchange_weak(cur, ts.0, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}
