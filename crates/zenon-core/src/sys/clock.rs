use crate::Clock;

#[derive(Debug, Clone, Copy, Default)]
pub struct CoreClock;

impl CoreClock {
    #[inline]
    pub fn coarse_ns() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is valid writable `libc::timespec` storage.
        unsafe {
            libc::clock_gettime(libc::CLOCK_MONOTONIC_COARSE, &mut ts);
        }
        (ts.tv_sec.max(0) as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec.max(0) as u64)
            .max(1)
    }

    #[inline]
    pub fn now_ns() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is valid writable `libc::timespec` storage.
        unsafe {
            libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
        }
        (ts.tv_sec.max(0) as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec.max(0) as u64)
    }

    #[inline]
    pub fn wall_ms() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is valid writable `libc::timespec` storage.
        unsafe {
            libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut ts);
        }
        (ts.tv_sec.max(0) as u64)
            .saturating_mul(1_000)
            .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000_000)
    }

    #[inline]
    pub fn wall_us() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is valid writable `libc::timespec` storage.
        unsafe {
            libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut ts);
        }
        (ts.tv_sec.max(0) as u64)
            .saturating_mul(1_000_000)
            .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000)
    }

    #[inline]
    pub fn wall_ns() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is valid writable `libc::timespec` storage.
        unsafe {
            libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut ts);
        }
        (ts.tv_sec.max(0) as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec.max(0) as u64)
    }

    #[inline]
    pub fn rdtscp_raw() -> u64 {
        #[cfg(target_arch = "x86_64")]
        {
            let mut aux = 0u32;
            // SAFETY: x86_64 Linux target supports RDTSCP (verified via CpuIsa::rdtscp); `aux` is valid writable storage.
            unsafe { std::arch::x86_64::__rdtscp(&mut aux) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            Self::now_ns()
        }
    }
}

impl Clock for CoreClock {
    #[inline]
    fn now_ns(&self) -> u64 {
        CoreClock::now_ns()
    }

    #[inline]
    fn wall_unix_us(&self) -> u64 {
        CoreClock::wall_us()
    }
}

#[inline(never)]
pub fn core_clock_coarse_ns_asm() -> u64 {
    CoreClock::coarse_ns()
}

#[inline(never)]
pub fn core_clock_rdtscp_asm() -> u64 {
    CoreClock::rdtscp_raw()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_clock_monotonicity() {
        let c1 = CoreClock::coarse_ns();
        let c2 = core_clock_coarse_ns_asm();
        assert!(c1 >= 1 && c2 >= c1);

        let n1 = CoreClock::now_ns();
        let n2 = CoreClock::now_ns();
        assert!(n1 > 0 && n2 >= n1);

        let wm1 = CoreClock::wall_ms();
        let wm2 = CoreClock::wall_ms();
        assert!(wm1 > 0 && wm2 >= wm1);

        let wu1 = CoreClock::wall_us();
        let wu2 = CoreClock::wall_us();
        assert!(wu1 > 0 && wu2 >= wu1);
        assert!(wu2 / 1_000 >= wm1);

        let wn1 = CoreClock::wall_ns();
        let wn2 = CoreClock::wall_ns();
        assert!(wn1 > 0 && wn2 >= wn1);
        assert!(wn2 / 1_000 >= wu1);

        let r1 = CoreClock::rdtscp_raw();
        let r2 = core_clock_rdtscp_asm();
        assert!(r1 > 0 && r2 >= r1);

        let clk = CoreClock;
        assert!(Clock::now_ns(&clk) >= n1);
        assert!(Clock::wall_unix_us(&clk) >= wu1);
    }
}
