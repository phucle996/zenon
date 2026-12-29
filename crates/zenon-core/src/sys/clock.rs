use crate::Clock;

#[inline(always)]
fn clock_gettime_raw(clk_id: libc::clockid_t) -> (u64, u64) {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is valid writable `libc::timespec` storage.
    unsafe {
        libc::clock_gettime(clk_id, &mut ts);
    }
    (ts.tv_sec.max(0) as u64, ts.tv_nsec.max(0) as u64)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CoreClock;

impl CoreClock {
    #[inline]
    pub fn coarse_ns() -> u64 {
        let (sec, nsec) = clock_gettime_raw(libc::CLOCK_MONOTONIC_COARSE);
        sec.saturating_mul(1_000_000_000)
            .saturating_add(nsec)
            .max(1)
    }

    #[inline]
    pub fn now_ns() -> u64 {
        let (sec, nsec) = clock_gettime_raw(libc::CLOCK_MONOTONIC);
        sec.saturating_mul(1_000_000_000).saturating_add(nsec)
    }

    #[inline]
    pub fn wall_ms() -> u64 {
        let (sec, nsec) = clock_gettime_raw(libc::CLOCK_REALTIME_COARSE);
        sec.saturating_mul(1_000).saturating_add(nsec / 1_000_000)
    }

    #[inline]
    pub fn wall_us() -> u64 {
        let (sec, nsec) = clock_gettime_raw(libc::CLOCK_REALTIME_COARSE);
        sec.saturating_mul(1_000_000).saturating_add(nsec / 1_000)
    }

    #[inline]
    pub fn wall_ns() -> u64 {
        let (sec, nsec) = clock_gettime_raw(libc::CLOCK_REALTIME_COARSE);
        sec.saturating_mul(1_000_000_000).saturating_add(nsec)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_clock_monotonicity() {
        let c1 = CoreClock::coarse_ns();
        let c2 = CoreClock::coarse_ns();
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
        let r2 = CoreClock::rdtscp_raw();
        assert!(r1 > 0 && r2 >= r1);

        let clk = CoreClock;
        assert!(clk.now_ns() >= n1);
        assert!(clk.wall_unix_us() >= wu1);
    }
}
