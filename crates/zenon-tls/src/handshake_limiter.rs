use std::net::IpAddr;

use hashbrown::HashMap;
use zenon_core::{Result, ZenonError};

const DEFAULT_WINDOW_MS: u64 = 10_000;
const DEFAULT_MAX_HANDSHAKES_PER_WINDOW: u32 = 1024;
const DEFAULT_FREE_FAILURES: u32 = 3;
const DEFAULT_BASE_BACKOFF_MS: u64 = 250;
const DEFAULT_MAX_BACKOFF_MS: u64 = 60_000;
const DEFAULT_MAX_TRACKED_IPS: usize = 65_536;

#[derive(Debug, Clone, Copy)]
struct IpHandshakeState {
    window_start_ms: u64,
    window_count: u32,
    failures: u32,
    locked_until_ms: u64,
    last_seen_ms: u64,
}

#[derive(Debug)]
pub struct TlsHandshakeLimiter {
    window_ms: u64,
    max_handshakes_per_window: u32,
    free_failures: u32,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
    max_entries: usize,
    by_ip: HashMap<IpAddr, IpHandshakeState>,
}

impl Default for TlsHandshakeLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl TlsHandshakeLimiter {
    pub fn new() -> Self {
        Self::with_config(
            DEFAULT_WINDOW_MS,
            DEFAULT_MAX_HANDSHAKES_PER_WINDOW,
            DEFAULT_FREE_FAILURES,
            DEFAULT_BASE_BACKOFF_MS,
            DEFAULT_MAX_BACKOFF_MS,
        )
    }

    pub fn with_config(
        window_ms: u64,
        max_handshakes_per_window: u32,
        free_failures: u32,
        base_backoff_ms: u64,
        max_backoff_ms: u64,
    ) -> Self {
        Self {
            window_ms: window_ms.max(1),
            max_handshakes_per_window: max_handshakes_per_window.max(1),
            free_failures,
            base_backoff_ms,
            max_backoff_ms,
            max_entries: DEFAULT_MAX_TRACKED_IPS,
            by_ip: HashMap::new(),
        }
    }

    pub fn check_allowed(&self, ip: IpAddr, now_ms: u64) -> Result<()> {
        if let Some(state) = self.by_ip.get(&ip) {
            if now_ms < state.locked_until_ms {
                return Err(ZenonError::AuthFailed("TLS handshake rate limited".into()));
            }
            if now_ms.saturating_sub(state.window_start_ms) < self.window_ms
                && state.window_count >= self.max_handshakes_per_window
            {
                return Err(ZenonError::AuthFailed("TLS handshake rate limited".into()));
            }
        }
        Ok(())
    }

    pub fn check_and_record_attempt(&mut self, ip: IpAddr, now_ms: u64) -> Result<()> {
        self.evict_if_full(ip, now_ms);
        let window_ms = self.window_ms;
        let max_per_win = self.max_handshakes_per_window;
        let base = self.base_backoff_ms;
        let max_b = self.max_backoff_ms;
        let free = self.free_failures;

        let entry = self.by_ip.entry(ip).or_insert(IpHandshakeState {
            window_start_ms: now_ms,
            window_count: 0,
            failures: 0,
            locked_until_ms: 0,
            last_seen_ms: now_ms,
        });
        entry.last_seen_ms = now_ms;

        if now_ms < entry.locked_until_ms {
            return Err(ZenonError::AuthFailed("TLS handshake rate limited".into()));
        }

        if now_ms.saturating_sub(entry.window_start_ms) >= window_ms {
            entry.window_start_ms = now_ms;
            entry.window_count = 0;
        }

        entry.window_count = entry.window_count.saturating_add(1);
        if entry.window_count > max_per_win {
            entry.failures = entry.failures.saturating_add(1);
            let backoff = compute_backoff_ms(free, base, max_b, entry.failures.max(free + 1));
            let win_rem = window_ms.saturating_sub(now_ms.saturating_sub(entry.window_start_ms));
            entry.locked_until_ms = now_ms.saturating_add(backoff.max(win_rem));
            return Err(ZenonError::AuthFailed("TLS handshake rate limited".into()));
        }

        Ok(())
    }

    pub fn record_failure(&mut self, ip: IpAddr, now_ms: u64) -> u64 {
        self.evict_if_full(ip, now_ms);
        let free = self.free_failures;
        let base = self.base_backoff_ms;
        let max_b = self.max_backoff_ms;

        let entry = self.by_ip.entry(ip).or_insert(IpHandshakeState {
            window_start_ms: now_ms,
            window_count: 0,
            failures: 0,
            locked_until_ms: 0,
            last_seen_ms: now_ms,
        });
        entry.failures = entry.failures.saturating_add(1);
        entry.last_seen_ms = now_ms;
        let delay = compute_backoff_ms(free, base, max_b, entry.failures);
        if delay > 0 {
            entry.locked_until_ms = now_ms.saturating_add(delay);
        }
        entry.locked_until_ms
    }

    pub fn record_success(&mut self, ip: IpAddr) {
        if let Some(entry) = self.by_ip.get_mut(&ip) {
            entry.failures = 0;
            entry.locked_until_ms = 0;
        }
    }

    pub fn failure_count(&self, ip: IpAddr) -> u32 {
        self.by_ip.get(&ip).map_or(0, |s| s.failures)
    }

    fn evict_if_full(&mut self, ip: IpAddr, now_ms: u64) {
        if self.by_ip.contains_key(&ip) || self.by_ip.len() < self.max_entries {
            return;
        }
        let window_ms = self.window_ms;
        self.by_ip.retain(|_, v| {
            now_ms < v.locked_until_ms || now_ms.saturating_sub(v.window_start_ms) < window_ms
        });
        if self.by_ip.len() >= self.max_entries
            && let Some(oldest) = self
                .by_ip
                .iter()
                .min_by_key(|(_, v)| v.last_seen_ms)
                .map(|(&k, _)| k)
        {
            self.by_ip.remove(&oldest);
        }
    }
}

fn compute_backoff_ms(
    free_failures: u32,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
    failures: u32,
) -> u64 {
    if failures <= free_failures {
        return 0;
    }
    let exp = (failures - free_failures - 1).min(30);
    base_backoff_ms
        .saturating_mul(1u64 << exp)
        .min(max_backoff_ms)
}
