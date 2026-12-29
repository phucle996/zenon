use std::net::IpAddr;

use zenon_core::{Result, ZenonError};

const DEFAULT_WINDOW_MS: u64 = 10_000;
const DEFAULT_MAX_HANDSHAKES_PER_WINDOW: u32 = 1024;
const DEFAULT_FREE_FAILURES: u32 = 3;
const DEFAULT_BASE_BACKOFF_MS: u64 = 250;
const DEFAULT_MAX_BACKOFF_MS: u64 = 60_000;
const DEFAULT_MAX_TRACKED_IPS: usize = 65_536;
const INIT_TABLE_CAP: usize = 64;

const SLOT_EMPTY: u8 = 0;
const SLOT_V4: u8 = 1;
const SLOT_V6: u8 = 2;
const SLOT_TOMB: u8 = 3;

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
struct IpSlot {
    ip_bits: u128,
    window_start_ms: u64,
    locked_until_ms: u64,
    last_seen_ms: u64,
    window_count: u32,
    failures: u32,
    kind: u8,
    _pad: [u8; 15],
}

const _: () = assert!(std::mem::size_of::<IpSlot>() == 64);
const _: () = assert!(std::mem::align_of::<IpSlot>() == 64);

impl IpSlot {
    const EMPTY: Self = Self {
        ip_bits: 0,
        window_start_ms: 0,
        locked_until_ms: 0,
        last_seen_ms: 0,
        window_count: 0,
        failures: 0,
        kind: SLOT_EMPTY,
        _pad: [0; 15],
    };

    #[inline(always)]
    const fn is_live(&self) -> bool {
        self.kind == SLOT_V4 || self.kind == SLOT_V6
    }
}

#[inline(always)]
fn encode_ip(ip: IpAddr) -> (u8, u128, u64) {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4) as u128;
            let h = (bits as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            (SLOT_V4, bits, h ^ (h >> 32))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let lo = bits as u64;
            let hi = (bits >> 64) as u64;
            let h = (lo ^ hi.wrapping_mul(0x9E37_79B9_7F4A_7C15)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            (SLOT_V6, bits, h ^ (h >> 31))
        }
    }
}

#[derive(Debug)]
pub struct TlsHandshakeLimiter {
    window_ms: u64,
    max_handshakes_per_window: u32,
    free_failures: u32,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
    max_entries: usize,
    slots: Vec<IpSlot>,
    live: usize,
    tombstones: usize,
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
            slots: vec![IpSlot::EMPTY; INIT_TABLE_CAP],
            live: 0,
            tombstones: 0,
        }
    }

    #[inline]
    fn find_slot(&self, kind: u8, bits: u128, hash: u64) -> Option<usize> {
        let len = self.slots.len();
        if self.live == 0 || len == 0 || !len.is_power_of_two() {
            return None;
        }
        let mask = len - 1;
        let mut idx = (hash as usize) & mask;
        for _ in 0..len {
            let s = &self.slots[idx];
            if s.kind == SLOT_EMPTY {
                return None;
            }
            if s.kind == kind && s.ip_bits == bits {
                return Some(idx);
            }
            idx = (idx + 1) & mask;
        }
        None
    }

    fn get_or_insert_slot(&mut self, ip: IpAddr, now_ms: u64) -> usize {
        let (kind, bits, hash) = encode_ip(ip);
        if let Some(idx) = self.find_slot(kind, bits, hash) {
            return idx;
        }
        if self.live >= self.max_entries {
            self.evict_cold(now_ms);
        }
        if (self.live + self.tombstones + 1) * 10 >= self.slots.len() * 7 {
            self.rehash_cold();
        }
        let len = self.slots.len();
        let mask = len - 1;
        let mut idx = (hash as usize) & mask;
        let mut first_tomb: Option<usize> = None;
        for _ in 0..len {
            let s = &self.slots[idx];
            if s.kind == SLOT_EMPTY {
                let target = first_tomb.unwrap_or(idx);
                if first_tomb.is_some() {
                    self.tombstones -= 1;
                }
                self.slots[target] = IpSlot {
                    ip_bits: bits,
                    window_start_ms: now_ms,
                    locked_until_ms: 0,
                    last_seen_ms: now_ms,
                    window_count: 0,
                    failures: 0,
                    kind,
                    _pad: [0; 15],
                };
                self.live += 1;
                return target;
            }
            if s.kind == SLOT_TOMB && first_tomb.is_none() {
                first_tomb = Some(idx);
            }
            idx = (idx + 1) & mask;
        }
        let target = first_tomb.unwrap_or(0);
        self.slots[target] = IpSlot {
            ip_bits: bits,
            window_start_ms: now_ms,
            locked_until_ms: 0,
            last_seen_ms: now_ms,
            window_count: 0,
            failures: 0,
            kind,
            _pad: [0; 15],
        };
        target
    }

    #[cold]
    #[inline(never)]
    fn rehash_cold(&mut self) {
        let cur_cap = self.slots.len();
        let next_cap = if self.live * 10 >= cur_cap * 4 {
            cur_cap
                .saturating_mul(2)
                .min(self.max_entries.saturating_mul(2).next_power_of_two())
        } else {
            cur_cap
        };
        let old = std::mem::replace(&mut self.slots, vec![IpSlot::EMPTY; next_cap]);
        let mask = next_cap - 1;
        self.live = 0;
        self.tombstones = 0;
        for slot in old {
            if !slot.is_live() {
                continue;
            }
            let hash = if slot.kind == SLOT_V4 {
                let h = (slot.ip_bits as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                h ^ (h >> 32)
            } else {
                let lo = slot.ip_bits as u64;
                let hi = (slot.ip_bits >> 64) as u64;
                let h = (lo ^ hi.wrapping_mul(0x9E37_79B9_7F4A_7C15))
                    .wrapping_mul(0xBF58_476D_1CE4_E5B9);
                h ^ (h >> 31)
            };
            let mut idx = (hash as usize) & mask;
            while self.slots[idx].kind != SLOT_EMPTY {
                idx = (idx + 1) & mask;
            }
            self.slots[idx] = slot;
            self.live += 1;
        }
    }

    #[cold]
    #[inline(never)]
    fn evict_cold(&mut self, now_ms: u64) {
        let window_ms = self.window_ms;
        let mut oldest_idx = None;
        let mut oldest_ts = u64::MAX;
        for (i, s) in self.slots.iter_mut().enumerate() {
            if !s.is_live() {
                continue;
            }
            let expired =
                now_ms >= s.locked_until_ms && now_ms.saturating_sub(s.window_start_ms) >= window_ms;
            if expired {
                s.kind = SLOT_TOMB;
                self.live -= 1;
                self.tombstones += 1;
            } else if s.last_seen_ms < oldest_ts {
                oldest_ts = s.last_seen_ms;
                oldest_idx = Some(i);
            }
        }
        if self.live >= self.max_entries
            && let Some(idx) = oldest_idx
        {
            self.slots[idx].kind = SLOT_TOMB;
            self.live -= 1;
            self.tombstones += 1;
        }
    }

    pub fn check_allowed(&self, ip: IpAddr, now_ms: u64) -> Result<()> {
        let (kind, bits, hash) = encode_ip(ip);
        if let Some(idx) = self.find_slot(kind, bits, hash) {
            let state = &self.slots[idx];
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
        let window_ms = self.window_ms;
        let max_per_win = self.max_handshakes_per_window;
        let base = self.base_backoff_ms;
        let max_b = self.max_backoff_ms;
        let free = self.free_failures;

        let idx = self.get_or_insert_slot(ip, now_ms);
        let entry = &mut self.slots[idx];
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
        let free = self.free_failures;
        let base = self.base_backoff_ms;
        let max_b = self.max_backoff_ms;

        let idx = self.get_or_insert_slot(ip, now_ms);
        let entry = &mut self.slots[idx];
        entry.failures = entry.failures.saturating_add(1);
        entry.last_seen_ms = now_ms;
        let delay = compute_backoff_ms(free, base, max_b, entry.failures);
        if delay > 0 {
            entry.locked_until_ms = now_ms.saturating_add(delay);
        }
        entry.locked_until_ms
    }

    pub fn record_success(&mut self, ip: IpAddr) {
        let (kind, bits, hash) = encode_ip(ip);
        if let Some(idx) = self.find_slot(kind, bits, hash) {
            let entry = &mut self.slots[idx];
            entry.failures = 0;
            entry.locked_until_ms = 0;
        }
    }

    pub fn failure_count(&self, ip: IpAddr) -> u32 {
        let (kind, bits, hash) = encode_ip(ip);
        self.find_slot(kind, bits, hash)
            .map_or(0, |idx| self.slots[idx].failures)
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
