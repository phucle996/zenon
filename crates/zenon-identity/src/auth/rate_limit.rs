use std::net::IpAddr;

use zenon_core::{Result, ZenonError, fast_hash_bytes, wyhash_bytes, wyhash_u64};

const DEFAULT_FREE_ATTEMPTS: u32 = 3;
const DEFAULT_BASE_BACKOFF_MS: u64 = 250;
const DEFAULT_MAX_BACKOFF_MS: u64 = 60_000;

const SET_WAYS: usize = 4;
const TABLE_SETS: usize = 1024;
const SET_MASK: usize = TABLE_SETS - 1;
const TABLE_SLOTS: usize = TABLE_SETS * SET_WAYS;

const TAG_EMPTY: u8 = 0;
const TAG_USER: u8 = 1;
const TAG_IPV4: u8 = 1;
const TAG_IPV6: u8 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct BackoffSlot {
    key_lo: u64,
    key_hi: u64,
    locked_until_ms: u64,
    last_seen_ms: u64,
    failures: u32,
    tag: u8,
    _pad: [u8; 3],
}

const _: () = assert!(std::mem::size_of::<BackoffSlot>() == 40);

impl BackoffSlot {
    const EMPTY: Self = Self {
        key_lo: 0,
        key_hi: 0,
        locked_until_ms: 0,
        last_seen_ms: 0,
        failures: 0,
        tag: TAG_EMPTY,
        _pad: [0; 3],
    };
}

#[derive(Clone, Copy)]
struct SlotKey {
    tag: u8,
    key_lo: u64,
    key_hi: u64,
    set_idx: usize,
}

#[inline(always)]
fn encode_user_key(username: &str) -> SlotKey {
    let raw = username.as_bytes();
    let h1 = wyhash_bytes(raw);
    let h2 = fast_hash_bytes(raw);
    SlotKey {
        tag: TAG_USER,
        key_lo: h1,
        key_hi: h2,
        set_idx: (h1 as usize) & SET_MASK,
    }
}

#[inline(always)]
fn encode_ip_key(ip: IpAddr) -> SlotKey {
    match ip {
        IpAddr::V4(v4) => {
            let lo = u64::from(u32::from(v4));
            let h = wyhash_u64(lo);
            SlotKey {
                tag: TAG_IPV4,
                key_lo: lo,
                key_hi: 0,
                set_idx: (h as usize) & SET_MASK,
            }
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let lo = bits as u64;
            let hi = (bits >> 64) as u64;
            let h = wyhash_u64(lo ^ hi.rotate_left(17));
            SlotKey {
                tag: TAG_IPV6,
                key_lo: lo,
                key_hi: hi,
                set_idx: (h as usize) & SET_MASK,
            }
        }
    }
}

#[cold]
#[inline(never)]
fn err_rate_limited() -> Result<()> {
    Err(ZenonError::AuthFailed("authentication rate limited".into()))
}

#[derive(Debug)]
pub struct AuthRateLimiter {
    free_attempts: u32,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
    by_user: Box<[BackoffSlot]>,
    by_ip: Box<[BackoffSlot]>,
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthRateLimiter {
    pub fn new() -> Self {
        Self::with_config(
            DEFAULT_FREE_ATTEMPTS,
            DEFAULT_BASE_BACKOFF_MS,
            DEFAULT_MAX_BACKOFF_MS,
        )
    }

    pub fn with_config(free_attempts: u32, base_backoff_ms: u64, max_backoff_ms: u64) -> Self {
        Self {
            free_attempts,
            base_backoff_ms,
            max_backoff_ms,
            by_user: vec![BackoffSlot::EMPTY; TABLE_SLOTS].into_boxed_slice(),
            by_ip: vec![BackoffSlot::EMPTY; TABLE_SLOTS].into_boxed_slice(),
        }
    }

    #[inline]
    pub fn check_allowed(&self, username: &str, client_ip: IpAddr, now_ms: u64) -> Result<()> {
        let ukey = encode_user_key(username);
        if let Some(slot) = find_slot(&self.by_user, ukey)
            && now_ms < slot.locked_until_ms
        {
            return err_rate_limited();
        }
        let ikey = encode_ip_key(client_ip);
        if let Some(slot) = find_slot(&self.by_ip, ikey)
            && now_ms < slot.locked_until_ms
        {
            return err_rate_limited();
        }
        Ok(())
    }

    pub fn record_failure(&mut self, username: &str, client_ip: IpAddr, now_ms: u64) -> u64 {
        let ukey = encode_user_key(username);
        let ikey = encode_ip_key(client_ip);
        let user_until = bump_slot(
            &mut self.by_user,
            ukey,
            now_ms,
            self.free_attempts,
            self.base_backoff_ms,
            self.max_backoff_ms,
        );
        let ip_until = bump_slot(
            &mut self.by_ip,
            ikey,
            now_ms,
            self.free_attempts,
            self.base_backoff_ms,
            self.max_backoff_ms,
        );
        user_until.max(ip_until)
    }

    pub fn record_success(&mut self, username: &str, client_ip: IpAddr) {
        clear_slot(&mut self.by_user, encode_user_key(username));
        clear_slot(&mut self.by_ip, encode_ip_key(client_ip));
    }

    pub fn failure_count(&self, username: &str, client_ip: IpAddr) -> (u32, u32) {
        let u = find_slot(&self.by_user, encode_user_key(username)).map_or(0, |s| s.failures);
        let ip = find_slot(&self.by_ip, encode_ip_key(client_ip)).map_or(0, |s| s.failures);
        (u, ip)
    }
}

#[inline(always)]
fn find_slot(table: &[BackoffSlot], key: SlotKey) -> Option<&BackoffSlot> {
    let base = key.set_idx * SET_WAYS;
    let bucket = table.get(base..base + SET_WAYS)?;
    bucket
        .iter()
        .find(|slot| slot.tag == key.tag && slot.key_lo == key.key_lo && slot.key_hi == key.key_hi)
}

fn bump_slot(
    table: &mut [BackoffSlot],
    key: SlotKey,
    now_ms: u64,
    free_attempts: u32,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
) -> u64 {
    let base = key.set_idx * SET_WAYS;
    let Some(bucket) = table.get_mut(base..base + SET_WAYS) else {
        return 0;
    };

    let mut empty_idx: Option<usize> = None;
    let mut expired_idx: Option<(usize, u64)> = None;
    let mut oldest_idx = 0usize;
    let mut oldest_ts = u64::MAX;

    for (i, slot) in bucket.iter_mut().enumerate() {
        if slot.tag == key.tag && slot.key_lo == key.key_lo && slot.key_hi == key.key_hi {
            slot.failures = slot.failures.saturating_add(1);
            slot.last_seen_ms = now_ms;
            let locked_until = compute_locked_until(
                free_attempts,
                base_backoff_ms,
                max_backoff_ms,
                slot.failures,
                now_ms,
            );
            slot.locked_until_ms = locked_until;
            return locked_until;
        }
        if slot.tag == TAG_EMPTY {
            if empty_idx.is_none() {
                empty_idx = Some(i);
            }
            continue;
        }
        if now_ms >= slot.locked_until_ms {
            let replace = match expired_idx {
                None => true,
                Some((_, best_ts)) => slot.last_seen_ms < best_ts,
            };
            if replace {
                expired_idx = Some((i, slot.last_seen_ms));
            }
        }
        if slot.last_seen_ms < oldest_ts {
            oldest_ts = slot.last_seen_ms;
            oldest_idx = i;
        }
    }

    let victim = empty_idx
        .or_else(|| expired_idx.map(|(i, _)| i))
        .unwrap_or(oldest_idx);
    let locked_until =
        compute_locked_until(free_attempts, base_backoff_ms, max_backoff_ms, 1, now_ms);
    if let Some(slot) = bucket.get_mut(victim) {
        *slot = BackoffSlot {
            key_lo: key.key_lo,
            key_hi: key.key_hi,
            locked_until_ms: locked_until,
            last_seen_ms: now_ms,
            failures: 1,
            tag: key.tag,
            _pad: [0; 3],
        };
    }
    locked_until
}

#[inline]
fn clear_slot(table: &mut [BackoffSlot], key: SlotKey) {
    let base = key.set_idx * SET_WAYS;
    let Some(bucket) = table.get_mut(base..base + SET_WAYS) else {
        return;
    };
    for slot in bucket {
        if slot.tag == key.tag && slot.key_lo == key.key_lo && slot.key_hi == key.key_hi {
            *slot = BackoffSlot::EMPTY;
            return;
        }
    }
}

#[inline(always)]
fn compute_locked_until(
    free_attempts: u32,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
    failures: u32,
    now_ms: u64,
) -> u64 {
    if failures <= free_attempts {
        return 0;
    }
    let exp = (failures - free_attempts - 1).min(30);
    let delay = base_backoff_ms
        .saturating_mul(1u64 << exp)
        .min(max_backoff_ms);
    now_ms.saturating_add(delay)
}
