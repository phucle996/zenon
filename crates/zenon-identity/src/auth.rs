use std::net::IpAddr;
use std::num::NonZeroU32;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hashbrown::HashMap;
use ring::digest::{SHA256, digest};
use ring::hmac;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use zenon_core::{Result, ZenonError};

pub const DEFAULT_SCRAM_ITERATIONS: u32 = 4096;

const DEFAULT_FREE_ATTEMPTS: u32 = 3;
const DEFAULT_BASE_BACKOFF_MS: u64 = 250;
const DEFAULT_MAX_BACKOFF_MS: u64 = 60_000;
const DEFAULT_MAX_TRACKED_KEYS: usize = 65_536;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScramCredentialRecord {
    pub salt: [u8; 16],
    pub iterations: u32,
    pub stored_key: [u8; 32],
    pub server_key: [u8; 32],
}

#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    std::hint::black_box(diff) == 0
}

pub fn derive_scram_record_with_salt(
    password: &str,
    salt: [u8; 16],
    iterations: u32,
) -> Result<ScramCredentialRecord> {
    let iters = NonZeroU32::new(iterations)
        .ok_or_else(|| ZenonError::InvalidArg("SCRAM iterations must be > 0".into()))?;

    let mut salted_password = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        &salt,
        password.as_bytes(),
        &mut salted_password,
    );

    let sp_key = hmac::Key::new(hmac::HMAC_SHA256, &salted_password);
    let client_key = hmac::sign(&sp_key, b"Client Key");
    let server_key_tag = hmac::sign(&sp_key, b"Server Key");
    let stored_key_digest = digest(&SHA256, client_key.as_ref());

    salted_password.fill(0);
    std::hint::black_box(&salted_password);

    let mut stored_key = [0u8; 32];
    stored_key.copy_from_slice(stored_key_digest.as_ref());
    let mut server_key = [0u8; 32];
    server_key.copy_from_slice(server_key_tag.as_ref());

    Ok(ScramCredentialRecord {
        salt,
        iterations,
        stored_key,
        server_key,
    })
}

pub fn derive_scram_record(password: &str, iterations: u32) -> Result<ScramCredentialRecord> {
    let mut salt = [0u8; 16];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| ZenonError::AuthFailed("CSPRNG failure generating SCRAM salt".into()))?;
    derive_scram_record_with_salt(password, salt, iterations)
}

pub fn verify_password_direct(password: &str, rec: &ScramCredentialRecord) -> bool {
    let Ok(derived) = derive_scram_record_with_salt(password, rec.salt, rec.iterations) else {
        return false;
    };
    ct_eq_32(&derived.stored_key, &rec.stored_key) & ct_eq_32(&derived.server_key, &rec.server_key)
}

pub fn encode_salt_base64(salt: &[u8; 16]) -> String {
    B64.encode(salt)
}

#[derive(Debug, Clone, Copy)]
struct BackoffState {
    failures: u32,
    locked_until_ms: u64,
    last_seen_ms: u64,
}

#[derive(Debug)]
pub struct AuthRateLimiter {
    free_attempts: u32,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
    max_entries: usize,
    by_user: HashMap<String, BackoffState>,
    by_ip: HashMap<IpAddr, BackoffState>,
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
            max_entries: DEFAULT_MAX_TRACKED_KEYS,
            by_user: HashMap::new(),
            by_ip: HashMap::new(),
        }
    }

    pub fn check_allowed(&self, username: &str, client_ip: IpAddr, now_ms: u64) -> Result<()> {
        if let Some(state) = self.by_user.get(username)
            && now_ms < state.locked_until_ms
        {
            return Err(ZenonError::AuthFailed("authentication rate limited".into()));
        }
        if let Some(state) = self.by_ip.get(&client_ip)
            && now_ms < state.locked_until_ms
        {
            return Err(ZenonError::AuthFailed("authentication rate limited".into()));
        }
        Ok(())
    }

    pub fn record_failure(&mut self, username: &str, client_ip: IpAddr, now_ms: u64) -> u64 {
        let user_until = self.bump_user(username, now_ms);
        let ip_until = self.bump_ip(client_ip, now_ms);
        user_until.max(ip_until)
    }

    pub fn record_success(&mut self, username: &str, client_ip: IpAddr) {
        self.by_user.remove(username);
        self.by_ip.remove(&client_ip);
    }

    pub fn failure_count(&self, username: &str, client_ip: IpAddr) -> (u32, u32) {
        let u = self.by_user.get(username).map_or(0, |s| s.failures);
        let ip = self.by_ip.get(&client_ip).map_or(0, |s| s.failures);
        (u, ip)
    }

    fn bump_user(&mut self, username: &str, now_ms: u64) -> u64 {
        let free = self.free_attempts;
        let base = self.base_backoff_ms;
        let max_b = self.max_backoff_ms;
        if let Some(entry) = self.by_user.get_mut(username) {
            entry.failures = entry.failures.saturating_add(1);
            entry.last_seen_ms = now_ms;
            let locked_until = compute_locked_until(free, base, max_b, entry.failures, now_ms);
            entry.locked_until_ms = locked_until;
            return locked_until;
        }
        evict_if_full(&mut self.by_user, self.max_entries, now_ms);
        let locked_until = compute_locked_until(free, base, max_b, 1, now_ms);
        self.by_user.insert(
            username.to_owned(),
            BackoffState {
                failures: 1,
                locked_until_ms: locked_until,
                last_seen_ms: now_ms,
            },
        );
        locked_until
    }

    fn bump_ip(&mut self, client_ip: IpAddr, now_ms: u64) -> u64 {
        let free = self.free_attempts;
        let base = self.base_backoff_ms;
        let max_b = self.max_backoff_ms;
        if let Some(entry) = self.by_ip.get_mut(&client_ip) {
            entry.failures = entry.failures.saturating_add(1);
            entry.last_seen_ms = now_ms;
            let locked_until = compute_locked_until(free, base, max_b, entry.failures, now_ms);
            entry.locked_until_ms = locked_until;
            return locked_until;
        }
        evict_if_full(&mut self.by_ip, self.max_entries, now_ms);
        let locked_until = compute_locked_until(free, base, max_b, 1, now_ms);
        self.by_ip.insert(
            client_ip,
            BackoffState {
                failures: 1,
                locked_until_ms: locked_until,
                last_seen_ms: now_ms,
            },
        );
        locked_until
    }
}

fn evict_if_full<K: Eq + std::hash::Hash + Clone>(
    map: &mut HashMap<K, BackoffState>,
    max_entries: usize,
    now_ms: u64,
) {
    if map.len() < max_entries {
        return;
    }
    map.retain(|_, v| now_ms < v.locked_until_ms);
    if map.len() >= max_entries
        && let Some(oldest) = map
            .iter()
            .min_by_key(|(_, v)| v.last_seen_ms)
            .map(|(k, _)| k.clone())
    {
        map.remove(&oldest);
    }
}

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
