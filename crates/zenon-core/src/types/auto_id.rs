use std::cell::RefCell;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::CoreClock;

pub const ZENON_EPOCH_MS: u64 = 1_735_689_600_000;

const SNOWFLAKE_MS_MASK: u64 = (1u64 << 41) - 1;
const SNOWFLAKE_NODE_MASK: u16 = 0x03FF;
const SNOWFLAKE_SEQ_MASK: u64 = 0x0FFF;
const TS_48_MASK: u64 = 0xFFFF_FFFF_FFFF;
const ENTROPY_POOL_BYTES: usize = 4096;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const CROCKFORD_ENC: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

const HEX_DEC: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut b = b'0';
    while b <= b'9' {
        t[b as usize] = b - b'0';
        b += 1;
    }
    let mut b = b'a';
    while b <= b'f' {
        t[b as usize] = 10 + (b - b'a');
        b += 1;
    }
    let mut b = b'A';
    while b <= b'F' {
        t[b as usize] = 10 + (b - b'A');
        b += 1;
    }
    t
};

const CROCKFORD_DEC: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 32 {
        let ch = CROCKFORD_ENC[i];
        t[ch as usize] = i as u8;
        if ch >= b'A' && ch <= b'Z' {
            t[(ch + 32) as usize] = i as u8;
        }
        i += 1;
    }
    t[b'O' as usize] = 0;
    t[b'o' as usize] = 0;
    t[b'I' as usize] = 1;
    t[b'i' as usize] = 1;
    t[b'L' as usize] = 1;
    t[b'l' as usize] = 1;
    t
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum AutoIdKind {
    #[default]
    None,
    BigSerial,
    Snowflake,
    Uuid7,
    Uuid4,
    Ulid,
}

#[repr(align(64))]
struct AlignedAtomicU64(AtomicU64);

static GLOBAL_NODE_ID: AtomicU16 = AtomicU16::new(0);
static GLOBAL_SNOWFLAKE_STATE: AlignedAtomicU64 = AlignedAtomicU64(AtomicU64::new(0));

#[inline]
pub fn set_global_node_id(node_id: u16) {
    GLOBAL_NODE_ID.store(node_id & SNOWFLAKE_NODE_MASK, Ordering::Relaxed);
}

#[inline]
pub fn global_node_id() -> u16 {
    GLOBAL_NODE_ID.load(Ordering::Relaxed)
}

#[inline]
pub fn next_global_snowflake() -> i64 {
    next_snowflake_asm(
        &GLOBAL_SNOWFLAKE_STATE.0,
        CoreClock::wall_ms(),
        global_node_id(),
    )
}

#[repr(align(64))]
pub struct SnowflakeGen {
    state: AtomicU64,
    node_id: u16,
}

impl SnowflakeGen {
    pub const fn new(node_id: u16) -> Self {
        Self {
            state: AtomicU64::new(0),
            node_id: node_id & SNOWFLAKE_NODE_MASK,
        }
    }

    #[inline]
    pub fn next_id(&self) -> i64 {
        next_snowflake_asm(&self.state, CoreClock::wall_ms(), self.node_id)
    }

    #[inline]
    pub fn next_id_at(&self, now_unix_ms: u64) -> i64 {
        next_snowflake_asm(&self.state, now_unix_ms, self.node_id)
    }
}

#[inline(never)]
pub fn next_snowflake_asm(state: &AtomicU64, now_unix_ms: u64, node_id: u16) -> i64 {
    let now_rel_ms = now_unix_ms.saturating_sub(ZENON_EPOCH_MS) & SNOWFLAKE_MS_MASK;
    let node_bits = ((node_id & SNOWFLAKE_NODE_MASK) as u64) << 12;
    let mut prev = state.load(Ordering::Relaxed);
    loop {
        let last_ms = prev >> 12;
        let last_seq = prev & SNOWFLAKE_SEQ_MASK;
        let (next_ms, next_seq) = if now_rel_ms > last_ms {
            (now_rel_ms, 0u64)
        } else if last_seq < SNOWFLAKE_SEQ_MASK {
            (last_ms, last_seq + 1)
        } else {
            ((last_ms + 1) & SNOWFLAKE_MS_MASK, 0u64)
        };
        let next = (next_ms << 12) | next_seq;
        match state.compare_exchange_weak(prev, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return ((next_ms << 22) | node_bits | next_seq) as i64,
            Err(cur) => prev = cur,
        }
    }
}

struct EntropyPool {
    buf: [u8; ENTROPY_POOL_BYTES],
    pos: usize,
}

impl EntropyPool {
    const fn new() -> Self {
        Self {
            buf: [0u8; ENTROPY_POOL_BYTES],
            pos: ENTROPY_POOL_BYTES,
        }
    }

    #[inline]
    fn fill(&mut self, dst: &mut [u8]) {
        let len = dst.len();
        if self.pos + len > ENTROPY_POOL_BYTES {
            self.refill();
        }
        dst.copy_from_slice(&self.buf[self.pos..self.pos + len]);
        self.pos += len;
    }

    #[cold]
    fn refill(&mut self) {
        let mut offset = 0usize;
        while offset < self.buf.len() {
            // SAFETY: `self.buf[offset..]` is valid writable memory of length `self.buf.len() - offset`.
            let n = unsafe {
                libc::getrandom(
                    self.buf[offset..].as_mut_ptr().cast::<libc::c_void>(),
                    self.buf.len() - offset,
                    0,
                )
            };
            if n > 0 {
                offset += n as usize;
                continue;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            panic!("OS getrandom refill failed for auto-ID entropy pool: {err}");
        }
        self.pos = 0;
    }
}

struct TlsIdState {
    pool: EntropyPool,
    uuid7_last_ms: u64,
    uuid7_seq: u16,
    ulid_last_ms: u64,
    ulid_last_rand: [u8; 10],
    ulid_init: bool,
}

impl TlsIdState {
    const fn new() -> Self {
        Self {
            pool: EntropyPool::new(),
            uuid7_last_ms: 0,
            uuid7_seq: 0,
            ulid_last_ms: 0,
            ulid_last_rand: [0u8; 10],
            ulid_init: false,
        }
    }
}

thread_local! {
    static TLS_ID_STATE: RefCell<TlsIdState> = const { RefCell::new(TlsIdState::new()) };
}

pub struct Uuid7Gen;

impl Uuid7Gen {
    #[inline]
    pub fn next_id() -> [u8; 16] {
        Self::next_at(CoreClock::wall_ms())
    }

    pub fn next_at(now_unix_ms: u64) -> [u8; 16] {
        TLS_ID_STATE.with(|cell| {
            let mut guard = cell.borrow_mut();
            let st = &mut *guard;
            let ts_ms = now_unix_ms & TS_48_MASK;
            let (ms, seq) = if ts_ms > st.uuid7_last_ms {
                st.uuid7_last_ms = ts_ms;
                st.uuid7_seq = 0;
                (ts_ms, 0u16)
            } else if st.uuid7_seq < 0x0FFF {
                st.uuid7_seq += 1;
                (st.uuid7_last_ms, st.uuid7_seq)
            } else {
                st.uuid7_last_ms = (st.uuid7_last_ms + 1) & TS_48_MASK;
                st.uuid7_seq = 0;
                (st.uuid7_last_ms, 0u16)
            };

            let mut out = [0u8; 16];
            let ts_be = ms.to_be_bytes();
            out[0..6].copy_from_slice(&ts_be[2..8]);
            let ver_seq = (0x7000u16 | (seq & 0x0FFF)).to_be_bytes();
            out[6] = ver_seq[0];
            out[7] = ver_seq[1];
            st.pool.fill(&mut out[8..16]);
            out[8] = (out[8] & 0x3F) | 0x80;
            out
        })
    }
}

const UUID_HEX_OFFSETS: [usize; 16] = [0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34];

#[inline]
pub fn format_uuid_36(bytes: &[u8; 16], out: &mut [u8; 36]) {
    out[8] = b'-';
    out[13] = b'-';
    out[18] = b'-';
    out[23] = b'-';
    let mut i = 0usize;
    while i < 16 {
        let p = UUID_HEX_OFFSETS[i];
        let b = bytes[i];
        out[p] = HEX_LOWER[(b >> 4) as usize];
        out[p + 1] = HEX_LOWER[(b & 0x0F) as usize];
        i += 1;
    }
}

#[inline]
pub fn format_uuid_36_asm(bytes: &[u8; 16], out: &mut [u8; 36]) {
    format_uuid_36(bytes, out);
}

pub fn format_uuid_string(bytes: &[u8; 16]) -> String {
    let mut buf = [0u8; 36];
    format_uuid_36(bytes, &mut buf);
    // SAFETY: `HEX_LOWER` and `b'-'` are strictly valid UTF-8 ASCII bytes.
    unsafe { String::from_utf8_unchecked(buf.to_vec()) }
}

pub fn parse_uuid_str(s: &str) -> Option<[u8; 16]> {
    let raw = s.as_bytes();
    let mut out = [0u8; 16];
    match raw.len() {
        36 => {
            if raw[8] != b'-' || raw[13] != b'-' || raw[18] != b'-' || raw[23] != b'-' {
                return None;
            }
            for (dst, &pos) in out.iter_mut().zip(UUID_HEX_OFFSETS.iter()) {
                let hi = HEX_DEC[raw[pos] as usize];
                let lo = HEX_DEC[raw[pos + 1] as usize];
                if (hi | lo) == 0xFF {
                    return None;
                }
                *dst = (hi << 4) | lo;
            }
            Some(out)
        }
        32 => {
            for (i, dst) in out.iter_mut().enumerate() {
                let hi = HEX_DEC[raw[i * 2] as usize];
                let lo = HEX_DEC[raw[i * 2 + 1] as usize];
                if (hi | lo) == 0xFF {
                    return None;
                }
                *dst = (hi << 4) | lo;
            }
            Some(out)
        }
        _ => None,
    }
}

pub struct Uuid4Gen;

impl Uuid4Gen {
    #[inline]
    pub fn next_id() -> [u8; 16] {
        TLS_ID_STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            let mut out = [0u8; 16];
            st.pool.fill(&mut out);
            out[6] = (out[6] & 0x0F) | 0x40;
            out[8] = (out[8] & 0x3F) | 0x80;
            out
        })
    }
}

pub struct UlidGen;

impl UlidGen {
    #[inline]
    pub fn next_id() -> [u8; 16] {
        Self::next_at(CoreClock::wall_ms())
    }

    pub fn next_at(now_unix_ms: u64) -> [u8; 16] {
        TLS_ID_STATE.with(|cell| {
            let mut guard = cell.borrow_mut();
            let st = &mut *guard;
            let ts_ms = now_unix_ms & TS_48_MASK;
            if !st.ulid_init || ts_ms > st.ulid_last_ms {
                st.ulid_last_ms = ts_ms;
                st.pool.fill(&mut st.ulid_last_rand);
                st.ulid_init = true;
            } else {
                let mut carry = true;
                for b in st.ulid_last_rand.iter_mut().rev() {
                    let (next, overflow) = b.overflowing_add(1);
                    *b = next;
                    if !overflow {
                        carry = false;
                        break;
                    }
                }
                if carry {
                    st.ulid_last_ms = (st.ulid_last_ms + 1) & TS_48_MASK;
                }
            }

            let mut out = [0u8; 16];
            let ts_be = st.ulid_last_ms.to_be_bytes();
            out[0..6].copy_from_slice(&ts_be[2..8]);
            out[6..16].copy_from_slice(&st.ulid_last_rand);
            out
        })
    }
}

#[inline(never)]
pub fn encode_ulid_26_asm(bytes: &[u8; 16], out: &mut [u8; 26]) {
    let v = u128::from_be_bytes(*bytes);
    let mut i = 0usize;
    while i < 26 {
        let shift = 125 - i * 5;
        out[i] = CROCKFORD_ENC[((v >> shift) as usize) & 0x1F];
        i += 1;
    }
}

#[inline(never)]
pub fn decode_ulid_26_asm(src: &[u8; 26]) -> Option<[u8; 16]> {
    let c0 = CROCKFORD_DEC[src[0] as usize];
    if c0 > 7 {
        return None;
    }
    let mut acc = c0 as u128;
    let mut err = 0u8;
    let mut i = 1usize;
    while i < 26 {
        let d = CROCKFORD_DEC[src[i] as usize];
        err |= d;
        acc = (acc << 5) | ((d & 0x1F) as u128);
        i += 1;
    }
    if (err & 0x80) != 0 {
        return None;
    }
    Some(acc.to_be_bytes())
}

pub fn format_ulid_string(bytes: &[u8; 16]) -> String {
    let mut buf = [0u8; 26];
    encode_ulid_26_asm(bytes, &mut buf);
    // SAFETY: `CROCKFORD_ENC` contains strictly valid UTF-8 ASCII bytes.
    unsafe { String::from_utf8_unchecked(buf.to_vec()) }
}

pub fn parse_ulid_str(s: &str) -> Option<[u8; 16]> {
    let arr: &[u8; 26] = s.as_bytes().try_into().ok()?;
    decode_ulid_26_asm(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reset_tls() {
        TLS_ID_STATE.with(|cell| {
            let mut st = cell.borrow_mut();
            st.uuid7_last_ms = 0;
            st.uuid7_seq = 0;
            st.ulid_last_ms = 0;
            st.ulid_last_rand = [0u8; 10];
            st.ulid_init = false;
        });
    }

    #[test]
    fn snowflake_monotonic_and_rollback() {
        let sf = SnowflakeGen::new(42);
        let base_ms = ZENON_EPOCH_MS + 10_000;
        let mut prev = sf.next_id_at(base_ms);
        assert_eq!(((prev as u64) >> 12) & 0x03FF, 42);

        for _ in 0..10_000 {
            let cur = sf.next_id_at(base_ms);
            assert!(cur > prev);
            assert_eq!(((cur as u64) >> 12) & 0x03FF, 42);
            prev = cur;
        }

        let rollback_id = sf.next_id_at(base_ms - 5_000);
        assert!(rollback_id > prev);
        let live = sf.next_id();
        assert!(live > 0);
    }

    #[test]
    fn uuid7_order_and_codec() {
        reset_tls();
        let ms = 1_740_000_000_000u64;
        let mut prev = Uuid7Gen::next_at(ms);
        assert_eq!(prev[6] >> 4, 7);
        assert_eq!(prev[8] >> 6, 0b10);

        for _ in 0..5_000 {
            let cur = Uuid7Gen::next_at(ms);
            assert_eq!(cur[6] >> 4, 7);
            assert_eq!(cur[8] >> 6, 0b10);
            assert!(cur > prev);
            prev = cur;
        }

        let s = format_uuid_string(&prev);
        assert_eq!(s.len(), 36);
        assert_eq!(parse_uuid_str(&s), Some(prev));
        let compact: String = s.chars().filter(|&c| c != '-').collect();
        assert_eq!(parse_uuid_str(&compact), Some(prev));
        assert_eq!(parse_uuid_str(&s.to_ascii_uppercase()), Some(prev));
        assert_eq!(parse_uuid_str("not-a-uuid"), None);
    }

    #[test]
    fn uuid4_bits_and_unique() {
        let a = Uuid4Gen::next_id();
        let b = Uuid4Gen::next_id();
        assert_eq!(a[6] >> 4, 4);
        assert_eq!(a[8] >> 6, 0b10);
        assert_eq!(b[6] >> 4, 4);
        assert_eq!(b[8] >> 6, 0b10);
        assert_ne!(a, b);
    }

    #[test]
    fn ulid_monotonic_and_crockford() {
        reset_tls();
        let ms = 1_740_000_000_000u64;
        let mut prev = UlidGen::next_at(ms);
        let mut prev_s = format_ulid_string(&prev);
        assert_eq!(prev_s.len(), 26);

        for _ in 0..5_000 {
            let cur = UlidGen::next_at(ms);
            let cur_s = format_ulid_string(&cur);
            assert!(cur > prev);
            assert!(cur_s > prev_s);
            assert_eq!(parse_ulid_str(&cur_s), Some(cur));
            prev = cur;
            prev_s = cur_s;
        }

        let norm = parse_ulid_str("01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap();
        let aliased = parse_ulid_str("oiarz3ndektsv4rrffq69g5fav").unwrap();
        let aliased_l = parse_ulid_str("OlARZ3NDEKTSV4RRFFQ69G5FAV").unwrap();
        assert_eq!(norm, aliased);
        assert_eq!(norm, aliased_l);
        assert_eq!(parse_ulid_str("80000000000000000000000000"), None);
        assert_eq!(parse_ulid_str("01ARZ3NDEKTSV4RRFFQ69G5FAU"), None);
        assert_eq!(parse_ulid_str("short"), None);
    }
}
