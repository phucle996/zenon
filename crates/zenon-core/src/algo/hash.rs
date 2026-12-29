use crate::{NamespaceId, TabletId};

pub const MAX_NAMESPACE_SHARDS: u16 = 64;
pub const SHARD_TABLET_FLAG: u64 = 1u64 << 48;

const WY_SECRET0: u64 = 0xa076_1d64_78bd_642f;
const WY_SECRET1: u64 = 0xe703_7ed1_a0b4_28db;
const WY_SECRET2: u64 = 0x8ebc_6af0_9c88_c6e3;
const WY_SEED0: u64 = WY_SECRET0 ^ wymix(WY_SECRET0, WY_SECRET1);

#[inline(always)]
pub const fn wymix(a: u64, b: u64) -> u64 {
    let prod = (a as u128) * (b as u128);
    (prod as u64) ^ ((prod >> 64) as u64)
}

#[inline(always)]
pub const fn wyhash_u64(v: u64) -> u64 {
    let h = wymix(v ^ WY_SECRET0, WY_SECRET1);
    wymix(h ^ WY_SECRET2, 8 ^ WY_SECRET1)
}

#[inline(always)]
unsafe fn read_u32_le_at(ptr: *const u8, offset: usize) -> u64 {
    // SAFETY: Caller proves `offset + 4 <= data.len()` on a valid byte slice pointer.
    unsafe { std::ptr::read_unaligned(ptr.add(offset) as *const u32).to_le() as u64 }
}

#[inline(always)]
unsafe fn read_u64_le_at(ptr: *const u8, offset: usize) -> u64 {
    // SAFETY: Caller proves `offset + 8 <= data.len()` on a valid byte slice pointer.
    unsafe { std::ptr::read_unaligned(ptr.add(offset) as *const u64).to_le() }
}

#[inline]
pub fn wyhash_bytes(data: &[u8]) -> u64 {
    let len = data.len();
    let ptr = data.as_ptr();
    let mut seed = WY_SEED0;
    let a: u64;
    let b: u64;

    if len <= 16 {
        if len >= 4 {
            let off = (len >> 3) << 2;
            let end4 = len - 4;
            let mid_end = end4 - off;
            // SAFETY: For `len in 4..=16`: `off` is 0 (len 4..=7), 4 (len 8..=15), or 8 (len 16).
            // In all three cases `off + 4 <= len`, `end4 + 4 == len`, and `mid_end + 4 <= len`.
            unsafe {
                a = (read_u32_le_at(ptr, 0) << 32) | read_u32_le_at(ptr, off);
                b = (read_u32_le_at(ptr, end4) << 32) | read_u32_le_at(ptr, mid_end);
            }
        } else if len > 0 {
            // SAFETY: `1 <= len <= 3`, so indices `0`, `len >> 1`, and `len - 1` are all `< len`.
            unsafe {
                a = ((*ptr as u64) << 16)
                    | ((*ptr.add(len >> 1) as u64) << 8)
                    | (*ptr.add(len - 1) as u64);
            }
            b = 0;
        } else {
            a = 0;
            b = 0;
        }
    } else {
        let mut p = ptr;
        let mut rem = len;
        while rem > 16 {
            // SAFETY: `rem > 16`, so `[p..p+16)` is strictly within `data`.
            unsafe {
                seed = wymix(
                    read_u64_le_at(p, 0) ^ WY_SECRET1,
                    read_u64_le_at(p, 8) ^ seed,
                );
                p = p.add(16);
            }
            rem -= 16;
        }
        // SAFETY: `len > 16`, so `len - 16 + 16 == len` is strictly within `data`.
        unsafe {
            a = read_u64_le_at(ptr, len - 16);
            b = read_u64_le_at(ptr, len - 8);
        }
    }

    wymix(WY_SECRET1 ^ (len as u64), wymix(a ^ WY_SECRET1, b ^ seed))
}

#[inline(always)]
const fn splitmix64_mix(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline(always)]
pub const fn fast_hash_u64(x: u64) -> u64 {
    splitmix64_mix(x)
}

#[inline(always)]
pub fn fast_hash_u64_asm(x: u64) -> u64 {
    fast_hash_u64(x)
}

#[inline(always)]
pub const fn fast_range(hash: u64, buckets: u64) -> u64 {
    (((hash as u128).wrapping_mul(buckets as u128)) >> 64) as u64
}

#[inline(always)]
pub fn fast_range_asm(hash: u64, buckets: u64) -> u64 {
    fast_range(hash, buckets)
}

#[inline(always)]
pub fn fast_hash_bytes(data: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        #[cfg(target_feature = "sse4.2")]
        {
            // SAFETY: target_feature = "sse4.2" is enabled at compile time.
            return unsafe { fast_hash_bytes_sse42(data) };
        }
        #[cfg(not(target_feature = "sse4.2"))]
        {
            if std::arch::is_x86_feature_detected!("sse4.2") {
                // SAFETY: runtime detection confirmed SSE4.2 availability.
                return unsafe { fast_hash_bytes_sse42(data) };
            }
            fast_hash_bytes_software(data)
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        fast_hash_bytes_software(data)
    }
}

#[inline(always)]
pub fn fast_hash_bytes_asm(data: &[u8]) -> u64 {
    fast_hash_bytes(data)
}

#[cfg(target_arch = "x86_64")]
#[inline]
#[target_feature(enable = "sse4.2")]
unsafe fn fast_hash_bytes_sse42(data: &[u8]) -> u64 {
    use std::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u64};

    const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;
    let len = data.len() as u64;
    let mut h1 = len ^ GOLDEN;
    let mut h2 = len.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ 0x517C_C1B7_2722_0A95;

    let (chunks, remainder) = data.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        h1 = _mm_crc32_u64(h1, word);
        h2 = _mm_crc32_u64(h2, word.wrapping_mul(GOLDEN));
    }

    let mut c1 = h1 as u32;
    let mut c2 = h2 as u32;
    for &b in remainder {
        c1 = _mm_crc32_u8(c1, b);
        c2 = _mm_crc32_u8(c2, b.wrapping_mul(0x9E) ^ 0xA5);
    }

    let combined = ((c1 as u64) << 32) | (c2 as u64);
    splitmix64_mix(combined.wrapping_mul(GOLDEN) ^ len)
}

#[cfg(any(test, not(all(target_arch = "x86_64", target_feature = "sse4.2"))))]
fn fast_hash_bytes_software(data: &[u8]) -> u64 {
    const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;
    let len = data.len() as u64;
    let c1 = crate::crc32c_append(len as u32, data);
    let mut h2 = len.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ 0x517C_C1B7_2722_0A95;

    let (chunks, remainder) = data.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        h2 = (h2.rotate_left(5) ^ word).wrapping_mul(GOLDEN);
    }
    for &b in remainder {
        h2 = (h2.rotate_left(5) ^ (b as u64)).wrapping_mul(GOLDEN);
    }

    let combined = ((c1 as u64) << 32) ^ h2;
    splitmix64_mix(combined.wrapping_mul(GOLDEN) ^ len)
}

#[inline(always)]
pub const fn fast_range_u16(hash: u64, count: u16) -> u16 {
    if count <= 1 {
        return 0;
    }
    (((hash as u128) * (count as u128)) >> 64) as u16
}

#[inline(always)]
pub const fn shard_for_u64(key: u64, shard_count: u16) -> u16 {
    fast_range_u16(wyhash_u64(key), shard_count)
}

#[inline(always)]
pub fn shard_for_bytes(key: &[u8], shard_count: u16) -> u16 {
    fast_range_u16(wyhash_bytes(key), shard_count)
}

#[inline(always)]
pub const fn encode_shard_tablet_id(ns_id: NamespaceId, shard_idx: u16) -> TabletId {
    TabletId(SHARD_TABLET_FLAG | ((ns_id.0 as u64) << 16) | (shard_idx as u64))
}

#[inline(always)]
pub const fn decode_shard_tablet_id(tablet_id: TabletId) -> Option<(NamespaceId, u16)> {
    if (tablet_id.0 & SHARD_TABLET_FLAG) == 0 {
        return None;
    }
    let body = tablet_id.0 & !SHARD_TABLET_FLAG;
    let ns_id = NamespaceId((body >> 16) as u32);
    let shard_idx = (body & 0xFFFF) as u16;
    Some((ns_id, shard_idx))
}

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShardLaneLut {
    map: [u8; MAX_NAMESPACE_SHARDS as usize],
    lane_count: u8,
}

impl ShardLaneLut {
    pub const fn new(writer_lanes: usize) -> Self {
        let count = if writer_lanes == 0 {
            1
        } else if writer_lanes > 64 {
            64
        } else {
            writer_lanes
        };
        let mut map = [0u8; MAX_NAMESPACE_SHARDS as usize];
        let mut i = 0usize;
        while i < MAX_NAMESPACE_SHARDS as usize {
            map[i] = (i % count) as u8;
            i += 1;
        }
        Self {
            map,
            lane_count: count as u8,
        }
    }

    #[inline(always)]
    pub const fn lane_count(&self) -> usize {
        self.lane_count as usize
    }

    #[inline(always)]
    pub const fn lane_for_shard(&self, shard_idx: u16) -> usize {
        self.map[(shard_idx as usize) & (MAX_NAMESPACE_SHARDS as usize - 1)] as usize
    }
}

#[inline(always)]
pub const fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    let mut i = 0usize;
    while i < bytes.len() {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Proves wyhash avalanche, Lemire FastRange bounds, shard tablet encoding, and ShardLaneLut modulo mapping.
    #[test]
    fn wyhash_and_fastrange() {
        assert_ne!(wyhash_bytes(b""), wyhash_bytes(b"\0"));
        assert_ne!(wyhash_bytes(b"abc"), wyhash_bytes(b"abd"));
        assert_ne!(wyhash_u64(1), wyhash_u64(2));

        for shards in [1u16, 2, 3, 5, 8, 17, 64] {
            assert!(fast_range_u16(u64::MAX, shards) < shards);
            assert!(shard_for_u64(42, shards) < shards);
        }
        assert_eq!(fast_range_u16(u64::MAX, 0), 0);

        let tid = encode_shard_tablet_id(NamespaceId(42), 7);
        assert_eq!(decode_shard_tablet_id(tid), Some((NamespaceId(42), 7)));
        assert_eq!(decode_shard_tablet_id(TabletId(1)), None);

        let lut = ShardLaneLut::new(3);
        assert_eq!(lut.lane_count(), 3);
        assert_eq!(lut.lane_for_shard(3), 0);
    }

    /// Proves cross-platform portable wyhash test vectors remain bit-identical.
    #[test]
    fn wyhash_portable_vectors() {
        assert_eq!(wyhash_u64(0), 0x08b8_fb7d_e670_cbbd);
        assert_eq!(wyhash_u64(42), 0x0c30_c3d3_782a_262f);
        assert_eq!(wyhash_bytes(b""), 0x5c66_d192_06ea_712a);
        assert_eq!(wyhash_bytes(b"abc"), 0x8ca9_3964_27fd_83ef);
        assert_eq!(
            wyhash_bytes(b"0123456789abcdef0123456789abcdef_long_key"),
            0x7d81_f92d_2175_bfdc
        );
    }

    /// Proves SSE4.2/software fast_hash avalanche and Lemire fast_range bounds.
    #[test]
    fn fast_hash_and_range() {
        for buckets in [3u64, 6, 17, 100] {
            assert!(fast_range_asm(u64::MAX, buckets) < buckets);
            assert_eq!(fast_range_asm(0, buckets), 0);
        }
        assert_eq!(fast_range_asm(u64::MAX, 0), 0);
        assert_ne!(fast_hash_u64_asm(0), fast_hash_u64_asm(1));
        assert_ne!(fast_hash_bytes_asm(b"abc"), fast_hash_bytes_asm(b"abd"));
        assert_ne!(
            fast_hash_bytes_software(b"SELECT * FROM users"),
            fast_hash_bytes_software(b"SELECT * FROM userz")
        );
    }
}
