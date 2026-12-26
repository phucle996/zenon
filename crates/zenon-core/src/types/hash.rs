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

#[inline(never)]
pub fn wyhash_u64_asm(v: u64) -> u64 {
    wyhash_u64(v)
}

#[inline(never)]
pub fn wyhash_bytes_asm(data: &[u8]) -> u64 {
    wyhash_bytes(data)
}

#[inline(never)]
pub fn fast_range_u16_asm(hash: u64, count: u16) -> u16 {
    fast_range_u16(hash, count)
}

#[inline(never)]
pub fn shard_to_lane_asm(lut: &ShardLaneLut, shard_idx: u16) -> usize {
    lut.lane_for_shard(shard_idx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wyhash_and_fastrange() {
        assert_ne!(wyhash_bytes(b""), wyhash_bytes(b"\0"));
        assert_ne!(wyhash_bytes(b"abc"), wyhash_bytes(b"abd"));
        assert_ne!(wyhash_u64(1), wyhash_u64(2));

        let mut flips = 0u32;
        for i in 0u64..256 {
            let h0 = wyhash_u64(i);
            let h1 = wyhash_u64(i ^ 1);
            flips += (h0 ^ h1).count_ones();
        }
        let avg = flips as f64 / 256.0;
        assert!((24.0..=40.0).contains(&avg), "avg={avg}");

        for shards in [1u16, 2, 3, 5, 6, 8, 12, 17, 64] {
            let mut hits = vec![0usize; shards as usize];
            for k in 0u64..8192 {
                let s = shard_for_u64(k, shards);
                assert!(s < shards);
                hits[s as usize] += 1;
            }
            assert!(hits.iter().all(|&c| c > 0));
            assert!(fast_range_u16(u64::MAX, shards) < shards);
        }
        assert_eq!(fast_range_u16(u64::MAX, 0), 0);

        let tid = encode_shard_tablet_id(NamespaceId(42), 7);
        assert_eq!(decode_shard_tablet_id(tid), Some((NamespaceId(42), 7)));
        assert_eq!(decode_shard_tablet_id(TabletId(0)), None);
        assert_eq!(decode_shard_tablet_id(TabletId(1)), None);

        let lut = ShardLaneLut::new(3);
        assert_eq!(lut.lane_count(), 3);
        assert_eq!(lut.lane_for_shard(0), 0);
        assert_eq!(lut.lane_for_shard(1), 1);
        assert_eq!(lut.lane_for_shard(2), 2);
        assert_eq!(lut.lane_for_shard(3), 0);
        assert_eq!(lut.lane_for_shard(63), 0);
    }

    #[test]
    fn wyhash_portable_vectors() {
        assert_eq!(wyhash_u64(0), 0x08b8_fb7d_e670_cbbd);
        assert_eq!(wyhash_u64(1), 0x12fc_db09_2bf6_5f22);
        assert_eq!(wyhash_u64(42), 0x0c30_c3d3_782a_262f);
        assert_eq!(wyhash_u64(u64::MAX), 0x15ac_499b_b3d6_2828);

        let vectors: &[(&[u8], u64)] = &[
            (b"", 0x5c66_d192_06ea_712a),
            (b"a", 0x6705_0a23_dcaf_10dd),
            (b"abc", 0x8ca9_3964_27fd_83ef),
            (b"abcd", 0xb32b_8d8a_2867_6a0f),
            (b"12345678", 0x4fad_1060_5cd3_e944),
            (b"0123456789abcdef", 0x261e_a5f6_ae97_e9a2),
            (b"zenon_shard_key_16", 0xacb5_ded6_e6b6_8d55),
            (
                b"0123456789abcdef0123456789abcdef_long_key",
                0x7d81_f92d_2175_bfdc,
            ),
        ];
        for &(s, expected) in vectors {
            assert_eq!(wyhash_bytes(s), expected);
            assert_eq!(wyhash_bytes_asm(s), expected);
        }
        assert_eq!(wyhash_u64(0), wyhash_u64_asm(0));
        assert_eq!(wyhash_u64(42), wyhash_u64_asm(42));
        assert_eq!(wyhash_u64(u64::MAX), wyhash_u64_asm(u64::MAX));
    }
}
