pub mod crc32c;
pub mod hash;
pub mod partition;

use crate::{Result, ZenonError};

pub use crc32c::{crc32c, crc32c_append};
pub use hash::{
    MAX_NAMESPACE_SHARDS, SHARD_TABLET_FLAG, ShardLaneLut, decode_shard_tablet_id,
    encode_shard_tablet_id, fast_hash_bytes, fast_hash_bytes_asm, fast_hash_u64,
    fast_hash_u64_asm, fast_range, fast_range_asm, fast_range_u16, fnv1a_64, shard_for_bytes,
    shard_for_u64, wyhash_bytes, wyhash_u64, wymix,
};
pub use partition::{
    BatchPartitionPlan, BatchSlice, MAX_BATCH_WORKERS, compute_batch_slice,
    compute_batch_slice_asm, route_core_by_bytes, route_core_by_bytes_asm, route_core_by_key,
    route_core_by_key_asm,
};

#[inline(always)]
pub const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn parse_hex_32(hex: &str) -> Result<[u8; 32]> {
    let trimmed = hex.trim();
    let raw = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if raw.len() != 64 {
        return Err(ZenonError::InvalidArg(
            "AEAD key must be exactly 64 hex characters (32 bytes)".into(),
        ));
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let Some(hi) = hex_nibble(bytes[i * 2]) else {
            return Err(ZenonError::InvalidArg(
                "invalid hex character in 32-byte key".into(),
            ));
        };
        let Some(lo) = hex_nibble(bytes[i * 2 + 1]) else {
            return Err(ZenonError::InvalidArg(
                "invalid hex character in 32-byte key".into(),
            ));
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}
