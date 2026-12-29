pub mod crc32c;
pub mod hash;
pub mod partition;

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
