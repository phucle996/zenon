pub mod auto_id;
pub mod box_types;
pub mod error;
pub mod hash;
pub mod ids;
pub mod lock;
pub mod schema;
pub mod vocab;

pub use auto_id::{
    AutoIdKind, SnowflakeGen, UlidGen, Uuid4Gen, Uuid7Gen, ZENON_EPOCH_MS, decode_ulid_26_asm,
    encode_ulid_26_asm, format_ulid_string, format_uuid_36_asm, format_uuid_string, global_node_id,
    next_global_snowflake, next_snowflake_asm, parse_ulid_str, parse_uuid_str, set_global_node_id,
};
pub use box_types::{
    BOX_WAL_TABLET_TAG, BoxMode, BoxOpKind, BoxRuleAction, BoxRuleDef, BoxRuleTrigger, BoxSchema,
    DEFAULT_BOX_LEASE_MS, DEFAULT_BOX_MAX_BYTES, wal_box_tablet_id,
};
pub use error::{Result, ZenonError};
pub use hash::{
    MAX_NAMESPACE_SHARDS, SHARD_TABLET_FLAG, ShardLaneLut, decode_shard_tablet_id,
    encode_shard_tablet_id, fast_range_u16, fast_range_u16_asm, fnv1a_64, shard_for_bytes,
    shard_for_u64, shard_to_lane_asm, wyhash_bytes, wyhash_bytes_asm, wyhash_u64, wyhash_u64_asm,
    wymix,
};
pub use ids::*;
pub use lock::{
    FenceToken, LockOwner, MAX_PRODUCER_ID_LEN, ProducerId, ROW_FLAG_HAS_WAITERS, ROW_FLAG_LIVE,
    ROW_FLAG_LOCK_EX, ROW_FLAG_LOCK_MASK, ROW_FLAG_LOCK_SH, RowLockClause, RowLockMode,
    RowLockPolicy, RowMetaFlags,
};
pub use schema::{
    ColDef, ColType, IndexDef, IndexKind, PartitionSpec, TableSchema, TupleLayout, Value,
    decode_tuple, encode_key_into, encode_tuple_into, hash_partition_bucket,
};
pub use vocab::{
    KEYWORD_BUCKET_LUT, KEYWORD_CLASS_LUT, KEYWORD_COUNT, KEYWORD_ENTRIES, KEYWORD_STR_LUT,
    KW_CLASS_ADMIN, KW_CLASS_AGG, KW_CLASS_AUTO_ID, KW_CLASS_CLAUSE, KW_CLASS_DDL, KW_CLASS_DML,
    KW_CLASS_TX, KW_CLASS_TYPE, KeywordId, VOCAB_LUT_LEN, fast_hash_bytes_asm, fast_hash_u64_asm,
    fast_range_asm, keyword_class, keyword_str, lookup_keyword_lut_asm,
};
