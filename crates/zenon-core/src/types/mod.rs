pub mod auto_id;
pub mod box_types;
pub mod decimal;
pub mod error;
pub mod hash;
pub mod ids;
pub mod key_codec;
pub mod lock;
pub mod schema;
pub mod task;
pub mod tuple_codec;
pub mod value;
pub mod vocab;

pub use auto_id::{
    AutoIdKind, SnowflakeGen, UlidGen, Uuid4Gen, Uuid7Gen, ZENON_EPOCH_MS, decode_ulid_26_asm,
    encode_ulid_26_asm, format_ulid_string, format_uuid_36, format_uuid_36_asm, format_uuid_string,
    global_node_id, next_global_snowflake, next_snowflake_asm, parse_ulid_str, parse_uuid_str,
    set_global_node_id,
};
pub use box_types::{
    BOX_WAL_TABLET_TAG, BoxMode, BoxOpKind, BoxRuleAction, BoxRuleDef, BoxRuleTrigger, BoxSchema,
    DEFAULT_BOX_LEASE_MS, DEFAULT_BOX_MAX_BYTES, wal_box_tablet_id,
};
pub use decimal::{
    MAX_DEC64_SCALE, MAX_DEC128_SCALE, POW10_I64, POW10_U128, dec_cmp, dec64_add, dec64_div,
    dec64_mul, dec64_sub, dec128_add, dec128_div, dec128_mul, dec128_sub, dec128_to_i128,
    div_rem_u256_by_u128, format_decimal64, format_decimal128, i128_to_dec128, mul_u128_wide,
    parse_decimal_parts, parse_decimal64, parse_decimal128, rescale_i64, rescale_i128,
    validate_dec64_scale, validate_dec128_scale,
};
pub use error::{Result, ZenonError};
pub use hash::{
    MAX_NAMESPACE_SHARDS, SHARD_TABLET_FLAG, ShardLaneLut, decode_shard_tablet_id,
    encode_shard_tablet_id, fast_range_u16, fnv1a_64, shard_for_bytes, shard_for_u64,
    wyhash_bytes, wyhash_u64, wymix,
};
pub use ids::*;
pub use key_codec::{
    IndexRangeBound, col_type_key_tag, decode_split_key_cols_into, derive_part_bytes_from_row,
    derive_part_key_from_pk, encode_index_key_into, encode_index_range_bounds, encode_key_into,
    encode_like_prefix_bounds, encode_row_cols_key_into, encode_single_key_into,
    extract_index_key_bytes, hash_partition_bucket, next_prefix_bytes, pack_be_u64_prefix,
};
pub use lock::{
    FenceToken, LockOwner, MAX_PRODUCER_ID_LEN, ProducerId, ROW_FLAG_HAS_WAITERS, ROW_FLAG_LIVE,
    ROW_FLAG_LOCK_EX, ROW_FLAG_LOCK_MASK, ROW_FLAG_LOCK_SH, RowLockClause, RowLockMode,
    RowLockPolicy, RowMetaFlags,
};
pub use schema::{
    CheckAtom, CheckConstraintDef, CheckOp, ColDef, ColType, IndexDef, IndexKind, IndexPredAtom,
    IndexPredOp, PartitionSpec, TableSchema, TupleLayout, eval_check_constraint,
    eval_index_predicate,
};
pub use task::{
    CronSpec, SubTaskDesc, SubTaskKind, TARGET_CORE_ANY, TASK_FLAG_HIGH_PRIORITY,
    TASK_FLAG_NEEDS_IO_LANE, TASK_FLAG_READ_ONLY, TASK_FLAG_REUSED_SKIP, civil_from_days,
};
pub use tuple_codec::{
    decode_tuple, decode_tuple_mask_into, decode_tuple_projected, encode_tuple_into,
};
pub use value::Value;
pub use vocab::{
    KEYWORD_BUCKET_LUT, KEYWORD_CLASS_LUT, KEYWORD_COUNT, KEYWORD_ENTRIES, KEYWORD_STR_LUT,
    KW_CLASS_ADMIN, KW_CLASS_AGG, KW_CLASS_AUTO_ID, KW_CLASS_CLAUSE, KW_CLASS_DDL, KW_CLASS_DML,
    KW_CLASS_TX, KW_CLASS_TYPE, KeywordId, VOCAB_LUT_LEN, fast_hash_bytes, fast_hash_bytes_asm,
    fast_hash_u64, fast_hash_u64_asm, fast_range, fast_range_asm, keyword_class, keyword_str,
    lookup_keyword_lut_asm,
};
