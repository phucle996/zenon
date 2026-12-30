pub mod algo;
pub mod datum;
pub mod error;
pub mod ids;
pub mod lock;
pub mod mem;
pub mod record;
pub mod sys;
pub mod task;

pub use algo::{
    BatchPartitionPlan, BatchSlice, MAX_BATCH_WORKERS, MAX_NAMESPACE_SHARDS, SHARD_TABLET_FLAG,
    ShardLaneLut, compute_batch_slice, compute_batch_slice_asm, crc32c, crc32c_append,
    decode_shard_tablet_id, encode_shard_tablet_id, fast_hash_bytes, fast_hash_bytes_asm,
    fast_hash_u64, fast_hash_u64_asm, fast_range, fast_range_asm, fast_range_u16, fnv1a_64,
    hex_nibble, parse_hex_32, route_core_by_bytes, route_core_by_bytes_asm, route_core_by_key,
    route_core_by_key_asm, shard_for_bytes, shard_for_u64, wyhash_bytes, wyhash_u64, wymix,
};
pub use datum::{
    AutoIdKind, MAX_DEC64_SCALE, MAX_DEC128_SCALE, POW10_I64, POW10_U128, SnowflakeGen, UlidGen,
    Uuid4Gen, Uuid7Gen, Value, ZENON_EPOCH_MS, dec_cmp, dec64_add, dec64_div, dec64_mul,
    dec64_sub, dec128_add, dec128_div, dec128_mul, dec128_sub, dec128_to_i128, decode_ulid_26_asm,
    div_rem_u256_by_u128, encode_ulid_26_asm, format_decimal64, format_decimal128,
    format_ulid_string, format_uuid_36, format_uuid_36_asm, format_uuid_string, global_node_id,
    i128_to_dec128, mul_u128_wide, next_global_snowflake, next_snowflake_asm, parse_decimal_parts,
    parse_decimal64, parse_decimal128, parse_ulid_str, parse_uuid_str, rescale_i64, rescale_i128,
    set_global_node_id, validate_dec64_scale, validate_dec128_scale,
};
pub use error::{Result, ZenonError};
pub use ids::*;
pub use lock::{
    FenceToken, LockOwner, MAX_PRODUCER_ID_LEN, ProducerId, ROW_FLAG_HAS_WAITERS, ROW_FLAG_LIVE,
    ROW_FLAG_LOCK_EX, ROW_FLAG_LOCK_MASK, ROW_FLAG_LOCK_SH, RowLockClause, RowLockMode,
    RowLockPolicy, RowMetaFlags,
};
pub use mem::{AlignedBuf, CachePadded, SpscRing};
pub use record::{
    CheckAtom, CheckConstraintDef, CheckOp, ColDef, ColType, IndexDef, IndexKind, IndexPredAtom,
    IndexPredOp, IndexRangeBound, PartitionSpec, TableSchema, TupleLayout, col_type_key_tag,
    decode_split_key_cols_into, decode_tuple, decode_tuple_mask_into, decode_tuple_projected,
    derive_part_bytes_from_row, derive_part_key_from_pk, encode_index_key_into,
    encode_index_range_bounds, encode_key_into, encode_like_prefix_bounds,
    encode_row_cols_key_into, encode_single_key_into, encode_tuple_into, eval_check_constraint,
    eval_index_predicate, extract_index_key_bytes, hash_partition_bucket, next_prefix_bytes,
    pack_be_u64_prefix,
};
pub use sys::probe;
pub use sys::{
    BlockFileId, BlockIo, BootstrapHardwareProfile, Clock, CoreClock, CorePlan, CpuArch, CpuIsa,
    CpuIsaLevel, KernelCapabilities, KernelGeneration, KernelVersion, NAMESPACES_DIR_NAME,
    NetHardwareInfo, NicQueueInfo, RdmaDeviceInfo, Rng, SelectedBlockIoPath, SelectedSockIoPath,
    SelectedTransport, StorageEnv, bootstrap_probe, cached_cpu_isa, configure_frontline_thread,
    configure_logistics_thread, fdatasync_fd, file_len_fd, fsync_dir, namespace_dir,
    namespace_fanout_bucket_asm, open_and_prealloc_fd, pin_thread_to_core, pread_all_fd,
    probe_cpu, probe_isa, probe_kernel, probe_kernel_capabilities, probe_net, pwrite_all_fd,
};
pub use task::{
    CronSpec, SubTaskDesc, SubTaskKind, TARGET_CORE_ANY, TASK_FLAG_HIGH_PRIORITY,
    TASK_FLAG_NEEDS_IO_LANE, TASK_FLAG_READ_ONLY, TASK_FLAG_REUSED_SKIP, civil_from_days,
};
