pub mod arena;
pub mod auto_id;
pub mod clock;
pub mod crc32c;
pub mod error;
pub mod hugepage;
pub mod ids;
pub mod lanes;
pub mod linux_io;
pub mod probe;
pub mod schema;
pub mod spsc;
pub mod stats;
pub mod storage_env;
pub mod vocab;

pub use arena::{AlignedBuf, ScratchArena};
pub use auto_id::{
    AutoIdKind, SnowflakeGen, UlidGen, Uuid4Gen, Uuid7Gen, ZENON_EPOCH_MS, decode_ulid_26_asm,
    encode_ulid_26_asm, format_ulid_string, format_uuid_36_asm, format_uuid_string, global_node_id,
    next_global_snowflake, next_snowflake_asm, parse_ulid_str, parse_uuid_str, set_global_node_id,
};
pub use clock::{CoreClock, core_clock_coarse_ns_asm, core_clock_rdtscp_asm};
pub use crc32c::{crc32c, crc32c_append};
pub use error::{Result, ZenonError};
pub use hugepage::HugeSlab;
pub use ids::*;
pub use lanes::{
    DEFAULT_LOGISTICS_RING_CAP, FrontlineLaneHandle, LaneBinding, LogisticsLaneInbox,
    LogisticsTask, build_lane_bindings, configure_frontline_thread, configure_logistics_thread,
    create_lane_pair,
};
pub use linux_io::{
    LinuxCoreRing, LinuxKernelEnv, configure_shadow_thread, pin_thread_to_core,
    probe_kernel_capabilities,
};
pub use probe::{
    BootstrapHardwareProfile, CorePlan, CpuIsa, KernelCapabilities, KernelGeneration,
    KernelVersion, NetHardwareInfo, NicQueueInfo, RdmaDeviceInfo, SelectedTransport,
    bootstrap_probe, probe_cpu, probe_isa, probe_kernel, probe_net,
};
pub use schema::{
    ColDef, ColType, IndexDef, IndexKind, TableSchema, TupleLayout, Value, decode_tuple,
    encode_key_into, encode_tuple_into, hash_partition_bucket,
};
pub use spsc::{CachePadded, SpscRing};
pub use stats::{BloomFilter64, PreAggregates, ZoneMap};
pub use storage_env::{BlockFileId, BlockIo, Clock, Rng, StorageEnv};
pub use vocab::{
    KEYWORD_BUCKET_LUT, KEYWORD_CLASS_LUT, KEYWORD_COUNT, KEYWORD_ENTRIES, KEYWORD_STR_LUT,
    KW_CLASS_ADMIN, KW_CLASS_AGG, KW_CLASS_AUTO_ID, KW_CLASS_CLAUSE, KW_CLASS_DDL, KW_CLASS_DML,
    KW_CLASS_TX, KW_CLASS_TYPE, KeywordId, VOCAB_LUT_LEN, fast_hash_bytes_asm, fast_hash_u64_asm,
    fast_range_asm, keyword_class, keyword_str, lookup_keyword_lut_asm,
};
