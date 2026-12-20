pub mod arena;
pub mod clock;
pub mod crc32c;
pub mod error;
pub mod hugepage;
pub mod ids;
pub mod lanes;
pub mod linux_io;
pub mod nt_copy;
pub mod probe;
pub mod schema;
pub mod spsc;
pub mod stats;
pub mod storage_env;

pub use arena::{AlignedBuf, ScratchArena};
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
pub use nt_copy::{nt_sfence, stream_bytes_nt_aligned, stream_sector_nt, stream_sector_regular};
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
