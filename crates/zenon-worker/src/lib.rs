mod arena;
mod batch;
mod chunk;
mod coordinator;
mod exec;
mod hlc;
mod parallel;
mod rollup;
mod runtime;
mod scheduler;
mod simd;
mod tx_table;

pub use arena::{
    CHUNK_SLOT_BYTES, DEFAULT_SCRATCH_BYTES, DEFAULT_SLOTS_PER_WORKER, GUARD_PAGE_BYTES,
    IsolatedWorkerArena, ScratchScope,
};
pub use batch::{ColumnVector, NullMask, VectorBatch};
pub use chunk::{
    CHUNK_FLAG_CREDIT_ACK, CHUNK_FLAG_EOS_ABORT, CHUNK_FLAG_EOS_OK, CHUNK_FLAG_MORE,
    CHUNK_FLAG_PRIORITY_OLTP, CHUNK_HEADER_SIZE, CHUNK_MAGIC, CHUNK_MAX_PAYLOAD, ChunkHeader,
    ChunkSlotRef, CreditTracker, DEFAULT_INITIAL_CREDITS, DrrChunkScheduler, MAX_INITIAL_CREDITS,
    decode_chunk_frame, encode_chunk_frame,
};
pub use coordinator::{
    MaintenanceReport, PreEncodedPutRow, ReplicatedRowOp, TxIndexRangeScan, TxManager, TxWriteSet,
};
pub use exec::join::hash_table::{
    EMPTY_SLOT, FlatHashBuildI64, FlatHashProbeBytes, FlatHashProbeI64, FlatJoinBuildArena,
    PROBE_MODE_ANTI, PROBE_MODE_INNER, PROBE_MODE_LEFT, PROBE_MODE_SEMI, hash_join_keys_i64_asm,
    probe_flat_hash_i64_l2_asm,
};
pub use exec::join::{flat_table, hash_table};
pub use exec::{
    BatchCursor, EvaluatedZonePred, ExecLimits, ExecResult, IndexRangeScanReq, InsertOutcome,
    QueryBackend, RowLockStep, TxExecResult, coerce_value, eval_expr, execute_compiled_plan,
    execute_plan,
};
pub use hlc::{
    HLC_LOGICAL_BITS, HLC_LOGICAL_MASK, HLC_PHYSICAL_MASK, HlcClock, hlc_logical, hlc_physical_ms,
    pack_hlc,
};
pub use parallel::{
    PARALLEL_SCAN_MIN_PAGES, PARALLEL_SCAN_MIN_ROWS, PARALLEL_WRITE_MIN_ROWS, batch_worker_count,
    parallel_encode_write_shards, parallel_map_pages, partition_indices_by_key,
};
pub use rollup::{RollupDef, RollupStore};
pub use runtime::{
    WorkerJob, WorkerPool, WorkerPoolConfig, WorkerReq, WorkerStats, WorkerTask,
};
pub use scheduler::{
    DEFAULT_ANTI_STARVE_HIGH_STREAK, DEFAULT_FUEL_QUANTUM, FuelScheduler, FuelStepOutcome,
    FuelTaskSlot, SLOT_NONE, SLOT_STATE_DONE, SLOT_STATE_FREE, SLOT_STATE_READY,
    SLOT_STATE_RUNNING, SLOT_STATE_YIELDED,
};
pub use simd::{
    simd_filter_between_i64, simd_filter_eq_i64, simd_filter_ge_i64, simd_filter_gt_i64,
    simd_filter_lt_i64, simd_min_max_i64, simd_sum_f64, simd_sum_i64,
};
pub use tx_table::{ParticipantKey, TxState, TxTable};

#[cfg(test)]
mod tests;
