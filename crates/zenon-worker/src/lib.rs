pub mod arena;
pub mod batch;
pub mod chunk;
pub mod coordinator;
pub mod exec;
pub mod hlc;
pub mod rollup;
pub mod runtime;
pub mod simd;
pub mod tx_table;

pub use arena::{
    CHUNK_SLOT_BYTES, DEFAULT_SCRATCH_BYTES, DEFAULT_SLOTS_PER_WORKER, GUARD_PAGE_BYTES,
    IsolatedWorkerArena,
};
pub use batch::{ColumnVector, NullMask, VectorBatch};
pub use chunk::{
    CHUNK_FLAG_CREDIT_ACK, CHUNK_FLAG_EOS_ABORT, CHUNK_FLAG_EOS_OK, CHUNK_FLAG_MORE,
    CHUNK_FLAG_PRIORITY_OLTP, CHUNK_HEADER_SIZE, CHUNK_MAGIC, CHUNK_MAX_PAYLOAD, ChunkHeader,
    ChunkSlotRef, CreditTracker, DEFAULT_INITIAL_CREDITS, DrrChunkScheduler, MAX_INITIAL_CREDITS,
    decode_chunk_frame, encode_chunk_frame,
};
pub use coordinator::{MaintenanceReport, TxManager};
pub use exec::{
    BatchCursor, EvaluatedZonePred, ExecResult, InsertOutcome, QueryBackend, TxExecResult,
    eval_expr, execute_plan, execute_program,
};
pub use hlc::{
    HLC_LOGICAL_BITS, HLC_LOGICAL_MASK, HLC_PHYSICAL_MASK, HlcClock, hlc_logical, hlc_physical_ms,
    pack_hlc,
};
pub use rollup::{RollupDef, RollupStore};
pub use runtime::{WorkerJob, WorkerPool, WorkerPoolConfig, WorkerReq, WorkerStats};
pub use simd::{
    simd_filter_between_i64, simd_filter_eq_i64, simd_filter_ge_i64, simd_filter_gt_i64,
    simd_filter_lt_i64, simd_min_max_i64, simd_sum_f64, simd_sum_i64,
};
pub use tx_table::{ParticipantKey, TxState, TxTable};

#[cfg(test)]
mod tests;
