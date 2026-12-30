use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};

use serde::{Deserialize, Serialize};
use zenon_core::{ColType, Lsn, NamespaceId};
use zenon_planner::OutputCol;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceSnapshotEntry {
    pub ns_id: u32,
    pub name: String,
    pub state: String,
    pub ram_bytes: u64,
    pub pax_disk_bytes: u64,
}

pub struct PreparedBackupView {
    pub view_dir: PathBuf,
    pub snap_name: String,
    pub snapshotted_ns_ids: Vec<u32>,
    pub checkpoint_lsn: u64,
    pub namespace_filter: Option<NamespaceId>,
}

#[derive(Debug, Clone)]
pub struct PreparedPlanInfo {
    pub param_oids: Vec<u32>,
    pub param_types: Vec<Option<ColType>>,
    pub output_cols: Vec<OutputCol>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct EngineStats {
    pub queries_executed: u64,
    pub single_tablet_commits: u64,
    pub parallel_2pc_commits: u64,
    pub plan_cache_hits: u64,
    pub plan_cache_misses: u64,
    pub plan_cache_entries: usize,
    pub pre_agg_hits: u64,
    pub pages_pruned: u64,
    pub batches_yielded: u64,
    pub tables: usize,
    pub rollups: usize,
    pub active_txs: usize,
    #[serde(default)]
    pub wal_sync_barriers: u64,
    #[serde(default)]
    pub micro_plan_cache_hits: u64,
    #[serde(default)]
    pub micro_plan_cache_misses: u64,
    #[serde(default)]
    pub micro_plan_cache_entries: usize,
    #[serde(default)]
    pub wal_cores: usize,
    #[serde(default)]
    pub partitioned_wal_commits: u64,
    #[serde(default)]
    pub parallel_batch_scans: u64,
    #[serde(default)]
    pub parallel_batch_writes: u64,
}

#[repr(align(64))]
#[derive(Default)]
pub struct WorkerReadMetrics {
    pub active_connections: AtomicUsize,
    pub queries_executed: AtomicU64,
    pub plan_cache_hits: AtomicU64,
    pub plan_cache_misses: AtomicU64,
    pub plan_cache_entries: AtomicUsize,
    pub micro_plan_cache_hits: AtomicU64,
    pub micro_plan_cache_misses: AtomicU64,
    pub micro_plan_cache_entries: AtomicUsize,
    pub pre_agg_hits: AtomicU64,
    pub pages_pruned: AtomicU64,
    pub batches_yielded: AtomicU64,
    pub parallel_batch_scans: AtomicU64,
    pub guard_pages_active: AtomicBool,
}

const _: () = assert!(std::mem::align_of::<WorkerReadMetrics>() == 64);


pub struct SealCheckpointOutcome {
    pub sealed_count: usize,
    pub checkpoint_lsn: Option<Lsn>,
}
