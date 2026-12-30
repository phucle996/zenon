mod boxes;
mod locks;
mod metrics;
mod namespace;
mod pax;
mod session;
mod sql;
mod state;
mod tx;

use std::cell::Cell;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hashbrown::HashMap;
use zenon_box::BoxStore;
use zenon_core::{
    BoxId, Lsn, NamespaceId, ProducerId, Result, StorageEnv, TableId, TxId, Value,
};
use zenon_lock::{LockManager, LockReleaseReport, LockWakeup, WaiterId};
use zenon_planner::{CatalogProvider, PlanCache};
use zenon_storage::{NamespaceLifecycleManager, PaxDiskStore, PreAggregates, TableStore};
use zenon_wal::{PartitionedWalCluster, WalRingBroker};
use zenon_worker::{ExecResult, TxManager};

pub use boxes::BoxPushOutcome;
pub use locks::ProducerLockAcquire;
pub use metrics::{
    EngineStats, NamespaceSnapshotEntry, PreparedBackupView, PreparedPlanInfo,
    SealCheckpointOutcome, WorkerReadMetrics,
};
pub use sql::{
    LocalReadCtx, format_describe_table_result, format_show_tables_result,
    prepare_statement_on_snapshot, try_execute_local,
};
pub use state::bootstrap::EngineOpenOptions;
pub use state::idempotency::{
    self, IDEMPOTENCY_BUCKETS, IdempotencyCache, idempotency_lookup_asm,
};
pub use state::replication::{
    ExportedTxBatch, ReplicatedBoxOp, ReplicatedEntry, ReplicatedRowOp, decode_replicated_entry,
    encode_replicated_entry,
};
pub use state::snapshot::{ReadSnapshot, TableSnapshot};
pub use tx::{
    DEFAULT_SEQUENCE_LEASE_BLOCK, DeferredExecOutcome, LocalTryResult, PendingRowChange, ReadGate,
    SequenceLease, SqlClusterKind, ZenonScanCursor,
};

pub(crate) use namespace::NsRuntimeMeta;
use pax::scan::format_rollup_result;
use session::{SessionVars, collapse_ws_lower};
use sql::prepare_statement_with_catalog;
pub(crate) use state::catalog::{
    Catalog, NS_CATALOG_FILE_NAME, PersistedNamespaceCatalog, lookup_catalog_table_id,
};
pub(crate) use tx::{TxSavepointEntry, TxScratch, cdc_bucket_id};

const SERVER_VERSION_STRING: &str = "16.0 (Zenon 0.1.0)";
const DEFAULT_PLAN_CACHE_CAP: usize = 512;
const DEFAULT_HASH_BUCKETS: u16 = 4;
const OVERLAY_SHARDS: usize = 128;
const DENSE_GROUP_LIMIT: usize = 256;

const DEFAULT_MAX_NAMESPACES: usize = 100_000;
const DEFAULT_MAX_ACTIVE_NAMESPACES: usize = 256;
const CREATE_TABLE_RAM_OVERHEAD: u64 = 4096;

pub struct ZenonEngine<E: StorageEnv> {
    tx_mgr: TxManager<E>,
    wal_cluster: Option<PartitionedWalCluster<E>>,
    wal_cores: usize,
    pax_store: Option<PaxDiskStore>,
    ns_mgr: NamespaceLifecycleManager,
    active_ns: NamespaceId,
    ns_meta: HashMap<u32, NsRuntimeMeta>,
    boot_recovery_ms: u64,
    data_dir: PathBuf,
    catalog: Catalog,
    bigserial_counters: HashMap<(TableId, u16), SequenceLease>,
    plan_cache: PlanCache,
    active_tx: Option<TxId>,
    active_producer: Option<(NamespaceId, ProducerId)>,
    idempotency: IdempotencyCache,
    lock_mgr: LockManager,
    lock_release_scratch: LockReleaseReport,
    box_store: BoxStore,
    tx_state: HashMap<TxId, TxScratch>,
    pending_box_ready: Vec<BoxId>,
    pending_lock_waiter: Option<WaiterId>,
    pending_lock_wakeups: Vec<LockWakeup>,
    wal_broker: Option<Arc<WalRingBroker>>,
    session: SessionVars,
    active_exec_limits: zenon_worker::ExecLimits,
    queries_executed: u64,
    wal_sync_barriers: u64,
    partitioned_wal_commits: u64,
    parallel_batch_writes: u64,
    pre_agg_hits: Cell<u64>,
    pages_pruned: Cell<u64>,
    batches_yielded: Cell<u64>,
}

impl<E: StorageEnv> ZenonEngine<E> {
    #[inline(always)]
    pub fn lookup_idempotent(&self, producer_hash: u64, req_seq: u64) -> Option<u64> {
        self.idempotency.lookup(producer_hash, req_seq)
    }

    #[inline(always)]
    pub fn record_idempotent(&mut self, producer_hash: u64, req_seq: u64, rows_affected: u64) {
        self.idempotency.record(producer_hash, req_seq, rows_affected);
    }

    #[inline(always)]
    pub fn boot_recovery_ms(&self) -> u64 {
        self.boot_recovery_ms
    }

    #[inline(always)]
    pub fn pax_manifest_gen(&self) -> u64 {
        self.pax_store
            .as_ref()
            .map_or(0, |s| s.active_manifest().manifest_gen)
    }

    #[inline(always)]
    pub fn pax_checkpoint_lsn(&self) -> Lsn {
        self.pax_store
            .as_ref()
            .map_or(Lsn(0), PaxDiskStore::checkpoint_lsn)
    }

    #[inline(always)]
    pub fn wal_checkpoint_lsn(&self) -> Lsn {
        self.tx_mgr.wal().synced_lsn()
    }

    #[inline(always)]
    pub fn next_wal_prealloc_target(&self) -> Option<(PathBuf, u64)> {
        self.tx_mgr.wal().next_prealloc_target()
    }

    pub fn close(self) -> Result<E> {
        if let Some(cluster) = self.wal_cluster {
            let _ = cluster.close()?;
        }
        self.tx_mgr.close()
    }

    pub fn tx_manager(&self) -> &TxManager<E> {
        &self.tx_mgr
    }

    pub fn tx_manager_mut(&mut self) -> &mut TxManager<E> {
        &mut self.tx_mgr
    }

    #[inline(always)]
    pub fn set_wal_broker(&mut self, broker: Arc<WalRingBroker>) {
        self.wal_broker = Some(broker);
    }

    #[inline(always)]
    pub(crate) fn should_capture_wal_changes(&self) -> bool {
        self.wal_broker
            .as_ref()
            .is_some_and(|b| b.active_reader_mask() != 0)
    }

    pub(crate) fn hibernated_ns_ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.ns_meta
            .iter()
            .filter_map(|(&id, m)| m.hibernated.then_some(id))
    }

    pub fn prepare_statement(
        &mut self,
        sql: &str,
        client_param_oids: &[u32],
    ) -> Result<PreparedPlanInfo> {
        prepare_statement_with_catalog(
            &self.catalog,
            &mut self.plan_cache,
            sql,
            client_param_oids,
            self.tx_mgr.hlc().current(),
        )
    }

    pub fn query_rollup(&self, name: &str) -> Result<Vec<(Vec<Value>, PreAggregates)>> {
        self.tx_mgr.query_rollup(name)
    }

    pub fn stats(&self) -> EngineStats {
        let micro = self.plan_cache.micro_cache_stats();
        EngineStats {
            queries_executed: self.queries_executed,
            single_tablet_commits: self.tx_mgr.single_tablet_commits(),
            parallel_2pc_commits: self.tx_mgr.parallel_2pc_commits(),
            plan_cache_hits: self.plan_cache.hits(),
            plan_cache_misses: self.plan_cache.misses(),
            plan_cache_entries: self.plan_cache.len(),
            pre_agg_hits: self.pre_agg_hits.get(),
            pages_pruned: self.pages_pruned.get(),
            batches_yielded: self.batches_yielded.get(),
            tables: self.catalog.by_id.len(),
            rollups: self.catalog.rollups.len(),
            active_txs: self.tx_mgr.tx_table().active_count(),
            wal_sync_barriers: self.wal_sync_barriers,
            micro_plan_cache_hits: micro.hits,
            micro_plan_cache_misses: micro.misses,
            micro_plan_cache_entries: micro.entries,
            wal_cores: self.wal_cores,
            partitioned_wal_commits: self.partitioned_wal_commits,
            parallel_batch_scans: 0,
            parallel_batch_writes: self.parallel_batch_writes,
        }
    }

    pub(crate) fn find_select_rollup(
        &self,
        ns_id: NamespaceId,
        sql: &str,
    ) -> Option<(&zenon_core::TableSchema, &zenon_worker::RollupStore)> {
        if self.catalog.rollups.is_empty() {
            return None;
        }
        let lower = collapse_ws_lower(sql);
        let rest = lower.strip_prefix("select * from ")?;
        if rest.contains(' ') || self.catalog.table_by_name_in_ns(ns_id, rest).is_some() {
            return None;
        }
        let rollup_store = self.tx_mgr.rollup(rest)?;
        let table_schema = self.catalog.table_by_id(rollup_store.def().table_id)?;
        (table_schema.tenant_id == ns_id).then_some((table_schema, rollup_store))
    }

    pub(crate) fn is_select_rollup(&self, ns_id: NamespaceId, sql: &str) -> bool {
        self.find_select_rollup(ns_id, sql).is_some()
    }

    pub(crate) fn try_select_rollup(&self, ns_id: NamespaceId, sql: &str) -> Option<Result<ExecResult>> {
        let (table_schema, rollup_store) = self.find_select_rollup(ns_id, sql)?;
        let groups = rollup_store.query_all();
        Some(Ok(format_rollup_result(
            table_schema,
            rollup_store.def(),
            groups,
        )))
    }
}

pub(crate) fn atomic_write_file(target: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut tmp = target.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp_path = PathBuf::from(tmp);
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, target)?;
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        zenon_core::fsync_dir(parent)?;
    }
    Ok(())
}

pub(crate) fn link_or_copy(src: &Path, dst: &Path) -> Result<()> {
    if fs::hard_link(src, dst).is_err() {
        let data = fs::read(src)?;
        atomic_write_file(dst, &data)?;
    }
    Ok(())
}


#[inline]
pub(crate) fn estimate_row_ram(row: &[Value]) -> u64 {
    let mut bytes = 64u64;
    for v in row {
        bytes = bytes.saturating_add(match v {
            Value::Null | Value::Bool(_) => 8,
            Value::Int32(_)
            | Value::Int64(_)
            | Value::Float64(_)
            | Value::Timestamp(_)
            | Value::Decimal64 { .. } => 16,
            Value::Uuid(_) | Value::Ulid(_) | Value::Decimal128 { .. } => 24,
            Value::Text(s) => 24 + s.len() as u64,
            Value::Bytes(b) | Value::Jsonb(b) => 24 + b.len() as u64,
        });
    }
    bytes
}

pub(crate) fn estimate_table_store_ram(store: &TableStore) -> u64 {
    let mut bytes = CREATE_TABLE_RAM_OVERHEAD;
    for tablet in store.tablets_iter() {
        bytes = bytes.saturating_add((tablet.hot.len() as u64).saturating_mul(128));
        bytes = bytes.saturating_add((tablet.delta.overlay.len() as u64).saturating_mul(128));
        if let Some(cold) = tablet.cold.as_ref() {
            for page in &cold.pages {
                bytes = bytes.saturating_add((page.row_count as u64).saturating_mul(96));
            }
        }
    }
    bytes
}
