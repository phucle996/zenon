mod box_ops;
mod dml;
mod local_read;
mod lock_ops;
mod namespace_ops;
mod pax;
mod prepare;
mod state;

use std::cell::Cell;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};

use hashbrown::{HashMap, HashSet};
use serde::{Deserialize, Serialize};
use zenon_box::BoxStore;
use zenon_core::{
    BoxId, BucketId, ColType, Lsn, NamespaceId, ProducerId, Result, StorageEnv, TableId, TxId,
    Value, ZenonError,
};
use zenon_lock::{LockManager, LockReleaseReport, LockWakeup, WaiterId};
use zenon_planner::{CatalogProvider, OutputCol, PlanCache};
use zenon_storage::{
    NamespaceLifecycleManager, NamespaceQuota, PaxDiskStore, PreAggregates, TableStore,
};
use zenon_wal::{PartitionedWalCluster, WalChangeOp, WalRingBroker};
use zenon_worker::{BatchCursor, ExecResult, TxManager, TxState, VectorBatch};

pub use box_ops::BoxPushOutcome;
pub use dml::{format_describe_table_result, format_show_tables_result};
pub use local_read::{LocalReadCtx, try_execute_local};
pub use lock_ops::ProducerLockAcquire;
pub use prepare::prepare_statement_on_snapshot;
pub use state::bootstrap::EngineOpenOptions;
pub use state::idempotency::{
    self, IDEMPOTENCY_BUCKETS, IdempotencyCache, idempotency_lookup_asm,
};
pub use state::read_snapshot::{ReadSnapshot, TableSnapshot};
pub use state::replication::{
    ExportedTxBatch, ReplicatedBoxOp, ReplicatedEntry, ReplicatedRowOp, decode_replicated_entry,
    encode_replicated_entry,
};

use pax::scan::format_rollup_result;
use prepare::prepare_statement_with_catalog;
pub(crate) use state::catalog::{
    Catalog, NS_CATALOG_FILE_NAME, PersistedNamespaceCatalog, lookup_catalog_table_id,
};

const SERVER_VERSION_STRING: &str = "16.0 (Zenon 0.1.0)";
const DEFAULT_PLAN_CACHE_CAP: usize = 512;
const DEFAULT_HASH_BUCKETS: u16 = 4;
const OVERLAY_SHARDS: usize = 128;
const DENSE_GROUP_LIMIT: usize = 256;

const DEFAULT_MAX_NAMESPACES: usize = 100_000;
const DEFAULT_MAX_ACTIVE_NAMESPACES: usize = 256;
const CREATE_TABLE_RAM_OVERHEAD: u64 = 4096;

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

#[derive(Debug, Clone)]
pub struct PendingRowChange {
    pub ns_id: NamespaceId,
    pub table_id: TableId,
    pub bucket_id: BucketId,
    pub op: WalChangeOp,
    pub pk: Vec<u8>,
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
}

pub struct DeferredExecOutcome {
    pub result: ExecResult,
    pub wal_dirty: bool,
    pub full_snapshot_rebuild: bool,
    pub dirty_keys: Vec<(TableId, Vec<u8>)>,
    pub committed_changes: Vec<PendingRowChange>,
    pub blocked_waiter: Option<WaiterId>,
    pub blocked_autocommit_tx: Option<TxId>,
}

impl DeferredExecOutcome {
    #[inline]
    pub fn clean(result: ExecResult, full_snapshot_rebuild: bool) -> Self {
        Self {
            result,
            wal_dirty: false,
            full_snapshot_rebuild,
            dirty_keys: Vec::new(),
            committed_changes: Vec::new(),
            blocked_waiter: None,
            blocked_autocommit_tx: None,
        }
    }
}

pub enum LocalTryResult {
    Handled(Result<ExecResult>),
    NeedsWriter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlClusterKind {
    ReadOnly,
    TxBegin,
    TxCommit,
    TxRollback,
    Ddl,
    Dml,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadGate {
    Standalone,
    Cluster {
        is_leader: bool,
        lease_valid: bool,
        within_staleness: bool,
    },
}

pub enum ZenonScanCursor {
    Eager(std::vec::IntoIter<VectorBatch>),
    Lazy(Box<state::snapshot_backend::LazyScanCursor>),
}

impl BatchCursor for ZenonScanCursor {
    fn next_batch(&mut self) -> Result<Option<VectorBatch>> {
        match self {
            Self::Eager(iter) => Ok(iter.next()),
            Self::Lazy(cursor) => cursor.next_batch(),
        }
    }
}

pub struct SealCheckpointOutcome {
    pub sealed_count: usize,
    pub checkpoint_lsn: Option<Lsn>,
}

pub const DEFAULT_SEQUENCE_LEASE_BLOCK: i64 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SequenceLease {
    pub next_val: i64,
    pub lease_end: i64,
}

impl SequenceLease {
    #[inline(always)]
    pub fn from_high_water(max_val: i64) -> Self {
        Self {
            next_val: max_val,
            lease_end: i64::MAX,
        }
    }

    #[inline(always)]
    pub fn with_lease_block(start_inclusive: i64, block_len: i64) -> Self {
        let lease_end = start_inclusive
            .saturating_add(block_len.max(1))
            .saturating_sub(1);
        Self {
            next_val: start_inclusive.saturating_sub(1),
            lease_end,
        }
    }

    #[inline(always)]
    pub fn has_local_budget(&self) -> bool {
        self.next_val < self.lease_end
    }

    #[inline(always)]
    pub fn next_checked(&mut self) -> Result<i64> {
        let next = self
            .next_val
            .checked_add(1)
            .ok_or_else(|| ZenonError::InvalidArg("BIGSERIAL sequence overflow".into()))?;
        if next > self.lease_end {
            return Err(ZenonError::InvalidArg(
                "BIGSERIAL local sequence lease exhausted".into(),
            ));
        }
        self.next_val = next;
        Ok(next)
    }

    #[inline(always)]
    pub fn sync_max(&mut self, val: i64) {
        if val > self.next_val {
            self.next_val = val;
        }
        if val > self.lease_end {
            self.lease_end = val;
        }
    }
}

#[derive(Clone)]
pub(crate) struct TxSavepointEntry {
    pub(crate) name: String,
    pub(crate) write_set: Option<zenon_worker::TxWriteSet>,
    pub(crate) dirty_tables: HashSet<TableId>,
    pub(crate) dirty_keys_len: usize,
    pub(crate) row_changes_len: usize,
    pub(crate) box_ops_len: usize,
}

#[inline]
pub(crate) fn exec_limits_from_session(
    session_vars: &HashMap<String, String>,
) -> zenon_worker::ExecLimits {
    let deadline_ns = session_vars
        .get("statement_timeout")
        .and_then(|s| s.trim().trim_end_matches("ms").trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map_or(0, |ms| {
            zenon_core::CoreClock::coarse_ns().saturating_add(ms.saturating_mul(1_000_000))
        });
    let max_mem_bytes = if let Some(kb) = session_vars
        .get("work_mem_kb")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
    {
        kb.saturating_mul(1024)
    } else if let Some(mb) = session_vars
        .get("work_mem_mb")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
    {
        mb.saturating_mul(1024 * 1024)
    } else {
        0
    };
    zenon_worker::ExecLimits {
        deadline_ns,
        max_mem_bytes,
    }
}

pub struct ZenonEngine<E: StorageEnv> {
    tx_mgr: TxManager<E>,
    wal_cluster: Option<PartitionedWalCluster<E>>,
    wal_cores: usize,
    pax_store: Option<PaxDiskStore>,
    ns_mgr: NamespaceLifecycleManager,
    active_ns: NamespaceId,
    hibernated_ns: HashSet<u32>,
    pax_table_id_maps: HashMap<u32, HashMap<u32, u32>>,
    ns_ram_bytes: HashMap<u32, u64>,
    quota_overrides: HashMap<u32, NamespaceQuota>,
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
    tx_box_ops: HashMap<TxId, Vec<box_ops::PendingBoxOp>>,
    pending_box_ready: Vec<BoxId>,
    pending_lock_waiter: Option<WaiterId>,
    pending_lock_wakeups: Vec<LockWakeup>,
    tx_dirty_tables: HashMap<TxId, HashSet<TableId>>,
    tx_dirty_keys: HashMap<TxId, Vec<(TableId, Vec<u8>)>>,
    tx_row_changes: HashMap<TxId, Vec<PendingRowChange>>,
    tx_savepoints: HashMap<TxId, Vec<TxSavepointEntry>>,
    tx_use_partitioned_wal: HashSet<TxId>,
    wal_broker: Option<Arc<WalRingBroker>>,
    session_vars: HashMap<String, String>,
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

    pub fn abort_tx(&mut self, tx_id: TxId) {
        self.tx_dirty_tables.remove(&tx_id);
        self.tx_dirty_keys.remove(&tx_id);
        self.tx_row_changes.remove(&tx_id);
        self.tx_savepoints.remove(&tx_id);
        self.tx_use_partitioned_wal.remove(&tx_id);
        self.abort_tx_box_ops(tx_id);
        self.release_tx_locks(tx_id, &[]);
        let _ = self.tx_mgr.abort_tx(tx_id);
    }

    pub fn is_tx_pending(&self, tx_id: TxId) -> bool {
        matches!(self.tx_mgr.tx_table().status(tx_id), Some(TxState::Pending))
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

    fn mark_tx_dirty(&mut self, tx_id: TxId, table_id: TableId, pk_bytes: Vec<u8>) {
        self.tx_dirty_tables
            .entry(tx_id)
            .or_default()
            .insert(table_id);
        self.tx_dirty_keys
            .entry(tx_id)
            .or_default()
            .push((table_id, pk_bytes));
    }

    #[inline]
    pub(crate) fn record_tx_change(&mut self, tx_id: TxId, change: PendingRowChange) {
        self.tx_row_changes.entry(tx_id).or_default().push(change);
    }

    fn tx_has_pending_writes(&self, tx_id: TxId, table_id: TableId) -> bool {
        self.tx_dirty_tables
            .get(&tx_id)
            .is_some_and(|set| set.contains(&table_id))
    }

    fn find_select_rollup(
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

    fn is_select_rollup(&self, ns_id: NamespaceId, sql: &str) -> bool {
        self.find_select_rollup(ns_id, sql).is_some()
    }

    fn try_select_rollup(&self, ns_id: NamespaceId, sql: &str) -> Option<Result<ExecResult>> {
        let (table_schema, rollup_store) = self.find_select_rollup(ns_id, sql)?;
        let groups = rollup_store.query_all();
        Some(Ok(format_rollup_result(
            table_schema,
            rollup_store.def(),
            groups,
        )))
    }
}

fn default_session_var(key: &str) -> Option<&'static str> {
    match key {
        "server_version" => Some(SERVER_VERSION_STRING),
        "server_version_num" => Some("160000"),
        "transaction_isolation" => Some("repeatable read"),
        "standard_conforming_strings" => Some("on"),
        "server_encoding" => Some("UTF8"),
        "client_encoding" => Some("UTF8"),
        "datestyle" => Some("ISO, MDY"),
        "timezone" => Some("UTC"),
        "integer_datetimes" => Some("on"),
        "extra_float_digits" => Some("1"),
        "application_name" => Some(""),
        "search_path" => Some("public"),
        "max_identifier_length" => Some("63"),
        _ => None,
    }
}

fn default_session_vars_map() -> HashMap<String, String> {
    let mut m = HashMap::new();
    for key in [
        "server_version",
        "server_version_num",
        "transaction_isolation",
        "standard_conforming_strings",
        "server_encoding",
        "client_encoding",
        "datestyle",
        "timezone",
        "integer_datetimes",
        "extra_float_digits",
        "application_name",
        "search_path",
        "max_identifier_length",
    ] {
        if let Some(v) = default_session_var(key) {
            m.insert(key.into(), v.into());
        }
    }
    m
}

fn try_probe_query_common(
    sql: &str,
    conn_tx: Option<TxId>,
    last_tx_id: TxId,
) -> Option<ExecResult> {
    let bytes = sql.as_bytes();
    let first = *bytes.first()?;
    if bytes.len() > 64 || !matches!(first, b's' | b'S' | b'r' | b'R' | b'd' | b'D') {
        return None;
    }
    let mut stack_buf = [0u8; 64];
    let mut len = 0usize;
    let mut prev_ws = true;
    for &b in bytes {
        if b.is_ascii_whitespace() {
            if !prev_ws {
                stack_buf[len] = b' ';
                len += 1;
                prev_ws = true;
            }
        } else {
            stack_buf[len] = b.to_ascii_lowercase();
            len += 1;
            prev_ws = false;
        }
    }
    if len > 0 && stack_buf[len - 1] == b' ' {
        len -= 1;
    }
    let lower = std::str::from_utf8(&stack_buf[..len]).ok()?;
    match lower {
        "select version()" => Some(single_text_result(
            "version",
            &format!("PostgreSQL {SERVER_VERSION_STRING}"),
        )),
        "select current_database()" => Some(single_text_result("current_database", "zenon")),
        "select current_schema()" | "select current_schema" => {
            Some(single_text_result("current_schema", "public"))
        }
        "select current_user" | "select user" | "select session_user" => {
            Some(single_text_result("current_user", "zenon"))
        }
        "select pg_backend_pid()" => Some(ExecResult {
            columns: vec![OutputCol {
                name: "pg_backend_pid".into(),
                col_type: ColType::Int64,
            }],
            rows: vec![vec![Value::Int64(std::process::id() as i64)]],
            rows_affected: 1,
            command_tag: "SELECT 1".into(),
            batches_yielded: 0,
        }),
        "select txid_current()" | "select pg_current_xact_id()" => {
            let id = conn_tx.unwrap_or(last_tx_id).0 as i64;
            Some(ExecResult {
                columns: vec![OutputCol {
                    name: "txid_current".into(),
                    col_type: ColType::Int64,
                }],
                rows: vec![vec![Value::Int64(id)]],
                rows_affected: 1,
                command_tag: "SELECT 1".into(),
                batches_yielded: 0,
            })
        }
        _ => {
            if lower.starts_with("reset ")
                || lower == "reset all"
                || lower.starts_with("discard ")
                || lower.starts_with("deallocate ")
            {
                let tag = lower
                    .split_whitespace()
                    .next()
                    .unwrap_or("OK")
                    .to_ascii_uppercase();
                return Some(ExecResult {
                    columns: Vec::new(),
                    rows: Vec::new(),
                    rows_affected: 0,
                    command_tag: tag,
                    batches_yielded: 0,
                });
            }
            None
        }
    }
}

fn try_lenient_set_map(
    session_vars: &mut HashMap<String, String>,
    sql: &str,
) -> Option<ExecResult> {
    let trimmed = sql.trim();
    if trimmed.len() < 4 || !trimmed[..4].eq_ignore_ascii_case("set ") {
        return None;
    }
    let rest = trimmed[4..].trim();
    let (key, val) = if let Some((k, v)) = rest.split_once('=') {
        (k.trim(), v.trim())
    } else if let Some(pos) = rest.to_ascii_lowercase().find(" to ") {
        (rest[..pos].trim(), rest[pos + 4..].trim())
    } else {
        let mut parts = rest.splitn(2, char::is_whitespace);
        let k = parts.next()?.trim();
        let v = parts.next().unwrap_or("").trim();
        (k, v)
    };
    let clean_key = key.to_ascii_lowercase().replace(' ', "_");
    let clean_val = val.trim_matches('\'').trim_matches('"').to_string();
    session_vars.insert(clean_key, clean_val);
    Some(ExecResult {
        columns: Vec::new(),
        rows: Vec::new(),
        rows_affected: 0,
        command_tag: "SET".into(),
        batches_yielded: 0,
    })
}

fn atomic_write_file(target: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = target.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp_path = PathBuf::from(tmp);
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, target)?;
    Ok(())
}

fn link_or_copy(src: &Path, dst: &Path) -> Result<()> {
    if fs::hard_link(src, dst).is_err() {
        fs::copy(src, dst)?;
    }
    Ok(())
}

fn single_text_result(col_name: &str, val: &str) -> ExecResult {
    ExecResult {
        columns: vec![OutputCol {
            name: col_name.into(),
            col_type: ColType::Text,
        }],
        rows: vec![vec![Value::Text(val.into())]],
        rows_affected: 1,
        command_tag: "SELECT 1".into(),
        batches_yielded: 0,
    }
}

fn strip_trailing_semis(sql: &str) -> &str {
    sql.trim().trim_end_matches(';').trim()
}

fn collapse_ws_lower(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut prev_ws = true;
    for ch in sql.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

#[inline]
fn estimate_row_ram(row: &[Value]) -> u64 {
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

fn estimate_table_store_ram(store: &TableStore) -> u64 {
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
