pub(crate) mod dml;
pub(crate) mod namespace_ops;
pub(crate) mod pax_lifecycle;
pub(crate) mod pax_scan;
pub(crate) mod read_snapshot;
pub(crate) mod snapshot_backup;
pub(crate) mod wal_writer;

use std::cell::Cell;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};

use hashbrown::{HashMap, HashSet};
use serde::{Deserialize, Serialize};
use zenon_core::{
    AutoIdKind, ColType, CoreClock, IndexDef, IndexId, Lsn, NamespaceId, PreAggregates, Result,
    StorageEnv, TableId, TableSchema, TxId, Value, ZenonError, decode_tuple,
};
use zenon_planner::{
    BoundExpr, BoundOnConflict, CatalogProvider, OutputCol, PhysicalPlan, PlanCache,
    WriteCteStepKind,
};
use zenon_storage::{
    NamespaceLifecycleManager, NamespaceQuota, PaxDiskStore, SYSTEM_NS_ID, TableStore,
    namespace_dir,
};
use zenon_wal::WalConfig;
use zenon_worker::{BatchCursor, ExecResult, RollupDef, TxManager, TxState, VectorBatch};

use crate::topology_runtime::LocalRaftView;

pub(crate) use dml::{prepare_statement_on_snapshot, try_execute_local};
pub(crate) use read_snapshot::ReadSnapshot;

use dml::prepare_statement_with_catalog;
use pax_scan::format_rollup_result;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedCatalog {
    next_table_id: u32,
    next_index_id: u32,
    tables: Vec<TableSchema>,
    rollups: Vec<RollupDef>,
    #[serde(default)]
    hibernated_ns: Vec<u32>,
}

const NS_CATALOG_FILE_NAME: &str = "manifest_catalog.bin";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedNamespaceCatalog {
    ns_id: u32,
    ns_name: String,
    tables: Vec<TableSchema>,
    rollups: Vec<RollupDef>,
    #[serde(default)]
    pax_table_id_map: Vec<(u32, u32)>,
}

pub(crate) struct PreparedBackupView {
    pub(crate) view_dir: PathBuf,
    pub(crate) snap_name: String,
    pub(crate) snapshotted_ns_ids: Vec<u32>,
    pub(crate) checkpoint_lsn: u64,
    pub(crate) namespace_filter: Option<NamespaceId>,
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
}

#[repr(align(64))]
#[derive(Default)]
pub(crate) struct WorkerReadMetrics {
    pub(crate) active_connections: AtomicUsize,
    pub(crate) queries_executed: AtomicU64,
    pub(crate) plan_cache_hits: AtomicU64,
    pub(crate) plan_cache_misses: AtomicU64,
    pub(crate) plan_cache_entries: AtomicUsize,
    pub(crate) micro_plan_cache_hits: AtomicU64,
    pub(crate) micro_plan_cache_misses: AtomicU64,
    pub(crate) micro_plan_cache_entries: AtomicUsize,
    pub(crate) pre_agg_hits: AtomicU64,
    pub(crate) pages_pruned: AtomicU64,
    pub(crate) batches_yielded: AtomicU64,
    pub(crate) guard_pages_active: AtomicBool,
}

pub(crate) struct DeferredExecOutcome {
    pub(crate) result: ExecResult,
    pub(crate) wal_dirty: bool,
    pub(crate) full_snapshot_rebuild: bool,
    pub(crate) dirty_keys: Vec<(TableId, Vec<u8>)>,
}

pub(crate) enum LocalTryResult {
    Handled(Result<ExecResult>),
    NeedsWriter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SqlClusterKind {
    ReadOnly,
    TxBegin,
    TxCommit,
    TxRollback,
    Mutating,
}

#[derive(Clone, Copy)]
pub(crate) enum ReadGate<'a> {
    Standalone,
    Cluster {
        view: &'a LocalRaftView,
        max_staleness_ns: u64,
    },
}

struct Catalog {
    by_name: HashMap<(NamespaceId, String), TableId>,
    by_id: HashMap<TableId, TableSchema>,
    index_by_name: HashMap<(NamespaceId, String), (TableId, IndexId)>,
    rollups: Vec<RollupDef>,
    next_table_id: u32,
    next_index_id: u32,
    epoch: u64,
}

impl Catalog {
    fn new() -> Self {
        Self {
            by_name: HashMap::new(),
            by_id: HashMap::new(),
            index_by_name: HashMap::new(),
            rollups: Vec::new(),
            next_table_id: 1,
            next_index_id: 1,
            epoch: 1,
        }
    }

    fn insert_table(&mut self, schema: TableSchema) {
        let tid = schema.id;
        let ns_id = schema.tenant_id;
        let lower = schema.name.to_ascii_lowercase();
        for idx in &schema.indexes {
            self.index_by_name
                .insert((ns_id, idx.name.to_ascii_lowercase()), (tid, idx.id));
        }
        self.by_name.insert((ns_id, lower), tid);
        self.by_id.insert(tid, schema);
        self.epoch += 1;
    }

    fn table_by_name_in_ns(&self, ns_id: NamespaceId, name: &str) -> Option<&TableSchema> {
        let id = lookup_catalog_table_id(&self.by_name, ns_id, name)?;
        self.by_id.get(&id)
    }

    fn to_persisted(&self, hibernated_ns: &HashSet<u32>) -> PersistedCatalog {
        let mut tables: Vec<TableSchema> = self.by_id.values().cloned().collect();
        tables.sort_by_key(|t| t.id);
        let mut hibernated: Vec<u32> = hibernated_ns.iter().copied().collect();
        hibernated.sort_unstable();
        PersistedCatalog {
            next_table_id: self.next_table_id,
            next_index_id: self.next_index_id,
            tables,
            rollups: self.rollups.clone(),
            hibernated_ns: hibernated,
        }
    }
}

impl CatalogProvider for Catalog {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.table_by_name_in_ns(NamespaceId::DEFAULT, name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.by_id.get(&id)
    }

    fn schema_epoch(&self) -> u64 {
        self.epoch
    }
}

struct NsCatalogView<'a> {
    ns_id: NamespaceId,
    catalog: &'a Catalog,
}

impl CatalogProvider for NsCatalogView<'_> {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.catalog.table_by_name_in_ns(self.ns_id, name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.catalog.table_by_id(id)
    }

    fn schema_epoch(&self) -> u64 {
        self.catalog.epoch
    }

    fn namespace_id(&self) -> u32 {
        self.ns_id.0
    }
}

pub struct ZenonScanCursor {
    batches: std::vec::IntoIter<VectorBatch>,
}

impl BatchCursor for ZenonScanCursor {
    fn next_batch(&mut self) -> Result<Option<VectorBatch>> {
        Ok(self.batches.next())
    }
}

pub(crate) struct SealCheckpointOutcome {
    pub(crate) sealed_count: usize,
    pub(crate) checkpoint_lsn: Option<Lsn>,
}

pub struct ZenonEngine<E: StorageEnv> {
    tx_mgr: TxManager<E>,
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
    bigserial_counters: HashMap<(TableId, u16), Arc<AtomicI64>>,
    plan_cache: PlanCache,
    active_tx: Option<TxId>,
    tx_dirty_tables: HashMap<TxId, HashSet<TableId>>,
    tx_dirty_keys: HashMap<TxId, Vec<(TableId, Vec<u8>)>>,
    session_vars: HashMap<String, String>,
    queries_executed: u64,
    wal_sync_barriers: u64,
    pre_agg_hits: Cell<u64>,
    pages_pruned: Cell<u64>,
    batches_yielded: Cell<u64>,
}

impl<E: StorageEnv> ZenonEngine<E> {
    pub fn open(env: E, data_dir: impl Into<PathBuf>, wal_cfg: WalConfig) -> Result<Self> {
        Self::open_inner(
            env,
            data_dir.into(),
            wal_cfg,
            false,
            DEFAULT_MAX_NAMESPACES,
            DEFAULT_MAX_ACTIVE_NAMESPACES,
        )
    }

    pub fn open_with_pax(env: E, data_dir: impl Into<PathBuf>, wal_cfg: WalConfig) -> Result<Self> {
        Self::open_inner(
            env,
            data_dir.into(),
            wal_cfg,
            true,
            DEFAULT_MAX_NAMESPACES,
            DEFAULT_MAX_ACTIVE_NAMESPACES,
        )
    }

    pub fn open_with_namespace_limits(
        env: E,
        data_dir: impl Into<PathBuf>,
        wal_cfg: WalConfig,
        enable_pax: bool,
        max_namespaces: usize,
        max_active_namespaces: usize,
    ) -> Result<Self> {
        Self::open_inner(
            env,
            data_dir.into(),
            wal_cfg,
            enable_pax,
            max_namespaces,
            max_active_namespaces,
        )
    }

    fn open_inner(
        env: E,
        data_dir: PathBuf,
        wal_cfg: WalConfig,
        enable_pax: bool,
        max_namespaces: usize,
        max_active_namespaces: usize,
    ) -> Result<Self> {
        let boot_start_ns = CoreClock::now_ns();
        fs::create_dir_all(&data_dir)?;
        let wal_dir = data_dir.join("wal");
        let mut ns_mgr =
            NamespaceLifecycleManager::open(&data_dir, max_namespaces, max_active_namespaces)?;

        let catalog_path = data_dir.join("catalog.json");
        let persisted = if catalog_path.exists() {
            let raw = fs::read(&catalog_path)?;
            Some(
                serde_json::from_slice::<PersistedCatalog>(&raw)
                    .map_err(|e| ZenonError::Corruption(format!("corrupt catalog.json: {e}")))?,
            )
        } else {
            None
        };

        let mut catalog = Catalog::new();
        let mut deferred_indexes: Vec<IndexDef> = Vec::new();
        let mut deferred_rollups: Vec<RollupDef> = Vec::new();
        let mut base_schemas: Vec<TableSchema> = Vec::new();
        let mut hibernated_schemas: Vec<TableSchema> = Vec::new();
        let mut hibernated_ns: HashSet<u32> = HashSet::new();
        let mut pax_table_id_maps: HashMap<u32, HashMap<u32, u32>> = HashMap::new();
        let mut catalog_known_ns: HashSet<u32> = HashSet::new();

        if let Some(p) = persisted {
            catalog.next_table_id = p.next_table_id.max(1);
            catalog.next_index_id = p.next_index_id.max(1);
            deferred_rollups = p.rollups;
            for ns_id in p.hibernated_ns {
                hibernated_ns.insert(ns_id);
            }
            for mut schema in p.tables {
                catalog_known_ns.insert(schema.tenant_id.0);
                if hibernated_ns.contains(&schema.tenant_id.0) {
                    hibernated_schemas.push(schema);
                } else {
                    deferred_indexes.extend(std::mem::take(&mut schema.indexes));
                    base_schemas.push(schema);
                }
            }
        }

        for meta in ns_mgr.registry.list_all() {
            if meta.ns_id == SYSTEM_NS_ID {
                continue;
            }
            let ns_cat_path = namespace_dir(&data_dir, meta.ns_id).join(NS_CATALOG_FILE_NAME);
            if !ns_cat_path.is_file() {
                continue;
            }
            let raw = fs::read(&ns_cat_path)?;
            let ns_cat: PersistedNamespaceCatalog = serde_json::from_slice(&raw).map_err(|e| {
                ZenonError::Corruption(format!("corrupt {NS_CATALOG_FILE_NAME}: {e}"))
            })?;
            if !ns_cat.pax_table_id_map.is_empty() {
                let mut m = HashMap::with_capacity(ns_cat.pax_table_id_map.len());
                for (src_id, dst_id) in ns_cat.pax_table_id_map {
                    m.insert(src_id, dst_id);
                }
                pax_table_id_maps.insert(meta.ns_id, m);
            }
            if catalog_known_ns.contains(&meta.ns_id) {
                continue;
            }
            for schema in ns_cat.tables {
                catalog.next_table_id = catalog.next_table_id.max(schema.id.0.saturating_add(1));
                for idx in &schema.indexes {
                    catalog.next_index_id = catalog.next_index_id.max(idx.id.0.saturating_add(1));
                }
                hibernated_schemas.push(schema);
            }
            for rollup in ns_cat.rollups {
                if !deferred_rollups
                    .iter()
                    .any(|r| r.table_id == rollup.table_id && r.name == rollup.name)
                {
                    deferred_rollups.push(rollup);
                }
            }
            hibernated_ns.insert(meta.ns_id);
        }

        let (pax_store, mut tx_mgr) = if enable_pax {
            let store = PaxDiskStore::open(data_dir.join("pax"))?;
            let (checkpoint_lsn, pax_tablets) = store.load_all_tablets()?;
            let mgr = TxManager::recover_with_pax(
                env,
                &wal_dir,
                wal_cfg,
                base_schemas,
                checkpoint_lsn,
                pax_tablets,
            )?;
            (Some(store), mgr)
        } else {
            let mgr = TxManager::recover(env, &wal_dir, wal_cfg, base_schemas)?;
            (None, mgr)
        };

        for idx in deferred_indexes {
            tx_mgr.create_index(idx)?;
        }
        for rollup in &deferred_rollups {
            if tx_mgr.table(rollup.table_id).is_some() {
                tx_mgr.create_rollup(rollup.clone())?;
            }
        }

        let mut ns_ram_bytes: HashMap<u32, u64> = HashMap::new();
        let now_ms = CoreClock::wall_ms();
        let mut table_ids: Vec<TableId> = Vec::new();
        for id in 1..catalog.next_table_id {
            let tid = TableId(id);
            if tx_mgr.table(tid).is_some() {
                table_ids.push(tid);
            }
        }
        for tid in table_ids {
            if let Some(store) = tx_mgr.table(tid) {
                let ns_id = store.schema.tenant_id.0;
                let est = estimate_table_store_ram(store);
                *ns_ram_bytes.entry(ns_id).or_insert(0) += est;
                catalog.insert_table(store.schema.clone());
            }
        }
        for schema in hibernated_schemas {
            catalog.insert_table(schema);
        }
        catalog.rollups = deferred_rollups;

        for (&ns_id, &ram) in &ns_ram_bytes {
            if ns_id != SYSTEM_NS_ID && ns_mgr.registry.get_by_id(ns_id).is_some() {
                let _ = ns_mgr.activate_lazy(ns_id, now_ms);
                ns_mgr.record_ram_usage(ns_id, ram);
            }
        }

        let session_vars = default_session_vars_map();
        let boot_recovery_ms = CoreClock::now_ns().saturating_sub(boot_start_ns) / 1_000_000;

        let mut engine = Self {
            tx_mgr,
            pax_store,
            ns_mgr,
            active_ns: NamespaceId::DEFAULT,
            hibernated_ns,
            pax_table_id_maps,
            ns_ram_bytes,
            quota_overrides: HashMap::new(),
            boot_recovery_ms,
            data_dir,
            catalog,
            bigserial_counters: HashMap::new(),
            plan_cache: PlanCache::new(DEFAULT_PLAN_CACHE_CAP),
            active_tx: None,
            tx_dirty_tables: HashMap::new(),
            tx_dirty_keys: HashMap::new(),
            session_vars,
            queries_executed: 0,
            wal_sync_barriers: 0,
            pre_agg_hits: Cell::new(0),
            pages_pruned: Cell::new(0),
            batches_yielded: Cell::new(0),
        };
        let active_tids: Vec<TableId> = engine.catalog.by_id.keys().copied().collect();
        for tid in active_tids {
            engine.seed_table_bigserial_counters(tid);
        }
        Ok(engine)
    }

    #[inline(always)]
    pub(crate) fn boot_recovery_ms(&self) -> u64 {
        self.boot_recovery_ms
    }

    #[inline(always)]
    pub(crate) fn pax_manifest_gen(&self) -> u64 {
        self.pax_store
            .as_ref()
            .map_or(0, |s| s.active_manifest().manifest_gen)
    }

    #[inline(always)]
    pub(crate) fn pax_checkpoint_lsn(&self) -> Lsn {
        self.pax_store
            .as_ref()
            .map_or(Lsn(0), PaxDiskStore::checkpoint_lsn)
    }

    #[inline(always)]
    pub(crate) fn wal_checkpoint_lsn(&self) -> Lsn {
        self.tx_mgr.wal().synced_lsn()
    }

    #[inline(always)]
    pub(crate) fn next_wal_prealloc_target(&self) -> Option<(PathBuf, u64)> {
        self.tx_mgr.wal().next_prealloc_target()
    }

    pub fn close(self) -> Result<E> {
        self.tx_mgr.close()
    }

    pub fn tx_manager(&self) -> &TxManager<E> {
        &self.tx_mgr
    }

    pub fn tx_manager_mut(&mut self) -> &mut TxManager<E> {
        &mut self.tx_mgr
    }

    pub fn abort_tx(&mut self, tx_id: TxId) {
        self.tx_dirty_tables.remove(&tx_id);
        self.tx_dirty_keys.remove(&tx_id);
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
        }
    }

    fn persist_catalog(&self) -> Result<()> {
        let payload = serde_json::to_vec_pretty(&self.catalog.to_persisted(&self.hibernated_ns))
            .map_err(|e| ZenonError::Io(std::io::Error::other(e)))?;
        atomic_write_file(&self.data_dir.join("catalog.json"), &payload)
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
    pub(super) fn sync_bigserial_max(&mut self, table_id: TableId, col_idx: u16, val: i64) {
        self.bigserial_counters
            .entry((table_id, col_idx))
            .or_insert_with(|| Arc::new(AtomicI64::new(0)))
            .fetch_max(val, Ordering::Relaxed);
    }

    pub(super) fn remove_table_bigserial_counters(&mut self, table_id: TableId) {
        self.bigserial_counters
            .retain(|&(tid, _), _| tid != table_id);
    }

    pub(super) fn seed_table_bigserial_counters(&mut self, table_id: TableId) {
        let Some(store) = self.tx_mgr.table(table_id) else {
            return;
        };
        let bigserial_cols: Vec<u16> = store
            .schema
            .cols
            .iter()
            .enumerate()
            .filter(|(_, c)| c.auto_id == AutoIdKind::BigSerial)
            .map(|(i, _)| i as u16)
            .collect();
        if bigserial_cols.is_empty() {
            return;
        }
        let mut max_vals = vec![0i64; bigserial_cols.len()];
        for tablet in store.tablets_iter() {
            if let Some(cold) = tablet.cold.as_ref() {
                for (slot, &col_idx) in bigserial_cols.iter().enumerate() {
                    if let Some(zm) = cold.tablet_zone_maps.get(col_idx as usize)
                        && zm.has_i64
                        && zm.max_i64 > max_vals[slot]
                    {
                        max_vals[slot] = zm.max_i64;
                    }
                }
            }
            if !tablet.delta.overlay.is_empty() {
                for (_k, meta, payload) in tablet.delta.overlay.scan_raw() {
                    if !meta.deleted
                        && let Ok(row) = decode_tuple(&store.schema, payload)
                    {
                        for (slot, &col_idx) in bigserial_cols.iter().enumerate() {
                            if let Some(Value::Int64(v)) = row.get(col_idx as usize)
                                && *v > max_vals[slot]
                            {
                                max_vals[slot] = *v;
                            }
                        }
                    }
                }
            }
            if !tablet.hot.is_empty() {
                for (_k, meta, payload) in tablet.hot.scan_raw() {
                    if !meta.deleted
                        && let Ok(row) = decode_tuple(&store.schema, payload)
                    {
                        for (slot, &col_idx) in bigserial_cols.iter().enumerate() {
                            if let Some(Value::Int64(v)) = row.get(col_idx as usize)
                                && *v > max_vals[slot]
                            {
                                max_vals[slot] = *v;
                            }
                        }
                    }
                }
            }
        }
        for (slot, &col_idx) in bigserial_cols.iter().enumerate() {
            self.bigserial_counters.insert(
                (table_id, col_idx),
                Arc::new(AtomicI64::new(max_vals[slot])),
            );
        }
    }

    fn tx_has_pending_writes(&self, tx_id: TxId, table_id: TableId) -> bool {
        self.tx_dirty_tables
            .get(&tx_id)
            .is_some_and(|set| set.contains(&table_id))
    }

    fn try_select_rollup(&self, ns_id: NamespaceId, sql: &str) -> Option<Result<ExecResult>> {
        let lower = collapse_ws_lower(sql);
        let rest = lower.strip_prefix("select * from ")?;
        if rest.contains(' ') {
            return None;
        }
        if self.catalog.table_by_name_in_ns(ns_id, rest).is_some() {
            return None;
        }
        let rollup_store = self.tx_mgr.rollup(rest)?;
        let def = rollup_store.def();
        let table_schema = self.catalog.table_by_id(def.table_id)?;
        if table_schema.tenant_id != ns_id {
            return None;
        }
        let groups = rollup_store.query_all();
        Some(Ok(format_rollup_result(table_schema, def, groups)))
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
    let lower = collapse_ws_lower(sql);
    match lower.as_str() {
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

fn resolve_param_meta(
    plan: &PhysicalPlan,
    client_oids: &[u32],
) -> (Vec<u32>, Vec<Option<ColType>>) {
    let mut inferred: Vec<Option<ColType>> = Vec::new();
    collect_plan_params(plan, &mut inferred);
    let count = inferred.len().max(client_oids.len());
    let mut oids = Vec::with_capacity(count);
    let mut types = Vec::with_capacity(count);
    for i in 0..count {
        let client = client_oids.get(i).copied().unwrap_or(0);
        let inf = inferred.get(i).copied().flatten();
        types.push(inf);
        if client != 0 {
            oids.push(client);
        } else if let Some(ty) = inf {
            oids.push(ty.pg_oid());
        } else {
            oids.push(ColType::Text.pg_oid());
        }
    }
    (oids, types)
}

fn collect_expr_params(expr: &BoundExpr, out: &mut Vec<Option<ColType>>) {
    match expr {
        BoundExpr::Param { idx, expected_type } => {
            let pos = idx.0 as usize;
            if pos >= out.len() {
                out.resize(pos + 1, None);
            }
            if out[pos].is_none() {
                out[pos] = *expected_type;
            }
        }
        BoundExpr::Col { .. } | BoundExpr::Literal(_) | BoundExpr::AutoId(_) => {}
        BoundExpr::Binary { left, right, .. } => {
            collect_expr_params(left, out);
            collect_expr_params(right, out);
        }
        BoundExpr::Unary { expr, .. }
        | BoundExpr::IsNull { expr, .. }
        | BoundExpr::Cast { expr, .. } => collect_expr_params(expr, out),
        BoundExpr::InList { expr, list, .. } => {
            collect_expr_params(expr, out);
            for item in list {
                collect_expr_params(item, out);
            }
        }
        BoundExpr::Between { expr, lo, hi, .. } => {
            collect_expr_params(expr, out);
            collect_expr_params(lo, out);
            collect_expr_params(hi, out);
        }
        BoundExpr::Like { expr, pattern, .. } => {
            collect_expr_params(expr, out);
            collect_expr_params(pattern, out);
        }
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            if let Some(o) = operand {
                collect_expr_params(o, out);
            }
            for (w, t) in when_then {
                collect_expr_params(w, out);
                collect_expr_params(t, out);
            }
            if let Some(e) = else_expr {
                collect_expr_params(e, out);
            }
        }
        BoundExpr::Aggregate { arg, .. } => {
            if let Some(a) = arg {
                collect_expr_params(a, out);
            }
        }
        BoundExpr::ScalarFunc { args, .. } => {
            for a in args {
                collect_expr_params(a, out);
            }
        }
        BoundExpr::CteExists { filter, .. } | BoundExpr::CteScalarCount { filter, .. } => {
            if let Some(f) = filter {
                collect_expr_params(f, out);
            }
        }
        BoundExpr::CteScalarSubquery { filter, proj, .. } => {
            if let Some(f) = filter {
                collect_expr_params(f, out);
            }
            collect_expr_params(proj, out);
        }
    }
}

fn collect_plan_params(plan: &PhysicalPlan, out: &mut Vec<Option<ColType>>) {
    match plan {
        PhysicalPlan::Values { rows, .. } => {
            for row in rows {
                for e in row {
                    collect_expr_params(e, out);
                }
            }
        }
        PhysicalPlan::PreAggregateShortcut { .. }
        | PhysicalPlan::Ddl(_)
        | PhysicalPlan::TxControl(_) => {}
        PhysicalPlan::PkPointLookup {
            key_exprs,
            residual_filter,
            projection,
            ..
        } => {
            for e in key_exprs {
                collect_expr_params(e, out);
            }
            if let Some(f) = residual_filter {
                collect_expr_params(f, out);
            }
            for e in projection {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::IndexLookup {
            bucket_prune,
            key_exprs,
            residual_filter,
            projection,
            ..
        } => {
            if let Some(bp) = bucket_prune {
                for e in bp {
                    collect_expr_params(e, out);
                }
            }
            for e in key_exprs {
                collect_expr_params(e, out);
            }
            if let Some(f) = residual_filter {
                collect_expr_params(f, out);
            }
            for e in projection {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::ParallelTableScan {
            bucket_prune,
            zone_predicates,
            filter,
            projection,
            ..
        } => {
            if let Some(bp) = bucket_prune {
                for e in bp {
                    collect_expr_params(e, out);
                }
            }
            for zp in zone_predicates {
                collect_expr_params(&zp.val, out);
                if let Some(h) = &zp.hi_val {
                    collect_expr_params(h, out);
                }
            }
            if let Some(f) = filter {
                collect_expr_params(f, out);
            }
            for e in projection {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::WithCte { ctes, main, .. } => {
            for cte in ctes {
                collect_plan_params(&cte.plan, out);
            }
            collect_plan_params(main, out);
        }
        PhysicalPlan::CteScan {
            filter, projection, ..
        } => {
            if let Some(f) = filter {
                collect_expr_params(f, out);
            }
            for e in projection {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::HashJoin {
            left,
            right,
            left_keys,
            right_keys,
            on_filter,
            ..
        }
        | PhysicalPlan::CoLocatedJoin {
            left,
            right,
            left_keys,
            right_keys,
            on_filter,
            ..
        } => {
            collect_plan_params(left, out);
            collect_plan_params(right, out);
            for e in left_keys {
                collect_expr_params(e, out);
            }
            for e in right_keys {
                collect_expr_params(e, out);
            }
            if let Some(f) = on_filter {
                collect_expr_params(f, out);
            }
        }
        PhysicalPlan::HashAggregate {
            input,
            group_exprs,
            aggs,
            having,
            post_proj,
            ..
        } => {
            collect_plan_params(input, out);
            for e in group_exprs {
                collect_expr_params(e, out);
            }
            for a in aggs {
                if let Some(arg) = &a.arg {
                    collect_expr_params(arg, out);
                }
            }
            if let Some(h) = having {
                collect_expr_params(h, out);
            }
            for e in post_proj {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::Filter { input, predicate } => {
            collect_plan_params(input, out);
            collect_expr_params(predicate, out);
        }
        PhysicalPlan::Project { input, exprs, .. } => {
            collect_plan_params(input, out);
            for e in exprs {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::Distinct { input } | PhysicalPlan::Limit { input, .. } => {
            collect_plan_params(input, out);
        }
        PhysicalPlan::Sort { input, keys } => {
            collect_plan_params(input, out);
            for k in keys {
                collect_expr_params(&k.expr, out);
            }
        }
        PhysicalPlan::DmlInsert {
            rows,
            on_conflict,
            returning,
            ..
        } => {
            for r in rows {
                for e in r {
                    collect_expr_params(e, out);
                }
            }
            if let Some(BoundOnConflict::DoUpdate { assignments }) = on_conflict {
                for (_, e) in assignments {
                    collect_expr_params(e, out);
                }
            }
            for e in returning {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::DmlUpdate {
            assignments,
            filter,
            pk_lookup,
            returning,
            ..
        } => {
            for (_, e) in assignments {
                collect_expr_params(e, out);
            }
            if let Some(f) = filter {
                collect_expr_params(f, out);
            }
            if let Some(pks) = pk_lookup {
                for e in pks {
                    collect_expr_params(e, out);
                }
            }
            for e in returning {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::DmlDelete {
            filter,
            pk_lookup,
            returning,
            ..
        } => {
            if let Some(f) = filter {
                collect_expr_params(f, out);
            }
            if let Some(pks) = pk_lookup {
                for e in pks {
                    collect_expr_params(e, out);
                }
            }
            for e in returning {
                collect_expr_params(e, out);
            }
        }
        PhysicalPlan::WriteCtePipeline(pipe) => {
            for step in &pipe.steps {
                match &step.kind {
                    WriteCteStepKind::InsertValues {
                        rows,
                        on_conflict,
                        returning,
                        ..
                    } => {
                        for r in rows {
                            for e in r {
                                collect_expr_params(e, out);
                            }
                        }
                        if let Some(BoundOnConflict::DoUpdate { assignments }) = on_conflict {
                            for (_, e) in assignments {
                                collect_expr_params(e, out);
                            }
                        }
                        for e in returning {
                            collect_expr_params(e, out);
                        }
                    }
                    WriteCteStepKind::InsertFromCte {
                        select_exprs,
                        filter,
                        on_conflict,
                        returning,
                        ..
                    } => {
                        for e in select_exprs {
                            collect_expr_params(e, out);
                        }
                        if let Some(f) = filter {
                            collect_expr_params(f, out);
                        }
                        if let Some(BoundOnConflict::DoUpdate { assignments }) = on_conflict {
                            for (_, e) in assignments {
                                collect_expr_params(e, out);
                            }
                        }
                        for e in returning {
                            collect_expr_params(e, out);
                        }
                    }
                    WriteCteStepKind::InsertSelectConst {
                        row_exprs,
                        filter,
                        on_conflict,
                        returning,
                        ..
                    } => {
                        for e in row_exprs {
                            collect_expr_params(e, out);
                        }
                        if let Some(f) = filter {
                            collect_expr_params(f, out);
                        }
                        if let Some(BoundOnConflict::DoUpdate { assignments }) = on_conflict {
                            for (_, e) in assignments {
                                collect_expr_params(e, out);
                            }
                        }
                        for e in returning {
                            collect_expr_params(e, out);
                        }
                    }
                    WriteCteStepKind::InsertFromQuery {
                        input,
                        on_conflict,
                        returning,
                        ..
                    } => {
                        collect_plan_params(input, out);
                        if let Some(BoundOnConflict::DoUpdate { assignments }) = on_conflict {
                            for (_, e) in assignments {
                                collect_expr_params(e, out);
                            }
                        }
                        for e in returning {
                            collect_expr_params(e, out);
                        }
                    }
                    WriteCteStepKind::Update {
                        assignments,
                        filter,
                        pk_lookup,
                        returning,
                        ..
                    } => {
                        for (_, e) in assignments {
                            collect_expr_params(e, out);
                        }
                        if let Some(f) = filter {
                            collect_expr_params(f, out);
                        }
                        if let Some(pks) = pk_lookup {
                            for e in pks {
                                collect_expr_params(e, out);
                            }
                        }
                        for e in returning {
                            collect_expr_params(e, out);
                        }
                    }
                    WriteCteStepKind::Delete {
                        filter,
                        pk_lookup,
                        returning,
                        ..
                    } => {
                        if let Some(f) = filter {
                            collect_expr_params(f, out);
                        }
                        if let Some(pks) = pk_lookup {
                            for e in pks {
                                collect_expr_params(e, out);
                            }
                        }
                        for e in returning {
                            collect_expr_params(e, out);
                        }
                    }
                    WriteCteStepKind::SelectCte { plan } => {
                        collect_plan_params(plan, out);
                    }
                }
            }
            collect_plan_params(&pipe.final_query.plan, out);
        }
        PhysicalPlan::Explain { inner, .. } => {
            collect_plan_params(inner, out);
        }
    }
}

#[inline]
fn estimate_row_ram(row: &[Value]) -> u64 {
    let mut bytes = 64u64;
    for v in row {
        bytes = bytes.saturating_add(match v {
            Value::Null | Value::Bool(_) => 8,
            Value::Int32(_) | Value::Int64(_) | Value::Float64(_) | Value::Timestamp(_) => 16,
            Value::Uuid(_) | Value::Ulid(_) => 24,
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

#[inline]
fn lookup_catalog_table_id(
    by_name: &HashMap<(NamespaceId, String), TableId>,
    ns_id: NamespaceId,
    name: &str,
) -> Option<TableId> {
    let lower = if name.bytes().any(|b| b.is_ascii_uppercase()) {
        name.to_ascii_lowercase()
    } else {
        name.to_owned()
    };
    by_name.get(&(ns_id, lower)).copied()
}
