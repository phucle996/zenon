use std::cell::Cell;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use hashbrown::{HashMap, HashSet};
use serde::{Deserialize, Serialize};
use zenon_core::{
    BucketId, ColDef, ColType, CoreClock, DbId, IndexDef, IndexId, IndexKind, Lsn, NamespaceId,
    PreAggregates, Result, StorageEnv, TableId, TableSchema, TabletId, TxId, VECTOR_BATCH_SIZE,
    Value, ZenonError, decode_tuple, encode_key_into, hash_partition_bucket,
};
use zenon_planner::{
    AggFuncAst, BinOpAst, BoundExpr, BoundOnConflict, CatalogProvider, CompiledPlan, DdlPlan,
    OutputCol, PartitionSpec, PhysicalPlan, PlanCache, Statement, TxControlPlan, ZoneOp, parse_sql,
    plan_sql_cached,
};
use zenon_storage::{
    BucketRangeTable, ColdPaxPage, ColdPaxTablet, CowSnapshotManifest, DEFAULT_NS_ID,
    LocalSnapshotInfo, NamespaceLifecycleManager, NamespaceMeta, NamespaceQuota, NamespaceState,
    PAX_PAGE_ROWS, PaxColumn, PaxDiskStore, SYSTEM_NS_ID, TableStore, Tablet, check_quota_ram_asm,
    decode_manifest, hash_bytes_u64, namespace_dir,
};
use zenon_topology::RaftRole;
use zenon_wal::WalConfig;
use zenon_wire::{FormatCode, PrebakedRowDesc, RowDescField, resolve_format};
use zenon_worker::{
    BatchCursor, ColumnVector, EvaluatedZonePred, ExecResult, InsertOutcome, MaintenanceReport,
    NullMask, QueryBackend, RollupDef, TxExecResult, TxManager, TxState, VectorBatch, eval_expr,
    execute_plan, simd_filter_between_i64, simd_filter_eq_i64, simd_filter_ge_i64,
    simd_filter_gt_i64, simd_filter_lt_i64,
};

use crate::topology_runtime::LocalRaftView;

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
}

#[repr(align(64))]
#[derive(Default)]
pub(crate) struct WorkerReadMetrics {
    pub(crate) active_connections: AtomicUsize,
    pub(crate) queries_executed: AtomicU64,
    pub(crate) plan_cache_hits: AtomicU64,
    pub(crate) plan_cache_misses: AtomicU64,
    pub(crate) plan_cache_entries: AtomicUsize,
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

#[derive(Clone, Default)]
struct OverlayShard {
    entries: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

#[derive(Clone)]
struct HotOverlayMap {
    shards: Vec<Arc<OverlayShard>>,
    live_count: usize,
    total_entries: usize,
}

impl HotOverlayMap {
    fn empty() -> Self {
        let empty_shard = Arc::new(OverlayShard::default());
        Self {
            shards: vec![empty_shard; OVERLAY_SHARDS],
            live_count: 0,
            total_entries: 0,
        }
    }

    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.total_entries == 0
    }

    #[inline(always)]
    fn has_live(&self) -> bool {
        self.live_count > 0
    }

    #[inline]
    fn get(&self, pk: &[u8]) -> Option<Option<&[u8]>> {
        if self.total_entries == 0 {
            return None;
        }
        let shard_idx = (hash_bytes_u64(pk) as usize) & (OVERLAY_SHARDS - 1);
        let entries = &self.shards[shard_idx].entries;
        if entries.is_empty() {
            return None;
        }
        let pos = entries
            .binary_search_by(|(k, _)| k.as_slice().cmp(pk))
            .ok()?;
        Some(entries[pos].1.as_deref())
    }

    fn upsert(&mut self, pk: Vec<u8>, val: Option<Vec<u8>>) {
        let shard_idx = (hash_bytes_u64(&pk) as usize) & (OVERLAY_SHARDS - 1);
        let shard = Arc::make_mut(&mut self.shards[shard_idx]);
        match shard
            .entries
            .binary_search_by(|(k, _)| k.as_slice().cmp(pk.as_slice()))
        {
            Ok(pos) => {
                let was_live = shard.entries[pos].1.is_some();
                let now_live = val.is_some();
                shard.entries[pos].1 = val;
                if !was_live && now_live {
                    self.live_count += 1;
                } else if was_live && !now_live {
                    self.live_count = self.live_count.saturating_sub(1);
                }
            }
            Err(pos) => {
                if val.is_some() {
                    self.live_count += 1;
                }
                self.total_entries += 1;
                shard.entries.insert(pos, (pk, val));
            }
        }
    }

    fn for_each_live<F>(&self, mut f: F)
    where
        F: FnMut(&[u8], &[u8]),
    {
        if self.live_count == 0 {
            return;
        }
        for shard in &self.shards {
            if shard.entries.is_empty() {
                continue;
            }
            for (k, v) in &shard.entries {
                if let Some(payload) = v.as_deref() {
                    f(k.as_slice(), payload);
                }
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct TabletSnapshot {
    pub(crate) cold: Option<Arc<ColdPaxTablet>>,
    pub(crate) deleted_bits: Arc<Vec<u64>>,
    pub(crate) total_cold_rows: usize,
    pub(crate) dead_count: usize,
    hot_overlay: HotOverlayMap,
}

impl TabletSnapshot {
    fn from_tablet(tablet: &Tablet) -> Self {
        let cold = tablet.cold.clone();
        let total_cold_rows = tablet.delta.total_cold_rows();
        let mut deleted_bits = vec![0u64; total_cold_rows.div_ceil(64)];
        let mut dead_count = 0usize;
        if tablet.delta.dead_count() > 0 {
            for idx in 0..total_cold_rows {
                if tablet.delta.is_deleted(idx) {
                    deleted_bits[idx >> 6] |= 1u64 << (idx & 63);
                    dead_count += 1;
                }
            }
        }

        let mut hot_overlay = HotOverlayMap::empty();
        for (k, meta, payload) in tablet.delta.overlay.scan_raw() {
            if meta.deleted {
                hot_overlay.upsert(k.to_vec(), None);
            } else {
                hot_overlay.upsert(k.to_vec(), Some(payload.to_vec()));
            }
        }
        for (k, meta, payload) in tablet.hot.scan_raw() {
            if meta.deleted {
                hot_overlay.upsert(k.to_vec(), None);
            } else {
                hot_overlay.upsert(k.to_vec(), Some(payload.to_vec()));
            }
        }

        Self {
            cold,
            deleted_bits: Arc::new(deleted_bits),
            total_cold_rows,
            dead_count,
            hot_overlay,
        }
    }

    #[inline(always)]
    fn is_cold_deleted(&self, global_row_idx: usize) -> bool {
        if self.dead_count == 0 || global_row_idx >= self.total_cold_rows {
            return false;
        }
        (self.deleted_bits[global_row_idx >> 6] & (1u64 << (global_row_idx & 63))) != 0
    }

    #[inline]
    fn page_dead_count(&self, page_idx: usize, row_count: usize) -> usize {
        if self.dead_count == 0 || row_count == 0 {
            return 0;
        }
        let start_word = (page_idx * PAX_PAGE_ROWS) >> 6;
        let full_words = row_count >> 6;
        let rem_bits = row_count & 63;
        let mut count = 0usize;
        for w in 0..full_words {
            if let Some(&word) = self.deleted_bits.get(start_word + w) {
                count += word.count_ones() as usize;
            }
        }
        if rem_bits > 0
            && let Some(&word) = self.deleted_bits.get(start_word + full_words)
        {
            let mask = (1u64 << rem_bits) - 1;
            count += (word & mask).count_ones() as usize;
        }
        count
    }

    fn mark_cold_deleted(&mut self, global_row_idx: usize) {
        if global_row_idx >= self.total_cold_rows {
            return;
        }
        let word = global_row_idx >> 6;
        let mask = 1u64 << (global_row_idx & 63);
        if (self.deleted_bits[word] & mask) != 0 {
            return;
        }
        let bits = Arc::make_mut(&mut self.deleted_bits);
        bits[word] |= mask;
        self.dead_count += 1;
    }

    #[inline]
    fn is_pure_clean_cold(&self) -> bool {
        self.dead_count == 0
            && self.hot_overlay.is_empty()
            && self.cold.as_ref().is_some_and(|c| c.all_visible)
    }

    fn lookup_row(&self, schema: &TableSchema, pk_bytes: &[u8]) -> Result<Option<Vec<Value>>> {
        if let Some(entry) = self.hot_overlay.get(pk_bytes) {
            return match entry {
                Some(payload) => Ok(Some(decode_tuple(schema, payload)?)),
                None => Ok(None),
            };
        }
        let Some(cold) = self.cold.as_ref() else {
            return Ok(None);
        };
        let Some((page_idx, row_in_page, global_idx)) = cold.find_row_by_key(pk_bytes) else {
            return Ok(None);
        };
        if self.is_cold_deleted(global_idx) {
            return Ok(None);
        }
        Ok(Some(cold.decode_row(schema, page_idx, row_in_page)))
    }
}

type IndexKeyMap = HashMap<Vec<u8>, Vec<Vec<u8>>>;

#[derive(Clone)]
pub(crate) struct TableSnapshot {
    pub(crate) schema: TableSchema,
    pub(crate) buckets: Vec<BucketRangeTable>,
    pub(crate) tablets: HashMap<TabletId, Arc<TabletSnapshot>>,
    pub(crate) pre_aggregates: Option<Vec<PreAggregates>>,
    pub(crate) indexes: HashMap<IndexId, Arc<IndexKeyMap>>,
}

impl TableSnapshot {
    fn from_store(store: &TableStore) -> Self {
        let mut tablets = HashMap::with_capacity(store.tablet_count());
        for tablet in store.tablets_iter() {
            tablets.insert(tablet.id, Arc::new(TabletSnapshot::from_tablet(tablet)));
        }
        let mut snap = Self {
            schema: store.schema.clone(),
            buckets: store.buckets.clone(),
            tablets,
            pre_aggregates: None,
            indexes: HashMap::new(),
        };
        snap.pre_aggregates = snap.compute_pre_aggregates();
        if !snap.schema.indexes.is_empty() {
            snap.rebuild_indexes();
        }
        snap
    }

    fn compute_pre_aggregates(&self) -> Option<Vec<PreAggregates>> {
        if self.tablets.is_empty() {
            return None;
        }
        let col_count = self.schema.cols.len();
        let mut combined = vec![PreAggregates::default(); col_count];
        for tablet in self.tablets.values() {
            if !tablet.is_pure_clean_cold() {
                return None;
            }
            let cold = tablet.cold.as_ref()?;
            for (dst, src) in combined.iter_mut().zip(cold.tablet_pre_aggregates.iter()) {
                dst.merge(src);
            }
        }
        Some(combined)
    }

    fn rebuild_indexes(&mut self) {
        self.indexes.clear();
        if self.schema.indexes.is_empty() {
            return;
        }
        let mut maps: HashMap<IndexId, IndexKeyMap> =
            HashMap::with_capacity(self.schema.indexes.len());
        for idx in &self.schema.indexes {
            maps.insert(idx.id, HashMap::new());
        }
        for tablet in self.tablets.values() {
            if let Some(cold) = tablet.cold.as_ref() {
                for (page_idx, page) in cold.pages.iter().enumerate() {
                    let base = page_idx * PAX_PAGE_ROWS;
                    for r in 0..page.row_count {
                        if tablet.is_cold_deleted(base + r) {
                            continue;
                        }
                        let row = page.decode_row(&self.schema, r);
                        let pk = &page.pk_keys[r];
                        for idx in &self.schema.indexes {
                            let prefix = extract_key_bytes(&idx.cols, &row);
                            maps.get_mut(&idx.id)
                                .unwrap()
                                .entry(prefix)
                                .or_default()
                                .push(pk.clone());
                        }
                    }
                }
            }
            tablet.hot_overlay.for_each_live(|pk, payload| {
                if let Ok(row) = decode_tuple(&self.schema, payload) {
                    for idx in &self.schema.indexes {
                        let prefix = extract_key_bytes(&idx.cols, &row);
                        maps.get_mut(&idx.id)
                            .unwrap()
                            .entry(prefix)
                            .or_default()
                            .push(pk.to_vec());
                    }
                }
            });
        }
        for (id, map) in maps {
            self.indexes.insert(id, Arc::new(map));
        }
    }

    #[inline]
    fn route_tablet(&self, part_bytes: &[u8], pk_bytes: &[u8]) -> TabletId {
        let bucket = if self.schema.pure_range {
            0usize
        } else {
            hash_partition_bucket(part_bytes, self.schema.bucket_count).0 as usize
        };
        self.buckets[bucket].route_pk(pk_bytes)
    }

    fn lookup_pk_values(&self, pk_values: &[Value]) -> Result<Option<Vec<Value>>> {
        let mut pk_bytes = Vec::with_capacity(32);
        encode_key_into(pk_values, &mut pk_bytes);
        if let Some(part_bytes) = derive_part_key_from_pk(&self.schema, pk_values, &pk_bytes) {
            let tid = self.route_tablet(&part_bytes, &pk_bytes);
            if let Some(tablet) = self.tablets.get(&tid) {
                return tablet.lookup_row(&self.schema, &pk_bytes);
            }
            return Ok(None);
        }
        self.lookup_pk_bytes(&pk_bytes)
    }

    fn lookup_pk_bytes(&self, pk_bytes: &[u8]) -> Result<Option<Vec<Value>>> {
        if self.schema.pure_range || self.schema.layout.partition_cols == self.schema.layout.pk_cols
        {
            let tid = self.route_tablet(pk_bytes, pk_bytes);
            if let Some(tablet) = self.tablets.get(&tid) {
                return tablet.lookup_row(&self.schema, pk_bytes);
            }
            return Ok(None);
        }
        for bucket in &self.buckets {
            let tid = bucket.route_pk(pk_bytes);
            if let Some(tablet) = self.tablets.get(&tid)
                && let Some(row) = tablet.lookup_row(&self.schema, pk_bytes)?
            {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    fn tablets_for_bucket(&self, bucket: Option<BucketId>) -> Vec<&TabletSnapshot> {
        match bucket {
            Some(b) => {
                let mut v = Vec::new();
                if let Some(brt) = self.buckets.get(b.0 as usize) {
                    for r in &brt.ranges {
                        if let Some(t) = self.tablets.get(&r.tablet_id) {
                            v.push(t.as_ref());
                        }
                    }
                }
                v
            }
            None => self.tablets.values().map(Arc::as_ref).collect(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct RollupSnapshot {
    pub(crate) def: RollupDef,
    pub(crate) groups: Vec<(Vec<Value>, PreAggregates)>,
}

#[derive(Clone)]
pub(crate) struct ReadSnapshot {
    pub(crate) by_name: HashMap<(NamespaceId, String), TableId>,
    pub(crate) tables: HashMap<TableId, Arc<TableSnapshot>>,
    pub(crate) rollups: HashMap<(NamespaceId, String), Arc<RollupSnapshot>>,
    pub(crate) ns_by_name: HashMap<String, u32>,
    pub(crate) namespaces: Vec<NamespaceSnapshotEntry>,
    pub(crate) active_namespaces: HashSet<u32>,
    pub(crate) wal_checkpoint_lsn: u64,
    pub(crate) pax_checkpoint_lsn: u64,
    pub(crate) pax_manifest_gen: u64,
    pub(crate) epoch: u64,
    pub(crate) last_tx_id: TxId,
}

impl ReadSnapshot {
    pub(crate) fn empty() -> Self {
        let mut ns_by_name = HashMap::new();
        ns_by_name.insert("system".into(), SYSTEM_NS_ID);
        ns_by_name.insert("default".into(), DEFAULT_NS_ID);
        let mut active_namespaces = HashSet::new();
        active_namespaces.insert(SYSTEM_NS_ID);
        Self {
            by_name: HashMap::new(),
            tables: HashMap::new(),
            rollups: HashMap::new(),
            ns_by_name,
            namespaces: vec![
                NamespaceSnapshotEntry {
                    ns_id: SYSTEM_NS_ID,
                    name: "system".into(),
                    state: "Active".into(),
                    ram_bytes: 0,
                    pax_disk_bytes: 0,
                },
                NamespaceSnapshotEntry {
                    ns_id: DEFAULT_NS_ID,
                    name: "default".into(),
                    state: "Dormant".into(),
                    ram_bytes: 0,
                    pax_disk_bytes: 0,
                },
            ],
            active_namespaces,
            wal_checkpoint_lsn: 0,
            pax_checkpoint_lsn: 0,
            pax_manifest_gen: 0,
            epoch: 1,
            last_tx_id: TxId(1),
        }
    }

    #[inline]
    pub(crate) fn table_by_name_in_ns(
        &self,
        ns_id: NamespaceId,
        name: &str,
    ) -> Option<&TableSchema> {
        let id = lookup_catalog_table_id(&self.by_name, ns_id, name)?;
        self.tables.get(&id).map(|t| &t.schema)
    }

    #[inline]
    pub(crate) fn table_id_by_name_in_ns(&self, ns_id: NamespaceId, name: &str) -> Option<TableId> {
        lookup_catalog_table_id(&self.by_name, ns_id, name)
    }

    #[inline]
    pub(crate) fn ns_id_by_name(&self, name: &str) -> Option<u32> {
        if let Some(&id) = self.ns_by_name.get(name) {
            return Some(id);
        }
        if name.bytes().any(|b| b.is_ascii_uppercase()) {
            self.ns_by_name.get(&name.to_ascii_lowercase()).copied()
        } else {
            None
        }
    }
}

impl CatalogProvider for ReadSnapshot {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.table_by_name_in_ns(NamespaceId::DEFAULT, name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.tables.get(&id).map(|t| &t.schema)
    }

    fn schema_epoch(&self) -> u64 {
        self.epoch
    }
}

struct NsSnapshotView<'a> {
    ns_id: NamespaceId,
    snap: &'a ReadSnapshot,
}

impl CatalogProvider for NsSnapshotView<'_> {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.snap.table_by_name_in_ns(self.ns_id, name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.snap.table_by_id(id)
    }

    fn schema_epoch(&self) -> u64 {
        self.snap.epoch
    }

    fn namespace_id(&self) -> u32 {
        self.ns_id.0
    }
}

struct SnapshotBackend<'a> {
    ns_id: NamespaceId,
    snap: &'a ReadSnapshot,
    metrics: &'a WorkerReadMetrics,
}

impl CatalogProvider for SnapshotBackend<'_> {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.snap.table_by_name_in_ns(self.ns_id, name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.snap.table_by_id(id)
    }

    fn schema_epoch(&self) -> u64 {
        self.snap.schema_epoch()
    }

    fn namespace_id(&self) -> u32 {
        self.ns_id.0
    }
}

impl QueryBackend for SnapshotBackend<'_> {
    type ScanCursor<'a>
        = ZenonScanCursor
    where
        Self: 'a;

    fn pre_aggregates(&self, table_id: TableId, col_idx: Option<u16>) -> Option<PreAggregates> {
        let table = self.snap.tables.get(&table_id)?;
        let pre = table.pre_aggregates.as_ref()?;
        let pa = *pre.get(col_idx.unwrap_or(0) as usize)?;
        self.metrics.pre_agg_hits.fetch_add(1, Ordering::Relaxed);
        Some(pa)
    }

    fn pk_lookup(&self, table_id: TableId, pk_values: &[Value]) -> Result<Option<Vec<Value>>> {
        let table = self
            .snap
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?;
        table.lookup_pk_values(pk_values)
    }

    fn index_lookup(
        &self,
        table_id: TableId,
        index_id: IndexId,
        _is_local: bool,
        _bucket: Option<BucketId>,
        key_values: &[Value],
    ) -> Result<Vec<Vec<Value>>> {
        let table = self
            .snap
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?;
        let Some(idx_map) = table.indexes.get(&index_id) else {
            return Ok(Vec::new());
        };
        let mut prefix = Vec::with_capacity(32);
        encode_key_into(key_values, &mut prefix);
        let Some(pks) = idx_map.get(&prefix) else {
            return Ok(Vec::new());
        };
        let mut rows = Vec::with_capacity(pks.len());
        for pk_bytes in pks {
            if let Some(row) = table.lookup_pk_bytes(pk_bytes)? {
                rows.push(row);
            }
        }
        Ok(rows)
    }

    fn open_scan<'a>(
        &'a self,
        table_id: TableId,
        bucket: Option<BucketId>,
        zone_preds: &[EvaluatedZonePred],
    ) -> Result<Self::ScanCursor<'a>> {
        let table = self
            .snap
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?;
        let schema = &table.schema;
        let col_types: Vec<ColType> = schema.cols.iter().map(|c| c.col_type).collect();
        let target_tablets = table.tablets_for_bucket(bucket);

        let mut batches = Vec::new();
        let mut hot_rows: Vec<Vec<Value>> = Vec::new();
        let mut pruned_pages = 0u64;

        for tablet in target_tablets {
            if let Some(cold) = tablet.cold.as_ref() {
                for (page_idx, page) in cold.pages.iter().enumerate() {
                    if page.row_count == 0 {
                        continue;
                    }
                    let pruned = zone_preds
                        .iter()
                        .any(|zp| !zp.may_match(&page.zone_maps[zp.col_idx as usize]));
                    if pruned {
                        pruned_pages += 1;
                        continue;
                    }
                    let dead_in_page = tablet.page_dead_count(page_idx, page.row_count);
                    if dead_in_page >= page.row_count {
                        continue;
                    }
                    let base = page_idx * PAX_PAGE_ROWS;
                    match pax_page_live_sel(
                        page,
                        dead_in_page,
                        |r| tablet.is_cold_deleted(base + r),
                        zone_preds,
                    ) {
                        PageSelResult::Empty => continue,
                        PageSelResult::AllLive => {
                            batches.push(pax_page_to_batch_direct(page, &col_types, None)?);
                        }
                        PageSelResult::Selected(sel) => {
                            batches.push(pax_page_to_batch_direct(page, &col_types, Some(sel))?);
                        }
                    }
                }
            }

            if tablet.hot_overlay.has_live() {
                let mut decode_err: Option<ZenonError> = None;
                tablet.hot_overlay.for_each_live(|_pk, payload| {
                    if decode_err.is_some() {
                        return;
                    }
                    match decode_tuple(schema, payload) {
                        Ok(row) => hot_rows.push(row),
                        Err(e) => decode_err = Some(e),
                    }
                });
                if let Some(e) = decode_err {
                    return Err(e);
                }
            }
        }

        if pruned_pages > 0 {
            self.metrics
                .pages_pruned
                .fetch_add(pruned_pages, Ordering::Relaxed);
        }

        for chunk in hot_rows.chunks(VECTOR_BATCH_SIZE) {
            batches.push(VectorBatch::from_rows(&col_types, chunk)?);
        }

        Ok(ZenonScanCursor {
            batches: batches.into_iter(),
        })
    }

    fn cooperative_yield(&self) {
        self.metrics.batches_yielded.fetch_add(1, Ordering::Relaxed);
    }

    fn insert_row(&mut self, _table_id: TableId, _row: Vec<Value>) -> Result<InsertOutcome> {
        Err(ZenonError::InvalidArg("read-only snapshot backend".into()))
    }

    fn update_row(
        &mut self,
        _table_id: TableId,
        _old_pk: &[Value],
        _new_row: Vec<Value>,
    ) -> Result<Vec<Value>> {
        Err(ZenonError::InvalidArg("read-only snapshot backend".into()))
    }

    fn delete_row(&mut self, _table_id: TableId, _pk: &[Value]) -> Result<bool> {
        Err(ZenonError::InvalidArg("read-only snapshot backend".into()))
    }

    fn exec_ddl(&mut self, _ddl: &DdlPlan) -> Result<String> {
        Err(ZenonError::InvalidArg("read-only snapshot backend".into()))
    }

    fn exec_tx(&mut self, _tx: &TxControlPlan) -> Result<TxExecResult> {
        Err(ZenonError::InvalidArg("read-only snapshot backend".into()))
    }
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
    plan_cache: PlanCache,
    row_desc_cache: HashMap<u64, PrebakedRowDesc>,
    active_tx: Option<TxId>,
    tx_dirty_tables: HashMap<TxId, HashSet<TableId>>,
    tx_dirty_keys: HashMap<TxId, Vec<(TableId, Vec<u8>)>>,
    session_vars: HashMap<String, String>,
    queries_executed: u64,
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

        Ok(Self {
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
            plan_cache: PlanCache::new(DEFAULT_PLAN_CACHE_CAP),
            row_desc_cache: HashMap::new(),
            active_tx: None,
            tx_dirty_tables: HashMap::new(),
            tx_dirty_keys: HashMap::new(),
            session_vars,
            queries_executed: 0,
            pre_agg_hits: Cell::new(0),
            pages_pruned: Cell::new(0),
            batches_yielded: Cell::new(0),
        })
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

    pub fn prebaked_row_desc(
        &mut self,
        cols: &[OutputCol],
        result_formats: &[FormatCode],
    ) -> &PrebakedRowDesc {
        prebaked_row_desc_cached(
            &mut self.row_desc_cache,
            self.catalog.epoch,
            cols,
            result_formats,
        )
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

    pub fn create_namespace(
        &mut self,
        name: &str,
        ns_id: Option<u32>,
        quota: NamespaceQuota,
    ) -> Result<NamespaceMeta> {
        let lower = name.to_ascii_lowercase();
        let now_ms = CoreClock::wall_ms();
        let meta = self
            .ns_mgr
            .registry
            .create_namespace(&lower, ns_id, quota, now_ms)?;
        self.catalog.epoch += 1;
        Ok(meta)
    }

    pub fn drop_namespace(&mut self, name: &str, if_exists: bool) -> Result<Option<NamespaceId>> {
        let lower = name.to_ascii_lowercase();
        let Some(meta) = self.ns_mgr.registry.get_by_name(&lower).cloned() else {
            if if_exists {
                return Ok(None);
            }
            return Err(ZenonError::NotFound(format!(
                "namespace '{name}' not found"
            )));
        };
        if meta.ns_id == SYSTEM_NS_ID || meta.ns_id == DEFAULT_NS_ID {
            return Err(ZenonError::InvalidArg(format!(
                "cannot drop protected namespace '{}'",
                meta.name
            )));
        }
        let target_ns = NamespaceId(meta.ns_id);
        let doomed_tables: Vec<TableId> = self
            .catalog
            .by_id
            .values()
            .filter(|s| s.tenant_id == target_ns)
            .map(|s| s.id)
            .collect();
        for tid in doomed_tables {
            if self.tx_mgr.table(tid).is_some() {
                let _ = self.tx_mgr.drop_table(tid);
            }
            if let Some(removed) = self.catalog.by_id.remove(&tid) {
                self.catalog
                    .by_name
                    .remove(&(target_ns, removed.name.to_ascii_lowercase()));
                for idx in removed.indexes {
                    self.catalog
                        .index_by_name
                        .remove(&(target_ns, idx.name.to_ascii_lowercase()));
                }
            }
            self.catalog.rollups.retain(|r| r.table_id != tid);
        }
        self.hibernated_ns.remove(&meta.ns_id);
        self.pax_table_id_maps.remove(&meta.ns_id);
        self.ns_ram_bytes.remove(&meta.ns_id);
        self.quota_overrides.remove(&meta.ns_id);
        self.ns_mgr.drop_namespace(&lower)?;
        self.catalog.epoch += 1;
        self.row_desc_cache.clear();
        self.persist_catalog()?;
        Ok(Some(target_ns))
    }

    pub fn list_namespaces(&self) -> Vec<NamespaceSnapshotEntry> {
        let mut list: Vec<NamespaceSnapshotEntry> = self
            .ns_mgr
            .registry
            .list_all()
            .into_iter()
            .map(|m| {
                let (state_str, ram_bytes, disk_bytes) = if m.ns_id == SYSTEM_NS_ID {
                    ("Active", 0, 0)
                } else if let Some(slot) = self.ns_mgr.active_slot(m.ns_id) {
                    (
                        "Active",
                        slot.ram_bytes,
                        slot.disk_bytes.max(m.pax_disk_bytes),
                    )
                } else {
                    let s = match m.state {
                        NamespaceState::Active => "Active",
                        NamespaceState::Dormant => "Dormant",
                        NamespaceState::Draining => "Draining",
                        NamespaceState::Dropped => "Dropped",
                    };
                    (s, 0, m.pax_disk_bytes)
                };
                NamespaceSnapshotEntry {
                    ns_id: m.ns_id,
                    name: m.name,
                    state: state_str.into(),
                    ram_bytes,
                    pax_disk_bytes: disk_bytes,
                }
            })
            .collect();
        list.sort_unstable_by_key(|e| e.ns_id);
        list
    }

    #[inline]
    pub fn namespace_id_by_name(&self, name: &str) -> Option<u32> {
        self.ns_mgr
            .registry
            .get_by_name(&name.to_ascii_lowercase())
            .map(|m| m.ns_id)
    }

    pub fn set_namespace_quota(&mut self, ns_id: NamespaceId, quota: NamespaceQuota) -> Result<()> {
        if self.ns_mgr.registry.get_by_id(ns_id.0).is_none() {
            return Err(ZenonError::NotFound(format!(
                "namespace {} not found",
                ns_id.0
            )));
        }
        self.quota_overrides.insert(ns_id.0, quota);
        Ok(())
    }

    pub fn collect_hibernation_candidates(&self, now_ms: u64, idle_evict_ms: u64) -> Vec<u32> {
        self.ns_mgr
            .collect_hibernation_candidates(now_ms, idle_evict_ms)
    }

    fn effective_ns_quota(&self, ns_id: NamespaceId) -> Result<NamespaceQuota> {
        if let Some(&q) = self.quota_overrides.get(&ns_id.0) {
            return Ok(q);
        }
        self.ns_mgr
            .registry
            .get_by_id(ns_id.0)
            .map(|m| m.quota)
            .ok_or_else(|| ZenonError::NotFound(format!("namespace {} not found", ns_id.0)))
    }

    fn check_ns_write_quota(&self, ns_id: NamespaceId, add_ram_bytes: u64) -> Result<()> {
        if ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "system namespace is read-only".into(),
            ));
        }
        let quota = self.effective_ns_quota(ns_id)?;
        let used_ram = self.ns_ram_bytes.get(&ns_id.0).copied().unwrap_or(0);
        if !check_quota_ram_asm(used_ram, add_ram_bytes, quota.max_ram_bytes) {
            return Err(ZenonError::QuotaExceeded(format!(
                "namespace {} ram quota exceeded ({used_ram} + {add_ram_bytes} > {})",
                ns_id.0, quota.max_ram_bytes
            )));
        }
        let meta = self.ns_mgr.registry.get_by_id(ns_id.0);
        let used_disk = self
            .ns_mgr
            .active_slot(ns_id.0)
            .map(|s| s.disk_bytes)
            .unwrap_or_else(|| meta.map_or(0, |m| m.pax_disk_bytes));
        if !check_quota_ram_asm(used_disk, 0, quota.max_disk_bytes) {
            return Err(ZenonError::QuotaExceeded(format!(
                "namespace {} disk quota exceeded ({used_disk} > {})",
                ns_id.0, quota.max_disk_bytes
            )));
        }
        Ok(())
    }

    fn add_ns_ram_usage(&mut self, ns_id: NamespaceId, delta: u64) {
        let entry = self.ns_ram_bytes.entry(ns_id.0).or_insert(0);
        *entry = entry.saturating_add(delta);
        self.ns_mgr.record_ram_usage(ns_id.0, *entry);
    }

    fn sub_ns_ram_usage(&mut self, ns_id: NamespaceId, delta: u64) {
        let entry = self.ns_ram_bytes.entry(ns_id.0).or_insert(0);
        *entry = entry.saturating_sub(delta);
        self.ns_mgr.record_ram_usage(ns_id.0, *entry);
    }

    pub fn ensure_namespace_active(&mut self, ns_id: NamespaceId) -> Result<bool> {
        if ns_id.is_system() {
            return Ok(false);
        }
        let now_ms = CoreClock::wall_ms();
        let was_active = self.ns_mgr.is_active(ns_id.0);
        let was_hibernated = self.hibernated_ns.contains(&ns_id.0);
        if was_active && !was_hibernated {
            let _ = self.ns_mgr.activate_lazy(ns_id.0, now_ms)?;
            return Ok(false);
        }

        let pax_tablets = {
            let slot = self.ns_mgr.activate_lazy(ns_id.0, now_ms)?;
            let (_, tablets) = slot.pax_store.load_all_tablets()?;
            tablets
        };

        let mut ns_schemas: Vec<TableSchema> = self
            .catalog
            .by_id
            .values()
            .filter(|s| s.tenant_id == ns_id)
            .cloned()
            .collect();
        ns_schemas.sort_by_key(|s| s.id);

        let id_map = self.pax_table_id_maps.get(&ns_id.0);
        let mut pax_by_table: HashMap<TableId, Vec<ColdPaxTablet>> = HashMap::new();
        for (tid, cold) in pax_tablets {
            let mapped = id_map
                .and_then(|m| m.get(&tid.0).copied())
                .map_or(tid, TableId);
            pax_by_table.entry(mapped).or_default().push(cold);
        }

        let mut restored_ram = 0u64;
        for schema in ns_schemas {
            let tid = schema.id;
            if self.tx_mgr.table(tid).is_none() {
                let mut base_schema = schema.clone();
                let indexes = std::mem::take(&mut base_schema.indexes);
                self.tx_mgr.create_table(base_schema)?;
                for idx in indexes {
                    self.tx_mgr.create_index(idx)?;
                }
                if let Some(tablets) = pax_by_table.remove(&tid) {
                    let tx_id = self.tx_mgr.begin_tx();
                    let mut inserted_any = false;
                    for cold in &tablets {
                        for page in &cold.pages {
                            for r in 0..page.row_count {
                                let row = page.decode_row(&schema, r);
                                self.tx_mgr.tx_put(tx_id, tid, row)?;
                                inserted_any = true;
                            }
                        }
                    }
                    if inserted_any {
                        self.tx_mgr.commit_tx_deferred(tx_id)?;
                        let _ = self.tx_mgr.seal_cold_tablets(tid)?;
                    } else {
                        let _ = self.tx_mgr.abort_tx(tx_id);
                    }
                }
                for rollup in &self.catalog.rollups {
                    if rollup.table_id == tid {
                        let _ = self.tx_mgr.create_rollup(rollup.clone());
                    }
                }
            }
            if let Some(store) = self.tx_mgr.table(tid) {
                restored_ram = restored_ram.saturating_add(estimate_table_store_ram(store));
            }
        }

        self.hibernated_ns.remove(&ns_id.0);
        self.ns_ram_bytes.insert(ns_id.0, restored_ram);
        self.ns_mgr.record_ram_usage(ns_id.0, restored_ram);
        if was_hibernated {
            self.persist_catalog()?;
        }
        Ok(true)
    }

    pub(crate) fn seal_namespace_pax(&mut self, ns_id: NamespaceId) -> Result<u64> {
        if ns_id.is_system() {
            return Ok(0);
        }
        let now_ms = CoreClock::wall_ms();
        let _ = self.ns_mgr.activate_lazy(ns_id.0, now_ms)?;

        let mut tids: Vec<TableId> = self
            .catalog
            .by_id
            .values()
            .filter(|s| s.tenant_id == ns_id)
            .map(|s| s.id)
            .collect();
        tids.sort_unstable();

        for &tid in &tids {
            if self.tx_mgr.table(tid).is_some() {
                let _ = self.tx_mgr.seal_cold_tablets(tid)?;
            }
        }
        self.flush_wal_group_commit()?;
        let checkpoint_lsn = self.wal_checkpoint_lsn();

        let mut sealed_refs: Vec<(TableId, &ColdPaxTablet)> = Vec::new();
        for &tid in &tids {
            let Some(store) = self.tx_mgr.table(tid) else {
                continue;
            };
            let mut table_tablets: Vec<&Tablet> = store.tablets_iter().collect();
            table_tablets.sort_unstable_by_key(|t| t.id);
            for tablet in table_tablets {
                if let Some(cold) = tablet.cold.as_deref() {
                    sealed_refs.push((tid, cold));
                }
            }
        }

        let disk_bytes = {
            let slot = self.ns_mgr.activate_lazy(ns_id.0, now_ms)?;
            let needs_commit = !sealed_refs.is_empty()
                || slot.pax_store.active_manifest().manifest_gen == 0
                || !slot.pax_store.active_manifest().entries.is_empty();
            if needs_commit {
                let manifest = slot
                    .pax_store
                    .commit_checkpoint(&sealed_refs, checkpoint_lsn)?;
                let total: u64 = manifest.entries.iter().map(|e| e.file_bytes).sum();
                slot.disk_bytes = total;
                self.ns_mgr.registry.update_disk_bytes(ns_id.0, total)?;
                total
            } else {
                slot.disk_bytes
            }
        };
        self.pax_table_id_maps.remove(&ns_id.0);
        self.persist_namespace_catalog(ns_id.0)?;
        Ok(disk_bytes)
    }

    fn persist_namespace_catalog(&self, ns_id: u32) -> Result<()> {
        if ns_id == SYSTEM_NS_ID {
            return Ok(());
        }
        let Some(meta) = self.ns_mgr.registry.get_by_id(ns_id) else {
            return Ok(());
        };
        let ns_dir = namespace_dir(&self.data_dir, ns_id);
        fs::create_dir_all(&ns_dir)?;

        let target_ns = NamespaceId(ns_id);
        let mut tables: Vec<TableSchema> = self
            .catalog
            .by_id
            .values()
            .filter(|s| s.tenant_id == target_ns)
            .cloned()
            .collect();
        tables.sort_by_key(|s| s.id);
        let tids: HashSet<TableId> = tables.iter().map(|s| s.id).collect();
        let rollups: Vec<RollupDef> = self
            .catalog
            .rollups
            .iter()
            .filter(|r| tids.contains(&r.table_id))
            .cloned()
            .collect();
        let mut pax_table_id_map: Vec<(u32, u32)> = self
            .pax_table_id_maps
            .get(&ns_id)
            .map(|m| m.iter().map(|(&k, &v)| (k, v)).collect())
            .unwrap_or_default();
        pax_table_id_map.sort_unstable();

        let doc = PersistedNamespaceCatalog {
            ns_id,
            ns_name: meta.name.clone(),
            tables,
            rollups,
            pax_table_id_map,
        };
        let bytes =
            serde_json::to_vec(&doc).map_err(|e| ZenonError::Io(std::io::Error::other(e)))?;
        atomic_write_file(&ns_dir.join(NS_CATALOG_FILE_NAME), &bytes)
    }

    pub fn hibernate_namespace(&mut self, ns_id: NamespaceId) -> Result<u64> {
        if ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "cannot hibernate system namespace".into(),
            ));
        }
        let now_ms = CoreClock::wall_ms();
        let mut tids: Vec<TableId> = self
            .catalog
            .by_id
            .values()
            .filter(|s| s.tenant_id == ns_id)
            .map(|s| s.id)
            .collect();
        tids.sort_unstable();

        for &tid in &tids {
            if self.tx_mgr.table(tid).is_some() {
                let _ = self.tx_mgr.seal_cold_tablets(tid)?;
            }
        }
        self.flush_wal_group_commit()?;
        let checkpoint_lsn = self.wal_checkpoint_lsn();

        let mut sealed_refs: Vec<(TableId, &ColdPaxTablet)> = Vec::new();
        for &tid in &tids {
            let Some(store) = self.tx_mgr.table(tid) else {
                continue;
            };
            let mut table_tablets: Vec<&Tablet> = store.tablets_iter().collect();
            table_tablets.sort_unstable_by_key(|t| t.id);
            for tablet in table_tablets {
                if let Some(cold) = tablet.cold.as_deref() {
                    sealed_refs.push((tid, cold));
                }
            }
        }

        let disk_bytes =
            self.ns_mgr
                .hibernate_namespace(ns_id.0, &sealed_refs, checkpoint_lsn, now_ms)?;

        for tid in tids {
            if self.tx_mgr.table(tid).is_some() {
                let _ = self.tx_mgr.drop_table(tid);
            }
        }
        self.hibernated_ns.insert(ns_id.0);
        self.ns_ram_bytes.insert(ns_id.0, 0);
        self.pax_table_id_maps.remove(&ns_id.0);
        self.persist_namespace_catalog(ns_id.0)?;
        self.persist_catalog()?;
        Ok(disk_bytes)
    }

    pub fn snapshot_namespace(&mut self, ns_id: NamespaceId, snap_name: &str) -> Result<PathBuf> {
        if ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "cannot snapshot system namespace".into(),
            ));
        }
        self.ensure_namespace_active(ns_id)?;
        let _ = self.seal_namespace_pax(ns_id)?;
        let now_ms = CoreClock::wall_ms();
        let snap_dir = self
            .ns_mgr
            .create_hardlink_snapshot(ns_id.0, snap_name, now_ms)?;
        let src_cat = namespace_dir(&self.data_dir, ns_id.0).join(NS_CATALOG_FILE_NAME);
        if src_cat.is_file() {
            let dst_cat = snap_dir.join(NS_CATALOG_FILE_NAME);
            fs::copy(&src_cat, &dst_cat)?;
            File::open(&dst_cat)?.sync_all()?;
        }
        Ok(snap_dir)
    }

    pub fn snapshot_namespace_hardlink(
        &mut self,
        ns_id: NamespaceId,
        snap_name: &str,
    ) -> Result<PathBuf> {
        self.snapshot_namespace(ns_id, snap_name)
    }

    pub fn list_namespace_snapshots(&self, ns_id: NamespaceId) -> Result<Vec<LocalSnapshotInfo>> {
        self.ns_mgr.list_snapshots(ns_id.0)
    }

    pub fn rollback_namespace_snapshot(
        &mut self,
        ns_id: NamespaceId,
        snap_name: &str,
    ) -> Result<u64> {
        if ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "cannot rollback system namespace".into(),
            ));
        }
        let now_ms = CoreClock::wall_ms();
        let ns_dir = namespace_dir(&self.data_dir, ns_id.0);
        let snap_cat_path = ns_dir
            .join("snapshots")
            .join(snap_name)
            .join(NS_CATALOG_FILE_NAME);
        let snap_catalog = if snap_cat_path.is_file() {
            let raw = fs::read(&snap_cat_path)?;
            Some(
                serde_json::from_slice::<PersistedNamespaceCatalog>(&raw).map_err(|e| {
                    ZenonError::Corruption(format!("corrupt snapshot {NS_CATALOG_FILE_NAME}: {e}"))
                })?,
            )
        } else {
            None
        };

        let restored_gen = self
            .ns_mgr
            .rollback_to_snapshot(ns_id.0, snap_name, now_ms)?;

        let existing_schemas: Vec<TableSchema> = self
            .catalog
            .by_id
            .values()
            .filter(|s| s.tenant_id == ns_id)
            .cloned()
            .collect();
        let existing_tids: HashSet<TableId> = existing_schemas.iter().map(|s| s.id).collect();
        let existing_rollups: Vec<RollupDef> = self
            .catalog
            .rollups
            .iter()
            .filter(|r| existing_tids.contains(&r.table_id))
            .cloned()
            .collect();

        for tid in &existing_tids {
            if self.tx_mgr.table(*tid).is_some() {
                let _ = self.tx_mgr.drop_table(*tid);
            }
            if let Some(removed) = self.catalog.by_id.remove(tid) {
                self.catalog
                    .by_name
                    .remove(&(ns_id, removed.name.to_ascii_lowercase()));
                for idx in removed.indexes {
                    self.catalog
                        .index_by_name
                        .remove(&(ns_id, idx.name.to_ascii_lowercase()));
                }
            }
        }
        self.catalog
            .rollups
            .retain(|r| !existing_tids.contains(&r.table_id));

        let (mut target_schemas, target_rollups, id_map) = match snap_catalog {
            Some(sc) => {
                let mut map = HashMap::with_capacity(sc.pax_table_id_map.len());
                for (src_id, dst_id) in sc.pax_table_id_map {
                    map.insert(src_id, dst_id);
                }
                (sc.tables, sc.rollups, map)
            }
            None => (existing_schemas, existing_rollups, HashMap::new()),
        };
        target_schemas.sort_by_key(|s| s.id);

        if id_map.is_empty() {
            self.pax_table_id_maps.remove(&ns_id.0);
        } else {
            self.pax_table_id_maps.insert(ns_id.0, id_map);
        }

        for schema in &target_schemas {
            self.catalog.next_table_id = self
                .catalog
                .next_table_id
                .max(schema.id.0.saturating_add(1));
            for idx in &schema.indexes {
                self.catalog.next_index_id =
                    self.catalog.next_index_id.max(idx.id.0.saturating_add(1));
            }
            self.catalog.insert_table(schema.clone());
        }
        for rollup in target_rollups {
            self.catalog.rollups.push(rollup);
        }

        let pax_tablets = {
            let slot = self.ns_mgr.activate_lazy(ns_id.0, now_ms)?;
            let (_, tablets) = slot.pax_store.load_all_tablets()?;
            tablets
        };
        let map_ref = self.pax_table_id_maps.get(&ns_id.0);
        let mut pax_by_table: HashMap<TableId, Vec<ColdPaxTablet>> = HashMap::new();
        for (tid, cold) in pax_tablets {
            let mapped = map_ref
                .and_then(|m| m.get(&tid.0).copied())
                .map_or(tid, TableId);
            pax_by_table.entry(mapped).or_default().push(cold);
        }

        let mut restored_ram = 0u64;
        for schema in &target_schemas {
            let tid = schema.id;
            let mut base_schema = schema.clone();
            let indexes = std::mem::take(&mut base_schema.indexes);
            self.tx_mgr.create_table(base_schema)?;
            for idx in indexes {
                self.tx_mgr.create_index(idx)?;
            }
            if let Some(tablets) = pax_by_table.remove(&tid) {
                let tx_id = self.tx_mgr.begin_tx();
                let mut inserted_any = false;
                for cold in &tablets {
                    for page in &cold.pages {
                        for r in 0..page.row_count {
                            let row = page.decode_row(schema, r);
                            self.tx_mgr.tx_put(tx_id, tid, row)?;
                            inserted_any = true;
                        }
                    }
                }
                if inserted_any {
                    self.tx_mgr.commit_tx_deferred(tx_id)?;
                    let _ = self.tx_mgr.seal_cold_tablets(tid)?;
                } else {
                    let _ = self.tx_mgr.abort_tx(tx_id);
                }
            }
            for rollup in &self.catalog.rollups {
                if rollup.table_id == tid {
                    let _ = self.tx_mgr.create_rollup(rollup.clone());
                }
            }
            if let Some(store) = self.tx_mgr.table(tid) {
                restored_ram = restored_ram.saturating_add(estimate_table_store_ram(store));
            }
        }

        self.hibernated_ns.remove(&ns_id.0);
        self.ns_ram_bytes.insert(ns_id.0, restored_ram);
        self.ns_mgr.record_ram_usage(ns_id.0, restored_ram);
        self.catalog.epoch += 1;
        self.row_desc_cache.clear();
        self.persist_namespace_catalog(ns_id.0)?;
        self.persist_catalog()?;
        Ok(restored_gen)
    }

    pub fn clone_namespace_snapshot(
        &mut self,
        src_ns_id: NamespaceId,
        snap_name: &str,
        dst_ns_name: &str,
    ) -> Result<NamespaceId> {
        if src_ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "cannot clone system namespace".into(),
            ));
        }
        let lower_dst = dst_ns_name.to_ascii_lowercase();
        let now_ms = CoreClock::wall_ms();

        let src_snap_cat_path = namespace_dir(&self.data_dir, src_ns_id.0)
            .join("snapshots")
            .join(snap_name)
            .join(NS_CATALOG_FILE_NAME);
        let (src_tables, src_rollups, src_pax_map) = if src_snap_cat_path.is_file() {
            let raw = fs::read(&src_snap_cat_path)?;
            let sc: PersistedNamespaceCatalog = serde_json::from_slice(&raw).map_err(|e| {
                ZenonError::Corruption(format!("corrupt snapshot {NS_CATALOG_FILE_NAME}: {e}"))
            })?;
            (sc.tables, sc.rollups, sc.pax_table_id_map)
        } else {
            let mut tables: Vec<TableSchema> = self
                .catalog
                .by_id
                .values()
                .filter(|s| s.tenant_id == src_ns_id)
                .cloned()
                .collect();
            tables.sort_by_key(|s| s.id);
            let tids: HashSet<TableId> = tables.iter().map(|s| s.id).collect();
            let rollups: Vec<RollupDef> = self
                .catalog
                .rollups
                .iter()
                .filter(|r| tids.contains(&r.table_id))
                .cloned()
                .collect();
            (tables, rollups, Vec::new())
        };

        let dst_ns_id =
            self.ns_mgr
                .clone_from_snapshot(src_ns_id.0, snap_name, &lower_dst, now_ms)?;
        let dst_ns = NamespaceId(dst_ns_id);

        let mut old_to_new_tid: HashMap<u32, u32> = HashMap::with_capacity(src_tables.len());
        let mut pax_id_map: HashMap<u32, u32> = HashMap::with_capacity(src_tables.len());
        for mut schema in src_tables {
            let src_tid = schema.id.0;
            let new_tid = TableId(self.catalog.next_table_id);
            self.catalog.next_table_id = self.catalog.next_table_id.saturating_add(1);
            schema.id = new_tid;
            schema.tenant_id = dst_ns;
            for idx in &mut schema.indexes {
                idx.id = IndexId(self.catalog.next_index_id);
                self.catalog.next_index_id = self.catalog.next_index_id.saturating_add(1);
                idx.table_id = new_tid;
            }
            old_to_new_tid.insert(src_tid, new_tid.0);
            pax_id_map.insert(src_tid, new_tid.0);
            self.catalog.insert_table(schema);
        }
        for (orig_pax_tid, intermediate_tid) in src_pax_map {
            if let Some(&new_tid) = old_to_new_tid.get(&intermediate_tid) {
                pax_id_map.insert(orig_pax_tid, new_tid);
            }
        }
        for mut rollup in src_rollups {
            if let Some(&new_tid) = old_to_new_tid.get(&rollup.table_id.0) {
                rollup.table_id = TableId(new_tid);
                self.catalog.rollups.push(rollup);
            }
        }

        if !pax_id_map.is_empty() {
            self.pax_table_id_maps.insert(dst_ns_id, pax_id_map);
        }
        self.hibernated_ns.insert(dst_ns_id);
        self.ns_ram_bytes.insert(dst_ns_id, 0);
        self.catalog.epoch += 1;
        self.persist_namespace_catalog(dst_ns_id)?;
        self.persist_catalog()?;
        Ok(dst_ns)
    }

    pub fn drop_namespace_snapshot(&self, ns_id: NamespaceId, snap_name: &str) -> Result<()> {
        if ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "cannot drop snapshot on system namespace".into(),
            ));
        }
        self.ns_mgr.drop_snapshot(ns_id.0, snap_name)
    }

    pub(crate) fn prepare_backup_snapshot_view(
        &mut self,
        backup_id: u64,
        namespace_filter: Option<NamespaceId>,
    ) -> Result<PreparedBackupView> {
        let now_ms = CoreClock::wall_ms();
        let snap_name = format!("__backup_{backup_id:016x}");
        let view_dir = self.data_dir.join(format!(".backup_view_{backup_id:016x}"));
        let _ = fs::remove_dir_all(&view_dir);
        fs::create_dir_all(&view_dir)?;

        let target_ns_ids: Vec<u32> = match namespace_filter {
            Some(ns) => {
                if self.ns_mgr.registry.get_by_id(ns.0).is_none() {
                    let _ = fs::remove_dir_all(&view_dir);
                    return Err(ZenonError::NotFound(format!(
                        "namespace {} not found",
                        ns.0
                    )));
                }
                if ns.is_system() {
                    Vec::new()
                } else {
                    vec![ns.0]
                }
            }
            None => self
                .ns_mgr
                .registry
                .list_all()
                .into_iter()
                .filter(|m| m.ns_id != SYSTEM_NS_ID)
                .map(|m| m.ns_id)
                .collect(),
        };

        let mut snapshotted_ns_ids = Vec::with_capacity(target_ns_ids.len());
        let prep_res: Result<()> = (|| {
            for &ns_id in &target_ns_ids {
                let ns = NamespaceId(ns_id);
                let is_hib = self.hibernated_ns.contains(&ns_id);
                let ns_cat = namespace_dir(&self.data_dir, ns_id).join(NS_CATALOG_FILE_NAME);
                if !(is_hib && ns_cat.is_file()) {
                    let _ = self.seal_namespace_pax(ns)?;
                }
                let snap_dir = self
                    .ns_mgr
                    .create_hardlink_snapshot(ns_id, &snap_name, now_ms)?;
                snapshotted_ns_ids.push(ns_id);

                let view_ns_dir = namespace_dir(&view_dir, ns_id);
                let view_pax_dir = view_ns_dir.join("pax");
                fs::create_dir_all(&view_pax_dir)?;

                if ns_cat.is_file() {
                    link_or_copy(&ns_cat, &view_ns_dir.join(NS_CATALOG_FILE_NAME))?;
                }

                let snap_manifest = snap_dir.join("manifest.bin");
                if snap_manifest.is_file() {
                    let mbytes = fs::read(&snap_manifest)?;
                    let manifest = decode_manifest(&mbytes)?;
                    let slot_name = if manifest.manifest_gen % 2 == 0 {
                        "manifest_a.bin"
                    } else {
                        "manifest_b.bin"
                    };
                    link_or_copy(&snap_manifest, &view_pax_dir.join(slot_name))?;
                    for entry in &manifest.entries {
                        let fname = format!("pax_{:016x}.pax", entry.pax_file_id);
                        link_or_copy(&snap_dir.join(&fname), &view_pax_dir.join(&fname))?;
                    }
                }
            }

            if namespace_filter.is_none() {
                for rel in ["namespaces/registry.bin", "identity.bin", "config.lkg.bin"] {
                    let src = self.data_dir.join(rel);
                    if src.is_file() {
                        let dst = view_dir.join(rel);
                        if let Some(p) = dst.parent() {
                            fs::create_dir_all(p)?;
                        }
                        link_or_copy(&src, &dst)?;
                    }
                }
            }
            if namespace_filter.is_none() || namespace_filter == Some(NamespaceId::SYSTEM) {
                let rel = "namespaces/00/00/ns_00000000/backup_profiles.bin";
                let src = self.data_dir.join(rel);
                if src.is_file() {
                    let dst = view_dir.join(rel);
                    if let Some(p) = dst.parent() {
                        fs::create_dir_all(p)?;
                    }
                    link_or_copy(&src, &dst)?;
                }
            }
            Ok(())
        })();

        if let Err(err) = prep_res {
            let _ = fs::remove_dir_all(&view_dir);
            self.cleanup_backup_snapshots(&snap_name, &snapshotted_ns_ids);
            return Err(err);
        }

        Ok(PreparedBackupView {
            view_dir,
            snap_name,
            snapshotted_ns_ids,
            checkpoint_lsn: self.wal_checkpoint_lsn().0,
            namespace_filter,
        })
    }

    pub(crate) fn cleanup_backup_snapshots(&self, snap_name: &str, ns_ids: &[u32]) {
        for &ns_id in ns_ids {
            let _ = self.ns_mgr.drop_snapshot(ns_id, snap_name);
        }
    }

    pub(crate) fn mount_restored_namespace(
        &mut self,
        ns_name: &str,
        archived_ns_id: u32,
        quota: NamespaceQuota,
        staged_ns_dir: &Path,
    ) -> Result<NamespaceId> {
        let lower = ns_name.to_ascii_lowercase();
        if lower == "system" || archived_ns_id == SYSTEM_NS_ID {
            return Err(ZenonError::InvalidArg(
                "cannot online-restore system namespace".into(),
            ));
        }

        let staged_cat_path = staged_ns_dir.join(NS_CATALOG_FILE_NAME);
        let staged_cat: PersistedNamespaceCatalog = if staged_cat_path.is_file() {
            let raw = fs::read(&staged_cat_path)?;
            serde_json::from_slice(&raw).map_err(|e| {
                ZenonError::Corruption(format!("corrupt restored {NS_CATALOG_FILE_NAME}: {e}"))
            })?
        } else {
            PersistedNamespaceCatalog {
                ns_id: archived_ns_id,
                ns_name: lower.clone(),
                tables: Vec::new(),
                rollups: Vec::new(),
                pax_table_id_map: Vec::new(),
            }
        };

        let now_ms = CoreClock::wall_ms();
        let mounted_ns_id = if let Some(existing) = self.ns_mgr.registry.get_by_name(&lower) {
            let existing_id = existing.ns_id;
            let existing_ns = NamespaceId(existing_id);
            let old_tids: Vec<TableId> = self
                .catalog
                .by_id
                .values()
                .filter(|s| s.tenant_id == existing_ns)
                .map(|s| s.id)
                .collect();
            for tid in old_tids {
                if self.tx_mgr.table(tid).is_some() {
                    let _ = self.tx_mgr.drop_table(tid);
                }
                if let Some(removed) = self.catalog.by_id.remove(&tid) {
                    self.catalog
                        .by_name
                        .remove(&(existing_ns, removed.name.to_ascii_lowercase()));
                    for idx in removed.indexes {
                        self.catalog
                            .index_by_name
                            .remove(&(existing_ns, idx.name.to_ascii_lowercase()));
                    }
                }
                self.catalog.rollups.retain(|r| r.table_id != tid);
            }
            let _ = self
                .ns_mgr
                .hibernate_namespace(existing_id, &[], Lsn(0), now_ms);
            existing_id
        } else {
            let req_id = if self.ns_mgr.registry.get_by_id(archived_ns_id).is_none() {
                Some(archived_ns_id)
            } else {
                None
            };
            self.ns_mgr
                .registry
                .create_namespace(&lower, req_id, quota, now_ms)?
                .ns_id
        };

        let dst_ns_dir = namespace_dir(&self.data_dir, mounted_ns_id);
        let dst_pax_dir = dst_ns_dir.join("pax");
        let _ = fs::remove_dir_all(&dst_pax_dir);
        fs::create_dir_all(&dst_pax_dir)?;

        let staged_pax_dir = staged_ns_dir.join("pax");
        if staged_pax_dir.is_dir() {
            for entry in fs::read_dir(&staged_pax_dir)? {
                let entry = entry?;
                let src = entry.path();
                if src.is_file() {
                    let dst = dst_pax_dir.join(entry.file_name());
                    if fs::rename(&src, &dst).is_err() {
                        fs::copy(&src, &dst)?;
                    }
                }
            }
        }

        let mounted_ns = NamespaceId(mounted_ns_id);
        let mut old_to_new_tid: HashMap<u32, u32> = HashMap::with_capacity(staged_cat.tables.len());
        let mut pax_id_map: HashMap<u32, u32> = HashMap::with_capacity(staged_cat.tables.len());
        for mut schema in staged_cat.tables {
            let src_tid = schema.id.0;
            let new_tid = TableId(self.catalog.next_table_id);
            self.catalog.next_table_id = self.catalog.next_table_id.saturating_add(1);
            schema.id = new_tid;
            schema.tenant_id = mounted_ns;
            for idx in &mut schema.indexes {
                idx.id = IndexId(self.catalog.next_index_id);
                self.catalog.next_index_id = self.catalog.next_index_id.saturating_add(1);
                idx.table_id = new_tid;
            }
            old_to_new_tid.insert(src_tid, new_tid.0);
            pax_id_map.insert(src_tid, new_tid.0);
            self.catalog.insert_table(schema);
        }
        for (orig_pax_tid, intermediate_tid) in staged_cat.pax_table_id_map {
            if let Some(&new_tid) = old_to_new_tid.get(&intermediate_tid) {
                pax_id_map.insert(orig_pax_tid, new_tid);
            }
        }
        for mut rollup in staged_cat.rollups {
            if let Some(&new_tid) = old_to_new_tid.get(&rollup.table_id.0) {
                rollup.table_id = TableId(new_tid);
                self.catalog.rollups.push(rollup);
            }
        }

        if !pax_id_map.is_empty() {
            self.pax_table_id_maps.insert(mounted_ns_id, pax_id_map);
        }
        self.hibernated_ns.insert(mounted_ns_id);
        self.ensure_namespace_active(mounted_ns)?;
        let _ = self.seal_namespace_pax(mounted_ns)?;
        self.catalog.epoch += 1;
        self.row_desc_cache.clear();
        self.persist_catalog()?;
        Ok(mounted_ns)
    }

    pub fn execute_sql_statement(
        &mut self,
        conn_tx: &mut Option<TxId>,
        sql: &str,
        params: &[Value],
    ) -> Result<ExecResult> {
        let outcome =
            self.execute_sql_statement_inner(NamespaceId::DEFAULT, conn_tx, sql, params, true)?;
        Ok(outcome.result)
    }

    pub(crate) fn execute_sql_statement_deferred(
        &mut self,
        ns_id: NamespaceId,
        conn_tx: &mut Option<TxId>,
        sql: &str,
        params: &[Value],
    ) -> Result<DeferredExecOutcome> {
        self.execute_sql_statement_inner(ns_id, conn_tx, sql, params, false)
    }

    pub(crate) fn flush_wal_group_commit(&mut self) -> Result<()> {
        self.tx_mgr.wal_mut().flush_group_commit(true)?;
        Ok(())
    }

    pub(crate) fn update_i64_deferred(
        &mut self,
        ns_id: NamespaceId,
        table_name: &str,
        pk: i64,
        delta: i64,
        col_idx: Option<u16>,
    ) -> Result<DeferredExecOutcome> {
        let reactivated = self.ensure_namespace_active(ns_id)?;
        self.check_ns_write_quota(ns_id, 64)?;
        let tid = lookup_catalog_table_id(&self.catalog.by_name, ns_id, table_name)
            .ok_or_else(|| ZenonError::NotFound(format!("table '{table_name}' not found")))?;
        let schema = self
            .catalog
            .by_id
            .get(&tid)
            .ok_or_else(|| ZenonError::NotFound(format!("table '{table_name}' not found")))?;
        let target_col = resolve_update_i64_col(schema, col_idx)?;
        let pk_col = *schema
            .layout
            .pk_cols
            .first()
            .ok_or_else(|| ZenonError::InvalidArg("table has no primary key".into()))?;
        let pk_val = match schema.cols[pk_col as usize].col_type {
            ColType::Int32 => Value::Int32(pk as i32),
            ColType::Timestamp => Value::Timestamp(pk),
            _ => Value::Int64(pk),
        };

        self.queries_executed += 1;
        let tx_id = self.tx_mgr.begin_tx();
        let existing = match self
            .tx_mgr
            .tx_get(tx_id, tid, std::slice::from_ref(&pk_val))
        {
            Ok(v) => v,
            Err(e) => {
                let _ = self.tx_mgr.abort_tx(tx_id);
                return Err(e);
            }
        };
        let Some(mut row) = existing else {
            let _ = self.tx_mgr.abort_tx(tx_id);
            return Ok(DeferredExecOutcome {
                result: ExecResult {
                    columns: Vec::new(),
                    rows: Vec::new(),
                    rows_affected: 0,
                    command_tag: "UPDATE 0".into(),
                    batches_yielded: 0,
                },
                wal_dirty: false,
                full_snapshot_rebuild: reactivated,
                dirty_keys: Vec::new(),
            });
        };

        match &mut row[target_col] {
            Value::Int64(v) => *v = v.wrapping_add(delta),
            Value::Int32(v) => *v = (*v as i64).wrapping_add(delta) as i32,
            Value::Timestamp(v) => *v = v.wrapping_add(delta),
            _ => {
                let _ = self.tx_mgr.abort_tx(tx_id);
                return Err(ZenonError::InvalidArg(
                    "target column is not an integer".into(),
                ));
            }
        }

        if let Err(e) = self.tx_mgr.tx_put(tx_id, tid, row) {
            let _ = self.tx_mgr.abort_tx(tx_id);
            return Err(e);
        }
        if let Err(e) = self.tx_mgr.commit_tx_deferred(tx_id) {
            let _ = self.tx_mgr.abort_tx(tx_id);
            return Err(e);
        }

        let mut pk_bytes = Vec::with_capacity(16);
        encode_key_into(&[pk_val], &mut pk_bytes);
        Ok(DeferredExecOutcome {
            result: ExecResult {
                columns: Vec::new(),
                rows: Vec::new(),
                rows_affected: 1,
                command_tag: "UPDATE 1".into(),
                batches_yielded: 0,
            },
            wal_dirty: true,
            full_snapshot_rebuild: reactivated,
            dirty_keys: vec![(tid, pk_bytes)],
        })
    }

    pub(crate) fn update_i64_to_sql(
        &self,
        ns_id: NamespaceId,
        table_name: &str,
        pk: i64,
        delta: i64,
        col_idx: Option<u16>,
    ) -> Result<(String, Vec<Value>)> {
        let tid = lookup_catalog_table_id(&self.catalog.by_name, ns_id, table_name)
            .ok_or_else(|| ZenonError::NotFound(format!("table '{table_name}' not found")))?;
        let schema = self
            .catalog
            .by_id
            .get(&tid)
            .ok_or_else(|| ZenonError::NotFound(format!("table '{table_name}' not found")))?;
        let target_col = resolve_update_i64_col(schema, col_idx)?;
        let pk_col = *schema
            .layout
            .pk_cols
            .first()
            .ok_or_else(|| ZenonError::InvalidArg("table has no primary key".into()))?;
        let col_name = &schema.cols[target_col].name;
        let pk_name = &schema.cols[pk_col as usize].name;
        let sql = format!(
            "UPDATE {} SET {col_name} = {col_name} + $2 WHERE {pk_name} = $1",
            schema.name
        );
        Ok((sql, vec![Value::Int64(pk), Value::Int64(delta)]))
    }

    pub(crate) fn table_id_by_name_in_ns(&self, ns_id: NamespaceId, name: &str) -> Option<u32> {
        self.catalog
            .table_by_name_in_ns(ns_id, name)
            .map(|s| s.id.0)
    }

    pub(crate) fn classify_sql(&mut self, ns_id: NamespaceId, sql: &str) -> SqlClusterKind {
        let trimmed = strip_trailing_semis(sql);
        if trimmed.is_empty()
            || try_probe_query_common(trimmed, None, self.tx_mgr.hlc().current()).is_some()
            || self.try_select_rollup(ns_id, trimmed).is_some()
        {
            return SqlClusterKind::ReadOnly;
        }
        let view = NsCatalogView {
            ns_id,
            catalog: &self.catalog,
        };
        match plan_sql_cached(&view, &mut self.plan_cache, trimmed) {
            Ok(compiled) => match &compiled.plan {
                PhysicalPlan::TxControl(TxControlPlan::Begin { .. }) => SqlClusterKind::TxBegin,
                PhysicalPlan::TxControl(TxControlPlan::Commit) => SqlClusterKind::TxCommit,
                PhysicalPlan::TxControl(TxControlPlan::Rollback) => SqlClusterKind::TxRollback,
                PhysicalPlan::TxControl(TxControlPlan::Set { .. } | TxControlPlan::Show { .. }) => {
                    SqlClusterKind::ReadOnly
                }
                plan if is_read_only_plan(plan) => SqlClusterKind::ReadOnly,
                _ => SqlClusterKind::Mutating,
            },
            Err(_) => match parse_sql(trimmed) {
                Ok(Statement::ShowRoles | Statement::ShowUsers | Statement::ShowNamespaces) => {
                    SqlClusterKind::ReadOnly
                }
                Ok(
                    Statement::CreateRole(_)
                    | Statement::DropRole(_)
                    | Statement::CreateUser(_)
                    | Statement::DropUser { .. }
                    | Statement::Grant(_)
                    | Statement::Revoke(_)
                    | Statement::ResetPassword { .. }
                    | Statement::CreateNamespace(_)
                    | Statement::DropNamespace { .. }
                    | Statement::BindUserNamespace { .. }
                    | Statement::UnbindUserNamespace { .. },
                ) => SqlClusterKind::Mutating,
                _ if looks_like_write_sql(trimmed) => SqlClusterKind::Mutating,
                _ => SqlClusterKind::ReadOnly,
            },
        }
    }

    fn execute_sql_statement_inner(
        &mut self,
        ns_id: NamespaceId,
        conn_tx: &mut Option<TxId>,
        sql: &str,
        params: &[Value],
        sync_wal: bool,
    ) -> Result<DeferredExecOutcome> {
        let trimmed = strip_trailing_semis(sql);
        if trimmed.is_empty() {
            return Ok(DeferredExecOutcome {
                result: ExecResult {
                    columns: Vec::new(),
                    rows: Vec::new(),
                    rows_affected: 0,
                    command_tag: String::new(),
                    batches_yielded: 0,
                },
                wal_dirty: false,
                full_snapshot_rebuild: false,
                dirty_keys: Vec::new(),
            });
        }

        self.queries_executed += 1;

        if let Some(probe_res) =
            try_probe_query_common(trimmed, *conn_tx, self.tx_mgr.hlc().current())
        {
            return Ok(DeferredExecOutcome {
                result: probe_res,
                wal_dirty: false,
                full_snapshot_rebuild: false,
                dirty_keys: Vec::new(),
            });
        }

        let reactivated = if !ns_id.is_system() {
            self.ensure_namespace_active(ns_id)?
        } else {
            false
        };

        if let Some(rollup_res) = self.try_select_rollup(ns_id, trimmed) {
            return Ok(DeferredExecOutcome {
                result: rollup_res?,
                wal_dirty: false,
                full_snapshot_rebuild: reactivated,
                dirty_keys: Vec::new(),
            });
        }

        let view = NsCatalogView {
            ns_id,
            catalog: &self.catalog,
        };
        let compiled = match plan_sql_cached(&view, &mut self.plan_cache, trimmed) {
            Ok(c) => c,
            Err(e) => {
                if let Some(set_res) = try_lenient_set_map(&mut self.session_vars, trimmed) {
                    return Ok(DeferredExecOutcome {
                        result: set_res,
                        wal_dirty: false,
                        full_snapshot_rebuild: reactivated,
                        dirty_keys: Vec::new(),
                    });
                }
                return Err(e);
            }
        };

        let prev_ns = self.active_ns;
        self.active_ns = ns_id;
        let res = self.execute_compiled_inner(conn_tx, &compiled, params, sync_wal);
        self.active_ns = prev_ns;
        res.map(|mut outcome| {
            outcome.full_snapshot_rebuild |= reactivated;
            outcome
        })
    }

    fn execute_compiled_inner(
        &mut self,
        conn_tx: &mut Option<TxId>,
        compiled: &CompiledPlan,
        params: &[Value],
        sync_wal: bool,
    ) -> Result<DeferredExecOutcome> {
        match &compiled.plan {
            PhysicalPlan::TxControl(tx_ctrl) => match tx_ctrl {
                TxControlPlan::Begin { .. } => {
                    if conn_tx.is_none() {
                        *conn_tx = Some(self.tx_mgr.begin_tx());
                    }
                    Ok(DeferredExecOutcome {
                        result: ExecResult {
                            columns: Vec::new(),
                            rows: Vec::new(),
                            rows_affected: 0,
                            command_tag: "BEGIN".into(),
                            batches_yielded: 0,
                        },
                        wal_dirty: false,
                        full_snapshot_rebuild: false,
                        dirty_keys: Vec::new(),
                    })
                }
                TxControlPlan::Commit => {
                    let mut wal_dirty = false;
                    let mut dirty_keys = Vec::new();
                    if let Some(tx_id) = conn_tx.take() {
                        self.tx_dirty_tables.remove(&tx_id);
                        dirty_keys = self.tx_dirty_keys.remove(&tx_id).unwrap_or_default();
                        if sync_wal {
                            self.tx_mgr.commit_tx(tx_id)?;
                        } else {
                            self.tx_mgr.commit_tx_deferred(tx_id)?;
                            wal_dirty = !dirty_keys.is_empty();
                        }
                    }
                    Ok(DeferredExecOutcome {
                        result: ExecResult {
                            columns: Vec::new(),
                            rows: Vec::new(),
                            rows_affected: 0,
                            command_tag: "COMMIT".into(),
                            batches_yielded: 0,
                        },
                        wal_dirty,
                        full_snapshot_rebuild: false,
                        dirty_keys,
                    })
                }
                TxControlPlan::Rollback => {
                    if let Some(tx_id) = conn_tx.take() {
                        self.tx_dirty_tables.remove(&tx_id);
                        self.tx_dirty_keys.remove(&tx_id);
                        let _ = self.tx_mgr.abort_tx(tx_id);
                    }
                    Ok(DeferredExecOutcome {
                        result: ExecResult {
                            columns: Vec::new(),
                            rows: Vec::new(),
                            rows_affected: 0,
                            command_tag: "ROLLBACK".into(),
                            batches_yielded: 0,
                        },
                        wal_dirty: false,
                        full_snapshot_rebuild: false,
                        dirty_keys: Vec::new(),
                    })
                }
                _ => {
                    let r = self.exec_tx(tx_ctrl)?;
                    let count = r.rows.len() as u64;
                    Ok(DeferredExecOutcome {
                        result: ExecResult {
                            columns: r.columns,
                            rows: r.rows,
                            rows_affected: count,
                            command_tag: r.command_tag,
                            batches_yielded: 0,
                        },
                        wal_dirty: false,
                        full_snapshot_rebuild: false,
                        dirty_keys: Vec::new(),
                    })
                }
            },
            PhysicalPlan::Ddl(_) => {
                let result = execute_plan(self, &compiled.plan, params)?;
                Ok(DeferredExecOutcome {
                    result,
                    wal_dirty: false,
                    full_snapshot_rebuild: true,
                    dirty_keys: Vec::new(),
                })
            }
            _ => {
                let (tx_id, auto_commit) = match *conn_tx {
                    Some(tx) => (tx, false),
                    None => (self.tx_mgr.begin_tx(), true),
                };
                self.active_tx = Some(tx_id);
                let exec_res = execute_plan(self, &compiled.plan, params);
                self.active_tx = None;

                if auto_commit {
                    self.tx_dirty_tables.remove(&tx_id);
                    let dirty_keys = self.tx_dirty_keys.remove(&tx_id).unwrap_or_default();
                    match exec_res {
                        Ok(res) => {
                            let wal_dirty = if sync_wal {
                                self.tx_mgr.commit_tx(tx_id)?;
                                false
                            } else {
                                self.tx_mgr.commit_tx_deferred(tx_id)?;
                                !dirty_keys.is_empty()
                            };
                            Ok(DeferredExecOutcome {
                                result: res,
                                wal_dirty,
                                full_snapshot_rebuild: false,
                                dirty_keys,
                            })
                        }
                        Err(e) => {
                            let _ = self.tx_mgr.abort_tx(tx_id);
                            Err(e)
                        }
                    }
                } else {
                    Ok(DeferredExecOutcome {
                        result: exec_res?,
                        wal_dirty: false,
                        full_snapshot_rebuild: false,
                        dirty_keys: Vec::new(),
                    })
                }
            }
        }
    }

    pub(crate) fn build_read_snapshot(&self) -> ReadSnapshot {
        let mut tables = HashMap::with_capacity(self.catalog.by_id.len());
        for &tid in self.catalog.by_id.keys() {
            if let Some(store) = self.tx_mgr.table(tid) {
                tables.insert(tid, Arc::new(TableSnapshot::from_store(store)));
            }
        }
        let mut rollups = HashMap::with_capacity(self.catalog.rollups.len());
        for def in &self.catalog.rollups {
            if let Some(rstore) = self.tx_mgr.rollup(&def.name)
                && let Some(schema) = self.catalog.by_id.get(&def.table_id)
            {
                rollups.insert(
                    (schema.tenant_id, def.name.clone()),
                    Arc::new(RollupSnapshot {
                        def: def.clone(),
                        groups: rstore.query_all(),
                    }),
                );
            }
        }
        let namespaces = self.list_namespaces();
        let mut ns_by_name = HashMap::with_capacity(namespaces.len());
        let mut active_namespaces = HashSet::with_capacity(namespaces.len());
        for entry in &namespaces {
            ns_by_name.insert(entry.name.clone(), entry.ns_id);
            if entry.state == "Active" {
                active_namespaces.insert(entry.ns_id);
            }
        }
        ReadSnapshot {
            by_name: self.catalog.by_name.clone(),
            tables,
            rollups,
            ns_by_name,
            namespaces,
            active_namespaces,
            wal_checkpoint_lsn: self.wal_checkpoint_lsn().0,
            pax_checkpoint_lsn: self.pax_checkpoint_lsn().0,
            pax_manifest_gen: self.pax_manifest_gen(),
            epoch: self.catalog.epoch,
            last_tx_id: self.tx_mgr.hlc().current(),
        }
    }

    pub(crate) fn apply_dirty_keys_to_snapshot(
        &self,
        base: &ReadSnapshot,
        dirty_keys: &[(TableId, Vec<u8>)],
    ) -> ReadSnapshot {
        if dirty_keys.is_empty() {
            let mut next = base.clone();
            next.last_tx_id = self.tx_mgr.hlc().current();
            return next;
        }

        let mut next = base.clone();
        next.last_tx_id = self.tx_mgr.hlc().current();

        let mut grouped: HashMap<TableId, Vec<&[u8]>> = HashMap::new();
        for (tid, pk) in dirty_keys {
            grouped.entry(*tid).or_default().push(pk.as_slice());
        }

        for (table_id, pks) in grouped {
            let Some(store) = self.tx_mgr.table(table_id) else {
                continue;
            };
            let needs_full = match next.tables.get(&table_id) {
                None => true,
                Some(ts) => ts.buckets != store.buckets || ts.tablets.len() != store.tablet_count(),
            };
            if needs_full {
                next.tables
                    .insert(table_id, Arc::new(TableSnapshot::from_store(store)));
                continue;
            }

            let table_arc = next.tables.get_mut(&table_id).unwrap();
            let table_snap = Arc::make_mut(table_arc);
            let has_indexes = !table_snap.schema.indexes.is_empty();
            let mut seen_pks: HashSet<&[u8]> = HashSet::with_capacity(pks.len());

            for pk_bytes in pks {
                if !seen_pks.insert(pk_bytes) {
                    continue;
                }
                let old_row = if has_indexes {
                    table_snap.lookup_pk_bytes(pk_bytes).ok().flatten()
                } else {
                    None
                };

                let target_tid = find_tablet_for_pk(store, pk_bytes);
                let Some(tablet_id) = target_tid else {
                    continue;
                };
                let Some(src_tablet) = store.tablet(tablet_id) else {
                    continue;
                };

                let latest_val = if let Some((meta, payload)) = src_tablet.hot.get_raw(pk_bytes) {
                    if meta.deleted {
                        Some(None)
                    } else {
                        Some(Some(payload.to_vec()))
                    }
                } else if let Some((meta, payload)) = src_tablet.delta.overlay.get_raw(pk_bytes) {
                    if meta.deleted {
                        Some(None)
                    } else {
                        Some(Some(payload.to_vec()))
                    }
                } else {
                    None
                };

                let new_row = if has_indexes {
                    match &latest_val {
                        Some(Some(payload)) => decode_tuple(&table_snap.schema, payload).ok(),
                        Some(None) => None,
                        None => None,
                    }
                } else {
                    None
                };

                if let Some(tab_arc) = table_snap.tablets.get_mut(&tablet_id) {
                    let cold_changed = match (&tab_arc.cold, &src_tablet.cold) {
                        (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
                        (None, None) => false,
                        _ => true,
                    };
                    if cold_changed {
                        *tab_arc = Arc::new(TabletSnapshot::from_tablet(src_tablet));
                    } else if let Some(val) = latest_val {
                        let tab = Arc::make_mut(tab_arc);
                        if let Some((_, _, global_idx)) =
                            tab.cold.as_ref().and_then(|c| c.find_row_by_key(pk_bytes))
                            && src_tablet.delta.is_deleted(global_idx)
                        {
                            tab.mark_cold_deleted(global_idx);
                        }
                        tab.hot_overlay.upsert(pk_bytes.to_vec(), val);
                    }
                }

                if has_indexes {
                    for idx in &table_snap.schema.indexes {
                        let old_prefix = old_row.as_ref().map(|r| extract_key_bytes(&idx.cols, r));
                        let new_prefix = new_row.as_ref().map(|r| extract_key_bytes(&idx.cols, r));
                        if old_prefix == new_prefix {
                            continue;
                        }
                        if let Some(idx_arc) = table_snap.indexes.get_mut(&idx.id) {
                            let idx_map = Arc::make_mut(idx_arc);
                            if let Some(op) = old_prefix
                                && let Some(list) = idx_map.get_mut(&op)
                            {
                                list.retain(|k| k.as_slice() != pk_bytes);
                                if list.is_empty() {
                                    idx_map.remove(&op);
                                }
                            }
                            if let Some(np) = new_prefix {
                                let list = idx_map.entry(np).or_default();
                                if !list.iter().any(|k| k.as_slice() == pk_bytes) {
                                    list.push(pk_bytes.to_vec());
                                }
                            }
                        }
                    }
                }
            }

            table_snap.pre_aggregates = None;
        }

        if !self.catalog.rollups.is_empty() {
            for def in &self.catalog.rollups {
                if let Some(rstore) = self.tx_mgr.rollup(&def.name)
                    && let Some(schema) = self.catalog.by_id.get(&def.table_id)
                {
                    next.rollups.insert(
                        (schema.tenant_id, def.name.clone()),
                        Arc::new(RollupSnapshot {
                            def: def.clone(),
                            groups: rstore.query_all(),
                        }),
                    );
                }
            }
        }
        next.wal_checkpoint_lsn = self.wal_checkpoint_lsn().0;
        next.pax_checkpoint_lsn = self.pax_checkpoint_lsn().0;
        next.pax_manifest_gen = self.pax_manifest_gen();
        next.namespaces = self.list_namespaces();

        next
    }

    pub fn seal_table(&mut self, table_name: &str) -> Result<usize> {
        let tid = self
            .catalog
            .table_by_name_in_ns(self.active_ns, table_name)
            .ok_or_else(|| ZenonError::NotFound(format!("table '{table_name}' not found")))?
            .id;
        self.tx_mgr.seal_cold_tablets(tid)
    }

    pub fn seal_all_tables(&mut self) -> Result<usize> {
        let tids: Vec<TableId> = self.catalog.by_id.keys().copied().collect();
        let mut total = 0usize;
        for tid in tids {
            if self.tx_mgr.table(tid).is_some() {
                total += self.tx_mgr.seal_cold_tablets(tid)?;
            }
        }
        Ok(total)
    }

    pub fn seal_tables_above_threshold(&mut self, hot_row_threshold: usize) -> Result<usize> {
        let tids: Vec<TableId> = self.catalog.by_id.keys().copied().collect();
        let mut total = 0usize;
        for tid in tids {
            let hot_rows: usize = self
                .tx_mgr
                .table(tid)
                .map(|s| s.tablets_iter().map(|t| t.hot.len()).sum())
                .unwrap_or(0);
            if hot_rows >= hot_row_threshold && hot_row_threshold > 0 {
                total += self.tx_mgr.seal_cold_tablets(tid)?;
            }
        }
        Ok(total)
    }

    pub fn run_shadow_maintenance(&mut self) -> Result<MaintenanceReport> {
        self.tx_mgr.run_shadow_maintenance()
    }

    pub(crate) fn run_maintenance_without_wal_gc(&mut self) -> Result<MaintenanceReport> {
        self.tx_mgr.run_maintenance_without_wal_gc()
    }

    pub(crate) fn seal_and_checkpoint_pax(
        &mut self,
        hot_row_threshold: Option<usize>,
    ) -> Result<SealCheckpointOutcome> {
        let sealed_count = match hot_row_threshold {
            None => self.seal_all_tables()?,
            Some(threshold) => {
                let mut sealed = self.seal_tables_above_threshold(threshold)?;
                if sealed > 0 {
                    sealed += self.seal_dirty_cold_tables()?;
                }
                sealed
            }
        };

        let should_commit = self.pax_store.is_some()
            && (sealed_count > 0
                || hot_row_threshold.is_none()
                    && (self.pax_manifest_gen() == 0
                        || self.wal_checkpoint_lsn() > self.pax_checkpoint_lsn()));
        let checkpoint_lsn = if should_commit {
            let ckpt = self.commit_pax_checkpoint()?;
            let active_user_ns: Vec<u32> = self
                .ns_mgr
                .registry
                .list_all()
                .into_iter()
                .filter(|m| m.ns_id != SYSTEM_NS_ID && self.ns_mgr.is_active(m.ns_id))
                .map(|m| m.ns_id)
                .collect();
            for ns_id in active_user_ns {
                let _ = self.seal_namespace_pax(NamespaceId(ns_id));
            }
            ckpt
        } else {
            None
        };

        Ok(SealCheckpointOutcome {
            sealed_count,
            checkpoint_lsn,
        })
    }

    pub(crate) fn seal_single_tablet_and_checkpoint(
        &mut self,
        table_id: TableId,
        tablet_id: TabletId,
    ) -> Result<(bool, Option<Lsn>)> {
        let sealed = self.tx_mgr.seal_single_tablet(table_id, tablet_id)?;
        if !sealed {
            return Ok((false, None));
        }
        let _ = self.seal_dirty_cold_tables()?;
        let ckpt = self.commit_pax_checkpoint()?;
        Ok((true, ckpt))
    }

    pub(crate) fn repack_single_tablet_and_checkpoint(
        &mut self,
        table_id: TableId,
        tablet_id: TabletId,
    ) -> Result<(bool, Option<Lsn>)> {
        let repacked = self.tx_mgr.repack_single_tablet(table_id, tablet_id)?;
        if !repacked {
            return Ok((false, None));
        }
        let _ = self.seal_dirty_cold_tables()?;
        let ckpt = self.commit_pax_checkpoint()?;
        Ok((true, ckpt))
    }

    pub(crate) fn commit_pax_checkpoint(&mut self) -> Result<Option<Lsn>> {
        if self.pax_store.is_none() {
            return Ok(None);
        }
        self.flush_wal_group_commit()?;
        let checkpoint_lsn = self.wal_checkpoint_lsn();

        let mut tids: Vec<TableId> = self.catalog.by_id.keys().copied().collect();
        tids.sort_unstable();

        let mut sealed_refs: Vec<(TableId, &ColdPaxTablet)> = Vec::new();
        for tid in &tids {
            let Some(store) = self.tx_mgr.table(*tid) else {
                continue;
            };
            let mut table_tablets: Vec<&Tablet> = store.tablets_iter().collect();
            table_tablets.sort_unstable_by_key(|t| t.id);
            for tablet in table_tablets {
                let is_dirty = !tablet.hot.is_empty()
                    || !tablet.delta.overlay.is_empty()
                    || tablet.delta.dead_count() > 0;
                if let Some(cold) = tablet.cold.as_deref() {
                    if is_dirty {
                        return Ok(None);
                    }
                    sealed_refs.push((*tid, cold));
                }
            }
        }
        if sealed_refs.is_empty() {
            return Ok(None);
        }

        let Some(store) = self.pax_store.as_mut() else {
            return Ok(None);
        };
        let manifest = store.commit_checkpoint(&sealed_refs, checkpoint_lsn)?;
        Ok(Some(manifest.checkpoint_lsn))
    }

    pub(crate) fn reclaim_wal_for_active_manifest(&mut self, requested_lsn: Lsn) -> Result<usize> {
        let Some(store) = self.pax_store.as_ref() else {
            return Ok(0);
        };
        let manifest = store.active_manifest();
        if manifest.manifest_gen == 0 || manifest.entries.is_empty() {
            return Ok(0);
        }
        let effective_lsn = requested_lsn.min(manifest.checkpoint_lsn);
        if effective_lsn.0 == 0 {
            return Ok(0);
        }

        let mut persisted_by_table: HashMap<TableId, usize> = HashMap::new();
        let mut persisted_tablets: Vec<(TableId, TabletId)> =
            Vec::with_capacity(manifest.entries.len());
        for entry in &manifest.entries {
            *persisted_by_table.entry(entry.table_id).or_insert(0) += 1;
            persisted_tablets.push((entry.table_id, entry.tablet_id));
        }

        let mut persisted_tables: Vec<TableId> = Vec::new();
        for (table_id, count) in persisted_by_table {
            if let Some(tstore) = self.tx_mgr.table(table_id)
                && tstore.tablet_count() == count
            {
                persisted_tables.push(table_id);
            }
        }

        self.tx_mgr
            .reclaim_wal_before(effective_lsn, &persisted_tables, &persisted_tablets)
    }

    fn seal_dirty_cold_tables(&mut self) -> Result<usize> {
        let tids: Vec<TableId> = self.catalog.by_id.keys().copied().collect();
        let mut total = 0usize;
        for tid in tids {
            let has_dirty_cold = self.tx_mgr.table(tid).is_some_and(|s| {
                s.tablets_iter().any(|t| {
                    t.cold.is_some()
                        && (!t.hot.is_empty()
                            || !t.delta.overlay.is_empty()
                            || t.delta.dead_count() > 0)
                })
            });
            if has_dirty_cold {
                total += self.tx_mgr.seal_cold_tablets(tid)?;
            }
        }
        Ok(total)
    }

    pub fn capture_snapshot(&mut self, name: &str) -> Result<CowSnapshotManifest> {
        let manifest = self.tx_mgr.capture_snapshot();
        self.persist_snapshot(name, &manifest)?;
        Ok(manifest)
    }

    pub fn query_rollup(&self, name: &str) -> Result<Vec<(Vec<Value>, PreAggregates)>> {
        self.tx_mgr.query_rollup(name)
    }

    pub fn stats(&self) -> EngineStats {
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
        }
    }

    fn persist_catalog(&self) -> Result<()> {
        let payload = serde_json::to_vec_pretty(&self.catalog.to_persisted(&self.hibernated_ns))
            .map_err(|e| ZenonError::Io(std::io::Error::other(e)))?;
        atomic_write_file(&self.data_dir.join("catalog.json"), &payload)
    }

    fn persist_snapshot(&self, name: &str, manifest: &CowSnapshotManifest) -> Result<()> {
        let snap_dir = self.data_dir.join("snapshots");
        fs::create_dir_all(&snap_dir)?;
        let safe_name: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let filename = if safe_name.is_empty() {
            format!("snapshot_{}.json", manifest.snapshot_id)
        } else {
            format!("{safe_name}.json")
        };
        let json = manifest.to_json()?;
        atomic_write_file(&snap_dir.join(filename), json.as_bytes())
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

impl<E: StorageEnv> CatalogProvider for ZenonEngine<E> {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.catalog.table_by_name_in_ns(self.active_ns, name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.catalog.table_by_id(id)
    }

    fn schema_epoch(&self) -> u64 {
        self.catalog.schema_epoch()
    }

    fn namespace_id(&self) -> u32 {
        self.active_ns.0
    }
}

impl<E: StorageEnv> QueryBackend for ZenonEngine<E> {
    type ScanCursor<'a>
        = ZenonScanCursor
    where
        Self: 'a;

    fn pre_aggregates(&self, table_id: TableId, col_idx: Option<u16>) -> Option<PreAggregates> {
        let tx_id = self.active_tx?;
        let idx = col_idx.unwrap_or(0) as usize;
        let pa = self.tx_mgr.tx_pre_aggregates(tx_id, table_id, idx)?;
        self.pre_agg_hits.set(self.pre_agg_hits.get() + 1);
        Some(pa)
    }

    fn pk_lookup(&self, table_id: TableId, pk_values: &[Value]) -> Result<Option<Vec<Value>>> {
        let tx_id = self
            .active_tx
            .ok_or_else(|| ZenonError::InvalidArg("no active tx for pk_lookup".into()))?;
        self.tx_mgr.tx_get(tx_id, table_id, pk_values)
    }

    fn index_lookup(
        &self,
        table_id: TableId,
        index_id: IndexId,
        _is_local: bool,
        _bucket: Option<BucketId>,
        key_values: &[Value],
    ) -> Result<Vec<Vec<Value>>> {
        let tx_id = self
            .active_tx
            .ok_or_else(|| ZenonError::InvalidArg("no active tx for index_lookup".into()))?;
        self.tx_mgr
            .tx_lookup_index(tx_id, table_id, index_id, key_values)
    }

    fn open_scan<'a>(
        &'a self,
        table_id: TableId,
        bucket: Option<BucketId>,
        zone_preds: &[EvaluatedZonePred],
    ) -> Result<Self::ScanCursor<'a>> {
        let tx_id = self
            .active_tx
            .ok_or_else(|| ZenonError::InvalidArg("no active tx for open_scan".into()))?;
        let store = self
            .tx_mgr
            .table(table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?;
        let schema = &store.schema;
        let col_types: Vec<ColType> = schema.cols.iter().map(|c| c.col_type).collect();

        let target_tablets: Vec<&Tablet> = match bucket {
            Some(b) => {
                let mut v = Vec::new();
                if let Some(brt) = store.buckets.get(b.0 as usize) {
                    for r in &brt.ranges {
                        if let Some(t) = store.tablet(r.tablet_id) {
                            v.push(t);
                        }
                    }
                }
                v
            }
            None => store.tablets_iter().collect(),
        };

        let snap = self.tx_mgr.tx_table().snapshot(tx_id);
        let can_use_direct_pax = !self.tx_has_pending_writes(tx_id, table_id)
            && snap.active_txs.is_empty()
            && !target_tablets.is_empty()
            && target_tablets.iter().all(|t| {
                t.cold.as_ref().is_none_or(|c| c.all_visible)
                    && t.max_mutating_tx() <= snap.read_ts
                    && !t.hot.has_unresolved_intents()
                    && !t.delta.overlay.has_unresolved_intents()
            });

        let mut batches = Vec::new();
        if can_use_direct_pax {
            let mut hot_rows: Vec<Vec<Value>> = Vec::new();
            for tablet in target_tablets {
                if let Some(cold) = tablet.cold.as_ref() {
                    for (page_idx, page) in cold.pages.iter().enumerate() {
                        if page.row_count == 0 {
                            continue;
                        }
                        let pruned = zone_preds
                            .iter()
                            .any(|zp| !zp.may_match(&page.zone_maps[zp.col_idx as usize]));
                        if pruned {
                            self.pages_pruned.set(self.pages_pruned.get() + 1);
                            continue;
                        }
                        let base = page_idx * PAX_PAGE_ROWS;
                        let dead_in_page = if tablet.delta.dead_count() == 0 {
                            0
                        } else {
                            let mut d = 0usize;
                            for r in 0..page.row_count {
                                if tablet.delta.is_deleted(base + r) {
                                    d += 1;
                                }
                            }
                            d
                        };
                        if dead_in_page >= page.row_count {
                            continue;
                        }
                        match pax_page_live_sel(
                            page,
                            dead_in_page,
                            |r| tablet.delta.is_deleted(base + r),
                            zone_preds,
                        ) {
                            PageSelResult::Empty => continue,
                            PageSelResult::AllLive => {
                                batches.push(pax_page_to_batch_direct(page, &col_types, None)?);
                            }
                            PageSelResult::Selected(sel) => {
                                batches.push(pax_page_to_batch_direct(
                                    page,
                                    &col_types,
                                    Some(sel),
                                )?);
                            }
                        }
                    }
                }

                if !tablet.delta.overlay.is_empty() {
                    for (k, meta, payload) in tablet.delta.overlay.scan_raw() {
                        if !meta.deleted && tablet.hot.get_raw(k).is_none() {
                            hot_rows.push(decode_tuple(schema, payload)?);
                        }
                    }
                }
                if !tablet.hot.is_empty() {
                    for (_k, meta, payload) in tablet.hot.scan_raw() {
                        if !meta.deleted {
                            hot_rows.push(decode_tuple(schema, payload)?);
                        }
                    }
                }
            }

            for chunk in hot_rows.chunks(VECTOR_BATCH_SIZE) {
                batches.push(VectorBatch::from_rows(&col_types, chunk)?);
            }
            return Ok(ZenonScanCursor {
                batches: batches.into_iter(),
            });
        }

        let scanned = self.tx_mgr.tx_scan_table(tx_id, table_id)?;
        let mut filtered_rows: Vec<Vec<Value>> = Vec::with_capacity(scanned.len());
        let mut key_buf = Vec::with_capacity(32);
        for (_pk, row) in scanned {
            if let Some(b) = bucket
                && !schema.pure_range
                && !schema.layout.partition_cols.is_empty()
            {
                let part_vals: Vec<Value> = schema
                    .layout
                    .partition_cols
                    .iter()
                    .map(|&c| row[c as usize].clone())
                    .collect();
                key_buf.clear();
                encode_key_into(&part_vals, &mut key_buf);
                if hash_partition_bucket(&key_buf, schema.bucket_count) != b {
                    continue;
                }
            }
            filtered_rows.push(row);
        }

        for chunk in filtered_rows.chunks(VECTOR_BATCH_SIZE) {
            batches.push(VectorBatch::from_rows(&col_types, chunk)?);
        }

        Ok(ZenonScanCursor {
            batches: batches.into_iter(),
        })
    }

    fn cooperative_yield(&self) {
        self.batches_yielded.set(self.batches_yielded.get() + 1);
    }

    fn insert_row(&mut self, table_id: TableId, row: Vec<Value>) -> Result<InsertOutcome> {
        let tx_id = self
            .active_tx
            .ok_or_else(|| ZenonError::InvalidArg("no active tx for insert_row".into()))?;
        let schema = self
            .catalog
            .table_by_id(table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?
            .clone();
        let row_ram = estimate_row_ram(&row);
        self.check_ns_write_quota(schema.tenant_id, row_ram)?;

        let pk_vals: Vec<Value> = schema
            .layout
            .pk_cols
            .iter()
            .map(|&c| row[c as usize].clone())
            .collect();

        if let Some(existing_row) = self.tx_mgr.tx_get(tx_id, table_id, &pk_vals)? {
            return Ok(InsertOutcome::Conflict {
                existing_pk: pk_vals,
                existing_row,
            });
        }

        match self.tx_mgr.tx_put(tx_id, table_id, row.clone()) {
            Ok(()) => {
                self.add_ns_ram_usage(schema.tenant_id, row_ram);
                let mut pk_bytes = Vec::with_capacity(32);
                encode_key_into(&pk_vals, &mut pk_bytes);
                self.mark_tx_dirty(tx_id, table_id, pk_bytes);
                Ok(InsertOutcome::Inserted(row))
            }
            Err(ZenonError::DuplicateKey(msg)) => {
                for idx in &schema.indexes {
                    if !idx.unique {
                        continue;
                    }
                    let key_vals: Vec<Value> =
                        idx.cols.iter().map(|&c| row[c as usize].clone()).collect();
                    if key_vals.iter().any(Value::is_null) {
                        continue;
                    }
                    let existing = self
                        .tx_mgr
                        .tx_lookup_index(tx_id, table_id, idx.id, &key_vals)?;
                    if let Some(existing_row) = existing.into_iter().next() {
                        let existing_pk: Vec<Value> = schema
                            .layout
                            .pk_cols
                            .iter()
                            .map(|&c| existing_row[c as usize].clone())
                            .collect();
                        return Ok(InsertOutcome::Conflict {
                            existing_pk,
                            existing_row,
                        });
                    }
                }
                Err(ZenonError::DuplicateKey(msg))
            }
            Err(e) => Err(e),
        }
    }

    fn update_row(
        &mut self,
        table_id: TableId,
        old_pk: &[Value],
        new_row: Vec<Value>,
    ) -> Result<Vec<Value>> {
        let tx_id = self
            .active_tx
            .ok_or_else(|| ZenonError::InvalidArg("no active tx for update_row".into()))?;
        let schema = self
            .catalog
            .table_by_id(table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?;
        let ns_id = schema.tenant_id;
        let pk_cols = schema.layout.pk_cols.clone();
        let row_ram = estimate_row_ram(&new_row);
        self.check_ns_write_quota(ns_id, row_ram)?;

        let new_pk: Vec<Value> = pk_cols
            .iter()
            .map(|&c| new_row[c as usize].clone())
            .collect();
        if new_pk != old_pk {
            self.tx_mgr.tx_delete(tx_id, table_id, old_pk)?;
            let mut old_pk_bytes = Vec::with_capacity(32);
            encode_key_into(old_pk, &mut old_pk_bytes);
            self.mark_tx_dirty(tx_id, table_id, old_pk_bytes);
        }
        self.tx_mgr.tx_put(tx_id, table_id, new_row.clone())?;
        self.add_ns_ram_usage(ns_id, row_ram);
        let mut new_pk_bytes = Vec::with_capacity(32);
        encode_key_into(&new_pk, &mut new_pk_bytes);
        self.mark_tx_dirty(tx_id, table_id, new_pk_bytes);
        Ok(new_row)
    }

    fn delete_row(&mut self, table_id: TableId, pk: &[Value]) -> Result<bool> {
        let tx_id = self
            .active_tx
            .ok_or_else(|| ZenonError::InvalidArg("no active tx for delete_row".into()))?;
        let ns_id = self
            .catalog
            .table_by_id(table_id)
            .map(|s| s.tenant_id)
            .unwrap_or(self.active_ns);
        let deleted = self.tx_mgr.tx_delete(tx_id, table_id, pk)?;
        if deleted {
            self.sub_ns_ram_usage(ns_id, 64);
            let mut pk_bytes = Vec::with_capacity(32);
            encode_key_into(pk, &mut pk_bytes);
            self.mark_tx_dirty(tx_id, table_id, pk_bytes);
        }
        Ok(deleted)
    }

    fn exec_ddl(&mut self, ddl: &DdlPlan) -> Result<String> {
        let ns_id = self.active_ns;
        if ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "system namespace is read-only".into(),
            ));
        }
        match ddl {
            DdlPlan::CreateTable(stmt) => {
                let lower = stmt.name.to_ascii_lowercase();
                if self.catalog.by_name.contains_key(&(ns_id, lower.clone())) {
                    if stmt.if_not_exists {
                        return Ok("CREATE TABLE".into());
                    }
                    return Err(ZenonError::DuplicateKey(format!(
                        "relation '{}' already exists",
                        stmt.name
                    )));
                }
                if stmt.columns.is_empty() {
                    return Err(ZenonError::InvalidSql(
                        "CREATE TABLE requires at least one column".into(),
                    ));
                }
                self.check_ns_write_quota(ns_id, CREATE_TABLE_RAM_OVERHEAD)?;

                let mut cols = Vec::with_capacity(stmt.columns.len());
                for c in &stmt.columns {
                    cols.push(ColDef {
                        name: c.name.clone(),
                        col_type: c.col_type,
                        nullable: !c.not_null && !c.primary_key,
                        fixed_offset: 0,
                        var_slot: 0,
                    });
                }

                let mut pk_cols: Vec<u16> = Vec::new();
                if !stmt.primary_key.is_empty() {
                    for name in &stmt.primary_key {
                        let idx = cols
                            .iter()
                            .position(|c| c.name.eq_ignore_ascii_case(name))
                            .ok_or_else(|| {
                                ZenonError::InvalidSql(format!(
                                    "unknown PRIMARY KEY column '{name}'"
                                ))
                            })?;
                        cols[idx].nullable = false;
                        pk_cols.push(idx as u16);
                    }
                } else {
                    for (i, c) in stmt.columns.iter().enumerate() {
                        if c.primary_key {
                            pk_cols.push(i as u16);
                        }
                    }
                }
                if pk_cols.is_empty() {
                    pk_cols.push(0);
                    cols[0].nullable = false;
                }

                let (partition_cols, bucket_count, pure_range) = match &stmt.partition {
                    None => (pk_cols.clone(), DEFAULT_HASH_BUCKETS, false),
                    Some(PartitionSpec::Range) => (pk_cols.clone(), 1, true),
                    Some(PartitionSpec::Hash {
                        cols: pcols,
                        buckets,
                    }) => {
                        let mut resolved = Vec::with_capacity(pcols.len());
                        for name in pcols {
                            let idx = cols
                                .iter()
                                .position(|c| c.name.eq_ignore_ascii_case(name))
                                .ok_or_else(|| {
                                    ZenonError::InvalidSql(format!(
                                        "unknown PARTITION BY column '{name}'"
                                    ))
                                })?;
                            resolved.push(idx as u16);
                        }
                        (resolved, buckets.unwrap_or(DEFAULT_HASH_BUCKETS), false)
                    }
                };

                let table_id = TableId(self.catalog.next_table_id);
                self.catalog.next_table_id += 1;

                let mut schema = TableSchema::new(
                    table_id,
                    ns_id,
                    DbId(1),
                    stmt.name.clone(),
                    cols,
                    pk_cols.clone(),
                    partition_cols,
                    bucket_count,
                    pure_range,
                );

                for (i, c) in stmt.columns.iter().enumerate() {
                    if c.unique && !pk_cols.contains(&(i as u16)) {
                        let idx_id = IndexId(self.catalog.next_index_id);
                        self.catalog.next_index_id += 1;
                        schema.indexes.push(IndexDef {
                            id: idx_id,
                            name: format!("{}_{}_uniq", stmt.name, c.name),
                            table_id,
                            cols: vec![i as u16],
                            unique: true,
                            kind: IndexKind::Global,
                        });
                    }
                }

                self.tx_mgr.create_table(schema)?;
                self.add_ns_ram_usage(ns_id, CREATE_TABLE_RAM_OVERHEAD);
                let final_schema = self.tx_mgr.table(table_id).unwrap().schema.clone();
                self.catalog.insert_table(final_schema);
                self.row_desc_cache.clear();
                self.persist_catalog()?;
                Ok("CREATE TABLE".into())
            }
            DdlPlan::DropTable(stmt) => {
                let lower = stmt.name.to_ascii_lowercase();
                let Some(&table_id) = self.catalog.by_name.get(&(ns_id, lower.clone())) else {
                    if stmt.if_exists {
                        return Ok("DROP TABLE".into());
                    }
                    return Err(ZenonError::NotFound(format!(
                        "table '{}' does not exist",
                        stmt.name
                    )));
                };
                let freed = self
                    .tx_mgr
                    .table(table_id)
                    .map_or(CREATE_TABLE_RAM_OVERHEAD, estimate_table_store_ram);
                self.tx_mgr.drop_table(table_id)?;
                self.sub_ns_ram_usage(ns_id, freed);
                self.catalog.by_name.remove(&(ns_id, lower));
                if let Some(removed) = self.catalog.by_id.remove(&table_id) {
                    for idx in removed.indexes {
                        self.catalog
                            .index_by_name
                            .remove(&(ns_id, idx.name.to_ascii_lowercase()));
                    }
                }
                self.catalog.rollups.retain(|r| r.table_id != table_id);
                self.catalog.epoch += 1;
                self.row_desc_cache.clear();
                self.persist_catalog()?;
                Ok("DROP TABLE".into())
            }
            DdlPlan::CreateIndex(stmt) => {
                let lower_idx = stmt.name.to_ascii_lowercase();
                if self
                    .catalog
                    .index_by_name
                    .contains_key(&(ns_id, lower_idx.clone()))
                {
                    if stmt.if_not_exists {
                        return Ok("CREATE INDEX".into());
                    }
                    return Err(ZenonError::DuplicateKey(format!(
                        "index '{}' already exists",
                        stmt.name
                    )));
                }
                let schema = self
                    .catalog
                    .table_by_name_in_ns(ns_id, &stmt.table)
                    .ok_or_else(|| {
                        ZenonError::NotFound(format!("table '{}' not found", stmt.table))
                    })?
                    .clone();
                let mut col_idxs = Vec::with_capacity(stmt.columns.len());
                for col_name in &stmt.columns {
                    let ci = schema.col_index(col_name).ok_or_else(|| {
                        ZenonError::InvalidSql(format!(
                            "unknown column '{col_name}' in table '{}'",
                            stmt.table
                        ))
                    })?;
                    col_idxs.push(ci as u16);
                }
                let index_id = IndexId(self.catalog.next_index_id);
                self.catalog.next_index_id += 1;

                let def = IndexDef {
                    id: index_id,
                    name: stmt.name.clone(),
                    table_id: schema.id,
                    cols: col_idxs,
                    unique: stmt.unique,
                    kind: if stmt.local {
                        IndexKind::Local
                    } else {
                        IndexKind::Global
                    },
                };
                self.tx_mgr.create_index(def.clone())?;
                if let Some(cat_schema) = self.catalog.by_id.get_mut(&schema.id) {
                    cat_schema.indexes.push(def);
                }
                self.catalog
                    .index_by_name
                    .insert((ns_id, lower_idx), (schema.id, index_id));
                self.catalog.epoch += 1;
                self.row_desc_cache.clear();
                self.persist_catalog()?;
                Ok("CREATE INDEX".into())
            }
            DdlPlan::DropIndex(stmt) => {
                let lower_idx = stmt.name.to_ascii_lowercase();
                let Some(&(table_id, index_id)) =
                    self.catalog.index_by_name.get(&(ns_id, lower_idx.clone()))
                else {
                    if stmt.if_exists {
                        return Ok("DROP INDEX".into());
                    }
                    return Err(ZenonError::NotFound(format!(
                        "index '{}' does not exist",
                        stmt.name
                    )));
                };
                self.tx_mgr.drop_index(index_id)?;
                self.catalog.index_by_name.remove(&(ns_id, lower_idx));
                if let Some(cat_schema) = self.catalog.by_id.get_mut(&table_id) {
                    cat_schema.indexes.retain(|i| i.id != index_id);
                }
                self.catalog.epoch += 1;
                self.row_desc_cache.clear();
                self.persist_catalog()?;
                Ok("DROP INDEX".into())
            }
            DdlPlan::CreateRollup(stmt) => {
                if self
                    .catalog
                    .rollups
                    .iter()
                    .any(|r| r.name.eq_ignore_ascii_case(&stmt.name))
                {
                    if stmt.if_not_exists {
                        return Ok("CREATE MATERIALIZED ROLLUP".into());
                    }
                    return Err(ZenonError::DuplicateKey(format!(
                        "rollup '{}' already exists",
                        stmt.name
                    )));
                }
                let schema = self
                    .catalog
                    .table_by_name_in_ns(ns_id, &stmt.table)
                    .ok_or_else(|| {
                        ZenonError::NotFound(format!("table '{}' not found", stmt.table))
                    })?
                    .clone();
                let mut group_cols = Vec::with_capacity(stmt.group_cols.len());
                for g in &stmt.group_cols {
                    let ci = schema.col_index(g).ok_or_else(|| {
                        ZenonError::InvalidSql(format!(
                            "unknown group column '{g}' in table '{}'",
                            stmt.table
                        ))
                    })?;
                    group_cols.push(ci as u16);
                }
                let mut agg_col = None;
                for a in &stmt.aggs {
                    if let Some(col_name) = &a.col {
                        let ci = schema.col_index(col_name).ok_or_else(|| {
                            ZenonError::InvalidSql(format!(
                                "unknown aggregate column '{col_name}' in table '{}'",
                                stmt.table
                            ))
                        })?;
                        agg_col = Some(ci as u16);
                        break;
                    }
                }
                let def = RollupDef {
                    name: stmt.name.to_ascii_lowercase(),
                    table_id: schema.id,
                    group_cols,
                    agg_col,
                };
                self.tx_mgr.create_rollup(def.clone())?;
                self.catalog.rollups.push(def);
                self.persist_catalog()?;
                Ok("CREATE MATERIALIZED ROLLUP".into())
            }
            DdlPlan::CreateSnapshot(stmt) => {
                self.capture_snapshot(&stmt.name)?;
                Ok("CREATE SNAPSHOT".into())
            }
        }
    }

    fn exec_tx(&mut self, tx: &TxControlPlan) -> Result<TxExecResult> {
        match tx {
            TxControlPlan::Begin { .. } => Ok(TxExecResult {
                columns: Vec::new(),
                rows: Vec::new(),
                command_tag: "BEGIN".into(),
            }),
            TxControlPlan::Commit => Ok(TxExecResult {
                columns: Vec::new(),
                rows: Vec::new(),
                command_tag: "COMMIT".into(),
            }),
            TxControlPlan::Rollback => Ok(TxExecResult {
                columns: Vec::new(),
                rows: Vec::new(),
                command_tag: "ROLLBACK".into(),
            }),
            TxControlPlan::Set { key, value } => {
                self.session_vars
                    .insert(key.to_ascii_lowercase(), value.clone());
                Ok(TxExecResult {
                    columns: Vec::new(),
                    rows: Vec::new(),
                    command_tag: "SET".into(),
                })
            }
            TxControlPlan::Show { key } => {
                let lower = key.to_ascii_lowercase();
                let val = self
                    .session_vars
                    .get(&lower)
                    .cloned()
                    .unwrap_or_else(|| "off".into());
                Ok(TxExecResult {
                    columns: vec![OutputCol {
                        name: lower,
                        col_type: ColType::Text,
                    }],
                    rows: vec![vec![Value::Text(val)]],
                    command_tag: "SHOW".into(),
                })
            }
            TxControlPlan::Copy(_) => Err(ZenonError::InvalidSql(
                "COPY is handled at the PGv3 stream protocol layer".into(),
            )),
        }
    }
}

pub(crate) fn prebaked_row_desc_cached<'a>(
    cache: &'a mut HashMap<u64, PrebakedRowDesc>,
    epoch: u64,
    cols: &[OutputCol],
    result_formats: &[FormatCode],
) -> &'a PrebakedRowDesc {
    let key = hash_row_desc_key(epoch, cols, result_formats);
    cache.entry(key).or_insert_with(|| {
        let fields: Vec<RowDescField> = cols
            .iter()
            .enumerate()
            .map(|(i, c)| {
                RowDescField::new(
                    c.name.clone(),
                    c.col_type,
                    resolve_format(result_formats, i),
                )
            })
            .collect();
        PrebakedRowDesc::bake(&fields)
    })
}

pub(crate) fn prepare_statement_on_snapshot(
    snap: &ReadSnapshot,
    ns_id: NamespaceId,
    plan_cache: &mut PlanCache,
    sql: &str,
    client_param_oids: &[u32],
) -> Result<PreparedPlanInfo> {
    let view = NsSnapshotView { ns_id, snap };
    prepare_statement_with_catalog(&view, plan_cache, sql, client_param_oids, snap.last_tx_id)
}

fn prepare_statement_with_catalog<C: CatalogProvider>(
    catalog: &C,
    plan_cache: &mut PlanCache,
    sql: &str,
    client_param_oids: &[u32],
    last_tx_id: TxId,
) -> Result<PreparedPlanInfo> {
    let trimmed = strip_trailing_semis(sql);
    if trimmed.is_empty() {
        return Ok(PreparedPlanInfo {
            param_oids: Vec::new(),
            output_cols: Vec::new(),
        });
    }
    if let Some(res) = try_probe_query_common(trimmed, None, last_tx_id) {
        return Ok(PreparedPlanInfo {
            param_oids: client_param_oids.to_vec(),
            output_cols: res.columns,
        });
    }
    if let Ok(stmt) = parse_sql(trimmed) {
        match stmt {
            Statement::ShowRoles => {
                return Ok(PreparedPlanInfo {
                    param_oids: Vec::new(),
                    output_cols: vec![
                        OutputCol {
                            name: "role_id".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "scope".into(),
                            col_type: ColType::Text,
                        },
                        OutputCol {
                            name: "tenant_id".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "role_name".into(),
                            col_type: ColType::Text,
                        },
                        OutputCol {
                            name: "base_mask_hex".into(),
                            col_type: ColType::Text,
                        },
                    ],
                });
            }
            Statement::ShowUsers => {
                return Ok(PreparedPlanInfo {
                    param_oids: Vec::new(),
                    output_cols: vec![
                        OutputCol {
                            name: "user_id".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "tenant_id".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "role_id".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "username".into(),
                            col_type: ColType::Text,
                        },
                    ],
                });
            }
            Statement::ShowNamespaces => {
                return Ok(PreparedPlanInfo {
                    param_oids: Vec::new(),
                    output_cols: vec![
                        OutputCol {
                            name: "ns_id".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "name".into(),
                            col_type: ColType::Text,
                        },
                        OutputCol {
                            name: "state".into(),
                            col_type: ColType::Text,
                        },
                        OutputCol {
                            name: "ram_bytes".into(),
                            col_type: ColType::Int64,
                        },
                        OutputCol {
                            name: "pax_disk_bytes".into(),
                            col_type: ColType::Int64,
                        },
                    ],
                });
            }
            Statement::CreateRole(_)
            | Statement::DropRole(_)
            | Statement::CreateUser(_)
            | Statement::DropUser { .. }
            | Statement::Grant(_)
            | Statement::Revoke(_)
            | Statement::ResetPassword { .. }
            | Statement::CreateNamespace(_)
            | Statement::DropNamespace { .. }
            | Statement::UseNamespace { .. }
            | Statement::BindUserNamespace { .. }
            | Statement::UnbindUserNamespace { .. } => {
                return Ok(PreparedPlanInfo {
                    param_oids: Vec::new(),
                    output_cols: Vec::new(),
                });
            }
            _ => {}
        }
    }
    let compiled = plan_sql_cached(catalog, plan_cache, trimmed)?;
    let param_oids = resolve_param_oids(&compiled.plan, client_param_oids);
    let output_cols = match &compiled.plan {
        PhysicalPlan::TxControl(TxControlPlan::Show { key }) => vec![OutputCol {
            name: key.to_ascii_lowercase(),
            col_type: ColType::Text,
        }],
        _ => compiled.output_cols,
    };
    Ok(PreparedPlanInfo {
        param_oids,
        output_cols,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn try_execute_local(
    snap: &ReadSnapshot,
    ns_id: NamespaceId,
    plan_cache: &mut PlanCache,
    session_vars: &mut HashMap<String, String>,
    metrics: &WorkerReadMetrics,
    gate: ReadGate<'_>,
    sql: &str,
    params: &[Value],
) -> LocalTryResult {
    let trimmed = strip_trailing_semis(sql);
    if trimmed.is_empty() {
        return LocalTryResult::Handled(Ok(ExecResult {
            columns: Vec::new(),
            rows: Vec::new(),
            rows_affected: 0,
            command_tag: String::new(),
            batches_yielded: 0,
        }));
    }

    if let Some(probe_res) = try_probe_query_common(trimmed, None, snap.last_tx_id) {
        metrics.queries_executed.fetch_add(1, Ordering::Relaxed);
        return LocalTryResult::Handled(Ok(probe_res));
    }

    if !ns_id.is_system() && !snap.active_namespaces.contains(&ns_id.0) {
        return LocalTryResult::NeedsWriter;
    }

    if let Some(rollup_res) = try_select_rollup_snapshot(snap, ns_id, trimmed) {
        if let Some(early) = check_read_gate(gate) {
            return early;
        }
        metrics.queries_executed.fetch_add(1, Ordering::Relaxed);
        return LocalTryResult::Handled(Ok(rollup_res));
    }

    let view = NsSnapshotView { ns_id, snap };
    let compiled = match plan_sql_cached(&view, plan_cache, trimmed) {
        Ok(c) => {
            sync_plan_cache_metrics(plan_cache, metrics);
            c
        }
        Err(e) => {
            sync_plan_cache_metrics(plan_cache, metrics);
            if let Some(set_res) = try_lenient_set_map(session_vars, trimmed) {
                metrics.queries_executed.fetch_add(1, Ordering::Relaxed);
                return LocalTryResult::Handled(Ok(set_res));
            }
            if let ReadGate::Cluster { view, .. } = gate
                && view.role() != RaftRole::Leader
                && looks_like_write_sql(trimmed)
            {
                return LocalTryResult::NeedsWriter;
            }
            return LocalTryResult::Handled(Err(e));
        }
    };

    match &compiled.plan {
        PhysicalPlan::TxControl(TxControlPlan::Set { key, value }) => {
            metrics.queries_executed.fetch_add(1, Ordering::Relaxed);
            session_vars.insert(key.to_ascii_lowercase(), value.clone());
            return LocalTryResult::Handled(Ok(ExecResult {
                columns: Vec::new(),
                rows: Vec::new(),
                rows_affected: 0,
                command_tag: "SET".into(),
                batches_yielded: 0,
            }));
        }
        PhysicalPlan::TxControl(TxControlPlan::Show { key }) => {
            metrics.queries_executed.fetch_add(1, Ordering::Relaxed);
            let lower = key.to_ascii_lowercase();
            let val = session_vars
                .get(&lower)
                .cloned()
                .or_else(|| default_session_var(&lower).map(str::to_owned))
                .unwrap_or_else(|| "off".into());
            return LocalTryResult::Handled(Ok(ExecResult {
                columns: vec![OutputCol {
                    name: lower,
                    col_type: ColType::Text,
                }],
                rows: vec![vec![Value::Text(val)]],
                rows_affected: 1,
                command_tag: "SHOW".into(),
                batches_yielded: 0,
            }));
        }
        _ => {}
    }

    if !is_read_only_plan(&compiled.plan) {
        return LocalTryResult::NeedsWriter;
    }

    if let Some(early) = check_read_gate(gate) {
        return early;
    }

    metrics.queries_executed.fetch_add(1, Ordering::Relaxed);

    if let Some(fast_res) = try_exec_pax_hash_aggregate(snap, &compiled.plan, params, metrics) {
        return LocalTryResult::Handled(fast_res);
    }

    let mut backend = SnapshotBackend {
        ns_id,
        snap,
        metrics,
    };
    LocalTryResult::Handled(execute_plan(&mut backend, &compiled.plan, params))
}

#[inline]
fn check_read_gate(gate: ReadGate<'_>) -> Option<LocalTryResult> {
    let ReadGate::Cluster {
        view,
        max_staleness_ns,
    } = gate
    else {
        return None;
    };
    let now_ns = CoreClock::now_ns();
    if view.role() == RaftRole::Leader {
        if !view.is_lease_valid(now_ns) {
            return Some(LocalTryResult::NeedsWriter);
        }
    } else if !view.is_within_staleness(now_ns, max_staleness_ns) {
        return Some(LocalTryResult::Handled(Err(ZenonError::Timeout(
            "replica exceeds max_staleness_ms".into(),
        ))));
    }
    None
}

fn looks_like_write_sql(sql: &str) -> bool {
    let first = sql
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_end_matches(';');
    first.eq_ignore_ascii_case("insert")
        || first.eq_ignore_ascii_case("update")
        || first.eq_ignore_ascii_case("delete")
        || first.eq_ignore_ascii_case("create")
        || first.eq_ignore_ascii_case("drop")
        || first.eq_ignore_ascii_case("alter")
        || first.eq_ignore_ascii_case("grant")
        || first.eq_ignore_ascii_case("revoke")
}

#[inline]
fn sync_plan_cache_metrics(plan_cache: &PlanCache, metrics: &WorkerReadMetrics) {
    metrics
        .plan_cache_hits
        .store(plan_cache.hits(), Ordering::Relaxed);
    metrics
        .plan_cache_misses
        .store(plan_cache.misses(), Ordering::Relaxed);
    metrics
        .plan_cache_entries
        .store(plan_cache.len(), Ordering::Relaxed);
}

fn is_read_only_plan(plan: &PhysicalPlan) -> bool {
    match plan {
        PhysicalPlan::Values { .. }
        | PhysicalPlan::PreAggregateShortcut { .. }
        | PhysicalPlan::PkPointLookup { .. }
        | PhysicalPlan::IndexLookup { .. }
        | PhysicalPlan::ParallelTableScan { .. }
        | PhysicalPlan::CteScan { .. } => true,
        PhysicalPlan::WithCte { ctes, main, .. } => {
            ctes.iter().all(|c| is_read_only_plan(&c.plan)) && is_read_only_plan(main)
        }
        PhysicalPlan::HashJoin { left, right, .. }
        | PhysicalPlan::CoLocatedJoin { left, right, .. } => {
            is_read_only_plan(left) && is_read_only_plan(right)
        }
        PhysicalPlan::HashAggregate { input, .. }
        | PhysicalPlan::Filter { input, .. }
        | PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Distinct { input }
        | PhysicalPlan::Sort { input, .. }
        | PhysicalPlan::Limit { input, .. } => is_read_only_plan(input),
        PhysicalPlan::Explain { analyze, inner, .. } => !*analyze || is_read_only_plan(inner),
        PhysicalPlan::DmlInsert { .. }
        | PhysicalPlan::DmlUpdate { .. }
        | PhysicalPlan::DmlDelete { .. }
        | PhysicalPlan::Ddl(_)
        | PhysicalPlan::TxControl(_) => false,
    }
}

#[derive(Clone, Copy)]
enum SimpleCmpOp {
    Eq,
    Gt,
    Ge,
    Lt,
    Le,
    Between,
}

#[derive(Clone, Copy)]
struct SimpleIntPred {
    tbl_col: usize,
    op: SimpleCmpOp,
    lo: i64,
    hi: i64,
}

#[derive(Clone, Copy)]
struct FastAggSpec {
    func: AggFuncAst,
    tbl_col: Option<usize>,
    col_type: ColType,
}

#[derive(Clone)]
struct FastAggAcc {
    func: AggFuncAst,
    col_type: ColType,
    count: u64,
    sum_i128: i128,
    sum_f64: f64,
    min_i64: i64,
    max_i64: i64,
    min_f64: f64,
    max_f64: f64,
    has_val: bool,
}

impl FastAggAcc {
    fn new(spec: FastAggSpec) -> Self {
        Self {
            func: spec.func,
            col_type: spec.col_type,
            count: 0,
            sum_i128: 0,
            sum_f64: 0.0,
            min_i64: i64::MAX,
            max_i64: i64::MIN,
            min_f64: f64::INFINITY,
            max_f64: f64::NEG_INFINITY,
            has_val: false,
        }
    }

    #[inline(always)]
    fn add_i64(&mut self, v: i64) {
        self.count += 1;
        match self.func {
            AggFuncAst::Count => {}
            AggFuncAst::Sum => {
                if self.col_type == ColType::Float64 {
                    self.sum_f64 += v as f64;
                } else {
                    self.sum_i128 += v as i128;
                }
            }
            AggFuncAst::Avg => {
                self.sum_f64 += v as f64;
            }
            AggFuncAst::Min => {
                if !self.has_val || v < self.min_i64 {
                    self.min_i64 = v;
                    self.has_val = true;
                }
            }
            AggFuncAst::Max => {
                if !self.has_val || v > self.max_i64 {
                    self.max_i64 = v;
                    self.has_val = true;
                }
            }
        }
    }

    #[inline(always)]
    fn add_f64(&mut self, v: f64) {
        self.count += 1;
        match self.func {
            AggFuncAst::Count => {}
            AggFuncAst::Sum | AggFuncAst::Avg => {
                self.sum_f64 += v;
            }
            AggFuncAst::Min => {
                if !self.has_val || v < self.min_f64 {
                    self.min_f64 = v;
                    self.has_val = true;
                }
            }
            AggFuncAst::Max => {
                if !self.has_val || v > self.max_f64 {
                    self.max_f64 = v;
                    self.has_val = true;
                }
            }
        }
    }

    fn finalize(self) -> Value {
        match self.func {
            AggFuncAst::Count => Value::Int64(self.count as i64),
            AggFuncAst::Sum => {
                if self.count == 0 {
                    Value::Null
                } else if self.col_type == ColType::Float64 {
                    Value::Float64(self.sum_f64)
                } else {
                    Value::Int64(self.sum_i128 as i64)
                }
            }
            AggFuncAst::Avg => {
                if self.count == 0 {
                    Value::Null
                } else {
                    Value::Float64(self.sum_f64 / self.count as f64)
                }
            }
            AggFuncAst::Min => {
                if !self.has_val {
                    Value::Null
                } else if self.col_type == ColType::Float64 {
                    Value::Float64(self.min_f64)
                } else {
                    coerce_i64_value(self.min_i64, self.col_type)
                }
            }
            AggFuncAst::Max => {
                if !self.has_val {
                    Value::Null
                } else if self.col_type == ColType::Float64 {
                    Value::Float64(self.max_f64)
                } else {
                    coerce_i64_value(self.max_i64, self.col_type)
                }
            }
        }
    }
}

fn try_exec_pax_hash_aggregate(
    snap: &ReadSnapshot,
    plan: &PhysicalPlan,
    params: &[Value],
    metrics: &WorkerReadMetrics,
) -> Option<Result<ExecResult>> {
    let PhysicalPlan::HashAggregate {
        input,
        group_exprs,
        aggs,
        having,
        post_proj,
        output_cols,
    } = plan
    else {
        return None;
    };
    let PhysicalPlan::ParallelTableScan {
        table_id,
        bucket_prune,
        zone_predicates,
        filter,
        projection,
        ..
    } = input.as_ref()
    else {
        return None;
    };
    if group_exprs.len() > 1 {
        return None;
    }

    let table = snap.tables.get(table_id)?;
    let schema = &table.schema;

    let group_col = if let Some(gexpr) = group_exprs.first() {
        let (tbl_col, ct) = resolve_scan_col(gexpr, projection, schema)?;
        if !matches!(ct, ColType::Int32 | ColType::Int64 | ColType::Timestamp) {
            return None;
        }
        Some((tbl_col, ct))
    } else {
        None
    };

    let mut fast_aggs = Vec::with_capacity(aggs.len());
    for spec in aggs {
        if spec.distinct {
            return None;
        }
        let tbl_col = match &spec.arg {
            None => None,
            Some(arg_expr) => {
                let (ci, ct) = resolve_scan_col(arg_expr, projection, schema)?;
                if spec.func != AggFuncAst::Count
                    && !matches!(
                        ct,
                        ColType::Int32 | ColType::Int64 | ColType::Timestamp | ColType::Float64
                    )
                {
                    return None;
                }
                Some(ci)
            }
        };
        fast_aggs.push(FastAggSpec {
            func: spec.func,
            tbl_col,
            col_type: spec.col_type,
        });
    }

    let mut preds = Vec::new();
    if let Some(f) = filter
        && !parse_simple_int_preds(f, projection, schema, params, &mut preds)
    {
        return None;
    }

    let bucket = match eval_bucket_prune_snapshot(schema, bucket_prune.as_deref(), params) {
        Ok(b) => b,
        Err(e) => return Some(Err(e)),
    };

    let mut eval_zps = Vec::with_capacity(zone_predicates.len());
    for zp in zone_predicates {
        let val = match eval_expr(&zp.val, &[], params) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let hi_val = match &zp.hi_val {
            Some(h) => match eval_expr(h, &[], params) {
                Ok(v) => Some(v),
                Err(e) => return Some(Err(e)),
            },
            None => None,
        };
        eval_zps.push(EvaluatedZonePred {
            col_idx: zp.col_idx,
            op: zp.op,
            val,
            hi_val,
        });
    }

    let target_tablets = table.tablets_for_bucket(bucket);
    let mut dense_used = [false; DENSE_GROUP_LIMIT];
    let mut dense_acc: Vec<Vec<FastAggAcc>> = Vec::new();
    let mut overflow_acc: HashMap<Option<i64>, Vec<FastAggAcc>> = HashMap::new();
    let mut ungrouped_acc: Vec<FastAggAcc> =
        fast_aggs.iter().map(|&s| FastAggAcc::new(s)).collect();

    if group_col.is_some() {
        dense_acc.resize_with(DENSE_GROUP_LIMIT, || {
            fast_aggs.iter().map(|&s| FastAggAcc::new(s)).collect()
        });
    }

    let primary_simd_pred_idx = preds.iter().position(|p| {
        matches!(
            schema.cols[p.tbl_col].col_type,
            ColType::Int64 | ColType::Timestamp
        )
    });

    let mut sel_buf = vec![0u16; PAX_PAGE_ROWS];
    let mut pruned_pages = 0u64;
    let mut batches_yielded = 0u64;

    for tablet in target_tablets {
        if let Some(cold) = tablet.cold.as_ref() {
            for (page_idx, page) in cold.pages.iter().enumerate() {
                if page.row_count == 0 {
                    continue;
                }
                if eval_zps
                    .iter()
                    .any(|zp| !zp.may_match(&page.zone_maps[zp.col_idx as usize]))
                {
                    pruned_pages += 1;
                    continue;
                }
                let dead_in_page = tablet.page_dead_count(page_idx, page.row_count);
                if dead_in_page >= page.row_count {
                    continue;
                }
                let base = page_idx * PAX_PAGE_ROWS;
                batches_yielded += 1;

                let matched_len = if let Some(p_idx) = primary_simd_pred_idx {
                    let pred = preds[p_idx];
                    let PaxColumn::I64 { values, nulls } = &page.columns[pred.tbl_col] else {
                        return None;
                    };
                    let mut n = run_simd_i64_pred(values, pred, &mut sel_buf);
                    let col_has_null = nulls.iter().any(|&w| w != 0);
                    if col_has_null || dead_in_page > 0 || preds.len() > 1 {
                        let mut w = 0usize;
                        for i in 0..n {
                            let r = sel_buf[i] as usize;
                            if dead_in_page > 0 && tablet.is_cold_deleted(base + r) {
                                continue;
                            }
                            if col_has_null && page.columns[pred.tbl_col].is_null(r) {
                                continue;
                            }
                            let mut ok = true;
                            for (j, opred) in preds.iter().enumerate() {
                                if j == p_idx {
                                    continue;
                                }
                                if !eval_pax_int_pred(&page.columns[opred.tbl_col], r, *opred) {
                                    ok = false;
                                    break;
                                }
                            }
                            if ok {
                                sel_buf[w] = sel_buf[i];
                                w += 1;
                            }
                        }
                        n = w;
                    }
                    n
                } else {
                    let mut w = 0usize;
                    for r in 0..page.row_count {
                        if dead_in_page > 0 && tablet.is_cold_deleted(base + r) {
                            continue;
                        }
                        let mut ok = true;
                        for pred in &preds {
                            if !eval_pax_int_pred(&page.columns[pred.tbl_col], r, *pred) {
                                ok = false;
                                break;
                            }
                        }
                        if ok {
                            sel_buf[w] = r as u16;
                            w += 1;
                        }
                    }
                    w
                };

                if matched_len == 0 {
                    continue;
                }

                if let Some((g_col_idx, _)) = group_col {
                    let g_col = &page.columns[g_col_idx];
                    let g_has_null = pax_col_has_nulls(g_col);
                    for &r_u16 in &sel_buf[..matched_len] {
                        let r = r_u16 as usize;
                        let g_key = if g_has_null && g_col.is_null(r) {
                            None
                        } else {
                            match g_col {
                                PaxColumn::I32 { values, .. } => Some(values[r] as i64),
                                PaxColumn::I64 { values, .. } => Some(values[r]),
                                _ => return None,
                            }
                        };
                        let accs = match g_key {
                            Some(k) if (0..DENSE_GROUP_LIMIT as i64).contains(&k) => {
                                let idx = k as usize;
                                dense_used[idx] = true;
                                &mut dense_acc[idx]
                            }
                            other => overflow_acc.entry(other).or_insert_with(|| {
                                fast_aggs.iter().map(|&s| FastAggAcc::new(s)).collect()
                            }),
                        };
                        update_accs_from_pax(accs, &fast_aggs, &page.columns, r);
                    }
                } else {
                    for &r_u16 in &sel_buf[..matched_len] {
                        update_accs_from_pax(
                            &mut ungrouped_acc,
                            &fast_aggs,
                            &page.columns,
                            r_u16 as usize,
                        );
                    }
                }
            }
        }

        if tablet.hot_overlay.has_live() {
            let mut err_slot: Option<ZenonError> = None;
            tablet.hot_overlay.for_each_live(|_pk, payload| {
                if err_slot.is_some() {
                    return;
                }
                let row = match decode_tuple(schema, payload) {
                    Ok(r) => r,
                    Err(e) => {
                        err_slot = Some(e);
                        return;
                    }
                };
                for pred in &preds {
                    if !eval_row_int_pred(&row[pred.tbl_col], *pred) {
                        return;
                    }
                }
                if let Some((g_col_idx, _)) = group_col {
                    let g_key = row[g_col_idx].as_i64();
                    let accs = match g_key {
                        Some(k) if (0..DENSE_GROUP_LIMIT as i64).contains(&k) => {
                            let idx = k as usize;
                            dense_used[idx] = true;
                            &mut dense_acc[idx]
                        }
                        other => overflow_acc.entry(other).or_insert_with(|| {
                            fast_aggs.iter().map(|&s| FastAggAcc::new(s)).collect()
                        }),
                    };
                    update_accs_from_row(accs, &fast_aggs, &row);
                } else {
                    update_accs_from_row(&mut ungrouped_acc, &fast_aggs, &row);
                }
            });
            if let Some(e) = err_slot {
                return Some(Err(e));
            }
        }
    }

    if pruned_pages > 0 {
        metrics
            .pages_pruned
            .fetch_add(pruned_pages, Ordering::Relaxed);
    }
    if batches_yielded > 0 {
        metrics
            .batches_yielded
            .fetch_add(batches_yielded, Ordering::Relaxed);
    }

    let mut out_rows = Vec::new();
    if let Some((_, g_ct)) = group_col {
        for (idx, used) in dense_used.iter().enumerate() {
            if !*used {
                continue;
            }
            let accs = std::mem::take(&mut dense_acc[idx]);
            let mut combined = Vec::with_capacity(1 + accs.len());
            combined.push(coerce_i64_value(idx as i64, g_ct));
            combined.extend(accs.into_iter().map(FastAggAcc::finalize));
            if let Some(h) = having {
                match eval_expr(h, &combined, params) {
                    Ok(Value::Bool(true)) => {}
                    Ok(_) => continue,
                    Err(e) => return Some(Err(e)),
                }
            }
            match eval_projection_vec(post_proj, &combined, params) {
                Ok(proj) => out_rows.push(proj),
                Err(e) => return Some(Err(e)),
            }
        }
        for (g_key, accs) in overflow_acc {
            let mut combined = Vec::with_capacity(1 + accs.len());
            combined.push(match g_key {
                Some(v) => coerce_i64_value(v, g_ct),
                None => Value::Null,
            });
            combined.extend(accs.into_iter().map(FastAggAcc::finalize));
            if let Some(h) = having {
                match eval_expr(h, &combined, params) {
                    Ok(Value::Bool(true)) => {}
                    Ok(_) => continue,
                    Err(e) => return Some(Err(e)),
                }
            }
            match eval_projection_vec(post_proj, &combined, params) {
                Ok(proj) => out_rows.push(proj),
                Err(e) => return Some(Err(e)),
            }
        }
    } else {
        let combined: Vec<Value> = ungrouped_acc
            .into_iter()
            .map(FastAggAcc::finalize)
            .collect();
        let keep = match having {
            Some(h) => match eval_expr(h, &combined, params) {
                Ok(Value::Bool(true)) => true,
                Ok(_) => false,
                Err(e) => return Some(Err(e)),
            },
            None => true,
        };
        if keep {
            match eval_projection_vec(post_proj, &combined, params) {
                Ok(proj) => out_rows.push(proj),
                Err(e) => return Some(Err(e)),
            }
        }
    }

    let count = out_rows.len() as u64;
    Some(Ok(ExecResult {
        columns: output_cols.clone(),
        rows: out_rows,
        rows_affected: count,
        command_tag: format!("SELECT {count}"),
        batches_yielded,
    }))
}

#[inline]
fn resolve_scan_col(
    expr: &BoundExpr,
    projection: &[BoundExpr],
    schema: &TableSchema,
) -> Option<(usize, ColType)> {
    let BoundExpr::Col { idx, .. } = expr else {
        return None;
    };
    let BoundExpr::Col { idx: tbl_idx, .. } = projection.get(*idx as usize)? else {
        return None;
    };
    let ti = *tbl_idx as usize;
    let ct = schema.cols.get(ti)?.col_type;
    Some((ti, ct))
}

fn parse_simple_int_preds(
    expr: &BoundExpr,
    projection: &[BoundExpr],
    schema: &TableSchema,
    params: &[Value],
    out: &mut Vec<SimpleIntPred>,
) -> bool {
    match expr {
        BoundExpr::Binary {
            op: BinOpAst::And,
            left,
            right,
        } => {
            parse_simple_int_preds(left, projection, schema, params, out)
                && parse_simple_int_preds(right, projection, schema, params, out)
        }
        BoundExpr::Binary { op, left, right } => {
            let (col_expr, eff_op, rhs_expr) = match (left.as_ref(), right.as_ref()) {
                (c @ BoundExpr::Col { .. }, rhs) => (c, *op, rhs),
                (lhs, c @ BoundExpr::Col { .. }) => {
                    let flipped = match op {
                        BinOpAst::Eq => BinOpAst::Eq,
                        BinOpAst::Gt => BinOpAst::Lt,
                        BinOpAst::Ge => BinOpAst::Le,
                        BinOpAst::Lt => BinOpAst::Gt,
                        BinOpAst::Le => BinOpAst::Ge,
                        _ => return false,
                    };
                    (c, flipped, lhs)
                }
                _ => return false,
            };
            let Some((tbl_col, ct)) = resolve_scan_col(col_expr, projection, schema) else {
                return false;
            };
            if !matches!(ct, ColType::Int32 | ColType::Int64 | ColType::Timestamp) {
                return false;
            }
            let Some(rhs_val) = eval_const_value(rhs_expr, params) else {
                return false;
            };
            let Some(target) = rhs_val.as_i64() else {
                return false;
            };
            let cmp = match eff_op {
                BinOpAst::Eq => SimpleCmpOp::Eq,
                BinOpAst::Gt => SimpleCmpOp::Gt,
                BinOpAst::Ge => SimpleCmpOp::Ge,
                BinOpAst::Lt => SimpleCmpOp::Lt,
                BinOpAst::Le => SimpleCmpOp::Le,
                _ => return false,
            };
            out.push(SimpleIntPred {
                tbl_col,
                op: cmp,
                lo: target,
                hi: target,
            });
            true
        }
        BoundExpr::Between {
            expr,
            lo,
            hi,
            negated: false,
        } => {
            let Some((tbl_col, ct)) = resolve_scan_col(expr, projection, schema) else {
                return false;
            };
            if !matches!(ct, ColType::Int32 | ColType::Int64 | ColType::Timestamp) {
                return false;
            }
            let (Some(lo_v), Some(hi_v)) =
                (eval_const_value(lo, params), eval_const_value(hi, params))
            else {
                return false;
            };
            let (Some(lo_i), Some(hi_i)) = (lo_v.as_i64(), hi_v.as_i64()) else {
                return false;
            };
            out.push(SimpleIntPred {
                tbl_col,
                op: SimpleCmpOp::Between,
                lo: lo_i,
                hi: hi_i,
            });
            true
        }
        _ => false,
    }
}

#[inline]
fn eval_const_value(expr: &BoundExpr, params: &[Value]) -> Option<Value> {
    match expr {
        BoundExpr::Literal(v) => Some(v.clone()),
        BoundExpr::Param { idx, .. } => params.get(idx.0 as usize).cloned(),
        _ => None,
    }
}

#[inline]
fn run_simd_i64_pred(data: &[i64], pred: SimpleIntPred, out_sel: &mut [u16]) -> usize {
    match pred.op {
        SimpleCmpOp::Eq => simd_filter_eq_i64(data, pred.lo, out_sel),
        SimpleCmpOp::Gt => simd_filter_gt_i64(data, pred.lo, out_sel),
        SimpleCmpOp::Ge => simd_filter_ge_i64(data, pred.lo, out_sel),
        SimpleCmpOp::Lt => simd_filter_lt_i64(data, pred.lo, out_sel),
        SimpleCmpOp::Le => simd_filter_between_i64(data, i64::MIN, pred.lo, out_sel),
        SimpleCmpOp::Between => simd_filter_between_i64(data, pred.lo, pred.hi, out_sel),
    }
}

#[inline(always)]
fn eval_pax_int_pred(col: &PaxColumn, r: usize, pred: SimpleIntPred) -> bool {
    if col.is_null(r) {
        return false;
    }
    let v = match col {
        PaxColumn::I32 { values, .. } => values[r] as i64,
        PaxColumn::I64 { values, .. } => values[r],
        _ => return false,
    };
    match pred.op {
        SimpleCmpOp::Eq => v == pred.lo,
        SimpleCmpOp::Gt => v > pred.lo,
        SimpleCmpOp::Ge => v >= pred.lo,
        SimpleCmpOp::Lt => v < pred.lo,
        SimpleCmpOp::Le => v <= pred.lo,
        SimpleCmpOp::Between => v >= pred.lo && v <= pred.hi,
    }
}

#[inline(always)]
fn eval_row_int_pred(val: &Value, pred: SimpleIntPred) -> bool {
    let Some(v) = val.as_i64() else {
        return false;
    };
    match pred.op {
        SimpleCmpOp::Eq => v == pred.lo,
        SimpleCmpOp::Gt => v > pred.lo,
        SimpleCmpOp::Ge => v >= pred.lo,
        SimpleCmpOp::Lt => v < pred.lo,
        SimpleCmpOp::Le => v <= pred.lo,
        SimpleCmpOp::Between => v >= pred.lo && v <= pred.hi,
    }
}

#[inline(always)]
fn update_accs_from_pax(
    accs: &mut [FastAggAcc],
    specs: &[FastAggSpec],
    columns: &[PaxColumn],
    r: usize,
) {
    for (acc, spec) in accs.iter_mut().zip(specs.iter()) {
        let Some(ci) = spec.tbl_col else {
            acc.count += 1;
            continue;
        };
        let col = &columns[ci];
        if col.is_null(r) {
            continue;
        }
        match col {
            PaxColumn::I64 { values, .. } => acc.add_i64(values[r]),
            PaxColumn::I32 { values, .. } => acc.add_i64(values[r] as i64),
            PaxColumn::F64 { values, .. } => acc.add_f64(values[r]),
            _ => acc.count += 1,
        }
    }
}

#[inline(always)]
fn update_accs_from_row(accs: &mut [FastAggAcc], specs: &[FastAggSpec], row: &[Value]) {
    for (acc, spec) in accs.iter_mut().zip(specs.iter()) {
        let Some(ci) = spec.tbl_col else {
            acc.count += 1;
            continue;
        };
        let val = &row[ci];
        if val.is_null() {
            continue;
        }
        match *val {
            Value::Int64(v) | Value::Timestamp(v) => acc.add_i64(v),
            Value::Int32(v) => acc.add_i64(v as i64),
            Value::Float64(v) => acc.add_f64(v),
            _ => acc.count += 1,
        }
    }
}

fn eval_bucket_prune_snapshot(
    schema: &TableSchema,
    prune_exprs: Option<&[BoundExpr]>,
    params: &[Value],
) -> Result<Option<BucketId>> {
    let Some(exprs) = prune_exprs else {
        return Ok(None);
    };
    let mut vals = Vec::with_capacity(exprs.len());
    for (i, e) in exprs.iter().enumerate() {
        let raw = eval_expr(e, &[], params)?;
        let ty = schema.cols[schema.layout.partition_cols[i] as usize].col_type;
        vals.push(coerce_value_simple(raw, ty));
    }
    let mut key_buf = Vec::new();
    encode_key_into(&vals, &mut key_buf);
    Ok(Some(hash_partition_bucket(&key_buf, schema.bucket_count)))
}

#[inline]
fn coerce_value_simple(v: Value, ty: ColType) -> Value {
    match (v, ty) {
        (Value::Int64(n), ColType::Int32) => Value::Int32(n as i32),
        (Value::Int32(n), ColType::Int64) => Value::Int64(n as i64),
        (Value::Int64(n), ColType::Timestamp) => Value::Timestamp(n),
        (Value::Int64(n), ColType::Float64) => Value::Float64(n as f64),
        (Value::Int32(n), ColType::Float64) => Value::Float64(n as f64),
        (other, _) => other,
    }
}

#[inline]
fn coerce_i64_value(v: i64, ty: ColType) -> Value {
    match ty {
        ColType::Int32 => Value::Int32(v as i32),
        ColType::Timestamp => Value::Timestamp(v),
        _ => Value::Int64(v),
    }
}

fn eval_projection_vec(exprs: &[BoundExpr], row: &[Value], params: &[Value]) -> Result<Vec<Value>> {
    let mut out = Vec::with_capacity(exprs.len());
    for e in exprs {
        out.push(eval_expr(e, row, params)?);
    }
    Ok(out)
}

enum PageSelResult {
    Empty,
    AllLive,
    Selected(Vec<u16>),
}

fn pax_page_live_sel<F>(
    page: &ColdPaxPage,
    dead_in_page: usize,
    is_deleted: F,
    zone_preds: &[EvaluatedZonePred],
) -> PageSelResult
where
    F: Fn(usize) -> bool,
{
    if dead_in_page == 0 {
        return PageSelResult::AllLive;
    }

    for zp in zone_preds {
        let Some(target) = zp.val.as_i64() else {
            continue;
        };
        let Some(PaxColumn::I64 { values, nulls }) = page.columns.get(zp.col_idx as usize) else {
            continue;
        };
        let mut sel = vec![0u16; page.row_count];
        let count = match zp.op {
            ZoneOp::Eq => simd_filter_eq_i64(values, target, &mut sel),
            ZoneOp::Gt => simd_filter_gt_i64(values, target, &mut sel),
            ZoneOp::Ge => simd_filter_ge_i64(values, target, &mut sel),
            ZoneOp::Lt => simd_filter_lt_i64(values, target, &mut sel),
            ZoneOp::Le => simd_filter_between_i64(values, i64::MIN, target, &mut sel),
            ZoneOp::Between => {
                let hi = zp.hi_val.as_ref().and_then(Value::as_i64).unwrap_or(target);
                simd_filter_between_i64(values, target, hi, &mut sel)
            }
        };
        let has_null = nulls.iter().any(|&w| w != 0);
        let mut w = 0usize;
        for i in 0..count {
            let r = sel[i] as usize;
            if is_deleted(r) {
                continue;
            }
            if has_null && page.columns[zp.col_idx as usize].is_null(r) {
                continue;
            }
            sel[w] = sel[i];
            w += 1;
        }
        sel.truncate(w);
        if sel.is_empty() {
            return PageSelResult::Empty;
        }
        return PageSelResult::Selected(sel);
    }

    let mut sel = Vec::with_capacity(page.row_count.saturating_sub(dead_in_page));
    for r in 0..page.row_count {
        if !is_deleted(r) {
            sel.push(r as u16);
        }
    }
    if sel.is_empty() {
        PageSelResult::Empty
    } else {
        PageSelResult::Selected(sel)
    }
}

#[inline]
fn pax_col_has_nulls(col: &PaxColumn) -> bool {
    let nulls = match col {
        PaxColumn::Bool { nulls, .. }
        | PaxColumn::I32 { nulls, .. }
        | PaxColumn::I64 { nulls, .. }
        | PaxColumn::F64 { nulls, .. }
        | PaxColumn::Bytes { nulls, .. } => nulls,
    };
    nulls.iter().any(|&w| w != 0)
}

fn pax_page_to_batch_direct(
    page: &ColdPaxPage,
    col_types: &[ColType],
    sel: Option<Vec<u16>>,
) -> Result<VectorBatch> {
    let mut cols = Vec::with_capacity(col_types.len());
    for (ci, &ct) in col_types.iter().enumerate() {
        let pax_col = &page.columns[ci];
        let nulls = if pax_col_has_nulls(pax_col) {
            let mut m = NullMask::with_capacity(page.row_count);
            for r in 0..page.row_count {
                m.push(pax_col.is_null(r));
            }
            m
        } else {
            NullMask::default()
        };
        let col_vec = match (pax_col, ct) {
            (PaxColumn::Bool { values, .. }, ColType::Bool) => ColumnVector::Bool {
                data: values.clone(),
                nulls,
            },
            (PaxColumn::I32 { values, .. }, ColType::Int32) => ColumnVector::Int32 {
                data: values.clone(),
                nulls,
            },
            (PaxColumn::I64 { values, .. }, ColType::Int64) => ColumnVector::Int64 {
                data: values.clone(),
                nulls,
            },
            (PaxColumn::I64 { values, .. }, ColType::Timestamp) => ColumnVector::Timestamp {
                data: values.clone(),
                nulls,
            },
            (PaxColumn::F64 { values, .. }, ColType::Float64) => ColumnVector::Float64 {
                data: values.clone(),
                nulls,
            },
            (PaxColumn::Bytes { offsets, data, .. }, ColType::Text) => {
                let out = if let Some(sel_slice) = sel.as_deref() {
                    let mut v = vec![String::new(); page.row_count];
                    for &r_u16 in sel_slice {
                        let r = r_u16 as usize;
                        let s = &data[offsets[r] as usize..offsets[r + 1] as usize];
                        v[r] = String::from_utf8_lossy(s).into_owned();
                    }
                    v
                } else {
                    let mut v = Vec::with_capacity(page.row_count);
                    for r in 0..page.row_count {
                        let s = &data[offsets[r] as usize..offsets[r + 1] as usize];
                        v.push(String::from_utf8_lossy(s).into_owned());
                    }
                    v
                };
                ColumnVector::Text { data: out, nulls }
            }
            (PaxColumn::Bytes { offsets, data, .. }, ColType::Bytes) => {
                let out = if let Some(sel_slice) = sel.as_deref() {
                    let mut v = vec![Vec::new(); page.row_count];
                    for &r_u16 in sel_slice {
                        let r = r_u16 as usize;
                        v[r] = data[offsets[r] as usize..offsets[r + 1] as usize].to_vec();
                    }
                    v
                } else {
                    let mut v = Vec::with_capacity(page.row_count);
                    for r in 0..page.row_count {
                        v.push(data[offsets[r] as usize..offsets[r + 1] as usize].to_vec());
                    }
                    v
                };
                ColumnVector::Bytes { data: out, nulls }
            }
            (PaxColumn::Bytes { offsets, data, .. }, ColType::Jsonb) => {
                let out = if let Some(sel_slice) = sel.as_deref() {
                    let mut v = vec![Vec::new(); page.row_count];
                    for &r_u16 in sel_slice {
                        let r = r_u16 as usize;
                        v[r] = data[offsets[r] as usize..offsets[r + 1] as usize].to_vec();
                    }
                    v
                } else {
                    let mut v = Vec::with_capacity(page.row_count);
                    for r in 0..page.row_count {
                        v.push(data[offsets[r] as usize..offsets[r + 1] as usize].to_vec());
                    }
                    v
                };
                ColumnVector::Jsonb { data: out, nulls }
            }
            (PaxColumn::Bytes { offsets, data, .. }, ColType::Uuid) => {
                let mut out = Vec::with_capacity(page.row_count);
                for r in 0..page.row_count {
                    let s = &data[offsets[r] as usize..offsets[r + 1] as usize];
                    let mut arr = [0u8; 16];
                    if s.len() == 16 {
                        arr.copy_from_slice(s);
                    }
                    out.push(arr);
                }
                ColumnVector::Uuid { data: out, nulls }
            }
            _ => {
                let mut cv = ColumnVector::with_capacity(ct, page.row_count);
                for r in 0..page.row_count {
                    cv.push_value(&pax_col.get_value(r, ct))?;
                }
                cv
            }
        };
        cols.push(col_vec);
    }

    let (has_sel, sel_vec) = match sel {
        Some(v) => (true, v),
        None => (false, Vec::new()),
    };

    Ok(VectorBatch {
        cols,
        row_count: page.row_count,
        sel: sel_vec,
        has_sel,
    })
}

fn find_tablet_for_pk(store: &TableStore, pk_bytes: &[u8]) -> Option<TabletId> {
    if store.schema.pure_range || store.schema.layout.partition_cols == store.schema.layout.pk_cols
    {
        return Some(store.route_tablet(pk_bytes, pk_bytes));
    }
    for bucket in &store.buckets {
        let tid = bucket.route_pk(pk_bytes);
        if let Some(t) = store.tablet(tid)
            && (t.hot.get_raw(pk_bytes).is_some()
                || t.delta.overlay.get_raw(pk_bytes).is_some()
                || t.cold
                    .as_ref()
                    .is_some_and(|c| c.find_row_by_key(pk_bytes).is_some()))
        {
            return Some(tid);
        }
    }
    None
}

fn derive_part_key_from_pk(
    schema: &TableSchema,
    pk_values: &[Value],
    pk_bytes: &[u8],
) -> Option<Vec<u8>> {
    if schema.pure_range {
        return Some(Vec::new());
    }
    if schema.layout.partition_cols == schema.layout.pk_cols {
        return Some(pk_bytes.to_vec());
    }
    let mut part_vals = Vec::with_capacity(schema.layout.partition_cols.len());
    for &pcol in &schema.layout.partition_cols {
        let pos = schema.layout.pk_cols.iter().position(|&c| c == pcol)?;
        part_vals.push(pk_values.get(pos)?.clone());
    }
    let mut out = Vec::with_capacity(32);
    encode_key_into(&part_vals, &mut out);
    Some(out)
}

fn extract_key_bytes(cols: &[u16], row: &[Value]) -> Vec<u8> {
    let mut vals = Vec::with_capacity(cols.len());
    for &c in cols {
        vals.push(row.get(c as usize).cloned().unwrap_or(Value::Null));
    }
    let mut out = Vec::with_capacity(cols.len() * 9);
    encode_key_into(&vals, &mut out);
    out
}

fn try_select_rollup_snapshot(
    snap: &ReadSnapshot,
    ns_id: NamespaceId,
    sql: &str,
) -> Option<ExecResult> {
    let lower = collapse_ws_lower(sql);
    let rest = lower.strip_prefix("select * from ")?;
    if rest.contains(' ') {
        return None;
    }
    if snap.table_by_name_in_ns(ns_id, rest).is_some() {
        return None;
    }
    let rollup = snap.rollups.get(&(ns_id, rest.to_owned()))?;
    let table_schema = snap.table_by_id(rollup.def.table_id)?;
    Some(format_rollup_result(
        table_schema,
        &rollup.def,
        rollup.groups.clone(),
    ))
}

fn format_rollup_result(
    table_schema: &TableSchema,
    def: &RollupDef,
    groups: Vec<(Vec<Value>, PreAggregates)>,
) -> ExecResult {
    let mut columns = Vec::with_capacity(def.group_cols.len() + 4);
    for &ci in &def.group_cols {
        let c = &table_schema.cols[ci as usize];
        columns.push(OutputCol {
            name: c.name.clone(),
            col_type: c.col_type,
        });
    }
    columns.push(OutputCol {
        name: "row_count".into(),
        col_type: ColType::Int64,
    });
    columns.push(OutputCol {
        name: "sum_i64".into(),
        col_type: ColType::Int64,
    });
    columns.push(OutputCol {
        name: "min_i64".into(),
        col_type: ColType::Int64,
    });
    columns.push(OutputCol {
        name: "max_i64".into(),
        col_type: ColType::Int64,
    });

    let mut rows = Vec::with_capacity(groups.len());
    for (gvals, agg) in groups {
        let mut r = gvals;
        r.push(Value::Int64(agg.row_count as i64));
        r.push(Value::Int64(agg.sum_i128 as i64));
        r.push(if agg.has_i64 {
            Value::Int64(agg.min_i64)
        } else {
            Value::Null
        });
        r.push(if agg.has_i64 {
            Value::Int64(agg.max_i64)
        } else {
            Value::Null
        });
        rows.push(r);
    }
    let count = rows.len() as u64;
    ExecResult {
        columns,
        rows,
        rows_affected: count,
        command_tag: format!("SELECT {count}"),
        batches_yielded: 0,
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

fn hash_row_desc_key(epoch: u64, cols: &[OutputCol], formats: &[FormatCode]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ epoch;
    for (i, c) in cols.iter().enumerate() {
        for &b in c.name.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= (c.col_type as u64) << 8;
        h ^= resolve_format(formats, i) as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

pub fn col_type_from_pg_oid(oid: u32) -> ColType {
    match oid {
        16 => ColType::Bool,
        21 | 23 => ColType::Int32,
        20 => ColType::Int64,
        700 | 701 => ColType::Float64,
        17 => ColType::Bytes,
        1114 | 1184 => ColType::Timestamp,
        2950 => ColType::Uuid,
        114 | 3802 => ColType::Jsonb,
        _ => ColType::Text,
    }
}

fn resolve_param_oids(plan: &PhysicalPlan, client_oids: &[u32]) -> Vec<u32> {
    let mut inferred: Vec<Option<ColType>> = Vec::new();
    collect_plan_params(plan, &mut inferred);
    let count = inferred.len().max(client_oids.len());
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let client = client_oids.get(i).copied().unwrap_or(0);
        if client != 0 {
            out.push(client);
        } else if let Some(Some(ty)) = inferred.get(i) {
            out.push(ty.pg_oid());
        } else {
            out.push(ColType::Text.pg_oid());
        }
    }
    out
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
        BoundExpr::Col { .. } | BoundExpr::Literal(_) => {}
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
            Value::Uuid(_) => 24,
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

#[inline]
fn lookup_snapshot_table<'a>(
    snap: &'a ReadSnapshot,
    ns_id: NamespaceId,
    name: &str,
) -> Option<&'a TableSnapshot> {
    let tid = lookup_catalog_table_id(&snap.by_name, ns_id, name)?;
    snap.tables.get(&tid).map(Arc::as_ref)
}

fn resolve_update_i64_col(schema: &TableSchema, col_idx: Option<u16>) -> Result<usize> {
    if let Some(ci) = col_idx {
        let idx = ci as usize;
        let col = schema
            .cols
            .get(idx)
            .ok_or_else(|| ZenonError::InvalidArg(format!("column index {ci} out of range")))?;
        if !matches!(
            col.col_type,
            ColType::Int64 | ColType::Int32 | ColType::Timestamp
        ) {
            return Err(ZenonError::InvalidArg(format!(
                "column '{}' is not integer",
                col.name
            )));
        }
        return Ok(idx);
    }
    for (idx, col) in schema.cols.iter().enumerate() {
        if !schema.layout.pk_cols.contains(&(idx as u16))
            && col.name.eq_ignore_ascii_case("val")
            && matches!(col.col_type, ColType::Int64 | ColType::Int32)
        {
            return Ok(idx);
        }
    }
    for (idx, col) in schema.cols.iter().enumerate() {
        if !schema.layout.pk_cols.contains(&(idx as u16)) && col.col_type == ColType::Int64 {
            return Ok(idx);
        }
    }
    for (idx, col) in schema.cols.iter().enumerate() {
        if !schema.layout.pk_cols.contains(&(idx as u16)) && col.col_type == ColType::Int32 {
            return Ok(idx);
        }
    }
    Err(ZenonError::InvalidArg(format!(
        "table '{}' has no mutable integer column",
        schema.name
    )))
}

#[inline]
fn check_l4_read_gate(gate: ReadGate<'_>) -> Result<()> {
    match check_read_gate(gate) {
        None => Ok(()),
        Some(LocalTryResult::Handled(Err(e))) => Err(e),
        Some(LocalTryResult::NeedsWriter) => {
            Err(ZenonError::TxConflict("leader read lease expired".into()))
        }
        Some(LocalTryResult::Handled(Ok(_))) => Ok(()),
    }
}

#[inline]
pub(crate) fn encode_l4_value(val: &Value, out: &mut Vec<u8>) {
    match val {
        Value::Null => out.push(0u8),
        Value::Bool(b) => {
            out.push(1u8);
            out.push(u8::from(*b));
        }
        Value::Int32(n) => {
            out.push(2u8);
            out.extend_from_slice(&n.to_le_bytes());
        }
        Value::Int64(n) => {
            out.push(3u8);
            out.extend_from_slice(&n.to_le_bytes());
        }
        Value::Float64(f) => {
            out.push(4u8);
            out.extend_from_slice(&f.to_bits().to_le_bytes());
        }
        Value::Text(s) => {
            out.push(5u8);
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        Value::Bytes(b) => {
            out.push(6u8);
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
        Value::Timestamp(t) => {
            out.push(7u8);
            out.extend_from_slice(&t.to_le_bytes());
        }
        Value::Uuid(u) => {
            out.push(8u8);
            out.extend_from_slice(u);
        }
        Value::Jsonb(b) => {
            out.push(9u8);
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
    }
}

fn encode_l4_pax_row(schema: &TableSchema, page: &ColdPaxPage, row_idx: usize, out: &mut Vec<u8>) {
    out.push(1u8);
    out.extend_from_slice(&(schema.cols.len() as u16).to_le_bytes());
    for (ci, col) in schema.cols.iter().enumerate() {
        let pax_col = &page.columns[ci];
        if pax_col.is_null(row_idx) {
            out.push(0u8);
            continue;
        }
        match (col.col_type, pax_col) {
            (ColType::Bool, PaxColumn::Bool { values, .. }) => {
                out.push(1u8);
                out.push(u8::from(values[row_idx] != 0));
            }
            (ColType::Int32, PaxColumn::I32 { values, .. }) => {
                out.push(2u8);
                out.extend_from_slice(&values[row_idx].to_le_bytes());
            }
            (ColType::Int64, PaxColumn::I64 { values, .. }) => {
                out.push(3u8);
                out.extend_from_slice(&values[row_idx].to_le_bytes());
            }
            (ColType::Float64, PaxColumn::F64 { values, .. }) => {
                out.push(4u8);
                out.extend_from_slice(&values[row_idx].to_bits().to_le_bytes());
            }
            (ColType::Text, PaxColumn::Bytes { offsets, data, .. }) => {
                let s = &data[offsets[row_idx] as usize..offsets[row_idx + 1] as usize];
                out.push(5u8);
                out.extend_from_slice(&(s.len() as u32).to_le_bytes());
                out.extend_from_slice(s);
            }
            (ColType::Bytes, PaxColumn::Bytes { offsets, data, .. }) => {
                let b = &data[offsets[row_idx] as usize..offsets[row_idx + 1] as usize];
                out.push(6u8);
                out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                out.extend_from_slice(b);
            }
            (ColType::Timestamp, PaxColumn::I64 { values, .. }) => {
                out.push(7u8);
                out.extend_from_slice(&values[row_idx].to_le_bytes());
            }
            (ColType::Uuid, PaxColumn::Bytes { offsets, data, .. }) => {
                let b = &data[offsets[row_idx] as usize..offsets[row_idx + 1] as usize];
                out.push(8u8);
                if b.len() == 16 {
                    out.extend_from_slice(b);
                } else {
                    out.extend_from_slice(&[0u8; 16]);
                }
            }
            (ColType::Jsonb, PaxColumn::Bytes { offsets, data, .. }) => {
                let b = &data[offsets[row_idx] as usize..offsets[row_idx + 1] as usize];
                out.push(9u8);
                out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                out.extend_from_slice(b);
            }
            _ => {
                let v = pax_col.get_value(row_idx, col.col_type);
                encode_l4_value(&v, out);
            }
        }
    }
}

fn encode_l4_raw_tuple(schema: &TableSchema, raw: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let fixed_len = schema.layout.fixed_region_bytes as usize;
    let var_dir_len = (schema.layout.var_count as usize) * 4;
    if raw.len() < fixed_len + var_dir_len {
        return Err(ZenonError::Corruption("truncated tuple payload".into()));
    }
    out.push(1u8);
    out.extend_from_slice(&(schema.cols.len() as u16).to_le_bytes());
    for (idx, col) in schema.cols.iter().enumerate() {
        if (raw[idx >> 3] & (1u8 << (idx & 7))) != 0 {
            out.push(0u8);
            continue;
        }
        if col.fixed_offset != u16::MAX {
            let pos = col.fixed_offset as usize;
            match col.col_type {
                ColType::Bool => {
                    out.push(1u8);
                    out.push(u8::from(raw[pos] != 0));
                }
                ColType::Int32 => {
                    out.push(2u8);
                    out.extend_from_slice(&raw[pos..pos + 4]);
                }
                ColType::Int64 => {
                    out.push(3u8);
                    out.extend_from_slice(&raw[pos..pos + 8]);
                }
                ColType::Float64 => {
                    out.push(4u8);
                    out.extend_from_slice(&raw[pos..pos + 8]);
                }
                ColType::Timestamp => {
                    out.push(7u8);
                    out.extend_from_slice(&raw[pos..pos + 8]);
                }
                ColType::Uuid => {
                    out.push(8u8);
                    out.extend_from_slice(&raw[pos..pos + 16]);
                }
                _ => out.push(0u8),
            }
        } else {
            let dir_pos = fixed_len + (col.var_slot as usize) * 4;
            let rel_off =
                u32::from_le_bytes(raw[dir_pos..dir_pos + 4].try_into().unwrap()) as usize;
            if rel_off + 4 > raw.len() {
                return Err(ZenonError::Corruption("corrupt var column offset".into()));
            }
            let len = u32::from_le_bytes(raw[rel_off..rel_off + 4].try_into().unwrap()) as usize;
            let end = rel_off + 4 + len;
            if end > raw.len() {
                return Err(ZenonError::Corruption("corrupt var column length".into()));
            }
            let tag = match col.col_type {
                ColType::Text => 5u8,
                ColType::Bytes => 6u8,
                ColType::Jsonb => 9u8,
                _ => 6u8,
            };
            out.push(tag);
            out.extend_from_slice(&(len as u32).to_le_bytes());
            out.extend_from_slice(&raw[rel_off + 4..end]);
        }
    }
    Ok(())
}

#[inline]
fn encode_pk_i64_stack(schema: &TableSchema, pk: i64, buf: &mut [u8; 9]) -> usize {
    let pk_col = schema.layout.pk_cols.first().copied().unwrap_or(0) as usize;
    let ty = schema
        .cols
        .get(pk_col)
        .map_or(ColType::Int64, |c| c.col_type);
    if ty == ColType::Int32 {
        buf[0] = 0x02;
        let ordered = (pk as i32 as u32) ^ 0x8000_0000;
        buf[1..5].copy_from_slice(&ordered.to_be_bytes());
        5
    } else {
        buf[0] = 0x03;
        let ordered = (pk as u64) ^ 0x8000_0000_0000_0000;
        buf[1..9].copy_from_slice(&ordered.to_be_bytes());
        9
    }
}

pub(crate) fn l4_point_lookup_i64(
    snap: &ReadSnapshot,
    ns_id: NamespaceId,
    metrics: &WorkerReadMetrics,
    gate: ReadGate<'_>,
    table_name: &str,
    pk: i64,
    out: &mut Vec<u8>,
) -> Result<()> {
    check_l4_read_gate(gate)?;
    let table = lookup_snapshot_table(snap, ns_id, table_name)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{table_name}' not found")))?;
    let schema = &table.schema;

    let mut key_stack = [0u8; 9];
    let key_len = encode_pk_i64_stack(schema, pk, &mut key_stack);
    let pk_bytes = &key_stack[..key_len];

    out.clear();
    metrics.queries_executed.fetch_add(1, Ordering::Relaxed);

    if schema.pure_range || schema.layout.partition_cols == schema.layout.pk_cols {
        let tid = table.route_tablet(pk_bytes, pk_bytes);
        if let Some(tablet) = table.tablets.get(&tid) {
            return encode_tablet_pk_lookup(schema, tablet, pk_bytes, out);
        }
        out.extend_from_slice(&[0u8, 0u8, 0u8]);
        return Ok(());
    }

    for bucket in &table.buckets {
        let tid = bucket.route_pk(pk_bytes);
        if let Some(tablet) = table.tablets.get(&tid) {
            encode_tablet_pk_lookup(schema, tablet, pk_bytes, out)?;
            if out.first().copied() == Some(1) {
                return Ok(());
            }
            out.clear();
        }
    }
    out.extend_from_slice(&[0u8, 0u8, 0u8]);
    Ok(())
}

fn encode_tablet_pk_lookup(
    schema: &TableSchema,
    tablet: &TabletSnapshot,
    pk_bytes: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if let Some(entry) = tablet.hot_overlay.get(pk_bytes) {
        return match entry {
            Some(raw) => encode_l4_raw_tuple(schema, raw, out),
            None => {
                out.extend_from_slice(&[0u8, 0u8, 0u8]);
                Ok(())
            }
        };
    }
    if let Some(cold) = tablet.cold.as_ref()
        && let Some((page_idx, row_in_page, global_idx)) = cold.find_row_by_key(pk_bytes)
        && !tablet.is_cold_deleted(global_idx)
    {
        encode_l4_pax_row(schema, &cold.pages[page_idx], row_in_page, out);
        return Ok(());
    }
    out.extend_from_slice(&[0u8, 0u8, 0u8]);
    Ok(())
}

pub(crate) fn l4_agg_full(
    snap: &ReadSnapshot,
    ns_id: NamespaceId,
    metrics: &WorkerReadMetrics,
    gate: ReadGate<'_>,
    table_name: &str,
    col_idx: u16,
    out: &mut Vec<u8>,
) -> Result<()> {
    check_l4_read_gate(gate)?;
    let table = lookup_snapshot_table(snap, ns_id, table_name)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{table_name}' not found")))?;
    let ci = col_idx as usize;
    if ci >= table.schema.cols.len() {
        return Err(ZenonError::InvalidArg(format!(
            "column index {col_idx} out of range for table '{table_name}'"
        )));
    }
    metrics.queries_executed.fetch_add(1, Ordering::Relaxed);

    let pa = if let Some(pre) = table.pre_aggregates.as_ref() {
        metrics.pre_agg_hits.fetch_add(1, Ordering::Relaxed);
        pre[ci]
    } else {
        let mut acc = PreAggregates::default();
        for tablet in table.tablets.values() {
            if tablet.is_pure_clean_cold()
                && let Some(cold) = tablet.cold.as_ref()
            {
                acc.merge(&cold.tablet_pre_aggregates[ci]);
                continue;
            }
            if let Some(cold) = tablet.cold.as_ref() {
                for (page_idx, page) in cold.pages.iter().enumerate() {
                    let dead = tablet.page_dead_count(page_idx, page.row_count);
                    if dead >= page.row_count {
                        continue;
                    }
                    let base = page_idx * PAX_PAGE_ROWS;
                    let pax_col = &page.columns[ci];
                    for r in 0..page.row_count {
                        if dead > 0 && tablet.is_cold_deleted(base + r) {
                            continue;
                        }
                        if pax_col.is_null(r) {
                            acc.add_null();
                            continue;
                        }
                        match pax_col {
                            PaxColumn::I64 { values, .. } => acc.add_i64(values[r]),
                            PaxColumn::I32 { values, .. } => acc.add_i64(values[r] as i64),
                            PaxColumn::F64 { values, .. } => acc.add_f64(values[r]),
                            _ => acc.row_count += 1,
                        }
                    }
                }
            }
            if tablet.hot_overlay.has_live() {
                let mut err_slot: Option<ZenonError> = None;
                tablet.hot_overlay.for_each_live(|_pk, payload| {
                    if err_slot.is_some() {
                        return;
                    }
                    match decode_tuple(&table.schema, payload) {
                        Ok(row) => match row[ci] {
                            Value::Null => acc.add_null(),
                            Value::Int64(v) | Value::Timestamp(v) => acc.add_i64(v),
                            Value::Int32(v) => acc.add_i64(v as i64),
                            Value::Float64(v) => acc.add_f64(v),
                            _ => acc.row_count += 1,
                        },
                        Err(e) => err_slot = Some(e),
                    }
                });
                if let Some(e) = err_slot {
                    return Err(e);
                }
            }
        }
        acc
    };

    out.clear();
    out.extend_from_slice(&pa.row_count.to_le_bytes());
    out.extend_from_slice(&pa.sum_i128.to_le_bytes());
    let min_v = if pa.has_i64 { pa.min_i64 } else { 0 };
    let max_v = if pa.has_i64 { pa.max_i64 } else { 0 };
    out.extend_from_slice(&min_v.to_le_bytes());
    out.extend_from_slice(&max_v.to_le_bytes());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn l4_agg_filtered_gt_i64(
    snap: &ReadSnapshot,
    ns_id: NamespaceId,
    metrics: &WorkerReadMetrics,
    gate: ReadGate<'_>,
    table_name: &str,
    group_col: u16,
    filter_col: u16,
    threshold: i64,
    out: &mut Vec<u8>,
) -> Result<()> {
    check_l4_read_gate(gate)?;
    let table = lookup_snapshot_table(snap, ns_id, table_name)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{table_name}' not found")))?;
    let g_idx = group_col as usize;
    let f_idx = filter_col as usize;
    if g_idx >= table.schema.cols.len() || f_idx >= table.schema.cols.len() {
        return Err(ZenonError::InvalidArg(format!(
            "column index out of range (group={group_col}, filter={filter_col})"
        )));
    }
    metrics.queries_executed.fetch_add(1, Ordering::Relaxed);

    let mut dense_used = [false; DENSE_GROUP_LIMIT];
    let mut dense_counts = [0u64; DENSE_GROUP_LIMIT];
    let mut dense_sums = [0i128; DENSE_GROUP_LIMIT];
    let mut overflow: HashMap<i64, (u64, i128)> = HashMap::new();
    let mut sel_buf = [0u16; PAX_PAGE_ROWS];
    let mut pruned_pages = 0u64;
    let mut batches_yielded = 0u64;

    for tablet in table.tablets.values() {
        if let Some(cold) = tablet.cold.as_ref() {
            for (page_idx, page) in cold.pages.iter().enumerate() {
                if page.row_count == 0 {
                    continue;
                }
                if !page.zone_maps[f_idx].may_match_gt_i64(threshold) {
                    pruned_pages += 1;
                    continue;
                }
                let dead_in_page = tablet.page_dead_count(page_idx, page.row_count);
                if dead_in_page >= page.row_count {
                    continue;
                }
                let base = page_idx * PAX_PAGE_ROWS;
                batches_yielded += 1;

                let matched_len = match &page.columns[f_idx] {
                    PaxColumn::I64 { values, nulls } => {
                        let mut n = simd_filter_gt_i64(values, threshold, &mut sel_buf);
                        let col_has_null = nulls.iter().any(|&w| w != 0);
                        if col_has_null || dead_in_page > 0 {
                            let mut w = 0usize;
                            for i in 0..n {
                                let r = sel_buf[i] as usize;
                                if dead_in_page > 0 && tablet.is_cold_deleted(base + r) {
                                    continue;
                                }
                                if col_has_null && page.columns[f_idx].is_null(r) {
                                    continue;
                                }
                                sel_buf[w] = sel_buf[i];
                                w += 1;
                            }
                            n = w;
                        }
                        n
                    }
                    PaxColumn::I32 { values, nulls } => {
                        let col_has_null = nulls.iter().any(|&w| w != 0);
                        let mut w = 0usize;
                        for (r, &v) in values.iter().enumerate().take(page.row_count) {
                            if (v as i64) <= threshold {
                                continue;
                            }
                            if dead_in_page > 0 && tablet.is_cold_deleted(base + r) {
                                continue;
                            }
                            if col_has_null && page.columns[f_idx].is_null(r) {
                                continue;
                            }
                            sel_buf[w] = r as u16;
                            w += 1;
                        }
                        w
                    }
                    _ => {
                        return Err(ZenonError::InvalidArg(
                            "filter column is not integer".into(),
                        ));
                    }
                };

                if matched_len == 0 {
                    continue;
                }

                let g_col = &page.columns[g_idx];
                let f_col = &page.columns[f_idx];
                let g_has_null = pax_col_has_nulls(g_col);

                for &r_u16 in &sel_buf[..matched_len] {
                    let r = r_u16 as usize;
                    if g_has_null && g_col.is_null(r) {
                        continue;
                    }
                    let g_key = match g_col {
                        PaxColumn::I32 { values, .. } => values[r] as i64,
                        PaxColumn::I64 { values, .. } => values[r],
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "group column is not integer".into(),
                            ));
                        }
                    };
                    let val = match f_col {
                        PaxColumn::I64 { values, .. } => values[r] as i128,
                        PaxColumn::I32 { values, .. } => values[r] as i128,
                        _ => 0,
                    };
                    if (0..DENSE_GROUP_LIMIT as i64).contains(&g_key) {
                        let idx = g_key as usize;
                        dense_used[idx] = true;
                        dense_counts[idx] += 1;
                        dense_sums[idx] += val;
                    } else {
                        let entry = overflow.entry(g_key).or_insert((0, 0));
                        entry.0 += 1;
                        entry.1 += val;
                    }
                }
            }
        }

        if tablet.hot_overlay.has_live() {
            let mut err_slot: Option<ZenonError> = None;
            tablet.hot_overlay.for_each_live(|_pk, payload| {
                if err_slot.is_some() {
                    return;
                }
                let row = match decode_tuple(&table.schema, payload) {
                    Ok(r) => r,
                    Err(e) => {
                        err_slot = Some(e);
                        return;
                    }
                };
                let Some(fv) = row[f_idx].as_i64() else {
                    return;
                };
                if fv <= threshold {
                    return;
                }
                let Some(gk) = row[g_idx].as_i64() else {
                    return;
                };
                if (0..DENSE_GROUP_LIMIT as i64).contains(&gk) {
                    let idx = gk as usize;
                    dense_used[idx] = true;
                    dense_counts[idx] += 1;
                    dense_sums[idx] += fv as i128;
                } else {
                    let entry = overflow.entry(gk).or_insert((0, 0));
                    entry.0 += 1;
                    entry.1 += fv as i128;
                }
            });
            if let Some(e) = err_slot {
                return Err(e);
            }
        }
    }

    if pruned_pages > 0 {
        metrics
            .pages_pruned
            .fetch_add(pruned_pages, Ordering::Relaxed);
    }
    if batches_yielded > 0 {
        metrics
            .batches_yielded
            .fetch_add(batches_yielded, Ordering::Relaxed);
    }

    let mut group_count = overflow.len() as u32;
    for &u in &dense_used {
        if u {
            group_count += 1;
        }
    }

    out.clear();
    out.extend_from_slice(&group_count.to_le_bytes());
    for idx in 0..DENSE_GROUP_LIMIT {
        if !dense_used[idx] {
            continue;
        }
        out.extend_from_slice(&(idx as i64).to_le_bytes());
        out.extend_from_slice(&dense_counts[idx].to_le_bytes());
        out.extend_from_slice(&dense_sums[idx].to_le_bytes());
    }
    for (g_key, (cnt, sum)) in overflow {
        out.extend_from_slice(&g_key.to_le_bytes());
        out.extend_from_slice(&cnt.to_le_bytes());
        out.extend_from_slice(&sum.to_le_bytes());
    }
    Ok(())
}

pub(crate) fn encode_l4_exec_result(exec: &ExecResult, out: &mut Vec<u8>) {
    out.clear();
    let row_count = exec.rows.len() as u32;
    let col_count = exec.columns.len() as u16;
    out.extend_from_slice(&row_count.to_le_bytes());
    out.extend_from_slice(&col_count.to_le_bytes());
    out.extend_from_slice(&exec.rows_affected.to_le_bytes());
    for row in &exec.rows {
        for val in row {
            encode_l4_value(val, out);
        }
    }
}
