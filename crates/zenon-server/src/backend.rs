use std::cell::Cell;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use hashbrown::{HashMap, HashSet};
use serde::{Deserialize, Serialize};
use zenon_core::{
    BucketId, ColDef, ColType, DbId, IndexDef, IndexId, IndexKind, PreAggregates, Result, TableId,
    TableSchema, TenantId, TxId, VECTOR_BATCH_SIZE, Value, ZenonError, encode_key_into,
    hash_partition_bucket,
};
use zenon_env::StorageEnv;
use zenon_sql::{
    BatchCursor, BoundExpr, CatalogProvider, ColumnVector, CompiledPlan, DdlPlan,
    EvaluatedZonePred, ExecResult, InsertOutcome, NullMask, OutputCol, PartitionSpec, PhysicalPlan,
    PlanCache, QueryBackend, TxControlPlan, TxExecResult, VectorBatch, execute_plan,
    plan_sql_cached,
};
use zenon_storage::{ColdPaxPage, CowSnapshotManifest, PaxColumn};
use zenon_tx::{MaintenanceReport, RollupDef, TxManager, TxState};
use zenon_wal::WalConfig;
use zenon_wire::{FormatCode, PrebakedRowDesc, RowDescField, resolve_format};

const SERVER_VERSION_STRING: &str = "16.0 (Zenon 0.1.0)";
const DEFAULT_PLAN_CACHE_CAP: usize = 512;
const DEFAULT_HASH_BUCKETS: u16 = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedCatalog {
    next_table_id: u32,
    next_index_id: u32,
    tables: Vec<TableSchema>,
    rollups: Vec<RollupDef>,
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

struct Catalog {
    by_name: HashMap<String, TableId>,
    by_id: HashMap<TableId, TableSchema>,
    index_by_name: HashMap<String, (TableId, IndexId)>,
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
        let lower = schema.name.to_ascii_lowercase();
        for idx in &schema.indexes {
            self.index_by_name
                .insert(idx.name.to_ascii_lowercase(), (tid, idx.id));
        }
        self.by_name.insert(lower, tid);
        self.by_id.insert(tid, schema);
        self.epoch += 1;
    }

    fn to_persisted(&self) -> PersistedCatalog {
        let mut tables: Vec<TableSchema> = self.by_id.values().cloned().collect();
        tables.sort_by_key(|t| t.id);
        PersistedCatalog {
            next_table_id: self.next_table_id,
            next_index_id: self.next_index_id,
            tables,
            rollups: self.rollups.clone(),
        }
    }
}

impl CatalogProvider for Catalog {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        let id = self.by_name.get(&name.to_ascii_lowercase())?;
        self.by_id.get(id)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.by_id.get(&id)
    }

    fn schema_epoch(&self) -> u64 {
        self.epoch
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

pub struct ZenonEngine<E: StorageEnv> {
    tx_mgr: TxManager<E>,
    data_dir: PathBuf,
    catalog: Catalog,
    plan_cache: PlanCache,
    row_desc_cache: HashMap<u64, PrebakedRowDesc>,
    active_tx: Option<TxId>,
    tx_dirty_tables: HashMap<TxId, HashSet<TableId>>,
    session_vars: HashMap<String, String>,
    queries_executed: u64,
    pre_agg_hits: Cell<u64>,
    pages_pruned: Cell<u64>,
    batches_yielded: Cell<u64>,
}

impl<E: StorageEnv> ZenonEngine<E> {
    pub fn open(env: E, data_dir: impl Into<PathBuf>, wal_cfg: WalConfig) -> Result<Self> {
        let data_dir = data_dir.into();
        fs::create_dir_all(&data_dir)?;
        let wal_dir = data_dir.join("wal");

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

        if let Some(p) = persisted {
            catalog.next_table_id = p.next_table_id.max(1);
            catalog.next_index_id = p.next_index_id.max(1);
            deferred_rollups = p.rollups;
            for mut schema in p.tables {
                deferred_indexes.extend(std::mem::take(&mut schema.indexes));
                base_schemas.push(schema);
            }
        }

        let mut tx_mgr = TxManager::recover(env, &wal_dir, wal_cfg, base_schemas)?;

        for idx in deferred_indexes {
            tx_mgr.create_index(idx)?;
        }
        for rollup in &deferred_rollups {
            tx_mgr.create_rollup(rollup.clone())?;
        }

        let mut table_ids: Vec<TableId> = Vec::new();
        for id in 1..catalog.next_table_id {
            let tid = TableId(id);
            if tx_mgr.table(tid).is_some() {
                table_ids.push(tid);
            }
        }
        for tid in table_ids {
            if let Some(store) = tx_mgr.table(tid) {
                catalog.insert_table(store.schema.clone());
            }
        }
        catalog.rollups = deferred_rollups;

        let mut session_vars = HashMap::new();
        session_vars.insert("server_version".into(), SERVER_VERSION_STRING.into());
        session_vars.insert("server_version_num".into(), "160000".into());
        session_vars.insert("transaction_isolation".into(), "repeatable read".into());
        session_vars.insert("standard_conforming_strings".into(), "on".into());
        session_vars.insert("server_encoding".into(), "UTF8".into());
        session_vars.insert("client_encoding".into(), "UTF8".into());
        session_vars.insert("datestyle".into(), "ISO, MDY".into());
        session_vars.insert("timezone".into(), "UTC".into());
        session_vars.insert("integer_datetimes".into(), "on".into());
        session_vars.insert("extra_float_digits".into(), "1".into());
        session_vars.insert("application_name".into(), String::new());
        session_vars.insert("search_path".into(), "public".into());
        session_vars.insert("max_identifier_length".into(), "63".into());

        Ok(Self {
            tx_mgr,
            data_dir,
            catalog,
            plan_cache: PlanCache::new(DEFAULT_PLAN_CACHE_CAP),
            row_desc_cache: HashMap::new(),
            active_tx: None,
            tx_dirty_tables: HashMap::new(),
            session_vars,
            queries_executed: 0,
            pre_agg_hits: Cell::new(0),
            pages_pruned: Cell::new(0),
            batches_yielded: Cell::new(0),
        })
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
        let key = hash_row_desc_key(self.catalog.epoch, cols, result_formats);
        self.row_desc_cache.entry(key).or_insert_with(|| {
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

    pub fn prepare_statement(
        &mut self,
        sql: &str,
        client_param_oids: &[u32],
    ) -> Result<PreparedPlanInfo> {
        let trimmed = strip_trailing_semis(sql);
        if trimmed.is_empty() {
            return Ok(PreparedPlanInfo {
                param_oids: Vec::new(),
                output_cols: Vec::new(),
            });
        }
        if let Some(res) = self.try_probe_query(trimmed, None) {
            return Ok(PreparedPlanInfo {
                param_oids: client_param_oids.to_vec(),
                output_cols: res.columns,
            });
        }
        let compiled = plan_sql_cached(&self.catalog, &mut self.plan_cache, trimmed)?;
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

    pub fn execute_sql_statement(
        &mut self,
        conn_tx: &mut Option<TxId>,
        sql: &str,
        params: &[Value],
    ) -> Result<ExecResult> {
        let trimmed = strip_trailing_semis(sql);
        if trimmed.is_empty() {
            return Ok(ExecResult {
                columns: Vec::new(),
                rows: Vec::new(),
                rows_affected: 0,
                command_tag: String::new(),
                batches_yielded: 0,
            });
        }

        self.queries_executed += 1;

        if let Some(probe_res) = self.try_probe_query(trimmed, *conn_tx) {
            return Ok(probe_res);
        }

        if let Some(rollup_res) = self.try_select_rollup(trimmed) {
            return rollup_res;
        }

        let compiled = match plan_sql_cached(&self.catalog, &mut self.plan_cache, trimmed) {
            Ok(c) => c,
            Err(e) => {
                if let Some(set_res) = self.try_lenient_set(trimmed) {
                    return Ok(set_res);
                }
                return Err(e);
            }
        };

        self.execute_compiled(conn_tx, &compiled, params)
    }

    fn execute_compiled(
        &mut self,
        conn_tx: &mut Option<TxId>,
        compiled: &CompiledPlan,
        params: &[Value],
    ) -> Result<ExecResult> {
        match &compiled.plan {
            PhysicalPlan::TxControl(tx_ctrl) => match tx_ctrl {
                TxControlPlan::Begin { .. } => {
                    if conn_tx.is_none() {
                        *conn_tx = Some(self.tx_mgr.begin_tx());
                    }
                    Ok(ExecResult {
                        columns: Vec::new(),
                        rows: Vec::new(),
                        rows_affected: 0,
                        command_tag: "BEGIN".into(),
                        batches_yielded: 0,
                    })
                }
                TxControlPlan::Commit => {
                    if let Some(tx_id) = conn_tx.take() {
                        self.tx_dirty_tables.remove(&tx_id);
                        self.tx_mgr.commit_tx(tx_id)?;
                    }
                    Ok(ExecResult {
                        columns: Vec::new(),
                        rows: Vec::new(),
                        rows_affected: 0,
                        command_tag: "COMMIT".into(),
                        batches_yielded: 0,
                    })
                }
                TxControlPlan::Rollback => {
                    if let Some(tx_id) = conn_tx.take() {
                        self.tx_dirty_tables.remove(&tx_id);
                        let _ = self.tx_mgr.abort_tx(tx_id);
                    }
                    Ok(ExecResult {
                        columns: Vec::new(),
                        rows: Vec::new(),
                        rows_affected: 0,
                        command_tag: "ROLLBACK".into(),
                        batches_yielded: 0,
                    })
                }
                _ => {
                    let r = self.exec_tx(tx_ctrl)?;
                    let count = r.rows.len() as u64;
                    Ok(ExecResult {
                        columns: r.columns,
                        rows: r.rows,
                        rows_affected: count,
                        command_tag: r.command_tag,
                        batches_yielded: 0,
                    })
                }
            },
            PhysicalPlan::Ddl(_) => execute_plan(self, &compiled.plan, params),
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
                    match exec_res {
                        Ok(res) => {
                            self.tx_mgr.commit_tx(tx_id)?;
                            Ok(res)
                        }
                        Err(e) => {
                            let _ = self.tx_mgr.abort_tx(tx_id);
                            Err(e)
                        }
                    }
                } else {
                    exec_res
                }
            }
        }
    }

    pub fn seal_table(&mut self, table_name: &str) -> Result<usize> {
        let tid = self
            .catalog
            .table_by_name(table_name)
            .ok_or_else(|| ZenonError::NotFound(format!("table '{table_name}' not found")))?
            .id;
        self.tx_mgr.seal_cold_tablets(tid)
    }

    pub fn seal_all_tables(&mut self) -> Result<usize> {
        let tids: Vec<TableId> = self.catalog.by_id.keys().copied().collect();
        let mut total = 0usize;
        for tid in tids {
            total += self.tx_mgr.seal_cold_tablets(tid)?;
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
        let payload = serde_json::to_vec_pretty(&self.catalog.to_persisted())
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

    fn mark_tx_dirty(&mut self, tx_id: TxId, table_id: TableId) {
        self.tx_dirty_tables
            .entry(tx_id)
            .or_default()
            .insert(table_id);
    }

    fn tx_has_pending_writes(&self, tx_id: TxId, table_id: TableId) -> bool {
        self.tx_dirty_tables
            .get(&tx_id)
            .is_some_and(|set| set.contains(&table_id))
    }

    fn try_probe_query(&self, sql: &str, conn_tx: Option<TxId>) -> Option<ExecResult> {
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
                let id = conn_tx.unwrap_or_else(|| self.tx_mgr.hlc().current()).0 as i64;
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

    fn try_lenient_set(&mut self, sql: &str) -> Option<ExecResult> {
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
        self.session_vars.insert(clean_key, clean_val);
        Some(ExecResult {
            columns: Vec::new(),
            rows: Vec::new(),
            rows_affected: 0,
            command_tag: "SET".into(),
            batches_yielded: 0,
        })
    }

    fn try_select_rollup(&self, sql: &str) -> Option<Result<ExecResult>> {
        let lower = collapse_ws_lower(sql);
        let rest = lower.strip_prefix("select * from ")?;
        if rest.contains(' ') {
            return None;
        }
        if self.catalog.table_by_name(rest).is_some() {
            return None;
        }
        let rollup_store = self.tx_mgr.rollup(rest)?;
        let def = rollup_store.def();
        let table_schema = self.catalog.table_by_id(def.table_id)?;
        let mut columns = Vec::with_capacity(def.group_cols.len() + 5);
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

        let groups = rollup_store.query_all();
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
        Some(Ok(ExecResult {
            columns,
            rows,
            rows_affected: count,
            command_tag: format!("SELECT {count}"),
            batches_yielded: 0,
        }))
    }
}

impl<E: StorageEnv> CatalogProvider for ZenonEngine<E> {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.catalog.table_by_name(name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.catalog.table_by_id(id)
    }

    fn schema_epoch(&self) -> u64 {
        self.catalog.schema_epoch()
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

        let target_tablets: Vec<&zenon_storage::Tablet> = match bucket {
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

        let all_pure_cold = !self.tx_has_pending_writes(tx_id, table_id)
            && !target_tablets.is_empty()
            && target_tablets.iter().all(|t| {
                t.hot.is_empty()
                    && t.delta.overlay.is_empty()
                    && t.delta.dead_count() == 0
                    && t.cold.as_ref().is_some_and(|c| c.all_visible)
            });

        let mut batches = Vec::new();
        if all_pure_cold {
            for tablet in target_tablets {
                let Some(cold) = tablet.cold.as_ref() else {
                    continue;
                };
                for page in &cold.pages {
                    let pruned = zone_preds
                        .iter()
                        .any(|zp| !zp.may_match(&page.zone_maps[zp.col_idx as usize]));
                    if pruned {
                        self.pages_pruned.set(self.pages_pruned.get() + 1);
                        continue;
                    }
                    if page.row_count > 0 {
                        batches.push(pax_page_to_batch(page, &col_types)?);
                    }
                }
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
        std::thread::yield_now();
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
                self.mark_tx_dirty(tx_id, table_id);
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
        let pk_cols = self
            .catalog
            .table_by_id(table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?
            .layout
            .pk_cols
            .clone();

        let new_pk: Vec<Value> = pk_cols
            .iter()
            .map(|&c| new_row[c as usize].clone())
            .collect();
        if new_pk != old_pk {
            self.tx_mgr.tx_delete(tx_id, table_id, old_pk)?;
        }
        self.tx_mgr.tx_put(tx_id, table_id, new_row.clone())?;
        self.mark_tx_dirty(tx_id, table_id);
        Ok(new_row)
    }

    fn delete_row(&mut self, table_id: TableId, pk: &[Value]) -> Result<bool> {
        let tx_id = self
            .active_tx
            .ok_or_else(|| ZenonError::InvalidArg("no active tx for delete_row".into()))?;
        let deleted = self.tx_mgr.tx_delete(tx_id, table_id, pk)?;
        if deleted {
            self.mark_tx_dirty(tx_id, table_id);
        }
        Ok(deleted)
    }

    fn exec_ddl(&mut self, ddl: &DdlPlan) -> Result<String> {
        match ddl {
            DdlPlan::CreateTable(stmt) => {
                let lower = stmt.name.to_ascii_lowercase();
                if self.catalog.by_name.contains_key(&lower) {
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
                    TenantId(1),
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
                let final_schema = self.tx_mgr.table(table_id).unwrap().schema.clone();
                self.catalog.insert_table(final_schema);
                self.row_desc_cache.clear();
                self.persist_catalog()?;
                Ok("CREATE TABLE".into())
            }
            DdlPlan::DropTable(stmt) => {
                let lower = stmt.name.to_ascii_lowercase();
                let Some(&table_id) = self.catalog.by_name.get(&lower) else {
                    if stmt.if_exists {
                        return Ok("DROP TABLE".into());
                    }
                    return Err(ZenonError::NotFound(format!(
                        "table '{}' does not exist",
                        stmt.name
                    )));
                };
                self.tx_mgr.drop_table(table_id)?;
                self.catalog.by_name.remove(&lower);
                if let Some(removed) = self.catalog.by_id.remove(&table_id) {
                    for idx in removed.indexes {
                        self.catalog
                            .index_by_name
                            .remove(&idx.name.to_ascii_lowercase());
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
                if self.catalog.index_by_name.contains_key(&lower_idx) {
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
                    .table_by_name(&stmt.table)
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
                    .insert(lower_idx, (schema.id, index_id));
                self.catalog.epoch += 1;
                self.row_desc_cache.clear();
                self.persist_catalog()?;
                Ok("CREATE INDEX".into())
            }
            DdlPlan::DropIndex(stmt) => {
                let lower_idx = stmt.name.to_ascii_lowercase();
                let Some(&(table_id, index_id)) = self.catalog.index_by_name.get(&lower_idx) else {
                    if stmt.if_exists {
                        return Ok("DROP INDEX".into());
                    }
                    return Err(ZenonError::NotFound(format!(
                        "index '{}' does not exist",
                        stmt.name
                    )));
                };
                self.tx_mgr.drop_index(index_id)?;
                self.catalog.index_by_name.remove(&lower_idx);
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
                    .table_by_name(&stmt.table)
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

fn pax_page_to_batch(page: &ColdPaxPage, col_types: &[ColType]) -> Result<VectorBatch> {
    let mut cols = Vec::with_capacity(col_types.len());
    for (ci, &ct) in col_types.iter().enumerate() {
        let pax_col = &page.columns[ci];
        let mut nulls = NullMask::with_capacity(page.row_count);
        for r in 0..page.row_count {
            nulls.push(pax_col.is_null(r));
        }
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
                let mut out = Vec::with_capacity(page.row_count);
                for r in 0..page.row_count {
                    let s = &data[offsets[r] as usize..offsets[r + 1] as usize];
                    out.push(String::from_utf8_lossy(s).into_owned());
                }
                ColumnVector::Text { data: out, nulls }
            }
            (PaxColumn::Bytes { offsets, data, .. }, ColType::Bytes) => {
                let mut out = Vec::with_capacity(page.row_count);
                for r in 0..page.row_count {
                    out.push(data[offsets[r] as usize..offsets[r + 1] as usize].to_vec());
                }
                ColumnVector::Bytes { data: out, nulls }
            }
            (PaxColumn::Bytes { offsets, data, .. }, ColType::Jsonb) => {
                let mut out = Vec::with_capacity(page.row_count);
                for r in 0..page.row_count {
                    out.push(data[offsets[r] as usize..offsets[r + 1] as usize].to_vec());
                }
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

    Ok(VectorBatch {
        cols,
        row_count: page.row_count,
        sel: Vec::new(),
        has_sel: false,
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
            if let Some(zenon_sql::BoundOnConflict::DoUpdate { assignments }) = on_conflict {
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
