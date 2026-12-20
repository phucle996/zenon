use std::sync::atomic::Ordering;

use hashbrown::HashMap;
use zenon_core::{
    BucketId, ColDef, ColType, CoreClock, DbId, IndexDef, IndexId, IndexKind, NamespaceId,
    PreAggregates, Result, StorageEnv, TableId, TableSchema, TxId, VECTOR_BATCH_SIZE, Value,
    ZenonError, decode_tuple, encode_key_into, hash_partition_bucket,
};
use zenon_planner::{
    CatalogProvider, CompiledPlan, DdlPlan, OutputCol, PartitionSpec, PhysicalPlan, PlanCache,
    Statement, TxControlPlan, parse_sql, plan_sql_cached,
};
use zenon_storage::{PAX_PAGE_ROWS, Tablet};
use zenon_topology::RaftRole;
use zenon_wire::{FormatCode, PrebakedRowDesc, RowDescField, resolve_format};
use zenon_worker::{
    EvaluatedZonePred, ExecResult, InsertOutcome, QueryBackend, RollupDef, TxExecResult,
    VectorBatch, execute_plan,
};

use super::pax_scan::{
    PageSelResult, pax_page_live_sel, pax_page_to_batch_direct, try_exec_pax_hash_aggregate,
    try_select_rollup_snapshot,
};
use super::read_snapshot::{NsSnapshotView, ReadSnapshot, SnapshotBackend};
use super::{
    CREATE_TABLE_RAM_OVERHEAD, DEFAULT_HASH_BUCKETS, DeferredExecOutcome, LocalTryResult,
    NsCatalogView, PreparedPlanInfo, ReadGate, SqlClusterKind, WorkerReadMetrics, ZenonEngine,
    ZenonScanCursor, default_session_var, estimate_row_ram, estimate_table_store_ram,
    hash_row_desc_key, lookup_catalog_table_id, resolve_param_oids, resolve_update_i64_col,
    strip_trailing_semis, try_lenient_set_map, try_probe_query_common,
};

impl<E: StorageEnv> ZenonEngine<E> {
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

pub(super) fn prepare_statement_with_catalog<C: CatalogProvider>(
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
pub(super) fn check_read_gate(gate: ReadGate<'_>) -> Option<LocalTryResult> {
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
