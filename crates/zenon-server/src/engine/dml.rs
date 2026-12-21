use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use zenon_core::{
    AutoIdKind, BucketId, ColType, IndexId, NamespaceId, PreAggregates, Result, StorageEnv,
    TableId, TableSchema, TxId, VECTOR_BATCH_SIZE, Value, ZenonError, decode_tuple,
    encode_key_into, hash_partition_bucket,
};
use zenon_planner::{
    CatalogProvider, CompiledPlan, DdlPlan, OutputCol, PhysicalPlan, Statement, TxControlPlan,
    parse_sql, plan_sql_cached,
};
use zenon_storage::{PAX_PAGE_ROWS, Tablet};
use zenon_worker::{
    EvaluatedZonePred, ExecResult, InsertOutcome, QueryBackend, TxExecResult, VectorBatch,
    execute_plan,
};

use super::catalog::NsCatalogView;
use super::local_read::{is_read_only_plan, looks_like_write_sql};
use super::pax_scan::{PageSelResult, pax_page_live_sel, pax_page_to_batch_direct};
use super::{
    DeferredExecOutcome, SqlClusterKind, ZenonEngine, ZenonScanCursor, estimate_row_ram,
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
        self.wal_sync_barriers += 1;
        Ok(())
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
                            if !dirty_keys.is_empty() {
                                self.wal_sync_barriers += 1;
                            }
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
                                if !dirty_keys.is_empty() {
                                    self.wal_sync_barriers += 1;
                                }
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
                    match exec_res {
                        Ok(result) => Ok(DeferredExecOutcome {
                            result,
                            wal_dirty: false,
                            full_snapshot_rebuild: false,
                            dirty_keys: Vec::new(),
                        }),
                        Err(e) => {
                            if matches!(compiled.plan, PhysicalPlan::WriteCtePipeline(_)) {
                                self.tx_dirty_tables.remove(&tx_id);
                                self.tx_dirty_keys.remove(&tx_id);
                                let _ = self.tx_mgr.abort_tx(tx_id);
                                *conn_tx = None;
                            }
                            Err(e)
                        }
                    }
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
                        let pruned = zone_preds.iter().any(|zp| {
                            !zp.may_match(&page.zone_maps[zp.col_idx as usize])
                                || !zp.may_match_bloom(&page.bloom_filters[zp.col_idx as usize])
                        });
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

    fn next_bigserial(&mut self, table_id: TableId, col_idx: u16) -> Result<i64> {
        let counter = self
            .bigserial_counters
            .entry((table_id, col_idx))
            .or_insert_with(|| Arc::new(AtomicI64::new(0)));
        Ok(counter.fetch_add(1, Ordering::Relaxed) + 1)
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
                for (col_idx, col) in schema.cols.iter().enumerate() {
                    if col.auto_id == AutoIdKind::BigSerial
                        && let Value::Int64(v) = row[col_idx]
                    {
                        self.sync_bigserial_max(table_id, col_idx as u16, v);
                    }
                }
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
        let bigserial_cols: Vec<u16> = schema
            .cols
            .iter()
            .enumerate()
            .filter(|(_, c)| c.auto_id == AutoIdKind::BigSerial)
            .map(|(i, _)| i as u16)
            .collect();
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
        for col_idx in bigserial_cols {
            if let Some(Value::Int64(v)) = new_row.get(col_idx as usize) {
                self.sync_bigserial_max(table_id, col_idx, *v);
            }
        }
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
        self.exec_ddl_inner(ddl)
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
                "COPY is not supported over ZNW1".into(),
            )),
        }
    }
}
