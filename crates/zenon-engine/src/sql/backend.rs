use std::sync::Arc;

use zenon_box::BoxOpKind;
use zenon_core::{
    AutoIdKind, BucketId, ColType, CoreClock, LockOwner, Result, RowLockMode, RowLockPolicy,
    StorageEnv, TableId, TableSchema, VECTOR_BATCH_SIZE, Value, ZenonError, decode_tuple,
    encode_key_into, encode_tuple_into, hash_partition_bucket,
};
use zenon_lock::{LockAcquireOutcome, RowLockReq};
use zenon_planner::{CatalogProvider, DdlPlan, OutputCol, TxControlPlan};
use zenon_storage::{PAX_PAGE_ROWS, PreAggregates, Tablet};
use zenon_wal::WalChangeOp;
use zenon_worker::{
    EvaluatedZonePred, InsertOutcome, QueryBackend, RowLockStep, TxExecResult, VectorBatch,
};

use crate::boxes::box_records_to_rows;
use crate::pax::scan::{PageSelResult, pax_page_live_sel, pax_page_to_batch_direct};
use crate::session::default_session_var;
use crate::{
    PendingRowChange, SequenceLease, ZenonEngine, ZenonScanCursor, cdc_bucket_id, estimate_row_ram,
};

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

    fn table_arc(&self, id: TableId) -> Option<Arc<TableSchema>> {
        self.catalog.table_arc(id)
    }

    fn pk_lookup(&self, table_id: TableId, pk_values: &[Value]) -> Result<Option<Vec<Value>>> {
        let tx_id = self
            .active_tx
            .ok_or_else(|| ZenonError::InvalidArg("no active tx for pk_lookup".into()))?;
        self.tx_mgr.tx_get(tx_id, table_id, pk_values)
    }

    fn index_range_scan_visit(
        &self,
        req: zenon_worker::IndexRangeScanReq<'_>,
        visit: &mut dyn FnMut(&[Value]) -> Result<bool>,
    ) -> Result<()> {
        let tx_id = self
            .active_tx
            .ok_or_else(|| ZenonError::InvalidArg("no active tx for index_range_scan".into()))?;
        self.tx_mgr.tx_scan_index_range_visit(
            tx_id,
            zenon_worker::TxIndexRangeScan {
                table_id: req.table_id,
                index_id: req.index_id,
                bucket_filter: req.bucket,
                lower: req.lower,
                upper: req.upper,
                reverse: req.reverse,
                limit: req.limit,
            },
            |row: Vec<Value>| visit(&row),
        )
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
                            let ci = zp.col_idx as usize;
                            page.zone_maps.get(ci).is_some_and(|zm| !zp.may_match(zm))
                                || page
                                    .bloom_filters
                                    .get(ci)
                                    .is_some_and(|bf| !zp.may_match_bloom(bf))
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
                                batches.push(pax_page_to_batch_direct(
                                    page, schema, &col_types, None,
                                )?);
                            }
                            PageSelResult::Selected(sel) => {
                                batches.push(pax_page_to_batch_direct(
                                    page,
                                    schema,
                                    &col_types,
                                    Some(sel),
                                )?);
                            }
                        }
                    }
                }

                if !tablet.delta.overlay.is_empty() {
                    for (k, meta, payload) in tablet.delta.overlay.scan_raw() {
                        if meta.is_live() && tablet.hot.get_raw(k).is_none() {
                            hot_rows.push(decode_tuple(schema, payload)?);
                        }
                    }
                }
                if !tablet.hot.is_empty() {
                    for (_k, meta, payload) in tablet.hot.scan_raw() {
                        if meta.is_live() {
                            hot_rows.push(decode_tuple(schema, payload)?);
                        }
                    }
                }
            }

            for chunk in hot_rows.chunks(VECTOR_BATCH_SIZE) {
                batches.push(VectorBatch::from_rows(&col_types, chunk)?);
            }
            return Ok(ZenonScanCursor::Eager(batches.into_iter()));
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

        Ok(ZenonScanCursor::Eager(batches.into_iter()))
    }

    fn cooperative_yield(&self) {
        self.batches_yielded.set(self.batches_yielded.get() + 1);
    }

    fn exec_limits(&self) -> zenon_worker::ExecLimits {
        self.active_exec_limits
    }

    fn next_bigserial(&mut self, table_id: TableId, col_idx: u16) -> Result<i64> {
        let lease = self
            .bigserial_counters
            .entry((table_id, col_idx))
            .or_insert_with(|| SequenceLease::from_high_water(0));
        lease.next_checked()
    }

    fn insert_row(&mut self, table_id: TableId, row: Vec<Value>) -> Result<InsertOutcome> {
        let tx_id = self
            .active_tx
            .ok_or_else(|| ZenonError::InvalidArg("no active tx for insert_row".into()))?;
        let schema = self
            .catalog
            .table_arc(table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?;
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
                conflict_cols: schema.layout.pk_cols.clone(),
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
                if self.should_capture_wal_changes() {
                    let mut after = Vec::with_capacity(64);
                    if encode_tuple_into(&schema, &row, &mut after).is_ok() {
                        let bucket_id = cdc_bucket_id(&pk_bytes);
                        self.record_tx_change(
                            tx_id,
                            PendingRowChange {
                                ns_id: schema.tenant_id,
                                table_id,
                                bucket_id,
                                op: WalChangeOp::Insert,
                                pk: pk_bytes.clone(),
                                before: None,
                                after: Some(after),
                            },
                        );
                    }
                }
                self.fire_table_box_rules(tx_id, &schema, BoxOpKind::Insert, &pk_bytes, &row)?;
                self.mark_tx_dirty(tx_id, table_id, pk_bytes);
                Ok(InsertOutcome::Inserted(row))
            }
            Err(ZenonError::DuplicateKey(msg)) => {
                for idx in &schema.indexes {
                    if !idx.unique || !idx.matches_row(&row) {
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
                            conflict_cols: idx.cols.clone(),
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
            .table_arc(table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?;
        let ns_id = schema.tenant_id;
        let row_ram = estimate_row_ram(&new_row);
        self.check_ns_write_quota(ns_id, row_ram)?;

        let capture_changes = self.should_capture_wal_changes();
        let before_bytes = if capture_changes {
            self.tx_mgr
                .tx_get(tx_id, table_id, old_pk)?
                .and_then(|old_row| {
                    let mut buf = Vec::with_capacity(64);
                    encode_tuple_into(&schema, &old_row, &mut buf)
                        .ok()
                        .map(|()| buf)
                })
        } else {
            None
        };

        let new_pk: Vec<Value> = schema
            .layout
            .pk_cols
            .iter()
            .map(|&c| new_row[c as usize].clone())
            .collect();
        let mut old_pk_bytes = Vec::new();
        if new_pk != old_pk {
            self.tx_mgr.tx_delete(tx_id, table_id, old_pk)?;
            old_pk_bytes.reserve(32);
            encode_key_into(old_pk, &mut old_pk_bytes);
            self.mark_tx_dirty(tx_id, table_id, old_pk_bytes.clone());
        }
        self.tx_mgr.tx_put(tx_id, table_id, new_row.clone())?;
        for (col_idx, col) in schema.cols.iter().enumerate() {
            if col.auto_id == AutoIdKind::BigSerial
                && let Some(Value::Int64(v)) = new_row.get(col_idx)
            {
                self.sync_bigserial_max(table_id, col_idx as u16, *v);
            }
        }
        self.add_ns_ram_usage(ns_id, row_ram);
        let mut new_pk_bytes = Vec::with_capacity(32);
        encode_key_into(&new_pk, &mut new_pk_bytes);
        if capture_changes {
            let mut after = Vec::with_capacity(64);
            let after_opt = encode_tuple_into(&schema, &new_row, &mut after)
                .ok()
                .map(|()| after);
            if new_pk != old_pk {
                let old_bucket = cdc_bucket_id(&old_pk_bytes);
                self.record_tx_change(
                    tx_id,
                    PendingRowChange {
                        ns_id,
                        table_id,
                        bucket_id: old_bucket,
                        op: WalChangeOp::Delete,
                        pk: old_pk_bytes,
                        before: before_bytes,
                        after: None,
                    },
                );
                let new_bucket = cdc_bucket_id(&new_pk_bytes);
                self.record_tx_change(
                    tx_id,
                    PendingRowChange {
                        ns_id,
                        table_id,
                        bucket_id: new_bucket,
                        op: WalChangeOp::Insert,
                        pk: new_pk_bytes.clone(),
                        before: None,
                        after: after_opt,
                    },
                );
            } else {
                let bucket_id = cdc_bucket_id(&new_pk_bytes);
                self.record_tx_change(
                    tx_id,
                    PendingRowChange {
                        ns_id,
                        table_id,
                        bucket_id,
                        op: WalChangeOp::Update,
                        pk: new_pk_bytes.clone(),
                        before: before_bytes,
                        after: after_opt,
                    },
                );
            }
        }
        self.fire_table_box_rules(tx_id, &schema, BoxOpKind::Update, &new_pk_bytes, &new_row)?;
        self.mark_tx_dirty(tx_id, table_id, new_pk_bytes);
        Ok(new_row)
    }

    fn delete_row(&mut self, table_id: TableId, pk: &[Value]) -> Result<bool> {
        let tx_id = self
            .active_tx
            .ok_or_else(|| ZenonError::InvalidArg("no active tx for delete_row".into()))?;
        let schema_opt = self.catalog.table_arc(table_id);
        let ns_id = schema_opt
            .as_ref()
            .map(|s| s.tenant_id)
            .unwrap_or(self.active_ns);
        let capture_changes = self.should_capture_wal_changes();
        let has_box_rules = !self.catalog.box_rules.is_empty();
        let before_row = if capture_changes || has_box_rules {
            self.tx_mgr.tx_get(tx_id, table_id, pk).ok().flatten()
        } else {
            None
        };
        let before_bytes = if capture_changes {
            schema_opt.as_ref().and_then(|schema| {
                before_row.as_ref().and_then(|old_row| {
                    let mut buf = Vec::with_capacity(64);
                    encode_tuple_into(schema, old_row, &mut buf)
                        .ok()
                        .map(|()| buf)
                })
            })
        } else {
            None
        };
        let deleted = self.tx_mgr.tx_delete(tx_id, table_id, pk)?;
        if deleted {
            self.sub_ns_ram_usage(ns_id, 64);
            let mut pk_bytes = Vec::with_capacity(32);
            encode_key_into(pk, &mut pk_bytes);
            if let (Some(schema), Some(old_row)) = (schema_opt.as_ref(), before_row.as_ref()) {
                self.fire_table_box_rules(tx_id, schema, BoxOpKind::Delete, &pk_bytes, old_row)?;
            }
            if capture_changes {
                let bucket_id = cdc_bucket_id(&pk_bytes);
                self.record_tx_change(
                    tx_id,
                    PendingRowChange {
                        ns_id,
                        table_id,
                        bucket_id,
                        op: WalChangeOp::Delete,
                        pk: pk_bytes.clone(),
                        before: before_bytes,
                        after: None,
                    },
                );
            }
            self.mark_tx_dirty(tx_id, table_id, pk_bytes);
        }
        Ok(deleted)
    }

    fn exec_ddl(&mut self, ddl: &DdlPlan) -> Result<String> {
        self.exec_ddl_inner(ddl)
    }

    fn exec_tx(&mut self, tx: &TxControlPlan) -> Result<TxExecResult> {
        match tx {
            TxControlPlan::Set { key, value } => {
                self.session.set(key.to_ascii_lowercase(), value.clone());
                Ok(TxExecResult {
                    columns: Vec::new(),
                    rows: Vec::new(),
                    command_tag: "SET".into(),
                })
            }
            TxControlPlan::Show { key } => {
                let lower = key.to_ascii_lowercase();
                let val = self
                    .session
                    .get(&lower)
                    .map(str::to_owned)
                    .or_else(|| default_session_var(&lower).map(str::to_owned))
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
            TxControlPlan::Begin { .. }
            | TxControlPlan::Commit
            | TxControlPlan::Rollback
            | TxControlPlan::Savepoint(_)
            | TxControlPlan::RollbackToSavepoint(_)
            | TxControlPlan::ReleaseSavepoint(_) => Err(ZenonError::InvalidSql(
                "transaction control must execute via execute_sql_statement".into(),
            )),
            TxControlPlan::Copy(_) => Err(ZenonError::InvalidSql(
                "COPY is not supported over ZNW1".into(),
            )),
        }
    }

    fn acquire_row_lock(
        &mut self,
        table_id: TableId,
        pk_bytes: &[u8],
        mode: RowLockMode,
        policy: RowLockPolicy,
    ) -> Result<RowLockStep> {
        let tx_id = self
            .active_tx
            .ok_or_else(|| ZenonError::InvalidArg("no active tx for acquire_row_lock".into()))?;
        let owner = LockOwner::Tx(tx_id);

        if matches!(policy, RowLockPolicy::SkipLocked | RowLockPolicy::NoWait)
            && !self.lock_mgr.owner_has_locks(owner)
            && let Some(flags) = self
                .tx_mgr
                .table(table_id)
                .and_then(|s| s.row_flags(pk_bytes))
            && flags.is_locked_ex()
        {
            return match policy {
                RowLockPolicy::SkipLocked => Ok(RowLockStep::Skipped),
                RowLockPolicy::NoWait => Err(ZenonError::LockNotAvailable(
                    "could not obtain lock on row".into(),
                )),
                RowLockPolicy::Wait => unreachable!(),
            };
        }

        let ns_id = self
            .catalog
            .table_by_id(table_id)
            .map_or(self.active_ns, |s| s.tenant_id);
        let outcome = self.lock_mgr.acquire_row(RowLockReq {
            ns_id,
            table_id,
            pk: pk_bytes,
            owner,
            mode,
            policy,
            now_ns: CoreClock::coarse_ns(),
            timeout_ms: self.lock_timeout_ms(),
        });
        match outcome {
            LockAcquireOutcome::Acquired { row_bits, .. } => {
                if let Some(bits) = row_bits {
                    self.apply_row_bit(table_id, pk_bytes, bits);
                }
                Ok(RowLockStep::Acquired)
            }
            LockAcquireOutcome::Skipped => Ok(RowLockStep::Skipped),
            LockAcquireOutcome::Conflict => Err(ZenonError::LockNotAvailable(
                "could not obtain lock on row".into(),
            )),
            LockAcquireOutcome::Deadlock => Err(ZenonError::DeadlockDetected(
                "deadlock detected while acquiring row lock".into(),
            )),
            LockAcquireOutcome::Queued {
                waiter_id,
                row_bits,
            } => {
                if let Some(bits) = row_bits {
                    self.apply_row_bit(table_id, pk_bytes, bits);
                }
                self.pending_lock_waiter = Some(waiter_id);
                Ok(RowLockStep::Queued(waiter_id.0))
            }
        }
    }

    fn box_pop(&mut self, box_name: &str, limit: usize) -> Result<Vec<Vec<Value>>> {
        let tx_id = self
            .active_tx
            .ok_or_else(|| ZenonError::InvalidArg("no active tx for box_pop".into()))?;
        let recs = self.stage_box_pop(tx_id, self.active_ns, box_name, limit)?;
        Ok(box_records_to_rows(&recs))
    }

    fn box_claim(
        &mut self,
        box_name: &str,
        limit: usize,
        lease_ms: u64,
    ) -> Result<Vec<Vec<Value>>> {
        let recs = self.exec_box_claim_rows(self.active_ns, box_name, limit, lease_ms)?;
        Ok(box_records_to_rows(&recs))
    }

    fn box_push(&mut self, box_name: &str, key: &[u8], payload: &[u8]) -> Result<Option<u64>> {
        let tx_id = self
            .active_tx
            .ok_or_else(|| ZenonError::InvalidArg("no active tx for box_push".into()))?;
        let box_id = self
            .box_id_by_name(self.active_ns, box_name)
            .ok_or_else(|| ZenonError::NotFound(format!("box '{box_name}' not found")))?;
        self.stage_box_push_with_rules(tx_id, box_id, TableId(0), BoxOpKind::Manual, key, payload)
    }
}
