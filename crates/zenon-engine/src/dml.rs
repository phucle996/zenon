use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use hashbrown::HashSet;
use zenon_core::{
    AutoIdKind, BoxOpKind, BucketId, ColType, CoreClock, IndexId, LockOwner, NamespaceId,
    PreAggregates, Result, RowLockMode, RowLockPolicy, StorageEnv, TableId, TableSchema, TxId,
    VECTOR_BATCH_SIZE, Value, ZenonError, decode_tuple, encode_key_into, encode_tuple_into,
    hash_partition_bucket,
};
use zenon_lock::{LockAcquireOutcome, LockKey, LockRequest};
use zenon_planner::{
    BoundExpr, CatalogProvider, CompiledPlan, DdlPlan, OutputCol, PhysicalPlan, Statement,
    TxControlPlan, parse_sql, plan_sql_cached,
};
use zenon_storage::{PAX_PAGE_ROWS, Tablet};
use zenon_worker::{
    EvaluatedZonePred, ExecResult, InsertOutcome, PARALLEL_WRITE_MIN_ROWS, PreEncodedPutRow,
    QueryBackend, RowLockStep, TxExecResult, VectorBatch, coerce_value, eval_expr,
    execute_compiled_plan, execute_plan, parallel_encode_write_shards, partition_indices_by_key,
};

use super::box_ops::{box_records_to_rows, looks_like_box_ddl};
use super::catalog::NsCatalogView;
use super::local_read::{is_read_only_plan, looks_like_write_sql};
use super::lock_ops::sql_mentions_lock_builtin;
use super::pax_scan::{
    PageSelResult, extract_key_bytes, pax_page_live_sel, pax_page_to_batch_direct,
};
use super::{
    DeferredExecOutcome, PendingRowChange, SqlClusterKind, ZenonEngine, ZenonScanCursor,
    estimate_row_ram, strip_trailing_semis, try_lenient_set_map, try_probe_query_common,
};
use zenon_wal::WalChangeOp;

impl<E: StorageEnv> ZenonEngine<E> {
    pub fn flush_wal_group_commit(&mut self) -> Result<()> {
        self.tx_mgr.wal_mut().flush_group_commit(true)?;
        self.wal_sync_barriers += 1;
        Ok(())
    }

    pub fn table_id_by_name_in_ns(&self, ns_id: NamespaceId, name: &str) -> Option<u32> {
        self.catalog
            .table_by_name_in_ns(ns_id, name)
            .map(|s| s.id.0)
    }

    pub fn classify_sql(&mut self, ns_id: NamespaceId, sql: &str) -> SqlClusterKind {
        let trimmed = strip_trailing_semis(sql);
        if trimmed.is_empty()
            || try_probe_query_common(trimmed, None, self.tx_mgr.hlc().current()).is_some()
            || self.is_select_rollup(ns_id, trimmed)
        {
            return SqlClusterKind::ReadOnly;
        }
        if sql_mentions_lock_builtin(trimmed) || looks_like_box_ddl(trimmed) {
            return SqlClusterKind::Mutating;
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
                Ok(
                    Statement::ShowRoles
                    | Statement::ShowUsers
                    | Statement::ShowNamespaces
                    | Statement::ShowTables
                    | Statement::DescribeTable { .. },
                ) => SqlClusterKind::ReadOnly,
                Ok(
                    Statement::CreateRole(_)
                    | Statement::DropRole(_)
                    | Statement::CreateUser(_)
                    | Statement::DropUser { .. }
                    | Statement::Grant(_)
                    | Statement::Revoke(_)
                    | Statement::ResetPassword { .. }
                    | Statement::CreateNamespace(_)
                    | Statement::AlterNamespace { .. }
                    | Statement::DropNamespace { .. },
                ) => SqlClusterKind::Mutating,
                _ if looks_like_write_sql(trimmed) => SqlClusterKind::Mutating,
                _ => SqlClusterKind::ReadOnly,
            },
        }
    }
}

pub fn format_show_tables_result(entries: Vec<(u32, String, usize, usize)>) -> ExecResult {
    let rows: Vec<Vec<Value>> = entries
        .into_iter()
        .map(|(id, name, cols, idxs)| {
            vec![
                Value::Int64(i64::from(id)),
                Value::Text(name),
                Value::Int64(cols as i64),
                Value::Int64(idxs as i64),
            ]
        })
        .collect();
    let count = rows.len() as u64;
    ExecResult {
        columns: vec![
            OutputCol {
                name: "table_id".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "name".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "columns".into(),
                col_type: ColType::Int64,
            },
            OutputCol {
                name: "indexes".into(),
                col_type: ColType::Int64,
            },
        ],
        rows,
        rows_affected: count,
        command_tag: "SHOW TABLES".into(),
        batches_yielded: 0,
    }
}

pub fn format_describe_table_result(schema: &TableSchema) -> ExecResult {
    let rows: Vec<Vec<Value>> = schema
        .cols
        .iter()
        .enumerate()
        .map(|(idx, col)| {
            let is_pk = schema.layout.pk_cols.contains(&(idx as u16));
            vec![
                Value::Text(col.name.clone()),
                Value::Text(format!("{:?}", col.col_type)),
                Value::Bool(col.nullable),
                Value::Bool(is_pk),
            ]
        })
        .collect();
    let count = rows.len() as u64;
    ExecResult {
        columns: vec![
            OutputCol {
                name: "column".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "type".into(),
                col_type: ColType::Text,
            },
            OutputCol {
                name: "nullable".into(),
                col_type: ColType::Bool,
            },
            OutputCol {
                name: "primary_key".into(),
                col_type: ColType::Bool,
            },
        ],
        rows,
        rows_affected: count,
        command_tag: "DESCRIBE".into(),
        batches_yielded: 0,
    }
}

impl<E: StorageEnv + Send> ZenonEngine<E> {
    fn exec_show_tables_catalog(&self, ns_id: NamespaceId) -> ExecResult {
        let mut entries: Vec<(u32, String, usize, usize)> = self
            .catalog
            .by_name
            .iter()
            .filter(|((ns, _), _)| *ns == ns_id)
            .filter_map(|((_, name), tid)| {
                let schema = self.catalog.by_id.get(tid)?;
                Some((tid.0, name.clone(), schema.cols.len(), schema.indexes.len()))
            })
            .collect();
        entries.sort_by_key(|(id, _, _, _)| *id);
        format_show_tables_result(entries)
    }

    fn exec_describe_table_catalog(&self, ns_id: NamespaceId, name: &str) -> Result<ExecResult> {
        let Some(schema) = self.catalog.table_by_name_in_ns(ns_id, name) else {
            return Err(ZenonError::NotFound(format!("table not found: {name}")));
        };
        Ok(format_describe_table_result(schema))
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

    pub fn execute_sql_statement_deferred(
        &mut self,
        ns_id: NamespaceId,
        conn_tx: &mut Option<TxId>,
        sql: &str,
        params: &[Value],
    ) -> Result<DeferredExecOutcome> {
        self.execute_sql_statement_inner(ns_id, conn_tx, sql, params, false)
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
            return Ok(DeferredExecOutcome::clean(
                ExecResult {
                    columns: Vec::new(),
                    rows: Vec::new(),
                    rows_affected: 0,
                    command_tag: String::new(),
                    batches_yielded: 0,
                },
                false,
            ));
        }

        self.queries_executed += 1;

        if let Some(probe_res) =
            try_probe_query_common(trimmed, *conn_tx, self.tx_mgr.hlc().current())
        {
            return Ok(DeferredExecOutcome::clean(probe_res, false));
        }

        let reactivated = if !ns_id.is_system() {
            self.ensure_namespace_active(ns_id)?
        } else {
            false
        };

        if trimmed
            .as_bytes()
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"show") || p.eq_ignore_ascii_case(b"desc"))
        {
            match parse_sql(trimmed) {
                Ok(Statement::ShowTables) => {
                    return Ok(DeferredExecOutcome::clean(
                        self.exec_show_tables_catalog(ns_id),
                        reactivated,
                    ));
                }
                Ok(Statement::DescribeTable { name }) => {
                    return Ok(DeferredExecOutcome::clean(
                        self.exec_describe_table_catalog(ns_id, &name)?,
                        reactivated,
                    ));
                }
                _ => {}
            }
        }

        if let Some(lock_res) = self.try_exec_lock_sql(ns_id, conn_tx, trimmed, params) {
            return lock_res.map(|mut outcome| {
                outcome.full_snapshot_rebuild |= reactivated;
                outcome
            });
        }

        if let Some(box_res) = self.try_exec_box_sql(ns_id, conn_tx, trimmed, params, sync_wal) {
            return box_res.map(|mut outcome| {
                outcome.full_snapshot_rebuild |= reactivated;
                outcome
            });
        }

        if let Some(rollup_res) = self.try_select_rollup(ns_id, trimmed) {
            return Ok(DeferredExecOutcome::clean(rollup_res?, reactivated));
        }

        let view = NsCatalogView {
            ns_id,
            catalog: &self.catalog,
        };
        let compiled = match plan_sql_cached(&view, &mut self.plan_cache, trimmed) {
            Ok(c) => c,
            Err(e) => {
                if let Some(set_res) = try_lenient_set_map(&mut self.session_vars, trimmed) {
                    return Ok(DeferredExecOutcome::clean(set_res, reactivated));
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
                    Ok(DeferredExecOutcome::clean(
                        ExecResult {
                            columns: Vec::new(),
                            rows: Vec::new(),
                            rows_affected: 0,
                            command_tag: "BEGIN".into(),
                            batches_yielded: 0,
                        },
                        false,
                    ))
                }
                TxControlPlan::Commit => {
                    let mut wal_dirty = false;
                    let mut dirty_keys = Vec::new();
                    let mut committed_changes = Vec::new();
                    if let Some(tx_id) = conn_tx.take() {
                        self.tx_dirty_tables.remove(&tx_id);
                        self.tx_bigserials.remove(&tx_id);
                        dirty_keys = self.tx_dirty_keys.remove(&tx_id).unwrap_or_default();
                        committed_changes = self.tx_row_changes.remove(&tx_id).unwrap_or_default();
                        let use_part = self.tx_use_partitioned_wal.remove(&tx_id);
                        if use_part && !dirty_keys.is_empty() && self.wal_cluster.is_some() {
                            let mut cluster = self.wal_cluster.take().unwrap();
                            let commit_res = self.tx_mgr.commit_tx_partitioned(tx_id, &mut cluster);
                            self.wal_cluster = Some(cluster);
                            let (_, touched) = commit_res?;
                            self.partitioned_wal_commits += touched as u64;
                            self.wal_sync_barriers += 1;
                        } else if sync_wal {
                            self.tx_mgr.commit_tx(tx_id)?;
                            if !dirty_keys.is_empty() {
                                self.wal_sync_barriers += 1;
                            }
                        } else {
                            self.tx_mgr.commit_tx_deferred(tx_id)?;
                            wal_dirty = !dirty_keys.is_empty();
                        }
                        let (_, box_dirty) = self.commit_tx_box_ops(tx_id, sync_wal)?;
                        wal_dirty |= box_dirty;
                        self.release_tx_locks(tx_id, &dirty_keys);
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
                        committed_changes,
                        blocked_waiter: None,
                        blocked_autocommit_tx: None,
                    })
                }
                TxControlPlan::Rollback => {
                    if let Some(tx_id) = conn_tx.take() {
                        self.tx_dirty_tables.remove(&tx_id);
                        self.tx_dirty_keys.remove(&tx_id);
                        self.tx_row_changes.remove(&tx_id);
                        self.tx_use_partitioned_wal.remove(&tx_id);
                        self.tx_bigserials.remove(&tx_id);
                        self.abort_tx_box_ops(tx_id);
                        self.release_tx_locks(tx_id, &[]);
                        let _ = self.tx_mgr.abort_tx(tx_id);
                    }
                    Ok(DeferredExecOutcome::clean(
                        ExecResult {
                            columns: Vec::new(),
                            rows: Vec::new(),
                            rows_affected: 0,
                            command_tag: "ROLLBACK".into(),
                            batches_yielded: 0,
                        },
                        false,
                    ))
                }
                _ => {
                    let r = self.exec_tx(tx_ctrl)?;
                    let count = r.rows.len() as u64;
                    Ok(DeferredExecOutcome::clean(
                        ExecResult {
                            columns: r.columns,
                            rows: r.rows,
                            rows_affected: count,
                            command_tag: r.command_tag,
                            batches_yielded: 0,
                        },
                        false,
                    ))
                }
            },
            PhysicalPlan::Ddl(_) => {
                let result = execute_plan(self, &compiled.plan, params)?;
                Ok(DeferredExecOutcome::clean(result, true))
            }
            PhysicalPlan::BoxOp(op) => {
                self.exec_box_op_plan(self.active_ns, conn_tx, op, params, sync_wal)
            }
            _ => {
                let (tx_id, auto_commit) = match *conn_tx {
                    Some(tx) => (tx, false),
                    None => (self.tx_mgr.begin_tx(), true),
                };
                let saved_bs_len = self.tx_bigserials.get(&tx_id).map_or(0, Vec::len);
                self.active_tx = Some(tx_id);
                self.pending_lock_waiter = None;
                let exec_res = match &compiled.plan {
                    PhysicalPlan::DmlInsert {
                        table_id,
                        col_indices,
                        rows,
                        on_conflict: None,
                        returning,
                        output_cols,
                    } if rows.len() >= PARALLEL_WRITE_MIN_ROWS && self.wal_cores > 1 => self
                        .exec_parallel_batch_insert(ParallelBatchInsert {
                            tx_id,
                            table_id: *table_id,
                            col_indices,
                            rows,
                            returning,
                            output_cols,
                            params,
                        }),
                    _ => execute_compiled_plan(self, compiled, params),
                };
                self.active_tx = None;
                if exec_res.is_err()
                    && let Some(entries) = self.tx_bigserials.get_mut(&tx_id)
                {
                    entries.truncate(saved_bs_len);
                }
                let blocked_waiter = self.pending_lock_waiter.take();

                if let Some(waiter_id) = blocked_waiter
                    && exec_res.is_ok()
                {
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
                        committed_changes: Vec::new(),
                        blocked_waiter: Some(waiter_id),
                        blocked_autocommit_tx: if auto_commit { Some(tx_id) } else { None },
                    });
                }

                if auto_commit {
                    self.tx_dirty_tables.remove(&tx_id);
                    self.tx_bigserials.remove(&tx_id);
                    let dirty_keys = self.tx_dirty_keys.remove(&tx_id).unwrap_or_default();
                    let committed_changes = self.tx_row_changes.remove(&tx_id).unwrap_or_default();
                    let use_part = self.tx_use_partitioned_wal.remove(&tx_id)
                        || matches!(compiled.plan, PhysicalPlan::WriteCtePipeline(_));
                    match exec_res {
                        Ok(res) => {
                            let wal_dirty =
                                if use_part && !dirty_keys.is_empty() && self.wal_cluster.is_some()
                                {
                                    let mut cluster = self.wal_cluster.take().unwrap();
                                    let commit_res =
                                        self.tx_mgr.commit_tx_partitioned(tx_id, &mut cluster);
                                    self.wal_cluster = Some(cluster);
                                    let (_, touched) = commit_res?;
                                    self.partitioned_wal_commits += touched as u64;
                                    self.wal_sync_barriers += 1;
                                    false
                                } else if sync_wal {
                                    self.tx_mgr.commit_tx(tx_id)?;
                                    if !dirty_keys.is_empty() {
                                        self.wal_sync_barriers += 1;
                                    }
                                    false
                                } else {
                                    self.tx_mgr.commit_tx_deferred(tx_id)?;
                                    !dirty_keys.is_empty()
                                };
                            let (_, box_dirty) = self.commit_tx_box_ops(tx_id, sync_wal)?;
                            let wal_dirty = wal_dirty || box_dirty;
                            self.release_tx_locks(tx_id, &dirty_keys);
                            Ok(DeferredExecOutcome {
                                result: res,
                                wal_dirty,
                                full_snapshot_rebuild: false,
                                dirty_keys,
                                committed_changes,
                                blocked_waiter: None,
                                blocked_autocommit_tx: None,
                            })
                        }
                        Err(e) => {
                            self.abort_tx_box_ops(tx_id);
                            self.release_tx_locks(tx_id, &[]);
                            let _ = self.tx_mgr.abort_tx(tx_id);
                            Err(e)
                        }
                    }
                } else {
                    match exec_res {
                        Ok(result) => {
                            if matches!(compiled.plan, PhysicalPlan::WriteCtePipeline(_))
                                && self.wal_cluster.is_some()
                            {
                                self.tx_use_partitioned_wal.insert(tx_id);
                            }
                            Ok(DeferredExecOutcome::clean(result, false))
                        }
                        Err(e) => {
                            if matches!(compiled.plan, PhysicalPlan::WriteCtePipeline(_)) {
                                self.tx_dirty_tables.remove(&tx_id);
                                self.tx_dirty_keys.remove(&tx_id);
                                self.tx_row_changes.remove(&tx_id);
                                self.tx_use_partitioned_wal.remove(&tx_id);
                                self.tx_bigserials.remove(&tx_id);
                                self.abort_tx_box_ops(tx_id);
                                self.release_tx_locks(tx_id, &[]);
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

    fn exec_parallel_batch_insert(&mut self, req: ParallelBatchInsert<'_>) -> Result<ExecResult> {
        let ParallelBatchInsert {
            tx_id,
            table_id,
            col_indices,
            rows,
            returning,
            output_cols,
            params,
        } = req;
        let schema = self
            .catalog
            .table_by_id(table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?
            .clone();

        let bigserial_cols: Vec<u16> = schema
            .cols
            .iter()
            .enumerate()
            .filter(|(_, c)| c.auto_id == AutoIdKind::BigSerial)
            .map(|(i, _)| i as u16)
            .collect();
        let saved_bigserial: Vec<(u16, i64)> = bigserial_cols
            .iter()
            .map(|&col_idx| {
                let prev = self
                    .bigserial_counters
                    .get(&(table_id, col_idx))
                    .map_or(0, |c| c.load(Ordering::Relaxed));
                (col_idx, prev)
            })
            .collect();

        struct EvaluatedBatchInsert {
            rows: Vec<Vec<Value>>,
            encoded_pks: Vec<Vec<u8>>,
            bigserial_max: Vec<i64>,
            total_ram: u64,
        }

        let eval_result: Result<EvaluatedBatchInsert> = (|| {
            let mut eval_rows = Vec::with_capacity(rows.len());
            let mut encoded_pks = Vec::with_capacity(rows.len());
            let mut bigserial_max = vec![0i64; bigserial_cols.len()];
            let mut total_ram = 0u64;

            for row_exprs in rows {
                let mut full_row = vec![Value::Null; schema.cols.len()];
                for (&col_idx, expr) in col_indices.iter().zip(row_exprs.iter()) {
                    let v = match expr {
                        BoundExpr::AutoId(AutoIdKind::BigSerial) => {
                            Value::Int64(self.next_bigserial(table_id, col_idx)?)
                        }
                        other => eval_expr(other, &[], params)?,
                    };
                    full_row[col_idx as usize] =
                        coerce_value(v, schema.cols[col_idx as usize].col_type)?;
                }
                for (col, val) in schema.cols.iter().zip(full_row.iter()) {
                    if val.is_null() && !col.nullable {
                        return Err(ZenonError::InvalidArg(format!(
                            "null value in column '{}' violates NOT NULL constraint",
                            col.name
                        )));
                    }
                }
                for (slot, &col_idx) in bigserial_cols.iter().enumerate() {
                    if let Value::Int64(v) = full_row[col_idx as usize]
                        && v > bigserial_max[slot]
                    {
                        bigserial_max[slot] = v;
                    }
                }
                total_ram = total_ram.saturating_add(estimate_row_ram(&full_row));
                encoded_pks.push(extract_key_bytes(&schema.layout.pk_cols, &full_row));
                eval_rows.push(full_row);
            }
            self.check_ns_write_quota(schema.tenant_id, total_ram)?;
            Ok(EvaluatedBatchInsert {
                rows: eval_rows,
                encoded_pks,
                bigserial_max,
                total_ram,
            })
        })();

        let EvaluatedBatchInsert {
            rows: eval_rows,
            encoded_pks,
            bigserial_max,
            total_ram,
        } = match eval_result {
            Ok(v) => v,
            Err(e) => {
                self.restore_bigserial_counters(table_id, &saved_bigserial);
                return Err(e);
            }
        };

        let shards = partition_indices_by_key(table_id, &encoded_pks, self.wal_cores);
        let same_part_as_pk = schema.layout.partition_cols == schema.layout.pk_cols;
        let encoded_shards =
            parallel_encode_write_shards(&shards, &eval_rows, |_core_idx, indices, all_rows| {
                let mut seen_pks: HashSet<&[u8]> = HashSet::with_capacity(indices.len());
                let mut out = Vec::with_capacity(indices.len());
                for &row_idx in indices {
                    let pk = &encoded_pks[row_idx];
                    if !seen_pks.insert(pk.as_slice()) {
                        return Err(ZenonError::DuplicateKey(format!(
                            "duplicate key in table '{}'",
                            schema.name
                        )));
                    }
                    let row = &all_rows[row_idx];
                    let part_bytes = if same_part_as_pk {
                        pk.clone()
                    } else {
                        extract_key_bytes(&schema.layout.partition_cols, row)
                    };
                    let mut tuple_bytes = Vec::with_capacity(64);
                    encode_tuple_into(&schema, row, &mut tuple_bytes)?;
                    out.push((row_idx, part_bytes, pk.clone(), tuple_bytes));
                }
                Ok(out)
            });

        let encoded_shards = match encoded_shards {
            Ok(v) => v,
            Err(e) => {
                self.restore_bigserial_counters(table_id, &saved_bigserial);
                return Err(e);
            }
        };

        let mut preencoded: Vec<PreEncodedPutRow> = Vec::with_capacity(eval_rows.len());
        let mut ret_rows = if returning.is_empty() {
            Vec::new()
        } else {
            let mut r = Vec::with_capacity(eval_rows.len());
            for row in &eval_rows {
                let mut proj = Vec::with_capacity(returning.len());
                for expr in returning {
                    proj.push(eval_expr(expr, row, params)?);
                }
                r.push(proj);
            }
            r
        };

        let capture_changes = self.should_capture_wal_changes();
        let mut staged_changes: Vec<PendingRowChange> = if capture_changes {
            Vec::with_capacity(eval_rows.len())
        } else {
            Vec::new()
        };
        let mut row_slots: Vec<Option<Vec<Value>>> = eval_rows.into_iter().map(Some).collect();
        for shard_rows in encoded_shards {
            for (row_idx, part_bytes, pk_bytes, tuple_bytes) in shard_rows {
                let row = row_slots[row_idx].take().unwrap();
                if capture_changes {
                    let bucket_id = if pk_bytes.is_empty() {
                        BucketId(0)
                    } else {
                        BucketId(hash_partition_bucket(&pk_bytes, 16).0)
                    };
                    staged_changes.push(PendingRowChange {
                        ns_id: schema.tenant_id,
                        table_id,
                        bucket_id,
                        op: WalChangeOp::Insert,
                        pk: pk_bytes.clone(),
                        before: None,
                        after: Some(tuple_bytes.clone()),
                    });
                }
                preencoded.push(PreEncodedPutRow {
                    part_bytes,
                    pk_bytes,
                    row,
                    tuple_bytes,
                });
            }
        }

        if let Err(e) = self
            .tx_mgr
            .tx_put_preencoded_batch(tx_id, table_id, preencoded)
        {
            self.restore_bigserial_counters(table_id, &saved_bigserial);
            ret_rows.clear();
            return Err(e);
        }

        for (slot, &col_idx) in bigserial_cols.iter().enumerate() {
            if bigserial_max[slot] > 0 {
                self.sync_bigserial_max(table_id, col_idx, bigserial_max[slot]);
            }
        }
        self.add_ns_ram_usage(schema.tenant_id, total_ram);
        for pk_bytes in encoded_pks {
            self.mark_tx_dirty(tx_id, table_id, pk_bytes);
        }
        for ch in staged_changes {
            self.record_tx_change(tx_id, ch);
        }
        self.tx_use_partitioned_wal.insert(tx_id);
        self.parallel_batch_writes += 1;

        let affected = rows.len() as u64;
        Ok(ExecResult {
            columns: output_cols.to_vec(),
            rows: ret_rows,
            rows_affected: affected,
            command_tag: format!("INSERT 0 {affected}"),
            batches_yielded: 0,
        })
    }

    fn restore_bigserial_counters(&mut self, table_id: TableId, saved: &[(u16, i64)]) {
        for &(col_idx, prev) in saved {
            if let Some(counter) = self.bigserial_counters.get(&(table_id, col_idx)) {
                counter.store(prev, Ordering::Relaxed);
            }
        }
    }
}

struct ParallelBatchInsert<'a> {
    tx_id: TxId,
    table_id: TableId,
    col_indices: &'a [u16],
    rows: &'a [Vec<BoundExpr>],
    returning: &'a [BoundExpr],
    output_cols: &'a [OutputCol],
    params: &'a [Value],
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

    fn next_bigserial(&mut self, table_id: TableId, col_idx: u16) -> Result<i64> {
        if let Some(queue) = self.replay_bigserials.as_mut()
            && let Some(pos) = queue
                .iter()
                .position(|&(tid, cidx, _)| tid == table_id.0 && cidx == col_idx)
            && let Some((_, _, val)) = queue.remove(pos)
        {
            self.sync_bigserial_max(table_id, col_idx, val);
            return Ok(val);
        }
        let counter = self
            .bigserial_counters
            .entry((table_id, col_idx))
            .or_insert_with(|| Arc::new(AtomicI64::new(0)));
        let val = counter.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(tx_id) = self.active_tx {
            self.tx_bigserials
                .entry(tx_id)
                .or_default()
                .push((table_id.0, col_idx, val));
        }
        Ok(val)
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
                if self.should_capture_wal_changes() {
                    let mut after = Vec::with_capacity(64);
                    if encode_tuple_into(&schema, &row, &mut after).is_ok() {
                        let bucket_id = if pk_bytes.is_empty() {
                            BucketId(0)
                        } else {
                            BucketId(hash_partition_bucket(&pk_bytes, 16).0)
                        };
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
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?
            .clone();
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

        let new_pk: Vec<Value> = pk_cols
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
        for col_idx in bigserial_cols {
            if let Some(Value::Int64(v)) = new_row.get(col_idx as usize) {
                self.sync_bigserial_max(table_id, col_idx, *v);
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
                let old_bucket = if old_pk_bytes.is_empty() {
                    BucketId(0)
                } else {
                    BucketId(hash_partition_bucket(&old_pk_bytes, 16).0)
                };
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
                let new_bucket = if new_pk_bytes.is_empty() {
                    BucketId(0)
                } else {
                    BucketId(hash_partition_bucket(&new_pk_bytes, 16).0)
                };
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
                let bucket_id = if new_pk_bytes.is_empty() {
                    BucketId(0)
                } else {
                    BucketId(hash_partition_bucket(&new_pk_bytes, 16).0)
                };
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
        let schema_opt = self.catalog.table_by_id(table_id).cloned();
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
                let bucket_id = if pk_bytes.is_empty() {
                    BucketId(0)
                } else {
                    BucketId(hash_partition_bucket(&pk_bytes, 16).0)
                };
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
        let outcome = self.lock_mgr.acquire(LockRequest {
            key: LockKey::row(table_id, pk_bytes),
            owner: LockOwner::Tx(tx_id),
            mode,
            policy,
            now_ns: CoreClock::coarse_ns(),
            timeout_ms: self.lock_timeout_ms(),
            lease_ms: 0,
            auto_grant_on_wake: false,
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
