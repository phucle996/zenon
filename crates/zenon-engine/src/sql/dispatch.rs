use zenon_core::{ColType, NamespaceId, Result, StorageEnv, TableSchema, TxId, Value, ZenonError};
use zenon_planner::{
    CompiledPlan, OutputCol, PhysicalPlan, SqlFirstKeyword, Statement, TxControlPlan,
    classify_first_keyword, parse_sql, plan_sql_cached,
};
use zenon_worker::{
    ExecResult, PARALLEL_WRITE_MIN_ROWS, QueryBackend, execute_compiled_plan, execute_plan,
};

use super::batch_insert::ParallelBatchInsert;
use super::local_read::{is_read_only_plan, looks_like_write_sql};
use crate::boxes::looks_like_box_ddl;
use crate::locks::sql_mentions_lock_builtin;
use crate::session::{strip_trailing_semis, try_lenient_set_session, try_probe_query_common};
use crate::state::catalog::NsCatalogView;
use crate::{DeferredExecOutcome, SqlClusterKind, TxSavepointEntry, ZenonEngine};

impl<E: StorageEnv> ZenonEngine<E> {
    pub fn flush_wal_group_commit(&mut self) -> Result<()> {
        self.flush_wal_group_commit_with_sync(true)
    }

    pub fn flush_wal_group_commit_with_sync(&mut self, sync: bool) -> Result<()> {
        self.tx_mgr.wal_mut().flush_group_commit(sync)?;
        if sync {
            self.wal_sync_barriers += 1;
        }
        Ok(())
    }

    pub fn table_id_by_name_in_ns(&self, ns_id: NamespaceId, name: &str) -> Option<u32> {
        self.catalog
            .table_by_name_in_ns(ns_id, name)
            .map(|s| s.id.0)
    }

    pub fn classify_sql(&mut self, ns_id: NamespaceId, sql: &str) -> SqlClusterKind {
        let trimmed = strip_trailing_semis(sql);
        if trimmed.is_empty() {
            return SqlClusterKind::ReadOnly;
        }
        let first_kw = classify_first_keyword(trimmed);
        match first_kw {
            SqlFirstKeyword::Begin => return SqlClusterKind::TxBegin,
            SqlFirstKeyword::Commit => return SqlClusterKind::TxCommit,
            SqlFirstKeyword::Savepoint | SqlFirstKeyword::Release => return SqlClusterKind::Dml,
            SqlFirstKeyword::Select => {
                if try_probe_query_common(trimmed, None, self.tx_mgr.hlc().current()).is_some()
                    || (!self.catalog.rollups.is_empty() && self.is_select_rollup(ns_id, trimmed))
                {
                    return SqlClusterKind::ReadOnly;
                }
                if (trimmed.as_bytes().contains(&b'(') || trimmed.len() >= 11)
                    && sql_mentions_lock_builtin(trimmed)
                {
                    return SqlClusterKind::Dml;
                }
            }
            SqlFirstKeyword::Create | SqlFirstKeyword::Drop | SqlFirstKeyword::Show
                if looks_like_box_ddl(trimmed) =>
            {
                return match parse_sql(trimmed) {
                    Ok(Statement::ShowBoxes | Statement::ShowBoxRules) => SqlClusterKind::ReadOnly,
                    _ => SqlClusterKind::Ddl,
                };
            }
            _ => {}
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
                PhysicalPlan::TxControl(TxControlPlan::Copy(_)) | PhysicalPlan::Ddl(_) => {
                    SqlClusterKind::Ddl
                }
                PhysicalPlan::BoxOp(zenon_planner::BoxOpPlan::Peek { .. }) => {
                    SqlClusterKind::ReadOnly
                }
                plan if is_read_only_plan(plan) => SqlClusterKind::ReadOnly,
                _ => SqlClusterKind::Dml,
            },
            Err(_) => match parse_sql(trimmed) {
                Ok(
                    Statement::ShowRoles
                    | Statement::ShowUsers
                    | Statement::ShowNamespaces
                    | Statement::ShowTables
                    | Statement::ShowBoxes
                    | Statement::ShowBoxRules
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
                    | Statement::DropNamespace { .. }
                    | Statement::CreateBox(_)
                    | Statement::DropBox { .. }
                    | Statement::CreateBoxRule(_)
                    | Statement::DropBoxRule { .. },
                ) => SqlClusterKind::Ddl,
                _ if looks_like_write_sql(trimmed) => SqlClusterKind::Dml,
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
        .filter(|(_, col)| !col.dropped)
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
        if let Some(waiter_id) = outcome.blocked_waiter {
            self.cancel_lock_waiter(waiter_id);
            if let Some(auto_tx) = outcome.blocked_autocommit_tx {
                self.abort_tx(auto_tx);
            }
            return Err(ZenonError::LockNotAvailable(
                "row is locked by another transaction".into(),
            ));
        }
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

        let first_kw = classify_first_keyword(trimmed);
        if matches!(
            first_kw,
            SqlFirstKeyword::Select | SqlFirstKeyword::ControlOther | SqlFirstKeyword::Other
        ) && let Some(probe_res) =
            try_probe_query_common(trimmed, *conn_tx, self.tx_mgr.hlc().current())
        {
            return Ok(DeferredExecOutcome::clean(probe_res, false));
        }

        let reactivated = if !ns_id.is_system() {
            self.ensure_namespace_active(ns_id)?
        } else {
            false
        };

        if matches!(first_kw, SqlFirstKeyword::Show | SqlFirstKeyword::Describe) {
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

        if matches!(first_kw, SqlFirstKeyword::Select | SqlFirstKeyword::Set)
            && let Some(lock_res) = self.try_exec_lock_sql(ns_id, conn_tx, trimmed, params)
        {
            return lock_res.map(|mut outcome| {
                outcome.full_snapshot_rebuild |= reactivated;
                outcome
            });
        }

        if matches!(
            first_kw,
            SqlFirstKeyword::Create | SqlFirstKeyword::Drop | SqlFirstKeyword::Show
        ) && let Some(box_res) =
            self.try_exec_box_sql(ns_id, conn_tx, trimmed, params, sync_wal)
        {
            return box_res.map(|mut outcome| {
                outcome.full_snapshot_rebuild |= reactivated;
                outcome
            });
        }

        if first_kw == SqlFirstKeyword::Select
            && !self.catalog.rollups.is_empty()
            && let Some(rollup_res) = self.try_select_rollup(ns_id, trimmed)
        {
            return Ok(DeferredExecOutcome::clean(rollup_res?, reactivated));
        }

        let view = NsCatalogView {
            ns_id,
            catalog: &self.catalog,
        };
        let compiled = match plan_sql_cached(&view, &mut self.plan_cache, trimmed) {
            Ok(c) => c,
            Err(e) => {
                if let Some(set_res) = try_lenient_set_session(&mut self.session, trimmed) {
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
                    let (wal_dirty, dirty_keys, committed_changes) =
                        if let Some(tx_id) = conn_tx.take() {
                            let c = self.commit_tx_epilogue_sql(tx_id, sync_wal, false)?;
                            (c.wal_dirty, c.dirty_keys, c.committed_changes)
                        } else {
                            (false, Vec::new(), Vec::new())
                        };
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
                        self.abort_tx(tx_id);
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
                TxControlPlan::Savepoint(name) => {
                    let tx_id = (*conn_tx).ok_or_else(|| {
                        ZenonError::InvalidSql(
                            "SAVEPOINT can only be used in transaction blocks".into(),
                        )
                    })?;
                    let write_set = self.tx_mgr.tx_clone_write_set(tx_id);
                    let scratch = self.tx_state.entry(tx_id).or_default();
                    let entry = TxSavepointEntry {
                        name: name.to_ascii_lowercase(),
                        write_set,
                        dirty_tables: scratch.dirty_tables.clone(),
                        dirty_keys_len: scratch.dirty_keys.len(),
                        row_changes_len: scratch.row_changes.len(),
                        box_ops_len: scratch.box_ops.len(),
                    };
                    scratch.savepoints.push(entry);
                    Ok(DeferredExecOutcome::clean(
                        ExecResult {
                            columns: Vec::new(),
                            rows: Vec::new(),
                            rows_affected: 0,
                            command_tag: "SAVEPOINT".into(),
                            batches_yielded: 0,
                        },
                        false,
                    ))
                }
                TxControlPlan::RollbackToSavepoint(name) => {
                    let tx_id = (*conn_tx).ok_or_else(|| {
                        ZenonError::InvalidSql(
                            "ROLLBACK TO SAVEPOINT can only be used in transaction blocks".into(),
                        )
                    })?;
                    let lower = name.to_ascii_lowercase();
                    let scratch = self.tx_state.get_mut(&tx_id).ok_or_else(|| {
                        ZenonError::InvalidSql(format!("savepoint '{name}' does not exist"))
                    })?;
                    let pos = scratch
                        .savepoints
                        .iter()
                        .rposition(|e| e.name == lower)
                        .ok_or_else(|| {
                            ZenonError::InvalidSql(format!("savepoint '{name}' does not exist"))
                        })?;
                    scratch.savepoints.truncate(pos + 1);
                    let snap = scratch.savepoints[pos].clone();
                    scratch.dirty_tables = snap.dirty_tables;
                    scratch.dirty_keys.truncate(snap.dirty_keys_len);
                    scratch.row_changes.truncate(snap.row_changes_len);
                    scratch.box_ops.truncate(snap.box_ops_len);
                    self.tx_mgr.tx_restore_write_set(tx_id, snap.write_set);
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
                TxControlPlan::ReleaseSavepoint(name) => {
                    let tx_id = (*conn_tx).ok_or_else(|| {
                        ZenonError::InvalidSql(
                            "RELEASE SAVEPOINT can only be used in transaction blocks".into(),
                        )
                    })?;
                    let lower = name.to_ascii_lowercase();
                    let scratch = self.tx_state.get_mut(&tx_id).ok_or_else(|| {
                        ZenonError::InvalidSql(format!("savepoint '{name}' does not exist"))
                    })?;
                    let pos = scratch
                        .savepoints
                        .iter()
                        .rposition(|e| e.name == lower)
                        .ok_or_else(|| {
                            ZenonError::InvalidSql(format!("savepoint '{name}' does not exist"))
                        })?;
                    scratch.savepoints.truncate(pos);
                    Ok(DeferredExecOutcome::clean(
                        ExecResult {
                            columns: Vec::new(),
                            rows: Vec::new(),
                            rows_affected: 0,
                            command_tag: "RELEASE".into(),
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
                self.active_tx = Some(tx_id);
                self.active_exec_limits = self.session.exec_limits();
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
                self.active_exec_limits = zenon_worker::ExecLimits::default();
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
                    let force_part = matches!(compiled.plan, PhysicalPlan::WriteCtePipeline(_));
                    match exec_res {
                        Ok(res) => {
                            let c = self.commit_tx_epilogue_sql(tx_id, sync_wal, force_part)?;
                            Ok(DeferredExecOutcome {
                                result: res,
                                wal_dirty: c.wal_dirty,
                                full_snapshot_rebuild: false,
                                dirty_keys: c.dirty_keys,
                                committed_changes: c.committed_changes,
                                blocked_waiter: None,
                                blocked_autocommit_tx: None,
                            })
                        }
                        Err(e) => {
                            self.abort_tx(tx_id);
                            Err(e)
                        }
                    }
                } else {
                    match exec_res {
                        Ok(result) => {
                            if matches!(compiled.plan, PhysicalPlan::WriteCtePipeline(_))
                                && self.wal_cluster.is_some()
                            {
                                self.tx_state
                                    .entry(tx_id)
                                    .or_default()
                                    .use_partitioned_wal = true;
                            }
                            Ok(DeferredExecOutcome::clean(result, false))
                        }
                        Err(e) => {
                            if matches!(compiled.plan, PhysicalPlan::WriteCtePipeline(_)) {
                                self.abort_tx(tx_id);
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
