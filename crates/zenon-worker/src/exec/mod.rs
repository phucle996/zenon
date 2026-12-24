mod agg;
mod dml;
mod eval;
pub mod join;
mod scan;
mod wcte;

use std::sync::atomic::{AtomicI64, Ordering as AtomicOrdering};

use zenon_core::{
    BucketId, CoreClock, IndexId, PreAggregates, Result, RowLockMode, RowLockPolicy, TableId,
    Value, ZenonError, encode_key_into,
};
use zenon_observability::{AnalyzeMode, PmuSession};
use zenon_planner::{
    CatalogProvider, CompiledPlan, CompiledProgram, DdlPlan, OutputCol, PhysicalPlan,
    TxControlPlan, compile_batch_pipeline, format_explain,
};

pub use eval::{coerce_value, eval_expr};
pub use scan::{BatchCursor, EvaluatedZonePred};

use eval::{
    coerce_i64_to_type, eval_expr_with_ctes, eval_pred, eval_pred_with_ctes, eval_projection,
    eval_projection_with_ctes,
};

#[derive(Debug, Clone)]
pub enum InsertOutcome {
    Inserted(Vec<Value>),
    Conflict {
        existing_pk: Vec<Value>,
        existing_row: Vec<Value>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowLockStep {
    Acquired,
    Skipped,
    Queued(u64),
}

#[derive(Debug, Clone)]
pub struct TxExecResult {
    pub columns: Vec<OutputCol>,
    pub rows: Vec<Vec<Value>>,
    pub command_tag: String,
}

pub trait QueryBackend: CatalogProvider {
    type ScanCursor<'a>: BatchCursor + Send
    where
        Self: 'a;

    fn pre_aggregates(&self, _table_id: TableId, _col_idx: Option<u16>) -> Option<PreAggregates> {
        None
    }

    fn pk_lookup(&self, table_id: TableId, pk_values: &[Value]) -> Result<Option<Vec<Value>>>;

    fn index_lookup(
        &self,
        table_id: TableId,
        index_id: IndexId,
        is_local: bool,
        bucket: Option<BucketId>,
        key_values: &[Value],
    ) -> Result<Vec<Vec<Value>>>;

    fn open_scan<'a>(
        &'a self,
        table_id: TableId,
        bucket: Option<BucketId>,
        zone_preds: &[EvaluatedZonePred],
    ) -> Result<Self::ScanCursor<'a>>;

    fn open_scan_projected<'a>(
        &'a self,
        table_id: TableId,
        bucket: Option<BucketId>,
        zone_preds: &[EvaluatedZonePred],
        _needed_cols: Option<&[u16]>,
    ) -> Result<Self::ScanCursor<'a>> {
        self.open_scan(table_id, bucket, zone_preds)
    }

    fn open_scan_partitioned<'a>(
        &'a self,
        table_id: TableId,
        bucket: Option<BucketId>,
        zone_preds: &[EvaluatedZonePred],
        needed_cols: Option<&[u16]>,
        partition_idx: usize,
        num_partitions: usize,
    ) -> Result<Self::ScanCursor<'a>> {
        if partition_idx == 0 {
            self.open_scan_projected(table_id, bucket, zone_preds, needed_cols)
        } else {
            let _ = num_partitions;
            Err(ZenonError::InvalidArg(
                "partitioned scan unsupported".into(),
            ))
        }
    }

    fn supports_partitioned_scan(&self) -> bool {
        false
    }

    fn open_partition_scans<'a>(
        &'a self,
        table_id: TableId,
        bucket: Option<BucketId>,
        zone_preds: &[EvaluatedZonePred],
        needed_cols: Option<&[u16]>,
        num_partitions: usize,
    ) -> Result<Option<Vec<Self::ScanCursor<'a>>>>
    where
        Self::ScanCursor<'a>: Send,
    {
        let _ = (table_id, bucket, zone_preds, needed_cols, num_partitions);
        Ok(None)
    }

    fn cooperative_yield(&self) {}

    fn next_bigserial(&mut self, _table_id: TableId, _col_idx: u16) -> Result<i64> {
        static FALLBACK_BIGSERIAL: AtomicI64 = AtomicI64::new(1);
        Ok(FALLBACK_BIGSERIAL.fetch_add(1, AtomicOrdering::Relaxed))
    }

    fn insert_row(&mut self, table_id: TableId, row: Vec<Value>) -> Result<InsertOutcome>;

    fn update_row(
        &mut self,
        table_id: TableId,
        old_pk: &[Value],
        new_row: Vec<Value>,
    ) -> Result<Vec<Value>>;

    fn delete_row(&mut self, table_id: TableId, pk: &[Value]) -> Result<bool>;

    fn exec_ddl(&mut self, ddl: &DdlPlan) -> Result<String>;

    fn exec_tx(&mut self, tx: &TxControlPlan) -> Result<TxExecResult>;

    fn acquire_row_lock(
        &mut self,
        _table_id: TableId,
        _pk_bytes: &[u8],
        _mode: RowLockMode,
        _policy: RowLockPolicy,
    ) -> Result<RowLockStep> {
        Ok(RowLockStep::Acquired)
    }

    fn box_pop(&mut self, _box_name: &str, _limit: usize) -> Result<Vec<Vec<Value>>> {
        Err(ZenonError::InvalidSql(
            "BOX POP unsupported on read-only backend".into(),
        ))
    }

    fn box_claim(
        &mut self,
        _box_name: &str,
        _limit: usize,
        _lease_ms: u64,
    ) -> Result<Vec<Vec<Value>>> {
        Err(ZenonError::InvalidSql(
            "BOX CLAIM unsupported on read-only backend".into(),
        ))
    }

    fn box_push(&mut self, _box_name: &str, _key: &[u8], _payload: &[u8]) -> Result<Option<u64>> {
        Err(ZenonError::InvalidSql(
            "BOX PUSH unsupported on read-only backend".into(),
        ))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExecResult {
    pub columns: Vec<OutputCol>,
    pub rows: Vec<Vec<Value>>,
    pub rows_affected: u64,
    pub command_tag: String,
    pub batches_yielded: u64,
}

pub(super) struct ExecCtx {
    ctes: Vec<Vec<Vec<Value>>>,
    batches_yielded: u64,
}

pub fn execute_compiled_plan<B: QueryBackend>(
    backend: &mut B,
    compiled: &CompiledPlan,
    params: &[Value],
) -> Result<ExecResult> {
    if let Some(pipeline) = &compiled.batch_pipeline {
        return join::stream::execute_batch_pipeline(&*backend, pipeline, params);
    }
    execute_plan(backend, &compiled.plan, params)
}

pub fn execute_program<B: QueryBackend>(
    backend: &mut B,
    program: &CompiledProgram,
    params: &[Value],
) -> Result<ExecResult> {
    if program.schema_epoch != 0 && backend.schema_epoch() != program.schema_epoch {
        return Err(ZenonError::InvalidArg(format!(
            "compiled program schema epoch {} is stale (current {})",
            program.schema_epoch,
            backend.schema_epoch()
        )));
    }
    if let Some(pipeline) = &program.batch_pipeline {
        return join::stream::execute_batch_pipeline(&*backend, pipeline, params);
    }
    execute_plan(backend, &program.plan, params)
}

pub fn execute_plan<B: QueryBackend>(
    backend: &mut B,
    plan: &PhysicalPlan,
    params: &[Value],
) -> Result<ExecResult> {
    match plan {
        PhysicalPlan::Ddl(ddl) => {
            let tag = backend.exec_ddl(ddl)?;
            Ok(ExecResult {
                columns: Vec::new(),
                rows: Vec::new(),
                rows_affected: 0,
                command_tag: tag,
                batches_yielded: 0,
            })
        }
        PhysicalPlan::TxControl(tx) => {
            let r = backend.exec_tx(tx)?;
            let count = r.rows.len() as u64;
            Ok(ExecResult {
                columns: r.columns,
                rows: r.rows,
                rows_affected: count,
                command_tag: r.command_tag,
                batches_yielded: 0,
            })
        }
        PhysicalPlan::Explain {
            analyze,
            perf,
            inner,
            output_cols,
        } => {
            let mut lines = format_explain(inner);
            let pipeline = compile_batch_pipeline(inner);
            if let Some(ref pipe) = pipeline {
                lines.push(format!(
                    "BatchPipeline (build_tables={}, worker_ops={}, parallel_min_rows={:?})",
                    pipe.build_tables.len(),
                    pipe.worker_ops.len(),
                    pipe.parallel_min_rows
                ));
            }
            let mut yielded = 0;
            if *analyze {
                let mode = if *perf {
                    AnalyzeMode::Perf
                } else {
                    AnalyzeMode::Shallow
                };
                if let Some(ref pipe) = pipeline {
                    let (res, report) = join::stream::execute_batch_pipeline_analyzed(
                        &*backend, pipe, params, mode,
                    )?;
                    yielded = res.batches_yielded;
                    lines.extend(report.format_lines());
                } else {
                    let t0 = CoreClock::now_ns();
                    let pmu = if *perf {
                        Some(PmuSession::start(true))
                    } else {
                        None
                    };
                    let res = execute_plan(backend, inner, params)?;
                    let elapsed_us = CoreClock::now_ns().saturating_sub(t0) / 1000;
                    let pmu_counters = pmu.map(PmuSession::finish);
                    yielded = res.batches_yielded;
                    let mode_str = if *perf { "perf" } else { "shallow" };
                    lines.push(format!(
                        "Execution: mode={mode_str}, rows={}, batches_yielded={}, time={}us",
                        res.rows.len(),
                        res.batches_yielded,
                        elapsed_us
                    ));
                    if let Some(counters) = pmu_counters {
                        lines.push(counters.format_line("  Perf [total]: "));
                    }
                }
            }
            let rows = lines.into_iter().map(|l| vec![Value::Text(l)]).collect();
            Ok(ExecResult {
                columns: output_cols.clone(),
                rows,
                rows_affected: 0,
                command_tag: "EXPLAIN".into(),
                batches_yielded: yielded,
            })
        }
        PhysicalPlan::DmlInsert {
            table_id,
            col_indices,
            rows,
            on_conflict,
            returning,
            output_cols,
        } => dml::exec_insert(
            backend,
            dml::InsertArgs {
                table_id: *table_id,
                col_indices,
                rows,
                on_conflict: on_conflict.as_ref(),
                returning,
                output_cols,
            },
            params,
        ),
        PhysicalPlan::DmlUpdate {
            table_id,
            assignments,
            filter,
            pk_lookup,
            returning,
            output_cols,
        } => dml::exec_update(
            backend,
            dml::UpdateArgs {
                table_id: *table_id,
                assignments,
                filter: filter.as_ref(),
                pk_lookup: pk_lookup.as_deref(),
                returning,
                output_cols,
            },
            params,
        ),
        PhysicalPlan::DmlDelete {
            table_id,
            filter,
            pk_lookup,
            returning,
            output_cols,
        } => dml::exec_delete(
            backend,
            *table_id,
            filter.as_ref(),
            pk_lookup.as_deref(),
            returning,
            output_cols,
            params,
        ),
        PhysicalPlan::WriteCtePipeline(pipeline) => {
            wcte::exec_write_cte_pipeline(backend, pipeline, params)
        }
        PhysicalPlan::BoxOp(_) => Err(ZenonError::InvalidSql(
            "BOX operations must be executed by the storage engine".into(),
        )),
        PhysicalPlan::RowLock {
            input,
            table_id,
            lock,
            pk_offset,
            pk_len,
            limit,
            offset,
            output_cols,
        } => {
            let mut ctx = ExecCtx {
                ctes: Vec::new(),
                batches_yielded: 0,
            };
            let candidates = exec_read_plan(&*backend, input, params, &mut ctx)?;
            let mut pk_buf = Vec::with_capacity(64);
            let mut skipped_offset = 0usize;
            let cap = limit.unwrap_or(candidates.len()).min(candidates.len());
            let mut locked_rows = Vec::with_capacity(cap);
            for mut row in candidates {
                if limit.is_some_and(|lim| locked_rows.len() >= lim) {
                    break;
                }
                pk_buf.clear();
                encode_key_into(&row[*pk_offset..*pk_offset + *pk_len], &mut pk_buf);
                match backend.acquire_row_lock(*table_id, &pk_buf, lock.mode, lock.policy)? {
                    RowLockStep::Acquired => {
                        if skipped_offset < *offset {
                            skipped_offset += 1;
                            continue;
                        }
                        row.truncate(*pk_offset);
                        locked_rows.push(row);
                    }
                    RowLockStep::Skipped => continue,
                    RowLockStep::Queued(_) => {
                        return Ok(ExecResult {
                            columns: output_cols.clone(),
                            rows: Vec::new(),
                            rows_affected: 0,
                            command_tag: String::new(),
                            batches_yielded: ctx.batches_yielded,
                        });
                    }
                }
            }
            let count = locked_rows.len() as u64;
            Ok(ExecResult {
                columns: output_cols.clone(),
                rows: locked_rows,
                rows_affected: count,
                command_tag: format!("SELECT {count}"),
                batches_yielded: ctx.batches_yielded,
            })
        }
        _ => {
            let mut ctx = ExecCtx {
                ctes: Vec::new(),
                batches_yielded: 0,
            };
            let rows = exec_read_plan(&*backend, plan, params, &mut ctx)?;
            let count = rows.len() as u64;
            Ok(ExecResult {
                columns: plan.output_cols().to_vec(),
                rows,
                rows_affected: count,
                command_tag: format!("SELECT {count}"),
                batches_yielded: ctx.batches_yielded,
            })
        }
    }
}

fn exec_read_plan<B: QueryBackend>(
    backend: &B,
    plan: &PhysicalPlan,
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    match plan {
        PhysicalPlan::Values { rows, .. } => {
            let mut out = Vec::with_capacity(rows.len());
            for row_exprs in rows {
                let mut vals = Vec::with_capacity(row_exprs.len());
                for e in row_exprs {
                    vals.push(eval_expr_with_ctes(e, &[], params, &ctx.ctes)?);
                }
                out.push(vals);
            }
            Ok(out)
        }
        PhysicalPlan::PreAggregateShortcut { table_id, aggs, .. } => {
            agg::exec_preagg_shortcut(backend, *table_id, aggs, params, ctx)
        }
        PhysicalPlan::PkPointLookup {
            table_id,
            key_exprs,
            residual_filter,
            projection,
            ..
        } => scan::exec_pk_point_lookup(
            backend,
            *table_id,
            key_exprs,
            residual_filter.as_ref(),
            projection,
            params,
        ),
        PhysicalPlan::IndexLookup {
            table_id,
            index_id,
            is_local,
            bucket_prune,
            key_exprs,
            residual_filter,
            projection,
            ..
        } => scan::exec_index_lookup(
            backend,
            scan::IndexLookupArgs {
                table_id: *table_id,
                index_id: *index_id,
                is_local: *is_local,
                bucket_prune: bucket_prune.as_deref(),
                key_exprs,
                residual_filter: residual_filter.as_ref(),
                projection,
            },
            params,
        ),
        PhysicalPlan::ParallelTableScan {
            table_id,
            bucket_prune,
            zone_predicates,
            filter,
            projection,
            needed_cols,
            ..
        } => scan::exec_parallel_table_scan(
            backend,
            scan::TableScanArgs {
                table_id: *table_id,
                bucket_prune: bucket_prune.as_deref(),
                zone_predicates,
                filter: filter.as_ref(),
                projection,
                needed_cols: needed_cols.as_deref(),
                max_rows: None,
            },
            params,
            ctx,
        ),
        PhysicalPlan::WithCte { ctes, main, .. } => {
            let saved_len = ctx.ctes.len();
            for cte in ctes {
                let materialized = exec_read_plan(backend, &cte.plan, params, ctx)?;
                ctx.ctes.push(materialized);
            }
            let res = exec_read_plan(backend, main, params, ctx);
            ctx.ctes.truncate(saved_len);
            res
        }
        PhysicalPlan::CteScan {
            cte_idx,
            filter,
            projection,
            ..
        } => scan::exec_cte_scan(*cte_idx, filter.as_ref(), projection, params, ctx),
        PhysicalPlan::HashJoin {
            left,
            right,
            join_type,
            build_side,
            left_keys,
            right_keys,
            on_filter,
            sink,
            output_swapped,
            limit_hint,
            ..
        }
        | PhysicalPlan::CoLocatedJoin {
            left,
            right,
            join_type,
            build_side,
            left_keys,
            right_keys,
            on_filter,
            sink,
            output_swapped,
            limit_hint,
            ..
        } => join::exec_flat_hash_join(
            backend,
            join::FlatJoinArgs {
                left,
                right,
                join_type: *join_type,
                build_side: *build_side,
                left_keys,
                right_keys,
                on_filter: on_filter.as_ref(),
                sink: *sink,
                output_swapped: *output_swapped,
                limit_hint: *limit_hint,
                max_build_bytes: join::flat_table::DEFAULT_MAX_JOIN_BUILD_BYTES,
            },
            params,
            ctx,
        ),
        PhysicalPlan::HashAggregate {
            input,
            group_exprs,
            aggs,
            having,
            post_proj,
            ..
        } => agg::exec_hash_aggregate(
            backend,
            agg::HashAggArgs {
                input,
                group_exprs,
                aggs,
                having: having.as_ref(),
                post_proj,
            },
            params,
            ctx,
        ),
        PhysicalPlan::Filter { input, predicate } => {
            let rows = exec_read_plan(backend, input, params, ctx)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                if eval_pred_with_ctes(predicate, &row, params, &ctx.ctes)? {
                    out.push(row);
                }
            }
            Ok(out)
        }
        PhysicalPlan::Project { input, exprs, .. } => {
            let rows = exec_read_plan(backend, input, params, ctx)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in &rows {
                out.push(eval_projection_with_ctes(exprs, row, params, &ctx.ctes)?);
            }
            Ok(out)
        }
        PhysicalPlan::Distinct { input } => agg::exec_distinct(backend, input, params, ctx),
        PhysicalPlan::Sort { input, keys } => agg::exec_sort(backend, input, keys, params, ctx),
        PhysicalPlan::Limit {
            input,
            limit,
            offset,
        } => agg::exec_limit(backend, input, *limit, *offset, params, ctx),
        _ => Err(ZenonError::InvalidArg(
            "non-read plan passed to read executor".into(),
        )),
    }
}
