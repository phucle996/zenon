use std::cmp::Ordering;
use std::time::Instant;

use ahash::RandomState;
use hashbrown::{HashMap, HashSet};
use zenon_core::{
    BucketId, ColType, IndexId, PreAggregates, Result, TableId, TableSchema, VECTOR_BATCH_SIZE,
    Value, ZenonError, ZoneMap, encode_key_into, hash_partition_bucket,
};

use zenon_planner::{
    AggFuncAst, AggSpec, BinOpAst, BoundExpr, BoundOnConflict, CatalogProvider, CompiledProgram,
    DdlPlan, JoinType, OutputCol, PhysicalPlan, PreAggSpec, ScalarFuncKind, TxControlPlan,
    UnaryOpAst, ZoneOp, format_explain,
};

use crate::batch::{ColumnVector, VectorBatch};
use crate::simd::{
    simd_filter_between_i64, simd_filter_eq_i64, simd_filter_ge_i64, simd_filter_gt_i64,
    simd_filter_lt_i64, simd_min_max_i64, simd_sum_f64, simd_sum_i64,
};

pub trait BatchCursor {
    fn next_batch(&mut self) -> Result<Option<VectorBatch>>;
}

#[derive(Debug, Clone)]
pub struct EvaluatedZonePred {
    pub col_idx: u16,
    pub op: ZoneOp,
    pub val: Value,
    pub hi_val: Option<Value>,
}

impl EvaluatedZonePred {
    #[inline]
    pub fn may_match(&self, zm: &ZoneMap) -> bool {
        if let Some(v) = self.val.as_i64()
            && zm.has_i64
        {
            return match self.op {
                ZoneOp::Eq => zm.may_match_eq_i64(v),
                ZoneOp::Gt => zm.may_match_gt_i64(v),
                ZoneOp::Ge => zm.may_match_ge_i64(v),
                ZoneOp::Lt => zm.may_match_lt_i64(v),
                ZoneOp::Le => zm.may_match_le_i64(v),
                ZoneOp::Between => {
                    let hi = self.hi_val.as_ref().and_then(Value::as_i64).unwrap_or(v);
                    zm.max_i64 >= v && zm.min_i64 <= hi
                }
            };
        }
        if let Some(v) = self.val.as_f64()
            && zm.has_f64
        {
            return match self.op {
                ZoneOp::Eq => v >= zm.min_f64 && v <= zm.max_f64,
                ZoneOp::Gt => zm.max_f64 > v,
                ZoneOp::Ge => zm.max_f64 >= v,
                ZoneOp::Lt => zm.min_f64 < v,
                ZoneOp::Le => zm.min_f64 <= v,
                ZoneOp::Between => {
                    let hi = self.hi_val.as_ref().and_then(Value::as_f64).unwrap_or(v);
                    zm.max_f64 >= v && zm.min_f64 <= hi
                }
            };
        }
        true
    }
}

#[derive(Debug, Clone)]
pub enum InsertOutcome {
    Inserted(Vec<Value>),
    Conflict {
        existing_pk: Vec<Value>,
        existing_row: Vec<Value>,
    },
}

#[derive(Debug, Clone)]
pub struct TxExecResult {
    pub columns: Vec<OutputCol>,
    pub rows: Vec<Vec<Value>>,
    pub command_tag: String,
}

pub trait QueryBackend: CatalogProvider {
    type ScanCursor<'a>: BatchCursor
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

    fn cooperative_yield(&self) {}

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
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExecResult {
    pub columns: Vec<OutputCol>,
    pub rows: Vec<Vec<Value>>,
    pub rows_affected: u64,
    pub command_tag: String,
    pub batches_yielded: u64,
}

struct ExecCtx {
    ctes: Vec<Vec<Vec<Value>>>,
    batches_yielded: u64,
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
            inner,
            output_cols,
        } => {
            let mut lines = format_explain(inner);
            let mut yielded = 0;
            if *analyze {
                let start = Instant::now();
                let res = execute_plan(backend, inner, params)?;
                let elapsed_us = start.elapsed().as_micros();
                yielded = res.batches_yielded;
                lines.push(format!(
                    "Execution: rows={}, batches_yielded={}, time={}us",
                    res.rows.len(),
                    res.batches_yielded,
                    elapsed_us
                ));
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
        } => exec_insert(
            backend,
            *table_id,
            col_indices,
            rows,
            on_conflict.as_ref(),
            returning,
            output_cols,
            params,
        ),
        PhysicalPlan::DmlUpdate {
            table_id,
            assignments,
            filter,
            pk_lookup,
            returning,
            output_cols,
        } => exec_update(
            backend,
            *table_id,
            assignments,
            filter.as_ref(),
            pk_lookup.as_deref(),
            returning,
            output_cols,
            params,
        ),
        PhysicalPlan::DmlDelete {
            table_id,
            filter,
            pk_lookup,
            returning,
            output_cols,
        } => exec_delete(
            backend,
            *table_id,
            filter.as_ref(),
            pk_lookup.as_deref(),
            returning,
            output_cols,
            params,
        ),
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
                    vals.push(eval_expr(e, &[], params)?);
                }
                out.push(vals);
            }
            Ok(out)
        }
        PhysicalPlan::PreAggregateShortcut { table_id, aggs, .. } => {
            let mut shortcut_row = Vec::with_capacity(aggs.len());
            let mut all_available = true;
            for spec in aggs {
                let Some(pa) = backend.pre_aggregates(*table_id, spec.col_idx) else {
                    all_available = false;
                    break;
                };
                let val = match spec.func {
                    AggFuncAst::Count => {
                        if spec.col_idx.is_none() {
                            Value::Int64(pa.row_count as i64)
                        } else {
                            Value::Int64(pa.row_count.saturating_sub(pa.null_count) as i64)
                        }
                    }
                    AggFuncAst::Sum => {
                        let non_null = pa.row_count.saturating_sub(pa.null_count);
                        if non_null == 0 {
                            Value::Null
                        } else if spec.col_type == ColType::Float64 {
                            Value::Float64(pa.sum_f64)
                        } else {
                            Value::Int64(pa.sum_i128 as i64)
                        }
                    }
                    AggFuncAst::Min => {
                        if spec.col_type == ColType::Float64 {
                            if pa.has_f64 {
                                Value::Float64(pa.min_f64)
                            } else {
                                Value::Null
                            }
                        } else if pa.has_i64 {
                            coerce_i64_to_type(pa.min_i64, spec.col_type)
                        } else {
                            Value::Null
                        }
                    }
                    AggFuncAst::Max => {
                        if spec.col_type == ColType::Float64 {
                            if pa.has_f64 {
                                Value::Float64(pa.max_f64)
                            } else {
                                Value::Null
                            }
                        } else if pa.has_i64 {
                            coerce_i64_to_type(pa.max_i64, spec.col_type)
                        } else {
                            Value::Null
                        }
                    }
                    AggFuncAst::Avg => {
                        let non_null = pa.row_count.saturating_sub(pa.null_count);
                        if non_null == 0 {
                            Value::Null
                        } else if spec.col_type == ColType::Float64 {
                            Value::Float64(pa.sum_f64 / non_null as f64)
                        } else {
                            Value::Float64(pa.sum_i128 as f64 / non_null as f64)
                        }
                    }
                };
                shortcut_row.push(val);
            }
            if all_available {
                return Ok(vec![shortcut_row]);
            }
            exec_preagg_fallback_scan(backend, *table_id, aggs, params, ctx)
        }
        PhysicalPlan::PkPointLookup {
            table_id,
            key_exprs,
            residual_filter,
            projection,
            ..
        } => {
            let schema = backend
                .table_by_id(*table_id)
                .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?;
            let mut key_vals = Vec::with_capacity(key_exprs.len());
            for (i, expr) in key_exprs.iter().enumerate() {
                let raw = eval_expr(expr, &[], params)?;
                let col_ty = schema.cols[schema.layout.pk_cols[i] as usize].col_type;
                key_vals.push(coerce_value(raw, col_ty)?);
            }
            let Some(row) = backend.pk_lookup(*table_id, &key_vals)? else {
                return Ok(Vec::new());
            };
            if let Some(pred) = residual_filter
                && !eval_pred(pred, &row, params)?
            {
                return Ok(Vec::new());
            }
            Ok(vec![eval_projection(projection, &row, params)?])
        }
        PhysicalPlan::IndexLookup {
            table_id,
            index_id,
            is_local,
            bucket_prune,
            key_exprs,
            residual_filter,
            projection,
            ..
        } => {
            let schema = backend
                .table_by_id(*table_id)
                .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?;
            let idx_def = schema
                .indexes
                .iter()
                .find(|idx| idx.id == *index_id)
                .ok_or_else(|| ZenonError::NotFound(format!("index {:?} not found", index_id)))?;
            let mut key_vals = Vec::with_capacity(key_exprs.len());
            for (i, expr) in key_exprs.iter().enumerate() {
                let raw = eval_expr(expr, &[], params)?;
                let col_ty = schema.cols[idx_def.cols[i] as usize].col_type;
                key_vals.push(coerce_value(raw, col_ty)?);
            }
            let bucket = eval_bucket_prune(schema, bucket_prune.as_deref(), params)?;
            let matched =
                backend.index_lookup(*table_id, *index_id, *is_local, bucket, &key_vals)?;
            let mut out = Vec::with_capacity(matched.len());
            for row in &matched {
                if let Some(pred) = residual_filter
                    && !eval_pred(pred, row, params)?
                {
                    continue;
                }
                out.push(eval_projection(projection, row, params)?);
            }
            Ok(out)
        }
        PhysicalPlan::ParallelTableScan {
            table_id,
            bucket_prune,
            zone_predicates,
            filter,
            projection,
            ..
        } => {
            let schema = backend
                .table_by_id(*table_id)
                .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?;
            let bucket = eval_bucket_prune(schema, bucket_prune.as_deref(), params)?;
            let mut eval_zps = Vec::with_capacity(zone_predicates.len());
            for zp in zone_predicates {
                let val = eval_expr(&zp.val, &[], params)?;
                let hi_val = match &zp.hi_val {
                    Some(h) => Some(eval_expr(h, &[], params)?),
                    None => None,
                };
                eval_zps.push(EvaluatedZonePred {
                    col_idx: zp.col_idx,
                    op: zp.op,
                    val,
                    hi_val,
                });
            }

            let mut cursor = backend.open_scan(*table_id, bucket, &eval_zps)?;
            let mut out = Vec::new();
            let mut sel_scratch = vec![0u16; VECTOR_BATCH_SIZE];
            while let Some(mut batch) = cursor.next_batch()? {
                if let Some(pred) = filter {
                    apply_vectorized_filter(&mut batch, pred, params, &mut sel_scratch)?;
                }
                if !batch.is_empty() {
                    project_batch_into(&batch, projection, params, &mut out)?;
                }
                ctx.batches_yielded += 1;
                backend.cooperative_yield();
            }
            Ok(out)
        }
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
        } => {
            let rows = ctx
                .ctes
                .get(*cte_idx as usize)
                .ok_or_else(|| ZenonError::InvalidArg("invalid CTE reference".into()))?
                .clone();
            let mut out = Vec::with_capacity(rows.len());
            for row in &rows {
                if let Some(pred) = filter
                    && !eval_pred(pred, row, params)?
                {
                    continue;
                }
                out.push(eval_projection(projection, row, params)?);
            }
            Ok(out)
        }
        PhysicalPlan::HashJoin {
            left,
            right,
            join_type,
            left_keys,
            right_keys,
            on_filter,
            ..
        }
        | PhysicalPlan::CoLocatedJoin {
            left,
            right,
            join_type,
            left_keys,
            right_keys,
            on_filter,
            ..
        } => exec_hash_join(
            backend,
            left,
            right,
            *join_type,
            left_keys,
            right_keys,
            on_filter.as_ref(),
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
        } => exec_hash_aggregate(
            backend,
            input,
            group_exprs,
            aggs,
            having.as_ref(),
            post_proj,
            params,
            ctx,
        ),
        PhysicalPlan::Filter { input, predicate } => {
            let rows = exec_read_plan(backend, input, params, ctx)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                if eval_pred(predicate, &row, params)? {
                    out.push(row);
                }
            }
            Ok(out)
        }
        PhysicalPlan::Project { input, exprs, .. } => {
            let rows = exec_read_plan(backend, input, params, ctx)?;
            let mut out = Vec::with_capacity(rows.len());
            for row in &rows {
                out.push(eval_projection(exprs, row, params)?);
            }
            Ok(out)
        }
        PhysicalPlan::Distinct { input } => {
            let rows = exec_read_plan(backend, input, params, ctx)?;
            let mut seen: HashSet<Vec<u8>, RandomState> =
                HashSet::with_capacity_and_hasher(rows.len(), RandomState::default());
            let mut out = Vec::with_capacity(rows.len());
            let mut key_buf = Vec::new();
            for row in rows {
                key_buf.clear();
                encode_key_into(&row, &mut key_buf);
                if seen.insert(key_buf.clone()) {
                    out.push(row);
                }
            }
            Ok(out)
        }
        PhysicalPlan::Sort { input, keys } => {
            let rows = exec_read_plan(backend, input, params, ctx)?;
            let mut keyed: Vec<(Vec<Value>, Vec<Value>)> = Vec::with_capacity(rows.len());
            for row in rows {
                let mut k = Vec::with_capacity(keys.len());
                for sk in keys {
                    k.push(eval_expr(&sk.expr, &row, params)?);
                }
                keyed.push((k, row));
            }
            keyed.sort_by(|(ka, _), (kb, _)| {
                for (i, sk) in keys.iter().enumerate() {
                    let va = &ka[i];
                    let vb = &kb[i];
                    let ord = match (va.is_null(), vb.is_null()) {
                        (true, true) => Ordering::Equal,
                        (true, false) => {
                            let nulls_first = sk.nulls_first.unwrap_or(sk.desc);
                            if nulls_first {
                                Ordering::Less
                            } else {
                                Ordering::Greater
                            }
                        }
                        (false, true) => {
                            let nulls_first = sk.nulls_first.unwrap_or(sk.desc);
                            if nulls_first {
                                Ordering::Greater
                            } else {
                                Ordering::Less
                            }
                        }
                        (false, false) => {
                            let c = va.cmp_sql(vb);
                            if sk.desc { c.reverse() } else { c }
                        }
                    };
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                Ordering::Equal
            });
            Ok(keyed.into_iter().map(|(_, r)| r).collect())
        }
        PhysicalPlan::Limit {
            input,
            limit,
            offset,
        } => {
            let rows = exec_read_plan(backend, input, params, ctx)?;
            let iter = rows.into_iter().skip(*offset);
            let out = match limit {
                Some(n) => iter.take(*n).collect(),
                None => iter.collect(),
            };
            Ok(out)
        }
        _ => Err(ZenonError::InvalidArg(
            "non-read plan passed to read executor".into(),
        )),
    }
}

fn exec_preagg_fallback_scan<B: QueryBackend>(
    backend: &B,
    table_id: TableId,
    specs: &[PreAggSpec],
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    let mut states: Vec<AggState> = specs
        .iter()
        .map(|s| AggState::new(s.func, false, s.col_type))
        .collect();
    let mut cursor = backend.open_scan(table_id, None, &[])?;
    while let Some(batch) = cursor.next_batch()? {
        if !batch.has_sel {
            for (spec, st) in specs.iter().zip(states.iter_mut()) {
                match (spec.func, spec.col_idx) {
                    (AggFuncAst::Count, None) => {
                        st.count += batch.row_count as u64;
                    }
                    (AggFuncAst::Sum, Some(ci)) => match &batch.cols[ci as usize] {
                        ColumnVector::Int64 { data, nulls } if !nulls.has_nulls() => {
                            st.count += data.len() as u64;
                            st.sum_i128 += simd_sum_i64(data);
                        }
                        ColumnVector::Float64 { data, nulls } if !nulls.has_nulls() => {
                            st.count += data.len() as u64;
                            st.sum_f64 += simd_sum_f64(data);
                        }
                        col => {
                            for r in 0..batch.row_count {
                                st.update(&col.get_value(r))?;
                            }
                        }
                    },
                    (AggFuncAst::Min, Some(ci)) => match &batch.cols[ci as usize] {
                        ColumnVector::Int64 { data, nulls } if !nulls.has_nulls() => {
                            if let Some((mn, _)) = simd_min_max_i64(data) {
                                st.update(&Value::Int64(mn))?;
                            }
                        }
                        col => {
                            for r in 0..batch.row_count {
                                st.update(&col.get_value(r))?;
                            }
                        }
                    },
                    (AggFuncAst::Max, Some(ci)) => match &batch.cols[ci as usize] {
                        ColumnVector::Int64 { data, nulls } if !nulls.has_nulls() => {
                            if let Some((_, mx)) = simd_min_max_i64(data) {
                                st.update(&Value::Int64(mx))?;
                            }
                        }
                        col => {
                            for r in 0..batch.row_count {
                                st.update(&col.get_value(r))?;
                            }
                        }
                    },
                    (AggFuncAst::Avg, Some(ci)) => match &batch.cols[ci as usize] {
                        ColumnVector::Int64 { data, nulls } if !nulls.has_nulls() => {
                            st.count += data.len() as u64;
                            st.sum_f64 += simd_sum_i64(data) as f64;
                        }
                        ColumnVector::Float64 { data, nulls } if !nulls.has_nulls() => {
                            st.count += data.len() as u64;
                            st.sum_f64 += simd_sum_f64(data);
                        }
                        col => {
                            for r in 0..batch.row_count {
                                st.update(&col.get_value(r))?;
                            }
                        }
                    },
                    (_, Some(ci)) => {
                        let col = &batch.cols[ci as usize];
                        for r in 0..batch.row_count {
                            st.update(&col.get_value(r))?;
                        }
                    }
                    (_, None) => {
                        let _ = params;
                    }
                }
            }
        } else {
            for &row_idx in &batch.sel {
                let r = row_idx as usize;
                for (spec, st) in specs.iter().zip(states.iter_mut()) {
                    match spec.col_idx {
                        None => st.count += 1,
                        Some(ci) => st.update(&batch.cols[ci as usize].get_value(r))?,
                    }
                }
            }
        }
        ctx.batches_yielded += 1;
        backend.cooperative_yield();
    }
    let row = states.into_iter().map(|s| s.finalize()).collect();
    Ok(vec![row])
}

#[allow(clippy::too_many_arguments)]
fn exec_hash_join<B: QueryBackend>(
    backend: &B,
    left: &PhysicalPlan,
    right: &PhysicalPlan,
    join_type: JoinType,
    left_keys: &[BoundExpr],
    right_keys: &[BoundExpr],
    on_filter: Option<&BoundExpr>,
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    let left_rows = exec_read_plan(backend, left, params, ctx)?;
    let right_rows = exec_read_plan(backend, right, params, ctx)?;
    let right_width = right.output_cols().len();

    let mut out = Vec::new();
    if left_keys.is_empty() {
        for lr in &left_rows {
            let mut matched = false;
            for rr in &right_rows {
                let mut combined = Vec::with_capacity(lr.len() + rr.len());
                combined.extend_from_slice(lr);
                combined.extend_from_slice(rr);
                let ok = match on_filter {
                    Some(f) => eval_pred(f, &combined, params)?,
                    None => true,
                };
                if ok {
                    out.push(combined);
                    matched = true;
                }
            }
            if !matched && join_type == JoinType::Left {
                let mut combined = Vec::with_capacity(lr.len() + right_width);
                combined.extend_from_slice(lr);
                combined.resize(lr.len() + right_width, Value::Null);
                out.push(combined);
            }
        }
        return Ok(out);
    }

    let mut ht: HashMap<Vec<u8>, Vec<usize>, RandomState> =
        HashMap::with_capacity_and_hasher(right_rows.len(), RandomState::default());
    let mut key_vals = Vec::with_capacity(right_keys.len());
    let mut key_buf = Vec::new();

    for (ri, rr) in right_rows.iter().enumerate() {
        key_vals.clear();
        let mut any_null = false;
        for rk in right_keys {
            let v = eval_expr(rk, rr, params)?;
            if v.is_null() {
                any_null = true;
                break;
            }
            key_vals.push(normalize_join_key(v));
        }
        if any_null {
            continue;
        }
        key_buf.clear();
        encode_key_into(&key_vals, &mut key_buf);
        ht.entry(key_buf.clone()).or_default().push(ri);
    }

    for (idx, lr) in left_rows.iter().enumerate() {
        key_vals.clear();
        let mut any_null = false;
        for lk in left_keys {
            let v = eval_expr(lk, lr, params)?;
            if v.is_null() {
                any_null = true;
                break;
            }
            key_vals.push(normalize_join_key(v));
        }
        let mut matched = false;
        if !any_null {
            key_buf.clear();
            encode_key_into(&key_vals, &mut key_buf);
            if let Some(matches) = ht.get(&key_buf) {
                for &ri in matches {
                    let rr = &right_rows[ri];
                    let mut combined = Vec::with_capacity(lr.len() + rr.len());
                    combined.extend_from_slice(lr);
                    combined.extend_from_slice(rr);
                    let ok = match on_filter {
                        Some(f) => eval_pred(f, &combined, params)?,
                        None => true,
                    };
                    if ok {
                        out.push(combined);
                        matched = true;
                    }
                }
            }
        }
        if !matched && join_type == JoinType::Left {
            let mut combined = Vec::with_capacity(lr.len() + right_width);
            combined.extend_from_slice(lr);
            combined.resize(lr.len() + right_width, Value::Null);
            out.push(combined);
        }
        if (idx + 1) % VECTOR_BATCH_SIZE == 0 {
            ctx.batches_yielded += 1;
            backend.cooperative_yield();
        }
    }

    Ok(out)
}

fn normalize_join_key(v: Value) -> Value {
    match v {
        Value::Int32(n) => Value::Int64(n as i64),
        other => other,
    }
}

struct AggState {
    func: AggFuncAst,
    distinct: bool,
    col_type: ColType,
    count: u64,
    sum_i128: i128,
    sum_f64: f64,
    min_val: Option<Value>,
    max_val: Option<Value>,
    seen: HashSet<Vec<u8>, RandomState>,
}

impl AggState {
    fn new(func: AggFuncAst, distinct: bool, col_type: ColType) -> Self {
        Self {
            func,
            distinct,
            col_type,
            count: 0,
            sum_i128: 0,
            sum_f64: 0.0,
            min_val: None,
            max_val: None,
            seen: HashSet::with_hasher(RandomState::default()),
        }
    }

    fn update(&mut self, val: &Value) -> Result<()> {
        if val.is_null() {
            return Ok(());
        }
        if self.distinct {
            let mut buf = Vec::new();
            encode_key_into(std::slice::from_ref(val), &mut buf);
            if !self.seen.insert(buf) {
                return Ok(());
            }
        }
        self.count += 1;
        match self.func {
            AggFuncAst::Count => {}
            AggFuncAst::Sum => {
                if self.col_type == ColType::Float64 {
                    self.sum_f64 += val.as_f64().unwrap_or(0.0);
                } else {
                    self.sum_i128 += val.as_i64().unwrap_or(0) as i128;
                }
            }
            AggFuncAst::Avg => {
                self.sum_f64 += val.as_f64().unwrap_or(0.0);
            }
            AggFuncAst::Min => match &self.min_val {
                None => self.min_val = Some(val.clone()),
                Some(cur) if val.cmp_sql(cur) == Ordering::Less => self.min_val = Some(val.clone()),
                _ => {}
            },
            AggFuncAst::Max => match &self.max_val {
                None => self.max_val = Some(val.clone()),
                Some(cur) if val.cmp_sql(cur) == Ordering::Greater => {
                    self.max_val = Some(val.clone());
                }
                _ => {}
            },
        }
        Ok(())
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
            AggFuncAst::Min => self.min_val.unwrap_or(Value::Null),
            AggFuncAst::Max => self.max_val.unwrap_or(Value::Null),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn exec_hash_aggregate<B: QueryBackend>(
    backend: &B,
    input: &PhysicalPlan,
    group_exprs: &[BoundExpr],
    aggs: &[AggSpec],
    having: Option<&BoundExpr>,
    post_proj: &[BoundExpr],
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    let rows = exec_read_plan(backend, input, params, ctx)?;

    if group_exprs.is_empty() {
        let mut states: Vec<AggState> = aggs
            .iter()
            .map(|a| AggState::new(a.func, a.distinct, a.col_type))
            .collect();
        for row in &rows {
            for (spec, st) in aggs.iter().zip(states.iter_mut()) {
                match &spec.arg {
                    None => st.count += 1,
                    Some(arg_expr) => {
                        let v = eval_expr(arg_expr, row, params)?;
                        st.update(&v)?;
                    }
                }
            }
        }
        let agg_row: Vec<Value> = states.into_iter().map(AggState::finalize).collect();
        if let Some(h) = having
            && !eval_pred(h, &agg_row, params)?
        {
            return Ok(Vec::new());
        }
        return Ok(vec![eval_projection(post_proj, &agg_row, params)?]);
    }

    let mut groups: HashMap<Vec<u8>, usize, RandomState> =
        HashMap::with_hasher(RandomState::default());
    let mut group_keys_vec: Vec<Vec<Value>> = Vec::new();
    let mut group_states: Vec<Vec<AggState>> = Vec::new();
    let mut key_buf = Vec::new();

    for row in &rows {
        let mut gvals = Vec::with_capacity(group_exprs.len());
        for g in group_exprs {
            gvals.push(eval_expr(g, row, params)?);
        }
        key_buf.clear();
        encode_key_into(&gvals, &mut key_buf);
        let gidx = if let Some(&idx) = groups.get(&key_buf) {
            idx
        } else {
            let idx = group_keys_vec.len();
            groups.insert(key_buf.clone(), idx);
            group_keys_vec.push(gvals);
            group_states.push(
                aggs.iter()
                    .map(|a| AggState::new(a.func, a.distinct, a.col_type))
                    .collect(),
            );
            idx
        };
        let states = &mut group_states[gidx];
        for (spec, st) in aggs.iter().zip(states.iter_mut()) {
            match &spec.arg {
                None => st.count += 1,
                Some(arg_expr) => {
                    let v = eval_expr(arg_expr, row, params)?;
                    st.update(&v)?;
                }
            }
        }
    }

    let mut out = Vec::with_capacity(group_keys_vec.len());
    for (gvals, states) in group_keys_vec.into_iter().zip(group_states) {
        let mut combined = gvals;
        combined.extend(states.into_iter().map(AggState::finalize));
        if let Some(h) = having
            && !eval_pred(h, &combined, params)?
        {
            continue;
        }
        out.push(eval_projection(post_proj, &combined, params)?);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn exec_insert<B: QueryBackend>(
    backend: &mut B,
    table_id: TableId,
    col_indices: &[u16],
    rows: &[Vec<BoundExpr>],
    on_conflict: Option<&BoundOnConflict>,
    returning: &[BoundExpr],
    output_cols: &[OutputCol],
    params: &[Value],
) -> Result<ExecResult> {
    let schema = backend
        .table_by_id(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?
        .clone();

    let mut affected = 0u64;
    let mut ret_rows = Vec::new();

    for row_exprs in rows {
        let mut full_row = vec![Value::Null; schema.cols.len()];
        for (&col_idx, expr) in col_indices.iter().zip(row_exprs.iter()) {
            let v = eval_expr(expr, &[], params)?;
            full_row[col_idx as usize] = coerce_value(v, schema.cols[col_idx as usize].col_type)?;
        }
        for (col, val) in schema.cols.iter().zip(full_row.iter()) {
            if val.is_null() && !col.nullable {
                return Err(ZenonError::InvalidArg(format!(
                    "null value in column '{}' violates NOT NULL constraint",
                    col.name
                )));
            }
        }
        match backend.insert_row(table_id, full_row.clone())? {
            InsertOutcome::Inserted(inserted) => {
                affected += 1;
                if !returning.is_empty() {
                    ret_rows.push(eval_projection(returning, &inserted, params)?);
                }
            }
            InsertOutcome::Conflict {
                existing_pk,
                existing_row,
            } => match on_conflict {
                None => {
                    return Err(ZenonError::DuplicateKey(format!(
                        "duplicate key in table '{}'",
                        schema.name
                    )));
                }
                Some(BoundOnConflict::DoNothing) => {}
                Some(BoundOnConflict::DoUpdate { assignments }) => {
                    let mut combined = Vec::with_capacity(existing_row.len() + full_row.len());
                    combined.extend_from_slice(&existing_row);
                    combined.extend_from_slice(&full_row);
                    let mut updated = existing_row;
                    for (col_idx, expr) in assignments {
                        let v = eval_expr(expr, &combined, params)?;
                        updated[*col_idx as usize] =
                            coerce_value(v, schema.cols[*col_idx as usize].col_type)?;
                    }
                    let final_row = backend.update_row(table_id, &existing_pk, updated)?;
                    affected += 1;
                    if !returning.is_empty() {
                        ret_rows.push(eval_projection(returning, &final_row, params)?);
                    }
                }
            },
        }
    }

    Ok(ExecResult {
        columns: output_cols.to_vec(),
        rows: ret_rows,
        rows_affected: affected,
        command_tag: format!("INSERT 0 {affected}"),
        batches_yielded: 0,
    })
}

#[allow(clippy::too_many_arguments)]
fn exec_update<B: QueryBackend>(
    backend: &mut B,
    table_id: TableId,
    assignments: &[(u16, BoundExpr)],
    filter: Option<&BoundExpr>,
    pk_lookup: Option<&[BoundExpr]>,
    returning: &[BoundExpr],
    output_cols: &[OutputCol],
    params: &[Value],
) -> Result<ExecResult> {
    let schema = backend
        .table_by_id(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?
        .clone();

    let mut targets: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();
    let mut batches_yielded = 0u64;

    if let Some(pk_exprs) = pk_lookup {
        let mut pk_vals = Vec::with_capacity(pk_exprs.len());
        for (i, e) in pk_exprs.iter().enumerate() {
            let v = eval_expr(e, &[], params)?;
            let ty = schema.cols[schema.layout.pk_cols[i] as usize].col_type;
            pk_vals.push(coerce_value(v, ty)?);
        }
        if let Some(row) = backend.pk_lookup(table_id, &pk_vals)? {
            targets.push((pk_vals, row));
        }
    } else {
        let mut sel_scratch = vec![0u16; VECTOR_BATCH_SIZE];
        let mut cursor = backend.open_scan(table_id, None, &[])?;
        while let Some(mut batch) = cursor.next_batch()? {
            if let Some(pred) = filter {
                apply_vectorized_filter(&mut batch, pred, params, &mut sel_scratch)?;
            }
            for row in batch.to_rows() {
                let pk: Vec<Value> = schema
                    .layout
                    .pk_cols
                    .iter()
                    .map(|&c| row[c as usize].clone())
                    .collect();
                targets.push((pk, row));
            }
            batches_yielded += 1;
            backend.cooperative_yield();
        }
    }

    let mut affected = 0u64;
    let mut ret_rows = Vec::new();
    for (old_pk, old_row) in targets {
        let mut new_row = old_row.clone();
        for (col_idx, expr) in assignments {
            let v = eval_expr(expr, &old_row, params)?;
            new_row[*col_idx as usize] = coerce_value(v, schema.cols[*col_idx as usize].col_type)?;
        }
        let updated = backend.update_row(table_id, &old_pk, new_row)?;
        affected += 1;
        if !returning.is_empty() {
            ret_rows.push(eval_projection(returning, &updated, params)?);
        }
    }

    Ok(ExecResult {
        columns: output_cols.to_vec(),
        rows: ret_rows,
        rows_affected: affected,
        command_tag: format!("UPDATE {affected}"),
        batches_yielded,
    })
}

fn exec_delete<B: QueryBackend>(
    backend: &mut B,
    table_id: TableId,
    filter: Option<&BoundExpr>,
    pk_lookup: Option<&[BoundExpr]>,
    returning: &[BoundExpr],
    output_cols: &[OutputCol],
    params: &[Value],
) -> Result<ExecResult> {
    let schema = backend
        .table_by_id(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?
        .clone();

    let mut targets: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();
    let mut batches_yielded = 0u64;

    if let Some(pk_exprs) = pk_lookup {
        let mut pk_vals = Vec::with_capacity(pk_exprs.len());
        for (i, e) in pk_exprs.iter().enumerate() {
            let v = eval_expr(e, &[], params)?;
            let ty = schema.cols[schema.layout.pk_cols[i] as usize].col_type;
            pk_vals.push(coerce_value(v, ty)?);
        }
        if let Some(row) = backend.pk_lookup(table_id, &pk_vals)? {
            targets.push((pk_vals, row));
        }
    } else {
        let mut sel_scratch = vec![0u16; VECTOR_BATCH_SIZE];
        let mut cursor = backend.open_scan(table_id, None, &[])?;
        while let Some(mut batch) = cursor.next_batch()? {
            if let Some(pred) = filter {
                apply_vectorized_filter(&mut batch, pred, params, &mut sel_scratch)?;
            }
            for row in batch.to_rows() {
                let pk: Vec<Value> = schema
                    .layout
                    .pk_cols
                    .iter()
                    .map(|&c| row[c as usize].clone())
                    .collect();
                targets.push((pk, row));
            }
            batches_yielded += 1;
            backend.cooperative_yield();
        }
    }

    let mut affected = 0u64;
    let mut ret_rows = Vec::new();
    for (pk, row) in targets {
        if backend.delete_row(table_id, &pk)? {
            affected += 1;
            if !returning.is_empty() {
                ret_rows.push(eval_projection(returning, &row, params)?);
            }
        }
    }

    Ok(ExecResult {
        columns: output_cols.to_vec(),
        rows: ret_rows,
        rows_affected: affected,
        command_tag: format!("DELETE {affected}"),
        batches_yielded,
    })
}

fn eval_bucket_prune(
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
        vals.push(coerce_value(raw, ty)?);
    }
    let mut key_buf = Vec::new();
    encode_key_into(&vals, &mut key_buf);
    Ok(Some(hash_partition_bucket(&key_buf, schema.bucket_count)))
}

fn split_and_refs<'a>(expr: &'a BoundExpr, out: &mut Vec<&'a BoundExpr>) {
    if let BoundExpr::Binary {
        op: BinOpAst::And,
        left,
        right,
    } = expr
    {
        split_and_refs(left, out);
        split_and_refs(right, out);
    } else {
        out.push(expr);
    }
}

fn apply_vectorized_filter(
    batch: &mut VectorBatch,
    pred: &BoundExpr,
    params: &[Value],
    sel_scratch: &mut Vec<u16>,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    if sel_scratch.len() < batch.row_count {
        sel_scratch.resize(batch.row_count, 0);
    }
    let mut conjuncts = Vec::new();
    split_and_refs(pred, &mut conjuncts);

    for conj in conjuncts {
        if batch.is_empty() {
            return Ok(());
        }
        if !batch.has_sel && try_simd_i64_filter(batch, conj, params, sel_scratch)? {
            continue;
        }
        let mut next_sel = Vec::new();
        let mut row_buf = vec![Value::Null; batch.cols.len()];
        if batch.has_sel {
            for &r_u16 in &batch.sel {
                let r = r_u16 as usize;
                for (ci, col) in batch.cols.iter().enumerate() {
                    row_buf[ci] = col.get_value(r);
                }
                if eval_pred(conj, &row_buf, params)? {
                    next_sel.push(r_u16);
                }
            }
        } else {
            for r in 0..batch.row_count {
                for (ci, col) in batch.cols.iter().enumerate() {
                    row_buf[ci] = col.get_value(r);
                }
                if eval_pred(conj, &row_buf, params)? {
                    next_sel.push(r as u16);
                }
            }
        }
        batch.apply_selection(&next_sel);
    }
    Ok(())
}

fn try_simd_i64_filter(
    batch: &mut VectorBatch,
    expr: &BoundExpr,
    params: &[Value],
    sel_scratch: &mut [u16],
) -> Result<bool> {
    match expr {
        BoundExpr::Binary { op, left, right } => {
            let (col_idx, eff_op, rhs_expr) = match (left.as_ref(), right.as_ref()) {
                (BoundExpr::Col { idx, .. }, rhs) => (*idx as usize, *op, rhs),
                (lhs, BoundExpr::Col { idx, .. }) => {
                    let flipped = match op {
                        BinOpAst::Eq => BinOpAst::Eq,
                        BinOpAst::Gt => BinOpAst::Lt,
                        BinOpAst::Ge => BinOpAst::Le,
                        BinOpAst::Lt => BinOpAst::Gt,
                        BinOpAst::Le => BinOpAst::Ge,
                        _ => return Ok(false),
                    };
                    (*idx as usize, flipped, lhs)
                }
                _ => return Ok(false),
            };
            if matches!(rhs_expr, BoundExpr::Col { .. }) {
                return Ok(false);
            }
            let rhs_val = match eval_const_only(rhs_expr, params)? {
                Some(v) => v,
                None => return Ok(false),
            };
            let Some(target) = rhs_val.as_i64() else {
                return Ok(false);
            };
            let (data, nulls) = match &batch.cols[col_idx] {
                ColumnVector::Int64 { data, nulls } | ColumnVector::Timestamp { data, nulls } => {
                    (data.as_slice(), nulls)
                }
                _ => return Ok(false),
            };
            let count = match eff_op {
                BinOpAst::Eq => simd_filter_eq_i64(data, target, sel_scratch),
                BinOpAst::Gt => simd_filter_gt_i64(data, target, sel_scratch),
                BinOpAst::Ge => simd_filter_ge_i64(data, target, sel_scratch),
                BinOpAst::Lt => simd_filter_lt_i64(data, target, sel_scratch),
                BinOpAst::Le => simd_filter_between_i64(data, i64::MIN, target, sel_scratch),
                _ => return Ok(false),
            };
            let final_len = if nulls.has_nulls() {
                let mut w = 0usize;
                for r in 0..count {
                    let idx = sel_scratch[r];
                    if !nulls.is_null(idx as usize) {
                        sel_scratch[w] = idx;
                        w += 1;
                    }
                }
                w
            } else {
                count
            };
            batch.apply_selection(&sel_scratch[..final_len]);
            Ok(true)
        }
        BoundExpr::Between {
            expr,
            lo,
            hi,
            negated: false,
        } => {
            let BoundExpr::Col { idx, .. } = expr.as_ref() else {
                return Ok(false);
            };
            let (Some(lo_v), Some(hi_v)) =
                (eval_const_only(lo, params)?, eval_const_only(hi, params)?)
            else {
                return Ok(false);
            };
            let (Some(lo_i), Some(hi_i)) = (lo_v.as_i64(), hi_v.as_i64()) else {
                return Ok(false);
            };
            let (data, nulls) = match &batch.cols[*idx as usize] {
                ColumnVector::Int64 { data, nulls } | ColumnVector::Timestamp { data, nulls } => {
                    (data.as_slice(), nulls)
                }
                _ => return Ok(false),
            };
            let count = simd_filter_between_i64(data, lo_i, hi_i, sel_scratch);
            let final_len = if nulls.has_nulls() {
                let mut w = 0usize;
                for r in 0..count {
                    let idx = sel_scratch[r];
                    if !nulls.is_null(idx as usize) {
                        sel_scratch[w] = idx;
                        w += 1;
                    }
                }
                w
            } else {
                count
            };
            batch.apply_selection(&sel_scratch[..final_len]);
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn eval_const_only(expr: &BoundExpr, params: &[Value]) -> Result<Option<Value>> {
    match expr {
        BoundExpr::Literal(v) => Ok(Some(v.clone())),
        BoundExpr::Param { idx, .. } => {
            let v = params.get(idx.0 as usize).ok_or_else(|| {
                ZenonError::InvalidArg(format!("missing parameter ${}", idx.0 + 1))
            })?;
            Ok(Some(v.clone()))
        }
        _ => Ok(None),
    }
}

fn project_batch_into(
    batch: &VectorBatch,
    projection: &[BoundExpr],
    params: &[Value],
    out: &mut Vec<Vec<Value>>,
) -> Result<()> {
    let mut row_buf = vec![Value::Null; batch.cols.len()];
    if batch.has_sel {
        for &r_u16 in &batch.sel {
            let r = r_u16 as usize;
            for (ci, col) in batch.cols.iter().enumerate() {
                row_buf[ci] = col.get_value(r);
            }
            out.push(eval_projection(projection, &row_buf, params)?);
        }
    } else {
        for r in 0..batch.row_count {
            for (ci, col) in batch.cols.iter().enumerate() {
                row_buf[ci] = col.get_value(r);
            }
            out.push(eval_projection(projection, &row_buf, params)?);
        }
    }
    Ok(())
}

fn eval_projection(exprs: &[BoundExpr], row: &[Value], params: &[Value]) -> Result<Vec<Value>> {
    let mut out = Vec::with_capacity(exprs.len());
    for e in exprs {
        out.push(eval_expr(e, row, params)?);
    }
    Ok(out)
}

#[inline]
fn eval_pred(expr: &BoundExpr, row: &[Value], params: &[Value]) -> Result<bool> {
    Ok(matches!(eval_expr(expr, row, params)?, Value::Bool(true)))
}

pub fn eval_expr(expr: &BoundExpr, row: &[Value], params: &[Value]) -> Result<Value> {
    match expr {
        BoundExpr::Col { idx, .. } => Ok(row[*idx as usize].clone()),
        BoundExpr::Literal(v) => Ok(v.clone()),
        BoundExpr::Param { idx, .. } => params
            .get(idx.0 as usize)
            .cloned()
            .ok_or_else(|| ZenonError::InvalidArg(format!("missing parameter ${}", idx.0 + 1))),
        BoundExpr::Unary { op, expr } => {
            let v = eval_expr(expr, row, params)?;
            if v.is_null() {
                return Ok(Value::Null);
            }
            match op {
                UnaryOpAst::Not => match v {
                    Value::Bool(b) => Ok(Value::Bool(!b)),
                    _ => Err(ZenonError::InvalidArg(
                        "NOT requires boolean operand".into(),
                    )),
                },
                UnaryOpAst::Neg => match v {
                    Value::Int32(n) => Ok(Value::Int32(-n)),
                    Value::Int64(n) => Ok(Value::Int64(-n)),
                    Value::Float64(f) => Ok(Value::Float64(-f)),
                    _ => Err(ZenonError::InvalidArg(
                        "unary '-' requires numeric operand".into(),
                    )),
                },
            }
        }
        BoundExpr::Binary { op, left, right } => {
            if *op == BinOpAst::And {
                let lv = eval_expr(left, row, params)?;
                if matches!(lv, Value::Bool(false)) {
                    return Ok(Value::Bool(false));
                }
                let rv = eval_expr(right, row, params)?;
                if matches!(rv, Value::Bool(false)) {
                    return Ok(Value::Bool(false));
                }
                if lv.is_null() || rv.is_null() {
                    return Ok(Value::Null);
                }
                return Ok(Value::Bool(
                    matches!(lv, Value::Bool(true)) && matches!(rv, Value::Bool(true)),
                ));
            }
            if *op == BinOpAst::Or {
                let lv = eval_expr(left, row, params)?;
                if matches!(lv, Value::Bool(true)) {
                    return Ok(Value::Bool(true));
                }
                let rv = eval_expr(right, row, params)?;
                if matches!(rv, Value::Bool(true)) {
                    return Ok(Value::Bool(true));
                }
                if lv.is_null() || rv.is_null() {
                    return Ok(Value::Null);
                }
                return Ok(Value::Bool(false));
            }
            let lv = eval_expr(left, row, params)?;
            let rv = eval_expr(right, row, params)?;
            if lv.is_null() || rv.is_null() {
                return Ok(Value::Null);
            }
            eval_binary_non_null(*op, &lv, &rv)
        }
        BoundExpr::IsNull { expr, negated } => {
            let v = eval_expr(expr, row, params)?;
            Ok(Value::Bool(if *negated {
                !v.is_null()
            } else {
                v.is_null()
            }))
        }
        BoundExpr::InList {
            expr,
            list,
            negated,
        } => {
            let lhs = eval_expr(expr, row, params)?;
            if lhs.is_null() {
                return Ok(Value::Null);
            }
            let mut saw_null = false;
            for item in list {
                let iv = eval_expr(item, row, params)?;
                if iv.is_null() {
                    saw_null = true;
                } else if lhs.cmp_sql(&iv) == Ordering::Equal {
                    return Ok(Value::Bool(!negated));
                }
            }
            if saw_null {
                Ok(Value::Null)
            } else {
                Ok(Value::Bool(*negated))
            }
        }
        BoundExpr::Between {
            expr,
            lo,
            hi,
            negated,
        } => {
            let v = eval_expr(expr, row, params)?;
            let lv = eval_expr(lo, row, params)?;
            let hv = eval_expr(hi, row, params)?;
            if v.is_null() || lv.is_null() || hv.is_null() {
                return Ok(Value::Null);
            }
            let inside = v.cmp_sql(&lv) != Ordering::Less && v.cmp_sql(&hv) != Ordering::Greater;
            Ok(Value::Bool(if *negated { !inside } else { inside }))
        }
        BoundExpr::Like {
            expr,
            pattern,
            negated,
        } => {
            let lv = eval_expr(expr, row, params)?;
            let pv = eval_expr(pattern, row, params)?;
            if lv.is_null() || pv.is_null() {
                return Ok(Value::Null);
            }
            let (Value::Text(s), Value::Text(pat)) = (lv, pv) else {
                return Err(ZenonError::InvalidArg("LIKE requires text operands".into()));
            };
            let matched = sql_like_match(&s, &pat);
            Ok(Value::Bool(if *negated { !matched } else { matched }))
        }
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            if let Some(op_expr) = operand {
                let op_val = eval_expr(op_expr, row, params)?;
                if !op_val.is_null() {
                    for (w, t) in when_then {
                        let wv = eval_expr(w, row, params)?;
                        if !wv.is_null() && op_val.cmp_sql(&wv) == Ordering::Equal {
                            return eval_expr(t, row, params);
                        }
                    }
                }
            } else {
                for (w, t) in when_then {
                    if eval_pred(w, row, params)? {
                        return eval_expr(t, row, params);
                    }
                }
            }
            match else_expr {
                Some(e) => eval_expr(e, row, params),
                None => Ok(Value::Null),
            }
        }
        BoundExpr::Cast { expr, target } => {
            let v = eval_expr(expr, row, params)?;
            cast_value(v, *target)
        }
        BoundExpr::ScalarFunc { kind, args } => match kind {
            ScalarFuncKind::Coalesce => {
                for a in args {
                    let v = eval_expr(a, row, params)?;
                    if !v.is_null() {
                        return Ok(v);
                    }
                }
                Ok(Value::Null)
            }
            ScalarFuncKind::Abs => {
                let v = eval_expr(&args[0], row, params)?;
                match v {
                    Value::Null => Ok(Value::Null),
                    Value::Int32(n) => Ok(Value::Int32(n.abs())),
                    Value::Int64(n) => Ok(Value::Int64(n.abs())),
                    Value::Float64(f) => Ok(Value::Float64(f.abs())),
                    _ => Err(ZenonError::InvalidArg("ABS requires numeric arg".into())),
                }
            }
            ScalarFuncKind::Lower => match eval_expr(&args[0], row, params)? {
                Value::Null => Ok(Value::Null),
                Value::Text(s) => Ok(Value::Text(s.to_lowercase())),
                _ => Err(ZenonError::InvalidArg("LOWER requires text arg".into())),
            },
            ScalarFuncKind::Upper => match eval_expr(&args[0], row, params)? {
                Value::Null => Ok(Value::Null),
                Value::Text(s) => Ok(Value::Text(s.to_uppercase())),
                _ => Err(ZenonError::InvalidArg("UPPER requires text arg".into())),
            },
            ScalarFuncKind::Length => match eval_expr(&args[0], row, params)? {
                Value::Null => Ok(Value::Null),
                Value::Text(s) => Ok(Value::Int64(s.chars().count() as i64)),
                Value::Bytes(b) => Ok(Value::Int64(b.len() as i64)),
                _ => Err(ZenonError::InvalidArg(
                    "LENGTH requires text or bytes arg".into(),
                )),
            },
        },
        BoundExpr::Aggregate { .. } => Err(ZenonError::InvalidArg(
            "unbound aggregate encountered in scalar evaluator".into(),
        )),
    }
}

fn eval_binary_non_null(op: BinOpAst, lv: &Value, rv: &Value) -> Result<Value> {
    match op {
        BinOpAst::Eq => Ok(Value::Bool(lv.cmp_sql(rv) == Ordering::Equal)),
        BinOpAst::Neq => Ok(Value::Bool(lv.cmp_sql(rv) != Ordering::Equal)),
        BinOpAst::Lt => Ok(Value::Bool(lv.cmp_sql(rv) == Ordering::Less)),
        BinOpAst::Le => Ok(Value::Bool(lv.cmp_sql(rv) != Ordering::Greater)),
        BinOpAst::Gt => Ok(Value::Bool(lv.cmp_sql(rv) == Ordering::Greater)),
        BinOpAst::Ge => Ok(Value::Bool(lv.cmp_sql(rv) != Ordering::Less)),
        BinOpAst::Concat => {
            let ls = lv.to_pg_text().unwrap_or_default();
            let rs = rv.to_pg_text().unwrap_or_default();
            Ok(Value::Text(format!("{ls}{rs}")))
        }
        BinOpAst::Add | BinOpAst::Sub | BinOpAst::Mul | BinOpAst::Div | BinOpAst::Mod => {
            if matches!(lv, Value::Float64(_)) || matches!(rv, Value::Float64(_)) {
                let lf = lv
                    .as_f64()
                    .ok_or_else(|| ZenonError::InvalidArg("numeric operand required".into()))?;
                let rf = rv
                    .as_f64()
                    .ok_or_else(|| ZenonError::InvalidArg("numeric operand required".into()))?;
                let res = match op {
                    BinOpAst::Add => lf + rf,
                    BinOpAst::Sub => lf - rf,
                    BinOpAst::Mul => lf * rf,
                    BinOpAst::Div => {
                        if rf == 0.0 {
                            return Err(ZenonError::InvalidArg("division by zero".into()));
                        }
                        lf / rf
                    }
                    BinOpAst::Mod => {
                        if rf == 0.0 {
                            return Err(ZenonError::InvalidArg("modulo by zero".into()));
                        }
                        lf % rf
                    }
                    _ => unreachable!(),
                };
                Ok(Value::Float64(res))
            } else {
                let li = lv
                    .as_i64()
                    .ok_or_else(|| ZenonError::InvalidArg("numeric operand required".into()))?;
                let ri = rv
                    .as_i64()
                    .ok_or_else(|| ZenonError::InvalidArg("numeric operand required".into()))?;
                let res = match op {
                    BinOpAst::Add => li.wrapping_add(ri),
                    BinOpAst::Sub => li.wrapping_sub(ri),
                    BinOpAst::Mul => li.wrapping_mul(ri),
                    BinOpAst::Div => {
                        if ri == 0 {
                            return Err(ZenonError::InvalidArg("division by zero".into()));
                        }
                        li / ri
                    }
                    BinOpAst::Mod => {
                        if ri == 0 {
                            return Err(ZenonError::InvalidArg("modulo by zero".into()));
                        }
                        li % ri
                    }
                    _ => unreachable!(),
                };
                Ok(Value::Int64(res))
            }
        }
        BinOpAst::And | BinOpAst::Or => unreachable!(),
    }
}

fn sql_like_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '_' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '%' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '%' {
        pi += 1;
    }
    pi == p.len()
}

fn coerce_i64_to_type(v: i64, ty: ColType) -> Value {
    match ty {
        ColType::Int32 => Value::Int32(v as i32),
        ColType::Timestamp => Value::Timestamp(v),
        ColType::Float64 => Value::Float64(v as f64),
        _ => Value::Int64(v),
    }
}

fn coerce_value(val: Value, target: ColType) -> Result<Value> {
    if val.is_null() {
        return Ok(Value::Null);
    }
    match (target, val) {
        (ColType::Bool, Value::Bool(b)) => Ok(Value::Bool(b)),
        (ColType::Int32, Value::Int32(v)) => Ok(Value::Int32(v)),
        (ColType::Int32, Value::Int64(v)) => Ok(Value::Int32(v as i32)),
        (ColType::Int64, Value::Int64(v)) => Ok(Value::Int64(v)),
        (ColType::Int64, Value::Int32(v)) => Ok(Value::Int64(v as i64)),
        (ColType::Float64, Value::Float64(v)) => Ok(Value::Float64(v)),
        (ColType::Float64, Value::Int64(v)) => Ok(Value::Float64(v as f64)),
        (ColType::Float64, Value::Int32(v)) => Ok(Value::Float64(v as f64)),
        (ColType::Text, Value::Text(s)) => Ok(Value::Text(s)),
        (ColType::Bytes, Value::Bytes(b)) => Ok(Value::Bytes(b)),
        (ColType::Timestamp, Value::Timestamp(v) | Value::Int64(v)) => Ok(Value::Timestamp(v)),
        (ColType::Uuid, Value::Uuid(u)) => Ok(Value::Uuid(u)),
        (ColType::Jsonb, Value::Jsonb(b)) => Ok(Value::Jsonb(b)),
        (ColType::Jsonb, Value::Text(s)) => Ok(Value::Jsonb(s.into_bytes())),
        (ty, other) => Err(ZenonError::InvalidArg(format!(
            "cannot coerce {:?} to {:?}",
            other, ty
        ))),
    }
}

fn cast_value(val: Value, target: ColType) -> Result<Value> {
    if val.is_null() {
        return Ok(Value::Null);
    }
    match target {
        ColType::Bool => match val {
            Value::Bool(b) => Ok(Value::Bool(b)),
            Value::Int32(n) => Ok(Value::Bool(n != 0)),
            Value::Int64(n) => Ok(Value::Bool(n != 0)),
            Value::Text(s) => match s.to_ascii_lowercase().as_str() {
                "true" | "t" | "1" => Ok(Value::Bool(true)),
                "false" | "f" | "0" => Ok(Value::Bool(false)),
                _ => Err(ZenonError::InvalidArg(format!("cannot cast '{s}' to bool"))),
            },
            _ => Err(ZenonError::InvalidArg("cannot cast value to bool".into())),
        },
        ColType::Int32 => match val {
            Value::Int32(n) => Ok(Value::Int32(n)),
            Value::Int64(n) => Ok(Value::Int32(n as i32)),
            Value::Float64(f) => Ok(Value::Int32(f as i32)),
            Value::Text(s) => s
                .trim()
                .parse::<i32>()
                .map(Value::Int32)
                .map_err(|_| ZenonError::InvalidArg(format!("cannot cast '{s}' to int32"))),
            _ => Err(ZenonError::InvalidArg("cannot cast value to int32".into())),
        },
        ColType::Int64 => match val {
            Value::Int32(n) => Ok(Value::Int64(n as i64)),
            Value::Int64(n) | Value::Timestamp(n) => Ok(Value::Int64(n)),
            Value::Float64(f) => Ok(Value::Int64(f as i64)),
            Value::Text(s) => s
                .trim()
                .parse::<i64>()
                .map(Value::Int64)
                .map_err(|_| ZenonError::InvalidArg(format!("cannot cast '{s}' to int64"))),
            _ => Err(ZenonError::InvalidArg("cannot cast value to int64".into())),
        },
        ColType::Float64 => match val {
            Value::Int32(n) => Ok(Value::Float64(n as f64)),
            Value::Int64(n) => Ok(Value::Float64(n as f64)),
            Value::Float64(f) => Ok(Value::Float64(f)),
            Value::Text(s) => s
                .trim()
                .parse::<f64>()
                .map(Value::Float64)
                .map_err(|_| ZenonError::InvalidArg(format!("cannot cast '{s}' to float64"))),
            _ => Err(ZenonError::InvalidArg(
                "cannot cast value to float64".into(),
            )),
        },
        ColType::Text => Ok(Value::Text(val.to_pg_text().unwrap_or_default())),
        ColType::Bytes => match val {
            Value::Bytes(b) | Value::Jsonb(b) => Ok(Value::Bytes(b)),
            Value::Text(s) => Ok(Value::Bytes(s.into_bytes())),
            _ => Err(ZenonError::InvalidArg("cannot cast value to bytes".into())),
        },
        ColType::Timestamp => match val {
            Value::Timestamp(t) | Value::Int64(t) => Ok(Value::Timestamp(t)),
            Value::Text(s) => s
                .trim()
                .parse::<i64>()
                .map(Value::Timestamp)
                .map_err(|_| ZenonError::InvalidArg(format!("cannot cast '{s}' to timestamp"))),
            _ => Err(ZenonError::InvalidArg(
                "cannot cast value to timestamp".into(),
            )),
        },
        ColType::Uuid => match val {
            Value::Uuid(u) => Ok(Value::Uuid(u)),
            _ => Err(ZenonError::InvalidArg("cannot cast value to uuid".into())),
        },
        ColType::Jsonb => match val {
            Value::Jsonb(b) => Ok(Value::Jsonb(b)),
            Value::Text(s) => {
                serde_json::from_str::<serde_json::Value>(&s)
                    .map_err(|e| ZenonError::InvalidArg(format!("invalid jsonb: {e}")))?;
                Ok(Value::Jsonb(s.into_bytes()))
            }
            _ => Err(ZenonError::InvalidArg("cannot cast value to jsonb".into())),
        },
    }
}
