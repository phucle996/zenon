mod agg;
mod dml;
mod scan;
mod wcte;

use std::cmp::Ordering;
use std::sync::atomic::{AtomicI64, Ordering as AtomicOrdering};
use std::time::Instant;

use zenon_core::{
    AutoIdKind, BucketId, ColType, IndexId, PreAggregates, Result, TableId, UlidGen, Uuid4Gen,
    Uuid7Gen, Value, ZenonError, next_global_snowflake, parse_ulid_str, parse_uuid_str,
};
use zenon_planner::{
    BinOpAst, BoundExpr, CatalogProvider, CompiledProgram, DdlPlan, OutputCol, PhysicalPlan,
    ScalarFuncKind, TxControlPlan, UnaryOpAst, format_explain,
};

pub use scan::{BatchCursor, EvaluatedZonePred};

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
    pub(super) ctes: Vec<Vec<Vec<Value>>>,
    pub(super) batches_yielded: u64,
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
        } => dml::exec_insert(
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
        } => dml::exec_update(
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

pub(super) fn exec_read_plan<B: QueryBackend>(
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
            *table_id,
            *index_id,
            *is_local,
            bucket_prune.as_deref(),
            key_exprs,
            residual_filter.as_ref(),
            projection,
            params,
        ),
        PhysicalPlan::ParallelTableScan {
            table_id,
            bucket_prune,
            zone_predicates,
            filter,
            projection,
            ..
        } => scan::exec_parallel_table_scan(
            backend,
            *table_id,
            bucket_prune.as_deref(),
            zone_predicates,
            filter.as_ref(),
            projection,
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
        } => scan::exec_hash_join(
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
        } => agg::exec_hash_aggregate(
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

pub(super) fn eval_projection(
    exprs: &[BoundExpr],
    row: &[Value],
    params: &[Value],
) -> Result<Vec<Value>> {
    eval_projection_with_ctes(exprs, row, params, &[])
}

pub(super) fn eval_projection_with_ctes(
    exprs: &[BoundExpr],
    row: &[Value],
    params: &[Value],
    ctes: &[Vec<Vec<Value>>],
) -> Result<Vec<Value>> {
    let mut out = Vec::with_capacity(exprs.len());
    for e in exprs {
        out.push(eval_expr_with_ctes(e, row, params, ctes)?);
    }
    Ok(out)
}

#[inline]
pub(super) fn eval_pred(expr: &BoundExpr, row: &[Value], params: &[Value]) -> Result<bool> {
    eval_pred_with_ctes(expr, row, params, &[])
}

#[inline]
pub(super) fn eval_pred_with_ctes(
    expr: &BoundExpr,
    row: &[Value],
    params: &[Value],
    ctes: &[Vec<Vec<Value>>],
) -> Result<bool> {
    Ok(matches!(
        eval_expr_with_ctes(expr, row, params, ctes)?,
        Value::Bool(true)
    ))
}

pub fn eval_expr(expr: &BoundExpr, row: &[Value], params: &[Value]) -> Result<Value> {
    eval_expr_with_ctes(expr, row, params, &[])
}

pub(super) fn eval_expr_with_ctes(
    expr: &BoundExpr,
    row: &[Value],
    params: &[Value],
    ctes: &[Vec<Vec<Value>>],
) -> Result<Value> {
    match expr {
        BoundExpr::Col { idx, .. } => Ok(row[*idx as usize].clone()),
        BoundExpr::Literal(v) => Ok(v.clone()),
        BoundExpr::Param { idx, .. } => params
            .get(idx.0 as usize)
            .cloned()
            .ok_or_else(|| ZenonError::InvalidArg(format!("missing parameter ${}", idx.0 + 1))),
        BoundExpr::Unary { op, expr } => {
            let v = eval_expr_with_ctes(expr, row, params, ctes)?;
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
                let lv = eval_expr_with_ctes(left, row, params, ctes)?;
                if matches!(lv, Value::Bool(false)) {
                    return Ok(Value::Bool(false));
                }
                let rv = eval_expr_with_ctes(right, row, params, ctes)?;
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
                let lv = eval_expr_with_ctes(left, row, params, ctes)?;
                if matches!(lv, Value::Bool(true)) {
                    return Ok(Value::Bool(true));
                }
                let rv = eval_expr_with_ctes(right, row, params, ctes)?;
                if matches!(rv, Value::Bool(true)) {
                    return Ok(Value::Bool(true));
                }
                if lv.is_null() || rv.is_null() {
                    return Ok(Value::Null);
                }
                return Ok(Value::Bool(false));
            }
            let lv = eval_expr_with_ctes(left, row, params, ctes)?;
            let rv = eval_expr_with_ctes(right, row, params, ctes)?;
            if lv.is_null() || rv.is_null() {
                return Ok(Value::Null);
            }
            eval_binary_non_null(*op, &lv, &rv)
        }
        BoundExpr::IsNull { expr, negated } => {
            let v = eval_expr_with_ctes(expr, row, params, ctes)?;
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
            let lhs = eval_expr_with_ctes(expr, row, params, ctes)?;
            if lhs.is_null() {
                return Ok(Value::Null);
            }
            let mut saw_null = false;
            for item in list {
                let iv = eval_expr_with_ctes(item, row, params, ctes)?;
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
            let v = eval_expr_with_ctes(expr, row, params, ctes)?;
            let lv = eval_expr_with_ctes(lo, row, params, ctes)?;
            let hv = eval_expr_with_ctes(hi, row, params, ctes)?;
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
            let lv = eval_expr_with_ctes(expr, row, params, ctes)?;
            let pv = eval_expr_with_ctes(pattern, row, params, ctes)?;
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
                let op_val = eval_expr_with_ctes(op_expr, row, params, ctes)?;
                if !op_val.is_null() {
                    for (w, t) in when_then {
                        let wv = eval_expr_with_ctes(w, row, params, ctes)?;
                        if !wv.is_null() && op_val.cmp_sql(&wv) == Ordering::Equal {
                            return eval_expr_with_ctes(t, row, params, ctes);
                        }
                    }
                }
            } else {
                for (w, t) in when_then {
                    if eval_pred_with_ctes(w, row, params, ctes)? {
                        return eval_expr_with_ctes(t, row, params, ctes);
                    }
                }
            }
            match else_expr {
                Some(e) => eval_expr_with_ctes(e, row, params, ctes),
                None => Ok(Value::Null),
            }
        }
        BoundExpr::Cast { expr, target } => {
            let v = eval_expr_with_ctes(expr, row, params, ctes)?;
            cast_value(v, *target)
        }
        BoundExpr::ScalarFunc { kind, args } => match kind {
            ScalarFuncKind::Coalesce => {
                for a in args {
                    let v = eval_expr_with_ctes(a, row, params, ctes)?;
                    if !v.is_null() {
                        return Ok(v);
                    }
                }
                Ok(Value::Null)
            }
            ScalarFuncKind::Abs => {
                let v = eval_expr_with_ctes(&args[0], row, params, ctes)?;
                match v {
                    Value::Null => Ok(Value::Null),
                    Value::Int32(n) => Ok(Value::Int32(n.abs())),
                    Value::Int64(n) => Ok(Value::Int64(n.abs())),
                    Value::Float64(f) => Ok(Value::Float64(f.abs())),
                    _ => Err(ZenonError::InvalidArg("ABS requires numeric arg".into())),
                }
            }
            ScalarFuncKind::Lower => match eval_expr_with_ctes(&args[0], row, params, ctes)? {
                Value::Null => Ok(Value::Null),
                Value::Text(s) => Ok(Value::Text(s.to_lowercase())),
                _ => Err(ZenonError::InvalidArg("LOWER requires text arg".into())),
            },
            ScalarFuncKind::Upper => match eval_expr_with_ctes(&args[0], row, params, ctes)? {
                Value::Null => Ok(Value::Null),
                Value::Text(s) => Ok(Value::Text(s.to_uppercase())),
                _ => Err(ZenonError::InvalidArg("UPPER requires text arg".into())),
            },
            ScalarFuncKind::Length => match eval_expr_with_ctes(&args[0], row, params, ctes)? {
                Value::Null => Ok(Value::Null),
                Value::Text(s) => Ok(Value::Int64(s.chars().count() as i64)),
                Value::Bytes(b) => Ok(Value::Int64(b.len() as i64)),
                Value::Uuid(_) | Value::Ulid(_) => Ok(Value::Int64(16)),
                _ => Err(ZenonError::InvalidArg(
                    "LENGTH requires text or bytes arg".into(),
                )),
            },
            ScalarFuncKind::Snowflake => Ok(Value::Int64(next_global_snowflake())),
            ScalarFuncKind::Uuid7 => Ok(Value::Uuid(Uuid7Gen::next_id())),
            ScalarFuncKind::Uuid4 => Ok(Value::Uuid(Uuid4Gen::next_id())),
            ScalarFuncKind::Ulid => Ok(Value::Ulid(UlidGen::next_id())),
        },
        BoundExpr::AutoId(kind) => match kind {
            AutoIdKind::None => Ok(Value::Null),
            AutoIdKind::Snowflake => Ok(Value::Int64(next_global_snowflake())),
            AutoIdKind::Uuid7 => Ok(Value::Uuid(Uuid7Gen::next_id())),
            AutoIdKind::Uuid4 => Ok(Value::Uuid(Uuid4Gen::next_id())),
            AutoIdKind::Ulid => Ok(Value::Ulid(UlidGen::next_id())),
            AutoIdKind::BigSerial => Err(ZenonError::InvalidArg(
                "BIGSERIAL auto-ID requires table insert context".into(),
            )),
        },
        BoundExpr::CteExists {
            cte_idx,
            filter,
            negated,
        } => {
            let rows = ctes
                .get(*cte_idx as usize)
                .ok_or_else(|| ZenonError::InvalidArg("invalid CTE reference".into()))?;
            let exists = match filter {
                None => !rows.is_empty(),
                Some(pred) => {
                    let mut hit = false;
                    for r in rows {
                        if eval_pred_with_ctes(pred, r, params, ctes)? {
                            hit = true;
                            break;
                        }
                    }
                    hit
                }
            };
            Ok(Value::Bool(if *negated { !exists } else { exists }))
        }
        BoundExpr::CteScalarCount { cte_idx, filter } => {
            let rows = ctes
                .get(*cte_idx as usize)
                .ok_or_else(|| ZenonError::InvalidArg("invalid CTE reference".into()))?;
            let count = match filter {
                None => rows.len() as i64,
                Some(pred) => {
                    let mut n = 0i64;
                    for r in rows {
                        if eval_pred_with_ctes(pred, r, params, ctes)? {
                            n += 1;
                        }
                    }
                    n
                }
            };
            Ok(Value::Int64(count))
        }
        BoundExpr::CteScalarSubquery {
            cte_idx,
            filter,
            proj,
            ..
        } => {
            let rows = ctes
                .get(*cte_idx as usize)
                .ok_or_else(|| ZenonError::InvalidArg("invalid CTE reference".into()))?;
            for r in rows {
                if let Some(pred) = filter
                    && !eval_pred_with_ctes(pred, r, params, ctes)?
                {
                    continue;
                }
                return eval_expr_with_ctes(proj, r, params, ctes);
            }
            Ok(Value::Null)
        }
        BoundExpr::Aggregate { .. } => Err(ZenonError::InvalidArg(
            "unbound aggregate encountered in scalar evaluator".into(),
        )),
    }
}

fn cmp_sql_coerced(lv: &Value, rv: &Value) -> Result<Ordering> {
    match (lv, rv) {
        (Value::Uuid(a), Value::Text(s)) => {
            let b = parse_uuid_str(s)
                .ok_or_else(|| ZenonError::InvalidArg(format!("invalid UUID literal '{s}'")))?;
            Ok(a.cmp(&b))
        }
        (Value::Text(s), Value::Uuid(b)) => {
            let a = parse_uuid_str(s)
                .ok_or_else(|| ZenonError::InvalidArg(format!("invalid UUID literal '{s}'")))?;
            Ok(a.cmp(b))
        }
        (Value::Ulid(a), Value::Text(s)) => {
            let b = parse_ulid_str(s)
                .ok_or_else(|| ZenonError::InvalidArg(format!("invalid ULID literal '{s}'")))?;
            Ok(a.cmp(&b))
        }
        (Value::Text(s), Value::Ulid(b)) => {
            let a = parse_ulid_str(s)
                .ok_or_else(|| ZenonError::InvalidArg(format!("invalid ULID literal '{s}'")))?;
            Ok(a.cmp(b))
        }
        _ => Ok(lv.cmp_sql(rv)),
    }
}

fn eval_binary_non_null(op: BinOpAst, lv: &Value, rv: &Value) -> Result<Value> {
    match op {
        BinOpAst::Eq => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? == Ordering::Equal)),
        BinOpAst::Neq => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? != Ordering::Equal)),
        BinOpAst::Lt => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? == Ordering::Less)),
        BinOpAst::Le => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? != Ordering::Greater)),
        BinOpAst::Gt => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? == Ordering::Greater)),
        BinOpAst::Ge => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? != Ordering::Less)),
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

pub(super) fn coerce_i64_to_type(v: i64, ty: ColType) -> Value {
    match ty {
        ColType::Int32 => Value::Int32(v as i32),
        ColType::Timestamp => Value::Timestamp(v),
        ColType::Float64 => Value::Float64(v as f64),
        _ => Value::Int64(v),
    }
}

pub(super) fn coerce_value(val: Value, target: ColType) -> Result<Value> {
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
        (ColType::Uuid, Value::Text(s)) => parse_uuid_str(&s)
            .map(Value::Uuid)
            .ok_or_else(|| ZenonError::InvalidArg(format!("invalid UUID literal '{s}'"))),
        (ColType::Uuid, Value::Bytes(b)) if b.len() == 16 => Ok(Value::Uuid(b.try_into().unwrap())),
        (ColType::Ulid, Value::Ulid(u)) => Ok(Value::Ulid(u)),
        (ColType::Ulid, Value::Text(s)) => parse_ulid_str(&s)
            .map(Value::Ulid)
            .ok_or_else(|| ZenonError::InvalidArg(format!("invalid ULID literal '{s}'"))),
        (ColType::Ulid, Value::Bytes(b)) if b.len() == 16 => Ok(Value::Ulid(b.try_into().unwrap())),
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
            Value::Uuid(u) | Value::Ulid(u) => Ok(Value::Bytes(u.to_vec())),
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
            Value::Text(s) => parse_uuid_str(&s)
                .map(Value::Uuid)
                .ok_or_else(|| ZenonError::InvalidArg(format!("cannot cast '{s}' to uuid"))),
            Value::Bytes(b) if b.len() == 16 => Ok(Value::Uuid(b.try_into().unwrap())),
            _ => Err(ZenonError::InvalidArg("cannot cast value to uuid".into())),
        },
        ColType::Ulid => match val {
            Value::Ulid(u) => Ok(Value::Ulid(u)),
            Value::Text(s) => parse_ulid_str(&s)
                .map(Value::Ulid)
                .ok_or_else(|| ZenonError::InvalidArg(format!("cannot cast '{s}' to ulid"))),
            Value::Bytes(b) if b.len() == 16 => Ok(Value::Ulid(b.try_into().unwrap())),
            _ => Err(ZenonError::InvalidArg("cannot cast value to ulid".into())),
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
