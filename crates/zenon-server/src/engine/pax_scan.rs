use std::sync::atomic::Ordering;

use hashbrown::HashMap;
use zenon_core::{
    BucketId, ColType, NamespaceId, PreAggregates, Result, TableSchema, TabletId, Value,
    ZenonError, decode_tuple, encode_key_into, hash_partition_bucket,
};
use zenon_planner::{
    AggFuncAst, BinOpAst, BoundExpr, CatalogProvider, OutputCol, PhysicalPlan, ZoneOp,
};
use zenon_storage::{ColdPaxPage, PAX_PAGE_ROWS, PaxColumn, TableStore};
use zenon_worker::{
    ColumnVector, EvaluatedZonePred, ExecResult, NullMask, RollupDef, VectorBatch, eval_expr,
    simd_filter_between_i64, simd_filter_eq_i64, simd_filter_ge_i64, simd_filter_gt_i64,
    simd_filter_lt_i64,
};

use super::read_snapshot::ReadSnapshot;
use super::{DENSE_GROUP_LIMIT, WorkerReadMetrics, collapse_ws_lower};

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

pub(super) fn try_exec_pax_hash_aggregate(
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

pub(super) fn eval_bucket_prune_snapshot(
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

pub(super) fn eval_projection_vec(
    exprs: &[BoundExpr],
    row: &[Value],
    params: &[Value],
) -> Result<Vec<Value>> {
    let mut out = Vec::with_capacity(exprs.len());
    for e in exprs {
        out.push(eval_expr(e, row, params)?);
    }
    Ok(out)
}

pub(super) enum PageSelResult {
    Empty,
    AllLive,
    Selected(Vec<u16>),
}

pub(super) fn pax_page_live_sel<F>(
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
pub(super) fn pax_col_has_nulls(col: &PaxColumn) -> bool {
    let nulls = match col {
        PaxColumn::Bool { nulls, .. }
        | PaxColumn::I32 { nulls, .. }
        | PaxColumn::I64 { nulls, .. }
        | PaxColumn::F64 { nulls, .. }
        | PaxColumn::Bytes { nulls, .. } => nulls,
    };
    nulls.iter().any(|&w| w != 0)
}

pub(super) fn pax_page_to_batch_direct(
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

pub(super) fn find_tablet_for_pk(store: &TableStore, pk_bytes: &[u8]) -> Option<TabletId> {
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

pub(super) fn derive_part_key_from_pk(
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

pub(super) fn extract_key_bytes(cols: &[u16], row: &[Value]) -> Vec<u8> {
    let mut vals = Vec::with_capacity(cols.len());
    for &c in cols {
        vals.push(row.get(c as usize).cloned().unwrap_or(Value::Null));
    }
    let mut out = Vec::with_capacity(cols.len() * 9);
    encode_key_into(&vals, &mut out);
    out
}

pub(super) fn try_select_rollup_snapshot(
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

pub(super) fn format_rollup_result(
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
