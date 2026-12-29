use std::cmp::Ordering;

use zenon_core::{
    BucketId, IndexId, IndexRangeBound, Result, SubTaskDesc, SubTaskKind, TARGET_CORE_ANY,
    TASK_FLAG_READ_ONLY, TableId, TableSchema, VECTOR_BATCH_SIZE, Value, ZenonError,
    encode_index_key_into, encode_index_range_bounds, encode_key_into, encode_like_prefix_bounds,
    hash_partition_bucket,
};
use zenon_planner::{
    BinOpAst, BoundExpr, CompiledFilterJit, IndexRangePlan, MAX_JIT_COLS, MAX_JIT_PARAMS, ZoneOp,
    ZonePredicate,
};
use zenon_storage::{BloomFilter64, ZoneMap};

use crate::batch::{ColumnVector, VectorBatch};
use crate::scheduler::{FuelScheduler, FuelStepOutcome};
use crate::simd::{
    simd_filter_between_i64, simd_filter_eq_i64, simd_filter_ge_i64, simd_filter_gt_i64,
    simd_filter_lt_i64,
};

use super::{
    ExecCtx, IndexRangeScanReq, QueryBackend, coerce_value, eval_expr, eval_expr_with_ctes,
    eval_pred, eval_projection,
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
        if let Some(v) = self.val.as_bytes16()
            && zm.has_bytes16
        {
            return match self.op {
                ZoneOp::Eq => zm.may_match_eq_bytes16(v),
                ZoneOp::Gt => zm.may_match_gt_bytes16(v),
                ZoneOp::Ge => zm.may_match_ge_bytes16(v),
                ZoneOp::Lt => zm.may_match_lt_bytes16(v),
                ZoneOp::Le => zm.may_match_le_bytes16(v),
                ZoneOp::Between => {
                    let hi = self
                        .hi_val
                        .as_ref()
                        .and_then(Value::as_bytes16)
                        .unwrap_or(v);
                    zm.max_bytes16 >= v && zm.min_bytes16 <= hi
                }
            };
        }
        true
    }

    #[inline]
    pub fn may_match_bloom(&self, bf: &BloomFilter64) -> bool {
        if self.op == ZoneOp::Eq
            && let Some(v) = self.val.as_bytes16()
        {
            return bf.may_contain_bytes16(&v);
        }
        true
    }
}

pub(super) fn exec_pk_point_lookup<B: QueryBackend>(
    backend: &B,
    table_id: TableId,
    key_exprs: &[BoundExpr],
    residual_filter: Option<&BoundExpr>,
    projection: &[BoundExpr],
    col_mask: u64,
    params: &[Value],
) -> Result<Vec<Vec<Value>>> {
    let schema = backend
        .table_by_id(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?;
    let mut key_vals = Vec::with_capacity(key_exprs.len());
    for (i, expr) in key_exprs.iter().enumerate() {
        let raw = eval_expr(expr, &[], params)?;
        if raw.is_null() {
            return Ok(Vec::new());
        }
        let col_ty = schema.cols[schema.layout.pk_cols[i] as usize].col_type;
        key_vals.push(coerce_value(raw, col_ty)?);
    }
    let Some(row) = backend.pk_lookup_projected(table_id, &key_vals, col_mask)? else {
        return Ok(Vec::new());
    };
    if let Some(pred) = residual_filter
        && !eval_pred(pred, &row, params)?
    {
        return Ok(Vec::new());
    }
    Ok(vec![eval_projection_owned(projection, row, params)?])
}

pub(super) fn eval_dedup_in_values(
    in_exprs: &[BoundExpr],
    target_ty: zenon_core::ColType,
    params: &[Value],
    ctes: &[Vec<Vec<Value>>],
) -> Result<Vec<Value>> {
    let mut vals = Vec::with_capacity(in_exprs.len());
    for expr in in_exprs {
        let raw = eval_expr_with_ctes(expr, &[], params, ctes)?;
        if raw.is_null() {
            continue;
        }
        vals.push(coerce_value(raw, target_ty)?);
    }
    if vals.len() > 1 {
        vals.sort_by(Value::cmp_sql);
        vals.dedup_by(|a, b| a.cmp_sql(b) == Ordering::Equal);
    }
    Ok(vals)
}

pub(super) struct PkMultiLookupArgs<'a> {
    pub(super) table_id: TableId,
    pub(super) prefix_exprs: &'a [BoundExpr],
    pub(super) in_exprs: &'a [BoundExpr],
    pub(super) residual_filter: Option<&'a BoundExpr>,
    pub(super) projection: &'a [BoundExpr],
    pub(super) col_mask: u64,
}

pub(super) fn exec_pk_multi_lookup<B: QueryBackend>(
    backend: &B,
    args: PkMultiLookupArgs<'_>,
    params: &[Value],
    ctx: &ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    let PkMultiLookupArgs {
        table_id,
        prefix_exprs,
        in_exprs,
        residual_filter,
        projection,
        col_mask,
    } = args;
    let schema = backend
        .table_by_id(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?;
    let pk_cols = &schema.layout.pk_cols;
    let Some(&last_pk_col) = pk_cols.last() else {
        return Ok(Vec::new());
    };
    let mut pk_vals = Vec::with_capacity(pk_cols.len());
    for (i, expr) in prefix_exprs.iter().enumerate() {
        let raw = eval_expr_with_ctes(expr, &[], params, &ctx.ctes)?;
        if raw.is_null() {
            return Ok(Vec::new());
        }
        let col_ty = schema.cols[pk_cols[i] as usize].col_type;
        pk_vals.push(coerce_value(raw, col_ty)?);
    }
    let last_ty = schema.cols[last_pk_col as usize].col_type;
    let in_vals = eval_dedup_in_values(in_exprs, last_ty, params, &ctx.ctes)?;
    if in_vals.is_empty() {
        return Ok(Vec::new());
    }
    pk_vals.push(Value::Null);
    let last_pos = pk_vals.len() - 1;
    let mut out = Vec::with_capacity(in_vals.len());
    for (i, val) in in_vals.into_iter().enumerate() {
        if (i & 63) == 0 {
            ctx.limits.check(out.len().saturating_mul(128))?;
        }
        pk_vals[last_pos] = val;
        let Some(row) = backend.pk_lookup_projected(table_id, &pk_vals, col_mask)? else {
            continue;
        };
        if let Some(pred) = residual_filter
            && !super::eval_pred_with_ctes(pred, &row, params, &ctx.ctes)?
        {
            continue;
        }
        out.push(eval_projection_owned(projection, row, params)?);
    }
    Ok(out)
}

fn eval_projection_owned(
    projection: &[BoundExpr],
    mut row: Vec<Value>,
    params: &[Value],
) -> Result<Vec<Value>> {
    if projection.len() == row.len()
        && projection
            .iter()
            .enumerate()
            .all(|(i, e)| matches!(e, BoundExpr::Col { idx, .. } if *idx as usize == i))
    {
        return Ok(row);
    }
    if row.len() <= 64 {
        let mut seen = 0u64;
        let mut all_unique_cols = true;
        for expr in projection {
            match expr {
                BoundExpr::Col { idx, .. } if (*idx as usize) < row.len() => {
                    let bit = 1u64 << (*idx as usize);
                    if (seen & bit) != 0 {
                        all_unique_cols = false;
                        break;
                    }
                    seen |= bit;
                }
                _ => {
                    all_unique_cols = false;
                    break;
                }
            }
        }
        if all_unique_cols {
            let mut out = Vec::with_capacity(projection.len());
            for expr in projection {
                if let BoundExpr::Col { idx, .. } = expr {
                    out.push(std::mem::replace(&mut row[*idx as usize], Value::Null));
                }
            }
            return Ok(out);
        }
    }
    eval_projection(projection, &row, params)
}

pub(super) struct IndexLookupArgs<'a> {
    pub(super) table_id: TableId,
    pub(super) index_id: IndexId,
    pub(super) is_local: bool,
    pub(super) bucket_prune: Option<&'a [BoundExpr]>,
    pub(super) key_exprs: &'a [BoundExpr],
    pub(super) range: Option<&'a IndexRangePlan>,
    pub(super) reverse: bool,
    pub(super) limit_hint: Option<usize>,
    pub(super) residual_filter: Option<&'a BoundExpr>,
    pub(super) projection: &'a [BoundExpr],
    pub(super) col_mask: u64,
}

pub(super) struct TableScanArgs<'a> {
    pub(super) table_id: TableId,
    pub(super) bucket_prune: Option<&'a [BoundExpr]>,
    pub(super) zone_predicates: &'a [ZonePredicate],
    pub(super) filter: Option<&'a BoundExpr>,
    pub(super) projection: &'a [BoundExpr],
    pub(super) needed_cols: Option<&'a [u16]>,
    pub(super) max_rows: Option<usize>,
}

type EncodedRangeBounds = (Vec<u8>, Option<Vec<u8>>);

pub(super) struct IndexVisitSpec<'a> {
    pub(super) table_id: TableId,
    pub(super) index_id: IndexId,
    pub(super) is_local: bool,
    pub(super) bucket_prune: Option<&'a [BoundExpr]>,
    pub(super) key_exprs: &'a [BoundExpr],
    pub(super) range: Option<&'a IndexRangePlan>,
    pub(super) reverse: bool,
    pub(super) limit: Option<usize>,
    pub(super) col_mask: u64,
}

pub(super) fn visit_index_scan_rows<B: QueryBackend>(
    backend: &B,
    schema: &TableSchema,
    spec: IndexVisitSpec<'_>,
    params: &[Value],
    ctes: &[Vec<Vec<Value>>],
    visit: &mut dyn FnMut(&[Value]) -> Result<bool>,
) -> Result<()> {
    let idx_def = schema
        .indexes
        .iter()
        .find(|idx| idx.id == spec.index_id)
        .ok_or_else(|| ZenonError::NotFound(format!("index {:?} not found", spec.index_id)))?;
    let bucket = eval_bucket_prune(schema, spec.bucket_prune, params)?;

    if let Some(r) = spec.range
        && !r.in_list.is_empty()
    {
        let mut probe_keys = Vec::with_capacity(spec.key_exprs.len() + 1);
        for (i, expr) in spec.key_exprs.iter().enumerate() {
            let raw = eval_expr_with_ctes(expr, &[], params, ctes)?;
            if raw.is_null() {
                return Ok(());
            }
            let col_ty = schema.cols[idx_def.cols[i] as usize].col_type;
            probe_keys.push(coerce_value(raw, col_ty)?);
        }
        let in_vals = eval_dedup_in_values(&r.in_list, r.col_type, params, ctes)?;
        if in_vals.is_empty() {
            return Ok(());
        }
        probe_keys.push(Value::Null);
        let last_pos = probe_keys.len() - 1;
        let mut keep_going = true;
        for val in in_vals {
            if !keep_going {
                break;
            }
            probe_keys[last_pos] = val;
            let Some((lo, hi)) =
                encode_index_range_bounds(&probe_keys, None, None, None, &idx_def.col_desc)
            else {
                continue;
            };
            backend.index_range_scan_visit(
                IndexRangeScanReq {
                    table_id: spec.table_id,
                    index_id: spec.index_id,
                    is_local: spec.is_local,
                    bucket,
                    lower: &lo,
                    upper: hi.as_deref(),
                    reverse: spec.reverse,
                    limit: spec.limit,
                    col_mask: spec.col_mask,
                },
                &mut |row| {
                    let cont = visit(row)?;
                    if !cont {
                        keep_going = false;
                    }
                    Ok(cont)
                },
            )?;
        }
        return Ok(());
    }

    let Some((lo, hi)) = eval_index_scan_bounds(schema, idx_def, spec.key_exprs, spec.range, params, ctes)?
    else {
        return Ok(());
    };
    backend.index_range_scan_visit(
        IndexRangeScanReq {
            table_id: spec.table_id,
            index_id: spec.index_id,
            is_local: spec.is_local,
            bucket,
            lower: &lo,
            upper: hi.as_deref(),
            reverse: spec.reverse,
            limit: spec.limit,
            col_mask: spec.col_mask,
        },
        visit,
    )
}

fn eval_index_scan_bounds(
    schema: &TableSchema,
    idx_def: &zenon_core::IndexDef,
    key_exprs: &[BoundExpr],
    range: Option<&IndexRangePlan>,
    params: &[Value],
    ctes: &[Vec<Vec<Value>>],
) -> Result<Option<EncodedRangeBounds>> {
    let mut key_vals = Vec::with_capacity(key_exprs.len());
    for (i, expr) in key_exprs.iter().enumerate() {
        let raw = eval_expr_with_ctes(expr, &[], params, ctes)?;
        if raw.is_null() {
            return Ok(None);
        }
        let col_ty = schema.cols[idx_def.cols[i] as usize].col_type;
        key_vals.push(coerce_value(raw, col_ty)?);
    }

    let bounds = match range {
        Some(r) => {
            if let Some(ref pref) = r.like_prefix {
                let mut prefix_eq = Vec::with_capacity(key_vals.len() * 10);
                encode_index_key_into(&key_vals, &idx_def.col_desc, &mut prefix_eq);
                encode_like_prefix_bounds(&prefix_eq, pref, idx_def.is_col_desc(key_vals.len()))
            } else {
                let lo_bound = match &r.lower {
                    Some(b) => {
                        let raw = eval_expr_with_ctes(&b.expr, &[], params, ctes)?;
                        if raw.is_null() {
                            return Ok(None);
                        }
                        Some(IndexRangeBound {
                            value: coerce_value(raw, r.col_type)?,
                            inclusive: b.inclusive,
                        })
                    }
                    None => None,
                };
                let hi_bound = match &r.upper {
                    Some(b) => {
                        let raw = eval_expr_with_ctes(&b.expr, &[], params, ctes)?;
                        if raw.is_null() {
                            return Ok(None);
                        }
                        Some(IndexRangeBound {
                            value: coerce_value(raw, r.col_type)?,
                            inclusive: b.inclusive,
                        })
                    }
                    None => None,
                };
                let Some(b) = encode_index_range_bounds(
                    &key_vals,
                    Some(r.col_type),
                    lo_bound.as_ref(),
                    hi_bound.as_ref(),
                    &idx_def.col_desc,
                ) else {
                    return Ok(None);
                };
                b
            }
        }
        None => {
            let Some(b) = encode_index_range_bounds(&key_vals, None, None, None, &idx_def.col_desc)
            else {
                return Ok(None);
            };
            b
        }
    };
    Ok(Some(bounds))
}

pub(super) fn exec_index_lookup<B: QueryBackend>(
    backend: &B,
    args: IndexLookupArgs<'_>,
    params: &[Value],
    ctx: &ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    let IndexLookupArgs {
        table_id,
        index_id,
        is_local,
        bucket_prune,
        key_exprs,
        range,
        reverse,
        limit_hint,
        residual_filter,
        projection,
        col_mask,
    } = args;
    if limit_hint == Some(0) {
        return Ok(Vec::new());
    }
    let schema = backend
        .table_by_id(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?;
    let mut out = match limit_hint {
        Some(l) => Vec::with_capacity(l.min(VECTOR_BATCH_SIZE)),
        None => Vec::new(),
    };
    let scan_limit = if residual_filter.is_none()
        && !range.is_some_and(|r| !r.in_list.is_empty())
    {
        limit_hint
    } else {
        None
    };
    let mut scanned = 0usize;
    visit_index_scan_rows(
        backend,
        schema,
        IndexVisitSpec {
            table_id,
            index_id,
            is_local,
            bucket_prune,
            key_exprs,
            range,
            reverse,
            limit: scan_limit,
            col_mask,
        },
        params,
        &ctx.ctes,
        &mut |row| {
            scanned += 1;
            if (scanned & 63) == 0 {
                ctx.limits.check(out.len().saturating_mul(128))?;
            }
            if let Some(pred) = residual_filter
                && !super::eval_pred_with_ctes(pred, row, params, &ctx.ctes)?
            {
                return Ok(true);
            }
            out.push(eval_projection(projection, row, params)?);
            Ok(limit_hint.is_none_or(|l| out.len() < l))
        },
    )?;
    Ok(out)
}

pub(super) fn exec_parallel_table_scan<B: QueryBackend>(
    backend: &B,
    args: TableScanArgs<'_>,
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    let TableScanArgs {
        table_id,
        bucket_prune,
        zone_predicates,
        filter,
        projection,
        needed_cols,
        max_rows,
    } = args;
    let schema = backend
        .table_by_id(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?;
    let bucket = eval_bucket_prune(schema, bucket_prune, params)?;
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

    let mut out = match max_rows {
        Some(m) => Vec::with_capacity(m.min(VECTOR_BATCH_SIZE)),
        None => Vec::new(),
    };
    let mut sel_scratch = vec![0u16; VECTOR_BATCH_SIZE];
    let jit_filter = ctx.jit_filter.clone();

    if backend.supports_partitioned_scan() {
        let parts = crate::parallel::batch_worker_count();
        if let Some(mut cursors) =
            backend.open_partition_scans(table_id, bucket, &eval_zps, needed_cols, parts)?
            && cursors.len() > 1
        {
            let descs: Vec<SubTaskDesc> = (0..cursors.len())
                .map(|idx| SubTaskDesc {
                    task_id: table_id.0 as u64,
                    offset: 0,
                    arg0: table_id.0 as u64,
                    arg1: idx as u64,
                    sub_id: idx as u32,
                    ns_id: 0,
                    fuel_cost: 1,
                    payload_len: 0,
                    source_idx: idx as u32,
                    part_index: idx as u32,
                    part_count: cursors.len() as u32,
                    kind: SubTaskKind::SqlTableScan as u8,
                    flags: TASK_FLAG_READ_ONLY,
                    target_core: TARGET_CORE_ANY,
                })
                .collect();
            let mut sched = FuelScheduler::with_capacity(cursors.len().max(8), 1);
            for (idx, desc) in descs.iter().enumerate() {
                sched.enqueue(0, idx as u32, desc);
            }
            let mut scan_err: Option<ZenonError> = None;
            while sched.step_next(Some(&descs), |slot, _q| {
                if scan_err.is_some() || max_rows.is_some_and(|m| out.len() >= m) {
                    return FuelStepOutcome::Completed { fuel_used: 0 };
                }
                let cursor_idx = slot.sub_idx as usize;
                let step = cursors[cursor_idx].next_batch();
                match step {
                    Ok(Some(mut batch)) => {
                        if let Some(pred) = filter
                            && let Err(e) = apply_vectorized_filter_with_jit(
                                &mut batch,
                                pred,
                                params,
                                &mut sel_scratch,
                                jit_filter.as_deref(),
                            )
                        {
                            scan_err = Some(e);
                            return FuelStepOutcome::Completed { fuel_used: 1 };
                        }
                        if !batch.is_empty()
                            && let Err(e) =
                                project_batch_into(&batch, projection, params, max_rows, &mut out)
                        {
                            scan_err = Some(e);
                            return FuelStepOutcome::Completed { fuel_used: 1 };
                        }
                        ctx.batches_yielded += 1;
                        if let Err(e) = ctx.limits.check(out.len().saturating_mul(128)) {
                            scan_err = Some(e);
                            return FuelStepOutcome::Completed { fuel_used: 1 };
                        }
                        if max_rows.is_some_and(|m| out.len() >= m) {
                            return FuelStepOutcome::Completed { fuel_used: 1 };
                        }
                        backend.cooperative_yield();
                        let work_ptr = (&cursors[cursor_idx] as *const _) as usize;
                        FuelStepOutcome::Yielded {
                            new_cursor: slot.cursor.saturating_add(1),
                            fuel_used: 1,
                            next_work_ptr: work_ptr,
                        }
                    }
                    Ok(None) => FuelStepOutcome::Completed { fuel_used: 1 },
                    Err(e) => {
                        scan_err = Some(e);
                        FuelStepOutcome::Completed { fuel_used: 1 }
                    }
                }
            }) {}
            if let Some(err) = scan_err {
                return Err(err);
            }
            return Ok(out);
        }
    }

    let mut cursor = backend.open_scan_projected(table_id, bucket, &eval_zps, needed_cols)?;
    while let Some(mut batch) = cursor.next_batch()? {
        if let Some(pred) = filter {
            apply_vectorized_filter_with_jit(
                &mut batch,
                pred,
                params,
                &mut sel_scratch,
                jit_filter.as_deref(),
            )?;
        }
        if !batch.is_empty() {
            project_batch_into(&batch, projection, params, max_rows, &mut out)?;
        }
        ctx.batches_yielded += 1;
        ctx.limits.check(out.len().saturating_mul(128))?;
        if max_rows.is_some_and(|m| out.len() >= m) {
            break;
        }
        backend.cooperative_yield();
    }
    Ok(out)
}

pub(super) fn exec_cte_scan(
    cte_idx: u16,
    filter: Option<&BoundExpr>,
    projection: &[BoundExpr],
    params: &[Value],
    ctx: &ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    let rows = ctx
        .ctes
        .get(cte_idx as usize)
        .ok_or_else(|| ZenonError::InvalidArg("invalid CTE reference".into()))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if let Some(pred) = filter
            && !super::eval_pred_with_ctes(pred, row, params, &ctx.ctes)?
        {
            continue;
        }
        out.push(super::eval_projection_with_ctes(
            projection, row, params, &ctx.ctes,
        )?);
    }
    Ok(out)
}

pub(super) fn eval_bucket_prune(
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

#[inline]
pub(super) fn apply_vectorized_filter(
    batch: &mut VectorBatch,
    pred: &BoundExpr,
    params: &[Value],
    sel_scratch: &mut Vec<u16>,
) -> Result<()> {
    apply_vectorized_filter_with_jit(batch, pred, params, sel_scratch, None)
}

pub(super) fn apply_vectorized_filter_with_jit(
    batch: &mut VectorBatch,
    pred: &BoundExpr,
    params: &[Value],
    sel_scratch: &mut Vec<u16>,
    jit: Option<&CompiledFilterJit>,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let active_rows = if batch.has_sel {
        batch.sel.len()
    } else {
        batch.row_count
    };
    if sel_scratch.len() < active_rows.max(batch.row_count) {
        sel_scratch.resize(active_rows.max(batch.row_count), 0);
    }
    if let Some(compiled_jit) = jit
        && try_jit_filter(batch, compiled_jit, params, sel_scratch)
    {
        return Ok(());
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
                    if !col.is_empty() {
                        row_buf[ci] = col.get_value(r);
                    }
                }
                if eval_pred(conj, &row_buf, params)? {
                    next_sel.push(r_u16);
                }
            }
        } else {
            for r in 0..batch.row_count {
                for (ci, col) in batch.cols.iter().enumerate() {
                    if !col.is_empty() {
                        row_buf[ci] = col.get_value(r);
                    }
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

fn try_jit_filter(
    batch: &mut VectorBatch,
    jit: &CompiledFilterJit,
    params: &[Value],
    sel_scratch: &mut [u16],
) -> bool {
    let col_indices = jit.col_indices();
    let param_indices = jit.param_indices();
    if col_indices.is_empty()
        || col_indices.len() > MAX_JIT_COLS
        || param_indices.len() > MAX_JIT_PARAMS
    {
        return false;
    }

    let mut col_ptrs = [std::ptr::null::<i64>(); MAX_JIT_COLS];
    let mut null_ptrs = [std::ptr::null::<u64>(); MAX_JIT_COLS];
    for (slot, &col_idx) in col_indices.iter().enumerate() {
        let Some(col) = batch.cols.get(col_idx as usize) else {
            return false;
        };
        let (data, nulls) = match col {
            ColumnVector::Int64 { data, nulls } | ColumnVector::Timestamp { data, nulls } => {
                (data.as_slice(), nulls)
            }
            _ => return false,
        };
        if data.len() < batch.row_count {
            return false;
        }
        col_ptrs[slot] = data.as_ptr();
        if nulls.has_nulls() {
            if jit.requires_non_null_for_tribool() {
                return false;
            }
            if nulls.as_words().len().saturating_mul(64) < batch.row_count {
                return false;
            }
            null_ptrs[slot] = nulls.as_words().as_ptr();
        }
    }

    let mut param_vals = [0i64; MAX_JIT_PARAMS];
    for (slot, &p_idx) in param_indices.iter().enumerate() {
        let Some(val) = params.get(p_idx as usize).and_then(Value::as_i64) else {
            return false;
        };
        param_vals[slot] = val;
    }

    let (count, in_sel_ptr) = if batch.has_sel {
        (batch.sel.len(), batch.sel.as_ptr())
    } else {
        (batch.row_count, std::ptr::null())
    };
    if sel_scratch.len() < count {
        return false;
    }

    // SAFETY: Every column pointer covers `batch.row_count` i64 values, every non-null bitmap
    // covers `batch.row_count` bits, `in_sel_ptr` (when non-null) covers `count` indices `< row_count`,
    // `sel_scratch` has capacity `>= count`, and `param_vals` holds all referenced parameters.
    let passing = unsafe {
        (jit.entry())(
            col_ptrs.as_ptr(),
            null_ptrs.as_ptr(),
            count,
            in_sel_ptr,
            sel_scratch.as_mut_ptr(),
            param_vals.as_ptr(),
        )
    };
    if passing == usize::MAX || passing > count {
        return false;
    }
    batch.apply_selection(&sel_scratch[..passing]);
    true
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
    max_rows: Option<usize>,
    out: &mut Vec<Vec<Value>>,
) -> Result<()> {
    let remaining = match max_rows {
        Some(m) => m.saturating_sub(out.len()),
        None => usize::MAX,
    };
    if remaining == 0 {
        return Ok(());
    }
    let all_direct_cols = projection
        .iter()
        .all(|e| matches!(e, BoundExpr::Col { idx, .. } if (*idx as usize) < batch.cols.len()));
    if all_direct_cols {
        if batch.has_sel {
            let take_n = batch.sel.len().min(remaining);
            out.reserve(take_n);
            for &r_u16 in &batch.sel[..take_n] {
                let r = r_u16 as usize;
                let mut row = Vec::with_capacity(projection.len());
                for expr in projection {
                    if let BoundExpr::Col { idx, .. } = expr {
                        let col = &batch.cols[*idx as usize];
                        row.push(if col.is_empty() {
                            Value::Null
                        } else {
                            col.get_value(r)
                        });
                    }
                }
                out.push(row);
            }
        } else {
            let take_n = batch.row_count.min(remaining);
            out.reserve(take_n);
            for r in 0..take_n {
                let mut row = Vec::with_capacity(projection.len());
                for expr in projection {
                    if let BoundExpr::Col { idx, .. } = expr {
                        let col = &batch.cols[*idx as usize];
                        row.push(if col.is_empty() {
                            Value::Null
                        } else {
                            col.get_value(r)
                        });
                    }
                }
                out.push(row);
            }
        }
        return Ok(());
    }

    let mut row_buf = vec![Value::Null; batch.cols.len()];
    if batch.has_sel {
        let take_n = batch.sel.len().min(remaining);
        out.reserve(take_n);
        for &r_u16 in &batch.sel[..take_n] {
            let r = r_u16 as usize;
            for (ci, col) in batch.cols.iter().enumerate() {
                if !col.is_empty() {
                    row_buf[ci] = col.get_value(r);
                }
            }
            out.push(eval_projection(projection, &row_buf, params)?);
        }
    } else {
        let take_n = batch.row_count.min(remaining);
        out.reserve(take_n);
        for r in 0..take_n {
            for (ci, col) in batch.cols.iter().enumerate() {
                if !col.is_empty() {
                    row_buf[ci] = col.get_value(r);
                }
            }
            out.push(eval_projection(projection, &row_buf, params)?);
        }
    }
    Ok(())
}
