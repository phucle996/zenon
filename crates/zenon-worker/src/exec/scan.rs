use ahash::RandomState;
use hashbrown::HashMap;
use zenon_core::{
    BloomFilter64, BucketId, IndexId, Result, TableId, TableSchema, VECTOR_BATCH_SIZE, Value,
    ZenonError, ZoneMap, encode_key_into, hash_partition_bucket,
};
use zenon_planner::{BinOpAst, BoundExpr, JoinType, PhysicalPlan, ZoneOp, ZonePredicate};

use crate::batch::{ColumnVector, VectorBatch};
use crate::simd::{
    simd_filter_between_i64, simd_filter_eq_i64, simd_filter_ge_i64, simd_filter_gt_i64,
    simd_filter_lt_i64,
};

use super::{
    ExecCtx, QueryBackend, coerce_value, eval_expr, eval_pred, eval_projection, exec_read_plan,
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
    params: &[Value],
) -> Result<Vec<Vec<Value>>> {
    let schema = backend
        .table_by_id(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?;
    let mut key_vals = Vec::with_capacity(key_exprs.len());
    for (i, expr) in key_exprs.iter().enumerate() {
        let raw = eval_expr(expr, &[], params)?;
        let col_ty = schema.cols[schema.layout.pk_cols[i] as usize].col_type;
        key_vals.push(coerce_value(raw, col_ty)?);
    }
    let Some(row) = backend.pk_lookup(table_id, &key_vals)? else {
        return Ok(Vec::new());
    };
    if let Some(pred) = residual_filter
        && !eval_pred(pred, &row, params)?
    {
        return Ok(Vec::new());
    }
    Ok(vec![eval_projection(projection, &row, params)?])
}

pub(super) struct IndexLookupArgs<'a> {
    pub(super) table_id: TableId,
    pub(super) index_id: IndexId,
    pub(super) is_local: bool,
    pub(super) bucket_prune: Option<&'a [BoundExpr]>,
    pub(super) key_exprs: &'a [BoundExpr],
    pub(super) residual_filter: Option<&'a BoundExpr>,
    pub(super) projection: &'a [BoundExpr],
}

pub(super) struct TableScanArgs<'a> {
    pub(super) table_id: TableId,
    pub(super) bucket_prune: Option<&'a [BoundExpr]>,
    pub(super) zone_predicates: &'a [ZonePredicate],
    pub(super) filter: Option<&'a BoundExpr>,
    pub(super) projection: &'a [BoundExpr],
}

pub(super) struct HashJoinArgs<'a> {
    pub(super) left: &'a PhysicalPlan,
    pub(super) right: &'a PhysicalPlan,
    pub(super) join_type: JoinType,
    pub(super) left_keys: &'a [BoundExpr],
    pub(super) right_keys: &'a [BoundExpr],
    pub(super) on_filter: Option<&'a BoundExpr>,
}

pub(super) fn exec_index_lookup<B: QueryBackend>(
    backend: &B,
    args: IndexLookupArgs<'_>,
    params: &[Value],
) -> Result<Vec<Vec<Value>>> {
    let IndexLookupArgs {
        table_id,
        index_id,
        is_local,
        bucket_prune,
        key_exprs,
        residual_filter,
        projection,
    } = args;
    let schema = backend
        .table_by_id(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?;
    let idx_def = schema
        .indexes
        .iter()
        .find(|idx| idx.id == index_id)
        .ok_or_else(|| ZenonError::NotFound(format!("index {:?} not found", index_id)))?;
    let mut key_vals = Vec::with_capacity(key_exprs.len());
    for (i, expr) in key_exprs.iter().enumerate() {
        let raw = eval_expr(expr, &[], params)?;
        let col_ty = schema.cols[idx_def.cols[i] as usize].col_type;
        key_vals.push(coerce_value(raw, col_ty)?);
    }
    let bucket = eval_bucket_prune(schema, bucket_prune, params)?;
    let matched = backend.index_lookup(table_id, index_id, is_local, bucket, &key_vals)?;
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

    let mut cursor = backend.open_scan(table_id, bucket, &eval_zps)?;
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

pub(super) fn exec_hash_join<B: QueryBackend>(
    backend: &B,
    args: HashJoinArgs<'_>,
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    let HashJoinArgs {
        left,
        right,
        join_type,
        left_keys,
        right_keys,
        on_filter,
    } = args;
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

pub(super) fn apply_vectorized_filter(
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
