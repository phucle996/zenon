use hashbrown::HashMap;
use zenon_core::{
    BucketId, ColType, Result, TableSchema, Value, encode_key_into, hash_partition_bucket,
};
use zenon_planner::{AggFuncAst, BinOpAst, BoundExpr};
use zenon_storage::PaxColumn;
use zenon_worker::{
    eval_expr, simd_filter_between_i64, simd_filter_eq_i64, simd_filter_ge_i64, simd_filter_gt_i64,
    simd_filter_lt_i64,
};

use crate::DENSE_GROUP_LIMIT;

#[derive(Clone, Copy)]
pub(super) enum SimpleCmpOp {
    Eq,
    Gt,
    Ge,
    Lt,
    Le,
    Between,
}

#[derive(Clone, Copy)]
pub(super) struct SimpleIntPred {
    pub(super) tbl_col: usize,
    pub(super) op: SimpleCmpOp,
    pub(super) lo: i64,
    pub(super) hi: i64,
}

#[derive(Clone, Copy)]
pub(super) struct FastAggSpec {
    pub(super) func: AggFuncAst,
    pub(super) tbl_col: Option<usize>,
    pub(super) col_type: ColType,
}

#[derive(Clone, Copy)]
pub(super) enum FastAggAcc {
    Count(u64),
    SumI128 {
        count: u64,
        sum: i128,
    },
    SumF64 {
        count: u64,
        sum: f64,
    },
    Avg {
        count: u64,
        sum: f64,
    },
    MinI64 {
        col_type: ColType,
        count: u64,
        min: i64,
    },
    MaxI64 {
        col_type: ColType,
        count: u64,
        max: i64,
    },
    MinF64 {
        count: u64,
        min: f64,
    },
    MaxF64 {
        count: u64,
        max: f64,
    },
}

const _: () = assert!(std::mem::size_of::<FastAggAcc>() <= 32);

impl FastAggAcc {
    #[inline(always)]
    fn new(spec: FastAggSpec) -> Self {
        match (spec.func, spec.col_type) {
            (AggFuncAst::Count, _) => Self::Count(0),
            (AggFuncAst::Sum, ColType::Float64) => Self::SumF64 { count: 0, sum: 0.0 },
            (AggFuncAst::Sum, _) => Self::SumI128 { count: 0, sum: 0 },
            (AggFuncAst::Avg, _) => Self::Avg { count: 0, sum: 0.0 },
            (AggFuncAst::Min, ColType::Float64) => Self::MinF64 {
                count: 0,
                min: f64::INFINITY,
            },
            (AggFuncAst::Min, col_type) => Self::MinI64 {
                col_type,
                count: 0,
                min: i64::MAX,
            },
            (AggFuncAst::Max, ColType::Float64) => Self::MaxF64 {
                count: 0,
                max: f64::NEG_INFINITY,
            },
            (AggFuncAst::Max, col_type) => Self::MaxI64 {
                col_type,
                count: 0,
                max: i64::MIN,
            },
        }
    }

    #[inline(always)]
    fn add_count(&mut self) {
        match self {
            Self::Count(c)
            | Self::SumI128 { count: c, .. }
            | Self::SumF64 { count: c, .. }
            | Self::Avg { count: c, .. }
            | Self::MinI64 { count: c, .. }
            | Self::MaxI64 { count: c, .. }
            | Self::MinF64 { count: c, .. }
            | Self::MaxF64 { count: c, .. } => *c += 1,
        }
    }

    #[inline(always)]
    fn add_i64(&mut self, v: i64) {
        match self {
            Self::Count(c) => *c += 1,
            Self::SumI128 { count, sum } => {
                *count += 1;
                *sum += v as i128;
            }
            Self::SumF64 { count, sum } | Self::Avg { count, sum } => {
                *count += 1;
                *sum += v as f64;
            }
            Self::MinI64 { count, min, .. } => {
                *count += 1;
                *min = (*min).min(v);
            }
            Self::MaxI64 { count, max, .. } => {
                *count += 1;
                *max = (*max).max(v);
            }
            Self::MinF64 { count, min } => {
                *count += 1;
                let vf = v as f64;
                if *count == 1 || vf < *min {
                    *min = vf;
                }
            }
            Self::MaxF64 { count, max } => {
                *count += 1;
                let vf = v as f64;
                if *count == 1 || vf > *max {
                    *max = vf;
                }
            }
        }
    }

    #[inline(always)]
    fn add_f64(&mut self, v: f64) {
        match self {
            Self::Count(c) => *c += 1,
            Self::SumF64 { count, sum } | Self::Avg { count, sum } => {
                *count += 1;
                *sum += v;
            }
            Self::MinF64 { count, min } => {
                *count += 1;
                if *count == 1 || v < *min {
                    *min = v;
                }
            }
            Self::MaxF64 { count, max } => {
                *count += 1;
                if *count == 1 || v > *max {
                    *max = v;
                }
            }
            Self::SumI128 { count, .. }
            | Self::MinI64 { count, .. }
            | Self::MaxI64 { count, .. } => {
                *count += 1;
            }
        }
    }

    #[inline]
    fn merge(&mut self, other: &Self) {
        match (self, other) {
            (Self::Count(a), Self::Count(b)) => *a += *b,
            (Self::SumI128 { count: ca, sum: sa }, Self::SumI128 { count: cb, sum: sb }) => {
                *ca += *cb;
                *sa += *sb;
            }
            (Self::SumF64 { count: ca, sum: sa }, Self::SumF64 { count: cb, sum: sb })
            | (Self::Avg { count: ca, sum: sa }, Self::Avg { count: cb, sum: sb }) => {
                *ca += *cb;
                *sa += *sb;
            }
            (
                Self::MinI64 {
                    count: ca, min: ma, ..
                },
                Self::MinI64 {
                    count: cb, min: mb, ..
                },
            ) => {
                *ca += *cb;
                *ma = (*ma).min(*mb);
            }
            (
                Self::MaxI64 {
                    count: ca, max: ma, ..
                },
                Self::MaxI64 {
                    count: cb, max: mb, ..
                },
            ) => {
                *ca += *cb;
                *ma = (*ma).max(*mb);
            }
            (Self::MinF64 { count: ca, min: ma }, Self::MinF64 { count: cb, min: mb })
                if *cb > 0 =>
            {
                if *ca == 0 || *mb < *ma {
                    *ma = *mb;
                }
                *ca += *cb;
            }
            (Self::MaxF64 { count: ca, max: ma }, Self::MaxF64 { count: cb, max: mb })
                if *cb > 0 =>
            {
                if *ca == 0 || *mb > *ma {
                    *ma = *mb;
                }
                *ca += *cb;
            }
            _ => {}
        }
    }

    pub(super) fn finalize(self) -> Value {
        match self {
            Self::Count(c) => Value::Int64(c as i64),
            Self::SumI128 { count: 0, .. }
            | Self::SumF64 { count: 0, .. }
            | Self::Avg { count: 0, .. }
            | Self::MinI64 { count: 0, .. }
            | Self::MaxI64 { count: 0, .. }
            | Self::MinF64 { count: 0, .. }
            | Self::MaxF64 { count: 0, .. } => Value::Null,
            Self::SumI128 { sum, .. } => Value::Int64(sum as i64),
            Self::SumF64 { sum, .. } => Value::Float64(sum),
            Self::Avg { count, sum } => Value::Float64(sum / count as f64),
            Self::MinI64 { col_type, min, .. } => coerce_i64_value(min, col_type),
            Self::MaxI64 { col_type, max, .. } => coerce_i64_value(max, col_type),
            Self::MinF64 { min, .. } => Value::Float64(min),
            Self::MaxF64 { max, .. } => Value::Float64(max),
        }
    }
}


pub(super) struct PartialAggState {
    pub(super) dense_used: [bool; DENSE_GROUP_LIMIT],
    pub(super) dense_acc: Vec<FastAggAcc>,
    pub(super) num_aggs: usize,
    pub(super) overflow_index: HashMap<Option<i64>, u32>,
    pub(super) overflow_arena: Vec<FastAggAcc>,
    pub(super) ungrouped_acc: Vec<FastAggAcc>,
    pub(super) pruned_pages: u64,
    pub(super) batches_yielded: u64,
    pub(super) unsupported: bool,
}

impl PartialAggState {
    pub(super) fn new(fast_aggs: &[FastAggSpec], grouped: bool) -> Self {
        let num_aggs = fast_aggs.len();
        let mut dense_acc = Vec::new();
        let ungrouped_acc = if grouped {
            if num_aggs > 0 {
                dense_acc.reserve_exact(DENSE_GROUP_LIMIT * num_aggs);
                for _ in 0..DENSE_GROUP_LIMIT {
                    for &s in fast_aggs {
                        dense_acc.push(FastAggAcc::new(s));
                    }
                }
            }
            Vec::new()
        } else {
            fast_aggs.iter().map(|&s| FastAggAcc::new(s)).collect()
        };
        Self {
            dense_used: [false; DENSE_GROUP_LIMIT],
            dense_acc,
            num_aggs,
            overflow_index: HashMap::new(),
            overflow_arena: Vec::new(),
            ungrouped_acc,
            pruned_pages: 0,
            batches_yielded: 0,
            unsupported: false,
        }
    }

    #[inline(always)]
    pub(super) fn dense_slice(&self, idx: usize) -> &[FastAggAcc] {
        let base = idx * self.num_aggs;
        self.dense_acc
            .get(base..base + self.num_aggs)
            .unwrap_or(&[])
    }

    #[inline(always)]
    pub(super) fn dense_slice_mut(&mut self, idx: usize) -> &mut [FastAggAcc] {
        let base = idx * self.num_aggs;
        self.dense_acc
            .get_mut(base..base + self.num_aggs)
            .unwrap_or(&mut [])
    }

    #[inline]
    pub(super) fn overflow_slice_mut(
        &mut self,
        key: Option<i64>,
        fast_aggs: &[FastAggSpec],
    ) -> &mut [FastAggAcc] {
        let num_aggs = self.num_aggs;
        let base = if let Some(&off) = self.overflow_index.get(&key) {
            off as usize
        } else {
            let off = self.overflow_arena.len();
            self.overflow_arena.reserve(num_aggs);
            for &s in fast_aggs {
                self.overflow_arena.push(FastAggAcc::new(s));
            }
            self.overflow_index.insert(key, off as u32);
            off
        };
        self.overflow_arena
            .get_mut(base..base + num_aggs)
            .unwrap_or(&mut [])
    }

    pub(super) fn merge_from(&mut self, other: &Self, fast_aggs: &[FastAggSpec], grouped: bool) {
        self.pruned_pages += other.pruned_pages;
        self.batches_yielded += other.batches_yielded;
        self.unsupported |= other.unsupported;
        if grouped {
            for idx in 0..DENSE_GROUP_LIMIT {
                if !other.dense_used[idx] {
                    continue;
                }
                self.dense_used[idx] = true;
                let base = idx * self.num_aggs;
                let end = base + self.num_aggs;
                if let (Some(dst_slice), Some(src_slice)) = (
                    self.dense_acc.get_mut(base..end),
                    other.dense_acc.get(base..end),
                ) {
                    for (dst, src) in dst_slice.iter_mut().zip(src_slice.iter()) {
                        dst.merge(src);
                    }
                }
            }
            for (&g_key, &other_base) in &other.overflow_index {
                let start = other_base as usize;
                let Some(other_accs) = other.overflow_arena.get(start..start + other.num_aggs)
                else {
                    continue;
                };
                let dst_slice = self.overflow_slice_mut(g_key, fast_aggs);
                for (dst, src) in dst_slice.iter_mut().zip(other_accs.iter()) {
                    dst.merge(src);
                }
            }
        } else {
            for (dst, src) in self
                .ungrouped_acc
                .iter_mut()
                .zip(other.ungrouped_acc.iter())
            {
                dst.merge(src);
            }
        }
    }
}

#[inline]
pub(super) fn resolve_scan_col(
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

pub(super) fn parse_simple_int_preds(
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
pub(super) fn run_simd_i64_pred(data: &[i64], pred: SimpleIntPred, out_sel: &mut [u16]) -> usize {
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
pub(super) fn eval_pax_int_pred(col: &PaxColumn, r: usize, pred: SimpleIntPred) -> bool {
    if col.is_null(r) {
        return false;
    }
    let v = match col {
        PaxColumn::I32 { values, .. } => match values.get(r) {
            Some(&v) => v as i64,
            None => return false,
        },
        PaxColumn::I64 { values, .. } => match values.get(r) {
            Some(&v) => v,
            None => return false,
        },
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
pub(super) fn eval_row_int_pred(val: &Value, pred: SimpleIntPred) -> bool {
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
pub(super) fn update_accs_from_pax(
    accs: &mut [FastAggAcc],
    specs: &[FastAggSpec],
    columns: &[PaxColumn],
    r: usize,
) {
    for (acc, spec) in accs.iter_mut().zip(specs.iter()) {
        let Some(ci) = spec.tbl_col else {
            acc.add_count();
            continue;
        };
        let Some(col) = columns.get(ci) else {
            continue;
        };
        if col.is_null(r) {
            continue;
        }
        match col {
            PaxColumn::I64 { values, .. } => {
                if let Some(&v) = values.get(r) {
                    acc.add_i64(v);
                }
            }
            PaxColumn::I32 { values, .. } => {
                if let Some(&v) = values.get(r) {
                    acc.add_i64(v as i64);
                }
            }
            PaxColumn::F64 { values, .. } => {
                if let Some(&v) = values.get(r) {
                    acc.add_f64(v);
                }
            }
            _ => acc.add_count(),
        }
    }
}

#[inline(always)]
pub(super) fn update_accs_from_row(accs: &mut [FastAggAcc], specs: &[FastAggSpec], row: &[Value]) {
    for (acc, spec) in accs.iter_mut().zip(specs.iter()) {
        let Some(ci) = spec.tbl_col else {
            acc.add_count();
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
            _ => acc.add_count(),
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
pub(super) fn coerce_i64_value(v: i64, ty: ColType) -> Value {
    match ty {
        ColType::Int32 => Value::Int32(v as i32),
        ColType::Timestamp => Value::Timestamp(v),
        _ => Value::Int64(v),
    }
}

pub(super) fn eval_projection_vec(exprs: &[BoundExpr], row: &[Value], params: &[Value]) -> Result<Vec<Value>> {
    let mut out = Vec::with_capacity(exprs.len());
    for e in exprs {
        out.push(eval_expr(e, row, params)?);
    }
    Ok(out)
}
