use zenon_core::{ColType, Result, Value, vocab::fast_hash_u64};
use zenon_planner::{AggFuncAst, AggSpec, BinOpAst, BoundExpr};

use super::flat_table::{FlatCol, FlatTableBuffer};
use crate::exec::{eval_pred, eval_projection};

#[derive(Clone, Debug)]
pub enum LinearAggOp {
    CountStar,
    CountCol { col: usize },
    SumLinearI64 { terms: Vec<(usize, i8)> },
    MinCol { col: usize },
    MaxCol { col: usize },
    AvgCol { col: usize },
}

#[derive(Clone, Debug)]
pub struct FlatAggPlan {
    pub group_col: usize,
    pub ops: Vec<LinearAggOp>,
    pub col_types: Vec<ColType>,
}

impl FlatAggPlan {
    pub fn try_compile(group_exprs: &[BoundExpr], aggs: &[AggSpec]) -> Option<Self> {
        if group_exprs.len() != 1 {
            return None;
        }
        let BoundExpr::Col { idx: gcol, .. } = group_exprs[0] else {
            return None;
        };
        let mut ops = Vec::with_capacity(aggs.len());
        let mut col_types = Vec::with_capacity(aggs.len());
        for spec in aggs {
            if spec.distinct {
                return None;
            }
            let op = match (spec.func, &spec.arg) {
                (AggFuncAst::Count, None) => LinearAggOp::CountStar,
                (AggFuncAst::Count, Some(BoundExpr::Col { idx: c, .. })) => {
                    LinearAggOp::CountCol { col: *c as usize }
                }
                (AggFuncAst::Sum, Some(expr)) => {
                    if spec.col_type == ColType::Float64 {
                        return None;
                    }
                    let mut terms = Vec::new();
                    if !collect_linear_i64_terms(expr, 1, &mut terms) || terms.is_empty() {
                        return None;
                    }
                    LinearAggOp::SumLinearI64 { terms }
                }
                (AggFuncAst::Min, Some(BoundExpr::Col { idx: c, .. })) => {
                    if spec.col_type == ColType::Float64 || spec.col_type == ColType::Text {
                        return None;
                    }
                    LinearAggOp::MinCol { col: *c as usize }
                }
                (AggFuncAst::Max, Some(BoundExpr::Col { idx: c, .. })) => {
                    if spec.col_type == ColType::Float64 || spec.col_type == ColType::Text {
                        return None;
                    }
                    LinearAggOp::MaxCol { col: *c as usize }
                }
                (AggFuncAst::Avg, Some(BoundExpr::Col { idx: c, .. })) => {
                    if spec.col_type == ColType::Float64 {
                        return None;
                    }
                    LinearAggOp::AvgCol { col: *c as usize }
                }
                _ => return None,
            };
            ops.push(op);
            col_types.push(spec.col_type);
        }
        Some(Self {
            group_col: gcol as usize,
            ops,
            col_types,
        })
    }
}

fn collect_linear_i64_terms(expr: &BoundExpr, sign: i8, out: &mut Vec<(usize, i8)>) -> bool {
    match expr {
        BoundExpr::Col { idx: c, .. } => {
            out.push((*c as usize, sign));
            true
        }
        BoundExpr::Binary {
            op: BinOpAst::Add,
            left,
            right,
        } => {
            collect_linear_i64_terms(left, sign, out) && collect_linear_i64_terms(right, sign, out)
        }
        BoundExpr::Binary {
            op: BinOpAst::Sub,
            left,
            right,
        } => {
            collect_linear_i64_terms(left, sign, out) && collect_linear_i64_terms(right, -sign, out)
        }
        _ => false,
    }
}

#[derive(Clone, Copy, Default)]
struct FlatAggAccum {
    count: u64,
    sum_i128: i128,
    min_i64: i64,
    max_i64: i64,
    has_val: bool,
}

impl FlatAggAccum {
    #[inline(always)]
    fn merge(&mut self, other: &Self) {
        self.count += other.count;
        self.sum_i128 += other.sum_i128;
        if other.has_val {
            if !self.has_val || other.min_i64 < self.min_i64 {
                self.min_i64 = other.min_i64;
            }
            if !self.has_val || other.max_i64 > self.max_i64 {
                self.max_i64 = other.max_i64;
            }
            self.has_val = true;
        }
    }
}

const EMPTY_GROUP: u32 = u32::MAX;

#[derive(Clone)]
pub struct FlatGroupAgg {
    plan: FlatAggPlan,
    slots: Vec<u32>,
    keys: Vec<i64>,
    key_is_null: Vec<bool>,
    key_hashes: Vec<u64>,
    states: Vec<FlatAggAccum>,
    null_group_idx: u32,
    group_is_i32: bool,
    group_is_ts: bool,
}

impl FlatGroupAgg {
    pub fn new(plan: FlatAggPlan, init_groups: usize) -> Self {
        let cap = init_groups.max(32).next_power_of_two();
        Self {
            plan,
            slots: vec![EMPTY_GROUP; cap],
            keys: Vec::with_capacity(cap / 2),
            key_is_null: Vec::with_capacity(cap / 2),
            key_hashes: Vec::with_capacity(cap / 2),
            states: Vec::with_capacity((cap / 2).max(1)),
            null_group_idx: EMPTY_GROUP,
            group_is_i32: false,
            group_is_ts: false,
        }
    }

    #[inline(always)]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(32);
        let mask = new_cap - 1;
        let mut new_slots = vec![EMPTY_GROUP; new_cap];
        for (idx, (&is_null, &h)) in self
            .key_is_null
            .iter()
            .zip(self.key_hashes.iter())
            .enumerate()
        {
            if is_null {
                continue;
            }
            let mut pos = (h as usize) & mask;
            while new_slots[pos] != EMPTY_GROUP {
                pos = (pos + 1) & mask;
            }
            new_slots[pos] = idx as u32;
        }
        self.slots = new_slots;
    }

    #[inline(always)]
    fn find_or_insert(&mut self, key: i64) -> usize {
        if self.keys.len() * 2 >= self.slots.len() {
            self.grow();
        }
        let h = fast_hash_u64(key as u64);
        let mask = self.slots.len() - 1;
        let mut pos = (h as usize) & mask;
        loop {
            let entry = self.slots[pos];
            if entry == EMPTY_GROUP {
                let idx = self.keys.len();
                self.slots[pos] = idx as u32;
                self.keys.push(key);
                self.key_is_null.push(false);
                self.key_hashes.push(h);
                let n = self.plan.ops.len();
                self.states
                    .resize(self.states.len() + n, FlatAggAccum::default());
                return idx;
            }
            let gi = entry as usize;
            if !self.key_is_null[gi] && self.keys[gi] == key {
                return gi;
            }
            pos = (pos + 1) & mask;
        }
    }

    #[inline(always)]
    fn find_or_insert_null(&mut self) -> usize {
        if self.null_group_idx != EMPTY_GROUP {
            return self.null_group_idx as usize;
        }
        let idx = self.keys.len();
        self.null_group_idx = idx as u32;
        self.keys.push(0);
        self.key_is_null.push(true);
        self.key_hashes.push(0);
        let n = self.plan.ops.len();
        self.states
            .resize(self.states.len() + n, FlatAggAccum::default());
        idx
    }

    pub fn push_chunk(&mut self, chunk: &FlatTableBuffer) -> bool {
        let rows = chunk.row_count;
        if rows == 0 {
            return true;
        }
        let Some(gcol) = chunk.cols.get(self.plan.group_col) else {
            return false;
        };
        let n_aggs = self.plan.ops.len();
        let g_has_nulls = gcol.has_nulls();
        let g_i64 = gcol.as_i64_slice();
        let g_i32 = gcol.as_i32_slice();
        if g_i64.is_none() && g_i32.is_none() {
            return false;
        }
        if let FlatCol::Int32 { .. } = gcol {
            self.group_is_i32 = true;
        } else if let FlatCol::Timestamp { .. } = gcol {
            self.group_is_ts = true;
        }

        for r in 0..rows {
            let gi = if g_has_nulls && gcol.is_null(r) {
                self.find_or_insert_null()
            } else if let Some(vals) = g_i64 {
                self.find_or_insert(vals[r])
            } else if let Some(vals) = g_i32 {
                self.find_or_insert(vals[r] as i64)
            } else {
                return false;
            };
            let base = gi * n_aggs;
            for (ai, op) in self.plan.ops.iter().enumerate() {
                let st = &mut self.states[base + ai];
                match op {
                    LinearAggOp::CountStar => st.count += 1,
                    LinearAggOp::CountCol { col } => {
                        if let Some(c) = chunk.cols.get(*col)
                            && !c.is_null(r)
                        {
                            st.count += 1;
                        }
                    }
                    LinearAggOp::SumLinearI64 { terms } => {
                        let mut acc = 0i128;
                        let mut any_null = false;
                        for &(ci, sign) in terms {
                            let c = &chunk.cols[ci];
                            if c.is_null(r) {
                                any_null = true;
                                break;
                            }
                            let v = if let Some(vs) = c.as_i64_slice() {
                                vs[r] as i128
                            } else if let Some(vs) = c.as_i32_slice() {
                                vs[r] as i128
                            } else {
                                return false;
                            };
                            acc += if sign >= 0 { v } else { -v };
                        }
                        if !any_null {
                            st.count += 1;
                            st.sum_i128 += acc;
                        }
                    }
                    LinearAggOp::MinCol { col } => {
                        let c = &chunk.cols[*col];
                        if !c.is_null(r) {
                            let v = if let Some(vs) = c.as_i64_slice() {
                                vs[r]
                            } else if let Some(vs) = c.as_i32_slice() {
                                vs[r] as i64
                            } else {
                                return false;
                            };
                            st.count += 1;
                            if !st.has_val || v < st.min_i64 {
                                st.min_i64 = v;
                                st.has_val = true;
                            }
                        }
                    }
                    LinearAggOp::MaxCol { col } => {
                        let c = &chunk.cols[*col];
                        if !c.is_null(r) {
                            let v = if let Some(vs) = c.as_i64_slice() {
                                vs[r]
                            } else if let Some(vs) = c.as_i32_slice() {
                                vs[r] as i64
                            } else {
                                return false;
                            };
                            st.count += 1;
                            if !st.has_val || v > st.max_i64 {
                                st.max_i64 = v;
                                st.has_val = true;
                            }
                        }
                    }
                    LinearAggOp::AvgCol { col } => {
                        let c = &chunk.cols[*col];
                        if !c.is_null(r) {
                            let v = if let Some(vs) = c.as_i64_slice() {
                                vs[r] as i128
                            } else if let Some(vs) = c.as_i32_slice() {
                                vs[r] as i128
                            } else {
                                return false;
                            };
                            st.count += 1;
                            st.sum_i128 += v;
                        }
                    }
                }
            }
        }
        true
    }

    pub fn push_single_row_cols(
        &mut self,
        table: &FlatTableBuffer,
        row_idx: usize,
        right_offset: usize,
        right_cols: usize,
    ) -> bool {
        let gidx = self.plan.group_col;
        let g_is_null = if gidx >= right_offset && gidx < right_offset + right_cols {
            table.cols[gidx - right_offset].is_null(row_idx)
        } else {
            true
        };
        let gi = if g_is_null {
            self.find_or_insert_null()
        } else {
            let col = &table.cols[gidx - right_offset];
            if let FlatCol::Int32 { .. } = col {
                self.group_is_i32 = true;
            } else if let FlatCol::Timestamp { .. } = col {
                self.group_is_ts = true;
            }
            if let Some(vs) = col.as_i64_slice() {
                self.find_or_insert(vs[row_idx])
            } else if let Some(vs) = col.as_i32_slice() {
                self.find_or_insert(vs[row_idx] as i64)
            } else {
                return false;
            }
        };
        let n_aggs = self.plan.ops.len();
        let base = gi * n_aggs;
        for (ai, op) in self.plan.ops.iter().enumerate() {
            let st = &mut self.states[base + ai];
            match op {
                LinearAggOp::CountStar => st.count += 1,
                LinearAggOp::CountCol { col } => {
                    if *col >= right_offset
                        && *col < right_offset + right_cols
                        && !table.cols[*col - right_offset].is_null(row_idx)
                    {
                        st.count += 1;
                    }
                }
                LinearAggOp::SumLinearI64 { terms } => {
                    let mut acc = 0i128;
                    let mut any_null = false;
                    for &(ci, sign) in terms {
                        if ci < right_offset || ci >= right_offset + right_cols {
                            any_null = true;
                            break;
                        }
                        let c = &table.cols[ci - right_offset];
                        if c.is_null(row_idx) {
                            any_null = true;
                            break;
                        }
                        let v = if let Some(vs) = c.as_i64_slice() {
                            vs[row_idx] as i128
                        } else if let Some(vs) = c.as_i32_slice() {
                            vs[row_idx] as i128
                        } else {
                            return false;
                        };
                        acc += if sign >= 0 { v } else { -v };
                    }
                    if !any_null {
                        st.count += 1;
                        st.sum_i128 += acc;
                    }
                }
                LinearAggOp::MinCol { col } => {
                    if *col >= right_offset && *col < right_offset + right_cols {
                        let c = &table.cols[*col - right_offset];
                        if !c.is_null(row_idx) {
                            let v = if let Some(vs) = c.as_i64_slice() {
                                vs[row_idx]
                            } else if let Some(vs) = c.as_i32_slice() {
                                vs[row_idx] as i64
                            } else {
                                return false;
                            };
                            st.count += 1;
                            if !st.has_val || v < st.min_i64 {
                                st.min_i64 = v;
                                st.has_val = true;
                            }
                        }
                    }
                }
                LinearAggOp::MaxCol { col } => {
                    if *col >= right_offset && *col < right_offset + right_cols {
                        let c = &table.cols[*col - right_offset];
                        if !c.is_null(row_idx) {
                            let v = if let Some(vs) = c.as_i64_slice() {
                                vs[row_idx]
                            } else if let Some(vs) = c.as_i32_slice() {
                                vs[row_idx] as i64
                            } else {
                                return false;
                            };
                            st.count += 1;
                            if !st.has_val || v > st.max_i64 {
                                st.max_i64 = v;
                                st.has_val = true;
                            }
                        }
                    }
                }
                LinearAggOp::AvgCol { col } => {
                    if *col >= right_offset && *col < right_offset + right_cols {
                        let c = &table.cols[*col - right_offset];
                        if !c.is_null(row_idx) {
                            let v = if let Some(vs) = c.as_i64_slice() {
                                vs[row_idx] as i128
                            } else if let Some(vs) = c.as_i32_slice() {
                                vs[row_idx] as i128
                            } else {
                                return false;
                            };
                            st.count += 1;
                            st.sum_i128 += v;
                        }
                    }
                }
            }
        }
        true
    }

    pub fn merge(&mut self, other: &Self) {
        if other.group_is_i32 {
            self.group_is_i32 = true;
        }
        if other.group_is_ts {
            self.group_is_ts = true;
        }
        let n_aggs = self.plan.ops.len();
        for (oi, &is_null) in other.key_is_null.iter().enumerate() {
            let dst_gi = if is_null {
                self.find_or_insert_null()
            } else {
                self.find_or_insert(other.keys[oi])
            };
            let dst_base = dst_gi * n_aggs;
            let src_base = oi * n_aggs;
            for ai in 0..n_aggs {
                self.states[dst_base + ai].merge(&other.states[src_base + ai]);
            }
        }
    }

    pub fn finalize_rows(
        &self,
        having: Option<&BoundExpr>,
        post_proj: &[BoundExpr],
        params: &[Value],
    ) -> Result<Vec<Vec<Value>>> {
        let n_aggs = self.plan.ops.len();
        let mut out = Vec::with_capacity(self.keys.len());
        for gi in 0..self.keys.len() {
            let mut row = Vec::with_capacity(1 + n_aggs);
            if self.key_is_null[gi] {
                row.push(Value::Null);
            } else if self.group_is_i32 {
                row.push(Value::Int32(self.keys[gi] as i32));
            } else if self.group_is_ts {
                row.push(Value::Timestamp(self.keys[gi]));
            } else {
                row.push(Value::Int64(self.keys[gi]));
            }
            let base = gi * n_aggs;
            for (ai, op) in self.plan.ops.iter().enumerate() {
                let st = &self.states[base + ai];
                let val = match op {
                    LinearAggOp::CountStar | LinearAggOp::CountCol { .. } => {
                        Value::Int64(st.count as i64)
                    }
                    LinearAggOp::SumLinearI64 { .. } => {
                        if st.count == 0 {
                            Value::Null
                        } else {
                            Value::Int64(st.sum_i128 as i64)
                        }
                    }
                    LinearAggOp::MinCol { .. } => {
                        if st.has_val {
                            if self.plan.col_types[ai] == ColType::Int32 {
                                Value::Int32(st.min_i64 as i32)
                            } else {
                                Value::Int64(st.min_i64)
                            }
                        } else {
                            Value::Null
                        }
                    }
                    LinearAggOp::MaxCol { .. } => {
                        if st.has_val {
                            if self.plan.col_types[ai] == ColType::Int32 {
                                Value::Int32(st.max_i64 as i32)
                            } else {
                                Value::Int64(st.max_i64)
                            }
                        } else {
                            Value::Null
                        }
                    }
                    LinearAggOp::AvgCol { .. } => {
                        if st.count == 0 {
                            Value::Null
                        } else {
                            Value::Float64(st.sum_i128 as f64 / st.count as f64)
                        }
                    }
                };
                row.push(val);
            }
            if let Some(h) = having
                && !eval_pred(h, &row, params)?
            {
                continue;
            }
            out.push(eval_projection(post_proj, &row, params)?);
        }
        Ok(out)
    }
}
