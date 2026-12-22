use zenon_core::{ColType, Result, Value, vocab::fast_hash_u64};
use zenon_planner::{BoundExpr, FlatAggOp, FlatGroupAggSpec};

use super::flat_table::{FlatCol, FlatTableBuffer};
use crate::exec::{eval_pred, eval_projection};

#[derive(Clone, Copy)]
struct FlatAggAccum {
    sum_i128: i128,
    count: u64,
    min_i64: i64,
    max_i64: i64,
}

impl Default for FlatAggAccum {
    #[inline(always)]
    fn default() -> Self {
        Self {
            sum_i128: 0,
            count: 0,
            min_i64: i64::MAX,
            max_i64: i64::MIN,
        }
    }
}

impl FlatAggAccum {
    #[inline(always)]
    fn merge(&mut self, other: &Self) {
        self.count += other.count;
        self.sum_i128 += other.sum_i128;
        self.min_i64 = self.min_i64.min(other.min_i64);
        self.max_i64 = self.max_i64.max(other.max_i64);
    }
}

const EMPTY_GROUP: u32 = u32::MAX;

#[derive(Clone)]
pub struct FlatGroupAgg {
    spec: FlatGroupAggSpec,
    slots: Vec<u32>,
    keys: Vec<i64>,
    key_is_null: Vec<bool>,
    key_hashes: Vec<u64>,
    states: Vec<FlatAggAccum>,
    group_id_scratch: Vec<u32>,
    null_group_idx: u32,
    group_is_i32: bool,
    group_is_ts: bool,
}

impl FlatGroupAgg {
    pub fn new(spec: FlatGroupAggSpec, init_groups: usize) -> Self {
        let cap = init_groups.max(32).next_power_of_two();
        Self {
            spec,
            slots: vec![EMPTY_GROUP; cap],
            keys: Vec::with_capacity(cap / 2),
            key_is_null: Vec::with_capacity(cap / 2),
            key_hashes: Vec::with_capacity(cap / 2),
            states: Vec::with_capacity((cap / 2).max(1)),
            group_id_scratch: Vec::new(),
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
                let n = self.spec.ops.len();
                self.states
                    .resize(self.states.len() + n, FlatAggAccum::default());
                return idx;
            }
            let gi = entry as usize;
            if self.keys[gi] == key {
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
        let n = self.spec.ops.len();
        self.states
            .resize(self.states.len() + n, FlatAggAccum::default());
        idx
    }

    pub fn push_chunk(&mut self, chunk: &FlatTableBuffer) -> bool {
        let rows = chunk.row_count;
        if rows == 0 {
            return true;
        }
        let Some(gcol) = chunk.cols.get(self.spec.group_col as usize) else {
            return false;
        };
        let n_aggs = self.spec.ops.len();
        let g_has_nulls = gcol.has_nulls();
        if let FlatCol::Int32 { .. } = gcol {
            self.group_is_i32 = true;
        } else if let FlatCol::Timestamp { .. } = gcol {
            self.group_is_ts = true;
        }

        let mut gids = std::mem::take(&mut self.group_id_scratch);
        gids.clear();
        gids.reserve(rows);
        if let Some(vals) = gcol.as_i64_slice() {
            if !g_has_nulls {
                for &v in &vals[..rows] {
                    gids.push(self.find_or_insert(v) as u32);
                }
            } else {
                for (r, &v) in vals[..rows].iter().enumerate() {
                    let gi = if gcol.is_null(r) {
                        self.find_or_insert_null()
                    } else {
                        self.find_or_insert(v)
                    };
                    gids.push(gi as u32);
                }
            }
        } else if let Some(vals) = gcol.as_i32_slice() {
            if !g_has_nulls {
                for &v in &vals[..rows] {
                    gids.push(self.find_or_insert(v as i64) as u32);
                }
            } else {
                for (r, &v) in vals[..rows].iter().enumerate() {
                    let gi = if gcol.is_null(r) {
                        self.find_or_insert_null()
                    } else {
                        self.find_or_insert(v as i64)
                    };
                    gids.push(gi as u32);
                }
            }
        } else {
            self.group_id_scratch = gids;
            return false;
        }

        let mut ok = true;
        for (ai, op) in self.spec.ops.iter().enumerate() {
            match op {
                FlatAggOp::CountStar => {
                    for &gi in &gids {
                        self.states[gi as usize * n_aggs + ai].count += 1;
                    }
                }
                FlatAggOp::CountCol { col } => {
                    if let Some(c) = chunk.cols.get(*col as usize) {
                        if !c.has_nulls() {
                            for &gi in &gids {
                                self.states[gi as usize * n_aggs + ai].count += 1;
                            }
                        } else {
                            for (r, &gi) in gids.iter().enumerate() {
                                self.states[gi as usize * n_aggs + ai].count +=
                                    (!c.is_null(r)) as u64;
                            }
                        }
                    }
                }
                FlatAggOp::SumLinearI64 { terms } => {
                    if terms.len() == 1 {
                        let (ci, sign) = terms[0];
                        let c = &chunk.cols[ci as usize];
                        let has_nulls = c.has_nulls();
                        if let Some(vs) = c.as_i64_slice() {
                            if !has_nulls && sign >= 0 {
                                for (&gi, &v) in gids.iter().zip(&vs[..rows]) {
                                    let st = &mut self.states[gi as usize * n_aggs + ai];
                                    st.count += 1;
                                    st.sum_i128 += v as i128;
                                }
                            } else {
                                for (r, (&gi, &v)) in gids.iter().zip(&vs[..rows]).enumerate() {
                                    if !has_nulls || !c.is_null(r) {
                                        let st = &mut self.states[gi as usize * n_aggs + ai];
                                        st.count += 1;
                                        let d = v as i128;
                                        st.sum_i128 += if sign >= 0 { d } else { -d };
                                    }
                                }
                            }
                        } else if let Some(vs) = c.as_i32_slice() {
                            for (r, (&gi, &v)) in gids.iter().zip(&vs[..rows]).enumerate() {
                                if !has_nulls || !c.is_null(r) {
                                    let st = &mut self.states[gi as usize * n_aggs + ai];
                                    st.count += 1;
                                    let d = v as i128;
                                    st.sum_i128 += if sign >= 0 { d } else { -d };
                                }
                            }
                        } else {
                            ok = false;
                            break;
                        }
                    } else {
                        for (r, &gi) in gids.iter().enumerate() {
                            let mut acc = 0i128;
                            let mut any_null = false;
                            for &(ci, sign) in terms {
                                let c = &chunk.cols[ci as usize];
                                if c.is_null(r) {
                                    any_null = true;
                                    break;
                                }
                                let v = if let Some(vs) = c.as_i64_slice() {
                                    vs[r] as i128
                                } else if let Some(vs) = c.as_i32_slice() {
                                    vs[r] as i128
                                } else {
                                    ok = false;
                                    break;
                                };
                                acc += if sign >= 0 { v } else { -v };
                            }
                            if !ok {
                                break;
                            }
                            if !any_null {
                                let st = &mut self.states[gi as usize * n_aggs + ai];
                                st.count += 1;
                                st.sum_i128 += acc;
                            }
                        }
                        if !ok {
                            break;
                        }
                    }
                }
                FlatAggOp::MinCol { col } => {
                    let c = &chunk.cols[*col as usize];
                    let has_nulls = c.has_nulls();
                    if let Some(vs) = c.as_i64_slice() {
                        if !has_nulls {
                            for (&gi, &v) in gids.iter().zip(&vs[..rows]) {
                                let st = &mut self.states[gi as usize * n_aggs + ai];
                                st.count += 1;
                                st.min_i64 = st.min_i64.min(v);
                            }
                        } else {
                            for (r, (&gi, &v)) in gids.iter().zip(&vs[..rows]).enumerate() {
                                if !c.is_null(r) {
                                    let st = &mut self.states[gi as usize * n_aggs + ai];
                                    st.count += 1;
                                    st.min_i64 = st.min_i64.min(v);
                                }
                            }
                        }
                    } else if let Some(vs) = c.as_i32_slice() {
                        for (r, (&gi, &v)) in gids.iter().zip(&vs[..rows]).enumerate() {
                            if !has_nulls || !c.is_null(r) {
                                let st = &mut self.states[gi as usize * n_aggs + ai];
                                st.count += 1;
                                st.min_i64 = st.min_i64.min(v as i64);
                            }
                        }
                    } else {
                        ok = false;
                        break;
                    }
                }
                FlatAggOp::MaxCol { col } => {
                    let c = &chunk.cols[*col as usize];
                    let has_nulls = c.has_nulls();
                    if let Some(vs) = c.as_i64_slice() {
                        if !has_nulls {
                            for (&gi, &v) in gids.iter().zip(&vs[..rows]) {
                                let st = &mut self.states[gi as usize * n_aggs + ai];
                                st.count += 1;
                                st.max_i64 = st.max_i64.max(v);
                            }
                        } else {
                            for (r, (&gi, &v)) in gids.iter().zip(&vs[..rows]).enumerate() {
                                if !c.is_null(r) {
                                    let st = &mut self.states[gi as usize * n_aggs + ai];
                                    st.count += 1;
                                    st.max_i64 = st.max_i64.max(v);
                                }
                            }
                        }
                    } else if let Some(vs) = c.as_i32_slice() {
                        for (r, (&gi, &v)) in gids.iter().zip(&vs[..rows]).enumerate() {
                            if !has_nulls || !c.is_null(r) {
                                let st = &mut self.states[gi as usize * n_aggs + ai];
                                st.count += 1;
                                st.max_i64 = st.max_i64.max(v as i64);
                            }
                        }
                    } else {
                        ok = false;
                        break;
                    }
                }
                FlatAggOp::AvgCol { col } => {
                    let c = &chunk.cols[*col as usize];
                    let has_nulls = c.has_nulls();
                    if let Some(vs) = c.as_i64_slice() {
                        if !has_nulls {
                            for (&gi, &v) in gids.iter().zip(&vs[..rows]) {
                                let st = &mut self.states[gi as usize * n_aggs + ai];
                                st.count += 1;
                                st.sum_i128 += v as i128;
                            }
                        } else {
                            for (r, (&gi, &v)) in gids.iter().zip(&vs[..rows]).enumerate() {
                                if !c.is_null(r) {
                                    let st = &mut self.states[gi as usize * n_aggs + ai];
                                    st.count += 1;
                                    st.sum_i128 += v as i128;
                                }
                            }
                        }
                    } else if let Some(vs) = c.as_i32_slice() {
                        for (r, (&gi, &v)) in gids.iter().zip(&vs[..rows]).enumerate() {
                            if !has_nulls || !c.is_null(r) {
                                let st = &mut self.states[gi as usize * n_aggs + ai];
                                st.count += 1;
                                st.sum_i128 += v as i128;
                            }
                        }
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
        }
        self.group_id_scratch = gids;
        ok
    }

    pub fn push_single_row_cols(
        &mut self,
        table: &FlatTableBuffer,
        row_idx: usize,
        right_offset: usize,
        right_cols: usize,
    ) -> bool {
        let gidx = self.spec.group_col as usize;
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
        let n_aggs = self.spec.ops.len();
        let base = gi * n_aggs;
        for (ai, op) in self.spec.ops.iter().enumerate() {
            let st = &mut self.states[base + ai];
            match op {
                FlatAggOp::CountStar => st.count += 1,
                FlatAggOp::CountCol { col } => {
                    let ci = *col as usize;
                    if ci >= right_offset
                        && ci < right_offset + right_cols
                        && !table.cols[ci - right_offset].is_null(row_idx)
                    {
                        st.count += 1;
                    }
                }
                FlatAggOp::SumLinearI64 { terms } => {
                    let mut acc = 0i128;
                    let mut any_null = false;
                    for &(ci_u16, sign) in terms {
                        let ci = ci_u16 as usize;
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
                FlatAggOp::MinCol { col } => {
                    let ci = *col as usize;
                    if ci >= right_offset && ci < right_offset + right_cols {
                        let c = &table.cols[ci - right_offset];
                        if !c.is_null(row_idx) {
                            let v = if let Some(vs) = c.as_i64_slice() {
                                vs[row_idx]
                            } else if let Some(vs) = c.as_i32_slice() {
                                vs[row_idx] as i64
                            } else {
                                return false;
                            };
                            st.count += 1;
                            st.min_i64 = st.min_i64.min(v);
                        }
                    }
                }
                FlatAggOp::MaxCol { col } => {
                    let ci = *col as usize;
                    if ci >= right_offset && ci < right_offset + right_cols {
                        let c = &table.cols[ci - right_offset];
                        if !c.is_null(row_idx) {
                            let v = if let Some(vs) = c.as_i64_slice() {
                                vs[row_idx]
                            } else if let Some(vs) = c.as_i32_slice() {
                                vs[row_idx] as i64
                            } else {
                                return false;
                            };
                            st.count += 1;
                            st.max_i64 = st.max_i64.max(v);
                        }
                    }
                }
                FlatAggOp::AvgCol { col } => {
                    let ci = *col as usize;
                    if ci >= right_offset && ci < right_offset + right_cols {
                        let c = &table.cols[ci - right_offset];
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
        let n_aggs = self.spec.ops.len();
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
        let n_aggs = self.spec.ops.len();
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
            for (ai, op) in self.spec.ops.iter().enumerate() {
                let st = &self.states[base + ai];
                let val = match op {
                    FlatAggOp::CountStar | FlatAggOp::CountCol { .. } => {
                        Value::Int64(st.count as i64)
                    }
                    FlatAggOp::SumLinearI64 { .. } => {
                        if st.count == 0 {
                            Value::Null
                        } else {
                            Value::Int64(st.sum_i128 as i64)
                        }
                    }
                    FlatAggOp::MinCol { .. } => {
                        if st.count > 0 {
                            if self.spec.col_types[ai] == ColType::Int32 {
                                Value::Int32(st.min_i64 as i32)
                            } else {
                                Value::Int64(st.min_i64)
                            }
                        } else {
                            Value::Null
                        }
                    }
                    FlatAggOp::MaxCol { .. } => {
                        if st.count > 0 {
                            if self.spec.col_types[ai] == ColType::Int32 {
                                Value::Int32(st.max_i64 as i32)
                            } else {
                                Value::Int64(st.max_i64)
                            }
                        } else {
                            Value::Null
                        }
                    }
                    FlatAggOp::AvgCol { .. } => {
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
