use std::cmp::Ordering;

use ahash::RandomState;
use hashbrown::{HashMap, HashSet};
use zenon_core::{ColType, Result, TableId, Value, encode_key_into};
use zenon_planner::{AggFuncAst, AggSpec, BoundExpr, PhysicalPlan, PreAggSpec, SortKey};

use crate::batch::ColumnVector;
use crate::simd::{simd_min_max_i64, simd_sum_f64, simd_sum_i64};

use super::scan::BatchCursor;
use super::{
    ExecCtx, QueryBackend, coerce_i64_to_type, eval_expr, eval_pred, eval_projection,
    exec_read_plan,
};

pub(super) fn exec_preagg_shortcut<B: QueryBackend>(
    backend: &B,
    table_id: TableId,
    aggs: &[PreAggSpec],
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    let mut shortcut_row = Vec::with_capacity(aggs.len());
    let mut all_available = true;
    for spec in aggs {
        let Some(pa) = backend.pre_aggregates(table_id, spec.col_idx) else {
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
    exec_preagg_fallback_scan(backend, table_id, aggs, params, ctx)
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

pub(super) struct HashAggArgs<'a> {
    pub(super) input: &'a PhysicalPlan,
    pub(super) group_exprs: &'a [BoundExpr],
    pub(super) aggs: &'a [AggSpec],
    pub(super) having: Option<&'a BoundExpr>,
    pub(super) post_proj: &'a [BoundExpr],
}

pub(super) fn exec_hash_aggregate<B: QueryBackend>(
    backend: &B,
    args: HashAggArgs<'_>,
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    let HashAggArgs {
        input,
        group_exprs,
        aggs,
        having,
        post_proj,
    } = args;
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
    let mut gvals = Vec::with_capacity(group_exprs.len());

    for row in &rows {
        gvals.clear();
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
            group_keys_vec.push(gvals.clone());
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

pub(super) fn exec_distinct<B: QueryBackend>(
    backend: &B,
    input: &PhysicalPlan,
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    let rows = exec_read_plan(backend, input, params, ctx)?;
    let mut seen: HashSet<Vec<u8>, RandomState> =
        HashSet::with_capacity_and_hasher(rows.len(), RandomState::default());
    let mut out = Vec::with_capacity(rows.len());
    let mut key_buf = Vec::new();
    for row in rows {
        key_buf.clear();
        encode_key_into(&row, &mut key_buf);
        if !seen.contains(&key_buf) {
            seen.insert(key_buf.clone());
            out.push(row);
        }
    }
    Ok(out)
}

pub(super) fn exec_sort<B: QueryBackend>(
    backend: &B,
    input: &PhysicalPlan,
    keys: &[SortKey],
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Vec<Vec<Value>>> {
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

pub(super) fn exec_limit<B: QueryBackend>(
    backend: &B,
    input: &PhysicalPlan,
    limit: Option<usize>,
    offset: usize,
    params: &[Value],
    ctx: &mut ExecCtx,
) -> Result<Vec<Vec<Value>>> {
    let mut rows = if let (
        Some(n),
        PhysicalPlan::ParallelTableScan {
            table_id,
            bucket_prune,
            zone_predicates,
            filter,
            projection,
            needed_cols,
            ..
        },
    ) = (limit, input)
    {
        super::scan::exec_parallel_table_scan(
            backend,
            super::scan::TableScanArgs {
                table_id: *table_id,
                bucket_prune: bucket_prune.as_deref(),
                zone_predicates,
                filter: filter.as_ref(),
                projection,
                needed_cols: needed_cols.as_deref(),
                max_rows: Some(offset.saturating_add(n)),
            },
            params,
            ctx,
        )?
    } else {
        exec_read_plan(backend, input, params, ctx)?
    };
    if offset == 0 {
        if let Some(n) = limit {
            rows.truncate(n);
        }
        return Ok(rows);
    }
    let iter = rows.into_iter().skip(offset);
    let out = match limit {
        Some(n) => iter.take(n).collect(),
        None => iter.collect(),
    };
    Ok(out)
}
