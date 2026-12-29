use std::cmp::Ordering;

use ahash::RandomState;
use hashbrown::{HashMap, HashSet};
use zenon_core::{ColType, Result, TableId, Value, encode_key_into};
use zenon_planner::{AggFuncAst, AggSpec, BoundExpr, PhysicalPlan, PreAggSpec, SortKey};

use crate::batch::ColumnVector;
use crate::simd::{simd_min_max_i64, simd_sum_f64, simd_sum_i64};

use super::scan::{BatchCursor, IndexVisitSpec, visit_index_scan_rows};
use super::{
    ExecCtx, QueryBackend, coerce_i64_to_type, eval_expr, eval_pred, eval_pred_with_ctes,
    eval_projection, exec_read_plan,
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
            AggFuncAst::Sum => match self.col_type {
                ColType::Float64 => {
                    self.sum_f64 += val.as_f64().unwrap_or(0.0);
                }
                ColType::Decimal64(s) | ColType::Decimal128(s) => {
                    let addend = match val {
                        Value::Decimal64 { val: v, scale } => {
                            zenon_core::rescale_i128(*v as i128, *scale, s)?
                        }
                        Value::Decimal128 { raw, scale } => {
                            zenon_core::rescale_i128(zenon_core::dec128_to_i128(*raw), *scale, s)?
                        }
                        _ => zenon_core::rescale_i128(val.as_i64().unwrap_or(0) as i128, 0, s)?,
                    };
                    self.sum_i128 = self.sum_i128.checked_add(addend).ok_or_else(|| {
                        zenon_core::ZenonError::NumericOverflow("SUM decimal overflow".into())
                    })?;
                }
                _ => {
                    self.sum_i128 = self
                        .sum_i128
                        .checked_add(val.as_i64().unwrap_or(0) as i128)
                        .ok_or_else(|| {
                            zenon_core::ZenonError::NumericOverflow("SUM integer overflow".into())
                        })?;
                }
            },
            AggFuncAst::Avg => {
                self.sum_f64 += match val {
                    Value::Decimal64 { val: v, scale } => {
                        (*v as f64) / (zenon_core::POW10_I64[*scale as usize] as f64)
                    }
                    Value::Decimal128 { raw, scale } => {
                        (zenon_core::dec128_to_i128(*raw) as f64)
                            / (zenon_core::POW10_U128[*scale as usize] as f64)
                    }
                    _ => val.as_f64().unwrap_or(0.0),
                };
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
                } else {
                    match self.col_type {
                        ColType::Float64 => Value::Float64(self.sum_f64),
                        ColType::Decimal64(s) | ColType::Decimal128(s) => {
                            Value::decimal128(self.sum_i128, s)
                        }
                        _ => Value::Int64(self.sum_i128 as i64),
                    }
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

enum GroupTable {
    NoGroup {
        states: Vec<AggState>,
    },
    SingleInt {
        key_ty: ColType,
        map: HashMap<Option<i64>, usize, RandomState>,
        keys: Vec<Option<i64>>,
        states: Vec<Vec<AggState>>,
    },
    Generic {
        map: HashMap<Vec<u8>, usize, RandomState>,
        keys: Vec<Vec<Value>>,
        states: Vec<Vec<AggState>>,
        key_buf: Vec<u8>,
        gvals: Vec<Value>,
    },
}

impl GroupTable {
    fn new(group_exprs: &[BoundExpr], aggs: &[AggSpec]) -> Self {
        if group_exprs.is_empty() {
            let states = aggs
                .iter()
                .map(|a| AggState::new(a.func, a.distinct, a.col_type))
                .collect();
            return Self::NoGroup { states };
        }
        if group_exprs.len() == 1 {
            let ty = group_exprs[0].inferred_type();
            if matches!(ty, ColType::Int64 | ColType::Int32 | ColType::Timestamp) {
                return Self::SingleInt {
                    key_ty: ty,
                    map: HashMap::with_hasher(RandomState::default()),
                    keys: Vec::new(),
                    states: Vec::new(),
                };
            }
        }
        Self::Generic {
            map: HashMap::with_hasher(RandomState::default()),
            keys: Vec::new(),
            states: Vec::new(),
            key_buf: Vec::with_capacity(32),
            gvals: Vec::with_capacity(group_exprs.len()),
        }
    }

    #[inline]
    fn group_count(&self) -> usize {
        match self {
            Self::NoGroup { .. } => 1,
            Self::SingleInt { keys, .. } => keys.len(),
            Self::Generic { keys, .. } => keys.len(),
        }
    }

    #[inline]
    fn push_row(
        &mut self,
        row: &[Value],
        group_exprs: &[BoundExpr],
        aggs: &[AggSpec],
        params: &[Value],
    ) -> Result<()> {
        let states: &mut [AggState] = match self {
            Self::NoGroup { states } => states,
            Self::SingleInt {
                map, keys, states, ..
            } => {
                let gv = eval_expr(&group_exprs[0], row, params)?;
                let key = match gv {
                    Value::Null => None,
                    Value::Int64(n) | Value::Timestamp(n) => Some(n),
                    Value::Int32(n) => Some(n as i64),
                    other => other.as_i64(),
                };
                let gidx = if let Some(&idx) = map.get(&key) {
                    idx
                } else {
                    let idx = keys.len();
                    map.insert(key, idx);
                    keys.push(key);
                    states.push(
                        aggs.iter()
                            .map(|a| AggState::new(a.func, a.distinct, a.col_type))
                            .collect(),
                    );
                    idx
                };
                &mut states[gidx]
            }
            Self::Generic {
                map,
                keys,
                states,
                key_buf,
                gvals,
            } => {
                gvals.clear();
                for g in group_exprs {
                    gvals.push(eval_expr(g, row, params)?);
                }
                key_buf.clear();
                encode_key_into(gvals, key_buf);
                let gidx = if let Some(&idx) = map.get(key_buf.as_slice()) {
                    idx
                } else {
                    let idx = keys.len();
                    map.insert(key_buf.clone(), idx);
                    keys.push(gvals.clone());
                    states.push(
                        aggs.iter()
                            .map(|a| AggState::new(a.func, a.distinct, a.col_type))
                            .collect(),
                    );
                    idx
                };
                &mut states[gidx]
            }
        };
        for (spec, st) in aggs.iter().zip(states.iter_mut()) {
            match &spec.arg {
                None => st.count += 1,
                Some(arg_expr) => {
                    let v = eval_expr(arg_expr, row, params)?;
                    st.update(&v)?;
                }
            }
        }
        Ok(())
    }

    fn finalize(
        self,
        having: Option<&BoundExpr>,
        post_proj: &[BoundExpr],
        params: &[Value],
    ) -> Result<Vec<Vec<Value>>> {
        match self {
            Self::NoGroup { states } => {
                let agg_row: Vec<Value> = states.into_iter().map(AggState::finalize).collect();
                if let Some(h) = having
                    && !eval_pred(h, &agg_row, params)?
                {
                    return Ok(Vec::new());
                }
                Ok(vec![eval_projection(post_proj, &agg_row, params)?])
            }
            Self::SingleInt {
                key_ty,
                keys,
                states,
                ..
            } => {
                let mut out = Vec::with_capacity(keys.len());
                let mut combined = Vec::with_capacity(1 + states.first().map_or(0, Vec::len));
                for (key, st_vec) in keys.into_iter().zip(states) {
                    combined.clear();
                    let k_val = match key {
                        None => Value::Null,
                        Some(n) => coerce_i64_to_type(n, key_ty),
                    };
                    combined.push(k_val);
                    for s in st_vec {
                        combined.push(s.finalize());
                    }
                    if let Some(h) = having
                        && !eval_pred(h, &combined, params)?
                    {
                        continue;
                    }
                    out.push(eval_projection(post_proj, &combined, params)?);
                }
                Ok(out)
            }
            Self::Generic { keys, states, .. } => {
                let mut out = Vec::with_capacity(keys.len());
                for (gvals, st_vec) in keys.into_iter().zip(states) {
                    let mut combined = gvals;
                    combined.extend(st_vec.into_iter().map(AggState::finalize));
                    if let Some(h) = having
                        && !eval_pred(h, &combined, params)?
                    {
                        continue;
                    }
                    out.push(eval_projection(post_proj, &combined, params)?);
                }
                Ok(out)
            }
        }
    }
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

    let mut table = GroupTable::new(group_exprs, aggs);

    if let PhysicalPlan::IndexLookup {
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
        ..
    } = input
    {
        if *limit_hint == Some(0) {
            return table.finalize(having, post_proj, params);
        }
        let schema = backend.table_by_id(*table_id).ok_or_else(|| {
            zenon_core::ZenonError::NotFound(format!("table {:?} not found", table_id))
        })?;
        let identity_proj = projection.len() == schema.cols.len()
            && projection
                .iter()
                .enumerate()
                .all(|(i, e)| matches!(e, BoundExpr::Col { idx, .. } if *idx as usize == i));
        let scan_limit = if residual_filter.is_none()
            && !range.as_ref().is_some_and(|r| !r.in_list.is_empty())
        {
            *limit_hint
        } else {
            None
        };
        let mut scanned = 0usize;
        let mut matched = 0usize;
        let mut proj_buf = Vec::with_capacity(projection.len());
        visit_index_scan_rows(
            backend,
            schema,
            IndexVisitSpec {
                table_id: *table_id,
                index_id: *index_id,
                is_local: *is_local,
                bucket_prune: bucket_prune.as_deref(),
                key_exprs,
                range: range.as_ref(),
                reverse: *reverse,
                limit: scan_limit,
                col_mask: *col_mask,
            },
            params,
            &ctx.ctes,
            &mut |row| {
                scanned += 1;
                if (scanned & 63) == 0 {
                    ctx.limits
                        .check(table.group_count().saturating_mul(256))?;
                }
                if let Some(pred) = residual_filter.as_ref()
                    && !eval_pred_with_ctes(pred, row, params, &ctx.ctes)?
                {
                    return Ok(true);
                }
                if identity_proj {
                    table.push_row(row, group_exprs, aggs, params)?;
                } else {
                    proj_buf.clear();
                    for expr in projection {
                        proj_buf.push(eval_expr(expr, row, params)?);
                    }
                    table.push_row(&proj_buf, group_exprs, aggs, params)?;
                }
                matched += 1;
                Ok(limit_hint.is_none_or(|l| matched < l))
            },
        )?;
        return table.finalize(having, post_proj, params);
    }

    let rows = exec_read_plan(backend, input, params, ctx)?;
    for (row_i, row) in rows.iter().enumerate() {
        if (row_i & 63) == 0 {
            ctx.limits
                .check(table.group_count().saturating_mul(256))?;
        }
        table.push_row(row, group_exprs, aggs, params)?;
    }
    table.finalize(having, post_proj, params)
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
    for (row_i, row) in rows.into_iter().enumerate() {
        if (row_i & 63) == 0 {
            ctx.limits.check(out.len().saturating_mul(192))?;
        }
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
    ctx.limits.check(rows.len().saturating_mul(192))?;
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
