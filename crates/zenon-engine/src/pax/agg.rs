use std::cmp::Ordering as CmpOrdering;
use std::sync::atomic::Ordering;

use hashbrown::HashMap;
use zenon_core::{
    BucketId, ColType, Result, TableSchema, Value, ZenonError, decode_tuple, encode_key_into,
    hash_partition_bucket,
};
use zenon_planner::{AggFuncAst, BinOpAst, BoundExpr, PhysicalPlan, SortKey};
use zenon_storage::{ColdPaxPage, PAX_PAGE_ROWS, PaxColumn};
use zenon_worker::{
    EvaluatedZonePred, ExecResult, PARALLEL_SCAN_MIN_PAGES, PARALLEL_SCAN_MIN_ROWS,
    batch_worker_count, eval_expr, parallel_map_pages, simd_filter_between_i64, simd_filter_eq_i64,
    simd_filter_ge_i64, simd_filter_gt_i64, simd_filter_lt_i64,
};

use super::scan::pax_col_has_nulls;
use crate::state::read_snapshot::{ReadSnapshot, TabletSnapshot};
use crate::{DENSE_GROUP_LIMIT, WorkerReadMetrics};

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

#[derive(Clone, Copy)]
enum FastAggAcc {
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

    fn finalize(self) -> Value {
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

#[derive(Clone, Copy)]
struct ColdPageRef<'a> {
    tablet: &'a TabletSnapshot,
    page_idx: usize,
    page: &'a ColdPaxPage,
}

struct PartialAggState {
    dense_used: [bool; DENSE_GROUP_LIMIT],
    dense_acc: Vec<FastAggAcc>,
    num_aggs: usize,
    overflow_acc: HashMap<Option<i64>, Vec<FastAggAcc>>,
    ungrouped_acc: Vec<FastAggAcc>,
    pruned_pages: u64,
    batches_yielded: u64,
    unsupported: bool,
}

impl PartialAggState {
    fn new(fast_aggs: &[FastAggSpec], grouped: bool) -> Self {
        let num_aggs = fast_aggs.len();
        let mut dense_acc = Vec::new();
        if grouped && num_aggs > 0 {
            dense_acc.reserve_exact(DENSE_GROUP_LIMIT * num_aggs);
            for _ in 0..DENSE_GROUP_LIMIT {
                for &s in fast_aggs {
                    dense_acc.push(FastAggAcc::new(s));
                }
            }
        }
        Self {
            dense_used: [false; DENSE_GROUP_LIMIT],
            dense_acc,
            num_aggs,
            overflow_acc: HashMap::new(),
            ungrouped_acc: fast_aggs.iter().map(|&s| FastAggAcc::new(s)).collect(),
            pruned_pages: 0,
            batches_yielded: 0,
            unsupported: false,
        }
    }

    #[inline(always)]
    fn dense_slice(&self, idx: usize) -> &[FastAggAcc] {
        let base = idx * self.num_aggs;
        self.dense_acc
            .get(base..base + self.num_aggs)
            .unwrap_or(&[])
    }

    #[inline(always)]
    fn dense_slice_mut(&mut self, idx: usize) -> &mut [FastAggAcc] {
        let base = idx * self.num_aggs;
        self.dense_acc
            .get_mut(base..base + self.num_aggs)
            .unwrap_or(&mut [])
    }

    fn merge_from(&mut self, other: &Self, fast_aggs: &[FastAggSpec], grouped: bool) {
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
            for (g_key, other_accs) in &other.overflow_acc {
                let entry = self
                    .overflow_acc
                    .entry(*g_key)
                    .or_insert_with(|| fast_aggs.iter().map(|&s| FastAggAcc::new(s)).collect());
                for (dst, src) in entry.iter_mut().zip(other_accs.iter()) {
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

fn scan_cold_page_slice(
    slice: &[ColdPageRef<'_>],
    eval_zps: &[EvaluatedZonePred],
    preds: &[SimpleIntPred],
    primary_simd_pred_idx: Option<usize>,
    group_col: Option<(usize, ColType)>,
    fast_aggs: &[FastAggSpec],
) -> PartialAggState {
    let mut state = PartialAggState::new(fast_aggs, group_col.is_some());
    let mut sel_buf = vec![0u16; PAX_PAGE_ROWS];

    for item in slice {
        let tablet = item.tablet;
        let page_idx = item.page_idx;
        let page = item.page;
        if eval_zps.iter().any(|zp| {
            let ci = zp.col_idx as usize;
            page.zone_maps.get(ci).is_some_and(|zm| !zp.may_match(zm))
                || page
                    .bloom_filters
                    .get(ci)
                    .is_some_and(|bf| !zp.may_match_bloom(bf))
        }) {
            state.pruned_pages += 1;
            continue;
        }
        let dead_in_page = tablet.page_dead_count(page_idx, page.row_count);
        if dead_in_page >= page.row_count {
            continue;
        }
        let base = page_idx * PAX_PAGE_ROWS;
        state.batches_yielded += 1;

        let matched_len = if let Some(p_idx) = primary_simd_pred_idx {
            let pred = preds[p_idx];
            let Some(PaxColumn::I64 { values, nulls }) = page.columns.get(pred.tbl_col) else {
                state.unsupported = true;
                return state;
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
                for pred in preds {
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
                        _ => {
                            state.unsupported = true;
                            return state;
                        }
                    }
                };
                let accs: &mut [FastAggAcc] = match g_key {
                    Some(k) if (0..DENSE_GROUP_LIMIT as i64).contains(&k) => {
                        let idx = k as usize;
                        state.dense_used[idx] = true;
                        state.dense_slice_mut(idx)
                    }
                    other => state
                        .overflow_acc
                        .entry(other)
                        .or_insert_with(|| fast_aggs.iter().map(|&s| FastAggAcc::new(s)).collect()),
                };
                update_accs_from_pax(accs, fast_aggs, &page.columns, r);
            }
        } else {
            for &r_u16 in &sel_buf[..matched_len] {
                update_accs_from_pax(
                    &mut state.ungrouped_acc,
                    fast_aggs,
                    &page.columns,
                    r_u16 as usize,
                );
            }
        }
    }

    state
}

fn sort_agg_rows(rows: &mut Vec<Vec<Value>>, keys: &[SortKey], params: &[Value]) -> Result<()> {
    let mut keyed: Vec<(Vec<Value>, Vec<Value>)> = Vec::with_capacity(rows.len());
    for row in rows.drain(..) {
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
                (true, true) => CmpOrdering::Equal,
                (true, false) => {
                    if sk.nulls_first.unwrap_or(sk.desc) {
                        CmpOrdering::Less
                    } else {
                        CmpOrdering::Greater
                    }
                }
                (false, true) => {
                    if sk.nulls_first.unwrap_or(sk.desc) {
                        CmpOrdering::Greater
                    } else {
                        CmpOrdering::Less
                    }
                }
                (false, false) => {
                    let c = va.cmp_sql(vb);
                    if sk.desc { c.reverse() } else { c }
                }
            };
            if ord != CmpOrdering::Equal {
                return ord;
            }
        }
        CmpOrdering::Equal
    });
    rows.extend(keyed.into_iter().map(|(_, r)| r));
    Ok(())
}

pub(crate) fn try_exec_pax_hash_aggregate(
    snap: &ReadSnapshot,
    plan: &PhysicalPlan,
    params: &[Value],
    metrics: &WorkerReadMetrics,
) -> Option<Result<ExecResult>> {
    let (limit_opt, offset, after_limit) = match plan {
        PhysicalPlan::Limit {
            input,
            limit,
            offset,
        } => (*limit, *offset, input.as_ref()),
        other => (None, 0, other),
    };
    let (sort_keys, agg_plan) = match after_limit {
        PhysicalPlan::Sort { input, keys } => (Some(keys.as_slice()), input.as_ref()),
        other => (None, other),
    };
    let PhysicalPlan::HashAggregate {
        input,
        group_exprs,
        aggs,
        having,
        post_proj,
        output_cols,
    } = agg_plan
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
    let primary_simd_pred_idx = preds.iter().position(|p| {
        matches!(
            schema.cols[p.tbl_col].col_type,
            ColType::Int64 | ColType::Timestamp
        )
    });

    let mut cold_pages: Vec<ColdPageRef<'_>> = Vec::new();
    let mut total_cold_rows = 0usize;
    for tablet in &target_tablets {
        if let Some(cold) = tablet.cold.as_ref() {
            for (page_idx, page) in cold.pages.iter().enumerate() {
                if page.row_count == 0 {
                    continue;
                }
                total_cold_rows += page.row_count;
                cold_pages.push(ColdPageRef {
                    tablet,
                    page_idx,
                    page,
                });
            }
        }
    }

    let num_workers = batch_worker_count();
    let grouped = group_col.is_some();
    let mut state = if cold_pages.len() >= PARALLEL_SCAN_MIN_PAGES
        && total_cold_rows >= PARALLEL_SCAN_MIN_ROWS
        && num_workers > 1
    {
        let partials = parallel_map_pages(&cold_pages, num_workers, |slice| {
            scan_cold_page_slice(
                slice,
                &eval_zps,
                &preds,
                primary_simd_pred_idx,
                group_col,
                &fast_aggs,
            )
        });
        metrics.parallel_batch_scans.fetch_add(1, Ordering::Relaxed);
        let mut iter = partials.into_iter();
        let mut merged = iter
            .next()
            .unwrap_or_else(|| PartialAggState::new(&fast_aggs, grouped));
        for partial in iter {
            merged.merge_from(&partial, &fast_aggs, grouped);
        }
        merged
    } else if !cold_pages.is_empty() {
        scan_cold_page_slice(
            &cold_pages,
            &eval_zps,
            &preds,
            primary_simd_pred_idx,
            group_col,
            &fast_aggs,
        )
    } else {
        PartialAggState::new(&fast_aggs, grouped)
    };

    if state.unsupported {
        return None;
    }

    for tablet in &target_tablets {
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
                    let accs: &mut [FastAggAcc] = match g_key {
                        Some(k) if (0..DENSE_GROUP_LIMIT as i64).contains(&k) => {
                            let idx = k as usize;
                            state.dense_used[idx] = true;
                            state.dense_slice_mut(idx)
                        }
                        other => state.overflow_acc.entry(other).or_insert_with(|| {
                            fast_aggs.iter().map(|&s| FastAggAcc::new(s)).collect()
                        }),
                    };
                    update_accs_from_row(accs, &fast_aggs, &row);
                } else {
                    update_accs_from_row(&mut state.ungrouped_acc, &fast_aggs, &row);
                }
            });
            if let Some(e) = err_slot {
                return Some(Err(e));
            }
        }
    }

    let pruned_pages = state.pruned_pages;
    let batches_yielded = state.batches_yielded;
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
        for (idx, used) in state.dense_used.iter().enumerate() {
            if !*used {
                continue;
            }
            let accs = state.dense_slice(idx);
            let mut combined = Vec::with_capacity(1 + accs.len());
            combined.push(coerce_i64_value(idx as i64, g_ct));
            combined.extend(accs.iter().copied().map(FastAggAcc::finalize));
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
        for (g_key, accs) in state.overflow_acc {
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
        let combined: Vec<Value> = state
            .ungrouped_acc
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

    if let Some(keys) = sort_keys
        && let Err(e) = sort_agg_rows(&mut out_rows, keys, params)
    {
        return Some(Err(e));
    }
    if offset > 0 || limit_opt.is_some() {
        let iter = out_rows.into_iter().skip(offset);
        out_rows = match limit_opt {
            Some(n) => iter.take(n).collect(),
            None => iter.collect(),
        };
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
            acc.add_count();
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
            _ => acc.add_count(),
        }
    }
}

#[inline(always)]
fn update_accs_from_row(accs: &mut [FastAggAcc], specs: &[FastAggSpec], row: &[Value]) {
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

fn eval_bucket_prune_snapshot(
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

fn eval_projection_vec(exprs: &[BoundExpr], row: &[Value], params: &[Value]) -> Result<Vec<Value>> {
    let mut out = Vec::with_capacity(exprs.len());
    for e in exprs {
        out.push(eval_expr(e, row, params)?);
    }
    Ok(out)
}
