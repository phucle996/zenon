use std::cmp::Ordering as CmpOrdering;
use std::sync::atomic::Ordering;

use zenon_core::{ColType, Result, Value, ZenonError, decode_tuple};
use zenon_planner::{AggFuncAst, PhysicalPlan, SortKey};
use zenon_storage::{ColdPaxPage, PAX_PAGE_ROWS, PaxColumn};
use zenon_worker::{
    EvaluatedZonePred, ExecResult, PARALLEL_SCAN_MIN_PAGES, PARALLEL_SCAN_MIN_ROWS,
    batch_worker_count, eval_expr, parallel_map_pages,
};

use super::agg_acc::{
    FastAggAcc, FastAggSpec, PartialAggState, SimpleIntPred, coerce_i64_value,
    eval_bucket_prune_snapshot, eval_pax_int_pred, eval_projection_vec, eval_row_int_pred,
    parse_simple_int_preds, resolve_scan_col, run_simd_i64_pred, update_accs_from_pax,
    update_accs_from_row,
};
use super::scan::pax_col_has_nulls;
use crate::state::snapshot::{ReadSnapshot, TabletSnapshot};
use crate::{DENSE_GROUP_LIMIT, WorkerReadMetrics};

#[derive(Clone, Copy)]
struct ColdPageRef<'a> {
    tablet: &'a TabletSnapshot,
    page_idx: usize,
    page: &'a ColdPaxPage,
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
    let mut sel_buf = [0u16; PAX_PAGE_ROWS];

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
        let page_rows = page.row_count.min(PAX_PAGE_ROWS);
        let dead_in_page = tablet.page_dead_count(page_idx, page_rows);
        if dead_in_page >= page_rows {
            continue;
        }
        let base = page_idx * PAX_PAGE_ROWS;
        state.batches_yielded += 1;

        let matched_len = if let Some(p_idx) = primary_simd_pred_idx {
            let Some(&pred) = preds.get(p_idx) else {
                continue;
            };
            let Some(PaxColumn::I64 { values, nulls }) = page.columns.get(pred.tbl_col) else {
                state.unsupported = true;
                return state;
            };
            let mut n = run_simd_i64_pred(values, pred, &mut sel_buf).min(PAX_PAGE_ROWS);
            let col_has_null = nulls.iter().any(|&w| w != 0);
            if col_has_null || dead_in_page > 0 || preds.len() > 1 {
                let mut w = 0usize;
                for i in 0..n {
                    let r_u16 = sel_buf[i];
                    let r = r_u16 as usize;
                    if dead_in_page > 0 && tablet.is_cold_deleted(base + r) {
                        continue;
                    }
                    if col_has_null
                        && page
                            .columns
                            .get(pred.tbl_col)
                            .is_some_and(|c| c.is_null(r))
                    {
                        continue;
                    }
                    let mut ok = true;
                    for (j, opred) in preds.iter().enumerate() {
                        if j == p_idx {
                            continue;
                        }
                        if !page
                            .columns
                            .get(opred.tbl_col)
                            .is_some_and(|c| eval_pax_int_pred(c, r, *opred))
                        {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        sel_buf[w] = r_u16;
                        w += 1;
                    }
                }
                n = w;
            }
            n
        } else {
            let mut w = 0usize;
            for r in 0..page_rows {
                if dead_in_page > 0 && tablet.is_cold_deleted(base + r) {
                    continue;
                }
                let mut ok = true;
                for pred in preds {
                    if !page
                        .columns
                        .get(pred.tbl_col)
                        .is_some_and(|c| eval_pax_int_pred(c, r, *pred))
                    {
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

        let matched_len = matched_len.min(PAX_PAGE_ROWS);
        if matched_len == 0 {
            continue;
        }

        if let Some((g_col_idx, _)) = group_col {
            let Some(g_col) = page.columns.get(g_col_idx) else {
                state.unsupported = true;
                return state;
            };
            let g_has_null = pax_col_has_nulls(g_col);
            for &r_u16 in &sel_buf[..matched_len] {
                let r = r_u16 as usize;
                let g_key = if g_has_null && g_col.is_null(r) {
                    None
                } else {
                    match g_col {
                        PaxColumn::I32 { values, .. } => values.get(r).map(|&v| v as i64),
                        PaxColumn::I64 { values, .. } => values.get(r).copied(),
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
                    other => state.overflow_slice_mut(other, fast_aggs),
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
                        other => state.overflow_slice_mut(other, &fast_aggs),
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
        for (g_key, base) in state.overflow_index {
            let start = base as usize;
            let accs = state
                .overflow_arena
                .get(start..start + state.num_aggs)
                .unwrap_or(&[]);
            let mut combined = Vec::with_capacity(1 + accs.len());
            combined.push(match g_key {
                Some(v) => coerce_i64_value(v, g_ct),
                None => Value::Null,
            });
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
