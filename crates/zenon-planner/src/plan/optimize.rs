use std::cmp::Ordering;

use zenon_core::{
    ColType, IndexDef, IndexKind, IndexPredAtom, IndexPredOp, TableId, TableSchema, Value,
    vocab::fast_hash_u64,
};

use crate::sql::ast::{BinOpAst, JoinType, UnaryOpAst};
use super::ir::{
    BoundExpr, BoundRangeBound, IndexRangePlan, JoinBuildSide, JoinSink, OutputCol, PhysicalPlan,
    WriteCteStepKind,
};
use super::CatalogProvider;
use super::bind::{
    col_indices_used, combine_conjuncts, contains_col, extract_col_eq_const,
    extract_zone_predicate, shift_cols, split_conjuncts, unwrap_col_expr,
};
use super::dml::normalize_cmp_op;

pub(super) fn optimize_logical<C: CatalogProvider>(catalog: &C, plan: &mut PhysicalPlan) {
    push_down_filters(plan);
    upgrade_table_scans(catalog, plan);
}

fn upgrade_table_scans<C: CatalogProvider>(catalog: &C, plan: &mut PhysicalPlan) {
    match plan {
        PhysicalPlan::ParallelTableScan {
            table_id,
            filter,
            projection,
            output_cols,
            ..
        } if filter.is_some() && is_identity_proj(projection) => {
            if let Some(schema) = catalog.table_by_id(*table_id) {
                let f = filter.take();
                let proj = std::mem::take(projection);
                let out = std::mem::take(output_cols);
                *plan = super::bind::plan_base_table_access(schema, f, proj, out);
            }
        }
        PhysicalPlan::Filter { input, .. }
        | PhysicalPlan::HashAggregate { input, .. }
        | PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Distinct { input }
        | PhysicalPlan::Sort { input, .. }
        | PhysicalPlan::Limit { input, .. }
        | PhysicalPlan::RowLock { input, .. } => upgrade_table_scans(catalog, input),
        PhysicalPlan::HashJoin { left, right, .. }
        | PhysicalPlan::CoLocatedJoin { left, right, .. } => {
            upgrade_table_scans(catalog, left);
            upgrade_table_scans(catalog, right);
        }
        PhysicalPlan::WithCte { ctes, main, .. } => {
            for cte in ctes {
                upgrade_table_scans(catalog, &mut cte.plan);
            }
            upgrade_table_scans(catalog, main);
        }
        _ => {}
    }
}

fn push_down_filters(plan: &mut PhysicalPlan) {
    match plan {
        PhysicalPlan::Filter { input, predicate } => {
            push_down_filters(input);
            let mut conjuncts = Vec::new();
            let placeholder = BoundExpr::Literal(zenon_core::Value::Bool(true));
            let orig_pred = std::mem::replace(predicate, placeholder);
            split_conjuncts(orig_pred, &mut conjuncts);

            match input.as_mut() {
                PhysicalPlan::HashJoin {
                    left,
                    right,
                    join_type,
                    output_swapped,
                    ..
                }
                | PhysicalPlan::CoLocatedJoin {
                    left,
                    right,
                    join_type,
                    output_swapped,
                    ..
                } if !*output_swapped => {
                    let left_w = left.output_cols().len() as u16;
                    let can_push_left = *join_type != JoinType::Right;
                    let can_push_right = matches!(*join_type, JoinType::Inner | JoinType::Right);

                    let mut left_push = Vec::new();
                    let mut right_push = Vec::new();
                    let mut remaining = Vec::new();
                    let mut cols = Vec::new();

                    for c in conjuncts {
                        cols.clear();
                        col_indices_used(&c, &mut cols);
                        if cols.is_empty() {
                            remaining.push(c);
                        } else if can_push_left && cols.iter().all(|&i| i < left_w) {
                            left_push.push(c);
                        } else if can_push_right && cols.iter().all(|&i| i >= left_w) {
                            right_push.push(shift_cols(&c, left_w));
                        } else {
                            remaining.push(c);
                        }
                    }

                    if let Some(lp) = combine_conjuncts(left_push) {
                        attach_filter_to_child(left, lp);
                    }
                    if let Some(rp) = combine_conjuncts(right_push) {
                        attach_filter_to_child(right, rp);
                    }

                    if let Some(rem) = combine_conjuncts(remaining) {
                        *predicate = rem;
                    } else {
                        let inner = std::mem::replace(
                            input.as_mut(),
                            PhysicalPlan::Values {
                                rows: Vec::new(),
                                output_cols: Vec::new(),
                            },
                        );
                        *plan = inner;
                    }
                }
                _ => {
                    if let Some(rem) = combine_conjuncts(conjuncts) {
                        *predicate = rem;
                    }
                }
            }
        }
        PhysicalPlan::HashAggregate { input, .. }
        | PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Distinct { input }
        | PhysicalPlan::Sort { input, .. }
        | PhysicalPlan::Limit { input, .. }
        | PhysicalPlan::RowLock { input, .. } => push_down_filters(input),
        PhysicalPlan::HashJoin { left, right, .. }
        | PhysicalPlan::CoLocatedJoin { left, right, .. } => {
            push_down_filters(left);
            push_down_filters(right);
        }
        PhysicalPlan::WithCte { ctes, main, .. } => {
            for cte in ctes {
                push_down_filters(&mut cte.plan);
            }
            push_down_filters(main);
        }
        _ => {}
    }
}

pub(super) fn attach_filter_to_child(child: &mut PhysicalPlan, pred: BoundExpr) {
    match child {
        PhysicalPlan::ParallelTableScan {
            zone_predicates,
            filter,
            projection,
            ..
        } if is_identity_proj(projection) => {
            let mut new_conj = Vec::new();
            split_conjuncts(pred, &mut new_conj);
            for c in &new_conj {
                if let Some(zp) = extract_zone_predicate(c) {
                    zone_predicates.push(zp);
                }
            }
            let mut all = Vec::new();
            if let Some(existing) = filter.take() {
                split_conjuncts(existing, &mut all);
            }
            all.extend(new_conj);
            *filter = combine_conjuncts(all);
        }
        PhysicalPlan::CteScan {
            filter, projection, ..
        } if is_identity_proj(projection) => {
            let mut all = Vec::new();
            if let Some(existing) = filter.take() {
                split_conjuncts(existing, &mut all);
            }
            split_conjuncts(pred, &mut all);
            *filter = combine_conjuncts(all);
        }
        _ => {
            let inner = std::mem::replace(
                child,
                PhysicalPlan::Values {
                    rows: Vec::new(),
                    output_cols: Vec::new(),
                },
            );
            *child = PhysicalPlan::Filter {
                input: Box::new(inner),
                predicate: pred,
            };
            push_down_filters(child);
        }
    }
}

#[inline]
pub(crate) fn is_identity_proj(proj: &[BoundExpr]) -> bool {
    proj.iter()
        .enumerate()
        .all(|(i, e)| matches!(e, BoundExpr::Col { idx, .. } if *idx as usize == i))
}

pub(super) fn prune_scan_columns(plan: &mut PhysicalPlan, used: Option<&[u16]>) {
    match plan {
        PhysicalPlan::Project { input, exprs, .. } => {
            let mut needed = Vec::new();
            match used {
                Some(cols) => {
                    for &u in cols {
                        if let Some(e) = exprs.get(u as usize) {
                            col_indices_used(e, &mut needed);
                        }
                    }
                }
                None => {
                    for e in exprs {
                        col_indices_used(e, &mut needed);
                    }
                }
            }
            prune_scan_columns(input, Some(&needed));
        }
        PhysicalPlan::HashAggregate {
            input,
            group_exprs,
            aggs,
            ..
        } => {
            let mut needed = Vec::new();
            for g in group_exprs {
                col_indices_used(g, &mut needed);
            }
            for a in aggs {
                if let Some(arg) = &a.arg {
                    col_indices_used(arg, &mut needed);
                }
            }
            prune_scan_columns(input, Some(&needed));
        }
        PhysicalPlan::Filter { input, predicate } => {
            let mut needed = match used {
                Some(cols) => cols.to_vec(),
                None => (0..input.output_cols().len() as u16).collect(),
            };
            col_indices_used(predicate, &mut needed);
            prune_scan_columns(input, Some(&needed));
        }
        PhysicalPlan::Sort { input, keys } => {
            let mut needed = match used {
                Some(cols) => cols.to_vec(),
                None => (0..input.output_cols().len() as u16).collect(),
            };
            for k in keys {
                col_indices_used(&k.expr, &mut needed);
            }
            prune_scan_columns(input, Some(&needed));
        }
        PhysicalPlan::Limit { input, .. } => prune_scan_columns(input, used),
        PhysicalPlan::RowLock { input, .. } => prune_scan_columns(input, None),
        PhysicalPlan::Distinct { input } => prune_scan_columns(input, None),
        PhysicalPlan::HashJoin {
            left,
            right,
            left_keys,
            right_keys,
            on_filter,
            output_swapped,
            output_cols,
            ..
        }
        | PhysicalPlan::CoLocatedJoin {
            left,
            right,
            left_keys,
            right_keys,
            on_filter,
            output_swapped,
            output_cols,
            ..
        } => {
            let left_w = left.output_cols().len() as u16;
            let right_w = right.output_cols().len() as u16;
            let orig_left_w = if *output_swapped { right_w } else { left_w };
            let mut l_used = Vec::new();
            let mut r_used = Vec::new();
            for k in left_keys {
                col_indices_used(k, &mut l_used);
            }
            for k in right_keys {
                col_indices_used(k, &mut r_used);
            }
            let mut map_out_col = |idx: u16| {
                if !*output_swapped {
                    if idx < left_w {
                        l_used.push(idx);
                    } else {
                        r_used.push(idx - left_w);
                    }
                } else if idx < orig_left_w {
                    r_used.push(idx);
                } else {
                    l_used.push(idx - orig_left_w);
                }
            };
            if let Some(f) = on_filter {
                let mut f_cols = Vec::new();
                col_indices_used(f, &mut f_cols);
                for c in f_cols {
                    map_out_col(c);
                }
            }
            match used {
                Some(cols) => {
                    for &c in cols {
                        map_out_col(c);
                    }
                }
                None => {
                    for c in 0..output_cols.len() as u16 {
                        map_out_col(c);
                    }
                }
            }
            prune_scan_columns(left, Some(&l_used));
            prune_scan_columns(right, Some(&r_used));
        }
        PhysicalPlan::PkPointLookup {
            residual_filter,
            projection,
            col_mask,
            ..
        }
        | PhysicalPlan::PkMultiLookup {
            residual_filter,
            projection,
            col_mask,
            ..
        }
        | PhysicalPlan::IndexLookup {
            residual_filter,
            projection,
            col_mask,
            ..
        } => {
            let mut cols = Vec::new();
            if let Some(f) = residual_filter {
                col_indices_used(f, &mut cols);
            }
            match used {
                Some(u_cols) => {
                    for &u in u_cols {
                        if let Some(e) = projection.get(u as usize) {
                            col_indices_used(e, &mut cols);
                        }
                    }
                }
                None => {
                    for e in projection {
                        col_indices_used(e, &mut cols);
                    }
                }
            }
            let mut mask = 0u64;
            for c in cols {
                if c >= 64 {
                    mask = u64::MAX;
                    break;
                }
                mask |= 1u64 << c;
            }
            *col_mask = mask;
        }
        PhysicalPlan::ParallelTableScan {
            filter,
            projection,
            needed_cols,
            ..
        } => {
            let mut cols = Vec::new();
            if let Some(f) = filter {
                col_indices_used(f, &mut cols);
            }
            match used {
                Some(u_cols) => {
                    for &u in u_cols {
                        if let Some(e) = projection.get(u as usize) {
                            col_indices_used(e, &mut cols);
                        }
                    }
                }
                None => {
                    for e in projection {
                        col_indices_used(e, &mut cols);
                    }
                }
            }
            cols.sort_unstable();
            cols.dedup();
            if cols.is_empty() {
                cols.push(0);
            }
            *needed_cols = Some(cols);
        }
        PhysicalPlan::WithCte { ctes, main, .. } => {
            for cte in ctes {
                prune_scan_columns(&mut cte.plan, None);
            }
            prune_scan_columns(main, used);
        }
        _ => {}
    }
}

pub(super) fn orient_joins_by_cost<C: CatalogProvider>(
    catalog: &C,
    plan: &mut PhysicalPlan,
) -> Option<u64> {
    match plan {
        PhysicalPlan::ParallelTableScan {
            table_id,
            zone_predicates,
            filter,
            ..
        } => catalog.estimated_rows(*table_id).map(|base| {
            if !zone_predicates.is_empty() {
                (base / 4).max(1)
            } else if filter.is_some() {
                (base / 2).max(1)
            } else {
                base
            }
        }),
        PhysicalPlan::PkPointLookup { .. } => Some(1),
        PhysicalPlan::PkMultiLookup { in_exprs, .. } => Some(in_exprs.len().max(1) as u64),
        PhysicalPlan::IndexLookup { table_id, .. } => {
            catalog.estimated_rows(*table_id).map(|b| (b / 16).max(1))
        }
        PhysicalPlan::Values { rows, .. } => Some(rows.len() as u64),
        PhysicalPlan::Filter { input, .. } => {
            orient_joins_by_cost(catalog, input).map(|b| (b / 2).max(1))
        }
        PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Sort { input, .. }
        | PhysicalPlan::Distinct { input }
        | PhysicalPlan::HashAggregate { input, .. }
        | PhysicalPlan::RowLock { input, .. } => orient_joins_by_cost(catalog, input),
        PhysicalPlan::Limit { input, limit, .. } => {
            let est = orient_joins_by_cost(catalog, input);
            match *limit {
                Some(l) => Some(est.map_or(l as u64, |n| n.min(l as u64))),
                None => est,
            }
        }
        PhysicalPlan::HashJoin {
            left,
            right,
            join_type,
            left_keys,
            right_keys,
            on_filter,
            build_side,
            output_swapped,
            ..
        }
        | PhysicalPlan::CoLocatedJoin {
            left,
            right,
            join_type,
            left_keys,
            right_keys,
            on_filter,
            build_side,
            output_swapped,
            ..
        } => {
            let l_est = orient_joins_by_cost(catalog, left);
            let r_est = orient_joins_by_cost(catalog, right);
            match *join_type {
                JoinType::Right => {
                    if matches!((l_est, r_est), (Some(l), Some(r)) if r <= l) {
                        *build_side = JoinBuildSide::Right;
                    } else {
                        std::mem::swap(left, right);
                        std::mem::swap(left_keys, right_keys);
                        *join_type = JoinType::Left;
                        *build_side = JoinBuildSide::Right;
                        *output_swapped = !*output_swapped;
                    }
                }
                JoinType::Inner => {
                    if matches!((l_est, r_est), (Some(l), Some(r)) if l < r) && on_filter.is_none()
                    {
                        std::mem::swap(left, right);
                        std::mem::swap(left_keys, right_keys);
                        *build_side = JoinBuildSide::Right;
                        *output_swapped = !*output_swapped;
                    } else if matches!((l_est, r_est), (Some(l), Some(r)) if l < r) {
                        *build_side = JoinBuildSide::Left;
                    } else {
                        *build_side = JoinBuildSide::Right;
                    }
                }
                _ => *build_side = JoinBuildSide::Right,
            }
            match (l_est, r_est) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            }
        }
        PhysicalPlan::WithCte { ctes, main, .. } => {
            for cte in ctes {
                orient_joins_by_cost(catalog, &mut cte.plan);
            }
            orient_joins_by_cost(catalog, main)
        }
        _ => None,
    }
}

pub(super) fn assign_join_sinks(
    plan: &mut PhysicalPlan,
    parent_sink: JoinSink,
    parent_limit: Option<usize>,
) {
    match plan {
        PhysicalPlan::Limit {
            input,
            limit,
            offset,
        } => {
            if *offset > 0 {
                assign_join_sinks(input, JoinSink::OrderedMaterialize, None);
            } else {
                assign_join_sinks(input, parent_sink, *limit);
            }
        }
        PhysicalPlan::Sort { input, .. } | PhysicalPlan::Distinct { input } => {
            assign_join_sinks(input, JoinSink::OrderedMaterialize, None);
        }
        PhysicalPlan::HashAggregate { input, .. } => {
            assign_join_sinks(input, JoinSink::Aggregate, None);
        }
        PhysicalPlan::Filter { input, .. } => {
            assign_join_sinks(input, parent_sink, None);
        }
        PhysicalPlan::Project { input, .. } => {
            assign_join_sinks(input, parent_sink, parent_limit);
        }
        PhysicalPlan::HashJoin {
            left,
            right,
            on_filter,
            sink,
            limit_hint,
            ..
        }
        | PhysicalPlan::CoLocatedJoin {
            left,
            right,
            on_filter,
            sink,
            limit_hint,
            ..
        } => {
            *sink = parent_sink;
            *limit_hint = if on_filter.is_none() && parent_sink == JoinSink::StreamChunks {
                parent_limit
            } else {
                None
            };
            assign_join_sinks(left, JoinSink::OrderedMaterialize, None);
            assign_join_sinks(right, JoinSink::OrderedMaterialize, None);
        }
        PhysicalPlan::WithCte { ctes, main, .. } => {
            for cte in ctes {
                assign_join_sinks(&mut cte.plan, JoinSink::OrderedMaterialize, None);
            }
            assign_join_sinks(main, parent_sink, parent_limit);
        }
        _ => {}
    }
}

const L2_WORKING_BUDGET_BYTES: usize = 256 * 1024;
const MIN_PARALLEL_ROWS_FLOOR: u64 = 2_048;
const MAX_PARALLEL_ROWS_CEIL: u64 = 8_192;

pub(crate) fn estimate_row_width_bytes(cols: &[OutputCol]) -> usize {
    let mut sum = 0usize;
    for c in cols {
        sum += match c.col_type {
            ColType::Bool => 2,
            ColType::Int32 => 5,
            ColType::Int64 | ColType::Float64 | ColType::Timestamp | ColType::Decimal64(_) => 9,
            ColType::Uuid | ColType::Ulid | ColType::Decimal128(_) => 17,
            ColType::Text | ColType::Bytes | ColType::Jsonb => 28,
        };
    }
    sum.max(8)
}

pub(crate) fn choose_parallel_min_rows(est_row_bytes: usize, early_stop: bool) -> Option<u64> {
    if early_stop {
        return None;
    }
    let width = est_row_bytes.max(8);
    let rows = (L2_WORKING_BUDGET_BYTES / width) as u64;
    Some(rows.clamp(MIN_PARALLEL_ROWS_FLOOR, MAX_PARALLEL_ROWS_CEIL))
}

pub(super) fn collect_referenced_tables(plan: &PhysicalPlan, out: &mut Vec<TableId>) {
    match plan {
        PhysicalPlan::PreAggregateShortcut { table_id, .. }
        | PhysicalPlan::PkPointLookup { table_id, .. }
        | PhysicalPlan::PkMultiLookup { table_id, .. }
        | PhysicalPlan::IndexLookup { table_id, .. }
        | PhysicalPlan::ParallelTableScan { table_id, .. }
        | PhysicalPlan::DmlInsert { table_id, .. }
        | PhysicalPlan::DmlUpdate { table_id, .. }
        | PhysicalPlan::DmlDelete { table_id, .. } => {
            if !out.contains(table_id) {
                out.push(*table_id);
            }
        }
        PhysicalPlan::HashAggregate { input, .. }
        | PhysicalPlan::Filter { input, .. }
        | PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Distinct { input }
        | PhysicalPlan::Sort { input, .. }
        | PhysicalPlan::Limit { input, .. }
        | PhysicalPlan::RowLock { input, .. } => collect_referenced_tables(input, out),
        PhysicalPlan::HashJoin { left, right, .. }
        | PhysicalPlan::CoLocatedJoin { left, right, .. } => {
            collect_referenced_tables(left, out);
            collect_referenced_tables(right, out);
        }
        PhysicalPlan::WithCte { ctes, main, .. } => {
            for cte in ctes {
                collect_referenced_tables(&cte.plan, out);
            }
            collect_referenced_tables(main, out);
        }
        PhysicalPlan::WriteCtePipeline(pipe) => {
            for step in &pipe.steps {
                if let WriteCteStepKind::SelectCte { plan } = &step.kind {
                    collect_referenced_tables(plan, out);
                }
            }
            collect_referenced_tables(&pipe.final_query.plan, out);
        }
        PhysicalPlan::Explain { inner, .. } => collect_referenced_tables(inner, out),
        PhysicalPlan::Values { .. }
        | PhysicalPlan::CteScan { .. }
        | PhysicalPlan::BoxOp(_)
        | PhysicalPlan::Ddl(_)
        | PhysicalPlan::TxControl(_) => {}
    }
}

#[inline]
fn cardinality_bucket(rows: Option<u64>) -> u64 {
    match rows {
        None => 0,
        Some(0) => 1,
        Some(n) => 2 + ((63 - n.leading_zeros()) as u64 / 2),
    }
}

pub(super) fn compute_tables_stats_epoch<C: CatalogProvider>(
    catalog: &C,
    tables: &[TableId],
) -> u64 {
    let mut h = 0x517C_C1B7_2722_0A95u64;
    for &tid in tables {
        let bucket = cardinality_bucket(catalog.estimated_rows(tid));
        h ^= fast_hash_u64(((tid.0 as u64) << 8) | bucket);
        h = h.rotate_left(13).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
    h
}

pub(super) struct MatchedIndex {
    pub(super) idx_pos: usize,
    pub(super) key_exprs: Vec<BoundExpr>,
    pub(super) range: Option<IndexRangePlan>,
    pub(super) reverse: bool,
    pub(super) order_satisfied: bool,
    pub(super) used: Vec<usize>,
    pub(super) score: u16,
}

fn cmp_sql_strict(a: &Value, b: &Value) -> Option<Ordering> {
    match (a, b) {
        (Value::Null, _) | (_, Value::Null) => None,
        (Value::Bool(x), Value::Bool(y)) => Some(x.cmp(y)),
        (Value::Text(x), Value::Text(y)) => Some(x.cmp(y)),
        (Value::Bytes(x), Value::Bytes(y)) | (Value::Jsonb(x), Value::Jsonb(y)) => Some(x.cmp(y)),
        (Value::Uuid(x), Value::Uuid(y)) | (Value::Ulid(x), Value::Ulid(y)) => Some(x.cmp(y)),
        (Value::Timestamp(x), Value::Timestamp(y)) => Some(x.cmp(y)),
        (Value::Timestamp(x), Value::Int64(y)) | (Value::Int64(x), Value::Timestamp(y)) => {
            Some(x.cmp(y))
        }
        (Value::Float64(x), Value::Float64(y)) => {
            if x.is_nan() || y.is_nan() {
                None
            } else {
                let fx = if *x == 0.0 { 0.0 } else { *x };
                let fy = if *y == 0.0 { 0.0 } else { *y };
                Some(fx.total_cmp(&fy))
            }
        }
        (Value::Int32(x), Value::Float64(y)) => {
            if y.is_nan() {
                None
            } else {
                let fy = if *y == 0.0 { 0.0 } else { *y };
                Some((*x as f64).total_cmp(&fy))
            }
        }
        (Value::Float64(x), Value::Int32(y)) => {
            if x.is_nan() {
                None
            } else {
                let fx = if *x == 0.0 { 0.0 } else { *x };
                Some(fx.total_cmp(&(*y as f64)))
            }
        }
        (Value::Int64(x), Value::Float64(y)) => {
            if y.is_nan() || ((*x as f64) as i64) != *x {
                None
            } else {
                let fy = if *y == 0.0 { 0.0 } else { *y };
                Some((*x as f64).total_cmp(&fy))
            }
        }
        (Value::Float64(x), Value::Int64(y)) => {
            if x.is_nan() || ((*y as f64) as i64) != *y {
                None
            } else {
                let fx = if *x == 0.0 { 0.0 } else { *x };
                Some(fx.total_cmp(&(*y as f64)))
            }
        }
        _ if a.as_dec128().is_some() && b.as_dec128().is_some() => Some(a.cmp_sql(b)),
        _ => None,
    }
}

fn extract_bound_literal(expr: &BoundExpr) -> Option<&Value> {
    match expr {
        BoundExpr::Literal(v) if !v.is_null() => Some(v),
        BoundExpr::Cast { expr, target } => {
            let v = extract_bound_literal(expr)?;
            if v.col_type() == Some(*target) {
                Some(v)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn extract_bound_col_cmp_lit(c: &BoundExpr) -> Option<(u16, BinOpAst, &Value)> {
    let BoundExpr::Binary { op, left, right } = c else {
        return None;
    };
    let (col_idx, lit, flipped) = match (unwrap_col_expr(left), unwrap_col_expr(right)) {
        (Some((idx, _)), _) => (idx, extract_bound_literal(right)?, false),
        (_, Some((idx, _))) => (idx, extract_bound_literal(left)?, true),
        _ => return None,
    };
    let norm = normalize_cmp_op(*op, flipped)?;
    Some((col_idx, norm, lit))
}

fn conjunct_implies_non_null(col: u16, c: &BoundExpr) -> bool {
    match c {
        BoundExpr::IsNull {
            expr,
            negated: true,
        } => unwrap_col_expr(expr).is_some_and(|(idx, _)| idx == col),
        BoundExpr::Binary {
            op:
                BinOpAst::Eq
                | BinOpAst::Neq
                | BinOpAst::Lt
                | BinOpAst::Le
                | BinOpAst::Gt
                | BinOpAst::Ge,
            left,
            right,
        } => match (unwrap_col_expr(left), unwrap_col_expr(right)) {
            (Some((idx, _)), _) if idx == col => !matches!(right.as_ref(), BoundExpr::Literal(Value::Null)),
            (_, Some((idx, _))) if idx == col => !matches!(left.as_ref(), BoundExpr::Literal(Value::Null)),
            _ => false,
        },
        BoundExpr::Between {
            expr,
            negated: false,
            ..
        }
        | BoundExpr::Like {
            expr,
            negated: false,
            ..
        }
        | BoundExpr::InList {
            expr,
            negated: false,
            ..
        } => unwrap_col_expr(expr).is_some_and(|(idx, _)| idx == col),
        _ => false,
    }
}

fn cmp_implies_atom_op(atom_op: &IndexPredOp, q_op: BinOpAst, lit: &Value) -> bool {
    match atom_op {
        IndexPredOp::IsNull | IndexPredOp::IsNotNull => false,
        IndexPredOp::Eq(val) => {
            q_op == BinOpAst::Eq && cmp_sql_strict(lit, val) == Some(Ordering::Equal)
        }
        IndexPredOp::Neq(val) => {
            let Some(ord) = cmp_sql_strict(lit, val) else {
                return false;
            };
            match q_op {
                BinOpAst::Neq => ord == Ordering::Equal,
                BinOpAst::Eq => ord != Ordering::Equal,
                BinOpAst::Gt => ord != Ordering::Less,
                BinOpAst::Lt => ord != Ordering::Greater,
                BinOpAst::Ge => ord == Ordering::Greater,
                BinOpAst::Le => ord == Ordering::Less,
                _ => false,
            }
        }
        IndexPredOp::Gt(val) => {
            let Some(ord) = cmp_sql_strict(lit, val) else {
                return false;
            };
            match q_op {
                BinOpAst::Gt => ord != Ordering::Less,
                BinOpAst::Ge | BinOpAst::Eq => ord == Ordering::Greater,
                _ => false,
            }
        }
        IndexPredOp::Ge(val) => {
            let Some(ord) = cmp_sql_strict(lit, val) else {
                return false;
            };
            match q_op {
                BinOpAst::Gt | BinOpAst::Ge | BinOpAst::Eq => ord != Ordering::Less,
                _ => false,
            }
        }
        IndexPredOp::Lt(val) => {
            let Some(ord) = cmp_sql_strict(lit, val) else {
                return false;
            };
            match q_op {
                BinOpAst::Lt => ord != Ordering::Greater,
                BinOpAst::Le | BinOpAst::Eq => ord == Ordering::Less,
                _ => false,
            }
        }
        IndexPredOp::Le(val) => {
            let Some(ord) = cmp_sql_strict(lit, val) else {
                return false;
            };
            match q_op {
                BinOpAst::Lt | BinOpAst::Le | BinOpAst::Eq => ord != Ordering::Greater,
                _ => false,
            }
        }
    }
}

fn conjunct_implies_atom(atom: &IndexPredAtom, c: &BoundExpr) -> bool {
    match &atom.op {
        IndexPredOp::IsNull => matches!(
            c,
            BoundExpr::IsNull { expr, negated: false }
                if unwrap_col_expr(expr).is_some_and(|(idx, _)| idx == atom.col)
        ),
        IndexPredOp::IsNotNull => conjunct_implies_non_null(atom.col, c),
        IndexPredOp::Eq(val) => {
            if *val == Value::Bool(true)
                && unwrap_col_expr(c).is_some_and(|(idx, _)| idx == atom.col)
            {
                return true;
            }
            if *val == Value::Bool(false)
                && matches!(
                    c,
                    BoundExpr::Unary { op: UnaryOpAst::Not, expr }
                        if unwrap_col_expr(expr).is_some_and(|(idx, _)| idx == atom.col)
                )
            {
                return true;
            }
            if let Some((col, op, lit)) = extract_bound_col_cmp_lit(c)
                && col == atom.col
                && cmp_implies_atom_op(&atom.op, op, lit)
            {
                return true;
            }
            match c {
                BoundExpr::Between {
                    expr,
                    lo,
                    hi,
                    negated: false,
                } if unwrap_col_expr(expr).is_some_and(|(idx, _)| idx == atom.col) => {
                    let (Some(lv), Some(hv)) =
                        (extract_bound_literal(lo), extract_bound_literal(hi))
                    else {
                        return false;
                    };
                    cmp_sql_strict(lv, val) == Some(Ordering::Equal)
                        && cmp_sql_strict(hv, val) == Some(Ordering::Equal)
                }
                BoundExpr::InList {
                    expr,
                    list,
                    negated: false,
                } if unwrap_col_expr(expr).is_some_and(|(idx, _)| idx == atom.col)
                    && !list.is_empty() =>
                {
                    list.iter().all(|item| {
                        matches!(item, BoundExpr::Literal(Value::Null))
                            || extract_bound_literal(item)
                                .is_some_and(|lit| cmp_implies_atom_op(&atom.op, BinOpAst::Eq, lit))
                    })
                }
                _ => false,
            }
        }
        _ => {
            if let Some((col, op, lit)) = extract_bound_col_cmp_lit(c) {
                return col == atom.col && cmp_implies_atom_op(&atom.op, op, lit);
            }
            match c {
                BoundExpr::Between {
                    expr,
                    lo,
                    hi,
                    negated: false,
                } if unwrap_col_expr(expr).is_some_and(|(idx, _)| idx == atom.col) => {
                    let lo_ok = extract_bound_literal(lo)
                        .is_some_and(|lv| cmp_implies_atom_op(&atom.op, BinOpAst::Ge, lv));
                    let hi_ok = extract_bound_literal(hi)
                        .is_some_and(|hv| cmp_implies_atom_op(&atom.op, BinOpAst::Le, hv));
                    lo_ok || hi_ok
                }
                BoundExpr::InList {
                    expr,
                    list,
                    negated: false,
                } if unwrap_col_expr(expr).is_some_and(|(idx, _)| idx == atom.col)
                    && !list.is_empty() =>
                {
                    list.iter().all(|item| {
                        matches!(item, BoundExpr::Literal(Value::Null))
                            || extract_bound_literal(item)
                                .is_some_and(|lit| cmp_implies_atom_op(&atom.op, BinOpAst::Eq, lit))
                    })
                }
                _ => false,
            }
        }
    }
}

pub(super) fn query_implies_index_predicate(
    pred: &[IndexPredAtom],
    conjuncts: &[BoundExpr],
) -> bool {
    pred.iter()
        .all(|atom| conjuncts.iter().any(|c| conjunct_implies_atom(atom, c)))
}

fn extract_like_literal_prefix(pattern: &str) -> Option<(String, bool)> {
    for (i, ch) in pattern.char_indices() {
        if ch == '%' {
            let exact_prefix_only = i + 1 == pattern.len();
            return Some((pattern[..i].to_owned(), exact_prefix_only));
        }
        if ch == '_' {
            return if i == 0 {
                None
            } else {
                Some((pattern[..i].to_owned(), false))
            };
        }
    }
    Some((pattern.to_owned(), false))
}

fn merge_range_bound(
    current: &mut Option<BoundRangeBound>,
    cand: BoundRangeBound,
    tighter: Ordering,
) -> bool {
    let Some(cur) = current.as_mut() else {
        *current = Some(cand);
        return true;
    };
    let (Some(a), Some(b)) = (
        extract_bound_literal(&cur.expr),
        extract_bound_literal(&cand.expr),
    ) else {
        return false;
    };
    match cmp_sql_strict(b, a) {
        Some(ord) if ord == tighter => {
            *cur = cand;
            true
        }
        Some(Ordering::Equal) => {
            if !cand.inclusive && cur.inclusive {
                *cur = cand;
            }
            true
        }
        Some(_) => true,
        None => false,
    }
}

fn extract_range_on_col(
    target_col: u16,
    col_type: ColType,
    conjuncts: &[BoundExpr],
    used: &mut Vec<usize>,
) -> Option<IndexRangePlan> {
    for (ci, c) in conjuncts.iter().enumerate() {
        if used.contains(&ci) {
            continue;
        }
        if let BoundExpr::InList {
            expr,
            list,
            negated: false,
        } = c
            && unwrap_col_expr(expr).is_some_and(|(idx, _)| idx == target_col)
            && !list.is_empty()
            && !list.iter().any(contains_col)
        {
            used.push(ci);
            return Some(IndexRangePlan {
                col_idx: target_col,
                col_type,
                lower: None,
                upper: None,
                like_prefix: None,
                in_list: list.clone(),
            });
        }
    }

    let mut lower: Option<BoundRangeBound> = None;
    let mut upper: Option<BoundRangeBound> = None;
    let mut like_prefix: Option<String> = None;
    let mut has_non_null = false;

    for (ci, c) in conjuncts.iter().enumerate() {
        if used.contains(&ci) {
            continue;
        }
        match c {
            BoundExpr::Binary { op, left, right } => {
                let (col, rhs, flipped) = match (unwrap_col_expr(left), unwrap_col_expr(right)) {
                    (Some((idx, _)), _) if idx == target_col && !contains_col(right) => {
                        (idx, right.as_ref(), false)
                    }
                    (_, Some((idx, _))) if idx == target_col && !contains_col(left) => {
                        (idx, left.as_ref(), true)
                    }
                    _ => continue,
                };
                if col != target_col || matches!(rhs, BoundExpr::Literal(Value::Null)) {
                    continue;
                }
                let merged = match normalize_cmp_op(*op, flipped) {
                    Some(BinOpAst::Gt) => merge_range_bound(
                        &mut lower,
                        BoundRangeBound {
                            expr: rhs.clone(),
                            inclusive: false,
                        },
                        Ordering::Greater,
                    ),
                    Some(BinOpAst::Ge) => merge_range_bound(
                        &mut lower,
                        BoundRangeBound {
                            expr: rhs.clone(),
                            inclusive: true,
                        },
                        Ordering::Greater,
                    ),
                    Some(BinOpAst::Lt) => merge_range_bound(
                        &mut upper,
                        BoundRangeBound {
                            expr: rhs.clone(),
                            inclusive: false,
                        },
                        Ordering::Less,
                    ),
                    Some(BinOpAst::Le) => merge_range_bound(
                        &mut upper,
                        BoundRangeBound {
                            expr: rhs.clone(),
                            inclusive: true,
                        },
                        Ordering::Less,
                    ),
                    _ => false,
                };
                if merged {
                    used.push(ci);
                }
            }
            BoundExpr::Between {
                expr,
                lo,
                hi,
                negated: false,
            } => {
                if unwrap_col_expr(expr).is_some_and(|(idx, _)| idx == target_col)
                    && !contains_col(lo)
                    && !contains_col(hi)
                    && !matches!(lo.as_ref(), BoundExpr::Literal(Value::Null))
                    && !matches!(hi.as_ref(), BoundExpr::Literal(Value::Null))
                {
                    let lo_ok = merge_range_bound(
                        &mut lower,
                        BoundRangeBound {
                            expr: (**lo).clone(),
                            inclusive: true,
                        },
                        Ordering::Greater,
                    );
                    let hi_ok = merge_range_bound(
                        &mut upper,
                        BoundRangeBound {
                            expr: (**hi).clone(),
                            inclusive: true,
                        },
                        Ordering::Less,
                    );
                    if lo_ok && hi_ok {
                        used.push(ci);
                    }
                }
            }
            BoundExpr::Like {
                expr,
                pattern,
                negated: false,
            } if col_type == ColType::Text && lower.is_none() && upper.is_none() => {
                if unwrap_col_expr(expr).is_some_and(|(idx, _)| idx == target_col)
                    && let BoundExpr::Literal(Value::Text(pat)) = pattern.as_ref()
                    && let Some((pref, exact_prefix_only)) = extract_like_literal_prefix(pat)
                    && !pref.is_empty()
                {
                    like_prefix = Some(pref);
                    if exact_prefix_only {
                        used.push(ci);
                    }
                }
            }
            BoundExpr::IsNull {
                expr,
                negated: true,
            } if unwrap_col_expr(expr).is_some_and(|(idx, _)| idx == target_col) => {
                has_non_null = true;
                used.push(ci);
            }
            _ => {}
        }
    }

    if lower.is_some() || upper.is_some() || like_prefix.is_some() || has_non_null {
        Some(IndexRangePlan {
            col_idx: target_col,
            col_type,
            lower,
            upper,
            like_prefix,
            in_list: Vec::new(),
        })
    } else {
        None
    }
}

fn col_is_guaranteed_non_null(
    schema: &TableSchema,
    idx_def: &IndexDef,
    col: u16,
    conjuncts: &[BoundExpr],
    range_col: Option<u16>,
) -> bool {
    if !schema.cols[col as usize].nullable {
        return true;
    }
    if range_col == Some(col) {
        return true;
    }
    if conjuncts.iter().any(|c| conjunct_implies_non_null(col, c)) {
        return true;
    }
    idx_def.predicate.iter().any(|a| {
        a.col == col && !matches!(a.op, IndexPredOp::IsNull)
    })
}

fn check_order_by_match(
    schema: &TableSchema,
    idx_def: &IndexDef,
    eq_prefix_len: usize,
    order_by: &[(u16, bool, Option<bool>)],
    conjuncts: &[BoundExpr],
    range_col: Option<u16>,
) -> Option<bool> {
    if order_by.is_empty() {
        return None;
    }
    let eq_cols = &idx_def.cols[..eq_prefix_len];
    let mut rem_idx = 0usize;
    while rem_idx < order_by.len() && eq_cols.contains(&order_by[rem_idx].0) {
        rem_idx += 1;
    }
    let remaining = &order_by[rem_idx..];
    if remaining.is_empty() {
        return Some(false);
    }
    let suffix_cols = &idx_def.cols[eq_prefix_len..];
    if remaining.len() > suffix_cols.len() {
        return None;
    }

    let mut chosen_reverse: Option<bool> = None;
    for (j, &(ob_col, ob_desc, ob_nulls_first)) in remaining.iter().enumerate() {
        if suffix_cols[j] != ob_col {
            return None;
        }
        let idx_desc = idx_def.is_col_desc(eq_prefix_len + j);
        let need_rev = ob_desc != idx_desc;
        match chosen_reverse {
            None => chosen_reverse = Some(need_rev),
            Some(prev) if prev != need_rev => return None,
            _ => {}
        }
        if !col_is_guaranteed_non_null(schema, idx_def, ob_col, conjuncts, range_col) {
            let want_nulls_first = ob_nulls_first.unwrap_or(ob_desc);
            let scan_nulls_first = if need_rev { idx_desc } else { !idx_desc };
            if scan_nulls_first != want_nulls_first {
                return None;
            }
        }
    }
    chosen_reverse
}

pub(super) fn select_best_ordered_index(
    schema: &TableSchema,
    conjuncts: &[BoundExpr],
    order_by: &[(u16, bool, Option<bool>)],
    has_limit: bool,
    bucket_pruned: bool,
) -> Option<MatchedIndex> {
    let mut best: Option<MatchedIndex> = None;
    for (i, idx_def) in schema.indexes.iter().enumerate() {
        if let Some(cand) = match_ordered_index(
            schema,
            i,
            idx_def,
            conjuncts,
            order_by,
            has_limit,
            bucket_pruned,
        ) && best.as_ref().is_none_or(|b| cand.score > b.score)
        {
            best = Some(cand);
        }
    }
    best
}

fn match_ordered_index(
    schema: &TableSchema,
    idx_pos: usize,
    idx_def: &IndexDef,
    conjuncts: &[BoundExpr],
    order_by: &[(u16, bool, Option<bool>)],
    has_limit: bool,
    bucket_pruned: bool,
) -> Option<MatchedIndex> {
    if idx_def.cols.is_empty() {
        return None;
    }
    if idx_def.is_partial() && !query_implies_index_predicate(&idx_def.predicate, conjuncts) {
        return None;
    }

    let mut key_exprs = Vec::with_capacity(idx_def.cols.len());
    let mut used = Vec::with_capacity(idx_def.cols.len() + 2);
    for &target_col in &idx_def.cols {
        let mut matched = None;
        for (ci, c) in conjuncts.iter().enumerate() {
            if used.contains(&ci) {
                continue;
            }
            if let Some((col_idx, rhs)) = extract_col_eq_const(c)
                && col_idx == target_col
            {
                matched = Some((rhs, ci));
                break;
            }
        }
        match matched {
            Some((rhs, ci)) => {
                key_exprs.push(rhs);
                used.push(ci);
            }
            None => break,
        }
    }

    let eq_len = key_exprs.len();
    let range = if eq_len < idx_def.cols.len() {
        let range_col = idx_def.cols[eq_len];
        let col_type = schema.cols[range_col as usize].col_type;
        extract_range_on_col(range_col, col_type, conjuncts, &mut used)
    } else {
        None
    };

    let has_in_list = range.as_ref().is_some_and(|r| !r.in_list.is_empty());
    let range_col = range.as_ref().map(|r| r.col_idx);
    let (order_satisfied, reverse) = if has_in_list {
        (false, false)
    } else {
        match check_order_by_match(schema, idx_def, eq_len, order_by, conjuncts, range_col) {
            Some(rev) => (true, rev),
            None => (false, false),
        }
    };

    let has_filter_use = eq_len > 0 || range.is_some() || idx_def.is_partial();
    let has_order_limit_use = order_satisfied && has_limit;
    if !has_filter_use && !has_order_limit_use {
        return None;
    }

    let mut score = 0u16;
    if idx_def.unique && eq_len == idx_def.cols.len() {
        score += 100;
    }
    score += (eq_len as u16).saturating_mul(20);
    if has_in_list {
        score += 15;
    } else if range.is_some() {
        score += 12;
    }
    if order_satisfied {
        score += if has_limit { 25 } else { 15 };
    }
    if idx_def.is_partial() {
        score += 8;
    }
    if idx_def.kind == IndexKind::Local && bucket_pruned {
        score += 4;
    }

    Some(MatchedIndex {
        idx_pos,
        key_exprs,
        range,
        reverse,
        order_satisfied,
        used,
        score,
    })
}
