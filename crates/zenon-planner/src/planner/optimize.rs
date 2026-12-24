use crate::ast::JoinType;
use crate::ir::{BoundExpr, JoinSink, PhysicalPlan};

use super::expr::{
    col_indices_used, combine_conjuncts, extract_zone_predicate, shift_cols, split_conjuncts,
};

pub(super) fn optimize_logical(plan: &mut PhysicalPlan) {
    push_down_filters(plan);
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

fn attach_filter_to_child(child: &mut PhysicalPlan, pred: BoundExpr) {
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
