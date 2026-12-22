use zenon_core::{ColType, IndexKind, Result, TableSchema, ZenonError};

use crate::ast::{AggFuncAst, BinOpAst, CteBody, Expr, JoinType, QueryStmt, SelectItem};
use crate::ir::{
    BoundExpr, CtePlan, JoinBuildSide, JoinSink, OutputCol, PhysicalPlan, PreAggSpec, SortKey,
    ZonePredicate,
};

use super::CatalogProvider;
use super::expr::{
    CteScopeMeta, Scope, bind_expr_with_ctes, col_indices_used, combine_conjuncts,
    contains_agg_ast, default_col_name, expand_select_items, extract_zone_predicate, is_colocated,
    match_key_columns, rewrite_agg_expr, shift_cols, split_conjuncts,
};
use super::wcte::{MicroPlanCache, plan_write_cte_pipeline, query_uses_wcte_pipeline};

fn plan_base_table_access(
    schema: &TableSchema,
    filter: Option<BoundExpr>,
    projection: Vec<BoundExpr>,
    output_cols: Vec<OutputCol>,
) -> PhysicalPlan {
    let mut conjuncts = Vec::new();
    if let Some(f) = filter {
        split_conjuncts(f, &mut conjuncts);
    }

    if let Some((key_exprs, used)) = match_key_columns(&schema.layout.pk_cols, &conjuncts) {
        let residual: Vec<BoundExpr> = conjuncts
            .iter()
            .enumerate()
            .filter(|(i, _)| !used.contains(i))
            .map(|(_, e)| e.clone())
            .collect();
        return PhysicalPlan::PkPointLookup {
            table_id: schema.id,
            key_exprs,
            residual_filter: combine_conjuncts(residual),
            projection,
            output_cols,
        };
    }

    let bucket_prune = if !schema.pure_range {
        match_key_columns(&schema.layout.partition_cols, &conjuncts).map(|(k, _)| k)
    } else {
        None
    };

    let mut best_idx: Option<(usize, Vec<BoundExpr>, Vec<usize>, u8)> = None;
    for (i, idx_def) in schema.indexes.iter().enumerate() {
        if let Some((key_exprs, used)) = match_key_columns(&idx_def.cols, &conjuncts) {
            let score = match (idx_def.kind, bucket_prune.is_some(), idx_def.unique) {
                (IndexKind::Local, true, true) => 4,
                (IndexKind::Local, true, false) => 3,
                (_, _, true) => 2,
                _ => 1,
            };
            if best_idx.as_ref().is_none_or(|b| score > b.3) {
                best_idx = Some((i, key_exprs, used, score));
            }
        }
    }

    if let Some((idx_pos, key_exprs, used, _)) = best_idx {
        let idx_def = &schema.indexes[idx_pos];
        let residual: Vec<BoundExpr> = conjuncts
            .iter()
            .enumerate()
            .filter(|(i, _)| !used.contains(i))
            .map(|(_, e)| e.clone())
            .collect();
        return PhysicalPlan::IndexLookup {
            table_id: schema.id,
            index_id: idx_def.id,
            is_local: idx_def.kind == IndexKind::Local,
            bucket_prune,
            key_exprs,
            residual_filter: combine_conjuncts(residual),
            projection,
            output_cols,
        };
    }

    let zone_predicates: Vec<ZonePredicate> = conjuncts
        .iter()
        .filter_map(extract_zone_predicate)
        .collect();
    PhysicalPlan::ParallelTableScan {
        table_id: schema.id,
        bucket_prune,
        zone_predicates,
        filter: combine_conjuncts(conjuncts),
        projection,
        needed_cols: None,
        output_cols,
    }
}

fn try_pre_aggregate_shortcut(
    schema: &TableSchema,
    scope: &Scope,
    q: &QueryStmt,
) -> Result<Option<PhysicalPlan>> {
    if q.filter.is_some()
        || !q.joins.is_empty()
        || !q.group_by.is_empty()
        || q.having.is_some()
        || q.distinct
    {
        return Ok(None);
    }
    let mut specs = Vec::with_capacity(q.projection.len());
    let mut output_cols = Vec::with_capacity(q.projection.len());

    for (i, item) in q.projection.iter().enumerate() {
        let SelectItem::Expr { expr, alias } = item else {
            return Ok(None);
        };
        let Expr::Aggregate {
            func,
            arg,
            distinct: false,
        } = expr
        else {
            return Ok(None);
        };
        let (col_idx, col_type) = match arg {
            None => {
                if *func != AggFuncAst::Count {
                    return Ok(None);
                }
                (None, ColType::Int64)
            }
            Some(inner) => {
                let Expr::Column { table, name } = inner.as_ref() else {
                    return Ok(None);
                };
                let (idx, ty) = scope.resolve(table.as_deref(), name)?;
                if *func != AggFuncAst::Count
                    && !matches!(
                        ty,
                        ColType::Int32 | ColType::Int64 | ColType::Float64 | ColType::Timestamp
                    )
                {
                    return Ok(None);
                }
                (Some(idx), ty)
            }
        };
        let out_type = match func {
            AggFuncAst::Count => ColType::Int64,
            AggFuncAst::Avg => ColType::Float64,
            AggFuncAst::Sum => {
                if col_type == ColType::Float64 {
                    ColType::Float64
                } else {
                    ColType::Int64
                }
            }
            AggFuncAst::Min | AggFuncAst::Max => col_type,
        };
        let name = alias
            .clone()
            .unwrap_or_else(|| format!("{}_{}", format!("{func:?}").to_ascii_lowercase(), i));
        specs.push(PreAggSpec {
            func: *func,
            col_idx,
            col_type,
        });
        output_cols.push(OutputCol {
            name,
            col_type: out_type,
        });
    }

    if specs.is_empty() {
        return Ok(None);
    }

    Ok(Some(PhysicalPlan::PreAggregateShortcut {
        table_id: schema.id,
        aggs: specs,
        output_cols,
    }))
}

pub(super) fn plan_query<C: CatalogProvider>(
    catalog: &C,
    q: &QueryStmt,
    outer_ctes: &[CtePlan],
    micro_cache: Option<&mut MicroPlanCache>,
) -> Result<PhysicalPlan> {
    if outer_ctes.is_empty() && query_uses_wcte_pipeline(q) {
        return plan_write_cte_pipeline(catalog, q, micro_cache);
    }

    let mut visible_ctes: Vec<CtePlan> = outer_ctes.to_vec();
    let mut visible_meta: Vec<CteScopeMeta> = outer_ctes
        .iter()
        .map(|c| CteScopeMeta {
            name: c.name.clone(),
            output_cols: c.output_cols.clone(),
        })
        .collect();
    let mut own_ctes: Vec<CtePlan> = Vec::with_capacity(q.ctes.len());

    for cte in &q.ctes {
        let CteBody::Query(subq) = &cte.body else {
            return Err(ZenonError::InvalidSql(
                "data-modifying CTEs must appear at top-level WITH".into(),
            ));
        };
        let mut cte_plan = plan_query(catalog, subq, &visible_ctes, None)?;
        let mut out_cols = cte_plan.output_cols().to_vec();
        if !cte.col_aliases.is_empty() {
            if cte.col_aliases.len() != out_cols.len() {
                return Err(ZenonError::InvalidSql(format!(
                    "CTE '{}' column alias count mismatch",
                    cte.name
                )));
            }
            for (c, alias) in out_cols.iter_mut().zip(cte.col_aliases.iter()) {
                c.name = alias.clone();
            }
            let proj_exprs: Vec<BoundExpr> = out_cols
                .iter()
                .enumerate()
                .map(|(i, c)| BoundExpr::Col {
                    idx: i as u16,
                    col_type: c.col_type,
                })
                .collect();
            cte_plan = PhysicalPlan::Project {
                input: Box::new(cte_plan),
                exprs: proj_exprs,
                output_cols: out_cols.clone(),
            };
        }
        let cp = CtePlan {
            name: cte.name.clone(),
            plan: cte_plan,
            output_cols: out_cols.clone(),
        };
        visible_meta.push(CteScopeMeta {
            name: cte.name.clone(),
            output_cols: out_cols,
        });
        visible_ctes.push(cp.clone());
        own_ctes.push(cp);
    }

    let main_plan = plan_query_body(catalog, q, &visible_ctes, &visible_meta)?;

    if own_ctes.is_empty() {
        Ok(main_plan)
    } else {
        let output_cols = main_plan.output_cols().to_vec();
        let mut plan = PhysicalPlan::WithCte {
            ctes: own_ctes,
            main: Box::new(main_plan),
            output_cols,
        };
        assign_join_sinks(&mut plan, JoinSink::StreamChunks, None);
        prune_scan_columns(&mut plan, None);
        Ok(plan)
    }
}

pub(super) fn plan_query_with_ctes<C: CatalogProvider>(
    catalog: &C,
    q: &QueryStmt,
    visible_ctes: &[CtePlan],
    visible_meta: &[CteScopeMeta],
) -> Result<PhysicalPlan> {
    if !q.ctes.is_empty() {
        return plan_query(catalog, q, visible_ctes, None);
    }
    plan_query_body(catalog, q, visible_ctes, visible_meta)
}

fn plan_query_body<C: CatalogProvider>(
    catalog: &C,
    q: &QueryStmt,
    visible_ctes: &[CtePlan],
    visible_meta: &[CteScopeMeta],
) -> Result<PhysicalPlan> {
    let Some(from_ref) = &q.from else {
        let scope = Scope::default();
        let expanded = expand_select_items(&q.projection, &scope)?;
        let mut row = Vec::with_capacity(expanded.len());
        let mut out_cols = Vec::with_capacity(expanded.len());
        for (i, (expr, alias)) in expanded.iter().enumerate() {
            let b = bind_expr_with_ctes(expr, &scope, visible_meta)?;
            let name = alias.clone().unwrap_or_else(|| default_col_name(expr, i));
            out_cols.push(OutputCol {
                name,
                col_type: b.inferred_type(),
            });
            row.push(b);
        }
        let mut plan = PhysicalPlan::Values {
            rows: vec![row],
            output_cols: out_cols,
        };
        if let Some(f) = &q.filter {
            let pred = bind_expr_with_ctes(f, &scope, visible_meta)?;
            plan = PhysicalPlan::Filter {
                input: Box::new(plan),
                predicate: pred,
            };
        }
        if q.limit.is_some() || q.offset.is_some() {
            plan = PhysicalPlan::Limit {
                input: Box::new(plan),
                limit: q.limit,
                offset: q.offset.unwrap_or(0),
            };
        }
        return Ok(plan);
    };

    let (mut scope, mut base_plan, mut left_base_schema): (
        Scope,
        PhysicalPlan,
        Option<&TableSchema>,
    ) = if let Some(cte_idx) = visible_ctes
        .iter()
        .rposition(|c| c.name.eq_ignore_ascii_case(&from_ref.name))
    {
        let cte = &visible_ctes[cte_idx];
        let qual = from_ref.alias.as_deref().unwrap_or(&from_ref.name);
        let sc = Scope::from_outputs(&cte.output_cols, qual);
        let (proj, out) = sc.identity_projection();
        let scan = PhysicalPlan::CteScan {
            cte_idx: cte_idx as u16,
            filter: None,
            projection: proj,
            output_cols: out,
        };
        (sc, scan, None)
    } else {
        let schema = catalog
            .table_by_name(&from_ref.name)
            .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", from_ref.name)))?;
        let sc = Scope::from_table(schema, from_ref.alias.as_deref());
        if let Some(shortcut) = try_pre_aggregate_shortcut(schema, &sc, q)? {
            let mut p = shortcut;
            if q.limit.is_some() || q.offset.is_some() {
                p = PhysicalPlan::Limit {
                    input: Box::new(p),
                    limit: q.limit,
                    offset: q.offset.unwrap_or(0),
                };
            }
            return Ok(p);
        }
        let (proj, out) = sc.identity_projection();
        let scan = if q.joins.is_empty() {
            let bound_filter = match &q.filter {
                Some(f) => Some(bind_expr_with_ctes(f, &sc, visible_meta)?),
                None => None,
            };
            plan_base_table_access(schema, bound_filter, proj, out)
        } else {
            plan_base_table_access(schema, None, proj, out)
        };
        (sc, scan, Some(schema))
    };

    let pushed_filter_into_scan = q.joins.is_empty() && left_base_schema.is_some();

    for join in &q.joins {
        let left_width = scope.cols.len() as u16;
        let (right_scope, right_plan, right_schema): (Scope, PhysicalPlan, Option<&TableSchema>) =
            if let Some(cte_idx) = visible_ctes
                .iter()
                .rposition(|c| c.name.eq_ignore_ascii_case(&join.table.name))
            {
                let cte = &visible_ctes[cte_idx];
                let qual = join.table.alias.as_deref().unwrap_or(&join.table.name);
                let sc = Scope::from_outputs(&cte.output_cols, qual);
                let (proj, out) = sc.identity_projection();
                (
                    sc,
                    PhysicalPlan::CteScan {
                        cte_idx: cte_idx as u16,
                        filter: None,
                        projection: proj,
                        output_cols: out,
                    },
                    None,
                )
            } else {
                let schema = catalog.table_by_name(&join.table.name).ok_or_else(|| {
                    ZenonError::NotFound(format!("table '{}' not found", join.table.name))
                })?;
                let sc = Scope::from_table(schema, join.table.alias.as_deref());
                let (proj, out) = sc.identity_projection();
                (
                    sc,
                    plan_base_table_access(schema, None, proj, out),
                    Some(schema),
                )
            };

        let mut combined_scope = scope.clone();
        combined_scope.extend(&right_scope);

        let bound_on = bind_expr_with_ctes(&join.on, &combined_scope, visible_meta)?;
        let mut on_conjuncts = Vec::new();
        split_conjuncts(bound_on, &mut on_conjuncts);

        let mut left_keys = Vec::new();
        let mut right_keys = Vec::new();
        let mut residual_on = Vec::new();

        for c in on_conjuncts {
            if let BoundExpr::Binary {
                op: BinOpAst::Eq,
                ref left,
                ref right,
            } = c
            {
                let mut l_cols = Vec::new();
                let mut r_cols = Vec::new();
                col_indices_used(left, &mut l_cols);
                col_indices_used(right, &mut r_cols);
                let l_all_left = !l_cols.is_empty() && l_cols.iter().all(|&i| i < left_width);
                let r_all_right = !r_cols.is_empty() && r_cols.iter().all(|&i| i >= left_width);
                let l_all_right = !l_cols.is_empty() && l_cols.iter().all(|&i| i >= left_width);
                let r_all_left = !r_cols.is_empty() && r_cols.iter().all(|&i| i < left_width);
                if l_all_left && r_all_right {
                    left_keys.push((**left).clone());
                    right_keys.push(shift_cols(right, left_width));
                    continue;
                }
                if l_all_right && r_all_left {
                    left_keys.push((**right).clone());
                    right_keys.push(shift_cols(left, left_width));
                    continue;
                }
            }
            residual_on.push(c);
        }

        let (_, join_out) = combined_scope.identity_projection();
        let on_filter = combine_conjuncts(residual_on);

        let l_est = estimate_plan_rows(catalog, &base_plan);
        let r_est = estimate_plan_rows(catalog, &right_plan);

        let (
            join_left,
            join_right,
            join_type,
            join_left_keys,
            join_right_keys,
            build_side,
            output_swapped,
            colocated,
        ) = match join.join_type {
            JoinType::Right => {
                if matches!((l_est, r_est), (Some(l), Some(r)) if r <= l) {
                    let coloc =
                        is_colocated(left_base_schema, right_schema, &left_keys, &right_keys);
                    (
                        base_plan,
                        right_plan,
                        JoinType::Right,
                        left_keys,
                        right_keys,
                        JoinBuildSide::Right,
                        false,
                        coloc,
                    )
                } else {
                    let coloc =
                        is_colocated(right_schema, left_base_schema, &right_keys, &left_keys);
                    (
                        right_plan,
                        base_plan,
                        JoinType::Left,
                        right_keys,
                        left_keys,
                        JoinBuildSide::Right,
                        true,
                        coloc,
                    )
                }
            }
            JoinType::Inner => {
                let build_side = match (l_est, r_est) {
                    (Some(l), Some(r)) if l < r => JoinBuildSide::Left,
                    _ => JoinBuildSide::Right,
                };
                let coloc = is_colocated(left_base_schema, right_schema, &left_keys, &right_keys);
                (
                    base_plan,
                    right_plan,
                    JoinType::Inner,
                    left_keys,
                    right_keys,
                    build_side,
                    false,
                    coloc,
                )
            }
            jt => {
                let coloc = is_colocated(left_base_schema, right_schema, &left_keys, &right_keys);
                (
                    base_plan,
                    right_plan,
                    jt,
                    left_keys,
                    right_keys,
                    JoinBuildSide::Right,
                    false,
                    coloc,
                )
            }
        };

        base_plan = if colocated {
            PhysicalPlan::CoLocatedJoin {
                left: Box::new(join_left),
                right: Box::new(join_right),
                join_type,
                left_keys: join_left_keys,
                right_keys: join_right_keys,
                on_filter,
                build_side,
                sink: JoinSink::OrderedMaterialize,
                output_swapped,
                limit_hint: None,
                output_cols: join_out,
            }
        } else {
            PhysicalPlan::HashJoin {
                left: Box::new(join_left),
                right: Box::new(join_right),
                join_type,
                left_keys: join_left_keys,
                right_keys: join_right_keys,
                on_filter,
                build_side,
                sink: JoinSink::OrderedMaterialize,
                output_swapped,
                limit_hint: None,
                output_cols: join_out,
            }
        };
        scope = combined_scope;
        left_base_schema = None;
    }

    if !pushed_filter_into_scan && let Some(f) = &q.filter {
        let pred = bind_expr_with_ctes(f, &scope, visible_meta)?;
        if let PhysicalPlan::CteScan {
            cte_idx,
            filter: None,
            projection,
            output_cols,
        } = base_plan
        {
            base_plan = PhysicalPlan::CteScan {
                cte_idx,
                filter: Some(pred),
                projection,
                output_cols,
            };
        } else {
            base_plan = PhysicalPlan::Filter {
                input: Box::new(base_plan),
                predicate: pred,
            };
        }
    }

    let expanded = expand_select_items(&q.projection, &scope)?;
    let is_agg = !q.group_by.is_empty()
        || q.having.is_some()
        || expanded.iter().any(|(e, _)| contains_agg_ast(e));

    let mut plan = if is_agg {
        let mut group_exprs = Vec::with_capacity(q.group_by.len());
        for g in &q.group_by {
            group_exprs.push(bind_expr_with_ctes(g, &scope, visible_meta)?);
        }
        let mut aggs = Vec::new();
        let having = match &q.having {
            Some(h) => {
                let bh = bind_expr_with_ctes(h, &scope, visible_meta)?;
                Some(rewrite_agg_expr(&bh, &group_exprs, &mut aggs)?)
            }
            None => None,
        };
        let mut post_proj = Vec::with_capacity(expanded.len());
        let mut out_cols = Vec::with_capacity(expanded.len());
        for (i, (expr, alias)) in expanded.iter().enumerate() {
            let b = bind_expr_with_ctes(expr, &scope, visible_meta)?;
            let rw = rewrite_agg_expr(&b, &group_exprs, &mut aggs)?;
            let name = alias.clone().unwrap_or_else(|| default_col_name(expr, i));
            out_cols.push(OutputCol {
                name,
                col_type: rw.inferred_type(),
            });
            post_proj.push(rw);
        }
        PhysicalPlan::HashAggregate {
            input: Box::new(base_plan),
            group_exprs,
            aggs,
            having,
            post_proj,
            output_cols: out_cols,
        }
    } else {
        let mut proj_exprs = Vec::with_capacity(expanded.len());
        let mut out_cols = Vec::with_capacity(expanded.len());
        for (i, (expr, alias)) in expanded.iter().enumerate() {
            let b = bind_expr_with_ctes(expr, &scope, visible_meta)?;
            let name = alias.clone().unwrap_or_else(|| default_col_name(expr, i));
            out_cols.push(OutputCol {
                name,
                col_type: b.inferred_type(),
            });
            proj_exprs.push(b);
        }
        let can_fold_into_leaf = q.order_by.is_empty();
        if can_fold_into_leaf {
            match base_plan {
                PhysicalPlan::PkPointLookup {
                    table_id,
                    key_exprs,
                    residual_filter,
                    ..
                } => PhysicalPlan::PkPointLookup {
                    table_id,
                    key_exprs,
                    residual_filter,
                    projection: proj_exprs,
                    output_cols: out_cols,
                },
                PhysicalPlan::IndexLookup {
                    table_id,
                    index_id,
                    is_local,
                    bucket_prune,
                    key_exprs,
                    residual_filter,
                    ..
                } => PhysicalPlan::IndexLookup {
                    table_id,
                    index_id,
                    is_local,
                    bucket_prune,
                    key_exprs,
                    residual_filter,
                    projection: proj_exprs,
                    output_cols: out_cols,
                },
                PhysicalPlan::ParallelTableScan {
                    table_id,
                    bucket_prune,
                    zone_predicates,
                    filter,
                    ..
                } => PhysicalPlan::ParallelTableScan {
                    table_id,
                    bucket_prune,
                    zone_predicates,
                    filter,
                    projection: proj_exprs,
                    needed_cols: None,
                    output_cols: out_cols,
                },
                other => PhysicalPlan::Project {
                    input: Box::new(other),
                    exprs: proj_exprs,
                    output_cols: out_cols,
                },
            }
        } else {
            PhysicalPlan::Project {
                input: Box::new(base_plan),
                exprs: proj_exprs,
                output_cols: out_cols,
            }
        }
    };

    if q.distinct {
        plan = PhysicalPlan::Distinct {
            input: Box::new(plan),
        };
    }

    if !q.order_by.is_empty() {
        let out_scope = Scope::from_outputs(plan.output_cols(), "");
        let mut keys = Vec::with_capacity(q.order_by.len());
        let mut all_in_output = true;
        for ob in &q.order_by {
            if let Ok(b) = bind_expr_with_ctes(&ob.expr, &out_scope, visible_meta) {
                keys.push(SortKey {
                    expr: b,
                    desc: ob.desc,
                    nulls_first: ob.nulls_first,
                });
            } else {
                all_in_output = false;
                break;
            }
        }
        if all_in_output {
            plan = PhysicalPlan::Sort {
                input: Box::new(plan),
                keys,
            };
        } else if let PhysicalPlan::Project {
            input,
            exprs,
            output_cols,
        } = plan
        {
            let mut pre_keys = Vec::with_capacity(q.order_by.len());
            for ob in &q.order_by {
                pre_keys.push(SortKey {
                    expr: bind_expr_with_ctes(&ob.expr, &scope, visible_meta)?,
                    desc: ob.desc,
                    nulls_first: ob.nulls_first,
                });
            }
            let sorted = PhysicalPlan::Sort {
                input,
                keys: pre_keys,
            };
            plan = PhysicalPlan::Project {
                input: Box::new(sorted),
                exprs,
                output_cols,
            };
        } else {
            return Err(ZenonError::InvalidSql(
                "ORDER BY expression not found in output columns".into(),
            ));
        }
    }

    if q.limit.is_some() || q.offset.is_some() {
        plan = PhysicalPlan::Limit {
            input: Box::new(plan),
            limit: q.limit,
            offset: q.offset.unwrap_or(0),
        };
    }

    assign_join_sinks(&mut plan, JoinSink::StreamChunks, None);
    prune_scan_columns(&mut plan, None);

    Ok(plan)
}

fn estimate_plan_rows<C: CatalogProvider>(catalog: &C, plan: &PhysicalPlan) -> Option<u64> {
    match plan {
        PhysicalPlan::ParallelTableScan { table_id, .. } => catalog.estimated_rows(*table_id),
        PhysicalPlan::PkPointLookup { .. } => Some(1),
        PhysicalPlan::Values { rows, .. } => Some(rows.len() as u64),
        PhysicalPlan::Filter { input, .. }
        | PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Sort { input, .. }
        | PhysicalPlan::Distinct { input } => estimate_plan_rows(catalog, input),
        PhysicalPlan::Limit {
            input,
            limit: Some(l),
            ..
        } => Some(estimate_plan_rows(catalog, input).map_or(*l as u64, |n| n.min(*l as u64))),
        PhysicalPlan::HashJoin { left, right, .. }
        | PhysicalPlan::CoLocatedJoin { left, right, .. } => {
            match (
                estimate_plan_rows(catalog, left),
                estimate_plan_rows(catalog, right),
            ) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            }
        }
        _ => None,
    }
}

fn prune_scan_columns(plan: &mut PhysicalPlan, used: Option<&[u16]>) {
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

fn assign_join_sinks(plan: &mut PhysicalPlan, parent_sink: JoinSink, parent_limit: Option<usize>) {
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
