use zenon_core::{ColType, Result, RowLockPolicy, TableSchema, ZenonError};

use crate::ast::{
    AggFuncAst, BinOpAst, CteBody, Expr, JoinClause, JoinType, QueryStmt, SelectItem, TableRef,
};
use crate::ir::{
    BoundExpr, CtePlan, JoinBuildSide, JoinSink, OutputCol, PhysicalPlan, PreAggSpec, SortKey,
    ZonePredicate,
};

use super::CatalogProvider;
use super::expr::{
    CteScopeMeta, Scope, bind_expr_with_ctes, col_indices_used, combine_conjuncts,
    contains_agg_ast, default_col_name, expand_select_items, extract_zone_predicate, is_colocated,
    match_key_columns, match_pk_multi_columns, rewrite_agg_expr, shift_cols, split_conjuncts,
};
use super::index_match::select_best_ordered_index;
use super::optimize;
use super::wcte::{MicroPlanCache, plan_write_cte_pipeline, query_uses_wcte_pipeline};

pub(super) fn plan_base_table_access(
    schema: &TableSchema,
    filter: Option<BoundExpr>,
    projection: Vec<BoundExpr>,
    output_cols: Vec<OutputCol>,
) -> PhysicalPlan {
    plan_base_table_access_ordered(schema, filter, projection, output_cols, &[], false).0
}

fn plan_base_table_access_ordered(
    schema: &TableSchema,
    filter: Option<BoundExpr>,
    projection: Vec<BoundExpr>,
    output_cols: Vec<OutputCol>,
    order_by: &[(u16, bool, Option<bool>)],
    has_limit: bool,
) -> (PhysicalPlan, bool) {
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
        return (
            PhysicalPlan::PkPointLookup {
                table_id: schema.id,
                key_exprs,
                residual_filter: combine_conjuncts(residual),
                projection,
                col_mask: u64::MAX,
                output_cols,
            },
            !order_by.is_empty(),
        );
    }

    if let Some((prefix_exprs, in_exprs, used)) =
        match_pk_multi_columns(&schema.layout.pk_cols, &conjuncts)
    {
        let residual: Vec<BoundExpr> = conjuncts
            .iter()
            .enumerate()
            .filter(|(i, _)| !used.contains(i))
            .map(|(_, e)| e.clone())
            .collect();
        return (
            PhysicalPlan::PkMultiLookup {
                table_id: schema.id,
                prefix_exprs,
                in_exprs,
                residual_filter: combine_conjuncts(residual),
                projection,
                col_mask: u64::MAX,
                output_cols,
            },
            false,
        );
    }

    let bucket_prune = if !schema.pure_range {
        match_key_columns(&schema.layout.partition_cols, &conjuncts).map(|(k, _)| k)
    } else {
        None
    };

    if let Some(matched) =
        select_best_ordered_index(schema, &conjuncts, order_by, has_limit, bucket_prune.is_some())
    {
        let idx_def = &schema.indexes[matched.idx_pos];
        let residual: Vec<BoundExpr> = conjuncts
            .iter()
            .enumerate()
            .filter(|(i, _)| !matched.used.contains(i))
            .map(|(_, e)| e.clone())
            .collect();
        return (
            PhysicalPlan::IndexLookup {
                table_id: schema.id,
                index_id: idx_def.id,
                is_local: idx_def.kind == zenon_core::IndexKind::Local,
                bucket_prune,
                key_exprs: matched.key_exprs,
                range: matched.range,
                reverse: matched.reverse,
                limit_hint: None,
                residual_filter: combine_conjuncts(residual),
                projection,
                col_mask: u64::MAX,
                output_cols,
            },
            matched.order_satisfied,
        );
    }

    let zone_predicates: Vec<ZonePredicate> = conjuncts
        .iter()
        .filter_map(extract_zone_predicate)
        .collect();
    (
        PhysicalPlan::ParallelTableScan {
            table_id: schema.id,
            bucket_prune,
            zone_predicates,
            filter: combine_conjuncts(conjuncts),
            projection,
            needed_cols: None,
            output_cols,
        },
        false,
    )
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
        optimize::assign_join_sinks(&mut plan, JoinSink::StreamChunks, None);
        optimize::prune_scan_columns(&mut plan, None);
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

pub(super) fn plan_query_body<C: CatalogProvider>(
    catalog: &C,
    q: &QueryStmt,
    visible_ctes: &[CtePlan],
    visible_meta: &[CteScopeMeta],
) -> Result<PhysicalPlan> {
    let mut plan = bind_query_body(catalog, q, visible_ctes, visible_meta)?;
    optimize::optimize_logical(catalog, &mut plan);
    optimize::orient_joins_by_cost(catalog, &mut plan);
    optimize::assign_join_sinks(&mut plan, JoinSink::StreamChunks, None);
    optimize::prune_scan_columns(&mut plan, None);
    Ok(plan)
}

enum ResolvedFrom<'a> {
    Shortcut(PhysicalPlan),
    Source {
        scope: Scope,
        plan: PhysicalPlan,
        schema: Option<&'a TableSchema>,
        order_satisfied: bool,
    },
}

fn resolve_cte_scan(
    table_ref: &TableRef,
    visible_ctes: &[CtePlan],
) -> Option<(Scope, PhysicalPlan)> {
    let cte_idx = visible_ctes
        .iter()
        .rposition(|c| c.name.eq_ignore_ascii_case(&table_ref.name))?;
    let cte = &visible_ctes[cte_idx];
    let qual = table_ref.alias.as_deref().unwrap_or(&table_ref.name);
    let sc = Scope::from_outputs(&cte.output_cols, qual);
    let (proj, out) = sc.identity_projection();
    Some((
        sc,
        PhysicalPlan::CteScan {
            cte_idx: cte_idx as u16,
            filter: None,
            projection: proj,
            output_cols: out,
        },
    ))
}

fn resolve_table_ref<'a, C: CatalogProvider>(
    catalog: &'a C,
    table_ref: &TableRef,
    visible_ctes: &[CtePlan],
) -> Result<(Scope, PhysicalPlan, Option<&'a TableSchema>)> {
    if let Some((sc, plan)) = resolve_cte_scan(table_ref, visible_ctes) {
        return Ok((sc, plan, None));
    }
    let schema = catalog
        .table_by_name(&table_ref.name)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", table_ref.name)))?;
    let sc = Scope::from_table(schema, table_ref.alias.as_deref());
    let (proj, out) = Scope::raw_table_projection(schema);
    Ok((
        sc,
        plan_base_table_access(schema, None, proj, out),
        Some(schema),
    ))
}

fn resolve_from_source<'a, C: CatalogProvider>(
    catalog: &'a C,
    from_ref: &TableRef,
    q: &QueryStmt,
    visible_ctes: &[CtePlan],
    visible_meta: &[CteScopeMeta],
) -> Result<ResolvedFrom<'a>> {
    if let Some((scope, plan)) = resolve_cte_scan(from_ref, visible_ctes) {
        return Ok(ResolvedFrom::Source {
            scope,
            plan,
            schema: None,
            order_satisfied: false,
        });
    }
    let schema = catalog
        .table_by_name(&from_ref.name)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", from_ref.name)))?;
    let sc = Scope::from_table(schema, from_ref.alias.as_deref());
    if q.row_lock.is_none()
        && let Some(mut shortcut) = try_pre_aggregate_shortcut(schema, &sc, q)?
    {
        if q.limit.is_some() || q.offset.is_some() {
            shortcut = PhysicalPlan::Limit {
                input: Box::new(shortcut),
                limit: q.limit,
                offset: q.offset.unwrap_or(0),
            };
        }
        return Ok(ResolvedFrom::Shortcut(shortcut));
    }
    let (proj, out) = Scope::raw_table_projection(schema);
    let (plan, order_satisfied) = if q.joins.is_empty() {
        let bound_filter = match &q.filter {
            Some(f) => Some(bind_expr_with_ctes(f, &sc, visible_meta)?),
            None => None,
        };
        let is_simple_order = q.group_by.is_empty()
            && !q.distinct
            && q.having.is_none()
            && !q.projection.iter().any(|item| match item {
                SelectItem::Expr { expr, .. } => contains_agg_ast(expr),
                _ => false,
            });
        let mut order_cols = Vec::new();
        if is_simple_order && !q.order_by.is_empty() {
            let mut all_simple = true;
            for ob in &q.order_by {
                if let Ok(BoundExpr::Col { idx, .. }) =
                    bind_expr_with_ctes(&ob.expr, &sc, visible_meta)
                {
                    order_cols.push((idx, ob.desc, ob.nulls_first));
                } else {
                    all_simple = false;
                    break;
                }
            }
            if !all_simple {
                order_cols.clear();
            }
        }
        plan_base_table_access_ordered(
            schema,
            bound_filter,
            proj,
            out,
            &order_cols,
            q.limit.is_some(),
        )
    } else {
        (plan_base_table_access(schema, None, proj, out), false)
    };
    Ok(ResolvedFrom::Source {
        scope: sc,
        plan,
        schema: Some(schema),
        order_satisfied,
    })
}

fn bind_join_clause<C: CatalogProvider>(
    catalog: &C,
    join: &JoinClause,
    mut left_plan: PhysicalPlan,
    left_scope: Scope,
    left_base_schema: Option<&TableSchema>,
    visible_ctes: &[CtePlan],
    visible_meta: &[CteScopeMeta],
) -> Result<(PhysicalPlan, Scope)> {
    let left_width = left_scope.row_width;
    let (right_scope, mut right_plan, right_schema) =
        resolve_table_ref(catalog, &join.table, visible_ctes)?;

    let mut combined_scope = left_scope;
    combined_scope.extend(&right_scope);

    let bound_on = bind_expr_with_ctes(&join.on, &combined_scope, visible_meta)?;
    let mut on_conjuncts = Vec::new();
    split_conjuncts(bound_on, &mut on_conjuncts);

    let mut left_keys = Vec::new();
    let mut right_keys = Vec::new();
    let mut residual_on = Vec::new();
    let mut left_on_push = Vec::new();
    let mut right_on_push = Vec::new();
    let can_push_left_on = join.join_type == JoinType::Inner;
    let can_push_right_on = matches!(join.join_type, JoinType::Inner | JoinType::Left);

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
        let mut cols = Vec::new();
        col_indices_used(&c, &mut cols);
        if !cols.is_empty() {
            if can_push_left_on && cols.iter().all(|&i| i < left_width) {
                left_on_push.push(c);
                continue;
            }
            if can_push_right_on && cols.iter().all(|&i| i >= left_width) {
                right_on_push.push(shift_cols(&c, left_width));
                continue;
            }
        }
        residual_on.push(c);
    }

    if let Some(lp) = combine_conjuncts(left_on_push) {
        optimize::attach_filter_to_child(&mut left_plan, lp);
    }
    if let Some(rp) = combine_conjuncts(right_on_push) {
        optimize::attach_filter_to_child(&mut right_plan, rp);
    }

    let mut join_out = left_plan.output_cols().to_vec();
    join_out.extend_from_slice(right_plan.output_cols());
    let on_filter = combine_conjuncts(residual_on);
    let colocated = is_colocated(left_base_schema, right_schema, &left_keys, &right_keys);

    let joined = if colocated {
        PhysicalPlan::CoLocatedJoin {
            left: Box::new(left_plan),
            right: Box::new(right_plan),
            join_type: join.join_type,
            left_keys,
            right_keys,
            on_filter,
            build_side: JoinBuildSide::Right,
            sink: JoinSink::OrderedMaterialize,
            output_swapped: false,
            limit_hint: None,
            output_cols: join_out,
        }
    } else {
        PhysicalPlan::HashJoin {
            left: Box::new(left_plan),
            right: Box::new(right_plan),
            join_type: join.join_type,
            left_keys,
            right_keys,
            on_filter,
            build_side: JoinBuildSide::Right,
            sink: JoinSink::OrderedMaterialize,
            output_swapped: false,
            limit_hint: None,
            output_cols: join_out,
        }
    };
    Ok((joined, combined_scope))
}

fn fold_projection_into_leaf(
    base_plan: PhysicalPlan,
    proj_exprs: Vec<BoundExpr>,
    out_cols: Vec<OutputCol>,
    can_fold: bool,
    leaf_limit_hint: Option<usize>,
) -> PhysicalPlan {
    if !can_fold {
        return PhysicalPlan::Project {
            input: Box::new(base_plan),
            exprs: proj_exprs,
            output_cols: out_cols,
        };
    }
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
            col_mask: u64::MAX,
            output_cols: out_cols,
        },
        PhysicalPlan::PkMultiLookup {
            table_id,
            prefix_exprs,
            in_exprs,
            residual_filter,
            ..
        } => PhysicalPlan::PkMultiLookup {
            table_id,
            prefix_exprs,
            in_exprs,
            residual_filter,
            projection: proj_exprs,
            col_mask: u64::MAX,
            output_cols: out_cols,
        },
        PhysicalPlan::IndexLookup {
            table_id,
            index_id,
            is_local,
            bucket_prune,
            key_exprs,
            range,
            reverse,
            residual_filter,
            ..
        } => PhysicalPlan::IndexLookup {
            table_id,
            index_id,
            is_local,
            bucket_prune,
            key_exprs,
            range,
            reverse,
            limit_hint: leaf_limit_hint,
            residual_filter,
            projection: proj_exprs,
            col_mask: u64::MAX,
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
}

fn bind_query_body<C: CatalogProvider>(
    catalog: &C,
    q: &QueryStmt,
    visible_ctes: &[CtePlan],
    visible_meta: &[CteScopeMeta],
) -> Result<PhysicalPlan> {
    let Some(from_ref) = &q.from else {
        if q.row_lock.is_some() {
            return Err(ZenonError::InvalidSql(
                "FOR UPDATE/SHARE requires a FROM table".into(),
            ));
        }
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

    let (mut scope, mut base_plan, mut left_base_schema, mut order_satisfied_by_scan) =
        match resolve_from_source(catalog, from_ref, q, visible_ctes, visible_meta)? {
            ResolvedFrom::Shortcut(plan) => return Ok(plan),
            ResolvedFrom::Source {
                scope,
                plan,
                schema,
                order_satisfied,
            } => (scope, plan, schema, order_satisfied),
        };

    let pushed_filter_into_scan = q.joins.is_empty() && left_base_schema.is_some();

    for join in &q.joins {
        let (joined, combined_scope) = bind_join_clause(
            catalog,
            join,
            base_plan,
            scope,
            left_base_schema,
            visible_ctes,
            visible_meta,
        )?;
        base_plan = joined;
        scope = combined_scope;
        left_base_schema = None;
        order_satisfied_by_scan = false;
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
        if q.row_lock.is_some() {
            let Some(schema) = left_base_schema else {
                return Err(ZenonError::InvalidSql(
                    "FOR UPDATE/SHARE is only supported on a single base table".into(),
                ));
            };
            if q.distinct {
                return Err(ZenonError::InvalidSql(
                    "FOR UPDATE/SHARE is not allowed with DISTINCT".into(),
                ));
            }
            for &pk_col in &schema.layout.pk_cols {
                let col_def = &schema.cols[pk_col as usize];
                proj_exprs.push(BoundExpr::Col {
                    idx: pk_col,
                    col_type: col_def.col_type,
                });
                out_cols.push(OutputCol {
                    name: col_def.name.clone(),
                    col_type: col_def.col_type,
                });
            }
        }
        let can_push_limit_hint = !q.distinct
            && (q.order_by.is_empty() || order_satisfied_by_scan)
            && q.row_lock
                .is_none_or(|rl| rl.policy != RowLockPolicy::SkipLocked);
        let leaf_limit_hint = if can_push_limit_hint {
            q.limit.map(|l| l.saturating_add(q.offset.unwrap_or(0)))
        } else {
            None
        };
        let can_fold = q.order_by.is_empty() || order_satisfied_by_scan;
        fold_projection_into_leaf(base_plan, proj_exprs, out_cols, can_fold, leaf_limit_hint)
    };

    if q.distinct {
        plan = PhysicalPlan::Distinct {
            input: Box::new(plan),
        };
    }

    if !q.order_by.is_empty() && !order_satisfied_by_scan {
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

    if let Some(lock) = q.row_lock {
        if is_agg || !q.group_by.is_empty() {
            return Err(ZenonError::InvalidSql(
                "FOR UPDATE/SHARE is not allowed with GROUP BY or aggregates".into(),
            ));
        }
        let Some(schema) = left_base_schema else {
            return Err(ZenonError::InvalidSql(
                "FOR UPDATE/SHARE is only supported on a single base table".into(),
            ));
        };
        let pk_len = schema.layout.pk_cols.len();
        let full_cols = plan.output_cols();
        let pk_offset = full_cols.len().saturating_sub(pk_len);
        let visible_cols = full_cols[..pk_offset].to_vec();
        plan = PhysicalPlan::RowLock {
            input: Box::new(plan),
            table_id: schema.id,
            lock,
            pk_offset,
            pk_len,
            limit: q.limit,
            offset: q.offset.unwrap_or(0),
            output_cols: visible_cols,
        };
    } else if q.limit.is_some() || q.offset.is_some() {
        plan = PhysicalPlan::Limit {
            input: Box::new(plan),
            limit: q.limit,
            offset: q.offset.unwrap_or(0),
        };
    }

    Ok(plan)
}
