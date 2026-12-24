mod guard;
mod micro_cache;

use zenon_core::vocab::{fast_hash_bytes_asm, fast_hash_u64_asm};
use zenon_core::{Result, TableId, ZenonError};
use zenon_identity::PermMask;

use crate::ast::{CteBody, CteDef, DeleteStmt, InsertSource, InsertStmt, QueryStmt, UpdateStmt};
use crate::ir::{
    BoundExpr, BoundOnConflict, CteGuard, CtePlan, OuterDmlKind, OutputCol, PhysicalPlan,
    WriteCteFinal, WriteCtePipeline, WriteCteStep, WriteCteStepKind, box_record_output_cols,
};

use super::CatalogProvider;
use super::bind::plan_query_with_ctes;
use super::dml::{bind_returning, extract_exact_pk_lookup};
use super::expr::{
    CteScopeMeta, Scope, bind_expr_with_ctes, coerce_bound_for_type, expand_select_items,
};

pub(super) use guard::query_uses_wcte_pipeline;
pub use micro_cache::{
    DEFAULT_MICRO_CACHE_CAP, MicroPlanCache, MicroPlanCacheStats, compute_micro_query_hash,
};

use guard::{
    ResolvedInsertCols, apply_col_aliases, bind_on_conflict, extract_existence_guard,
    resolve_insert_columns,
};
use micro_cache::{encode_micro_shape, patch_step_from_ast};

fn add_perm(perms: &mut Vec<(TableId, PermMask)>, table_id: TableId, mask: PermMask) {
    if mask == PermMask::NONE {
        return;
    }
    if let Some(entry) = perms.iter_mut().find(|(tid, _)| *tid == table_id) {
        entry.1 |= mask;
    } else {
        perms.push((table_id, mask));
    }
}

fn collect_plan_read_perms(plan: &PhysicalPlan, perms: &mut Vec<(TableId, PermMask)>) {
    match plan {
        PhysicalPlan::PreAggregateShortcut { table_id, .. }
        | PhysicalPlan::PkPointLookup { table_id, .. }
        | PhysicalPlan::IndexLookup { table_id, .. }
        | PhysicalPlan::ParallelTableScan { table_id, .. } => {
            add_perm(perms, *table_id, PermMask::SELECT);
        }
        PhysicalPlan::WithCte { ctes, main, .. } => {
            for cte in ctes {
                collect_plan_read_perms(&cte.plan, perms);
            }
            collect_plan_read_perms(main, perms);
        }
        PhysicalPlan::HashJoin { left, right, .. }
        | PhysicalPlan::CoLocatedJoin { left, right, .. } => {
            collect_plan_read_perms(left, perms);
            collect_plan_read_perms(right, perms);
        }
        PhysicalPlan::HashAggregate { input, .. }
        | PhysicalPlan::Filter { input, .. }
        | PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Distinct { input }
        | PhysicalPlan::Sort { input, .. }
        | PhysicalPlan::Limit { input, .. }
        | PhysicalPlan::RowLock { input, .. }
        | PhysicalPlan::Explain { inner: input, .. } => {
            collect_plan_read_perms(input, perms);
        }
        PhysicalPlan::Values { .. }
        | PhysicalPlan::CteScan { .. }
        | PhysicalPlan::DmlInsert { .. }
        | PhysicalPlan::DmlUpdate { .. }
        | PhysicalPlan::DmlDelete { .. }
        | PhysicalPlan::WriteCtePipeline(_)
        | PhysicalPlan::BoxOp(_)
        | PhysicalPlan::Ddl(_)
        | PhysicalPlan::TxControl(_) => {}
    }
}

fn collect_step_perms(step: &WriteCteStep, perms: &mut Vec<(TableId, PermMask)>) {
    match &step.kind {
        WriteCteStepKind::InsertValues {
            table_id,
            on_conflict,
            ..
        }
        | WriteCteStepKind::InsertFromCte {
            table_id,
            on_conflict,
            ..
        }
        | WriteCteStepKind::InsertSelectConst {
            table_id,
            on_conflict,
            ..
        } => {
            let mask = if matches!(on_conflict, Some(BoundOnConflict::DoUpdate { .. })) {
                PermMask::INSERT | PermMask::UPDATE
            } else {
                PermMask::INSERT
            };
            add_perm(perms, *table_id, mask);
        }
        WriteCteStepKind::InsertFromQuery {
            table_id,
            input,
            on_conflict,
            ..
        } => {
            let mask = if matches!(on_conflict, Some(BoundOnConflict::DoUpdate { .. })) {
                PermMask::INSERT | PermMask::UPDATE
            } else {
                PermMask::INSERT
            };
            add_perm(perms, *table_id, mask);
            collect_plan_read_perms(input, perms);
        }
        WriteCteStepKind::Update { table_id, .. } => {
            add_perm(perms, *table_id, PermMask::UPDATE);
        }
        WriteCteStepKind::Delete { table_id, .. } => {
            add_perm(perms, *table_id, PermMask::DELETE);
        }
        WriteCteStepKind::SelectCte { plan } => {
            collect_plan_read_perms(plan, perms);
        }
        WriteCteStepKind::BoxPop { .. }
        | WriteCteStepKind::BoxClaim { .. }
        | WriteCteStepKind::BoxPushFromCte { .. } => {}
    }
}

pub(super) fn plan_write_cte_pipeline<C: CatalogProvider>(
    catalog: &C,
    q: &QueryStmt,
    mut micro_cache: Option<&mut MicroPlanCache>,
) -> Result<PhysicalPlan> {
    let schema_epoch = catalog.schema_epoch();
    let ns_id = catalog.namespace_id();

    let mut steps = Vec::with_capacity(q.ctes.len());
    let mut visible_meta: Vec<CteScopeMeta> = Vec::with_capacity(q.ctes.len());
    let mut visible_plans: Vec<CtePlan> = Vec::with_capacity(q.ctes.len());
    let mut required_perms: Vec<(TableId, PermMask)> = Vec::new();
    let mut micro_cache_hits = 0u32;

    for (i, cte) in q.ctes.iter().enumerate() {
        let cte_idx = i as u16;
        let visible_names: Vec<&str> = visible_meta.iter().map(|c| c.name.as_str()).collect();
        let mut shape_sig = Vec::with_capacity(128);
        encode_micro_shape(
            ns_id,
            &cte.body,
            &cte.col_aliases,
            &visible_names,
            &mut shape_sig,
        );
        let micro_hash = fast_hash_u64_asm(fast_hash_bytes_asm(&shape_sig));

        let mut cached_step = None;
        if let Some(cache) = micro_cache.as_deref_mut()
            && let Some(mut tpl) = cache.lookup(micro_hash, &shape_sig, schema_epoch)
        {
            tpl.cte_idx = cte_idx;
            tpl.cte_name = cte.name.clone();
            if patch_step_from_ast(catalog, &mut tpl, &cte.body, &visible_meta).is_ok() {
                micro_cache_hits += 1;
                cached_step = Some(tpl);
            }
        }

        let step = match cached_step {
            Some(s) => s,
            None => {
                let built = compile_cte_step(
                    catalog,
                    cte,
                    cte_idx,
                    micro_hash,
                    &visible_meta,
                    &visible_plans,
                )?;
                if let Some(cache) = micro_cache.as_deref_mut()
                    && is_cacheable_step(&built)
                {
                    cache.insert(micro_hash, shape_sig, built.clone(), schema_epoch);
                }
                built
            }
        };

        collect_step_perms(&step, &mut required_perms);

        let meta = CteScopeMeta {
            name: cte.name.clone(),
            output_cols: step.output_cols.clone(),
        };
        visible_meta.push(meta);
        visible_plans.push(CtePlan {
            name: cte.name.clone(),
            plan: PhysicalPlan::Values {
                rows: Vec::new(),
                output_cols: step.output_cols.clone(),
            },
            output_cols: step.output_cols.clone(),
        });
        steps.push(step);
    }

    let final_query_stmt = QueryStmt {
        ctes: Vec::new(),
        distinct: q.distinct,
        projection: q.projection.clone(),
        from: q.from.clone(),
        joins: q.joins.clone(),
        filter: q.filter.clone(),
        group_by: q.group_by.clone(),
        having: q.having.clone(),
        order_by: q.order_by.clone(),
        limit: q.limit,
        offset: q.offset,
        row_lock: q.row_lock,
    };
    let final_plan =
        plan_query_with_ctes(catalog, &final_query_stmt, &visible_plans, &visible_meta)?;
    collect_plan_read_perms(&final_plan, &mut required_perms);
    required_perms.sort_by_key(|(tid, _)| tid.0);

    let output_cols = final_plan.output_cols().to_vec();
    Ok(PhysicalPlan::WriteCtePipeline(WriteCtePipeline {
        steps,
        final_query: WriteCteFinal {
            plan: Box::new(final_plan),
            output_cols: output_cols.clone(),
        },
        required_perms,
        output_cols,
        micro_cache_hits,
        outer_dml: None,
    }))
}

pub(super) fn plan_with_dml<C: CatalogProvider>(
    catalog: &C,
    ctes: &[CteDef],
    target: &CteBody,
    mut micro_cache: Option<&mut MicroPlanCache>,
) -> Result<PhysicalPlan> {
    let schema_epoch = catalog.schema_epoch();
    let ns_id = catalog.namespace_id();

    let mut steps = Vec::with_capacity(ctes.len() + 1);
    let mut visible_meta: Vec<CteScopeMeta> = Vec::with_capacity(ctes.len() + 1);
    let mut visible_plans: Vec<CtePlan> = Vec::with_capacity(ctes.len() + 1);
    let mut required_perms: Vec<(TableId, PermMask)> = Vec::new();
    let mut micro_cache_hits = 0u32;

    for (i, cte) in ctes.iter().enumerate() {
        let cte_idx = i as u16;
        let visible_names: Vec<&str> = visible_meta.iter().map(|c| c.name.as_str()).collect();
        let mut shape_sig = Vec::with_capacity(128);
        encode_micro_shape(
            ns_id,
            &cte.body,
            &cte.col_aliases,
            &visible_names,
            &mut shape_sig,
        );
        let micro_hash = fast_hash_u64_asm(fast_hash_bytes_asm(&shape_sig));

        let mut cached_step = None;
        if let Some(cache) = micro_cache.as_deref_mut()
            && let Some(mut tpl) = cache.lookup(micro_hash, &shape_sig, schema_epoch)
        {
            tpl.cte_idx = cte_idx;
            tpl.cte_name = cte.name.clone();
            if patch_step_from_ast(catalog, &mut tpl, &cte.body, &visible_meta).is_ok() {
                micro_cache_hits += 1;
                cached_step = Some(tpl);
            }
        }

        let step = match cached_step {
            Some(s) => s,
            None => {
                let built = compile_cte_step(
                    catalog,
                    cte,
                    cte_idx,
                    micro_hash,
                    &visible_meta,
                    &visible_plans,
                )?;
                if let Some(cache) = micro_cache.as_deref_mut()
                    && is_cacheable_step(&built)
                {
                    cache.insert(micro_hash, shape_sig, built.clone(), schema_epoch);
                }
                built
            }
        };

        collect_step_perms(&step, &mut required_perms);
        visible_meta.push(CteScopeMeta {
            name: cte.name.clone(),
            output_cols: step.output_cols.clone(),
        });
        visible_plans.push(CtePlan {
            name: cte.name.clone(),
            plan: PhysicalPlan::Values {
                rows: Vec::new(),
                output_cols: step.output_cols.clone(),
            },
            output_cols: step.output_cols.clone(),
        });
        steps.push(step);
    }

    let outer_idx = steps.len() as u16;
    let outer_cte = CteDef {
        name: "__wcte_outer".into(),
        col_aliases: Vec::new(),
        body: target.clone(),
    };
    let outer_step = compile_cte_step(
        catalog,
        &outer_cte,
        outer_idx,
        0,
        &visible_meta,
        &visible_plans,
    )?;
    collect_step_perms(&outer_step, &mut required_perms);
    required_perms.sort_by_key(|(tid, _)| tid.0);

    let output_cols = outer_step.output_cols.clone();
    let final_plan = if output_cols.is_empty() {
        PhysicalPlan::Values {
            rows: Vec::new(),
            output_cols: Vec::new(),
        }
    } else {
        let proj: Vec<BoundExpr> = output_cols
            .iter()
            .enumerate()
            .map(|(i, c)| BoundExpr::Col {
                idx: i as u16,
                col_type: c.col_type,
            })
            .collect();
        PhysicalPlan::CteScan {
            cte_idx: outer_idx,
            filter: None,
            projection: proj,
            output_cols: output_cols.clone(),
        }
    };
    steps.push(outer_step);

    let outer_kind = match target {
        CteBody::Insert(_) => OuterDmlKind::Insert,
        CteBody::Update(_) => OuterDmlKind::Update,
        CteBody::Delete(_) => OuterDmlKind::Delete,
        CteBody::BoxPop { .. } | CteBody::BoxClaim { .. } | CteBody::BoxPushFromCte { .. } => {
            OuterDmlKind::BoxOp
        }
        CteBody::Query(_) => {
            return Err(ZenonError::InvalidSql(
                "WITH DML target must be INSERT, UPDATE, DELETE, or BOX".into(),
            ));
        }
    };

    Ok(PhysicalPlan::WriteCtePipeline(WriteCtePipeline {
        steps,
        final_query: WriteCteFinal {
            plan: Box::new(final_plan),
            output_cols: output_cols.clone(),
        },
        required_perms,
        output_cols,
        micro_cache_hits,
        outer_dml: Some(outer_kind),
    }))
}

#[inline]
fn is_cacheable_step(step: &WriteCteStep) -> bool {
    !matches!(
        step.kind,
        WriteCteStepKind::InsertFromQuery { .. }
            | WriteCteStepKind::SelectCte { .. }
            | WriteCteStepKind::BoxPop { .. }
            | WriteCteStepKind::BoxClaim { .. }
            | WriteCteStepKind::BoxPushFromCte { .. }
    )
}

fn compile_cte_step<C: CatalogProvider>(
    catalog: &C,
    cte: &CteDef,
    cte_idx: u16,
    micro_hash: u64,
    visible_meta: &[CteScopeMeta],
    visible_plans: &[CtePlan],
) -> Result<WriteCteStep> {
    match &cte.body {
        CteBody::Insert(ins) => compile_insert_step(
            catalog,
            cte,
            ins,
            cte_idx,
            micro_hash,
            visible_meta,
            visible_plans,
        ),
        CteBody::Update(upd) => {
            compile_update_step(catalog, cte, upd, cte_idx, micro_hash, visible_meta)
        }
        CteBody::Delete(del) => {
            compile_delete_step(catalog, cte, del, cte_idx, micro_hash, visible_meta)
        }
        CteBody::Query(subq) => {
            let plan = plan_query_with_ctes(catalog, subq, visible_plans, visible_meta)?;
            let mut output_cols = plan.output_cols().to_vec();
            apply_col_aliases(&cte.name, &cte.col_aliases, &mut output_cols)?;
            Ok(WriteCteStep {
                cte_idx,
                cte_name: cte.name.clone(),
                guard: CteGuard::Always,
                micro_hash,
                kind: WriteCteStepKind::SelectCte {
                    plan: Box::new(plan),
                },
                output_cols,
            })
        }
        CteBody::BoxPop { box_name, limit } => {
            let mut output_cols = box_record_output_cols();
            apply_col_aliases(&cte.name, &cte.col_aliases, &mut output_cols)?;
            Ok(WriteCteStep {
                cte_idx,
                cte_name: cte.name.clone(),
                guard: CteGuard::Always,
                micro_hash,
                kind: WriteCteStepKind::BoxPop {
                    box_name: box_name.clone(),
                    limit: *limit,
                },
                output_cols,
            })
        }
        CteBody::BoxClaim {
            box_name,
            limit,
            lease_ms,
        } => {
            let mut output_cols = box_record_output_cols();
            apply_col_aliases(&cte.name, &cte.col_aliases, &mut output_cols)?;
            Ok(WriteCteStep {
                cte_idx,
                cte_name: cte.name.clone(),
                guard: CteGuard::Always,
                micro_hash,
                kind: WriteCteStepKind::BoxClaim {
                    box_name: box_name.clone(),
                    limit: *limit,
                    lease_ms: *lease_ms,
                },
                output_cols,
            })
        }
        CteBody::BoxPushFromCte {
            box_name,
            from_cte,
            key_expr,
            payload_expr,
        } => {
            let src_idx = visible_meta
                .iter()
                .rposition(|c| c.name.eq_ignore_ascii_case(from_cte))
                .ok_or_else(|| {
                    ZenonError::NotFound(format!("CTE '{from_cte}' not found for BOX PUSH"))
                })?;
            let src_meta = &visible_meta[src_idx];
            let scope = Scope::from_outputs(&src_meta.output_cols, &src_meta.name);
            let bound_key = bind_expr_with_ctes(key_expr, &scope, visible_meta)?;
            let bound_payload = bind_expr_with_ctes(payload_expr, &scope, visible_meta)?;
            let mut output_cols = vec![
                OutputCol {
                    name: "seq".into(),
                    col_type: zenon_core::ColType::Int64,
                },
                OutputCol {
                    name: "key".into(),
                    col_type: zenon_core::ColType::Bytes,
                },
            ];
            apply_col_aliases(&cte.name, &cte.col_aliases, &mut output_cols)?;
            Ok(WriteCteStep {
                cte_idx,
                cte_name: cte.name.clone(),
                guard: CteGuard::Always,
                micro_hash,
                kind: WriteCteStepKind::BoxPushFromCte {
                    box_name: box_name.clone(),
                    src_cte_idx: src_idx as u16,
                    key_expr: bound_key,
                    payload_expr: bound_payload,
                },
                output_cols,
            })
        }
    }
}

fn compile_insert_step<C: CatalogProvider>(
    catalog: &C,
    cte: &CteDef,
    ins: &InsertStmt,
    cte_idx: u16,
    micro_hash: u64,
    visible_meta: &[CteScopeMeta],
    visible_plans: &[CtePlan],
) -> Result<WriteCteStep> {
    let schema = catalog
        .table_by_name(&ins.table)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", ins.table)))?;
    let ResolvedInsertCols {
        col_indices,
        explicit_len,
        auto_cols,
    } = resolve_insert_columns(schema, &ins.columns)?;
    let table_scope = Scope::from_table(schema, None);
    let on_conflict = bind_on_conflict(schema, &table_scope, &ins.on_conflict, visible_meta)?;
    let (returning, mut output_cols) = bind_returning(&ins.returning, &table_scope)?;
    apply_col_aliases(&cte.name, &cte.col_aliases, &mut output_cols)?;

    match &ins.source {
        InsertSource::Values(raw_rows) => {
            let empty_scope = Scope::default();
            let mut rows = Vec::with_capacity(raw_rows.len());
            for raw_row in raw_rows {
                if raw_row.len() != explicit_len {
                    return Err(ZenonError::InvalidSql(format!(
                        "INSERT value count {} does not match column count {}",
                        raw_row.len(),
                        explicit_len
                    )));
                }
                let mut b_row = Vec::with_capacity(col_indices.len());
                for (i, expr) in raw_row.iter().enumerate() {
                    let mut b = bind_expr_with_ctes(expr, &empty_scope, visible_meta)?;
                    coerce_bound_for_type(&mut b, schema.cols[col_indices[i] as usize].col_type)?;
                    b_row.push(b);
                }
                for &(_, kind) in &auto_cols {
                    b_row.push(BoundExpr::AutoId(kind));
                }
                rows.push(b_row);
            }
            Ok(WriteCteStep {
                cte_idx,
                cte_name: cte.name.clone(),
                guard: CteGuard::Always,
                micro_hash,
                kind: WriteCteStepKind::InsertValues {
                    table_id: schema.id,
                    col_indices,
                    rows,
                    on_conflict,
                    returning,
                },
                output_cols,
            })
        }
        InsertSource::Query(subq) => {
            let (explicit_guard, residual_filter_ast) =
                extract_existence_guard(subq.filter.as_ref(), visible_meta);

            if subq.from.is_none()
                && subq.joins.is_empty()
                && subq.group_by.is_empty()
                && subq.having.is_none()
            {
                let empty_scope = Scope::default();
                let expanded = expand_select_items(&subq.projection, &empty_scope)?;
                if expanded.len() != explicit_len {
                    return Err(ZenonError::InvalidSql(format!(
                        "INSERT SELECT column count {} does not match target column count {}",
                        expanded.len(),
                        explicit_len
                    )));
                }
                let mut row_exprs = Vec::with_capacity(col_indices.len());
                for (i, (expr, _)) in expanded.iter().enumerate() {
                    let mut b = bind_expr_with_ctes(expr, &empty_scope, visible_meta)?;
                    coerce_bound_for_type(&mut b, schema.cols[col_indices[i] as usize].col_type)?;
                    row_exprs.push(b);
                }
                for &(_, kind) in &auto_cols {
                    row_exprs.push(BoundExpr::AutoId(kind));
                }
                let filter = match &residual_filter_ast {
                    Some(f) => Some(bind_expr_with_ctes(f, &empty_scope, visible_meta)?),
                    None => None,
                };
                return Ok(WriteCteStep {
                    cte_idx,
                    cte_name: cte.name.clone(),
                    guard: explicit_guard,
                    micro_hash,
                    kind: WriteCteStepKind::InsertSelectConst {
                        table_id: schema.id,
                        col_indices,
                        row_exprs,
                        filter,
                        on_conflict,
                        returning,
                    },
                    output_cols,
                });
            }

            if let Some(from_ref) = &subq.from
                && subq.joins.is_empty()
                && subq.group_by.is_empty()
                && subq.having.is_none()
                && !subq.distinct
                && subq.order_by.is_empty()
                && subq.limit.is_none()
                && subq.offset.is_none()
                && let Some(src_idx) = visible_meta
                    .iter()
                    .rposition(|c| c.name.eq_ignore_ascii_case(&from_ref.name))
            {
                let qual = from_ref.alias.as_deref().unwrap_or(&from_ref.name);
                let src_scope = Scope::from_outputs(&visible_meta[src_idx].output_cols, qual);
                let expanded = expand_select_items(&subq.projection, &src_scope)?;
                if expanded.len() != explicit_len {
                    return Err(ZenonError::InvalidSql(format!(
                        "INSERT SELECT column count {} does not match target column count {}",
                        expanded.len(),
                        explicit_len
                    )));
                }
                let mut select_exprs = Vec::with_capacity(explicit_len);
                for (i, (expr, _)) in expanded.iter().enumerate() {
                    let mut b = bind_expr_with_ctes(expr, &src_scope, visible_meta)?;
                    coerce_bound_for_type(&mut b, schema.cols[col_indices[i] as usize].col_type)?;
                    select_exprs.push(b);
                }
                let filter = match &residual_filter_ast {
                    Some(f) => Some(bind_expr_with_ctes(f, &src_scope, visible_meta)?),
                    None => None,
                };
                let guard = if explicit_guard != CteGuard::Always {
                    explicit_guard
                } else {
                    CteGuard::RequiresNonEmpty(src_idx as u16)
                };
                return Ok(WriteCteStep {
                    cte_idx,
                    cte_name: cte.name.clone(),
                    guard,
                    micro_hash,
                    kind: WriteCteStepKind::InsertFromCte {
                        table_id: schema.id,
                        src_cte_idx: src_idx as u16,
                        col_indices: col_indices[..explicit_len].to_vec(),
                        select_exprs,
                        filter,
                        auto_cols,
                        on_conflict,
                        returning,
                    },
                    output_cols,
                });
            }

            let mut stripped_q = (**subq).clone();
            stripped_q.filter = residual_filter_ast;
            let input_plan =
                plan_query_with_ctes(catalog, &stripped_q, visible_plans, visible_meta)?;
            if input_plan.output_cols().len() != explicit_len {
                return Err(ZenonError::InvalidSql(format!(
                    "INSERT SELECT column count {} does not match target column count {}",
                    input_plan.output_cols().len(),
                    explicit_len
                )));
            }
            Ok(WriteCteStep {
                cte_idx,
                cte_name: cte.name.clone(),
                guard: explicit_guard,
                micro_hash,
                kind: WriteCteStepKind::InsertFromQuery {
                    table_id: schema.id,
                    col_indices: col_indices[..explicit_len].to_vec(),
                    auto_cols,
                    input: Box::new(input_plan),
                    on_conflict,
                    returning,
                },
                output_cols,
            })
        }
    }
}

fn compile_update_step<C: CatalogProvider>(
    catalog: &C,
    cte: &CteDef,
    upd: &UpdateStmt,
    cte_idx: u16,
    micro_hash: u64,
    visible_meta: &[CteScopeMeta],
) -> Result<WriteCteStep> {
    let schema = catalog
        .table_by_name(&upd.table)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", upd.table)))?;
    let mut scope = Scope::from_table(schema, None);

    let from_cte_idx = if let Some(from_ref) = &upd.from {
        let Some(idx) = visible_meta
            .iter()
            .rposition(|c| c.name.eq_ignore_ascii_case(&from_ref.name))
        else {
            return Err(ZenonError::InvalidSql(format!(
                "UPDATE FROM '{}' must reference a preceding CTE",
                from_ref.name
            )));
        };
        let qual = from_ref.alias.as_deref().unwrap_or(&from_ref.name);
        let cte_scope = Scope::from_outputs(&visible_meta[idx].output_cols, qual);
        scope.extend(&cte_scope);
        Some(idx as u16)
    } else {
        None
    };

    let mut assignments = Vec::with_capacity(upd.assignments.len());
    for (col_name, expr) in &upd.assignments {
        let idx = schema
            .col_index(col_name)
            .ok_or_else(|| ZenonError::InvalidSql(format!("unknown column '{col_name}'")))?;
        let mut b = bind_expr_with_ctes(expr, &scope, visible_meta)?;
        coerce_bound_for_type(&mut b, schema.cols[idx].col_type)?;
        assignments.push((idx as u16, b));
    }

    let (explicit_guard, residual_filter_ast) =
        extract_existence_guard(upd.filter.as_ref(), visible_meta);
    let filter = match &residual_filter_ast {
        Some(f) => Some(bind_expr_with_ctes(f, &scope, visible_meta)?),
        None => None,
    };
    let pk_lookup = if from_cte_idx.is_none() {
        extract_exact_pk_lookup(schema, filter.as_ref())
    } else {
        None
    };
    let (returning, mut output_cols) = bind_returning(&upd.returning, &scope)?;
    apply_col_aliases(&cte.name, &cte.col_aliases, &mut output_cols)?;

    let guard = if explicit_guard != CteGuard::Always {
        explicit_guard
    } else if let Some(src_idx) = from_cte_idx {
        CteGuard::RequiresNonEmpty(src_idx)
    } else {
        CteGuard::Always
    };

    Ok(WriteCteStep {
        cte_idx,
        cte_name: cte.name.clone(),
        guard,
        micro_hash,
        kind: WriteCteStepKind::Update {
            table_id: schema.id,
            from_cte_idx,
            assignments,
            filter,
            pk_lookup,
            returning,
        },
        output_cols,
    })
}

fn compile_delete_step<C: CatalogProvider>(
    catalog: &C,
    cte: &CteDef,
    del: &DeleteStmt,
    cte_idx: u16,
    micro_hash: u64,
    visible_meta: &[CteScopeMeta],
) -> Result<WriteCteStep> {
    let schema = catalog
        .table_by_name(&del.table)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", del.table)))?;
    let scope = Scope::from_table(schema, None);

    let (guard, residual_filter_ast) = extract_existence_guard(del.filter.as_ref(), visible_meta);
    let filter = match &residual_filter_ast {
        Some(f) => Some(bind_expr_with_ctes(f, &scope, visible_meta)?),
        None => None,
    };
    let pk_lookup = extract_exact_pk_lookup(schema, filter.as_ref());
    let (returning, mut output_cols) = bind_returning(&del.returning, &scope)?;
    apply_col_aliases(&cte.name, &cte.col_aliases, &mut output_cols)?;

    Ok(WriteCteStep {
        cte_idx,
        cte_name: cte.name.clone(),
        guard,
        micro_hash,
        kind: WriteCteStepKind::Delete {
            table_id: schema.id,
            filter,
            pk_lookup,
            returning,
        },
        output_cols,
    })
}
