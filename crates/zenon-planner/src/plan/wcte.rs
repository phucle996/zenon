use zenon_core::vocab::{KeywordId, fast_hash_bytes};
use zenon_core::{ColType, Result, TableId, Value, ZenonError};
use zenon_identity::PermMask;

use crate::sql::ast::{
    BinOpAst, CteBody, CteDef, DeleteStmt, Expr, InsertSource, InsertStmt, LiteralAst,
    OnConflictAction, OnConflictClause, QueryStmt, SelectItem, UnaryOpAst, UpdateStmt,
};
use super::ir::{
    BoundExpr, BoundOnConflict, CteGuard, CtePlan, OuterDmlKind, OutputCol, ParamIdx,
    PhysicalPlan, WriteCteFinal, WriteCtePipeline, WriteCteStep, WriteCteStepKind,
    box_record_output_cols,
};
use super::CatalogProvider;
use super::bind::{
    CteScopeMeta, Scope, bind_expr_with_ctes, coerce_bound_for_type, expand_select_items,
    plan_query_body, plan_query_with_ctes,
};
use super::dml::{
    bind_insert_values, bind_on_conflict, bind_returning, plan_dml_access,
    plan_dml_from_cte_access, resolve_insert_columns,
};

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
        | PhysicalPlan::PkMultiLookup { table_id, .. }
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

struct CompiledWcteSteps {
    steps: Vec<WriteCteStep>,
    visible_meta: Vec<CteScopeMeta>,
    visible_plans: Vec<CtePlan>,
    required_perms: Vec<(TableId, PermMask)>,
    micro_cache_hits: u32,
}

fn compile_wcte_steps<C: CatalogProvider>(
    catalog: &C,
    ctes: &[CteDef],
    extra_cap: usize,
    mut micro_cache: Option<&mut MicroPlanCache>,
) -> Result<CompiledWcteSteps> {
    let schema_epoch = catalog.schema_epoch();
    let ns_id = catalog.namespace_id();
    let cap = ctes.len() + extra_cap;

    let mut steps = Vec::with_capacity(cap);
    let mut visible_meta: Vec<CteScopeMeta> = Vec::with_capacity(cap);
    let mut visible_plans: Vec<CtePlan> = Vec::with_capacity(cap);
    let mut visible_names: Vec<&str> = Vec::with_capacity(ctes.len());
    let mut required_perms: Vec<(TableId, PermMask)> = Vec::new();
    let mut shape_sig = Vec::with_capacity(128);
    let mut micro_cache_hits = 0u32;

    for (i, cte) in ctes.iter().enumerate() {
        let cte_idx = i as u16;
        shape_sig.clear();
        encode_micro_shape(
            ns_id,
            &cte.body,
            &cte.col_aliases,
            &visible_names,
            &mut shape_sig,
        );
        let micro_hash = fast_hash_bytes(&shape_sig);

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
                    cache.insert(micro_hash, shape_sig.clone(), built.clone(), schema_epoch);
                }
                built
            }
        };

        collect_step_perms(&step, &mut required_perms);
        visible_names.push(cte.name.as_str());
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

    Ok(CompiledWcteSteps {
        steps,
        visible_meta,
        visible_plans,
        required_perms,
        micro_cache_hits,
    })
}

pub(super) fn plan_write_cte_pipeline<C: CatalogProvider>(
    catalog: &C,
    q: &QueryStmt,
    micro_cache: Option<&mut MicroPlanCache>,
) -> Result<PhysicalPlan> {
    let mut compiled = compile_wcte_steps(catalog, &q.ctes, 0, micro_cache)?;
    let final_plan = plan_query_body(catalog, q, &compiled.visible_plans, &compiled.visible_meta)?;
    collect_plan_read_perms(&final_plan, &mut compiled.required_perms);
    compiled.required_perms.sort_by_key(|(tid, _)| tid.0);

    let output_cols = final_plan.output_cols().to_vec();
    Ok(PhysicalPlan::WriteCtePipeline(WriteCtePipeline {
        steps: compiled.steps,
        final_query: WriteCteFinal {
            plan: Box::new(final_plan),
            output_cols: output_cols.clone(),
        },
        required_perms: compiled.required_perms,
        output_cols,
        micro_cache_hits: compiled.micro_cache_hits,
        outer_dml: None,
    }))
}

pub(super) fn plan_with_dml<C: CatalogProvider>(
    catalog: &C,
    ctes: &[CteDef],
    target: &CteBody,
    micro_cache: Option<&mut MicroPlanCache>,
) -> Result<PhysicalPlan> {
    let mut compiled = compile_wcte_steps(catalog, ctes, 1, micro_cache)?;

    let outer_idx = compiled.steps.len() as u16;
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
        &compiled.visible_meta,
        &compiled.visible_plans,
    )?;
    collect_step_perms(&outer_step, &mut compiled.required_perms);
    compiled.required_perms.sort_by_key(|(tid, _)| tid.0);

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
    compiled.steps.push(outer_step);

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
        steps: compiled.steps,
        final_query: WriteCteFinal {
            plan: Box::new(final_plan),
            output_cols: output_cols.clone(),
        },
        required_perms: compiled.required_perms,
        output_cols,
        micro_cache_hits: compiled.micro_cache_hits,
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
    let resolved = resolve_insert_columns(schema, &ins.columns)?;
    let table_scope = Scope::from_table(schema, None);
    let on_conflict = bind_on_conflict(schema, &table_scope, &ins.on_conflict, visible_meta)?;
    let (returning, mut output_cols) = bind_returning(&ins.returning, &table_scope)?;
    apply_col_aliases(&cte.name, &cte.col_aliases, &mut output_cols)?;

    match &ins.source {
        InsertSource::Values(raw_rows) => {
            let rows = bind_insert_values(schema, raw_rows, &resolved, visible_meta)?;
            Ok(WriteCteStep {
                cte_idx,
                cte_name: cte.name.clone(),
                guard: CteGuard::Always,
                micro_hash,
                kind: WriteCteStepKind::InsertValues {
                    table_id: schema.id,
                    col_indices: resolved.col_indices,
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
                if expanded.len() != resolved.explicit_len {
                    return Err(ZenonError::InvalidSql(format!(
                        "INSERT SELECT column count {} does not match target column count {}",
                        expanded.len(),
                        resolved.explicit_len
                    )));
                }
                let mut row_exprs = Vec::with_capacity(resolved.col_indices.len());
                for (i, (expr, _)) in expanded.iter().enumerate() {
                    let mut b = bind_expr_with_ctes(expr, &empty_scope, visible_meta)?;
                    coerce_bound_for_type(
                        &mut b,
                        schema.cols[resolved.col_indices[i] as usize].col_type,
                    )?;
                    row_exprs.push(b);
                }
                for &(_, kind) in &resolved.auto_cols {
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
                        col_indices: resolved.col_indices,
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
                if expanded.len() != resolved.explicit_len {
                    return Err(ZenonError::InvalidSql(format!(
                        "INSERT SELECT column count {} does not match target column count {}",
                        expanded.len(),
                        resolved.explicit_len
                    )));
                }
                let mut select_exprs = Vec::with_capacity(resolved.explicit_len);
                for (i, (expr, _)) in expanded.iter().enumerate() {
                    let mut b = bind_expr_with_ctes(expr, &src_scope, visible_meta)?;
                    coerce_bound_for_type(
                        &mut b,
                        schema.cols[resolved.col_indices[i] as usize].col_type,
                    )?;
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
                        col_indices: resolved.col_indices[..resolved.explicit_len].to_vec(),
                        select_exprs,
                        filter,
                        auto_cols: resolved.auto_cols,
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
            if input_plan.output_cols().len() != resolved.explicit_len {
                return Err(ZenonError::InvalidSql(format!(
                    "INSERT SELECT column count {} does not match target column count {}",
                    input_plan.output_cols().len(),
                    resolved.explicit_len
                )));
            }
            Ok(WriteCteStep {
                cte_idx,
                cte_name: cte.name.clone(),
                guard: explicit_guard,
                micro_hash,
                kind: WriteCteStepKind::InsertFromQuery {
                    table_id: schema.id,
                    col_indices: resolved.col_indices[..resolved.explicit_len].to_vec(),
                    auto_cols: resolved.auto_cols,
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
    let access = if from_cte_idx.is_none() {
        plan_dml_access(schema, filter.as_ref())
    } else {
        plan_dml_from_cte_access(schema, filter.as_ref())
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
            access,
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
    let access = plan_dml_access(schema, filter.as_ref());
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
            access,
            returning,
        },
        output_cols,
    })
}

pub(super) fn query_uses_wcte_pipeline(q: &QueryStmt) -> bool {
    if q.ctes.is_empty() {
        return false;
    }
    q.ctes.iter().any(|c| !matches!(c.body, CteBody::Query(_))) || query_contains_subquery_expr(q)
}

fn query_contains_subquery_expr(q: &QueryStmt) -> bool {
    q.projection.iter().any(|item| match item {
        SelectItem::Expr { expr, .. } => expr_has_subquery(expr),
        _ => false,
    }) || q.filter.as_ref().is_some_and(expr_has_subquery)
}

fn expr_has_subquery(expr: &Expr) -> bool {
    match expr {
        Expr::Exists { .. } | Expr::ScalarSubquery(_) => true,
        Expr::Literal(_) | Expr::Param(_) | Expr::Column { .. } => false,
        Expr::Binary { left, right, .. } => expr_has_subquery(left) || expr_has_subquery(right),
        Expr::Unary { expr, .. } | Expr::IsNull { expr, .. } | Expr::Cast { expr, .. } => {
            expr_has_subquery(expr)
        }
        Expr::InList { expr, list, .. } => {
            expr_has_subquery(expr) || list.iter().any(expr_has_subquery)
        }
        Expr::Between { expr, lo, hi, .. } => {
            expr_has_subquery(expr) || expr_has_subquery(lo) || expr_has_subquery(hi)
        }
        Expr::Like { expr, pattern, .. } => expr_has_subquery(expr) || expr_has_subquery(pattern),
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand.as_ref().is_some_and(|e| expr_has_subquery(e))
                || when_then
                    .iter()
                    .any(|(w, t)| expr_has_subquery(w) || expr_has_subquery(t))
                || else_expr.as_ref().is_some_and(|e| expr_has_subquery(e))
        }
        Expr::Aggregate { arg, .. } => arg.as_ref().is_some_and(|a| expr_has_subquery(a)),
        Expr::Function { args, .. } => args.iter().any(expr_has_subquery),
    }
}

fn split_ast_conjuncts<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    if let Expr::Binary {
        op: BinOpAst::And,
        left,
        right,
    } = expr
    {
        split_ast_conjuncts(left, out);
        split_ast_conjuncts(right, out);
    } else {
        out.push(expr);
    }
}

fn combine_ast_conjuncts(mut exprs: Vec<Expr>) -> Option<Expr> {
    if exprs.is_empty() {
        return None;
    }
    let mut acc = exprs.remove(0);
    for e in exprs {
        acc = Expr::Binary {
            op: BinOpAst::And,
            left: Box::new(acc),
            right: Box::new(e),
        };
    }
    Some(acc)
}

fn match_pure_cte_exists(expr: &Expr, visible_ctes: &[CteScopeMeta]) -> Option<CteGuard> {
    let (query, negated) = match expr {
        Expr::Exists { query, negated } => (query.as_ref(), *negated),
        Expr::Unary {
            op: UnaryOpAst::Not,
            expr: inner,
        } => match inner.as_ref() {
            Expr::Exists { query, negated } => (query.as_ref(), !*negated),
            _ => return None,
        },
        _ => return None,
    };
    if !query.joins.is_empty()
        || query.filter.is_some()
        || !query.group_by.is_empty()
        || query.having.is_some()
    {
        return None;
    }
    let from = query.from.as_ref()?;
    let cte_idx = visible_ctes
        .iter()
        .rposition(|c| c.name.eq_ignore_ascii_case(&from.name))?;
    if negated {
        Some(CteGuard::RequiresEmpty(cte_idx as u16))
    } else {
        Some(CteGuard::RequiresNonEmpty(cte_idx as u16))
    }
}

pub(super) fn extract_existence_guard(
    filter: Option<&Expr>,
    visible_ctes: &[CteScopeMeta],
) -> (CteGuard, Option<Expr>) {
    let Some(f) = filter else {
        return (CteGuard::Always, None);
    };
    let mut conjuncts = Vec::new();
    split_ast_conjuncts(f, &mut conjuncts);
    let mut guard = CteGuard::Always;
    let mut residual = Vec::new();
    for c in conjuncts {
        if guard == CteGuard::Always
            && let Some(g) = match_pure_cte_exists(c, visible_ctes)
        {
            guard = g;
            continue;
        }
        residual.push(c.clone());
    }
    (guard, combine_ast_conjuncts(residual))
}

pub(super) fn apply_col_aliases(
    cte_name: &str,
    col_aliases: &[String],
    out_cols: &mut [OutputCol],
) -> Result<()> {
    if col_aliases.is_empty() {
        return Ok(());
    }
    if col_aliases.len() != out_cols.len() {
        return Err(ZenonError::InvalidSql(format!(
            "CTE '{cte_name}' column alias count mismatch"
        )));
    }
    for (c, alias) in out_cols.iter_mut().zip(col_aliases.iter()) {
        c.name = alias.clone();
    }
    Ok(())
}

pub const DEFAULT_MICRO_CACHE_CAP: usize = 256;
const MICRO_CACHE_MAX_PROBES: usize = 8;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MicroPlanCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub entries: usize,
    pub capacity: usize,
}

#[derive(Clone)]
struct MicroCacheSlot {
    hash: u64,
    last_used: u64,
    shape_sig: Vec<u8>,
    template: Option<WriteCteStep>,
}

impl MicroCacheSlot {
    fn empty() -> Self {
        Self {
            hash: 0,
            last_used: 0,
            shape_sig: Vec::new(),
            template: None,
        }
    }
}

pub struct MicroPlanCache {
    slots: Vec<MicroCacheSlot>,
    mask: usize,
    schema_epoch: u64,
    clock: u64,
    entries: usize,
    hits: u64,
    misses: u64,
}

impl MicroPlanCache {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16).next_power_of_two();
        Self {
            slots: vec![MicroCacheSlot::empty(); cap],
            mask: cap - 1,
            schema_epoch: 0,
            clock: 0,
            entries: 0,
            hits: 0,
            misses: 0,
        }
    }

    pub fn invalidate(&mut self, new_epoch: u64) {
        if self.entries > 0 {
            for slot in &mut self.slots {
                slot.template = None;
                slot.shape_sig.clear();
            }
            self.entries = 0;
        }
        self.schema_epoch = new_epoch;
    }

    pub fn lookup(
        &mut self,
        hash: u64,
        shape_sig: &[u8],
        schema_epoch: u64,
    ) -> Option<WriteCteStep> {
        if self.schema_epoch != schema_epoch {
            self.invalidate(schema_epoch);
            self.misses += 1;
            return None;
        }
        let base = (hash as usize) & self.mask;
        for probe in 0..MICRO_CACHE_MAX_PROBES {
            let idx = (base + probe) & self.mask;
            let slot = &mut self.slots[idx];
            if slot.template.is_none() {
                break;
            }
            if slot.hash == hash && slot.shape_sig.as_slice() == shape_sig {
                self.clock += 1;
                slot.last_used = self.clock;
                self.hits += 1;
                return slot.template.clone();
            }
        }
        self.misses += 1;
        None
    }

    pub fn insert(&mut self, hash: u64, shape_sig: Vec<u8>, step: WriteCteStep, schema_epoch: u64) {
        if self.schema_epoch != schema_epoch {
            self.invalidate(schema_epoch);
        }
        let base = (hash as usize) & self.mask;
        let mut target_idx = base;
        let mut oldest_tick = u64::MAX;
        for probe in 0..MICRO_CACHE_MAX_PROBES {
            let idx = (base + probe) & self.mask;
            let slot = &self.slots[idx];
            if slot.template.is_none() {
                target_idx = idx;
                break;
            }
            if slot.hash == hash && slot.shape_sig == shape_sig {
                target_idx = idx;
                break;
            }
            if slot.last_used < oldest_tick {
                oldest_tick = slot.last_used;
                target_idx = idx;
            }
        }
        self.clock += 1;
        let slot = &mut self.slots[target_idx];
        if slot.template.is_none() {
            self.entries += 1;
        }
        slot.hash = hash;
        slot.last_used = self.clock;
        slot.shape_sig = shape_sig;
        slot.template = Some(step);
    }

    #[inline]
    pub fn stats(&self) -> MicroPlanCacheStats {
        MicroPlanCacheStats {
            hits: self.hits,
            misses: self.misses,
            entries: self.entries,
            capacity: self.slots.len(),
        }
    }

    #[inline]
    pub fn hits(&self) -> u64 {
        self.hits
    }

    #[inline]
    pub fn misses(&self) -> u64 {
        self.misses
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }
}

pub(super) fn patch_step_from_ast<C: CatalogProvider>(
    catalog: &C,
    step: &mut WriteCteStep,
    body: &CteBody,
    visible_meta: &[CteScopeMeta],
) -> Result<()> {
    match (&mut step.kind, body) {
        (
            WriteCteStepKind::InsertValues {
                rows,
                on_conflict,
                returning,
                ..
            },
            CteBody::Insert(ins),
        ) => {
            let InsertSource::Values(ast_rows) = &ins.source else {
                return Err(ZenonError::InvalidArg("shape mismatch".into()));
            };
            if rows.len() != ast_rows.len() {
                return Err(ZenonError::InvalidArg("row count mismatch".into()));
            }
            for (b_row, a_row) in rows.iter_mut().zip(ast_rows.iter()) {
                for (b, a) in b_row.iter_mut().zip(a_row.iter()) {
                    patch_bound_expr(b, a)?;
                }
            }
            patch_on_conflict(on_conflict, &ins.on_conflict)?;
            patch_returning(returning, &ins.returning)
        }
        (
            WriteCteStepKind::InsertFromCte {
                select_exprs,
                filter,
                on_conflict,
                returning,
                ..
            },
            CteBody::Insert(ins),
        ) => patch_insert_select_step(
            select_exprs,
            filter,
            on_conflict,
            returning,
            ins,
            visible_meta,
            true,
        ),
        (
            WriteCteStepKind::InsertSelectConst {
                row_exprs,
                filter,
                on_conflict,
                returning,
                ..
            },
            CteBody::Insert(ins),
        ) => patch_insert_select_step(
            row_exprs,
            filter,
            on_conflict,
            returning,
            ins,
            visible_meta,
            false,
        ),
        (
            WriteCteStepKind::Update {
                table_id,
                from_cte_idx,
                assignments,
                filter,
                access,
                returning,
            },
            CteBody::Update(upd),
        ) => {
            if assignments.len() != upd.assignments.len() {
                return Err(ZenonError::InvalidArg("assignment len mismatch".into()));
            }
            for ((_, b), (_, a)) in assignments.iter_mut().zip(upd.assignments.iter()) {
                patch_bound_expr(b, a)?;
            }
            let (_, residual_ast) = extract_existence_guard(upd.filter.as_ref(), visible_meta);
            patch_opt_expr(filter, residual_ast.as_ref())?;
            if let Some(schema) = catalog.table_by_id(*table_id) {
                *access = if from_cte_idx.is_none() {
                    plan_dml_access(schema, filter.as_ref())
                } else {
                    plan_dml_from_cte_access(schema, filter.as_ref())
                };
            }
            patch_returning(returning, &upd.returning)
        }
        (
            WriteCteStepKind::Delete {
                table_id,
                filter,
                access,
                returning,
            },
            CteBody::Delete(del),
        ) => {
            let (_, residual_ast) = extract_existence_guard(del.filter.as_ref(), visible_meta);
            patch_opt_expr(filter, residual_ast.as_ref())?;
            if let Some(schema) = catalog.table_by_id(*table_id) {
                *access = plan_dml_access(schema, filter.as_ref());
            }
            patch_returning(returning, &del.returning)
        }
        _ => Err(ZenonError::InvalidArg("non-patchable step".into())),
    }
}

fn patch_insert_select_step(
    bound_exprs: &mut [BoundExpr],
    filter: &mut Option<BoundExpr>,
    on_conflict: &mut Option<BoundOnConflict>,
    returning: &mut [BoundExpr],
    ins: &InsertStmt,
    visible_meta: &[CteScopeMeta],
    exact_len: bool,
) -> Result<()> {
    let InsertSource::Query(subq) = &ins.source else {
        return Err(ZenonError::InvalidArg("shape mismatch".into()));
    };
    let (_, residual_ast) = extract_existence_guard(subq.filter.as_ref(), visible_meta);
    let mut ast_exprs = Vec::with_capacity(bound_exprs.len());
    for item in &subq.projection {
        if let SelectItem::Expr { expr, .. } = item {
            ast_exprs.push(expr);
        } else {
            return Err(ZenonError::InvalidArg("wildcard select recompile".into()));
        }
    }
    if (exact_len && bound_exprs.len() != ast_exprs.len()) || bound_exprs.len() < ast_exprs.len() {
        return Err(ZenonError::InvalidArg("projection len mismatch".into()));
    }
    for (b, a) in bound_exprs.iter_mut().zip(ast_exprs) {
        patch_bound_expr(b, a)?;
    }
    patch_opt_expr(filter, residual_ast.as_ref())?;
    patch_on_conflict(on_conflict, &ins.on_conflict)?;
    patch_returning(returning, &ins.returning)
}

fn patch_on_conflict(
    bound: &mut Option<BoundOnConflict>,
    ast: &Option<OnConflictClause>,
) -> Result<()> {
    match (bound, ast) {
        (None, None) => Ok(()),
        (
            Some(BoundOnConflict::DoNothing { .. }),
            Some(OnConflictClause {
                action: OnConflictAction::DoNothing,
                ..
            }),
        ) => Ok(()),
        (
            Some(BoundOnConflict::DoUpdate {
                assignments: b_a,
                filter: b_f,
                ..
            }),
            Some(OnConflictClause {
                action:
                    OnConflictAction::DoUpdate {
                        assignments: a_a,
                        filter: a_f,
                    },
                ..
            }),
        ) if b_a.len() == a_a.len() => {
            for ((_, b), (_, a)) in b_a.iter_mut().zip(a_a.iter()) {
                patch_bound_expr(b, a)?;
            }
            patch_opt_expr(b_f, a_f.as_ref())
        }
        _ => Err(ZenonError::InvalidArg("on_conflict mismatch".into())),
    }
}

fn patch_returning(bound: &mut [BoundExpr], ast: &[SelectItem]) -> Result<()> {
    if ast.is_empty() && bound.is_empty() {
        return Ok(());
    }
    if ast.iter().any(|it| !matches!(it, SelectItem::Expr { .. })) {
        return Ok(());
    }
    if bound.len() != ast.len() {
        return Err(ZenonError::InvalidArg("returning len mismatch".into()));
    }
    for (b, item) in bound.iter_mut().zip(ast.iter()) {
        if let SelectItem::Expr { expr, .. } = item {
            patch_bound_expr(b, expr)?;
        }
    }
    Ok(())
}

fn patch_opt_expr(bound: &mut Option<BoundExpr>, ast: Option<&Expr>) -> Result<()> {
    match (bound, ast) {
        (None, None) => Ok(()),
        (Some(b), Some(a)) => patch_bound_expr(b, a),
        _ => Err(ZenonError::InvalidArg("filter presence mismatch".into())),
    }
}

fn patch_opt_box_expr(bound: &mut Option<Box<BoundExpr>>, ast: Option<&Expr>) -> Result<()> {
    match (bound, ast) {
        (None, None) => Ok(()),
        (Some(b), Some(a)) => patch_bound_expr(b, a),
        _ => Err(ZenonError::InvalidArg("optional expr mismatch".into())),
    }
}

fn patch_bound_expr(bound: &mut BoundExpr, ast: &Expr) -> Result<()> {
    match (bound, ast) {
        (BoundExpr::Literal(val), Expr::Literal(lit)) => {
            let target_ty = match val {
                Value::Uuid(_) => Some(ColType::Uuid),
                Value::Ulid(_) => Some(ColType::Ulid),
                Value::Decimal64 { scale, .. } => Some(ColType::Decimal64(*scale)),
                Value::Decimal128 { scale, .. } => Some(ColType::Decimal128(*scale)),
                _ => None,
            };
            let mut next = BoundExpr::Literal(match lit {
                LiteralAst::Null => Value::Null,
                LiteralAst::Bool(b) => Value::Bool(*b),
                LiteralAst::Int(v) => Value::Int64(*v),
                LiteralAst::Float(v) => Value::Float64(*v),
                LiteralAst::Decimal(s) => Value::Text(s.clone()),
                LiteralAst::String(s) => Value::Text(s.clone()),
            });
            if let Some(ty) = target_ty {
                coerce_bound_for_type(&mut next, ty)?;
            }
            if let BoundExpr::Literal(v) = next {
                *val = v;
            }
            Ok(())
        }
        (BoundExpr::Param { idx, .. }, Expr::Param(p)) => {
            *idx = ParamIdx(p.saturating_sub(1));
            Ok(())
        }
        (BoundExpr::Col { .. }, Expr::Column { .. }) => Ok(()),
        (
            BoundExpr::Binary {
                left: bl,
                right: br,
                ..
            },
            Expr::Binary {
                left: al,
                right: ar,
                ..
            },
        ) => {
            patch_bound_expr(bl, al)?;
            patch_bound_expr(br, ar)
        }
        (BoundExpr::Unary { expr: be, .. }, Expr::Unary { expr: ae, .. })
        | (BoundExpr::IsNull { expr: be, .. }, Expr::IsNull { expr: ae, .. })
        | (BoundExpr::Cast { expr: be, .. }, Expr::Cast { expr: ae, .. }) => {
            patch_bound_expr(be, ae)
        }
        (
            BoundExpr::InList {
                expr: be, list: bl, ..
            },
            Expr::InList {
                expr: ae, list: al, ..
            },
        ) if bl.len() == al.len() => {
            patch_bound_expr(be, ae)?;
            for (b, a) in bl.iter_mut().zip(al.iter()) {
                patch_bound_expr(b, a)?;
            }
            Ok(())
        }
        (
            BoundExpr::Between {
                expr: be,
                lo: blo,
                hi: bhi,
                ..
            },
            Expr::Between {
                expr: ae,
                lo: alo,
                hi: ahi,
                ..
            },
        ) => {
            patch_bound_expr(be, ae)?;
            patch_bound_expr(blo, alo)?;
            patch_bound_expr(bhi, ahi)
        }
        (
            BoundExpr::Like {
                expr: be,
                pattern: bp,
                ..
            },
            Expr::Like {
                expr: ae,
                pattern: ap,
                ..
            },
        ) => {
            patch_bound_expr(be, ae)?;
            patch_bound_expr(bp, ap)
        }
        (
            BoundExpr::Case {
                operand: bo,
                when_then: bwt,
                else_expr: bel,
            },
            Expr::Case {
                operand: ao,
                when_then: awt,
                else_expr: ael,
            },
        ) if bwt.len() == awt.len() => {
            patch_opt_box_expr(bo, ao.as_deref())?;
            for ((bw, bt), (aw, at)) in bwt.iter_mut().zip(awt.iter()) {
                patch_bound_expr(bw, aw)?;
                patch_bound_expr(bt, at)?;
            }
            patch_opt_box_expr(bel, ael.as_deref())
        }
        (BoundExpr::ScalarFunc { args: ba, .. }, Expr::Function { args: aa, .. })
            if ba.len() == aa.len() =>
        {
            for (b, a) in ba.iter_mut().zip(aa.iter()) {
                patch_bound_expr(b, a)?;
            }
            Ok(())
        }
        (BoundExpr::CteExists { filter: bf, .. }, Expr::Exists { query, .. }) => {
            patch_opt_box_expr(bf, query.filter.as_ref())
        }
        (BoundExpr::CteScalarCount { filter: bf, .. }, Expr::ScalarSubquery(query)) => {
            patch_opt_box_expr(bf, query.filter.as_ref())
        }
        (
            BoundExpr::CteScalarSubquery {
                filter: bf,
                proj: bp,
                ..
            },
            Expr::ScalarSubquery(query),
        ) => {
            patch_opt_box_expr(bf, query.filter.as_ref())?;
            if let Some(SelectItem::Expr { expr, .. }) = query.projection.first() {
                patch_bound_expr(bp, expr)
            } else {
                Err(ZenonError::InvalidArg("scalar proj mismatch".into()))
            }
        }
        _ => Err(ZenonError::InvalidArg("expr shape mismatch".into())),
    }
}

pub fn compute_micro_query_hash(
    ns_id: u32,
    body: &CteBody,
    col_aliases: &[String],
    visible_cte_names: &[&str],
) -> u64 {
    let mut buf = Vec::with_capacity(128);
    encode_micro_shape(ns_id, body, col_aliases, visible_cte_names, &mut buf);
    fast_hash_bytes(&buf)
}

pub(super) fn encode_micro_shape(
    ns_id: u32,
    body: &CteBody,
    col_aliases: &[String],
    visible_ctes: &[&str],
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(&ns_id.to_le_bytes());
    out.push(col_aliases.len() as u8);
    for alias in col_aliases {
        encode_ident(alias, out);
    }
    match body {
        CteBody::Insert(ins) => encode_insert_shape(ins, visible_ctes, out),
        CteBody::Update(upd) => encode_update_shape(upd, visible_ctes, out),
        CteBody::Delete(del) => encode_delete_shape(del, visible_ctes, out),
        CteBody::Query(q) => encode_query_shape(q, visible_ctes, out),
        CteBody::BoxPop { box_name, limit } => {
            out.push(0xB1);
            encode_ident(box_name, out);
            out.extend_from_slice(&(*limit as u64).to_le_bytes());
        }
        CteBody::BoxClaim {
            box_name,
            limit,
            lease_ms,
        } => {
            out.push(0xB2);
            encode_ident(box_name, out);
            out.extend_from_slice(&(*limit as u64).to_le_bytes());
            out.extend_from_slice(&lease_ms.to_le_bytes());
        }
        CteBody::BoxPushFromCte {
            box_name, from_cte, ..
        } => {
            out.push(0xB3);
            encode_ident(box_name, out);
            encode_ident(from_cte, out);
        }
    }
}

#[inline]
fn encode_ident(s: &str, out: &mut Vec<u8>) {
    out.push(0xFA);
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    for &b in s.as_bytes() {
        out.push(b.to_ascii_lowercase());
    }
}

#[inline]
fn encode_table_or_cte(name: &str, visible_ctes: &[&str], out: &mut Vec<u8>) {
    if let Some(idx) = visible_ctes
        .iter()
        .rposition(|c| c.eq_ignore_ascii_case(name))
    {
        out.push(0xFC);
        out.extend_from_slice(&(idx as u16).to_le_bytes());
    } else {
        encode_ident(name, out);
    }
}

fn encode_insert_shape(ins: &InsertStmt, visible_ctes: &[&str], out: &mut Vec<u8>) {
    out.push(KeywordId::Insert as u8);
    out.push(KeywordId::Into as u8);
    encode_ident(&ins.table, out);
    out.extend_from_slice(&(ins.columns.len() as u16).to_le_bytes());
    for col in &ins.columns {
        encode_ident(col, out);
    }
    match &ins.source {
        InsertSource::Values(rows) => {
            out.push(KeywordId::Values as u8);
            out.extend_from_slice(&(rows.len() as u16).to_le_bytes());
            for row in rows {
                out.extend_from_slice(&(row.len() as u16).to_le_bytes());
                for expr in row {
                    encode_expr_shape(expr, visible_ctes, out);
                }
            }
        }
        InsertSource::Query(q) => {
            encode_query_shape(q, visible_ctes, out);
        }
    }
    if let Some(oc) = &ins.on_conflict {
        out.push(KeywordId::Conflict as u8);
        out.extend_from_slice(&(oc.target_cols.len() as u16).to_le_bytes());
        for col in &oc.target_cols {
            encode_ident(col, out);
        }
        match &oc.action {
            OnConflictAction::DoNothing => out.push(KeywordId::Nothing as u8),
            OnConflictAction::DoUpdate {
                assignments,
                filter,
            } => {
                out.push(KeywordId::Update as u8);
                out.extend_from_slice(&(assignments.len() as u16).to_le_bytes());
                for (col, expr) in assignments {
                    encode_ident(col, out);
                    encode_expr_shape(expr, visible_ctes, out);
                }
                if let Some(f) = filter {
                    out.push(KeywordId::Where as u8);
                    encode_expr_shape(f, visible_ctes, out);
                }
            }
        }
    }
    encode_returning_shape(&ins.returning, visible_ctes, out);
}

fn encode_update_shape(upd: &UpdateStmt, visible_ctes: &[&str], out: &mut Vec<u8>) {
    out.push(KeywordId::Update as u8);
    encode_ident(&upd.table, out);
    out.push(KeywordId::Set as u8);
    out.extend_from_slice(&(upd.assignments.len() as u16).to_le_bytes());
    for (col, expr) in &upd.assignments {
        encode_ident(col, out);
        encode_expr_shape(expr, visible_ctes, out);
    }
    if let Some(from) = &upd.from {
        out.push(KeywordId::From as u8);
        encode_table_or_cte(&from.name, visible_ctes, out);
    }
    if let Some(f) = &upd.filter {
        out.push(KeywordId::Where as u8);
        encode_expr_shape(f, visible_ctes, out);
    }
    encode_returning_shape(&upd.returning, visible_ctes, out);
}

fn encode_delete_shape(del: &DeleteStmt, visible_ctes: &[&str], out: &mut Vec<u8>) {
    out.push(KeywordId::Delete as u8);
    out.push(KeywordId::From as u8);
    encode_ident(&del.table, out);
    if let Some(f) = &del.filter {
        out.push(KeywordId::Where as u8);
        encode_expr_shape(f, visible_ctes, out);
    }
    encode_returning_shape(&del.returning, visible_ctes, out);
}

fn encode_query_shape(q: &QueryStmt, visible_ctes: &[&str], out: &mut Vec<u8>) {
    out.push(KeywordId::Select as u8);
    if q.distinct {
        out.push(KeywordId::Distinct as u8);
    }
    out.extend_from_slice(&(q.projection.len() as u16).to_le_bytes());
    for item in &q.projection {
        encode_select_item_shape(item, visible_ctes, out);
    }
    if let Some(from) = &q.from {
        out.push(KeywordId::From as u8);
        encode_table_or_cte(&from.name, visible_ctes, out);
    }
    for j in &q.joins {
        out.push(KeywordId::Join as u8);
        out.push(j.join_type as u8);
        encode_table_or_cte(&j.table.name, visible_ctes, out);
        encode_expr_shape(&j.on, visible_ctes, out);
    }
    if let Some(f) = &q.filter {
        out.push(KeywordId::Where as u8);
        encode_expr_shape(f, visible_ctes, out);
    }
    if !q.group_by.is_empty() {
        out.push(KeywordId::Group as u8);
        for g in &q.group_by {
            encode_expr_shape(g, visible_ctes, out);
        }
    }
    if let Some(h) = &q.having {
        out.push(KeywordId::Having as u8);
        encode_expr_shape(h, visible_ctes, out);
    }
    if !q.order_by.is_empty() {
        out.push(KeywordId::Order as u8);
        for ob in &q.order_by {
            encode_expr_shape(&ob.expr, visible_ctes, out);
            out.push(u8::from(ob.desc));
        }
    }
    if let Some(lim) = q.limit {
        out.push(KeywordId::Limit as u8);
        out.extend_from_slice(&(lim as u64).to_le_bytes());
    }
    if let Some(off) = q.offset {
        out.push(KeywordId::Offset as u8);
        out.extend_from_slice(&(off as u64).to_le_bytes());
    }
}

fn encode_returning_shape(items: &[SelectItem], visible_ctes: &[&str], out: &mut Vec<u8>) {
    if items.is_empty() {
        return;
    }
    out.push(KeywordId::Returning as u8);
    out.extend_from_slice(&(items.len() as u16).to_le_bytes());
    for item in items {
        encode_select_item_shape(item, visible_ctes, out);
    }
}

fn encode_select_item_shape(item: &SelectItem, visible_ctes: &[&str], out: &mut Vec<u8>) {
    match item {
        SelectItem::Wildcard => out.push(0xD0),
        SelectItem::QualifiedWildcard(q) => {
            out.push(0xD1);
            encode_table_or_cte(q, visible_ctes, out);
        }
        SelectItem::Expr { expr, alias } => {
            out.push(0xD2);
            encode_expr_shape(expr, visible_ctes, out);
            if let Some(a) = alias {
                out.push(KeywordId::As as u8);
                encode_ident(a, out);
            }
        }
    }
}

fn encode_expr_shape(expr: &Expr, visible_ctes: &[&str], out: &mut Vec<u8>) {
    match expr {
        Expr::Literal(lit) => match lit {
            LiteralAst::Null => out.push(0xE0),
            LiteralAst::Bool(_) => out.push(0xE1),
            LiteralAst::Int(_) => out.push(0xE2),
            LiteralAst::Float(_) => out.push(0xE3),
            LiteralAst::Decimal(_) => out.push(0xE9),
            LiteralAst::String(_) => out.push(0xE4),
        },
        Expr::Param(_) => out.push(0xE5),
        Expr::Column { table, name } => {
            out.push(0xE6);
            if let Some(t) = table {
                encode_table_or_cte(t, visible_ctes, out);
            }
            encode_ident(name, out);
        }
        Expr::Binary { op, left, right } => {
            out.push(0xE7);
            out.push(*op as u8);
            encode_expr_shape(left, visible_ctes, out);
            encode_expr_shape(right, visible_ctes, out);
        }
        Expr::Unary { op, expr } => {
            out.push(0xE8);
            out.push(*op as u8);
            encode_expr_shape(expr, visible_ctes, out);
        }
        Expr::IsNull { expr, negated } => {
            out.push(KeywordId::Is as u8);
            out.push(u8::from(*negated));
            encode_expr_shape(expr, visible_ctes, out);
        }
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            out.push(KeywordId::In as u8);
            out.push(u8::from(*negated));
            encode_expr_shape(expr, visible_ctes, out);
            out.extend_from_slice(&(list.len() as u16).to_le_bytes());
            for item in list {
                encode_expr_shape(item, visible_ctes, out);
            }
        }
        Expr::Between {
            expr,
            lo,
            hi,
            negated,
        } => {
            out.push(KeywordId::Between as u8);
            out.push(u8::from(*negated));
            encode_expr_shape(expr, visible_ctes, out);
            encode_expr_shape(lo, visible_ctes, out);
            encode_expr_shape(hi, visible_ctes, out);
        }
        Expr::Like {
            expr,
            pattern,
            negated,
        } => {
            out.push(KeywordId::Like as u8);
            out.push(u8::from(*negated));
            encode_expr_shape(expr, visible_ctes, out);
            encode_expr_shape(pattern, visible_ctes, out);
        }
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            out.push(KeywordId::Case as u8);
            if let Some(op) = operand {
                out.push(1);
                encode_expr_shape(op, visible_ctes, out);
            } else {
                out.push(0);
            }
            out.extend_from_slice(&(when_then.len() as u16).to_le_bytes());
            for (w, t) in when_then {
                encode_expr_shape(w, visible_ctes, out);
                encode_expr_shape(t, visible_ctes, out);
            }
            if let Some(e) = else_expr {
                out.push(1);
                encode_expr_shape(e, visible_ctes, out);
            } else {
                out.push(0);
            }
        }
        Expr::Cast { expr, target } => {
            out.push(KeywordId::Cast as u8);
            out.push(zenon_core::col_type_key_tag(*target));
            if let ColType::Decimal64(s) | ColType::Decimal128(s) = *target {
                out.push(s);
            }
            encode_expr_shape(expr, visible_ctes, out);
        }
        Expr::Aggregate {
            func,
            arg,
            distinct,
        } => {
            out.push(0xEA);
            out.push(*func as u8);
            out.push(u8::from(*distinct));
            if let Some(a) = arg {
                out.push(1);
                encode_expr_shape(a, visible_ctes, out);
            } else {
                out.push(0);
            }
        }
        Expr::Function { name, args } => {
            out.push(0xEB);
            encode_ident(name, out);
            out.extend_from_slice(&(args.len() as u16).to_le_bytes());
            for a in args {
                encode_expr_shape(a, visible_ctes, out);
            }
        }
        Expr::Exists { query, negated } => {
            out.push(KeywordId::Exists as u8);
            out.push(u8::from(*negated));
            encode_query_shape(query, visible_ctes, out);
        }
        Expr::ScalarSubquery(query) => {
            out.push(0xEC);
            encode_query_shape(query, visible_ctes, out);
        }
    }
}
