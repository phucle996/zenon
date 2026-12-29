use zenon_core::{AutoIdKind, Result, TableSchema, ZenonError};
use zenon_identity::PermMask;

use crate::ast::{
    DeleteStmt, Expr, InsertSource, InsertStmt, OnConflictAction, OnConflictClause, SelectItem,
    UpdateStmt,
};
use crate::ir::{
    BoundExpr, BoundOnConflict, CteGuard, DmlAccessPath, DmlIndexScan, OuterDmlKind, OutputCol,
    PhysicalPlan, PkMultiKey, WriteCteFinal, WriteCtePipeline, WriteCteStep, WriteCteStepKind,
};

use super::CatalogProvider;
use super::bind::plan_query_with_ctes;
use super::ddl_compile::bind_on_conflict_target;
use super::expr::{
    CteScopeMeta, Scope, bind_expr, bind_expr_with_ctes, coerce_bound_for_type, combine_conjuncts,
    default_col_name, expand_select_items, match_key_columns, match_pk_multi_columns,
    split_conjuncts,
};
use super::index_match::select_best_ordered_index;

pub(super) struct ResolvedInsertCols {
    pub(super) col_indices: Vec<u16>,
    pub(super) explicit_len: usize,
    pub(super) auto_cols: Vec<(u16, AutoIdKind)>,
}

pub(super) fn resolve_insert_columns(
    schema: &TableSchema,
    columns: &[String],
) -> Result<ResolvedInsertCols> {
    let mut col_indices: Vec<u16> = if columns.is_empty() {
        schema
            .cols
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.dropped)
            .map(|(i, _)| i as u16)
            .collect()
    } else {
        let mut idxs = Vec::with_capacity(columns.len());
        for name in columns {
            let idx = schema.col_index(name).ok_or_else(|| {
                ZenonError::InvalidSql(format!(
                    "unknown column '{name}' in table '{}'",
                    schema.name
                ))
            })?;
            idxs.push(idx as u16);
        }
        idxs
    };
    let explicit_len = col_indices.len();
    let mut auto_cols = Vec::new();
    for (idx, col) in schema.cols.iter().enumerate() {
        let idx_u16 = idx as u16;
        if !col.dropped && col.auto_id != AutoIdKind::None && !col_indices.contains(&idx_u16) {
            auto_cols.push((idx_u16, col.auto_id));
            col_indices.push(idx_u16);
        }
    }
    Ok(ResolvedInsertCols {
        col_indices,
        explicit_len,
        auto_cols,
    })
}

pub(super) fn bind_on_conflict(
    schema: &TableSchema,
    table_scope: &Scope,
    on_conflict: &Option<OnConflictClause>,
    visible_ctes: &[CteScopeMeta],
) -> Result<Option<BoundOnConflict>> {
    let Some(oc) = on_conflict else {
        return Ok(None);
    };
    let target_cols = bind_on_conflict_target(schema, &oc.target_cols)?;
    match &oc.action {
        OnConflictAction::DoNothing => Ok(Some(BoundOnConflict::DoNothing { target_cols })),
        OnConflictAction::DoUpdate {
            assignments,
            filter,
        } => {
            let mut upsert_scope = table_scope.clone();
            let excl_scope = Scope::from_table(schema, Some("excluded"));
            upsert_scope.extend(&excl_scope);
            let mut bound_assigns = Vec::with_capacity(assignments.len());
            for (col_name, val_expr) in assignments {
                let col_idx = schema.col_index(col_name).ok_or_else(|| {
                    ZenonError::InvalidSql(format!("unknown column '{col_name}'"))
                })?;
                let mut b = bind_expr_with_ctes(val_expr, &upsert_scope, visible_ctes)?;
                coerce_bound_for_type(&mut b, schema.cols[col_idx].col_type)?;
                bound_assigns.push((col_idx as u16, b));
            }
            let bound_filter = match filter {
                Some(f) => Some(bind_expr_with_ctes(f, &upsert_scope, visible_ctes)?),
                None => None,
            };
            Ok(Some(BoundOnConflict::DoUpdate {
                target_cols,
                assignments: bound_assigns,
                filter: bound_filter,
            }))
        }
    }
}

pub(super) fn bind_insert_values(
    schema: &TableSchema,
    raw_rows: &[Vec<Expr>],
    resolved: &ResolvedInsertCols,
    visible_ctes: &[CteScopeMeta],
) -> Result<Vec<Vec<BoundExpr>>> {
    let empty_scope = Scope::default();
    let mut rows = Vec::with_capacity(raw_rows.len());
    for raw_row in raw_rows {
        if raw_row.len() != resolved.explicit_len {
            return Err(ZenonError::InvalidSql(format!(
                "INSERT value count {} does not match column count {}",
                raw_row.len(),
                resolved.explicit_len
            )));
        }
        let mut b_row = Vec::with_capacity(resolved.col_indices.len());
        for (i, expr) in raw_row.iter().enumerate() {
            let mut b = bind_expr_with_ctes(expr, &empty_scope, visible_ctes)?;
            let target_ty = schema.cols[resolved.col_indices[i] as usize].col_type;
            coerce_bound_for_type(&mut b, target_ty)?;
            b_row.push(b);
        }
        for &(_, kind) in &resolved.auto_cols {
            b_row.push(BoundExpr::AutoId(kind));
        }
        rows.push(b_row);
    }
    Ok(rows)
}

pub(super) fn plan_insert<C: CatalogProvider>(
    catalog: &C,
    ins: &InsertStmt,
) -> Result<PhysicalPlan> {
    let schema = catalog
        .table_by_name(&ins.table)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", ins.table)))?;
    let resolved = resolve_insert_columns(schema, &ins.columns)?;
    let table_scope = Scope::from_table(schema, None);
    let on_conflict = bind_on_conflict(schema, &table_scope, &ins.on_conflict, &[])?;
    let (returning, output_cols) = bind_returning(&ins.returning, &table_scope)?;

    match &ins.source {
        InsertSource::Values(raw_rows) => {
            let rows = bind_insert_values(schema, raw_rows, &resolved, &[])?;
            Ok(PhysicalPlan::DmlInsert {
                table_id: schema.id,
                col_indices: resolved.col_indices,
                rows,
                on_conflict,
                returning,
                output_cols,
            })
        }
        InsertSource::Query(subq) => {
            let input_plan = plan_query_with_ctes(catalog, subq, &[], &[])?;
            if input_plan.output_cols().len() != resolved.explicit_len {
                return Err(ZenonError::InvalidSql(format!(
                    "INSERT SELECT column count {} does not match target column count {}",
                    input_plan.output_cols().len(),
                    resolved.explicit_len
                )));
            }
            let mask = if matches!(on_conflict, Some(BoundOnConflict::DoUpdate { .. })) {
                PermMask::INSERT | PermMask::UPDATE
            } else {
                PermMask::INSERT
            };
            let proj: Vec<BoundExpr> = output_cols
                .iter()
                .enumerate()
                .map(|(i, c)| BoundExpr::Col {
                    idx: i as u16,
                    col_type: c.col_type,
                })
                .collect();
            let final_plan = PhysicalPlan::CteScan {
                cte_idx: 0,
                filter: None,
                projection: proj,
                output_cols: output_cols.clone(),
            };
            Ok(PhysicalPlan::WriteCtePipeline(WriteCtePipeline {
                steps: vec![WriteCteStep {
                    cte_idx: 0,
                    cte_name: "__insert_select".into(),
                    guard: CteGuard::Always,
                    micro_hash: 0,
                    kind: WriteCteStepKind::InsertFromQuery {
                        table_id: schema.id,
                        col_indices: resolved.col_indices[..resolved.explicit_len].to_vec(),
                        auto_cols: resolved.auto_cols,
                        input: Box::new(input_plan),
                        on_conflict,
                        returning,
                    },
                    output_cols: output_cols.clone(),
                }],
                final_query: WriteCteFinal {
                    plan: Box::new(final_plan),
                    output_cols: output_cols.clone(),
                },
                required_perms: vec![(schema.id, mask)],
                output_cols,
                micro_cache_hits: 0,
                outer_dml: Some(OuterDmlKind::Insert),
            }))
        }
    }
}

pub(super) fn plan_update<C: CatalogProvider>(
    catalog: &C,
    upd: &UpdateStmt,
) -> Result<PhysicalPlan> {
    let schema = catalog
        .table_by_name(&upd.table)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", upd.table)))?;
    let scope = Scope::from_table(schema, None);
    let mut assignments = Vec::with_capacity(upd.assignments.len());
    for (col_name, expr) in &upd.assignments {
        let idx = schema
            .col_index(col_name)
            .ok_or_else(|| ZenonError::InvalidSql(format!("unknown column '{col_name}'")))?;
        let mut b = bind_expr(expr, &scope)?;
        coerce_bound_for_type(&mut b, schema.cols[idx].col_type)?;
        assignments.push((idx as u16, b));
    }
    let filter = match &upd.filter {
        Some(f) => Some(bind_expr(f, &scope)?),
        None => None,
    };
    let access = plan_dml_access(schema, filter.as_ref());
    let (returning, output_cols) = bind_returning(&upd.returning, &scope)?;

    Ok(PhysicalPlan::DmlUpdate {
        table_id: schema.id,
        assignments,
        filter,
        access,
        returning,
        output_cols,
    })
}

pub(super) fn plan_delete<C: CatalogProvider>(
    catalog: &C,
    del: &DeleteStmt,
) -> Result<PhysicalPlan> {
    let schema = catalog
        .table_by_name(&del.table)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", del.table)))?;
    let scope = Scope::from_table(schema, None);
    let filter = match &del.filter {
        Some(f) => Some(bind_expr(f, &scope)?),
        None => None,
    };
    let access = plan_dml_access(schema, filter.as_ref());
    let (returning, output_cols) = bind_returning(&del.returning, &scope)?;

    Ok(PhysicalPlan::DmlDelete {
        table_id: schema.id,
        filter,
        access,
        returning,
        output_cols,
    })
}

pub(super) fn plan_dml_access(
    schema: &TableSchema,
    filter: Option<&BoundExpr>,
) -> DmlAccessPath {
    let Some(f) = filter else {
        return DmlAccessPath::FullScan;
    };
    let mut conjuncts = Vec::new();
    split_conjuncts(f.clone(), &mut conjuncts);

    if let Some((keys, _)) = match_key_columns(&schema.layout.pk_cols, &conjuncts) {
        return DmlAccessPath::PkPoint(keys);
    }
    if let Some((prefix_exprs, in_exprs, _)) =
        match_pk_multi_columns(&schema.layout.pk_cols, &conjuncts)
    {
        return DmlAccessPath::PkMulti(Box::new(PkMultiKey {
            prefix_exprs,
            in_exprs,
        }));
    }
    if schema.indexes.is_empty() {
        return DmlAccessPath::FullScan;
    }

    let bucket_prune = if !schema.pure_range && !schema.layout.partition_cols.is_empty() {
        match_key_columns(&schema.layout.partition_cols, &conjuncts).map(|(keys, _)| keys)
    } else {
        None
    };
    let Some(matched) =
        select_best_ordered_index(schema, &conjuncts, &[], false, bucket_prune.is_some())
    else {
        return DmlAccessPath::FullScan;
    };
    let idx_def = &schema.indexes[matched.idx_pos];
    let residual: Vec<BoundExpr> = conjuncts
        .into_iter()
        .enumerate()
        .filter(|(i, _)| !matched.used.contains(i))
        .map(|(_, e)| e)
        .collect();
    DmlAccessPath::Index(Box::new(DmlIndexScan {
        index_id: idx_def.id,
        is_local: idx_def.kind == zenon_core::IndexKind::Local,
        bucket_prune,
        key_exprs: matched.key_exprs,
        range: matched.range,
        residual_filter: combine_conjuncts(residual),
    }))
}

fn expr_is_cte_evaluable(expr: &BoundExpr, table_cols: u16) -> bool {
    match expr {
        BoundExpr::Col { idx, .. } => *idx >= table_cols,
        BoundExpr::Literal(_) | BoundExpr::Param { .. } | BoundExpr::AutoId(_) => true,
        BoundExpr::Binary { left, right, .. } => {
            expr_is_cte_evaluable(left, table_cols) && expr_is_cte_evaluable(right, table_cols)
        }
        BoundExpr::Unary { expr, .. }
        | BoundExpr::IsNull { expr, .. }
        | BoundExpr::Cast { expr, .. } => expr_is_cte_evaluable(expr, table_cols),
        BoundExpr::InList { expr, list, .. } => {
            expr_is_cte_evaluable(expr, table_cols)
                && list.iter().all(|e| expr_is_cte_evaluable(e, table_cols))
        }
        BoundExpr::Between { expr, lo, hi, .. } => {
            expr_is_cte_evaluable(expr, table_cols)
                && expr_is_cte_evaluable(lo, table_cols)
                && expr_is_cte_evaluable(hi, table_cols)
        }
        BoundExpr::Like { expr, pattern, .. } => {
            expr_is_cte_evaluable(expr, table_cols) && expr_is_cte_evaluable(pattern, table_cols)
        }
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand
                .as_deref()
                .is_none_or(|e| expr_is_cte_evaluable(e, table_cols))
                && when_then.iter().all(|(w, t)| {
                    expr_is_cte_evaluable(w, table_cols) && expr_is_cte_evaluable(t, table_cols)
                })
                && else_expr
                    .as_deref()
                    .is_none_or(|e| expr_is_cte_evaluable(e, table_cols))
        }
        BoundExpr::ScalarFunc { args, .. } => {
            args.iter().all(|e| expr_is_cte_evaluable(e, table_cols))
        }
        BoundExpr::CteExists { .. }
        | BoundExpr::CteScalarCount { .. }
        | BoundExpr::CteScalarSubquery { .. } => true,
        BoundExpr::Aggregate { .. } => false,
    }
}

fn shift_cte_cols(expr: &mut BoundExpr, table_cols: u16) {
    match expr {
        BoundExpr::Col { idx, .. } => *idx = idx.saturating_sub(table_cols),
        BoundExpr::Literal(_)
        | BoundExpr::Param { .. }
        | BoundExpr::AutoId(_)
        | BoundExpr::CteExists { .. }
        | BoundExpr::CteScalarCount { .. }
        | BoundExpr::CteScalarSubquery { .. }
        | BoundExpr::Aggregate { .. } => {}
        BoundExpr::Binary { left, right, .. } => {
            shift_cte_cols(left, table_cols);
            shift_cte_cols(right, table_cols);
        }
        BoundExpr::Unary { expr, .. }
        | BoundExpr::IsNull { expr, .. }
        | BoundExpr::Cast { expr, .. } => shift_cte_cols(expr, table_cols),
        BoundExpr::InList { expr, list, .. } => {
            shift_cte_cols(expr, table_cols);
            for item in list {
                shift_cte_cols(item, table_cols);
            }
        }
        BoundExpr::Between { expr, lo, hi, .. } => {
            shift_cte_cols(expr, table_cols);
            shift_cte_cols(lo, table_cols);
            shift_cte_cols(hi, table_cols);
        }
        BoundExpr::Like { expr, pattern, .. } => {
            shift_cte_cols(expr, table_cols);
            shift_cte_cols(pattern, table_cols);
        }
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            if let Some(o) = operand {
                shift_cte_cols(o, table_cols);
            }
            for (w, t) in when_then {
                shift_cte_cols(w, table_cols);
                shift_cte_cols(t, table_cols);
            }
            if let Some(e) = else_expr {
                shift_cte_cols(e, table_cols);
            }
        }
        BoundExpr::ScalarFunc { args, .. } => {
            for a in args {
                shift_cte_cols(a, table_cols);
            }
        }
    }
}

pub(super) fn plan_dml_from_cte_access(
    schema: &TableSchema,
    filter: Option<&BoundExpr>,
) -> DmlAccessPath {
    let Some(f) = filter else {
        return DmlAccessPath::FullScan;
    };
    if schema.layout.pk_cols.is_empty() {
        return DmlAccessPath::FullScan;
    }
    let table_cols = schema.cols.len() as u16;
    let mut conjuncts = Vec::new();
    split_conjuncts(f.clone(), &mut conjuncts);

    let mut pk_exprs = Vec::with_capacity(schema.layout.pk_cols.len());
    for &pk_col in &schema.layout.pk_cols {
        let mut found: Option<BoundExpr> = None;
        for c in &conjuncts {
            if let BoundExpr::Binary {
                op: crate::ast::BinOpAst::Eq,
                left,
                right,
                ..
            } = c
            {
                if matches!(left.as_ref(), BoundExpr::Col { idx, .. } if *idx == pk_col)
                    && expr_is_cte_evaluable(right, table_cols)
                {
                    let mut rhs = (**right).clone();
                    shift_cte_cols(&mut rhs, table_cols);
                    found = Some(rhs);
                    break;
                }
                if matches!(right.as_ref(), BoundExpr::Col { idx, .. } if *idx == pk_col)
                    && expr_is_cte_evaluable(left, table_cols)
                {
                    let mut lhs = (**left).clone();
                    shift_cte_cols(&mut lhs, table_cols);
                    found = Some(lhs);
                    break;
                }
            }
        }
        let Some(expr) = found else {
            return DmlAccessPath::FullScan;
        };
        pk_exprs.push(expr);
    }
    DmlAccessPath::PkPoint(pk_exprs)
}

pub(super) fn bind_returning(
    returning: &[SelectItem],
    scope: &Scope,
) -> Result<(Vec<BoundExpr>, Vec<OutputCol>)> {
    if returning.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let expanded = expand_select_items(returning, scope)?;
    let mut exprs = Vec::with_capacity(expanded.len());
    let mut out_cols = Vec::with_capacity(expanded.len());
    for (i, (expr, alias)) in expanded.iter().enumerate() {
        let b = bind_expr(expr, scope)?;
        let name = alias.clone().unwrap_or_else(|| default_col_name(expr, i));
        out_cols.push(OutputCol {
            name,
            col_type: b.inferred_type(),
        });
        exprs.push(b);
    }
    Ok((exprs, out_cols))
}
