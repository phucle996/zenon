use zenon_core::{AutoIdKind, Result, TableSchema, ZenonError};
use zenon_identity::PermMask;

use crate::ast::{DeleteStmt, InsertSource, InsertStmt, OnConflictAction, SelectItem, UpdateStmt};
use crate::ir::{
    BoundExpr, BoundOnConflict, CteGuard, OuterDmlKind, OutputCol, PhysicalPlan, WriteCteFinal,
    WriteCtePipeline, WriteCteStep, WriteCteStepKind,
};

use super::CatalogProvider;
use super::bind::plan_query_with_ctes;
use super::expr::{
    Scope, bind_expr, coerce_bound_for_type, default_col_name, expand_select_items,
    match_key_columns, split_conjuncts,
};

pub(super) fn plan_insert<C: CatalogProvider>(
    catalog: &C,
    ins: &InsertStmt,
) -> Result<PhysicalPlan> {
    let schema = catalog
        .table_by_name(&ins.table)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", ins.table)))?;
    let mut col_indices: Vec<u16> = if ins.columns.is_empty() {
        (0..schema.cols.len() as u16).collect()
    } else {
        let mut idxs = Vec::with_capacity(ins.columns.len());
        for name in &ins.columns {
            let idx = schema.col_index(name).ok_or_else(|| {
                ZenonError::InvalidSql(format!("unknown column '{name}' in table '{}'", ins.table))
            })?;
            idxs.push(idx as u16);
        }
        idxs
    };
    let explicit_len = col_indices.len();
    let mut auto_cols: Vec<(u16, AutoIdKind)> = Vec::new();
    for (idx, col) in schema.cols.iter().enumerate() {
        let idx_u16 = idx as u16;
        if col.auto_id != AutoIdKind::None && !col_indices.contains(&idx_u16) {
            auto_cols.push((idx_u16, col.auto_id));
            col_indices.push(idx_u16);
        }
    }

    let table_scope = Scope::from_table(schema, None);
    let on_conflict = match &ins.on_conflict {
        None => None,
        Some(oc) => match &oc.action {
            OnConflictAction::DoNothing => Some(BoundOnConflict::DoNothing),
            OnConflictAction::DoUpdate { assignments } => {
                let mut upsert_scope = table_scope.clone();
                let excl_scope = Scope::from_table(schema, Some("excluded"));
                upsert_scope.extend(&excl_scope);
                let mut bound_assigns = Vec::with_capacity(assignments.len());
                for (col_name, val_expr) in assignments {
                    let col_idx = schema.col_index(col_name).ok_or_else(|| {
                        ZenonError::InvalidSql(format!("unknown column '{col_name}'"))
                    })?;
                    let mut b = bind_expr(val_expr, &upsert_scope)?;
                    coerce_bound_for_type(&mut b, schema.cols[col_idx].col_type)?;
                    bound_assigns.push((col_idx as u16, b));
                }
                Some(BoundOnConflict::DoUpdate {
                    assignments: bound_assigns,
                })
            }
        },
    };
    let (returning, output_cols) = bind_returning(&ins.returning, &table_scope)?;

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
                    let mut b = bind_expr(expr, &empty_scope)?;
                    let target_ty = schema.cols[col_indices[i] as usize].col_type;
                    coerce_bound_for_type(&mut b, target_ty)?;
                    b_row.push(b);
                }
                for &(_, kind) in &auto_cols {
                    b_row.push(BoundExpr::AutoId(kind));
                }
                rows.push(b_row);
            }

            Ok(PhysicalPlan::DmlInsert {
                table_id: schema.id,
                col_indices,
                rows,
                on_conflict,
                returning,
                output_cols,
            })
        }
        InsertSource::Query(subq) => {
            let input_plan = plan_query_with_ctes(catalog, subq, &[], &[])?;
            if input_plan.output_cols().len() != explicit_len {
                return Err(ZenonError::InvalidSql(format!(
                    "INSERT SELECT column count {} does not match target column count {}",
                    input_plan.output_cols().len(),
                    explicit_len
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
                        col_indices: col_indices[..explicit_len].to_vec(),
                        auto_cols,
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
    let pk_lookup = extract_exact_pk_lookup(schema, filter.as_ref());
    let (returning, output_cols) = bind_returning(&upd.returning, &scope)?;

    Ok(PhysicalPlan::DmlUpdate {
        table_id: schema.id,
        assignments,
        filter,
        pk_lookup,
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
    let pk_lookup = extract_exact_pk_lookup(schema, filter.as_ref());
    let (returning, output_cols) = bind_returning(&del.returning, &scope)?;

    Ok(PhysicalPlan::DmlDelete {
        table_id: schema.id,
        filter,
        pk_lookup,
        returning,
        output_cols,
    })
}

pub(super) fn extract_exact_pk_lookup(
    schema: &TableSchema,
    filter: Option<&BoundExpr>,
) -> Option<Vec<BoundExpr>> {
    let f = filter?;
    let mut conjuncts = Vec::new();
    split_conjuncts(f.clone(), &mut conjuncts);
    let (keys, used) = match_key_columns(&schema.layout.pk_cols, &conjuncts)?;
    if used.len() == conjuncts.len() {
        Some(keys)
    } else {
        None
    }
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
