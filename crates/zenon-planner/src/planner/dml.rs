use zenon_core::{Result, TableSchema, ZenonError};

use crate::ast::{DeleteStmt, InsertStmt, OnConflictAction, SelectItem, UpdateStmt};
use crate::ir::{BoundExpr, BoundOnConflict, OutputCol, PhysicalPlan};

use super::CatalogProvider;
use super::expr::{
    Scope, bind_expr, default_col_name, expand_select_items, match_key_columns, split_conjuncts,
};

pub(super) fn plan_insert<C: CatalogProvider>(
    catalog: &C,
    ins: &InsertStmt,
) -> Result<PhysicalPlan> {
    let schema = catalog
        .table_by_name(&ins.table)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", ins.table)))?;
    let col_indices: Vec<u16> = if ins.columns.is_empty() {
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

    let empty_scope = Scope::default();
    let mut rows = Vec::with_capacity(ins.values.len());
    for raw_row in &ins.values {
        if raw_row.len() != col_indices.len() {
            return Err(ZenonError::InvalidSql(format!(
                "INSERT value count {} does not match column count {}",
                raw_row.len(),
                col_indices.len()
            )));
        }
        let mut b_row = Vec::with_capacity(raw_row.len());
        for (i, expr) in raw_row.iter().enumerate() {
            let mut b = bind_expr(expr, &empty_scope)?;
            if let BoundExpr::Param { expected_type, .. } = &mut b {
                *expected_type = Some(schema.cols[col_indices[i] as usize].col_type);
            }
            b_row.push(b);
        }
        rows.push(b_row);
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
                    let b = bind_expr(val_expr, &upsert_scope)?;
                    bound_assigns.push((col_idx as u16, b));
                }
                Some(BoundOnConflict::DoUpdate {
                    assignments: bound_assigns,
                })
            }
        },
    };

    let (returning, output_cols) = bind_returning(&ins.returning, &table_scope)?;

    Ok(PhysicalPlan::DmlInsert {
        table_id: schema.id,
        col_indices,
        rows,
        on_conflict,
        returning,
        output_cols,
    })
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
        if let BoundExpr::Param { expected_type, .. } = &mut b {
            *expected_type = Some(schema.cols[idx].col_type);
        }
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

fn extract_exact_pk_lookup(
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

fn bind_returning(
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
