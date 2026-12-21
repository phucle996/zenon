use zenon_core::{AutoIdKind, Result, TableSchema, ZenonError};

use crate::ast::{
    BinOpAst, CteBody, Expr, OnConflictAction, OnConflictClause, QueryStmt, SelectItem, UnaryOpAst,
};
use crate::ir::{BoundOnConflict, CteGuard, OutputCol};

use super::super::expr::{CteScopeMeta, Scope, bind_expr_with_ctes, coerce_bound_for_type};

pub(in crate::planner) fn query_uses_wcte_pipeline(q: &QueryStmt) -> bool {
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
        (0..schema.cols.len() as u16).collect()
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
        if col.auto_id != AutoIdKind::None && !col_indices.contains(&idx_u16) {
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
    match on_conflict {
        None => Ok(None),
        Some(oc) => match &oc.action {
            OnConflictAction::DoNothing => Ok(Some(BoundOnConflict::DoNothing)),
            OnConflictAction::DoUpdate { assignments } => {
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
                Ok(Some(BoundOnConflict::DoUpdate {
                    assignments: bound_assigns,
                }))
            }
        },
    }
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
