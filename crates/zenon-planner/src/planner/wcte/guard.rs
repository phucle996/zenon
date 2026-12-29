use zenon_core::{Result, ZenonError};

use crate::ast::{BinOpAst, CteBody, Expr, QueryStmt, SelectItem, UnaryOpAst};
use crate::ir::{CteGuard, OutputCol};

use super::super::expr::CteScopeMeta;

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
