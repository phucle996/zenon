use zenon_core::{Result, ZenonError};

use crate::ast::{AggFuncAst, Expr, QueryStmt, SelectItem};
use crate::ir::{AggSpec, BoundExpr, OutputCol};

use super::{Scope, bind_expr_with_ctes};

#[derive(Debug, Clone)]
pub(in crate::planner) struct CteScopeMeta {
    pub(in crate::planner) name: String,
    pub(in crate::planner) output_cols: Vec<OutputCol>,
}

pub(super) fn bind_exists_subquery(
    query: &QueryStmt,
    negated: bool,
    ctes: &[CteScopeMeta],
) -> Result<BoundExpr> {
    let Some(from_ref) = &query.from else {
        return Err(ZenonError::InvalidSql(
            "EXISTS subquery requires a FROM clause".into(),
        ));
    };
    let Some(cte_idx) = ctes
        .iter()
        .rposition(|c| c.name.eq_ignore_ascii_case(&from_ref.name))
    else {
        return Err(ZenonError::InvalidSql(format!(
            "EXISTS subquery target '{}' must reference a preceding CTE",
            from_ref.name
        )));
    };
    let qual = from_ref.alias.as_deref().unwrap_or(&from_ref.name);
    let cte_scope = Scope::from_outputs(&ctes[cte_idx].output_cols, qual);
    let filter = match &query.filter {
        Some(f) => Some(Box::new(bind_expr_with_ctes(f, &cte_scope, ctes)?)),
        None => None,
    };
    Ok(BoundExpr::CteExists {
        cte_idx: cte_idx as u16,
        filter,
        negated,
    })
}

pub(super) fn bind_scalar_subquery(query: &QueryStmt, ctes: &[CteScopeMeta]) -> Result<BoundExpr> {
    let Some(from_ref) = &query.from else {
        return Err(ZenonError::InvalidSql(
            "scalar subquery requires a FROM clause".into(),
        ));
    };
    let Some(cte_idx) = ctes
        .iter()
        .rposition(|c| c.name.eq_ignore_ascii_case(&from_ref.name))
    else {
        return Err(ZenonError::InvalidSql(format!(
            "scalar subquery target '{}' must reference a preceding CTE",
            from_ref.name
        )));
    };
    if query.projection.len() != 1 {
        return Err(ZenonError::InvalidSql(
            "scalar subquery must select exactly 1 column".into(),
        ));
    }
    let qual = from_ref.alias.as_deref().unwrap_or(&from_ref.name);
    let cte_scope = Scope::from_outputs(&ctes[cte_idx].output_cols, qual);
    let filter = match &query.filter {
        Some(f) => Some(Box::new(bind_expr_with_ctes(f, &cte_scope, ctes)?)),
        None => None,
    };
    let SelectItem::Expr { expr: proj_ast, .. } = &query.projection[0] else {
        return Err(ZenonError::InvalidSql(
            "scalar subquery does not support wildcard projection".into(),
        ));
    };
    if matches!(
        proj_ast,
        Expr::Aggregate {
            func: AggFuncAst::Count,
            arg: None,
            distinct: false,
        }
    ) {
        return Ok(BoundExpr::CteScalarCount {
            cte_idx: cte_idx as u16,
            filter,
        });
    }
    let proj = bind_expr_with_ctes(proj_ast, &cte_scope, ctes)?;
    let col_type = proj.inferred_type();
    Ok(BoundExpr::CteScalarSubquery {
        cte_idx: cte_idx as u16,
        filter,
        proj: Box::new(proj),
        col_type,
    })
}

pub(super) fn contains_col(expr: &BoundExpr) -> bool {
    match expr {
        BoundExpr::Col { .. } => true,
        BoundExpr::Literal(_)
        | BoundExpr::Param { .. }
        | BoundExpr::AutoId(_)
        | BoundExpr::CteExists { .. }
        | BoundExpr::CteScalarCount { .. }
        | BoundExpr::CteScalarSubquery { .. } => false,
        BoundExpr::Binary { left, right, .. } => contains_col(left) || contains_col(right),
        BoundExpr::Unary { expr, .. }
        | BoundExpr::IsNull { expr, .. }
        | BoundExpr::Cast { expr, .. } => contains_col(expr),
        BoundExpr::InList { expr, list, .. } => contains_col(expr) || list.iter().any(contains_col),
        BoundExpr::Between { expr, lo, hi, .. } => {
            contains_col(expr) || contains_col(lo) || contains_col(hi)
        }
        BoundExpr::Like { expr, pattern, .. } => contains_col(expr) || contains_col(pattern),
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand.as_ref().is_some_and(|e| contains_col(e))
                || when_then
                    .iter()
                    .any(|(w, t)| contains_col(w) || contains_col(t))
                || else_expr.as_ref().is_some_and(|e| contains_col(e))
        }
        BoundExpr::Aggregate { arg, .. } => arg.as_ref().is_some_and(|a| contains_col(a)),
        BoundExpr::ScalarFunc { args, .. } => args.iter().any(contains_col),
    }
}

pub(in crate::planner) fn contains_agg_ast(expr: &Expr) -> bool {
    match expr {
        Expr::Aggregate { .. } => true,
        Expr::Literal(_)
        | Expr::Param(_)
        | Expr::Column { .. }
        | Expr::Exists { .. }
        | Expr::ScalarSubquery(_) => false,
        Expr::Binary { left, right, .. } => contains_agg_ast(left) || contains_agg_ast(right),
        Expr::Unary { expr, .. } | Expr::IsNull { expr, .. } | Expr::Cast { expr, .. } => {
            contains_agg_ast(expr)
        }
        Expr::InList { expr, list, .. } => {
            contains_agg_ast(expr) || list.iter().any(contains_agg_ast)
        }
        Expr::Between { expr, lo, hi, .. } => {
            contains_agg_ast(expr) || contains_agg_ast(lo) || contains_agg_ast(hi)
        }
        Expr::Like { expr, pattern, .. } => contains_agg_ast(expr) || contains_agg_ast(pattern),
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand.as_ref().is_some_and(|e| contains_agg_ast(e))
                || when_then
                    .iter()
                    .any(|(w, t)| contains_agg_ast(w) || contains_agg_ast(t))
                || else_expr.as_ref().is_some_and(|e| contains_agg_ast(e))
        }
        Expr::Function { args, .. } => args.iter().any(contains_agg_ast),
    }
}

pub(in crate::planner) fn col_indices_used(expr: &BoundExpr, out: &mut Vec<u16>) {
    match expr {
        BoundExpr::Col { idx, .. } => out.push(*idx),
        BoundExpr::Literal(_)
        | BoundExpr::Param { .. }
        | BoundExpr::AutoId(_)
        | BoundExpr::CteExists { .. }
        | BoundExpr::CteScalarCount { .. }
        | BoundExpr::CteScalarSubquery { .. } => {}
        BoundExpr::Binary { left, right, .. } => {
            col_indices_used(left, out);
            col_indices_used(right, out);
        }
        BoundExpr::Unary { expr, .. }
        | BoundExpr::IsNull { expr, .. }
        | BoundExpr::Cast { expr, .. } => col_indices_used(expr, out),
        BoundExpr::InList { expr, list, .. } => {
            col_indices_used(expr, out);
            for e in list {
                col_indices_used(e, out);
            }
        }
        BoundExpr::Between { expr, lo, hi, .. } => {
            col_indices_used(expr, out);
            col_indices_used(lo, out);
            col_indices_used(hi, out);
        }
        BoundExpr::Like { expr, pattern, .. } => {
            col_indices_used(expr, out);
            col_indices_used(pattern, out);
        }
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            if let Some(o) = operand {
                col_indices_used(o, out);
            }
            for (w, t) in when_then {
                col_indices_used(w, out);
                col_indices_used(t, out);
            }
            if let Some(e) = else_expr {
                col_indices_used(e, out);
            }
        }
        BoundExpr::Aggregate { arg, .. } => {
            if let Some(a) = arg {
                col_indices_used(a, out);
            }
        }
        BoundExpr::ScalarFunc { args, .. } => {
            for a in args {
                col_indices_used(a, out);
            }
        }
    }
}

pub(in crate::planner) fn shift_cols(expr: &BoundExpr, delta: u16) -> BoundExpr {
    match expr {
        BoundExpr::Col { idx, col_type } => BoundExpr::Col {
            idx: idx - delta,
            col_type: *col_type,
        },
        BoundExpr::Literal(v) => BoundExpr::Literal(v.clone()),
        BoundExpr::Param { idx, expected_type } => BoundExpr::Param {
            idx: *idx,
            expected_type: *expected_type,
        },
        BoundExpr::Binary { op, left, right } => BoundExpr::Binary {
            op: *op,
            left: Box::new(shift_cols(left, delta)),
            right: Box::new(shift_cols(right, delta)),
        },
        BoundExpr::Unary { op, expr } => BoundExpr::Unary {
            op: *op,
            expr: Box::new(shift_cols(expr, delta)),
        },
        BoundExpr::IsNull { expr, negated } => BoundExpr::IsNull {
            expr: Box::new(shift_cols(expr, delta)),
            negated: *negated,
        },
        BoundExpr::InList {
            expr,
            list,
            negated,
        } => BoundExpr::InList {
            expr: Box::new(shift_cols(expr, delta)),
            list: list.iter().map(|e| shift_cols(e, delta)).collect(),
            negated: *negated,
        },
        BoundExpr::Between {
            expr,
            lo,
            hi,
            negated,
        } => BoundExpr::Between {
            expr: Box::new(shift_cols(expr, delta)),
            lo: Box::new(shift_cols(lo, delta)),
            hi: Box::new(shift_cols(hi, delta)),
            negated: *negated,
        },
        BoundExpr::Like {
            expr,
            pattern,
            negated,
        } => BoundExpr::Like {
            expr: Box::new(shift_cols(expr, delta)),
            pattern: Box::new(shift_cols(pattern, delta)),
            negated: *negated,
        },
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => BoundExpr::Case {
            operand: operand.as_ref().map(|e| Box::new(shift_cols(e, delta))),
            when_then: when_then
                .iter()
                .map(|(w, t)| (shift_cols(w, delta), shift_cols(t, delta)))
                .collect(),
            else_expr: else_expr.as_ref().map(|e| Box::new(shift_cols(e, delta))),
        },
        BoundExpr::Cast { expr, target } => BoundExpr::Cast {
            expr: Box::new(shift_cols(expr, delta)),
            target: *target,
        },
        BoundExpr::Aggregate {
            func,
            arg,
            distinct,
        } => BoundExpr::Aggregate {
            func: *func,
            arg: arg.as_ref().map(|e| Box::new(shift_cols(e, delta))),
            distinct: *distinct,
        },
        BoundExpr::ScalarFunc { kind, args } => BoundExpr::ScalarFunc {
            kind: *kind,
            args: args.iter().map(|e| shift_cols(e, delta)).collect(),
        },
        BoundExpr::AutoId(kind) => BoundExpr::AutoId(*kind),
        BoundExpr::CteExists { .. }
        | BoundExpr::CteScalarCount { .. }
        | BoundExpr::CteScalarSubquery { .. } => expr.clone(),
    }
}

pub(in crate::planner) fn rewrite_agg_expr(
    expr: &BoundExpr,
    group_exprs: &[BoundExpr],
    aggs: &mut Vec<AggSpec>,
) -> Result<BoundExpr> {
    if let Some(pos) = group_exprs.iter().position(|g| g == expr) {
        return Ok(BoundExpr::Col {
            idx: pos as u16,
            col_type: expr.inferred_type(),
        });
    }
    match expr {
        BoundExpr::Aggregate {
            func,
            arg,
            distinct,
        } => {
            let spec = AggSpec {
                func: *func,
                arg: arg.as_ref().map(|a| (**a).clone()),
                distinct: *distinct,
                col_type: expr.inferred_type(),
            };
            let pos = if let Some(existing) = aggs.iter().position(|a| a == &spec) {
                existing
            } else {
                aggs.push(spec.clone());
                aggs.len() - 1
            };
            Ok(BoundExpr::Col {
                idx: (group_exprs.len() + pos) as u16,
                col_type: spec.col_type,
            })
        }
        BoundExpr::Literal(v) => Ok(BoundExpr::Literal(v.clone())),
        BoundExpr::Param { idx, expected_type } => Ok(BoundExpr::Param {
            idx: *idx,
            expected_type: *expected_type,
        }),
        BoundExpr::Binary { op, left, right } => Ok(BoundExpr::Binary {
            op: *op,
            left: Box::new(rewrite_agg_expr(left, group_exprs, aggs)?),
            right: Box::new(rewrite_agg_expr(right, group_exprs, aggs)?),
        }),
        BoundExpr::Unary { op, expr } => Ok(BoundExpr::Unary {
            op: *op,
            expr: Box::new(rewrite_agg_expr(expr, group_exprs, aggs)?),
        }),
        BoundExpr::IsNull { expr, negated } => Ok(BoundExpr::IsNull {
            expr: Box::new(rewrite_agg_expr(expr, group_exprs, aggs)?),
            negated: *negated,
        }),
        BoundExpr::InList {
            expr,
            list,
            negated,
        } => {
            let e = rewrite_agg_expr(expr, group_exprs, aggs)?;
            let mut l = Vec::with_capacity(list.len());
            for item in list {
                l.push(rewrite_agg_expr(item, group_exprs, aggs)?);
            }
            Ok(BoundExpr::InList {
                expr: Box::new(e),
                list: l,
                negated: *negated,
            })
        }
        BoundExpr::Between {
            expr,
            lo,
            hi,
            negated,
        } => Ok(BoundExpr::Between {
            expr: Box::new(rewrite_agg_expr(expr, group_exprs, aggs)?),
            lo: Box::new(rewrite_agg_expr(lo, group_exprs, aggs)?),
            hi: Box::new(rewrite_agg_expr(hi, group_exprs, aggs)?),
            negated: *negated,
        }),
        BoundExpr::Like {
            expr,
            pattern,
            negated,
        } => Ok(BoundExpr::Like {
            expr: Box::new(rewrite_agg_expr(expr, group_exprs, aggs)?),
            pattern: Box::new(rewrite_agg_expr(pattern, group_exprs, aggs)?),
            negated: *negated,
        }),
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            let op = match operand {
                Some(e) => Some(Box::new(rewrite_agg_expr(e, group_exprs, aggs)?)),
                None => None,
            };
            let mut branches = Vec::with_capacity(when_then.len());
            for (w, t) in when_then {
                branches.push((
                    rewrite_agg_expr(w, group_exprs, aggs)?,
                    rewrite_agg_expr(t, group_exprs, aggs)?,
                ));
            }
            let el = match else_expr {
                Some(e) => Some(Box::new(rewrite_agg_expr(e, group_exprs, aggs)?)),
                None => None,
            };
            Ok(BoundExpr::Case {
                operand: op,
                when_then: branches,
                else_expr: el,
            })
        }
        BoundExpr::Cast { expr, target } => Ok(BoundExpr::Cast {
            expr: Box::new(rewrite_agg_expr(expr, group_exprs, aggs)?),
            target: *target,
        }),
        BoundExpr::ScalarFunc { kind, args } => {
            let mut out = Vec::with_capacity(args.len());
            for a in args {
                out.push(rewrite_agg_expr(a, group_exprs, aggs)?);
            }
            Ok(BoundExpr::ScalarFunc {
                kind: *kind,
                args: out,
            })
        }
        BoundExpr::AutoId(kind) => Ok(BoundExpr::AutoId(*kind)),
        BoundExpr::CteExists { .. }
        | BoundExpr::CteScalarCount { .. }
        | BoundExpr::CteScalarSubquery { .. } => Ok(expr.clone()),
        BoundExpr::Col { idx, .. } => Err(ZenonError::InvalidSql(format!(
            "column index {idx} must appear in GROUP BY or aggregate function"
        ))),
    }
}
