use zenon_core::{ColType, Result, Value, ZenonError};

use crate::ast::{
    CteBody, Expr, InsertSource, InsertStmt, LiteralAst, OnConflictAction, OnConflictClause,
    SelectItem,
};
use crate::ir::{BoundExpr, BoundOnConflict, ParamIdx, WriteCteStep, WriteCteStepKind};

use super::super::CatalogProvider;
use super::super::dml::{plan_dml_access, plan_dml_from_cte_access};
use super::super::expr::{CteScopeMeta, coerce_bound_for_type};
use super::guard::extract_existence_guard;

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
