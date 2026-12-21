use zenon_core::{ColType, Result, TableSchema, Value, ZenonError, parse_ulid_str, parse_uuid_str};

use crate::ast::{AggFuncAst, BinOpAst, Expr, LiteralAst, SelectItem};
use crate::ir::{AggSpec, BoundExpr, OutputCol, ParamIdx, ScalarFuncKind, ZoneOp, ZonePredicate};

#[derive(Debug, Clone)]
pub(super) struct CteScopeMeta {
    pub(super) name: String,
    pub(super) output_cols: Vec<OutputCol>,
}

#[derive(Debug, Clone)]
pub(super) struct ScopeCol {
    pub(super) qualifier: String,
    pub(super) name: String,
    pub(super) idx: u16,
    pub(super) col_type: ColType,
}

#[derive(Debug, Clone, Default)]
pub(super) struct Scope {
    pub(super) cols: Vec<ScopeCol>,
}

impl Scope {
    pub(super) fn from_table(schema: &TableSchema, alias: Option<&str>) -> Self {
        let qualifier = alias.unwrap_or(&schema.name).to_string();
        let cols = schema
            .cols
            .iter()
            .enumerate()
            .map(|(i, c)| ScopeCol {
                qualifier: qualifier.clone(),
                name: c.name.clone(),
                idx: i as u16,
                col_type: c.col_type,
            })
            .collect();
        Self { cols }
    }

    pub(super) fn from_outputs(outputs: &[OutputCol], qualifier: &str) -> Self {
        let cols = outputs
            .iter()
            .enumerate()
            .map(|(i, c)| ScopeCol {
                qualifier: qualifier.to_string(),
                name: c.name.clone(),
                idx: i as u16,
                col_type: c.col_type,
            })
            .collect();
        Self { cols }
    }

    pub(super) fn extend(&mut self, other: &Scope) {
        let base = self.cols.len() as u16;
        for c in &other.cols {
            self.cols.push(ScopeCol {
                qualifier: c.qualifier.clone(),
                name: c.name.clone(),
                idx: base + c.idx,
                col_type: c.col_type,
            });
        }
    }

    pub(super) fn resolve(&self, table: Option<&str>, name: &str) -> Result<(u16, ColType)> {
        if let Some(t) = table {
            for c in &self.cols {
                if c.qualifier.eq_ignore_ascii_case(t) && c.name.eq_ignore_ascii_case(name) {
                    return Ok((c.idx, c.col_type));
                }
            }
            return Err(ZenonError::InvalidSql(format!(
                "unknown column '{t}.{name}'"
            )));
        }
        let mut found: Option<(u16, ColType)> = None;
        for c in &self.cols {
            if c.name.eq_ignore_ascii_case(name) {
                if found.is_some() {
                    return Err(ZenonError::InvalidSql(format!(
                        "ambiguous column reference '{name}'"
                    )));
                }
                found = Some((c.idx, c.col_type));
            }
        }
        found.ok_or_else(|| ZenonError::InvalidSql(format!("unknown column '{name}'")))
    }

    pub(super) fn identity_projection(&self) -> (Vec<BoundExpr>, Vec<OutputCol>) {
        let exprs = self
            .cols
            .iter()
            .map(|c| BoundExpr::Col {
                idx: c.idx,
                col_type: c.col_type,
            })
            .collect();
        let out = self
            .cols
            .iter()
            .map(|c| OutputCol {
                name: c.name.clone(),
                col_type: c.col_type,
            })
            .collect();
        (exprs, out)
    }
}

pub(super) fn coerce_bound_for_type(expr: &mut BoundExpr, target: ColType) -> Result<()> {
    match expr {
        BoundExpr::Param { expected_type, .. } => {
            *expected_type = Some(target);
        }
        BoundExpr::Literal(Value::Text(s)) => match target {
            ColType::Uuid => {
                let bytes = parse_uuid_str(s)
                    .ok_or_else(|| ZenonError::InvalidArg(format!("invalid UUID literal '{s}'")))?;
                *expr = BoundExpr::Literal(Value::Uuid(bytes));
            }
            ColType::Ulid => {
                let bytes = parse_ulid_str(s)
                    .ok_or_else(|| ZenonError::InvalidArg(format!("invalid ULID literal '{s}'")))?;
                *expr = BoundExpr::Literal(Value::Ulid(bytes));
            }
            _ => {}
        },
        _ => {}
    }
    Ok(())
}

pub(super) fn bind_expr(expr: &Expr, scope: &Scope) -> Result<BoundExpr> {
    bind_expr_with_ctes(expr, scope, &[])
}

pub(super) fn bind_expr_with_ctes(
    expr: &Expr,
    scope: &Scope,
    ctes: &[CteScopeMeta],
) -> Result<BoundExpr> {
    match expr {
        Expr::Literal(lit) => Ok(BoundExpr::Literal(match lit {
            LiteralAst::Null => Value::Null,
            LiteralAst::Bool(b) => Value::Bool(*b),
            LiteralAst::Int(v) => Value::Int64(*v),
            LiteralAst::Float(v) => Value::Float64(*v),
            LiteralAst::String(s) => Value::Text(s.clone()),
        })),
        Expr::Param(idx) => Ok(BoundExpr::Param {
            idx: ParamIdx(idx.saturating_sub(1)),
            expected_type: None,
        }),
        Expr::Column { table, name } => {
            let (idx, col_type) = scope.resolve(table.as_deref(), name)?;
            Ok(BoundExpr::Col { idx, col_type })
        }
        Expr::Binary { op, left, right } => {
            let mut l = bind_expr_with_ctes(left, scope, ctes)?;
            let mut r = bind_expr_with_ctes(right, scope, ctes)?;
            if matches!(
                op,
                BinOpAst::Eq
                    | BinOpAst::Neq
                    | BinOpAst::Lt
                    | BinOpAst::Le
                    | BinOpAst::Gt
                    | BinOpAst::Ge
            ) {
                if matches!(l, BoundExpr::Col { .. }) {
                    let lt = l.inferred_type();
                    coerce_bound_for_type(&mut r, lt)?;
                } else if matches!(r, BoundExpr::Col { .. }) {
                    let rt = r.inferred_type();
                    coerce_bound_for_type(&mut l, rt)?;
                } else {
                    let lt = l.inferred_type();
                    let rt = r.inferred_type();
                    if matches!(lt, ColType::Uuid | ColType::Ulid) {
                        coerce_bound_for_type(&mut r, lt)?;
                    } else if matches!(rt, ColType::Uuid | ColType::Ulid) {
                        coerce_bound_for_type(&mut l, rt)?;
                    }
                }
            }
            Ok(BoundExpr::Binary {
                op: *op,
                left: Box::new(l),
                right: Box::new(r),
            })
        }
        Expr::Unary { op, expr } => Ok(BoundExpr::Unary {
            op: *op,
            expr: Box::new(bind_expr_with_ctes(expr, scope, ctes)?),
        }),
        Expr::IsNull { expr, negated } => Ok(BoundExpr::IsNull {
            expr: Box::new(bind_expr_with_ctes(expr, scope, ctes)?),
            negated: *negated,
        }),
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            let bound = bind_expr_with_ctes(expr, scope, ctes)?;
            let lhs_ty = bound.inferred_type();
            let mut items = Vec::with_capacity(list.len());
            for item in list {
                let mut bi = bind_expr_with_ctes(item, scope, ctes)?;
                if matches!(lhs_ty, ColType::Uuid | ColType::Ulid) {
                    coerce_bound_for_type(&mut bi, lhs_ty)?;
                }
                items.push(bi);
            }
            Ok(BoundExpr::InList {
                expr: Box::new(bound),
                list: items,
                negated: *negated,
            })
        }
        Expr::Between {
            expr,
            lo,
            hi,
            negated,
        } => {
            let bound = bind_expr_with_ctes(expr, scope, ctes)?;
            let lhs_ty = bound.inferred_type();
            let mut blo = bind_expr_with_ctes(lo, scope, ctes)?;
            let mut bhi = bind_expr_with_ctes(hi, scope, ctes)?;
            if matches!(lhs_ty, ColType::Uuid | ColType::Ulid) {
                coerce_bound_for_type(&mut blo, lhs_ty)?;
                coerce_bound_for_type(&mut bhi, lhs_ty)?;
            }
            Ok(BoundExpr::Between {
                expr: Box::new(bound),
                lo: Box::new(blo),
                hi: Box::new(bhi),
                negated: *negated,
            })
        }
        Expr::Like {
            expr,
            pattern,
            negated,
        } => Ok(BoundExpr::Like {
            expr: Box::new(bind_expr_with_ctes(expr, scope, ctes)?),
            pattern: Box::new(bind_expr_with_ctes(pattern, scope, ctes)?),
            negated: *negated,
        }),
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            let op = match operand {
                Some(e) => Some(Box::new(bind_expr_with_ctes(e, scope, ctes)?)),
                None => None,
            };
            let mut branches = Vec::with_capacity(when_then.len());
            for (w, t) in when_then {
                branches.push((
                    bind_expr_with_ctes(w, scope, ctes)?,
                    bind_expr_with_ctes(t, scope, ctes)?,
                ));
            }
            let el = match else_expr {
                Some(e) => Some(Box::new(bind_expr_with_ctes(e, scope, ctes)?)),
                None => None,
            };
            Ok(BoundExpr::Case {
                operand: op,
                when_then: branches,
                else_expr: el,
            })
        }
        Expr::Cast { expr, target } => Ok(BoundExpr::Cast {
            expr: Box::new(bind_expr_with_ctes(expr, scope, ctes)?),
            target: *target,
        }),
        Expr::Aggregate {
            func,
            arg,
            distinct,
        } => {
            let b_arg = match arg {
                Some(a) => Some(Box::new(bind_expr_with_ctes(a, scope, ctes)?)),
                None => None,
            };
            Ok(BoundExpr::Aggregate {
                func: *func,
                arg: b_arg,
                distinct: *distinct,
            })
        }
        Expr::Function { name, args } => {
            let kind = match name.as_str() {
                "coalesce" => ScalarFuncKind::Coalesce,
                "abs" => ScalarFuncKind::Abs,
                "lower" => ScalarFuncKind::Lower,
                "upper" => ScalarFuncKind::Upper,
                "length" | "char_length" => ScalarFuncKind::Length,
                "snowflake" => {
                    if !args.is_empty() {
                        return Err(ZenonError::InvalidSql(
                            "SNOWFLAKE() takes 0 arguments".into(),
                        ));
                    }
                    ScalarFuncKind::Snowflake
                }
                "uuid7" => {
                    if !args.is_empty() {
                        return Err(ZenonError::InvalidSql("UUID7() takes 0 arguments".into()));
                    }
                    ScalarFuncKind::Uuid7
                }
                "uuid4" => {
                    if !args.is_empty() {
                        return Err(ZenonError::InvalidSql("UUID4() takes 0 arguments".into()));
                    }
                    ScalarFuncKind::Uuid4
                }
                "ulid" => {
                    if !args.is_empty() {
                        return Err(ZenonError::InvalidSql("ULID() takes 0 arguments".into()));
                    }
                    ScalarFuncKind::Ulid
                }
                _ => {
                    return Err(ZenonError::InvalidSql(format!(
                        "unsupported function '{name}'"
                    )));
                }
            };
            let mut b_args = Vec::with_capacity(args.len());
            for a in args {
                b_args.push(bind_expr_with_ctes(a, scope, ctes)?);
            }
            Ok(BoundExpr::ScalarFunc { kind, args: b_args })
        }
        Expr::Exists { query, negated } => {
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
                negated: *negated,
            })
        }
        Expr::ScalarSubquery(query) => {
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
    }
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

pub(super) fn contains_agg_ast(expr: &Expr) -> bool {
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

pub(super) fn split_conjuncts(expr: BoundExpr, out: &mut Vec<BoundExpr>) {
    if let BoundExpr::Binary {
        op: BinOpAst::And,
        left,
        right,
    } = expr
    {
        split_conjuncts(*left, out);
        split_conjuncts(*right, out);
    } else {
        out.push(expr);
    }
}

pub(super) fn combine_conjuncts(mut exprs: Vec<BoundExpr>) -> Option<BoundExpr> {
    if exprs.is_empty() {
        return None;
    }
    let mut acc = exprs.remove(0);
    for e in exprs {
        acc = BoundExpr::Binary {
            op: BinOpAst::And,
            left: Box::new(acc),
            right: Box::new(e),
        };
    }
    Some(acc)
}

fn extract_col_eq_const(expr: &BoundExpr) -> Option<(u16, BoundExpr)> {
    let BoundExpr::Binary {
        op: BinOpAst::Eq,
        left,
        right,
    } = expr
    else {
        return None;
    };
    if let BoundExpr::Col { idx, .. } = left.as_ref()
        && !contains_col(right)
    {
        return Some((*idx, (**right).clone()));
    }
    if let BoundExpr::Col { idx, .. } = right.as_ref()
        && !contains_col(left)
    {
        return Some((*idx, (**left).clone()));
    }
    None
}

pub(super) fn extract_zone_predicate(expr: &BoundExpr) -> Option<ZonePredicate> {
    match expr {
        BoundExpr::Binary { op, left, right } => {
            let (col_idx, col_type, zop, val) = match (left.as_ref(), right.as_ref()) {
                (BoundExpr::Col { idx, col_type }, rhs) if !contains_col(rhs) => {
                    let zop = match op {
                        BinOpAst::Eq => ZoneOp::Eq,
                        BinOpAst::Gt => ZoneOp::Gt,
                        BinOpAst::Ge => ZoneOp::Ge,
                        BinOpAst::Lt => ZoneOp::Lt,
                        BinOpAst::Le => ZoneOp::Le,
                        _ => return None,
                    };
                    (*idx, *col_type, zop, rhs.clone())
                }
                (lhs, BoundExpr::Col { idx, col_type }) if !contains_col(lhs) => {
                    let zop = match op {
                        BinOpAst::Eq => ZoneOp::Eq,
                        BinOpAst::Gt => ZoneOp::Lt,
                        BinOpAst::Ge => ZoneOp::Le,
                        BinOpAst::Lt => ZoneOp::Gt,
                        BinOpAst::Le => ZoneOp::Ge,
                        _ => return None,
                    };
                    (*idx, *col_type, zop, lhs.clone())
                }
                _ => return None,
            };
            if !matches!(
                col_type,
                ColType::Int32
                    | ColType::Int64
                    | ColType::Float64
                    | ColType::Timestamp
                    | ColType::Uuid
                    | ColType::Ulid
            ) {
                return None;
            }
            Some(ZonePredicate {
                col_idx,
                op: zop,
                val,
                hi_val: None,
            })
        }
        BoundExpr::Between {
            expr,
            lo,
            hi,
            negated: false,
        } => {
            let BoundExpr::Col { idx, col_type } = expr.as_ref() else {
                return None;
            };
            if !matches!(
                col_type,
                ColType::Int32
                    | ColType::Int64
                    | ColType::Float64
                    | ColType::Timestamp
                    | ColType::Uuid
                    | ColType::Ulid
            ) {
                return None;
            }
            if contains_col(lo) || contains_col(hi) {
                return None;
            }
            Some(ZonePredicate {
                col_idx: *idx,
                op: ZoneOp::Between,
                val: (**lo).clone(),
                hi_val: Some((**hi).clone()),
            })
        }
        _ => None,
    }
}

pub(super) fn match_key_columns(
    cols: &[u16],
    conjuncts: &[BoundExpr],
) -> Option<(Vec<BoundExpr>, Vec<usize>)> {
    if cols.is_empty() {
        return None;
    }
    let mut exprs = Vec::with_capacity(cols.len());
    let mut used = Vec::with_capacity(cols.len());
    for &target_col in cols {
        let mut matched = None;
        for (ci, c) in conjuncts.iter().enumerate() {
            if let Some((col_idx, rhs)) = extract_col_eq_const(c)
                && col_idx == target_col
            {
                matched = Some((rhs, ci));
                break;
            }
        }
        let (rhs, ci) = matched?;
        exprs.push(rhs);
        used.push(ci);
    }
    Some((exprs, used))
}

pub(super) fn expand_select_items(
    items: &[SelectItem],
    scope: &Scope,
) -> Result<Vec<(Expr, Option<String>)>> {
    let mut expanded = Vec::new();
    for item in items {
        match item {
            SelectItem::Wildcard => {
                for c in &scope.cols {
                    expanded.push((
                        Expr::Column {
                            table: Some(c.qualifier.clone()),
                            name: c.name.clone(),
                        },
                        Some(c.name.clone()),
                    ));
                }
            }
            SelectItem::QualifiedWildcard(q) => {
                let mut matched = false;
                for c in &scope.cols {
                    if c.qualifier.eq_ignore_ascii_case(q) {
                        matched = true;
                        expanded.push((
                            Expr::Column {
                                table: Some(c.qualifier.clone()),
                                name: c.name.clone(),
                            },
                            Some(c.name.clone()),
                        ));
                    }
                }
                if !matched {
                    return Err(ZenonError::InvalidSql(format!(
                        "unknown table qualifier '{q}'"
                    )));
                }
            }
            SelectItem::Expr { expr, alias } => {
                expanded.push((expr.clone(), alias.clone()));
            }
        }
    }
    Ok(expanded)
}

pub(super) fn default_col_name(expr: &Expr, idx: usize) -> String {
    match expr {
        Expr::Column { name, .. } => name.clone(),
        Expr::Aggregate { func, .. } => format!("{func:?}").to_ascii_lowercase(),
        _ => format!("col_{idx}"),
    }
}

pub(super) fn col_indices_used(expr: &BoundExpr, out: &mut Vec<u16>) {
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

pub(super) fn shift_cols(expr: &BoundExpr, delta: u16) -> BoundExpr {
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

pub(super) fn is_colocated(
    left_schema: Option<&TableSchema>,
    right_schema: Option<&TableSchema>,
    left_keys: &[BoundExpr],
    right_keys: &[BoundExpr],
) -> bool {
    let (Some(ls), Some(rs)) = (left_schema, right_schema) else {
        return false;
    };
    if ls.pure_range
        || rs.pure_range
        || ls.bucket_count != rs.bucket_count
        || ls.layout.partition_cols.is_empty()
        || ls.layout.partition_cols.len() != rs.layout.partition_cols.len()
    {
        return false;
    }
    let part_len = ls.layout.partition_cols.len();
    if left_keys.len() < part_len || right_keys.len() < part_len {
        return false;
    }
    for i in 0..part_len {
        let l_match = matches!(left_keys[i], BoundExpr::Col { idx, .. } if idx == ls.layout.partition_cols[i]);
        let r_match = matches!(right_keys[i], BoundExpr::Col { idx, .. } if idx == rs.layout.partition_cols[i]);
        if !l_match || !r_match {
            return false;
        }
    }
    true
}

pub(super) fn rewrite_agg_expr(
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
