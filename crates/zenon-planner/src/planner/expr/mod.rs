mod subquery;

use zenon_core::{ColType, Result, TableSchema, Value, ZenonError, parse_ulid_str, parse_uuid_str};

use crate::ast::{BinOpAst, Expr, LiteralAst, SelectItem};
use crate::ir::{BoundExpr, OutputCol, ParamIdx, ScalarFuncKind, ZoneOp, ZonePredicate};

pub(crate) use subquery::col_indices_used;
pub(super) use subquery::{CteScopeMeta, contains_agg_ast, rewrite_agg_expr, shift_cols};
pub(super) use subquery::contains_col;
use subquery::{bind_exists_subquery, bind_scalar_subquery};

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
    pub(super) row_width: u16,
}

impl Scope {
    pub(super) fn from_table(schema: &TableSchema, alias: Option<&str>) -> Self {
        let qualifier = alias.unwrap_or(&schema.name).to_string();
        let cols = schema
            .cols
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.dropped)
            .map(|(i, c)| ScopeCol {
                qualifier: qualifier.clone(),
                name: c.name.clone(),
                idx: i as u16,
                col_type: c.col_type,
            })
            .collect();
        Self {
            cols,
            row_width: schema.cols.len() as u16,
        }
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
        Self {
            cols,
            row_width: outputs.len() as u16,
        }
    }

    pub(super) fn extend(&mut self, other: &Scope) {
        let base = self.row_width;
        for c in &other.cols {
            self.cols.push(ScopeCol {
                qualifier: c.qualifier.clone(),
                name: c.name.clone(),
                idx: base + c.idx,
                col_type: c.col_type,
            });
        }
        self.row_width = self.row_width.saturating_add(other.row_width);
    }

    pub(super) fn raw_table_projection(schema: &TableSchema) -> (Vec<BoundExpr>, Vec<OutputCol>) {
        let exprs = schema
            .cols
            .iter()
            .enumerate()
            .map(|(i, c)| BoundExpr::Col {
                idx: i as u16,
                col_type: c.col_type,
            })
            .collect();
        let out = schema
            .cols
            .iter()
            .map(|c| OutputCol {
                name: c.name.clone(),
                col_type: c.col_type,
            })
            .collect();
        (exprs, out)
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
            if c.qualifier.eq_ignore_ascii_case("excluded") {
                continue;
            }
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
            ColType::Decimal64(scale) => {
                let val = zenon_core::parse_decimal64(s, scale)?;
                *expr = BoundExpr::Literal(Value::Decimal64 { val, scale });
            }
            ColType::Decimal128(scale) => {
                let val = zenon_core::parse_decimal128(s, scale)?;
                *expr = BoundExpr::Literal(Value::decimal128(val, scale));
            }
            _ => {}
        },
        BoundExpr::Literal(Value::Float64(f)) => match target {
            ColType::Decimal64(scale) => {
                let val = zenon_core::parse_decimal64(&f.to_string(), scale)?;
                *expr = BoundExpr::Literal(Value::Decimal64 { val, scale });
            }
            ColType::Decimal128(scale) => {
                let val = zenon_core::parse_decimal128(&f.to_string(), scale)?;
                *expr = BoundExpr::Literal(Value::decimal128(val, scale));
            }
            _ => {}
        },
        BoundExpr::Literal(Value::Int64(n)) => match target {
            ColType::Decimal64(scale) => {
                let val = zenon_core::rescale_i64(*n, 0, scale)?;
                *expr = BoundExpr::Literal(Value::Decimal64 { val, scale });
            }
            ColType::Decimal128(scale) => {
                let val = zenon_core::rescale_i128(*n as i128, 0, scale)?;
                *expr = BoundExpr::Literal(Value::decimal128(val, scale));
            }
            _ => {}
        },
        BoundExpr::Literal(Value::Decimal128 { raw, scale }) => match target {
            ColType::Decimal64(ts) => {
                let v = zenon_core::rescale_i128(zenon_core::dec128_to_i128(*raw), *scale, ts)?;
                let n = i64::try_from(v).map_err(|_| {
                    ZenonError::NumericOverflow(format!("value overflows DECIMAL64({ts})"))
                })?;
                *expr = BoundExpr::Literal(Value::Decimal64 { val: n, scale: ts });
            }
            ColType::Decimal128(ts) if *scale != ts => {
                let v = zenon_core::rescale_i128(zenon_core::dec128_to_i128(*raw), *scale, ts)?;
                *expr = BoundExpr::Literal(Value::decimal128(v, ts));
            }
            _ => {}
        },
        BoundExpr::Literal(Value::Decimal64 { val, scale }) => match target {
            ColType::Decimal64(ts) if *scale != ts => {
                let v = zenon_core::rescale_i64(*val, *scale, ts)?;
                *expr = BoundExpr::Literal(Value::Decimal64 { val: v, scale: ts });
            }
            ColType::Decimal128(ts) => {
                let v = zenon_core::rescale_i128(*val as i128, *scale, ts)?;
                *expr = BoundExpr::Literal(Value::decimal128(v, ts));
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
            LiteralAst::Decimal(s) => {
                let (abs, scale, neg) = zenon_core::parse_decimal_parts(s)?;
                let v128 = if neg {
                    if abs == (i128::MAX as u128) + 1 {
                        i128::MIN
                    } else {
                        -(abs as i128)
                    }
                } else if abs <= i128::MAX as u128 {
                    abs as i128
                } else {
                    return Err(ZenonError::NumericOverflow(format!(
                        "decimal literal '{s}' overflow"
                    )));
                };
                Value::decimal128(v128, scale)
            }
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
                if let Some((_, lt)) = unwrap_col_expr(&l) {
                    coerce_bound_for_type(&mut r, lt)?;
                } else if let Some((_, rt)) = unwrap_col_expr(&r) {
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
                if matches!(
                    lhs_ty,
                    ColType::Uuid | ColType::Ulid | ColType::Decimal64(_) | ColType::Decimal128(_)
                ) {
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
            if matches!(
                lhs_ty,
                ColType::Uuid | ColType::Ulid | ColType::Decimal64(_) | ColType::Decimal128(_)
            ) {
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
        Expr::Exists { query, negated } => bind_exists_subquery(query, *negated, ctes),
        Expr::ScalarSubquery(query) => bind_scalar_subquery(query, ctes),
    }
}

pub(super) fn unwrap_col_expr(expr: &BoundExpr) -> Option<(u16, ColType)> {
    match expr {
        BoundExpr::Col { idx, col_type } => Some((*idx, *col_type)),
        BoundExpr::Cast { expr, target } => {
            let (idx, col_type) = unwrap_col_expr(expr)?;
            if *target == col_type {
                Some((idx, col_type))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn collect_or_in_items(
    expr: &BoundExpr,
    target: &mut Option<(u16, ColType)>,
    out: &mut Vec<BoundExpr>,
) -> bool {
    match expr {
        BoundExpr::Binary {
            op: BinOpAst::Or,
            left,
            right,
        } => collect_or_in_items(left, target, out) && collect_or_in_items(right, target, out),
        BoundExpr::Binary {
            op: BinOpAst::Eq,
            left,
            right,
        } => {
            let (col, rhs) = match (unwrap_col_expr(left), unwrap_col_expr(right)) {
                (Some(c), _) if !contains_col(right) => (c, right.as_ref()),
                (_, Some(c)) if !contains_col(left) => (c, left.as_ref()),
                _ => return false,
            };
            match target {
                None => *target = Some(col),
                Some(prev) if prev.0 != col.0 => return false,
                _ => {}
            }
            out.push(rhs.clone());
            true
        }
        BoundExpr::InList {
            expr,
            list,
            negated: false,
        } => {
            let Some(col) = unwrap_col_expr(expr) else {
                return false;
            };
            if list.iter().any(contains_col) {
                return false;
            }
            match target {
                None => *target = Some(col),
                Some(prev) if prev.0 != col.0 => return false,
                _ => {}
            }
            out.extend(list.iter().cloned());
            true
        }
        _ => false,
    }
}

fn normalize_or_to_in(expr: BoundExpr) -> BoundExpr {
    if !matches!(
        expr,
        BoundExpr::Binary {
            op: BinOpAst::Or,
            ..
        }
    ) {
        return expr;
    }
    let mut target = None;
    let mut items = Vec::new();
    if collect_or_in_items(&expr, &mut target, &mut items)
        && let Some((idx, col_type)) = target
        && !items.is_empty()
    {
        return BoundExpr::InList {
            expr: Box::new(BoundExpr::Col { idx, col_type }),
            list: items,
            negated: false,
        };
    }
    expr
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
        out.push(normalize_or_to_in(expr));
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

pub(super) fn extract_col_eq_const(expr: &BoundExpr) -> Option<(u16, BoundExpr)> {
    let BoundExpr::Binary {
        op: BinOpAst::Eq,
        left,
        right,
    } = expr
    else {
        return None;
    };
    if let Some((idx, _)) = unwrap_col_expr(left)
        && !contains_col(right)
    {
        return Some((idx, (**right).clone()));
    }
    if let Some((idx, _)) = unwrap_col_expr(right)
        && !contains_col(left)
    {
        return Some((idx, (**left).clone()));
    }
    None
}

pub(super) fn match_pk_multi_columns(
    pk_cols: &[u16],
    conjuncts: &[BoundExpr],
) -> Option<(Vec<BoundExpr>, Vec<BoundExpr>, Vec<usize>)> {
    let (&last_col, prefix_cols) = pk_cols.split_last()?;
    let mut prefix_exprs = Vec::with_capacity(prefix_cols.len());
    let mut used = Vec::with_capacity(pk_cols.len());
    for &target_col in prefix_cols {
        let mut matched = None;
        for (ci, c) in conjuncts.iter().enumerate() {
            if used.contains(&ci) {
                continue;
            }
            if let Some((col_idx, rhs)) = extract_col_eq_const(c)
                && col_idx == target_col
            {
                matched = Some((rhs, ci));
                break;
            }
        }
        let (rhs, ci) = matched?;
        prefix_exprs.push(rhs);
        used.push(ci);
    }
    for (ci, c) in conjuncts.iter().enumerate() {
        if used.contains(&ci) {
            continue;
        }
        if let BoundExpr::InList {
            expr,
            list,
            negated: false,
        } = c
            && unwrap_col_expr(expr).is_some_and(|(idx, _)| idx == last_col)
            && !list.is_empty()
            && !list.iter().any(contains_col)
        {
            used.push(ci);
            return Some((prefix_exprs, list.clone(), used));
        }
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
                    | ColType::Decimal64(_)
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
                    | ColType::Decimal64(_)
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
