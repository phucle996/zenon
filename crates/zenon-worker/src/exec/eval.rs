use std::cmp::Ordering;

use zenon_core::{
    AutoIdKind, ColType, Result, UlidGen, Uuid4Gen, Uuid7Gen, Value, ZenonError,
    next_global_snowflake, parse_ulid_str, parse_uuid_str,
};
use zenon_planner::{BinOpAst, BoundExpr, ScalarFuncKind, UnaryOpAst};

pub(super) fn eval_projection(
    exprs: &[BoundExpr],
    row: &[Value],
    params: &[Value],
) -> Result<Vec<Value>> {
    eval_projection_with_ctes(exprs, row, params, &[])
}

pub(super) fn eval_projection_with_ctes(
    exprs: &[BoundExpr],
    row: &[Value],
    params: &[Value],
    ctes: &[Vec<Vec<Value>>],
) -> Result<Vec<Value>> {
    let mut out = Vec::with_capacity(exprs.len());
    for e in exprs {
        out.push(eval_expr_with_ctes(e, row, params, ctes)?);
    }
    Ok(out)
}

#[inline]
pub(super) fn eval_pred(expr: &BoundExpr, row: &[Value], params: &[Value]) -> Result<bool> {
    eval_pred_with_ctes(expr, row, params, &[])
}

#[inline]
pub(super) fn eval_pred_with_ctes(
    expr: &BoundExpr,
    row: &[Value],
    params: &[Value],
    ctes: &[Vec<Vec<Value>>],
) -> Result<bool> {
    Ok(matches!(
        eval_expr_with_ctes(expr, row, params, ctes)?,
        Value::Bool(true)
    ))
}

pub fn eval_expr(expr: &BoundExpr, row: &[Value], params: &[Value]) -> Result<Value> {
    eval_expr_with_ctes(expr, row, params, &[])
}

#[cold]
#[inline(never)]
fn err_overflow(msg: &'static str) -> ZenonError {
    ZenonError::NumericOverflow(msg.to_owned())
}

#[cold]
#[inline(never)]
fn err_div_zero(msg: &'static str) -> ZenonError {
    ZenonError::DivisionByZero(msg.to_owned())
}

#[cold]
#[inline(never)]
fn err_invalid_arg(msg: &'static str) -> ZenonError {
    ZenonError::InvalidArg(msg.to_owned())
}

#[cold]
#[inline(never)]
fn err_missing_param(idx: u16) -> ZenonError {
    ZenonError::InvalidArg(format!("missing parameter ${}", idx + 1))
}

pub(super) fn eval_expr_with_ctes(
    expr: &BoundExpr,
    row: &[Value],
    params: &[Value],
    ctes: &[Vec<Vec<Value>>],
) -> Result<Value> {
    match expr {
        BoundExpr::Col { idx, .. } => row
            .get(*idx as usize)
            .cloned()
            .ok_or_else(|| err_invalid_arg("column index out of bounds")),
        BoundExpr::Literal(v) => Ok(v.clone()),
        BoundExpr::Param { idx, .. } => params
            .get(idx.0 as usize)
            .cloned()
            .ok_or_else(|| err_missing_param(idx.0)),
        BoundExpr::Unary { op, expr } => {
            let v = eval_expr_with_ctes(expr, row, params, ctes)?;
            if v.is_null() {
                return Ok(Value::Null);
            }
            match op {
                UnaryOpAst::Not => match v {
                    Value::Bool(b) => Ok(Value::Bool(!b)),
                    _ => Err(err_invalid_arg("NOT requires boolean operand")),
                },
                UnaryOpAst::Neg => match v {
                    Value::Int32(n) => n
                        .checked_neg()
                        .map(Value::Int32)
                        .ok_or_else(|| err_overflow("INT32 negation overflow")),
                    Value::Int64(n) => n
                        .checked_neg()
                        .map(Value::Int64)
                        .ok_or_else(|| err_overflow("INT64 negation overflow")),
                    Value::Float64(f) => Ok(Value::Float64(-f)),
                    Value::Decimal64 { val, scale } => val
                        .checked_neg()
                        .map(|n| Value::Decimal64 { val: n, scale })
                        .ok_or_else(|| err_overflow("DECIMAL64 negation overflow")),
                    Value::Decimal128 { raw, scale } => zenon_core::dec128_to_i128(raw)
                        .checked_neg()
                        .map(|n| Value::decimal128(n, scale))
                        .ok_or_else(|| err_overflow("DECIMAL128 negation overflow")),
                    _ => Err(err_invalid_arg("unary '-' requires numeric operand")),
                },
            }
        }
        BoundExpr::Binary { op, left, right } => {
            if *op == BinOpAst::And {
                let lv = eval_expr_with_ctes(left, row, params, ctes)?;
                if matches!(lv, Value::Bool(false)) {
                    return Ok(Value::Bool(false));
                }
                let rv = eval_expr_with_ctes(right, row, params, ctes)?;
                if matches!(rv, Value::Bool(false)) {
                    return Ok(Value::Bool(false));
                }
                if lv.is_null() || rv.is_null() {
                    return Ok(Value::Null);
                }
                return Ok(Value::Bool(
                    matches!(lv, Value::Bool(true)) && matches!(rv, Value::Bool(true)),
                ));
            }
            if *op == BinOpAst::Or {
                let lv = eval_expr_with_ctes(left, row, params, ctes)?;
                if matches!(lv, Value::Bool(true)) {
                    return Ok(Value::Bool(true));
                }
                let rv = eval_expr_with_ctes(right, row, params, ctes)?;
                if matches!(rv, Value::Bool(true)) {
                    return Ok(Value::Bool(true));
                }
                if lv.is_null() || rv.is_null() {
                    return Ok(Value::Null);
                }
                return Ok(Value::Bool(false));
            }
            let lv = eval_expr_with_ctes(left, row, params, ctes)?;
            let rv = eval_expr_with_ctes(right, row, params, ctes)?;
            if lv.is_null() || rv.is_null() {
                return Ok(Value::Null);
            }
            eval_binary_non_null(*op, &lv, &rv)
        }
        BoundExpr::IsNull { expr, negated } => {
            let v = eval_expr_with_ctes(expr, row, params, ctes)?;
            Ok(Value::Bool(v.is_null() ^ *negated))
        }
        BoundExpr::InList {
            expr,
            list,
            negated,
        } => {
            let lhs = eval_expr_with_ctes(expr, row, params, ctes)?;
            if lhs.is_null() {
                return Ok(Value::Null);
            }
            let mut saw_null = false;
            for item in list {
                let iv = eval_expr_with_ctes(item, row, params, ctes)?;
                if iv.is_null() {
                    saw_null = true;
                } else if lhs.cmp_sql(&iv) == Ordering::Equal {
                    return Ok(Value::Bool(!negated));
                }
            }
            if saw_null {
                Ok(Value::Null)
            } else {
                Ok(Value::Bool(*negated))
            }
        }
        BoundExpr::Between {
            expr,
            lo,
            hi,
            negated,
        } => {
            let v = eval_expr_with_ctes(expr, row, params, ctes)?;
            let lv = eval_expr_with_ctes(lo, row, params, ctes)?;
            let hv = eval_expr_with_ctes(hi, row, params, ctes)?;
            if v.is_null() || lv.is_null() || hv.is_null() {
                return Ok(Value::Null);
            }
            let inside = v.cmp_sql(&lv) != Ordering::Less && v.cmp_sql(&hv) != Ordering::Greater;
            Ok(Value::Bool(inside ^ *negated))
        }
        BoundExpr::Like {
            expr,
            pattern,
            negated,
        } => {
            let lv = eval_expr_with_ctes(expr, row, params, ctes)?;
            let pv = eval_expr_with_ctes(pattern, row, params, ctes)?;
            if lv.is_null() || pv.is_null() {
                return Ok(Value::Null);
            }
            let (Value::Text(s), Value::Text(pat)) = (lv, pv) else {
                return Err(ZenonError::InvalidArg("LIKE requires text operands".into()));
            };
            let matched = sql_like_match(&s, &pat);
            Ok(Value::Bool(matched ^ *negated))
        }
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            if let Some(op_expr) = operand {
                let op_val = eval_expr_with_ctes(op_expr, row, params, ctes)?;
                if !op_val.is_null() {
                    for (w, t) in when_then {
                        let wv = eval_expr_with_ctes(w, row, params, ctes)?;
                        if !wv.is_null() && op_val.cmp_sql(&wv) == Ordering::Equal {
                            return eval_expr_with_ctes(t, row, params, ctes);
                        }
                    }
                }
            } else {
                for (w, t) in when_then {
                    if eval_pred_with_ctes(w, row, params, ctes)? {
                        return eval_expr_with_ctes(t, row, params, ctes);
                    }
                }
            }
            match else_expr {
                Some(e) => eval_expr_with_ctes(e, row, params, ctes),
                None => Ok(Value::Null),
            }
        }
        BoundExpr::Cast { expr, target } => {
            let v = eval_expr_with_ctes(expr, row, params, ctes)?;
            cast_value(v, *target)
        }
        BoundExpr::ScalarFunc { kind, args } => match kind {
            ScalarFuncKind::Coalesce => {
                for a in args {
                    let v = eval_expr_with_ctes(a, row, params, ctes)?;
                    if !v.is_null() {
                        return Ok(v);
                    }
                }
                Ok(Value::Null)
            }
            ScalarFuncKind::Abs => {
                let v = eval_expr_with_ctes(&args[0], row, params, ctes)?;
                match v {
                    Value::Null => Ok(Value::Null),
                    Value::Int32(n) => n
                        .checked_abs()
                        .map(Value::Int32)
                        .ok_or_else(|| ZenonError::NumericOverflow("INT32 abs overflow".into())),
                    Value::Int64(n) => n
                        .checked_abs()
                        .map(Value::Int64)
                        .ok_or_else(|| ZenonError::NumericOverflow("INT64 abs overflow".into())),
                    Value::Float64(f) => Ok(Value::Float64(f.abs())),
                    Value::Decimal64 { val, scale } => val
                        .checked_abs()
                        .map(|n| Value::Decimal64 { val: n, scale })
                        .ok_or_else(|| {
                            ZenonError::NumericOverflow("DECIMAL64 abs overflow".into())
                        }),
                    Value::Decimal128 { raw, scale } => zenon_core::dec128_to_i128(raw)
                        .checked_abs()
                        .map(|n| Value::decimal128(n, scale))
                        .ok_or_else(|| {
                            ZenonError::NumericOverflow("DECIMAL128 abs overflow".into())
                        }),
                    _ => Err(ZenonError::InvalidArg("ABS requires numeric arg".into())),
                }
            }
            ScalarFuncKind::Lower => match eval_expr_with_ctes(&args[0], row, params, ctes)? {
                Value::Null => Ok(Value::Null),
                Value::Text(s) => Ok(Value::Text(s.to_lowercase())),
                _ => Err(ZenonError::InvalidArg("LOWER requires text arg".into())),
            },
            ScalarFuncKind::Upper => match eval_expr_with_ctes(&args[0], row, params, ctes)? {
                Value::Null => Ok(Value::Null),
                Value::Text(s) => Ok(Value::Text(s.to_uppercase())),
                _ => Err(ZenonError::InvalidArg("UPPER requires text arg".into())),
            },
            ScalarFuncKind::Length => match eval_expr_with_ctes(&args[0], row, params, ctes)? {
                Value::Null => Ok(Value::Null),
                Value::Text(s) => Ok(Value::Int64(s.chars().count() as i64)),
                Value::Bytes(b) => Ok(Value::Int64(b.len() as i64)),
                Value::Uuid(_) | Value::Ulid(_) => Ok(Value::Int64(16)),
                _ => Err(ZenonError::InvalidArg(
                    "LENGTH requires text or bytes arg".into(),
                )),
            },
            ScalarFuncKind::Snowflake => Ok(Value::Int64(next_global_snowflake())),
            ScalarFuncKind::Uuid7 => Ok(Value::Uuid(Uuid7Gen::next_id())),
            ScalarFuncKind::Uuid4 => Ok(Value::Uuid(Uuid4Gen::next_id())),
            ScalarFuncKind::Ulid => Ok(Value::Ulid(UlidGen::next_id())),
        },
        BoundExpr::AutoId(kind) => match kind {
            AutoIdKind::None => Ok(Value::Null),
            AutoIdKind::Snowflake => Ok(Value::Int64(next_global_snowflake())),
            AutoIdKind::Uuid7 => Ok(Value::Uuid(Uuid7Gen::next_id())),
            AutoIdKind::Uuid4 => Ok(Value::Uuid(Uuid4Gen::next_id())),
            AutoIdKind::Ulid => Ok(Value::Ulid(UlidGen::next_id())),
            AutoIdKind::BigSerial => Err(ZenonError::InvalidArg(
                "BIGSERIAL auto-ID requires table insert context".into(),
            )),
        },
        BoundExpr::CteExists {
            cte_idx,
            filter,
            negated,
        } => {
            let rows = ctes
                .get(*cte_idx as usize)
                .ok_or_else(|| ZenonError::InvalidArg("invalid CTE reference".into()))?;
            let exists = match filter {
                None => !rows.is_empty(),
                Some(pred) => {
                    let mut hit = false;
                    for r in rows {
                        if eval_pred_with_ctes(pred, r, params, ctes)? {
                            hit = true;
                            break;
                        }
                    }
                    hit
                }
            };
            Ok(Value::Bool(exists ^ *negated))
        }
        BoundExpr::CteScalarCount { cte_idx, filter } => {
            let rows = ctes
                .get(*cte_idx as usize)
                .ok_or_else(|| ZenonError::InvalidArg("invalid CTE reference".into()))?;
            let count = match filter {
                None => rows.len() as i64,
                Some(pred) => {
                    let mut n = 0i64;
                    for r in rows {
                        if eval_pred_with_ctes(pred, r, params, ctes)? {
                            n += 1;
                        }
                    }
                    n
                }
            };
            Ok(Value::Int64(count))
        }
        BoundExpr::CteScalarSubquery {
            cte_idx,
            filter,
            proj,
            ..
        } => {
            let rows = ctes
                .get(*cte_idx as usize)
                .ok_or_else(|| ZenonError::InvalidArg("invalid CTE reference".into()))?;
            for r in rows {
                if let Some(pred) = filter
                    && !eval_pred_with_ctes(pred, r, params, ctes)?
                {
                    continue;
                }
                return eval_expr_with_ctes(proj, r, params, ctes);
            }
            Ok(Value::Null)
        }
        BoundExpr::Aggregate { .. } => Err(ZenonError::InvalidArg(
            "unbound aggregate encountered in scalar evaluator".into(),
        )),
    }
}

#[cold]
#[inline(never)]
fn cmp_sql_coerced_cold(lv: &Value, rv: &Value) -> Result<Ordering> {
    match (lv, rv) {
        (Value::Uuid(a), Value::Text(s)) => {
            let b = parse_uuid_str(s)
                .ok_or_else(|| ZenonError::InvalidArg(format!("invalid UUID literal '{s}'")))?;
            Ok(a.cmp(&b))
        }
        (Value::Text(s), Value::Uuid(b)) => {
            let a = parse_uuid_str(s)
                .ok_or_else(|| ZenonError::InvalidArg(format!("invalid UUID literal '{s}'")))?;
            Ok(a.cmp(b))
        }
        (Value::Ulid(a), Value::Text(s)) => {
            let b = parse_ulid_str(s)
                .ok_or_else(|| ZenonError::InvalidArg(format!("invalid ULID literal '{s}'")))?;
            Ok(a.cmp(&b))
        }
        (Value::Text(s), Value::Ulid(b)) => {
            let a = parse_ulid_str(s)
                .ok_or_else(|| ZenonError::InvalidArg(format!("invalid ULID literal '{s}'")))?;
            Ok(a.cmp(b))
        }
        _ => Ok(lv.cmp_sql(rv)),
    }
}

#[inline]
fn cmp_sql_coerced(lv: &Value, rv: &Value) -> Result<Ordering> {
    match (lv, rv) {
        (Value::Int64(a), Value::Int64(b)) => Ok(a.cmp(b)),
        (Value::Int32(a), Value::Int32(b)) => Ok(a.cmp(b)),
        (
            Value::Decimal64 { val: a, scale: sa },
            Value::Decimal64 { val: b, scale: sb },
        ) => {
            if sa == sb {
                Ok(a.cmp(b))
            } else {
                Ok(zenon_core::dec_cmp(*a as i128, *sa, *b as i128, *sb))
            }
        }
        (Value::Text(a), Value::Text(b)) => Ok(a.cmp(b)),
        (Value::Bool(a), Value::Bool(b)) => Ok(a.cmp(b)),
        (Value::Timestamp(a), Value::Timestamp(b)) => Ok(a.cmp(b)),
        (Value::Float64(a), Value::Float64(b)) => Ok(a.total_cmp(b)),
        _ => cmp_sql_coerced_cold(lv, rv),
    }
}

#[inline]
fn eval_i64_arith(op: BinOpAst, li: i64, ri: i64) -> Result<Value> {
    let res = match op {
        BinOpAst::Add => li
            .checked_add(ri)
            .ok_or_else(|| err_overflow("INT64 addition overflow"))?,
        BinOpAst::Sub => li
            .checked_sub(ri)
            .ok_or_else(|| err_overflow("INT64 subtraction overflow"))?,
        BinOpAst::Mul => li
            .checked_mul(ri)
            .ok_or_else(|| err_overflow("INT64 multiplication overflow"))?,
        BinOpAst::Div => {
            if ri == 0 {
                return Err(err_div_zero("division by zero"));
            }
            li.checked_div(ri)
                .ok_or_else(|| err_overflow("INT64 division overflow"))?
        }
        BinOpAst::Mod => {
            if ri == 0 {
                return Err(err_div_zero("modulo by zero"));
            }
            li.checked_rem(ri)
                .ok_or_else(|| err_overflow("INT64 modulo overflow"))?
        }
        _ => unreachable!(),
    };
    Ok(Value::Int64(res))
}

#[inline]
fn eval_dec64_arith(op: BinOpAst, la: i64, ls: u8, ra: i64, rs: u8) -> Result<Value> {
    let (v, s) = match op {
        BinOpAst::Add => zenon_core::dec64_add(la, ls, ra, rs)?,
        BinOpAst::Sub => zenon_core::dec64_sub(la, ls, ra, rs)?,
        BinOpAst::Mul => zenon_core::dec64_mul(la, ls, ra, rs)?,
        BinOpAst::Div => zenon_core::dec64_div(la, ls, ra, rs)?,
        BinOpAst::Mod => {
            let s = ls.max(rs);
            let a = zenon_core::rescale_i64(la, ls, s)?;
            let b = zenon_core::rescale_i64(ra, rs, s)?;
            if b == 0 {
                return Err(err_div_zero("DECIMAL64 modulo by zero"));
            }
            let r = a
                .checked_rem(b)
                .ok_or_else(|| err_overflow("DECIMAL64 modulo overflow"))?;
            (r, s)
        }
        _ => unreachable!(),
    };
    Ok(Value::Decimal64 { val: v, scale: s })
}

#[inline]
fn eval_f64_arith(op: BinOpAst, lf: f64, rf: f64) -> Result<Value> {
    let res = match op {
        BinOpAst::Add => lf + rf,
        BinOpAst::Sub => lf - rf,
        BinOpAst::Mul => lf * rf,
        BinOpAst::Div => {
            if rf == 0.0 {
                return Err(err_div_zero("division by zero"));
            }
            lf / rf
        }
        BinOpAst::Mod => {
            if rf == 0.0 {
                return Err(err_div_zero("modulo by zero"));
            }
            lf % rf
        }
        _ => unreachable!(),
    };
    Ok(Value::Float64(res))
}

#[cold]
#[inline(never)]
fn eval_binary_mixed_cold(op: BinOpAst, lv: &Value, rv: &Value) -> Result<Value> {
    if matches!(lv, Value::Decimal128 { .. }) || matches!(rv, Value::Decimal128 { .. }) {
        let (la, ls) = value_to_dec128_pair(lv)?;
        let (ra, rs) = value_to_dec128_pair(rv)?;
        let (v, s) = match op {
            BinOpAst::Add => zenon_core::dec128_add(la, ls, ra, rs)?,
            BinOpAst::Sub => zenon_core::dec128_sub(la, ls, ra, rs)?,
            BinOpAst::Mul => zenon_core::dec128_mul(la, ls, ra, rs)?,
            BinOpAst::Div => zenon_core::dec128_div(la, ls, ra, rs)?,
            BinOpAst::Mod => {
                let s = ls.max(rs);
                let a = zenon_core::rescale_i128(la, ls, s)?;
                let b = zenon_core::rescale_i128(ra, rs, s)?;
                if b == 0 {
                    return Err(err_div_zero("DECIMAL128 modulo by zero"));
                }
                let r = a
                    .checked_rem(b)
                    .ok_or_else(|| err_overflow("DECIMAL128 modulo overflow"))?;
                (r, s)
            }
            _ => unreachable!(),
        };
        return Ok(Value::decimal128(v, s));
    }
    if matches!(lv, Value::Decimal64 { .. }) || matches!(rv, Value::Decimal64 { .. }) {
        let (la, ls) = value_to_dec64_pair(lv)?;
        let (ra, rs) = value_to_dec64_pair(rv)?;
        return eval_dec64_arith(op, la, ls, ra, rs);
    }
    if matches!(lv, Value::Float64(_)) || matches!(rv, Value::Float64(_)) {
        let lf = lv
            .as_f64()
            .ok_or_else(|| err_invalid_arg("numeric operand required"))?;
        let rf = rv
            .as_f64()
            .ok_or_else(|| err_invalid_arg("numeric operand required"))?;
        return eval_f64_arith(op, lf, rf);
    }
    let li = lv
        .as_i64()
        .ok_or_else(|| err_invalid_arg("numeric operand required"))?;
    let ri = rv
        .as_i64()
        .ok_or_else(|| err_invalid_arg("numeric operand required"))?;
    eval_i64_arith(op, li, ri)
}

#[cold]
#[inline(never)]
fn eval_concat_cold(lv: &Value, rv: &Value) -> Result<Value> {
    let ls = lv.to_pg_text().unwrap_or_default();
    let rs = rv.to_pg_text().unwrap_or_default();
    Ok(Value::Text(format!("{ls}{rs}")))
}

fn eval_binary_non_null(op: BinOpAst, lv: &Value, rv: &Value) -> Result<Value> {
    match op {
        BinOpAst::Eq => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? == Ordering::Equal)),
        BinOpAst::Neq => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? != Ordering::Equal)),
        BinOpAst::Lt => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? == Ordering::Less)),
        BinOpAst::Le => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? != Ordering::Greater)),
        BinOpAst::Gt => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? == Ordering::Greater)),
        BinOpAst::Ge => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? != Ordering::Less)),
        BinOpAst::Concat => eval_concat_cold(lv, rv),
        BinOpAst::Add | BinOpAst::Sub | BinOpAst::Mul | BinOpAst::Div | BinOpAst::Mod => {
            match (lv, rv) {
                (Value::Int64(li), Value::Int64(ri)) => eval_i64_arith(op, *li, *ri),
                (
                    Value::Decimal64 { val: la, scale: ls },
                    Value::Decimal64 { val: ra, scale: rs },
                ) => eval_dec64_arith(op, *la, *ls, *ra, *rs),
                (Value::Float64(lf), Value::Float64(rf)) => eval_f64_arith(op, *lf, *rf),
                (Value::Int32(li), Value::Int32(ri)) => {
                    eval_i64_arith(op, *li as i64, *ri as i64)
                }
                _ => eval_binary_mixed_cold(op, lv, rv),
            }
        }
        BinOpAst::And | BinOpAst::Or => unreachable!(),
    }
}

fn sql_like_match(text: &str, pattern: &str) -> bool {
    if text.is_ascii() && pattern.is_ascii() {
        return sql_like_match_slice(text.as_bytes(), pattern.as_bytes(), b'_', b'%');
    }
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    sql_like_match_slice(&t, &p, '_', '%')
}

#[inline]
fn sql_like_match_slice<T: Copy + Eq>(t: &[T], p: &[T], any_one: T, any_many: T) -> bool {
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == any_one || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == any_many {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == any_many {
        pi += 1;
    }
    pi == p.len()
}

fn value_to_dec64_pair(v: &Value) -> Result<(i64, u8)> {
    match v {
        Value::Decimal64 { val, scale } => Ok((*val, *scale)),
        Value::Int32(n) => Ok((*n as i64, 0)),
        Value::Int64(n) => Ok((*n, 0)),
        Value::Float64(f) => {
            let s = f.to_string();
            let (abs, scale, neg) = zenon_core::parse_decimal_parts(&s)?;
            let scale = scale.min(zenon_core::MAX_DEC64_SCALE);
            let raw = zenon_core::parse_decimal64(&s, scale)?;
            let _ = (abs, neg);
            Ok((raw, scale))
        }
        Value::Text(s) => {
            let (_, scale, _) = zenon_core::parse_decimal_parts(s)?;
            let scale = scale.min(zenon_core::MAX_DEC64_SCALE);
            Ok((zenon_core::parse_decimal64(s, scale)?, scale))
        }
        _ => Err(ZenonError::InvalidArg(
            "DECIMAL64 numeric operand required".into(),
        )),
    }
}

fn value_to_dec128_pair(v: &Value) -> Result<(i128, u8)> {
    match v {
        Value::Decimal128 { raw, scale } => Ok((zenon_core::dec128_to_i128(*raw), *scale)),
        Value::Decimal64 { val, scale } => Ok((*val as i128, *scale)),
        Value::Int32(n) => Ok((*n as i128, 0)),
        Value::Int64(n) => Ok((*n as i128, 0)),
        Value::Float64(f) => {
            let s = f.to_string();
            let (_, scale, _) = zenon_core::parse_decimal_parts(&s)?;
            let scale = scale.min(zenon_core::MAX_DEC128_SCALE);
            Ok((zenon_core::parse_decimal128(&s, scale)?, scale))
        }
        Value::Text(s) => {
            let (_, scale, _) = zenon_core::parse_decimal_parts(s)?;
            let scale = scale.min(zenon_core::MAX_DEC128_SCALE);
            Ok((zenon_core::parse_decimal128(s, scale)?, scale))
        }
        _ => Err(ZenonError::InvalidArg(
            "DECIMAL128 numeric operand required".into(),
        )),
    }
}

pub(super) fn coerce_i64_to_type(v: i64, ty: ColType) -> Value {
    match ty {
        ColType::Int32 => Value::Int32(v as i32),
        ColType::Timestamp => Value::Timestamp(v),
        ColType::Float64 => Value::Float64(v as f64),
        ColType::Decimal64(scale) => Value::Decimal64 { val: v, scale },
        _ => Value::Int64(v),
    }
}

pub fn coerce_value(val: Value, target: ColType) -> Result<Value> {
    if val.is_null() {
        return Ok(Value::Null);
    }
    match (target, val) {
        (ColType::Bool, Value::Bool(b)) => Ok(Value::Bool(b)),
        (ColType::Int32, Value::Int32(v)) => Ok(Value::Int32(v)),
        (ColType::Int32, Value::Int64(v)) => i32::try_from(v)
            .map(Value::Int32)
            .map_err(|_| ZenonError::NumericOverflow(format!("value {v} overflows INT32"))),
        (ColType::Int64, Value::Int64(v)) => Ok(Value::Int64(v)),
        (ColType::Int64, Value::Int32(v)) => Ok(Value::Int64(v as i64)),
        (ColType::Float64, Value::Float64(v)) => Ok(Value::Float64(v)),
        (ColType::Float64, Value::Int64(v)) => Ok(Value::Float64(v as f64)),
        (ColType::Float64, Value::Int32(v)) => Ok(Value::Float64(v as f64)),
        (ColType::Text, Value::Text(s)) => Ok(Value::Text(s)),
        (ColType::Bytes, Value::Bytes(b)) => Ok(Value::Bytes(b)),
        (ColType::Timestamp, Value::Timestamp(v) | Value::Int64(v)) => Ok(Value::Timestamp(v)),
        (ColType::Uuid, Value::Uuid(u)) => Ok(Value::Uuid(u)),
        (ColType::Uuid, Value::Text(s)) => parse_uuid_str(&s)
            .map(Value::Uuid)
            .ok_or_else(|| ZenonError::InvalidArg(format!("invalid UUID literal '{s}'"))),
        (ColType::Uuid, Value::Bytes(b)) if b.len() == 16 => Ok(Value::Uuid(b.try_into().unwrap())),
        (ColType::Ulid, Value::Ulid(u)) => Ok(Value::Ulid(u)),
        (ColType::Ulid, Value::Text(s)) => parse_ulid_str(&s)
            .map(Value::Ulid)
            .ok_or_else(|| ZenonError::InvalidArg(format!("invalid ULID literal '{s}'"))),
        (ColType::Ulid, Value::Bytes(b)) if b.len() == 16 => Ok(Value::Ulid(b.try_into().unwrap())),
        (ColType::Jsonb, Value::Jsonb(b)) => Ok(Value::Jsonb(b)),
        (ColType::Jsonb, Value::Text(s)) => Ok(Value::Jsonb(s.into_bytes())),
        (ColType::Decimal64(scale), Value::Decimal64 { val, scale: src }) => Ok(Value::Decimal64 {
            val: zenon_core::rescale_i64(val, src, scale)?,
            scale,
        }),
        (ColType::Decimal64(scale), Value::Decimal128 { raw, scale: src }) => {
            let v128 = zenon_core::rescale_i128(zenon_core::dec128_to_i128(raw), src, scale)?;
            let v64 = i64::try_from(v128).map_err(|_| {
                ZenonError::NumericOverflow(format!("value overflows DECIMAL64({scale})"))
            })?;
            Ok(Value::Decimal64 { val: v64, scale })
        }
        (ColType::Decimal64(scale), Value::Int64(n)) => Ok(Value::Decimal64 {
            val: zenon_core::rescale_i64(n, 0, scale)?,
            scale,
        }),
        (ColType::Decimal64(scale), Value::Int32(n)) => Ok(Value::Decimal64 {
            val: zenon_core::rescale_i64(n as i64, 0, scale)?,
            scale,
        }),
        (ColType::Decimal64(scale), Value::Float64(f)) => Ok(Value::Decimal64 {
            val: zenon_core::parse_decimal64(&f.to_string(), scale)?,
            scale,
        }),
        (ColType::Decimal64(scale), Value::Text(s)) => Ok(Value::Decimal64 {
            val: zenon_core::parse_decimal64(&s, scale)?,
            scale,
        }),
        (ColType::Decimal128(scale), Value::Decimal128 { raw, scale: src }) => {
            let v128 = zenon_core::rescale_i128(zenon_core::dec128_to_i128(raw), src, scale)?;
            Ok(Value::decimal128(v128, scale))
        }
        (ColType::Decimal128(scale), Value::Decimal64 { val, scale: src }) => {
            let v128 = zenon_core::rescale_i128(val as i128, src, scale)?;
            Ok(Value::decimal128(v128, scale))
        }
        (ColType::Decimal128(scale), Value::Int64(n)) => Ok(Value::decimal128(
            zenon_core::rescale_i128(n as i128, 0, scale)?,
            scale,
        )),
        (ColType::Decimal128(scale), Value::Int32(n)) => Ok(Value::decimal128(
            zenon_core::rescale_i128(n as i128, 0, scale)?,
            scale,
        )),
        (ColType::Decimal128(scale), Value::Float64(f)) => Ok(Value::decimal128(
            zenon_core::parse_decimal128(&f.to_string(), scale)?,
            scale,
        )),
        (ColType::Decimal128(scale), Value::Text(s)) => Ok(Value::decimal128(
            zenon_core::parse_decimal128(&s, scale)?,
            scale,
        )),
        (ty, other) => Err(ZenonError::InvalidArg(format!(
            "cannot coerce {:?} to {:?}",
            other, ty
        ))),
    }
}

fn cast_value(val: Value, target: ColType) -> Result<Value> {
    if val.is_null() {
        return Ok(Value::Null);
    }
    match target {
        ColType::Bool => match val {
            Value::Bool(b) => Ok(Value::Bool(b)),
            Value::Int32(n) => Ok(Value::Bool(n != 0)),
            Value::Int64(n) => Ok(Value::Bool(n != 0)),
            Value::Text(s) => match s.to_ascii_lowercase().as_str() {
                "true" | "t" | "1" => Ok(Value::Bool(true)),
                "false" | "f" | "0" => Ok(Value::Bool(false)),
                _ => Err(ZenonError::InvalidArg(format!("cannot cast '{s}' to bool"))),
            },
            _ => Err(ZenonError::InvalidArg("cannot cast value to bool".into())),
        },
        ColType::Int32 => match val {
            Value::Int32(n) => Ok(Value::Int32(n)),
            Value::Int64(n) => Ok(Value::Int32(n as i32)),
            Value::Float64(f) => Ok(Value::Int32(f as i32)),
            Value::Text(s) => s
                .trim()
                .parse::<i32>()
                .map(Value::Int32)
                .map_err(|_| ZenonError::InvalidArg(format!("cannot cast '{s}' to int32"))),
            _ => Err(ZenonError::InvalidArg("cannot cast value to int32".into())),
        },
        ColType::Int64 => match val {
            Value::Int32(n) => Ok(Value::Int64(n as i64)),
            Value::Int64(n) | Value::Timestamp(n) => Ok(Value::Int64(n)),
            Value::Float64(f) => Ok(Value::Int64(f as i64)),
            Value::Text(s) => s
                .trim()
                .parse::<i64>()
                .map(Value::Int64)
                .map_err(|_| ZenonError::InvalidArg(format!("cannot cast '{s}' to int64"))),
            _ => Err(ZenonError::InvalidArg("cannot cast value to int64".into())),
        },
        ColType::Float64 => match val {
            Value::Int32(n) => Ok(Value::Float64(n as f64)),
            Value::Int64(n) => Ok(Value::Float64(n as f64)),
            Value::Float64(f) => Ok(Value::Float64(f)),
            Value::Text(s) => s
                .trim()
                .parse::<f64>()
                .map(Value::Float64)
                .map_err(|_| ZenonError::InvalidArg(format!("cannot cast '{s}' to float64"))),
            _ => Err(ZenonError::InvalidArg(
                "cannot cast value to float64".into(),
            )),
        },
        ColType::Text => Ok(Value::Text(val.to_pg_text().unwrap_or_default())),
        ColType::Bytes => match val {
            Value::Bytes(b) | Value::Jsonb(b) => Ok(Value::Bytes(b)),
            Value::Text(s) => Ok(Value::Bytes(s.into_bytes())),
            Value::Uuid(u) | Value::Ulid(u) => Ok(Value::Bytes(u.to_vec())),
            _ => Err(ZenonError::InvalidArg("cannot cast value to bytes".into())),
        },
        ColType::Timestamp => match val {
            Value::Timestamp(t) | Value::Int64(t) => Ok(Value::Timestamp(t)),
            Value::Text(s) => s
                .trim()
                .parse::<i64>()
                .map(Value::Timestamp)
                .map_err(|_| ZenonError::InvalidArg(format!("cannot cast '{s}' to timestamp"))),
            _ => Err(ZenonError::InvalidArg(
                "cannot cast value to timestamp".into(),
            )),
        },
        ColType::Uuid => match val {
            Value::Uuid(u) => Ok(Value::Uuid(u)),
            Value::Text(s) => parse_uuid_str(&s)
                .map(Value::Uuid)
                .ok_or_else(|| ZenonError::InvalidArg(format!("cannot cast '{s}' to uuid"))),
            Value::Bytes(b) if b.len() == 16 => Ok(Value::Uuid(b.try_into().unwrap())),
            _ => Err(ZenonError::InvalidArg("cannot cast value to uuid".into())),
        },
        ColType::Ulid => match val {
            Value::Ulid(u) => Ok(Value::Ulid(u)),
            Value::Text(s) => parse_ulid_str(&s)
                .map(Value::Ulid)
                .ok_or_else(|| ZenonError::InvalidArg(format!("cannot cast '{s}' to ulid"))),
            Value::Bytes(b) if b.len() == 16 => Ok(Value::Ulid(b.try_into().unwrap())),
            _ => Err(ZenonError::InvalidArg("cannot cast value to ulid".into())),
        },
        ColType::Jsonb => match val {
            Value::Jsonb(b) => Ok(Value::Jsonb(b)),
            Value::Text(s) => {
                serde_json::from_str::<serde_json::Value>(&s)
                    .map_err(|e| ZenonError::InvalidArg(format!("invalid jsonb: {e}")))?;
                Ok(Value::Jsonb(s.into_bytes()))
            }
            _ => Err(ZenonError::InvalidArg("cannot cast value to jsonb".into())),
        },
        ColType::Decimal64(scale) => coerce_value(val, ColType::Decimal64(scale)),
        ColType::Decimal128(scale) => coerce_value(val, ColType::Decimal128(scale)),
    }
}
