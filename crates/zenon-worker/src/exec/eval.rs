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

pub(super) fn eval_expr_with_ctes(
    expr: &BoundExpr,
    row: &[Value],
    params: &[Value],
    ctes: &[Vec<Vec<Value>>],
) -> Result<Value> {
    match expr {
        BoundExpr::Col { idx, .. } => Ok(row[*idx as usize].clone()),
        BoundExpr::Literal(v) => Ok(v.clone()),
        BoundExpr::Param { idx, .. } => params
            .get(idx.0 as usize)
            .cloned()
            .ok_or_else(|| ZenonError::InvalidArg(format!("missing parameter ${}", idx.0 + 1))),
        BoundExpr::Unary { op, expr } => {
            let v = eval_expr_with_ctes(expr, row, params, ctes)?;
            if v.is_null() {
                return Ok(Value::Null);
            }
            match op {
                UnaryOpAst::Not => match v {
                    Value::Bool(b) => Ok(Value::Bool(!b)),
                    _ => Err(ZenonError::InvalidArg(
                        "NOT requires boolean operand".into(),
                    )),
                },
                UnaryOpAst::Neg => match v {
                    Value::Int32(n) => Ok(Value::Int32(-n)),
                    Value::Int64(n) => Ok(Value::Int64(-n)),
                    Value::Float64(f) => Ok(Value::Float64(-f)),
                    _ => Err(ZenonError::InvalidArg(
                        "unary '-' requires numeric operand".into(),
                    )),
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
                    Value::Int32(n) => Ok(Value::Int32(n.abs())),
                    Value::Int64(n) => Ok(Value::Int64(n.abs())),
                    Value::Float64(f) => Ok(Value::Float64(f.abs())),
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

fn cmp_sql_coerced(lv: &Value, rv: &Value) -> Result<Ordering> {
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

fn eval_binary_non_null(op: BinOpAst, lv: &Value, rv: &Value) -> Result<Value> {
    match op {
        BinOpAst::Eq => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? == Ordering::Equal)),
        BinOpAst::Neq => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? != Ordering::Equal)),
        BinOpAst::Lt => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? == Ordering::Less)),
        BinOpAst::Le => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? != Ordering::Greater)),
        BinOpAst::Gt => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? == Ordering::Greater)),
        BinOpAst::Ge => Ok(Value::Bool(cmp_sql_coerced(lv, rv)? != Ordering::Less)),
        BinOpAst::Concat => {
            let ls = lv.to_pg_text().unwrap_or_default();
            let rs = rv.to_pg_text().unwrap_or_default();
            Ok(Value::Text(format!("{ls}{rs}")))
        }
        BinOpAst::Add | BinOpAst::Sub | BinOpAst::Mul | BinOpAst::Div | BinOpAst::Mod => {
            if matches!(lv, Value::Float64(_)) || matches!(rv, Value::Float64(_)) {
                let lf = lv
                    .as_f64()
                    .ok_or_else(|| ZenonError::InvalidArg("numeric operand required".into()))?;
                let rf = rv
                    .as_f64()
                    .ok_or_else(|| ZenonError::InvalidArg("numeric operand required".into()))?;
                let res = match op {
                    BinOpAst::Add => lf + rf,
                    BinOpAst::Sub => lf - rf,
                    BinOpAst::Mul => lf * rf,
                    BinOpAst::Div => {
                        if rf == 0.0 {
                            return Err(ZenonError::InvalidArg("division by zero".into()));
                        }
                        lf / rf
                    }
                    BinOpAst::Mod => {
                        if rf == 0.0 {
                            return Err(ZenonError::InvalidArg("modulo by zero".into()));
                        }
                        lf % rf
                    }
                    _ => unreachable!(),
                };
                Ok(Value::Float64(res))
            } else {
                let li = lv
                    .as_i64()
                    .ok_or_else(|| ZenonError::InvalidArg("numeric operand required".into()))?;
                let ri = rv
                    .as_i64()
                    .ok_or_else(|| ZenonError::InvalidArg("numeric operand required".into()))?;
                let res = match op {
                    BinOpAst::Add => li.wrapping_add(ri),
                    BinOpAst::Sub => li.wrapping_sub(ri),
                    BinOpAst::Mul => li.wrapping_mul(ri),
                    BinOpAst::Div => {
                        if ri == 0 {
                            return Err(ZenonError::InvalidArg("division by zero".into()));
                        }
                        li / ri
                    }
                    BinOpAst::Mod => {
                        if ri == 0 {
                            return Err(ZenonError::InvalidArg("modulo by zero".into()));
                        }
                        li % ri
                    }
                    _ => unreachable!(),
                };
                Ok(Value::Int64(res))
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

pub(super) fn coerce_i64_to_type(v: i64, ty: ColType) -> Value {
    match ty {
        ColType::Int32 => Value::Int32(v as i32),
        ColType::Timestamp => Value::Timestamp(v),
        ColType::Float64 => Value::Float64(v as f64),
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
        (ColType::Int32, Value::Int64(v)) => Ok(Value::Int32(v as i32)),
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
    }
}
