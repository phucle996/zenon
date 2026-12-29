use zenon_core::{
    CheckAtom, CheckConstraintDef, CheckOp, ColType, IndexPredAtom, IndexPredOp, Result,
    TableSchema, Value, ZenonError,
};

use crate::ast::{BinOpAst, Expr, LiteralAst, UnaryOpAst};

#[inline]
pub(super) fn normalize_cmp_op(op: BinOpAst, flipped: bool) -> Option<BinOpAst> {
    match (op, flipped) {
        (BinOpAst::Eq, _) => Some(BinOpAst::Eq),
        (BinOpAst::Neq, _) => Some(BinOpAst::Neq),
        (BinOpAst::Lt, false) | (BinOpAst::Gt, true) => Some(BinOpAst::Lt),
        (BinOpAst::Le, false) | (BinOpAst::Ge, true) => Some(BinOpAst::Le),
        (BinOpAst::Gt, false) | (BinOpAst::Lt, true) => Some(BinOpAst::Gt),
        (BinOpAst::Ge, false) | (BinOpAst::Le, true) => Some(BinOpAst::Ge),
        _ => None,
    }
}

fn literal_to_value(lit: &LiteralAst, target: ColType) -> Result<Value> {
    let raw = match lit {
        LiteralAst::Null => Value::Null,
        LiteralAst::Bool(b) => Value::Bool(*b),
        LiteralAst::Int(n) => Value::Int64(*n),
        LiteralAst::Float(f) => Value::Float64(*f),
        LiteralAst::Decimal(s) => match target {
            ColType::Decimal64(scale) => {
                return Ok(Value::Decimal64 {
                    val: zenon_core::parse_decimal64(s, scale)?,
                    scale,
                });
            }
            ColType::Decimal128(scale) => {
                return Ok(Value::decimal128(
                    zenon_core::parse_decimal128(s, scale)?,
                    scale,
                ));
            }
            _ => Value::Text(s.clone()),
        },
        LiteralAst::String(s) => Value::Text(s.clone()),
    };
    if raw.is_null() {
        return Ok(Value::Null);
    }
    match (raw, target) {
        (Value::Bool(b), ColType::Bool) => Ok(Value::Bool(b)),
        (Value::Int64(n), ColType::Int32) => i32::try_from(n)
            .map(Value::Int32)
            .map_err(|_| ZenonError::InvalidSql(format!("INT32 literal overflow: {n}"))),
        (Value::Int64(n), ColType::Int64) => Ok(Value::Int64(n)),
        (Value::Int64(n), ColType::Timestamp) => Ok(Value::Timestamp(n)),
        (Value::Int64(n), ColType::Float64) => Ok(Value::Float64(n as f64)),
        (Value::Float64(f), ColType::Float64) => Ok(Value::Float64(f)),
        (Value::Text(s), ColType::Text) => Ok(Value::Text(s)),
        (Value::Text(s), ColType::Bytes) => Ok(Value::Bytes(s.into_bytes())),
        (Value::Text(s), ColType::Jsonb) => Ok(Value::Jsonb(s.into_bytes())),
        (Value::Text(s), ColType::Uuid) => zenon_core::parse_uuid_str(&s)
            .map(Value::Uuid)
            .ok_or_else(|| ZenonError::InvalidSql(format!("invalid UUID literal '{s}'"))),
        (Value::Text(s), ColType::Ulid) => zenon_core::parse_ulid_str(&s)
            .map(Value::Ulid)
            .ok_or_else(|| ZenonError::InvalidSql(format!("invalid ULID literal '{s}'"))),
        (Value::Int64(n), ColType::Decimal64(scale)) => Ok(Value::Decimal64 {
            val: zenon_core::rescale_i64(n, 0, scale)?,
            scale,
        }),
        (Value::Float64(f), ColType::Decimal64(scale)) => Ok(Value::Decimal64 {
            val: zenon_core::parse_decimal64(&f.to_string(), scale)?,
            scale,
        }),
        (Value::Text(s), ColType::Decimal64(scale)) => Ok(Value::Decimal64 {
            val: zenon_core::parse_decimal64(&s, scale)?,
            scale,
        }),
        (Value::Int64(n), ColType::Decimal128(scale)) => Ok(Value::decimal128(
            zenon_core::rescale_i128(n as i128, 0, scale)?,
            scale,
        )),
        (Value::Float64(f), ColType::Decimal128(scale)) => Ok(Value::decimal128(
            zenon_core::parse_decimal128(&f.to_string(), scale)?,
            scale,
        )),
        (Value::Text(s), ColType::Decimal128(scale)) => Ok(Value::decimal128(
            zenon_core::parse_decimal128(&s, scale)?,
            scale,
        )),
        (v, ty) => Err(ZenonError::InvalidSql(format!(
            "incompatible literal {v:?} for column type {ty:?} in index predicate"
        ))),
    }
}

fn eval_const_expr(expr: &Expr, target: ColType) -> Result<Value> {
    match expr {
        Expr::Literal(l) => literal_to_value(l, target),
        Expr::Unary {
            op: UnaryOpAst::Neg,
            expr,
        } => match expr.as_ref() {
            Expr::Literal(LiteralAst::Int(n)) => {
                literal_to_value(&LiteralAst::Int(n.wrapping_neg()), target)
            }
            Expr::Literal(LiteralAst::Float(f)) => {
                literal_to_value(&LiteralAst::Float(-*f), target)
            }
            _ => Err(ZenonError::InvalidSql(
                "index WHERE predicate requires constant literal".into(),
            )),
        },
        Expr::Cast { expr, .. } => eval_const_expr(expr, target),
        _ => Err(ZenonError::InvalidSql(
            "index WHERE predicate requires constant literal".into(),
        )),
    }
}

enum PredAtomRaw {
    IsNull { col: u16, negated: bool },
    ColLit { col: u16, op: CheckOp, val: Value },
    ColCol { lhs: u16, op: CheckOp, rhs: u16 },
}

#[inline]
fn normalize_check_op(op: BinOpAst, flipped: bool) -> Option<CheckOp> {
    match (op, flipped) {
        (BinOpAst::Eq, _) => Some(CheckOp::Eq),
        (BinOpAst::Neq, _) => Some(CheckOp::Neq),
        (BinOpAst::Lt, false) | (BinOpAst::Gt, true) => Some(CheckOp::Lt),
        (BinOpAst::Le, false) | (BinOpAst::Ge, true) => Some(CheckOp::Le),
        (BinOpAst::Gt, false) | (BinOpAst::Lt, true) => Some(CheckOp::Gt),
        (BinOpAst::Ge, false) | (BinOpAst::Le, true) => Some(CheckOp::Ge),
        _ => None,
    }
}

struct PredMode {
    allow_col_col: bool,
    allow_not_col: bool,
    require_bool_bare: bool,
    ctx: &'static str,
}

fn resolve_col(schema: &TableSchema, name: &str, ctx: &str) -> Result<usize> {
    schema
        .col_index(name)
        .ok_or_else(|| ZenonError::InvalidSql(format!("unknown column '{name}' in {ctx}")))
}

fn collect_pred_atoms(
    schema: &TableSchema,
    expr: &Expr,
    mode: &PredMode,
    out: &mut Vec<PredAtomRaw>,
) -> Result<()> {
    match expr {
        Expr::Binary {
            op: BinOpAst::And,
            left,
            right,
        } => {
            collect_pred_atoms(schema, left, mode, out)?;
            collect_pred_atoms(schema, right, mode, out)
        }
        Expr::IsNull { expr, negated } => {
            let Expr::Column { name, .. } = expr.as_ref() else {
                return Err(ZenonError::InvalidSql(format!(
                    "IS [NOT] NULL in {} requires a column",
                    mode.ctx
                )));
            };
            let ci = resolve_col(schema, name, mode.ctx)?;
            out.push(PredAtomRaw::IsNull {
                col: ci as u16,
                negated: *negated,
            });
            Ok(())
        }
        Expr::Binary { op, left, right } => {
            if mode.allow_col_col
                && let (Expr::Column { name: ln, .. }, Expr::Column { name: rn, .. }) =
                    (left.as_ref(), right.as_ref())
            {
                let lci = resolve_col(schema, ln, mode.ctx)?;
                let rci = resolve_col(schema, rn, mode.ctx)?;
                let cop = normalize_check_op(*op, false).ok_or_else(|| {
                    ZenonError::InvalidSql(format!("unsupported operator in {}", mode.ctx))
                })?;
                out.push(PredAtomRaw::ColCol {
                    lhs: lci as u16,
                    op: cop,
                    rhs: rci as u16,
                });
                return Ok(());
            }
            let (col_name, rhs_expr, flipped) = match (left.as_ref(), right.as_ref()) {
                (Expr::Column { name, .. }, rhs) => (name, rhs, false),
                (lhs, Expr::Column { name, .. }) => (name, lhs, true),
                _ => {
                    return Err(ZenonError::InvalidSql(format!(
                        "{} comparison requires column op literal",
                        mode.ctx
                    )));
                }
            };
            let ci = resolve_col(schema, col_name, mode.ctx)?;
            let val = eval_const_expr(rhs_expr, schema.cols[ci].col_type)?;
            if val.is_null() {
                return Err(ZenonError::InvalidSql(format!(
                    "use IS NULL / IS NOT NULL instead of comparing NULL in {}",
                    mode.ctx
                )));
            }
            let cop = normalize_check_op(*op, flipped).ok_or_else(|| {
                ZenonError::InvalidSql(format!("unsupported operator in {}", mode.ctx))
            })?;
            out.push(PredAtomRaw::ColLit {
                col: ci as u16,
                op: cop,
                val,
            });
            Ok(())
        }
        Expr::Column { name, .. } => {
            let ci = resolve_col(schema, name, mode.ctx)?;
            if mode.require_bool_bare && schema.cols[ci].col_type != ColType::Bool {
                return Err(ZenonError::InvalidSql(format!(
                    "bare column '{name}' in {} must be BOOLEAN",
                    mode.ctx
                )));
            }
            out.push(PredAtomRaw::ColLit {
                col: ci as u16,
                op: CheckOp::Eq,
                val: Value::Bool(true),
            });
            Ok(())
        }
        Expr::Unary {
            op: UnaryOpAst::Not,
            expr,
        } if mode.allow_not_col => {
            let Expr::Column { name, .. } = expr.as_ref() else {
                return Err(ZenonError::InvalidSql(format!(
                    "unsupported NOT expression in {}",
                    mode.ctx
                )));
            };
            let ci = resolve_col(schema, name, mode.ctx)?;
            if schema.cols[ci].col_type != ColType::Bool {
                return Err(ZenonError::InvalidSql(format!(
                    "NOT '{name}' in {} must be BOOLEAN",
                    mode.ctx
                )));
            }
            out.push(PredAtomRaw::ColLit {
                col: ci as u16,
                op: CheckOp::Eq,
                val: Value::Bool(false),
            });
            Ok(())
        }
        _ => Err(ZenonError::InvalidSql(format!(
            "unsupported expression in {}",
            mode.ctx
        ))),
    }
}

pub fn compile_index_predicate(schema: &TableSchema, expr: &Expr) -> Result<Vec<IndexPredAtom>> {
    const MODE: PredMode = PredMode {
        allow_col_col: false,
        allow_not_col: true,
        require_bool_bare: true,
        ctx: "index WHERE predicate",
    };
    let mut raw = Vec::new();
    collect_pred_atoms(schema, expr, &MODE, &mut raw)?;
    if raw.is_empty() {
        return Err(ZenonError::InvalidSql(
            "empty partial index WHERE clause".into(),
        ));
    }
    let mut atoms = Vec::with_capacity(raw.len());
    for atom in raw {
        let converted = match atom {
            PredAtomRaw::IsNull { col, negated } => IndexPredAtom {
                col,
                op: if negated {
                    IndexPredOp::IsNotNull
                } else {
                    IndexPredOp::IsNull
                },
            },
            PredAtomRaw::ColLit { col, op, val } => IndexPredAtom {
                col,
                op: match op {
                    CheckOp::Eq => IndexPredOp::Eq(val),
                    CheckOp::Neq => IndexPredOp::Neq(val),
                    CheckOp::Lt => IndexPredOp::Lt(val),
                    CheckOp::Le => IndexPredOp::Le(val),
                    CheckOp::Gt => IndexPredOp::Gt(val),
                    CheckOp::Ge => IndexPredOp::Ge(val),
                },
            },
            PredAtomRaw::ColCol { .. } => {
                return Err(ZenonError::InvalidSql(
                    "index WHERE comparison requires column op literal".into(),
                ));
            }
        };
        atoms.push(converted);
    }
    Ok(atoms)
}

pub fn compile_default_literal(expr: &Expr, target: ColType) -> Result<Value> {
    eval_const_expr(expr, target)
}

pub fn compile_check_constraint(
    schema: &TableSchema,
    name: String,
    expr: &Expr,
) -> Result<CheckConstraintDef> {
    const MODE: PredMode = PredMode {
        allow_col_col: true,
        allow_not_col: false,
        require_bool_bare: false,
        ctx: "CHECK constraint",
    };
    let mut raw = Vec::new();
    collect_pred_atoms(schema, expr, &MODE, &mut raw)?;
    if raw.is_empty() {
        return Err(ZenonError::InvalidSql(
            "CHECK constraint cannot be empty".into(),
        ));
    }
    let atoms = raw
        .into_iter()
        .map(|atom| match atom {
            PredAtomRaw::IsNull { col, negated } => {
                if negated {
                    CheckAtom::IsNotNull { col }
                } else {
                    CheckAtom::IsNull { col }
                }
            }
            PredAtomRaw::ColLit { col, op, val } => CheckAtom::ColLit { col, op, lit: val },
            PredAtomRaw::ColCol { lhs, op, rhs } => CheckAtom::ColCol { lhs, op, rhs },
        })
        .collect();
    Ok(CheckConstraintDef { name, atoms })
}

pub(super) fn bind_on_conflict_target(
    schema: &TableSchema,
    target_cols: &[String],
) -> Result<Vec<u16>> {
    if target_cols.is_empty() {
        return Ok(Vec::new());
    }
    let mut bound = Vec::with_capacity(target_cols.len());
    for name in target_cols {
        let ci = schema.col_index(name).ok_or_else(|| {
            ZenonError::InvalidSql(format!(
                "unknown column '{name}' in ON CONFLICT target for table '{}'",
                schema.name
            ))
        })?;
        bound.push(ci as u16);
    }
    let mut sorted_target = bound.clone();
    sorted_target.sort_unstable();
    sorted_target.dedup();
    let mut sorted_pk = schema.layout.pk_cols.clone();
    sorted_pk.sort_unstable();
    let matches_pk = sorted_target == sorted_pk;
    let matches_unique_idx = schema.indexes.iter().any(|idx| {
        if !idx.unique {
            return false;
        }
        let mut s = idx.cols.clone();
        s.sort_unstable();
        s == sorted_target
    });
    if !matches_pk && !matches_unique_idx {
        return Err(ZenonError::InvalidSql(format!(
            "no unique or primary key constraint matching ON CONFLICT ({}) on table '{}'",
            target_cols.join(", "),
            schema.name
        )));
    }
    Ok(bound)
}
