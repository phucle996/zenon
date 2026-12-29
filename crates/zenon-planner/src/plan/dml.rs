use zenon_core::{
    AutoIdKind, CheckAtom, CheckConstraintDef, CheckOp, ColType, IndexPredAtom, IndexPredOp,
    Result, TableSchema, Value, ZenonError,
};
use zenon_identity::PermMask;

use crate::sql::ast::{
    BinOpAst, DeleteStmt, Expr, InsertSource, InsertStmt, LiteralAst, OnConflictAction,
    OnConflictClause, SelectItem, UnaryOpAst, UpdateStmt,
};
use super::ir::{
    BoundExpr, BoundOnConflict, CteGuard, DmlAccessPath, DmlIndexScan, OuterDmlKind, OutputCol,
    PhysicalPlan, PkMultiKey, WriteCteFinal, WriteCtePipeline, WriteCteStep, WriteCteStepKind,
};
use super::CatalogProvider;
use super::bind::{
    CteScopeMeta, Scope, bind_expr, bind_expr_with_ctes, coerce_bound_for_type, combine_conjuncts,
    default_col_name, expand_select_items, match_key_columns, match_pk_multi_columns,
    plan_query_with_ctes, split_conjuncts,
};
use super::optimize::select_best_ordered_index;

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
        schema
            .cols
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.dropped)
            .map(|(i, _)| i as u16)
            .collect()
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
        if !col.dropped && col.auto_id != AutoIdKind::None && !col_indices.contains(&idx_u16) {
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
    let Some(oc) = on_conflict else {
        return Ok(None);
    };
    let target_cols = bind_on_conflict_target(schema, &oc.target_cols)?;
    match &oc.action {
        OnConflictAction::DoNothing => Ok(Some(BoundOnConflict::DoNothing { target_cols })),
        OnConflictAction::DoUpdate {
            assignments,
            filter,
        } => {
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
            let bound_filter = match filter {
                Some(f) => Some(bind_expr_with_ctes(f, &upsert_scope, visible_ctes)?),
                None => None,
            };
            Ok(Some(BoundOnConflict::DoUpdate {
                target_cols,
                assignments: bound_assigns,
                filter: bound_filter,
            }))
        }
    }
}

pub(super) fn bind_insert_values(
    schema: &TableSchema,
    raw_rows: &[Vec<Expr>],
    resolved: &ResolvedInsertCols,
    visible_ctes: &[CteScopeMeta],
) -> Result<Vec<Vec<BoundExpr>>> {
    let empty_scope = Scope::default();
    let mut rows = Vec::with_capacity(raw_rows.len());
    for raw_row in raw_rows {
        if raw_row.len() != resolved.explicit_len {
            return Err(ZenonError::InvalidSql(format!(
                "INSERT value count {} does not match column count {}",
                raw_row.len(),
                resolved.explicit_len
            )));
        }
        let mut b_row = Vec::with_capacity(resolved.col_indices.len());
        for (i, expr) in raw_row.iter().enumerate() {
            let mut b = bind_expr_with_ctes(expr, &empty_scope, visible_ctes)?;
            let target_ty = schema.cols[resolved.col_indices[i] as usize].col_type;
            coerce_bound_for_type(&mut b, target_ty)?;
            b_row.push(b);
        }
        for &(_, kind) in &resolved.auto_cols {
            b_row.push(BoundExpr::AutoId(kind));
        }
        rows.push(b_row);
    }
    Ok(rows)
}

pub(super) fn plan_insert<C: CatalogProvider>(
    catalog: &C,
    ins: &InsertStmt,
) -> Result<PhysicalPlan> {
    let schema = catalog
        .table_by_name(&ins.table)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{}' not found", ins.table)))?;
    let resolved = resolve_insert_columns(schema, &ins.columns)?;
    let table_scope = Scope::from_table(schema, None);
    let on_conflict = bind_on_conflict(schema, &table_scope, &ins.on_conflict, &[])?;
    let (returning, output_cols) = bind_returning(&ins.returning, &table_scope)?;

    match &ins.source {
        InsertSource::Values(raw_rows) => {
            let rows = bind_insert_values(schema, raw_rows, &resolved, &[])?;
            Ok(PhysicalPlan::DmlInsert {
                table_id: schema.id,
                col_indices: resolved.col_indices,
                rows,
                on_conflict,
                returning,
                output_cols,
            })
        }
        InsertSource::Query(subq) => {
            let input_plan = plan_query_with_ctes(catalog, subq, &[], &[])?;
            if input_plan.output_cols().len() != resolved.explicit_len {
                return Err(ZenonError::InvalidSql(format!(
                    "INSERT SELECT column count {} does not match target column count {}",
                    input_plan.output_cols().len(),
                    resolved.explicit_len
                )));
            }
            let mask = if matches!(on_conflict, Some(BoundOnConflict::DoUpdate { .. })) {
                PermMask::INSERT | PermMask::UPDATE
            } else {
                PermMask::INSERT
            };
            let proj: Vec<BoundExpr> = output_cols
                .iter()
                .enumerate()
                .map(|(i, c)| BoundExpr::Col {
                    idx: i as u16,
                    col_type: c.col_type,
                })
                .collect();
            let final_plan = PhysicalPlan::CteScan {
                cte_idx: 0,
                filter: None,
                projection: proj,
                output_cols: output_cols.clone(),
            };
            Ok(PhysicalPlan::WriteCtePipeline(WriteCtePipeline {
                steps: vec![WriteCteStep {
                    cte_idx: 0,
                    cte_name: "__insert_select".into(),
                    guard: CteGuard::Always,
                    micro_hash: 0,
                    kind: WriteCteStepKind::InsertFromQuery {
                        table_id: schema.id,
                        col_indices: resolved.col_indices[..resolved.explicit_len].to_vec(),
                        auto_cols: resolved.auto_cols,
                        input: Box::new(input_plan),
                        on_conflict,
                        returning,
                    },
                    output_cols: output_cols.clone(),
                }],
                final_query: WriteCteFinal {
                    plan: Box::new(final_plan),
                    output_cols: output_cols.clone(),
                },
                required_perms: vec![(schema.id, mask)],
                output_cols,
                micro_cache_hits: 0,
                outer_dml: Some(OuterDmlKind::Insert),
            }))
        }
    }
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
        coerce_bound_for_type(&mut b, schema.cols[idx].col_type)?;
        assignments.push((idx as u16, b));
    }
    let filter = match &upd.filter {
        Some(f) => Some(bind_expr(f, &scope)?),
        None => None,
    };
    let access = plan_dml_access(schema, filter.as_ref());
    let (returning, output_cols) = bind_returning(&upd.returning, &scope)?;

    Ok(PhysicalPlan::DmlUpdate {
        table_id: schema.id,
        assignments,
        filter,
        access,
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
    let access = plan_dml_access(schema, filter.as_ref());
    let (returning, output_cols) = bind_returning(&del.returning, &scope)?;

    Ok(PhysicalPlan::DmlDelete {
        table_id: schema.id,
        filter,
        access,
        returning,
        output_cols,
    })
}

pub(super) fn plan_dml_access(
    schema: &TableSchema,
    filter: Option<&BoundExpr>,
) -> DmlAccessPath {
    let Some(f) = filter else {
        return DmlAccessPath::FullScan;
    };
    let mut conjuncts = Vec::new();
    split_conjuncts(f.clone(), &mut conjuncts);

    if let Some((keys, _)) = match_key_columns(&schema.layout.pk_cols, &conjuncts) {
        return DmlAccessPath::PkPoint(keys);
    }
    if let Some((prefix_exprs, in_exprs, _)) =
        match_pk_multi_columns(&schema.layout.pk_cols, &conjuncts)
    {
        return DmlAccessPath::PkMulti(Box::new(PkMultiKey {
            prefix_exprs,
            in_exprs,
        }));
    }
    if schema.indexes.is_empty() {
        return DmlAccessPath::FullScan;
    }

    let bucket_prune = if !schema.pure_range && !schema.layout.partition_cols.is_empty() {
        match_key_columns(&schema.layout.partition_cols, &conjuncts).map(|(keys, _)| keys)
    } else {
        None
    };
    let Some(matched) =
        select_best_ordered_index(schema, &conjuncts, &[], false, bucket_prune.is_some())
    else {
        return DmlAccessPath::FullScan;
    };
    let idx_def = &schema.indexes[matched.idx_pos];
    let residual: Vec<BoundExpr> = conjuncts
        .into_iter()
        .enumerate()
        .filter(|(i, _)| !matched.used.contains(i))
        .map(|(_, e)| e)
        .collect();
    DmlAccessPath::Index(Box::new(DmlIndexScan {
        index_id: idx_def.id,
        is_local: idx_def.kind == zenon_core::IndexKind::Local,
        bucket_prune,
        key_exprs: matched.key_exprs,
        range: matched.range,
        residual_filter: combine_conjuncts(residual),
    }))
}

fn expr_is_cte_evaluable(expr: &BoundExpr, table_cols: u16) -> bool {
    match expr {
        BoundExpr::Col { idx, .. } => *idx >= table_cols,
        BoundExpr::Literal(_) | BoundExpr::Param { .. } | BoundExpr::AutoId(_) => true,
        BoundExpr::Binary { left, right, .. } => {
            expr_is_cte_evaluable(left, table_cols) && expr_is_cte_evaluable(right, table_cols)
        }
        BoundExpr::Unary { expr, .. }
        | BoundExpr::IsNull { expr, .. }
        | BoundExpr::Cast { expr, .. } => expr_is_cte_evaluable(expr, table_cols),
        BoundExpr::InList { expr, list, .. } => {
            expr_is_cte_evaluable(expr, table_cols)
                && list.iter().all(|e| expr_is_cte_evaluable(e, table_cols))
        }
        BoundExpr::Between { expr, lo, hi, .. } => {
            expr_is_cte_evaluable(expr, table_cols)
                && expr_is_cte_evaluable(lo, table_cols)
                && expr_is_cte_evaluable(hi, table_cols)
        }
        BoundExpr::Like { expr, pattern, .. } => {
            expr_is_cte_evaluable(expr, table_cols) && expr_is_cte_evaluable(pattern, table_cols)
        }
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand
                .as_deref()
                .is_none_or(|e| expr_is_cte_evaluable(e, table_cols))
                && when_then.iter().all(|(w, t)| {
                    expr_is_cte_evaluable(w, table_cols) && expr_is_cte_evaluable(t, table_cols)
                })
                && else_expr
                    .as_deref()
                    .is_none_or(|e| expr_is_cte_evaluable(e, table_cols))
        }
        BoundExpr::ScalarFunc { args, .. } => {
            args.iter().all(|e| expr_is_cte_evaluable(e, table_cols))
        }
        BoundExpr::CteExists { .. }
        | BoundExpr::CteScalarCount { .. }
        | BoundExpr::CteScalarSubquery { .. } => true,
        BoundExpr::Aggregate { .. } => false,
    }
}

fn shift_cte_cols(expr: &mut BoundExpr, table_cols: u16) {
    match expr {
        BoundExpr::Col { idx, .. } => *idx = idx.saturating_sub(table_cols),
        BoundExpr::Literal(_)
        | BoundExpr::Param { .. }
        | BoundExpr::AutoId(_)
        | BoundExpr::CteExists { .. }
        | BoundExpr::CteScalarCount { .. }
        | BoundExpr::CteScalarSubquery { .. }
        | BoundExpr::Aggregate { .. } => {}
        BoundExpr::Binary { left, right, .. } => {
            shift_cte_cols(left, table_cols);
            shift_cte_cols(right, table_cols);
        }
        BoundExpr::Unary { expr, .. }
        | BoundExpr::IsNull { expr, .. }
        | BoundExpr::Cast { expr, .. } => shift_cte_cols(expr, table_cols),
        BoundExpr::InList { expr, list, .. } => {
            shift_cte_cols(expr, table_cols);
            for item in list {
                shift_cte_cols(item, table_cols);
            }
        }
        BoundExpr::Between { expr, lo, hi, .. } => {
            shift_cte_cols(expr, table_cols);
            shift_cte_cols(lo, table_cols);
            shift_cte_cols(hi, table_cols);
        }
        BoundExpr::Like { expr, pattern, .. } => {
            shift_cte_cols(expr, table_cols);
            shift_cte_cols(pattern, table_cols);
        }
        BoundExpr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            if let Some(o) = operand {
                shift_cte_cols(o, table_cols);
            }
            for (w, t) in when_then {
                shift_cte_cols(w, table_cols);
                shift_cte_cols(t, table_cols);
            }
            if let Some(e) = else_expr {
                shift_cte_cols(e, table_cols);
            }
        }
        BoundExpr::ScalarFunc { args, .. } => {
            for a in args {
                shift_cte_cols(a, table_cols);
            }
        }
    }
}

pub(super) fn plan_dml_from_cte_access(
    schema: &TableSchema,
    filter: Option<&BoundExpr>,
) -> DmlAccessPath {
    let Some(f) = filter else {
        return DmlAccessPath::FullScan;
    };
    if schema.layout.pk_cols.is_empty() {
        return DmlAccessPath::FullScan;
    }
    let table_cols = schema.cols.len() as u16;
    let mut conjuncts = Vec::new();
    split_conjuncts(f.clone(), &mut conjuncts);

    let mut pk_exprs = Vec::with_capacity(schema.layout.pk_cols.len());
    for &pk_col in &schema.layout.pk_cols {
        let mut found: Option<BoundExpr> = None;
        for c in &conjuncts {
            if let BoundExpr::Binary {
                op: BinOpAst::Eq,
                left,
                right,
                ..
            } = c
            {
                if matches!(left.as_ref(), BoundExpr::Col { idx, .. } if *idx == pk_col)
                    && expr_is_cte_evaluable(right, table_cols)
                {
                    let mut rhs = (**right).clone();
                    shift_cte_cols(&mut rhs, table_cols);
                    found = Some(rhs);
                    break;
                }
                if matches!(right.as_ref(), BoundExpr::Col { idx, .. } if *idx == pk_col)
                    && expr_is_cte_evaluable(left, table_cols)
                {
                    let mut lhs = (**left).clone();
                    shift_cte_cols(&mut lhs, table_cols);
                    found = Some(lhs);
                    break;
                }
            }
        }
        let Some(expr) = found else {
            return DmlAccessPath::FullScan;
        };
        pk_exprs.push(expr);
    }
    DmlAccessPath::PkPoint(pk_exprs)
}

pub(super) fn bind_returning(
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
