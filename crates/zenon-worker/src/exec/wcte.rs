use zenon_core::{
    AutoIdKind, Result, TableId, TableSchema, UlidGen, Uuid4Gen, Uuid7Gen, VECTOR_BATCH_SIZE,
    Value, ZenonError, next_global_snowflake,
};
use zenon_planner::{
    BoundExpr, BoundOnConflict, CteGuard, OuterDmlKind, WriteCtePipeline, WriteCteStepKind,
};

use super::dml;
use super::scan::BatchCursor;
use super::{
    ExecCtx, ExecResult, InsertOutcome, QueryBackend, coerce_value, eval_expr_with_ctes,
    eval_pred_with_ctes, eval_projection_with_ctes, exec_read_plan,
};

#[inline]
fn gen_auto_id<B: QueryBackend>(
    backend: &mut B,
    table_id: TableId,
    col_idx: u16,
    kind: AutoIdKind,
) -> Result<Value> {
    match kind {
        AutoIdKind::None => Ok(Value::Null),
        AutoIdKind::BigSerial => Ok(Value::Int64(backend.next_bigserial(table_id, col_idx)?)),
        AutoIdKind::Snowflake => Ok(Value::Int64(next_global_snowflake())),
        AutoIdKind::Uuid7 => Ok(Value::Uuid(Uuid7Gen::next_id())),
        AutoIdKind::Uuid4 => Ok(Value::Uuid(Uuid4Gen::next_id())),
        AutoIdKind::Ulid => Ok(Value::Ulid(UlidGen::next_id())),
    }
}

#[derive(Clone, Copy)]
struct InsertRowArgs<'a> {
    schema: &'a TableSchema,
    table_id: TableId,
    on_conflict: Option<&'a BoundOnConflict>,
    returning: &'a [BoundExpr],
    params: &'a [Value],
    ctes: &'a [Vec<Vec<Value>>],
}

fn apply_insert_row<B: QueryBackend>(
    backend: &mut B,
    args: InsertRowArgs<'_>,
    full_row: Vec<Value>,
    ret_rows: &mut Vec<Vec<Value>>,
) -> Result<u64> {
    let InsertRowArgs {
        schema,
        table_id,
        on_conflict,
        returning,
        params,
        ctes,
    } = args;
    for (col, val) in schema.cols.iter().zip(full_row.iter()) {
        if val.is_null() && !col.nullable {
            return Err(ZenonError::InvalidArg(format!(
                "null value in column '{}' violates NOT NULL constraint",
                col.name
            )));
        }
    }
    match backend.insert_row(table_id, full_row.clone())? {
        InsertOutcome::Inserted(inserted) => {
            if !returning.is_empty() {
                ret_rows.push(eval_projection_with_ctes(
                    returning, &inserted, params, ctes,
                )?);
            }
            Ok(1)
        }
        InsertOutcome::Conflict {
            existing_pk,
            existing_row,
        } => match on_conflict {
            None => Err(ZenonError::DuplicateKey(format!(
                "duplicate key in table '{}'",
                schema.name
            ))),
            Some(BoundOnConflict::DoNothing) => Ok(0),
            Some(BoundOnConflict::DoUpdate { assignments }) => {
                let mut combined = Vec::with_capacity(existing_row.len() + full_row.len());
                combined.extend_from_slice(&existing_row);
                combined.extend_from_slice(&full_row);
                let mut updated = existing_row;
                for (col_idx, expr) in assignments {
                    let v = eval_expr_with_ctes(expr, &combined, params, ctes)?;
                    updated[*col_idx as usize] =
                        coerce_value(v, schema.cols[*col_idx as usize].col_type)?;
                }
                let final_row = backend.update_row(table_id, &existing_pk, updated)?;
                if !returning.is_empty() {
                    ret_rows.push(eval_projection_with_ctes(
                        returning, &final_row, params, ctes,
                    )?);
                }
                Ok(1)
            }
        },
    }
}

pub(super) fn exec_write_cte_pipeline<B: QueryBackend>(
    backend: &mut B,
    pipeline: &WriteCtePipeline,
    params: &[Value],
) -> Result<ExecResult> {
    let mut ctx = ExecCtx {
        ctes: Vec::with_capacity(pipeline.steps.len()),
        batches_yielded: 0,
    };

    let mut last_step_affected = 0u64;
    for step in &pipeline.steps {
        let guard_ok = match step.guard {
            CteGuard::Always => true,
            CteGuard::RequiresNonEmpty(src) => ctx
                .ctes
                .get(src as usize)
                .is_some_and(|rows| !rows.is_empty()),
            CteGuard::RequiresEmpty(src) => ctx.ctes.get(src as usize).is_none_or(Vec::is_empty),
        };
        if !guard_ok {
            ctx.ctes.push(Vec::new());
            last_step_affected = 0;
            continue;
        }

        let (step_rows, step_affected) = match &step.kind {
            WriteCteStepKind::InsertValues {
                table_id,
                col_indices,
                rows,
                on_conflict,
                returning,
            } => {
                let schema = backend
                    .table_by_id(*table_id)
                    .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?
                    .clone();
                let mut ret_rows = Vec::with_capacity(rows.len());
                let mut affected = 0u64;
                for row_exprs in rows {
                    let mut full_row = vec![Value::Null; schema.cols.len()];
                    for (&col_idx, expr) in col_indices.iter().zip(row_exprs.iter()) {
                        let v = match expr {
                            BoundExpr::AutoId(kind) => {
                                gen_auto_id(backend, *table_id, col_idx, *kind)?
                            }
                            other => eval_expr_with_ctes(other, &[], params, &ctx.ctes)?,
                        };
                        full_row[col_idx as usize] =
                            coerce_value(v, schema.cols[col_idx as usize].col_type)?;
                    }
                    affected += apply_insert_row(
                        backend,
                        InsertRowArgs {
                            schema: &schema,
                            table_id: *table_id,
                            on_conflict: on_conflict.as_ref(),
                            returning,
                            params,
                            ctes: &ctx.ctes,
                        },
                        full_row,
                        &mut ret_rows,
                    )?;
                }
                (ret_rows, affected)
            }
            WriteCteStepKind::InsertFromCte {
                table_id,
                src_cte_idx,
                col_indices,
                select_exprs,
                filter,
                auto_cols,
                on_conflict,
                returning,
            } => {
                let src_len = ctx.ctes.get(*src_cte_idx as usize).map_or(0, Vec::len);
                if src_len == 0 {
                    (Vec::new(), 0)
                } else {
                    let schema = backend
                        .table_by_id(*table_id)
                        .ok_or_else(|| {
                            ZenonError::NotFound(format!("table {:?} not found", table_id))
                        })?
                        .clone();
                    let mut ret_rows = Vec::with_capacity(src_len);
                    let mut affected = 0u64;
                    for row_i in 0..src_len {
                        let src_row = &ctx.ctes[*src_cte_idx as usize][row_i];
                        if let Some(pred) = filter
                            && !eval_pred_with_ctes(pred, src_row, params, &ctx.ctes)?
                        {
                            continue;
                        }
                        let mut full_row = vec![Value::Null; schema.cols.len()];
                        for (&col_idx, expr) in col_indices.iter().zip(select_exprs.iter()) {
                            let v = eval_expr_with_ctes(expr, src_row, params, &ctx.ctes)?;
                            full_row[col_idx as usize] =
                                coerce_value(v, schema.cols[col_idx as usize].col_type)?;
                        }
                        for &(col_idx, kind) in auto_cols {
                            let v = gen_auto_id(backend, *table_id, col_idx, kind)?;
                            full_row[col_idx as usize] =
                                coerce_value(v, schema.cols[col_idx as usize].col_type)?;
                        }
                        affected += apply_insert_row(
                            backend,
                            InsertRowArgs {
                                schema: &schema,
                                table_id: *table_id,
                                on_conflict: on_conflict.as_ref(),
                                returning,
                                params,
                                ctes: &ctx.ctes,
                            },
                            full_row,
                            &mut ret_rows,
                        )?;
                    }
                    (ret_rows, affected)
                }
            }
            WriteCteStepKind::InsertSelectConst {
                table_id,
                col_indices,
                row_exprs,
                filter,
                on_conflict,
                returning,
            } => {
                let pass = match filter {
                    Some(pred) => eval_pred_with_ctes(pred, &[], params, &ctx.ctes)?,
                    None => true,
                };
                if !pass {
                    (Vec::new(), 0)
                } else {
                    let schema = backend
                        .table_by_id(*table_id)
                        .ok_or_else(|| {
                            ZenonError::NotFound(format!("table {:?} not found", table_id))
                        })?
                        .clone();
                    let mut full_row = vec![Value::Null; schema.cols.len()];
                    for (&col_idx, expr) in col_indices.iter().zip(row_exprs.iter()) {
                        let v = match expr {
                            BoundExpr::AutoId(kind) => {
                                gen_auto_id(backend, *table_id, col_idx, *kind)?
                            }
                            other => eval_expr_with_ctes(other, &[], params, &ctx.ctes)?,
                        };
                        full_row[col_idx as usize] =
                            coerce_value(v, schema.cols[col_idx as usize].col_type)?;
                    }
                    let mut ret_rows = Vec::with_capacity(1);
                    let affected = apply_insert_row(
                        backend,
                        InsertRowArgs {
                            schema: &schema,
                            table_id: *table_id,
                            on_conflict: on_conflict.as_ref(),
                            returning,
                            params,
                            ctes: &ctx.ctes,
                        },
                        full_row,
                        &mut ret_rows,
                    )?;
                    (ret_rows, affected)
                }
            }
            WriteCteStepKind::InsertFromQuery {
                table_id,
                col_indices,
                auto_cols,
                input,
                on_conflict,
                returning,
            } => {
                let in_rows = exec_read_plan(&*backend, input, params, &mut ctx)?;
                if in_rows.is_empty() {
                    (Vec::new(), 0)
                } else {
                    let schema = backend
                        .table_by_id(*table_id)
                        .ok_or_else(|| {
                            ZenonError::NotFound(format!("table {:?} not found", table_id))
                        })?
                        .clone();
                    let mut ret_rows = Vec::with_capacity(in_rows.len());
                    let mut affected = 0u64;
                    for in_row in in_rows {
                        let mut full_row = vec![Value::Null; schema.cols.len()];
                        for (&col_idx, val) in col_indices.iter().zip(in_row) {
                            full_row[col_idx as usize] =
                                coerce_value(val, schema.cols[col_idx as usize].col_type)?;
                        }
                        for &(col_idx, kind) in auto_cols {
                            let v = gen_auto_id(backend, *table_id, col_idx, kind)?;
                            full_row[col_idx as usize] =
                                coerce_value(v, schema.cols[col_idx as usize].col_type)?;
                        }
                        affected += apply_insert_row(
                            backend,
                            InsertRowArgs {
                                schema: &schema,
                                table_id: *table_id,
                                on_conflict: on_conflict.as_ref(),
                                returning,
                                params,
                                ctes: &ctx.ctes,
                            },
                            full_row,
                            &mut ret_rows,
                        )?;
                    }
                    (ret_rows, affected)
                }
            }
            WriteCteStepKind::Update {
                table_id,
                from_cte_idx,
                assignments,
                filter,
                pk_lookup,
                returning,
            } => match from_cte_idx {
                None => {
                    let res = dml::exec_update(
                        backend,
                        dml::UpdateArgs {
                            table_id: *table_id,
                            assignments,
                            filter: filter.as_ref(),
                            pk_lookup: pk_lookup.as_deref(),
                            returning,
                            output_cols: &step.output_cols,
                        },
                        params,
                    )?;
                    ctx.batches_yielded += res.batches_yielded;
                    (res.rows, res.rows_affected)
                }
                Some(src_idx) => {
                    let src_len = ctx.ctes.get(*src_idx as usize).map_or(0, Vec::len);
                    if src_len == 0 {
                        (Vec::new(), 0)
                    } else {
                        let schema = backend
                            .table_by_id(*table_id)
                            .ok_or_else(|| {
                                ZenonError::NotFound(format!("table {:?} not found", table_id))
                            })?
                            .clone();
                        let mut targets: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();
                        {
                            let mut cursor = backend.open_scan(*table_id, None, &[])?;
                            while let Some(batch) = cursor.next_batch()? {
                                for row in batch.to_rows() {
                                    let pk: Vec<Value> = schema
                                        .layout
                                        .pk_cols
                                        .iter()
                                        .map(|&c| row[c as usize].clone())
                                        .collect();
                                    targets.push((pk, row));
                                }
                                ctx.batches_yielded += 1;
                                backend.cooperative_yield();
                            }
                        }
                        let mut ret_rows = Vec::new();
                        let mut affected = 0u64;
                        let mut combined = Vec::with_capacity(
                            schema.cols.len() + ctx.ctes[*src_idx as usize][0].len(),
                        );
                        for (old_pk, old_row) in targets {
                            for row_i in 0..src_len {
                                let cte_row = &ctx.ctes[*src_idx as usize][row_i];
                                combined.clear();
                                combined.extend_from_slice(&old_row);
                                combined.extend_from_slice(cte_row);
                                if let Some(pred) = filter
                                    && !eval_pred_with_ctes(pred, &combined, params, &ctx.ctes)?
                                {
                                    continue;
                                }
                                let mut new_row = old_row.clone();
                                for (col_idx, expr) in assignments {
                                    let v =
                                        eval_expr_with_ctes(expr, &combined, params, &ctx.ctes)?;
                                    new_row[*col_idx as usize] =
                                        coerce_value(v, schema.cols[*col_idx as usize].col_type)?;
                                }
                                let updated = backend.update_row(*table_id, &old_pk, new_row)?;
                                affected += 1;
                                if !returning.is_empty() {
                                    combined.clear();
                                    combined.extend_from_slice(&updated);
                                    combined.extend_from_slice(cte_row);
                                    ret_rows.push(eval_projection_with_ctes(
                                        returning, &combined, params, &ctx.ctes,
                                    )?);
                                }
                                break;
                            }
                        }
                        let _ = VECTOR_BATCH_SIZE;
                        (ret_rows, affected)
                    }
                }
            },
            WriteCteStepKind::Delete {
                table_id,
                filter,
                pk_lookup,
                returning,
            } => {
                let res = dml::exec_delete(
                    backend,
                    *table_id,
                    filter.as_ref(),
                    pk_lookup.as_deref(),
                    returning,
                    &step.output_cols,
                    params,
                )?;
                ctx.batches_yielded += res.batches_yielded;
                (res.rows, res.rows_affected)
            }
            WriteCteStepKind::SelectCte { plan } => {
                let rows = exec_read_plan(&*backend, plan, params, &mut ctx)?;
                let n = rows.len() as u64;
                (rows, n)
            }
            WriteCteStepKind::BoxPop { box_name, limit } => {
                let rows = backend.box_pop(box_name, *limit)?;
                let n = rows.len() as u64;
                (rows, n)
            }
            WriteCteStepKind::BoxClaim {
                box_name,
                limit,
                lease_ms,
            } => {
                let rows = backend.box_claim(box_name, *limit, *lease_ms)?;
                let n = rows.len() as u64;
                (rows, n)
            }
            WriteCteStepKind::BoxPushFromCte {
                box_name,
                src_cte_idx,
                key_expr,
                payload_expr,
            } => {
                let src_rows = ctx
                    .ctes
                    .get(*src_cte_idx as usize)
                    .cloned()
                    .unwrap_or_default();
                let mut out_rows = Vec::with_capacity(src_rows.len());
                for row in &src_rows {
                    let k_val = eval_expr_with_ctes(key_expr, row, params, &ctx.ctes)?;
                    let p_val = eval_expr_with_ctes(payload_expr, row, params, &ctx.ctes)?;
                    let k_bytes = value_to_raw_bytes(&k_val);
                    let p_bytes = value_to_raw_bytes(&p_val);
                    if let Some(seq) = backend.box_push(box_name, &k_bytes, &p_bytes)? {
                        out_rows.push(vec![Value::Int64(seq as i64), Value::Bytes(k_bytes)]);
                    }
                }
                let n = out_rows.len() as u64;
                (out_rows, n)
            }
        };

        last_step_affected = step_affected;
        ctx.ctes.push(step_rows);
    }

    let rows = exec_read_plan(&*backend, &pipeline.final_query.plan, params, &mut ctx)?;
    let (rows_affected, command_tag) = match pipeline.outer_dml {
        Some(OuterDmlKind::Insert) => {
            (last_step_affected, format!("INSERT 0 {last_step_affected}"))
        }
        Some(OuterDmlKind::Update) => (last_step_affected, format!("UPDATE {last_step_affected}")),
        Some(OuterDmlKind::Delete) => (last_step_affected, format!("DELETE {last_step_affected}")),
        Some(OuterDmlKind::BoxOp) => (last_step_affected, format!("BOX {last_step_affected}")),
        None => {
            let count = rows.len() as u64;
            (count, format!("SELECT {count}"))
        }
    };
    Ok(ExecResult {
        columns: pipeline.output_cols.clone(),
        rows,
        rows_affected,
        command_tag,
        batches_yielded: ctx.batches_yielded,
    })
}

#[inline]
fn value_to_raw_bytes(v: &Value) -> Vec<u8> {
    match v {
        Value::Null => Vec::new(),
        Value::Bytes(b) | Value::Jsonb(b) => b.clone(),
        Value::Text(s) => s.as_bytes().to_vec(),
        Value::Int64(n) | Value::Timestamp(n) => n.to_string().into_bytes(),
        Value::Int32(n) => n.to_string().into_bytes(),
        Value::Float64(f) => f.to_string().into_bytes(),
        Value::Bool(b) => {
            if *b {
                b"true".to_vec()
            } else {
                b"false".to_vec()
            }
        }
        Value::Uuid(u) => u.to_vec(),
        Value::Ulid(u) => u.to_vec(),
    }
}
