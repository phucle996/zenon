use zenon_core::{
    AutoIdKind, Result, RowLockMode, RowLockPolicy, TableId, VECTOR_BATCH_SIZE, Value, ZenonError,
    encode_key_into,
};
use zenon_planner::{BoundExpr, BoundOnConflict, OutputCol};

use super::scan::{BatchCursor, apply_vectorized_filter};
use super::{
    ExecResult, InsertOutcome, QueryBackend, RowLockStep, coerce_value, eval_expr, eval_projection,
};

pub(super) struct InsertArgs<'a> {
    pub(super) table_id: TableId,
    pub(super) col_indices: &'a [u16],
    pub(super) rows: &'a [Vec<BoundExpr>],
    pub(super) on_conflict: Option<&'a BoundOnConflict>,
    pub(super) returning: &'a [BoundExpr],
    pub(super) output_cols: &'a [OutputCol],
}

pub(super) struct UpdateArgs<'a> {
    pub(super) table_id: TableId,
    pub(super) assignments: &'a [(u16, BoundExpr)],
    pub(super) filter: Option<&'a BoundExpr>,
    pub(super) pk_lookup: Option<&'a [BoundExpr]>,
    pub(super) returning: &'a [BoundExpr],
    pub(super) output_cols: &'a [OutputCol],
}

pub(super) fn exec_insert<B: QueryBackend>(
    backend: &mut B,
    args: InsertArgs<'_>,
    params: &[Value],
) -> Result<ExecResult> {
    let InsertArgs {
        table_id,
        col_indices,
        rows,
        on_conflict,
        returning,
        output_cols,
    } = args;
    let schema = backend
        .table_by_id(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?
        .clone();

    let mut affected = 0u64;
    let mut ret_rows = Vec::new();

    for row_exprs in rows {
        let mut full_row = vec![Value::Null; schema.cols.len()];
        for (&col_idx, expr) in col_indices.iter().zip(row_exprs.iter()) {
            let v = match expr {
                BoundExpr::AutoId(AutoIdKind::BigSerial) => {
                    Value::Int64(backend.next_bigserial(table_id, col_idx)?)
                }
                other => eval_expr(other, &[], params)?,
            };
            full_row[col_idx as usize] = coerce_value(v, schema.cols[col_idx as usize].col_type)?;
        }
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
                affected += 1;
                if !returning.is_empty() {
                    ret_rows.push(eval_projection(returning, &inserted, params)?);
                }
            }
            InsertOutcome::Conflict {
                existing_pk,
                existing_row,
            } => match on_conflict {
                None => {
                    return Err(ZenonError::DuplicateKey(format!(
                        "duplicate key in table '{}'",
                        schema.name
                    )));
                }
                Some(BoundOnConflict::DoNothing) => {}
                Some(BoundOnConflict::DoUpdate { assignments }) => {
                    let mut combined = Vec::with_capacity(existing_row.len() + full_row.len());
                    combined.extend_from_slice(&existing_row);
                    combined.extend_from_slice(&full_row);
                    let mut updated = existing_row;
                    for (col_idx, expr) in assignments {
                        let v = eval_expr(expr, &combined, params)?;
                        updated[*col_idx as usize] =
                            coerce_value(v, schema.cols[*col_idx as usize].col_type)?;
                    }
                    let final_row = backend.update_row(table_id, &existing_pk, updated)?;
                    affected += 1;
                    if !returning.is_empty() {
                        ret_rows.push(eval_projection(returning, &final_row, params)?);
                    }
                }
            },
        }
    }

    Ok(ExecResult {
        columns: output_cols.to_vec(),
        rows: ret_rows,
        rows_affected: affected,
        command_tag: format!("INSERT 0 {affected}"),
        batches_yielded: 0,
    })
}

pub(super) fn exec_update<B: QueryBackend>(
    backend: &mut B,
    args: UpdateArgs<'_>,
    params: &[Value],
) -> Result<ExecResult> {
    let UpdateArgs {
        table_id,
        assignments,
        filter,
        pk_lookup,
        returning,
        output_cols,
    } = args;
    let schema = backend
        .table_by_id(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?
        .clone();

    let mut targets: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();
    let mut batches_yielded = 0u64;

    if let Some(pk_exprs) = pk_lookup {
        let mut pk_vals = Vec::with_capacity(pk_exprs.len());
        for (i, e) in pk_exprs.iter().enumerate() {
            let v = eval_expr(e, &[], params)?;
            let ty = schema.cols[schema.layout.pk_cols[i] as usize].col_type;
            pk_vals.push(coerce_value(v, ty)?);
        }
        if let Some(row) = backend.pk_lookup(table_id, &pk_vals)? {
            targets.push((pk_vals, row));
        }
    } else {
        let mut sel_scratch = vec![0u16; VECTOR_BATCH_SIZE];
        let mut cursor = backend.open_scan(table_id, None, &[])?;
        while let Some(mut batch) = cursor.next_batch()? {
            if let Some(pred) = filter {
                apply_vectorized_filter(&mut batch, pred, params, &mut sel_scratch)?;
            }
            for row in batch.to_rows() {
                let pk: Vec<Value> = schema
                    .layout
                    .pk_cols
                    .iter()
                    .map(|&c| row[c as usize].clone())
                    .collect();
                targets.push((pk, row));
            }
            batches_yielded += 1;
            backend.cooperative_yield();
        }
    }

    let mut pk_buf = Vec::with_capacity(64);
    for (old_pk, _) in &targets {
        pk_buf.clear();
        encode_key_into(old_pk, &mut pk_buf);
        if matches!(
            backend.acquire_row_lock(
                table_id,
                &pk_buf,
                RowLockMode::Exclusive,
                RowLockPolicy::Wait,
            )?,
            RowLockStep::Queued(_)
        ) {
            return Ok(ExecResult {
                columns: output_cols.to_vec(),
                rows: Vec::new(),
                rows_affected: 0,
                command_tag: String::new(),
                batches_yielded,
            });
        }
    }

    let mut affected = 0u64;
    let mut ret_rows = Vec::new();
    for (old_pk, old_row) in targets {
        let mut new_row = old_row.clone();
        for (col_idx, expr) in assignments {
            let v = eval_expr(expr, &old_row, params)?;
            new_row[*col_idx as usize] = coerce_value(v, schema.cols[*col_idx as usize].col_type)?;
        }
        let updated = backend.update_row(table_id, &old_pk, new_row)?;
        affected += 1;
        if !returning.is_empty() {
            ret_rows.push(eval_projection(returning, &updated, params)?);
        }
    }

    Ok(ExecResult {
        columns: output_cols.to_vec(),
        rows: ret_rows,
        rows_affected: affected,
        command_tag: format!("UPDATE {affected}"),
        batches_yielded,
    })
}

pub(super) fn exec_delete<B: QueryBackend>(
    backend: &mut B,
    table_id: TableId,
    filter: Option<&BoundExpr>,
    pk_lookup: Option<&[BoundExpr]>,
    returning: &[BoundExpr],
    output_cols: &[OutputCol],
    params: &[Value],
) -> Result<ExecResult> {
    let schema = backend
        .table_by_id(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?
        .clone();

    let mut targets: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();
    let mut batches_yielded = 0u64;

    if let Some(pk_exprs) = pk_lookup {
        let mut pk_vals = Vec::with_capacity(pk_exprs.len());
        for (i, e) in pk_exprs.iter().enumerate() {
            let v = eval_expr(e, &[], params)?;
            let ty = schema.cols[schema.layout.pk_cols[i] as usize].col_type;
            pk_vals.push(coerce_value(v, ty)?);
        }
        if let Some(row) = backend.pk_lookup(table_id, &pk_vals)? {
            targets.push((pk_vals, row));
        }
    } else {
        let mut sel_scratch = vec![0u16; VECTOR_BATCH_SIZE];
        let mut cursor = backend.open_scan(table_id, None, &[])?;
        while let Some(mut batch) = cursor.next_batch()? {
            if let Some(pred) = filter {
                apply_vectorized_filter(&mut batch, pred, params, &mut sel_scratch)?;
            }
            for row in batch.to_rows() {
                let pk: Vec<Value> = schema
                    .layout
                    .pk_cols
                    .iter()
                    .map(|&c| row[c as usize].clone())
                    .collect();
                targets.push((pk, row));
            }
            batches_yielded += 1;
            backend.cooperative_yield();
        }
    }

    let mut pk_buf = Vec::with_capacity(64);
    for (pk, _) in &targets {
        pk_buf.clear();
        encode_key_into(pk, &mut pk_buf);
        if matches!(
            backend.acquire_row_lock(
                table_id,
                &pk_buf,
                RowLockMode::Exclusive,
                RowLockPolicy::Wait,
            )?,
            RowLockStep::Queued(_)
        ) {
            return Ok(ExecResult {
                columns: output_cols.to_vec(),
                rows: Vec::new(),
                rows_affected: 0,
                command_tag: String::new(),
                batches_yielded,
            });
        }
    }

    let mut affected = 0u64;
    let mut ret_rows = Vec::new();
    for (pk, row) in targets {
        if backend.delete_row(table_id, &pk)? {
            affected += 1;
            if !returning.is_empty() {
                ret_rows.push(eval_projection(returning, &row, params)?);
            }
        }
    }

    Ok(ExecResult {
        columns: output_cols.to_vec(),
        rows: ret_rows,
        rows_affected: affected,
        command_tag: format!("DELETE {affected}"),
        batches_yielded,
    })
}
