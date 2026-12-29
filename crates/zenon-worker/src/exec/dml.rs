use zenon_core::{
    AutoIdKind, Result, RowLockMode, RowLockPolicy, TableId, TableSchema, UlidGen, Uuid4Gen,
    Uuid7Gen, VECTOR_BATCH_SIZE, Value, ZenonError, encode_key_into, next_global_snowflake,
};
use zenon_planner::{BoundExpr, BoundOnConflict, DmlAccessPath, OutputCol};

use super::scan::{
    BatchCursor, IndexVisitSpec, apply_vectorized_filter, eval_dedup_in_values,
    visit_index_scan_rows,
};
use super::{
    ExecResult, InsertOutcome, QueryBackend, RowLockStep, coerce_value, eval_expr_with_ctes,
    eval_pred_with_ctes, eval_projection_with_ctes,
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
    pub(super) access: &'a DmlAccessPath,
    pub(super) returning: &'a [BoundExpr],
    pub(super) output_cols: &'a [OutputCol],
    pub(super) ctes: &'a [Vec<Vec<Value>>],
}

pub(super) struct DeleteArgs<'a> {
    pub(super) table_id: TableId,
    pub(super) filter: Option<&'a BoundExpr>,
    pub(super) access: &'a DmlAccessPath,
    pub(super) returning: &'a [BoundExpr],
    pub(super) output_cols: &'a [OutputCol],
    pub(super) ctes: &'a [Vec<Vec<Value>>],
}

type DmlTargetList = Vec<(Vec<Value>, Vec<Value>)>;

fn collect_dml_targets<B: QueryBackend>(
    backend: &B,
    schema: &zenon_core::TableSchema,
    table_id: TableId,
    filter: Option<&BoundExpr>,
    access: &DmlAccessPath,
    params: &[Value],
    ctes: &[Vec<Vec<Value>>],
) -> Result<(DmlTargetList, u64)> {
    let mut targets: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();
    let mut batches_yielded = 0u64;

    match access {
        DmlAccessPath::PkPoint(pk_exprs) => {
            let mut pk_vals = Vec::with_capacity(pk_exprs.len());
            for (i, e) in pk_exprs.iter().enumerate() {
                let v = eval_expr_with_ctes(e, &[], params, ctes)?;
                if v.is_null() {
                    return Ok((targets, 0));
                }
                let ty = schema.cols[schema.layout.pk_cols[i] as usize].col_type;
                pk_vals.push(coerce_value(v, ty)?);
            }
            if let Some(row) = backend.pk_lookup(table_id, &pk_vals)? {
                if let Some(pred) = filter
                    && !eval_pred_with_ctes(pred, &row, params, ctes)?
                {
                    return Ok((targets, 0));
                }
                targets.push((pk_vals, row));
            }
        }
        DmlAccessPath::PkMulti(multi) => {
            let pk_cols = &schema.layout.pk_cols;
            if let Some(&last_pk_col) = pk_cols.last() {
                let mut pk_vals = Vec::with_capacity(pk_cols.len());
                for (i, e) in multi.prefix_exprs.iter().enumerate() {
                    let v = eval_expr_with_ctes(e, &[], params, ctes)?;
                    if v.is_null() {
                        return Ok((targets, 0));
                    }
                    let ty = schema.cols[pk_cols[i] as usize].col_type;
                    pk_vals.push(coerce_value(v, ty)?);
                }
                let last_ty = schema.cols[last_pk_col as usize].col_type;
                let in_vals = eval_dedup_in_values(&multi.in_exprs, last_ty, params, ctes)?;
                pk_vals.push(Value::Null);
                let last_pos = pk_vals.len() - 1;
                for val in in_vals {
                    pk_vals[last_pos] = val;
                    let Some(row) = backend.pk_lookup(table_id, &pk_vals)? else {
                        continue;
                    };
                    if let Some(pred) = filter
                        && !eval_pred_with_ctes(pred, &row, params, ctes)?
                    {
                        continue;
                    }
                    targets.push((pk_vals.clone(), row));
                }
            }
        }
        DmlAccessPath::Index(idx_scan) => {
            visit_index_scan_rows(
                backend,
                schema,
                IndexVisitSpec {
                    table_id,
                    index_id: idx_scan.index_id,
                    is_local: idx_scan.is_local,
                    bucket_prune: idx_scan.bucket_prune.as_deref(),
                    key_exprs: &idx_scan.key_exprs,
                    range: idx_scan.range.as_ref(),
                    reverse: false,
                    limit: None,
                    col_mask: u64::MAX,
                },
                params,
                ctes,
                &mut |row| {
                    if let Some(pred) = idx_scan.residual_filter.as_ref()
                        && !eval_pred_with_ctes(pred, row, params, ctes)?
                    {
                        return Ok(true);
                    }
                    let pk: Vec<Value> = schema
                        .layout
                        .pk_cols
                        .iter()
                        .map(|&c| row[c as usize].clone())
                        .collect();
                    targets.push((pk, row.to_vec()));
                    Ok(true)
                },
            )?;
        }
        DmlAccessPath::FullScan => {
            let mut sel_scratch = vec![0u16; VECTOR_BATCH_SIZE];
            let mut cursor = backend.open_scan(table_id, None, &[])?;
            while let Some(mut batch) = cursor.next_batch()? {
                if ctes.is_empty() {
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
                } else {
                    for row in batch.to_rows() {
                        if let Some(pred) = filter
                            && !eval_pred_with_ctes(pred, &row, params, ctes)?
                        {
                            continue;
                        }
                        let pk: Vec<Value> = schema
                            .layout
                            .pk_cols
                            .iter()
                            .map(|&c| row[c as usize].clone())
                            .collect();
                        targets.push((pk, row));
                    }
                }
                batches_yielded += 1;
                backend.cooperative_yield();
            }
        }
    }
    Ok((targets, batches_yielded))
}

#[inline]
pub(super) fn on_conflict_matches_target(target_cols: &[u16], conflict_cols: &[u16]) -> bool {
    if target_cols.is_empty() {
        return true;
    }
    target_cols.len() == conflict_cols.len()
        && target_cols.iter().all(|c| conflict_cols.contains(c))
}

#[inline]
pub(super) fn gen_auto_id<B: QueryBackend>(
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
pub(super) struct InsertRowArgs<'a> {
    pub(super) schema: &'a TableSchema,
    pub(super) table_id: TableId,
    pub(super) on_conflict: Option<&'a BoundOnConflict>,
    pub(super) returning: &'a [BoundExpr],
    pub(super) params: &'a [Value],
    pub(super) ctes: &'a [Vec<Vec<Value>>],
}

pub(super) fn apply_insert_row<B: QueryBackend>(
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
    schema.validate_row(&full_row)?;
    let excluded = if matches!(on_conflict, Some(BoundOnConflict::DoUpdate { .. })) {
        Some(full_row.clone())
    } else {
        None
    };
    match backend.insert_row(table_id, full_row)? {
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
            conflict_cols,
        } => match on_conflict {
            None => Err(ZenonError::DuplicateKey(format!(
                "duplicate key in table '{}'",
                schema.name
            ))),
            Some(BoundOnConflict::DoNothing { target_cols }) => {
                if !on_conflict_matches_target(target_cols, &conflict_cols) {
                    return Err(ZenonError::DuplicateKey(format!(
                        "duplicate key in table '{}'",
                        schema.name
                    )));
                }
                Ok(0)
            }
            Some(BoundOnConflict::DoUpdate {
                target_cols,
                assignments,
                filter,
            }) => {
                if !on_conflict_matches_target(target_cols, &conflict_cols) {
                    return Err(ZenonError::DuplicateKey(format!(
                        "duplicate key in table '{}'",
                        schema.name
                    )));
                }
                let excluded_row = excluded.as_deref().unwrap_or(&[]);
                let mut combined = Vec::with_capacity(existing_row.len() + excluded_row.len());
                combined.extend_from_slice(&existing_row);
                combined.extend_from_slice(excluded_row);
                if let Some(cond) = filter
                    && !eval_pred_with_ctes(cond, &combined, params, ctes)?
                {
                    return Ok(0);
                }
                let mut updated = existing_row;
                for (col_idx, expr) in assignments {
                    let v = eval_expr_with_ctes(expr, &combined, params, ctes)?;
                    updated[*col_idx as usize] =
                        coerce_value(v, schema.cols[*col_idx as usize].col_type)?;
                }
                schema.validate_row(&updated)?;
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

pub(super) fn acquire_target_locks<B: QueryBackend>(
    backend: &mut B,
    table_id: TableId,
    targets: &[(Vec<Value>, Vec<Value>)],
) -> Result<bool> {
    let mut pk_buf = Vec::with_capacity(64);
    for (pk, _) in targets {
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
            return Ok(false);
        }
    }
    Ok(true)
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
        .table_arc(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?;

    let mut affected = 0u64;
    let mut ret_rows = Vec::new();

    for row_exprs in rows {
        let mut full_row = schema.default_row();
        for (&col_idx, expr) in col_indices.iter().zip(row_exprs.iter()) {
            let v = match expr {
                BoundExpr::AutoId(kind) => gen_auto_id(backend, table_id, col_idx, *kind)?,
                other => eval_expr_with_ctes(other, &[], params, &[])?,
            };
            full_row[col_idx as usize] = coerce_value(v, schema.cols[col_idx as usize].col_type)?;
        }
        affected += apply_insert_row(
            backend,
            InsertRowArgs {
                schema: &schema,
                table_id,
                on_conflict,
                returning,
                params,
                ctes: &[],
            },
            full_row,
            &mut ret_rows,
        )?;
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
        access,
        returning,
        output_cols,
        ctes,
    } = args;
    let schema = backend
        .table_arc(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?;

    let (targets, batches_yielded) =
        collect_dml_targets(&*backend, &schema, table_id, filter, access, params, ctes)?;

    if !acquire_target_locks(backend, table_id, &targets)? {
        return Ok(ExecResult {
            columns: output_cols.to_vec(),
            rows: Vec::new(),
            rows_affected: 0,
            command_tag: String::new(),
            batches_yielded,
        });
    }

    let mut affected = 0u64;
    let mut ret_rows = Vec::new();
    for (old_pk, old_row) in targets {
        let mut new_row = old_row.clone();
        for (col_idx, expr) in assignments {
            let v = eval_expr_with_ctes(expr, &old_row, params, ctes)?;
            new_row[*col_idx as usize] = coerce_value(v, schema.cols[*col_idx as usize].col_type)?;
        }
        schema.validate_row(&new_row)?;
        let updated = backend.update_row(table_id, &old_pk, new_row)?;
        affected += 1;
        if !returning.is_empty() {
            ret_rows.push(eval_projection_with_ctes(returning, &updated, params, ctes)?);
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
    args: DeleteArgs<'_>,
    params: &[Value],
) -> Result<ExecResult> {
    let DeleteArgs {
        table_id,
        filter,
        access,
        returning,
        output_cols,
        ctes,
    } = args;
    let schema = backend
        .table_arc(table_id)
        .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?;

    let (targets, batches_yielded) =
        collect_dml_targets(&*backend, &schema, table_id, filter, access, params, ctes)?;

    if !acquire_target_locks(backend, table_id, &targets)? {
        return Ok(ExecResult {
            columns: output_cols.to_vec(),
            rows: Vec::new(),
            rows_affected: 0,
            command_tag: String::new(),
            batches_yielded,
        });
    }

    let mut affected = 0u64;
    let mut ret_rows = Vec::new();
    for (pk, row) in targets {
        if backend.delete_row(table_id, &pk)? {
            affected += 1;
            if !returning.is_empty() {
                ret_rows.push(eval_projection_with_ctes(returning, &row, params, ctes)?);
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
