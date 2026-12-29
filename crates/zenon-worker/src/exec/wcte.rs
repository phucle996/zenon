use zenon_core::{Result, RowLockMode, RowLockPolicy, Value, ZenonError, encode_key_into};
use zenon_planner::{
    BoundExpr, CteGuard, DmlAccessPath, OuterDmlKind, WriteCtePipeline, WriteCteStepKind,
};

use super::dml::{self, InsertRowArgs, apply_insert_row, gen_auto_id};
use super::scan::BatchCursor;
use super::{
    ExecCtx, ExecResult, QueryBackend, RowLockStep, coerce_value, eval_expr_with_ctes,
    eval_pred_with_ctes, eval_projection_with_ctes, exec_read_plan,
};

pub(super) fn exec_write_cte_pipeline<B: QueryBackend>(
    backend: &mut B,
    pipeline: &WriteCtePipeline,
    params: &[Value],
) -> Result<ExecResult> {
    let mut ctx = ExecCtx {
        ctes: Vec::with_capacity(pipeline.steps.len()),
        batches_yielded: 0,
        limits: backend.exec_limits(),
        jit_filter: None,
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
                    .table_arc(*table_id)
                    .ok_or_else(|| ZenonError::NotFound(format!("table {:?} not found", table_id)))?;
                let mut ret_rows = Vec::with_capacity(rows.len());
                let mut affected = 0u64;
                for row_exprs in rows {
                    let mut full_row = schema.default_row();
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
                    let schema = backend.table_arc(*table_id).ok_or_else(|| {
                        ZenonError::NotFound(format!("table {:?} not found", table_id))
                    })?;
                    let mut ret_rows = Vec::with_capacity(src_len);
                    let mut affected = 0u64;
                    for row_i in 0..src_len {
                        let src_row = &ctx.ctes[*src_cte_idx as usize][row_i];
                        if let Some(pred) = filter
                            && !eval_pred_with_ctes(pred, src_row, params, &ctx.ctes)?
                        {
                            continue;
                        }
                        let mut full_row = schema.default_row();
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
                    let schema = backend.table_arc(*table_id).ok_or_else(|| {
                        ZenonError::NotFound(format!("table {:?} not found", table_id))
                    })?;
                    let mut full_row = schema.default_row();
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
                    let schema = backend.table_arc(*table_id).ok_or_else(|| {
                        ZenonError::NotFound(format!("table {:?} not found", table_id))
                    })?;
                    let mut ret_rows = Vec::with_capacity(in_rows.len());
                    let mut affected = 0u64;
                    for in_row in in_rows {
                        let mut full_row = schema.default_row();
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
                access,
                returning,
            } => match from_cte_idx {
                None => {
                    let res = dml::exec_update(
                        backend,
                        dml::UpdateArgs {
                            table_id: *table_id,
                            assignments,
                            filter: filter.as_ref(),
                            access,
                            returning,
                            output_cols: &step.output_cols,
                            ctes: &ctx.ctes,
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
                        let schema = backend.table_arc(*table_id).ok_or_else(|| {
                            ZenonError::NotFound(format!("table {:?} not found", table_id))
                        })?;
                        let mut ret_rows = Vec::new();
                        let mut affected = 0u64;
                        let mut pk_buf = Vec::with_capacity(64);
                        let mut combined = Vec::with_capacity(
                            schema.cols.len() + ctx.ctes[*src_idx as usize][0].len(),
                        );
                        if let DmlAccessPath::PkPoint(pk_exprs) = access {
                            let mut pk_vals = Vec::with_capacity(pk_exprs.len());
                            let mut seen_pks: Option<hashbrown::HashSet<Vec<u8>>> = if src_len > 1 {
                                Some(hashbrown::HashSet::with_capacity(src_len))
                            } else {
                                None
                            };
                            for row_i in 0..src_len {
                                let cte_row = &ctx.ctes[*src_idx as usize][row_i];
                                pk_vals.clear();
                                let mut has_null = false;
                                for (i, e) in pk_exprs.iter().enumerate() {
                                    let v = eval_expr_with_ctes(e, cte_row, params, &ctx.ctes)?;
                                    if v.is_null() {
                                        has_null = true;
                                        break;
                                    }
                                    let ty = schema.cols[schema.layout.pk_cols[i] as usize].col_type;
                                    pk_vals.push(coerce_value(v, ty)?);
                                }
                                if has_null {
                                    continue;
                                }
                                pk_buf.clear();
                                encode_key_into(&pk_vals, &mut pk_buf);
                                if let Some(seen) = seen_pks.as_ref()
                                    && seen.contains(&pk_buf)
                                {
                                    continue;
                                }
                                let Some(old_row) = backend.pk_lookup(*table_id, &pk_vals)? else {
                                    continue;
                                };
                                combined.clear();
                                combined.extend_from_slice(&old_row);
                                combined.extend_from_slice(cte_row);
                                if let Some(pred) = filter
                                    && !eval_pred_with_ctes(pred, &combined, params, &ctx.ctes)?
                                {
                                    continue;
                                }
                                if matches!(
                                    backend.acquire_row_lock(
                                        *table_id,
                                        &pk_buf,
                                        RowLockMode::Exclusive,
                                        RowLockPolicy::Wait,
                                    )?,
                                    RowLockStep::Queued(_)
                                ) {
                                    return Ok(ExecResult {
                                        columns: pipeline.output_cols.clone(),
                                        rows: Vec::new(),
                                        rows_affected: 0,
                                        command_tag: String::new(),
                                        batches_yielded: ctx.batches_yielded,
                                    });
                                }
                                let mut new_row = old_row;
                                for (col_idx, expr) in assignments {
                                    let v =
                                        eval_expr_with_ctes(expr, &combined, params, &ctx.ctes)?;
                                    new_row[*col_idx as usize] =
                                        coerce_value(v, schema.cols[*col_idx as usize].col_type)?;
                                }
                                schema.validate_row(&new_row)?;
                                let updated = backend.update_row(*table_id, &pk_vals, new_row)?;
                                if let Some(seen) = seen_pks.as_mut() {
                                    seen.insert(pk_buf.clone());
                                }
                                affected += 1;
                                if !returning.is_empty() {
                                    combined.clear();
                                    combined.extend_from_slice(&updated);
                                    combined.extend_from_slice(cte_row);
                                    ret_rows.push(eval_projection_with_ctes(
                                        returning, &combined, params, &ctx.ctes,
                                    )?);
                                }
                            }
                        } else {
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
                                    pk_buf.clear();
                                    encode_key_into(&old_pk, &mut pk_buf);
                                    if matches!(
                                        backend.acquire_row_lock(
                                            *table_id,
                                            &pk_buf,
                                            RowLockMode::Exclusive,
                                            RowLockPolicy::Wait,
                                        )?,
                                        RowLockStep::Queued(_)
                                    ) {
                                        return Ok(ExecResult {
                                            columns: pipeline.output_cols.clone(),
                                            rows: Vec::new(),
                                            rows_affected: 0,
                                            command_tag: String::new(),
                                            batches_yielded: ctx.batches_yielded,
                                        });
                                    }
                                    let mut new_row = old_row.clone();
                                    for (col_idx, expr) in assignments {
                                        let v =
                                            eval_expr_with_ctes(expr, &combined, params, &ctx.ctes)?;
                                        new_row[*col_idx as usize] = coerce_value(
                                            v,
                                            schema.cols[*col_idx as usize].col_type,
                                        )?;
                                    }
                                    schema.validate_row(&new_row)?;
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
                        }
                        (ret_rows, affected)
                    }
                }
            },
            WriteCteStepKind::Delete {
                table_id,
                filter,
                access,
                returning,
            } => {
                let res = dml::exec_delete(
                    backend,
                    dml::DeleteArgs {
                        table_id: *table_id,
                        filter: filter.as_ref(),
                        access,
                        returning,
                        output_cols: &step.output_cols,
                        ctes: &ctx.ctes,
                    },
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
                let src_len = ctx.ctes.get(*src_cte_idx as usize).map_or(0, Vec::len);
                let mut out_rows = Vec::with_capacity(src_len);
                for row_i in 0..src_len {
                    let row = &ctx.ctes[*src_cte_idx as usize][row_i];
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
        Value::Decimal64 { val, scale } => zenon_core::format_decimal64(*val, *scale).into_bytes(),
        Value::Decimal128 { raw, scale } => {
            zenon_core::format_decimal128(zenon_core::dec128_to_i128(*raw), *scale).into_bytes()
        }
    }
}
