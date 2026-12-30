use zenon_core::{ColType, NamespaceId, Result, TableSchema, TabletId, Value};
use zenon_planner::{CatalogProvider, OutputCol, ZoneOp};
use zenon_storage::{ColdPaxPage, PaxColumn, PreAggregates, TableStore};
use zenon_worker::{
    ColumnVector, EvaluatedZonePred, ExecResult, NullMask, RollupDef, VectorBatch,
    simd_filter_between_i64, simd_filter_eq_i64, simd_filter_ge_i64, simd_filter_gt_i64,
    simd_filter_lt_i64,
};

use crate::session::collapse_ws_lower;
use crate::state::snapshot::ReadSnapshot;

pub(crate) enum PageSelResult {
    Empty,
    AllLive,
    Selected(Vec<u16>),
}

pub(crate) fn pax_page_live_sel<F>(
    page: &ColdPaxPage,
    dead_in_page: usize,
    is_deleted: F,
    zone_preds: &[EvaluatedZonePred],
) -> PageSelResult
where
    F: Fn(usize) -> bool,
{
    if dead_in_page == 0 {
        return PageSelResult::AllLive;
    }

    for zp in zone_preds {
        let Some(target) = zp.val.as_i64() else {
            continue;
        };
        let Some(PaxColumn::I64 { values, nulls }) = page.columns.get(zp.col_idx as usize) else {
            continue;
        };
        let mut sel = vec![0u16; page.row_count];
        let count = match zp.op {
            ZoneOp::Eq => simd_filter_eq_i64(values, target, &mut sel),
            ZoneOp::Gt => simd_filter_gt_i64(values, target, &mut sel),
            ZoneOp::Ge => simd_filter_ge_i64(values, target, &mut sel),
            ZoneOp::Lt => simd_filter_lt_i64(values, target, &mut sel),
            ZoneOp::Le => simd_filter_between_i64(values, i64::MIN, target, &mut sel),
            ZoneOp::Between => {
                let hi = zp.hi_val.as_ref().and_then(Value::as_i64).unwrap_or(target);
                simd_filter_between_i64(values, target, hi, &mut sel)
            }
        };
        let has_null = nulls.iter().any(|&w| w != 0);
        let mut w = 0usize;
        if has_null {
            for i in 0..count {
                let r = sel[i] as usize;
                let keep = !is_deleted(r) && (nulls[r >> 6] & (1u64 << (r & 63))) == 0;
                sel[w] = sel[i];
                w += keep as usize;
            }
        } else {
            for i in 0..count {
                let r = sel[i] as usize;
                let keep = !is_deleted(r);
                sel[w] = sel[i];
                w += keep as usize;
            }
        }
        sel.truncate(w);
        if sel.is_empty() {
            return PageSelResult::Empty;
        }
        return PageSelResult::Selected(sel);
    }

    let mut sel = Vec::with_capacity(page.row_count.saturating_sub(dead_in_page));
    for r in 0..page.row_count {
        if !is_deleted(r) {
            sel.push(r as u16);
        }
    }
    if sel.is_empty() {
        PageSelResult::Empty
    } else {
        PageSelResult::Selected(sel)
    }
}

#[inline]
pub(crate) fn pax_col_has_nulls(col: &PaxColumn) -> bool {
    let nulls = match col {
        PaxColumn::Bool { nulls, .. }
        | PaxColumn::I32 { nulls, .. }
        | PaxColumn::I64 { nulls, .. }
        | PaxColumn::F64 { nulls, .. }
        | PaxColumn::Fixed16 { nulls, .. }
        | PaxColumn::Bytes { nulls, .. } => nulls,
    };
    nulls.iter().any(|&w| w != 0)
}

pub(crate) fn pax_page_to_batch_direct(
    page: &ColdPaxPage,
    schema: &TableSchema,
    col_types: &[ColType],
    sel: Option<Vec<u16>>,
) -> Result<VectorBatch> {
    pax_page_to_batch_projected(page, schema, col_types, sel, None)
}

pub(crate) fn pax_page_to_batch_projected(
    page: &ColdPaxPage,
    schema: &TableSchema,
    col_types: &[ColType],
    sel: Option<Vec<u16>>,
    needed_mask: Option<&[bool]>,
) -> Result<VectorBatch> {
    let mut cols = Vec::with_capacity(col_types.len());
    for (ci, &ct) in col_types.iter().enumerate() {
        if needed_mask.is_some_and(|m| !m.get(ci).copied().unwrap_or(false)) {
            cols.push(ColumnVector::with_capacity(ct, 0));
            continue;
        }
        let Some(pax_col) = page.columns.get(ci) else {
            let mut cv = ColumnVector::with_capacity(ct, page.row_count);
            let fill = schema
                .cols
                .get(ci)
                .and_then(|c| c.default_val.as_ref())
                .unwrap_or(&Value::Null);
            for _ in 0..page.row_count {
                cv.push_value(fill)?;
            }
            cols.push(cv);
            continue;
        };
        let nulls = if pax_col_has_nulls(pax_col) {
            let mut m = NullMask::with_capacity(page.row_count);
            for r in 0..page.row_count {
                m.push(pax_col.is_null(r));
            }
            m
        } else {
            NullMask::default()
        };
        let col_vec = match (pax_col, ct) {
            (PaxColumn::Bool { values, .. }, ColType::Bool) => ColumnVector::Bool {
                data: values.clone(),
                nulls,
            },
            (PaxColumn::I32 { values, .. }, ColType::Int32) => ColumnVector::Int32 {
                data: values.clone(),
                nulls,
            },
            (PaxColumn::I64 { values, .. }, ColType::Int64) => ColumnVector::Int64 {
                data: values.clone(),
                nulls,
            },
            (PaxColumn::I64 { values, .. }, ColType::Timestamp) => ColumnVector::Timestamp {
                data: values.clone(),
                nulls,
            },
            (PaxColumn::F64 { values, .. }, ColType::Float64) => ColumnVector::Float64 {
                data: values.clone(),
                nulls,
            },
            (PaxColumn::Bytes { offsets, data, .. }, ColType::Text) => {
                let (out_offsets, out_data) =
                    copy_pax_var_column(offsets, data, page.row_count, sel.as_deref());
                ColumnVector::Text {
                    offsets: out_offsets,
                    data: out_data,
                    nulls,
                }
            }
            (PaxColumn::Bytes { offsets, data, .. }, ColType::Bytes) => {
                let (out_offsets, out_data) =
                    copy_pax_var_column(offsets, data, page.row_count, sel.as_deref());
                ColumnVector::Bytes {
                    offsets: out_offsets,
                    data: out_data,
                    nulls,
                }
            }
            (PaxColumn::Bytes { offsets, data, .. }, ColType::Jsonb) => {
                let (out_offsets, out_data) =
                    copy_pax_var_column(offsets, data, page.row_count, sel.as_deref());
                ColumnVector::Jsonb {
                    offsets: out_offsets,
                    data: out_data,
                    nulls,
                }
            }
            (PaxColumn::Fixed16 { values, .. }, ColType::Uuid) => ColumnVector::Uuid {
                data: values.clone(),
                nulls,
            },
            (PaxColumn::Fixed16 { values, .. }, ColType::Ulid) => ColumnVector::Ulid {
                data: values.clone(),
                nulls,
            },
            (PaxColumn::I64 { values, .. }, ColType::Decimal64(scale)) => ColumnVector::Decimal64 {
                data: values.clone(),
                scale,
                nulls,
            },
            (PaxColumn::Fixed16 { values, .. }, ColType::Decimal128(scale)) => {
                ColumnVector::Decimal128 {
                    data: values.clone(),
                    scale,
                    nulls,
                }
            }
            _ => {
                let mut cv = ColumnVector::with_capacity(ct, page.row_count);
                for r in 0..page.row_count {
                    cv.push_value(&pax_col.get_value(r, ct))?;
                }
                cv
            }
        };
        cols.push(col_vec);
    }

    let (has_sel, sel_vec) = match sel {
        Some(v) => (true, v),
        None => (false, Vec::new()),
    };

    Ok(VectorBatch {
        cols,
        row_count: page.row_count,
        sel: sel_vec,
        has_sel,
    })
}

pub(crate) fn decode_hot_slice_projected(
    schema: &TableSchema,
    col_types: &[ColType],
    entries: &[&[u8]],
    needed_mask: Option<&[bool]>,
) -> Result<VectorBatch> {
    let row_count = entries.len();
    let fixed_len = schema.layout.fixed_region_bytes as usize;
    let var_dir_len = (schema.layout.var_count as usize) * 4;
    let mut cols: Vec<ColumnVector> = col_types
        .iter()
        .enumerate()
        .map(|(ci, &ct)| {
            let cap = if needed_mask.is_some_and(|m| !m.get(ci).copied().unwrap_or(false)) {
                0
            } else {
                row_count
            };
            ColumnVector::with_capacity(ct, cap)
        })
        .collect();

    let min_raw_len = fixed_len + var_dir_len;
    for &raw in entries {
        if raw.len() < min_raw_len {
            return Err(zenon_core::ZenonError::Corruption(
                "truncated tuple payload".into(),
            ));
        }
    }

    for (idx, col) in schema.cols.iter().enumerate() {
        if needed_mask.is_some_and(|m| !m.get(idx).copied().unwrap_or(false)) {
            continue;
        }
        let null_byte = idx >> 3;
        let null_bit = 1u8 << (idx & 7);
        let cv = &mut cols[idx];
        if col.fixed_offset != u16::MAX {
            let pos = col.fixed_offset as usize;
            match (cv, col.col_type) {
                (ColumnVector::Bool { data, nulls }, ColType::Bool) => {
                    for &raw in entries {
                        let is_null = (raw[null_byte] & null_bit) != 0;
                        let val = if is_null {
                            0
                        } else {
                            *raw.get(pos).ok_or_else(|| {
                                zenon_core::ZenonError::Corruption("truncated bool column".into())
                            })?
                        };
                        data.push(val);
                        nulls.push(is_null);
                    }
                }
                (ColumnVector::Int32 { data, nulls }, ColType::Int32) => {
                    for &raw in entries {
                        let is_null = (raw[null_byte] & null_bit) != 0;
                        let val = if is_null {
                            0
                        } else {
                            let bytes = raw.get(pos..pos + 4).ok_or_else(|| {
                                zenon_core::ZenonError::Corruption("truncated i32 column".into())
                            })?;
                            i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
                        };
                        data.push(val);
                        nulls.push(is_null);
                    }
                }
                (ColumnVector::Int64 { data, nulls }, ColType::Int64)
                | (ColumnVector::Timestamp { data, nulls }, ColType::Timestamp)
                | (ColumnVector::Decimal64 { data, nulls, .. }, ColType::Decimal64(_)) => {
                    for &raw in entries {
                        let is_null = (raw[null_byte] & null_bit) != 0;
                        let val = if is_null {
                            0
                        } else {
                            let bytes = raw.get(pos..pos + 8).ok_or_else(|| {
                                zenon_core::ZenonError::Corruption("truncated i64 column".into())
                            })?;
                            i64::from_le_bytes([
                                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
                                bytes[6], bytes[7],
                            ])
                        };
                        data.push(val);
                        nulls.push(is_null);
                    }
                }
                (ColumnVector::Float64 { data, nulls }, ColType::Float64) => {
                    for &raw in entries {
                        let is_null = (raw[null_byte] & null_bit) != 0;
                        let val = if is_null {
                            0.0
                        } else {
                            let bytes = raw.get(pos..pos + 8).ok_or_else(|| {
                                zenon_core::ZenonError::Corruption("truncated f64 column".into())
                            })?;
                            f64::from_le_bytes([
                                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
                                bytes[6], bytes[7],
                            ])
                        };
                        data.push(val);
                        nulls.push(is_null);
                    }
                }
                (ColumnVector::Uuid { data, nulls }, ColType::Uuid)
                | (ColumnVector::Ulid { data, nulls }, ColType::Ulid)
                | (ColumnVector::Decimal128 { data, nulls, .. }, ColType::Decimal128(_)) => {
                    for &raw in entries {
                        let is_null = (raw[null_byte] & null_bit) != 0;
                        let val = if is_null {
                            [0u8; 16]
                        } else {
                            let bytes = raw.get(pos..pos + 16).ok_or_else(|| {
                                zenon_core::ZenonError::Corruption(
                                    "truncated fixed16 column".into(),
                                )
                            })?;
                            let mut out = [0u8; 16];
                            out.copy_from_slice(bytes);
                            out
                        };
                        data.push(val);
                        nulls.push(is_null);
                    }
                }
                (cv, _) => {
                    for _ in entries {
                        cv.push_null();
                    }
                }
            }
        } else {
            let dir_pos = fixed_len + (col.var_slot as usize) * 4;
            match (cv, col.col_type) {
                (
                    ColumnVector::Text {
                        offsets,
                        data,
                        nulls,
                    },
                    ColType::Text,
                ) => {
                    if offsets.is_empty() {
                        offsets.push(0);
                    }
                    for &raw in entries {
                        if (raw[null_byte] & null_bit) != 0 {
                            offsets.push(data.len() as u32);
                            nulls.push(true);
                            continue;
                        }
                        let slice = decode_var_slice(raw, dir_pos)?;
                        let _ = std::str::from_utf8(slice).map_err(|_| {
                            zenon_core::ZenonError::Corruption("invalid utf8".into())
                        })?;
                        data.extend_from_slice(slice);
                        offsets.push(data.len() as u32);
                        nulls.push(false);
                    }
                }
                (
                    ColumnVector::Bytes {
                        offsets,
                        data,
                        nulls,
                    },
                    ColType::Bytes,
                )
                | (
                    ColumnVector::Jsonb {
                        offsets,
                        data,
                        nulls,
                    },
                    ColType::Jsonb,
                ) => {
                    if offsets.is_empty() {
                        offsets.push(0);
                    }
                    for &raw in entries {
                        if (raw[null_byte] & null_bit) != 0 {
                            offsets.push(data.len() as u32);
                            nulls.push(true);
                            continue;
                        }
                        let slice = decode_var_slice(raw, dir_pos)?;
                        data.extend_from_slice(slice);
                        offsets.push(data.len() as u32);
                        nulls.push(false);
                    }
                }
                (cv, _) => {
                    for _ in entries {
                        cv.push_null();
                    }
                }
            }
        }
    }

    Ok(VectorBatch {
        cols,
        row_count,
        sel: Vec::new(),
        has_sel: false,
    })
}

#[inline]
fn copy_pax_var_column(
    offsets: &[u32],
    data: &[u8],
    row_count: usize,
    sel: Option<&[u16]>,
) -> (Vec<u32>, Vec<u8>) {
    if let Some(sel_slice) = sel
        && sel_slice.len() * 2 < row_count
        && sel_slice.windows(2).all(|w| w[0] < w[1])
    {
        let mut total_bytes = 0usize;
        for &r_u16 in sel_slice {
            let r = r_u16 as usize;
            total_bytes += (offsets[r + 1] - offsets[r]) as usize;
        }
        let mut out_offsets = Vec::with_capacity(row_count + 1);
        out_offsets.push(0);
        let mut out_data = Vec::with_capacity(total_bytes);
        let mut sel_pos = 0usize;
        for r in 0..row_count {
            if sel_pos < sel_slice.len() && sel_slice[sel_pos] as usize == r {
                out_data.extend_from_slice(&data[offsets[r] as usize..offsets[r + 1] as usize]);
                sel_pos += 1;
            }
            out_offsets.push(out_data.len() as u32);
        }
        return (out_offsets, out_data);
    }
    (offsets.to_vec(), data.to_vec())
}

#[inline(always)]
fn decode_var_slice(raw: &[u8], dir_pos: usize) -> Result<&[u8]> {
    let off_bytes = raw
        .get(dir_pos..dir_pos + 4)
        .ok_or_else(|| zenon_core::ZenonError::Corruption("corrupt var directory offset".into()))?;
    let rel_off = u32::from_le_bytes([off_bytes[0], off_bytes[1], off_bytes[2], off_bytes[3]])
        as usize;
    let len_end = rel_off
        .checked_add(4)
        .ok_or_else(|| zenon_core::ZenonError::Corruption("corrupt var column offset".into()))?;
    let len_bytes = raw
        .get(rel_off..len_end)
        .ok_or_else(|| zenon_core::ZenonError::Corruption("corrupt var column offset".into()))?;
    let len =
        u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    let end = len_end
        .checked_add(len)
        .ok_or_else(|| zenon_core::ZenonError::Corruption("corrupt var column length".into()))?;
    raw.get(len_end..end)
        .ok_or_else(|| zenon_core::ZenonError::Corruption("corrupt var column length".into()))
}

pub(crate) fn find_tablet_for_pk(store: &TableStore, pk_bytes: &[u8]) -> Option<TabletId> {
    if store.schema.pure_range || store.schema.layout.partition_cols == store.schema.layout.pk_cols
    {
        return Some(store.route_tablet(pk_bytes, pk_bytes));
    }
    for bucket in &store.buckets {
        let tid = bucket.route_pk(pk_bytes);
        if let Some(t) = store.tablet(tid)
            && (t.hot.get_raw(pk_bytes).is_some()
                || t.delta.overlay.get_raw(pk_bytes).is_some()
                || t.cold
                    .as_ref()
                    .is_some_and(|c| c.find_row_by_key(pk_bytes).is_some()))
        {
            return Some(tid);
        }
    }
    None
}

pub(crate) fn extract_key_bytes(cols: &[u16], row: &[Value]) -> Vec<u8> {
    let mut out = Vec::with_capacity(cols.len() * 9);
    zenon_core::encode_row_cols_key_into(cols, row, &mut out);
    out
}

pub(crate) fn try_select_rollup_snapshot(
    snap: &ReadSnapshot,
    ns_id: NamespaceId,
    sql: &str,
) -> Option<ExecResult> {
    if snap.rollups.is_empty() {
        return None;
    }
    let lower = collapse_ws_lower(sql);
    let rest = lower.strip_prefix("select * from ")?;
    if rest.contains(' ') {
        return None;
    }
    if snap.table_by_name_in_ns(ns_id, rest).is_some() {
        return None;
    }
    let rollup = snap.rollups.get(&(ns_id, rest.to_owned()))?;
    let table_schema = snap.table_by_id(rollup.def.table_id)?;
    Some(format_rollup_result(
        table_schema,
        &rollup.def,
        rollup.groups.clone(),
    ))
}

pub(crate) fn format_rollup_result(
    table_schema: &TableSchema,
    def: &RollupDef,
    groups: Vec<(Vec<Value>, PreAggregates)>,
) -> ExecResult {
    let mut columns = Vec::with_capacity(def.group_cols.len() + 4);
    for &ci in &def.group_cols {
        let c = &table_schema.cols[ci as usize];
        columns.push(OutputCol {
            name: c.name.clone(),
            col_type: c.col_type,
        });
    }
    columns.push(OutputCol {
        name: "row_count".into(),
        col_type: ColType::Int64,
    });
    columns.push(OutputCol {
        name: "sum_i64".into(),
        col_type: ColType::Int64,
    });
    columns.push(OutputCol {
        name: "min_i64".into(),
        col_type: ColType::Int64,
    });
    columns.push(OutputCol {
        name: "max_i64".into(),
        col_type: ColType::Int64,
    });

    let mut rows = Vec::with_capacity(groups.len());
    for (gvals, agg) in groups {
        let mut r = gvals;
        r.push(Value::Int64(agg.row_count as i64));
        r.push(Value::Int64(agg.sum_i128 as i64));
        r.push(if agg.has_i64 {
            Value::Int64(agg.min_i64)
        } else {
            Value::Null
        });
        r.push(if agg.has_i64 {
            Value::Int64(agg.max_i64)
        } else {
            Value::Null
        });
        rows.push(r);
    }
    let count = rows.len() as u64;
    ExecResult {
        columns,
        rows,
        rows_affected: count,
        command_tag: format!("SELECT {count}"),
        batches_yielded: 0,
    }
}
