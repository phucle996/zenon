use zenon_core::{
    ColType, NamespaceId, PreAggregates, Result, TableSchema, TabletId, Value, encode_key_into,
};
use zenon_planner::{CatalogProvider, OutputCol, ZoneOp};
use zenon_storage::{ColdPaxPage, PaxColumn, TableStore};
use zenon_worker::{
    ColumnVector, EvaluatedZonePred, ExecResult, NullMask, RollupDef, VectorBatch,
    simd_filter_between_i64, simd_filter_eq_i64, simd_filter_ge_i64, simd_filter_gt_i64,
    simd_filter_lt_i64,
};

use super::collapse_ws_lower;
use super::read_snapshot::ReadSnapshot;

pub(super) enum PageSelResult {
    Empty,
    AllLive,
    Selected(Vec<u16>),
}

pub(super) fn pax_page_live_sel<F>(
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
        for i in 0..count {
            let r = sel[i] as usize;
            if is_deleted(r) {
                continue;
            }
            if has_null && page.columns[zp.col_idx as usize].is_null(r) {
                continue;
            }
            sel[w] = sel[i];
            w += 1;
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
pub(super) fn pax_col_has_nulls(col: &PaxColumn) -> bool {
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

pub(super) fn pax_page_to_batch_direct(
    page: &ColdPaxPage,
    col_types: &[ColType],
    sel: Option<Vec<u16>>,
) -> Result<VectorBatch> {
    let mut cols = Vec::with_capacity(col_types.len());
    for (ci, &ct) in col_types.iter().enumerate() {
        let pax_col = &page.columns[ci];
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
                let out = if let Some(sel_slice) = sel.as_deref() {
                    let mut v = vec![String::new(); page.row_count];
                    for &r_u16 in sel_slice {
                        let r = r_u16 as usize;
                        let s = &data[offsets[r] as usize..offsets[r + 1] as usize];
                        v[r] = String::from_utf8_lossy(s).into_owned();
                    }
                    v
                } else {
                    let mut v = Vec::with_capacity(page.row_count);
                    for r in 0..page.row_count {
                        let s = &data[offsets[r] as usize..offsets[r + 1] as usize];
                        v.push(String::from_utf8_lossy(s).into_owned());
                    }
                    v
                };
                ColumnVector::Text { data: out, nulls }
            }
            (PaxColumn::Bytes { offsets, data, .. }, ColType::Bytes) => {
                let out = if let Some(sel_slice) = sel.as_deref() {
                    let mut v = vec![Vec::new(); page.row_count];
                    for &r_u16 in sel_slice {
                        let r = r_u16 as usize;
                        v[r] = data[offsets[r] as usize..offsets[r + 1] as usize].to_vec();
                    }
                    v
                } else {
                    let mut v = Vec::with_capacity(page.row_count);
                    for r in 0..page.row_count {
                        v.push(data[offsets[r] as usize..offsets[r + 1] as usize].to_vec());
                    }
                    v
                };
                ColumnVector::Bytes { data: out, nulls }
            }
            (PaxColumn::Bytes { offsets, data, .. }, ColType::Jsonb) => {
                let out = if let Some(sel_slice) = sel.as_deref() {
                    let mut v = vec![Vec::new(); page.row_count];
                    for &r_u16 in sel_slice {
                        let r = r_u16 as usize;
                        v[r] = data[offsets[r] as usize..offsets[r + 1] as usize].to_vec();
                    }
                    v
                } else {
                    let mut v = Vec::with_capacity(page.row_count);
                    for r in 0..page.row_count {
                        v.push(data[offsets[r] as usize..offsets[r + 1] as usize].to_vec());
                    }
                    v
                };
                ColumnVector::Jsonb { data: out, nulls }
            }
            (PaxColumn::Fixed16 { values, .. }, ColType::Uuid) => ColumnVector::Uuid {
                data: values.clone(),
                nulls,
            },
            (PaxColumn::Fixed16 { values, .. }, ColType::Ulid) => ColumnVector::Ulid {
                data: values.clone(),
                nulls,
            },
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

pub(super) fn find_tablet_for_pk(store: &TableStore, pk_bytes: &[u8]) -> Option<TabletId> {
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

pub(super) fn derive_part_key_from_pk(
    schema: &TableSchema,
    pk_values: &[Value],
    pk_bytes: &[u8],
) -> Option<Vec<u8>> {
    if schema.pure_range {
        return Some(Vec::new());
    }
    if schema.layout.partition_cols == schema.layout.pk_cols {
        return Some(pk_bytes.to_vec());
    }
    let mut part_vals = Vec::with_capacity(schema.layout.partition_cols.len());
    for &pcol in &schema.layout.partition_cols {
        let pos = schema.layout.pk_cols.iter().position(|&c| c == pcol)?;
        part_vals.push(pk_values.get(pos)?.clone());
    }
    let mut out = Vec::with_capacity(32);
    encode_key_into(&part_vals, &mut out);
    Some(out)
}

pub(super) fn extract_key_bytes(cols: &[u16], row: &[Value]) -> Vec<u8> {
    let mut vals = Vec::with_capacity(cols.len());
    for &c in cols {
        vals.push(row.get(c as usize).cloned().unwrap_or(Value::Null));
    }
    let mut out = Vec::with_capacity(cols.len() * 9);
    encode_key_into(&vals, &mut out);
    out
}

pub(super) fn try_select_rollup_snapshot(
    snap: &ReadSnapshot,
    ns_id: NamespaceId,
    sql: &str,
) -> Option<ExecResult> {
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

pub(super) fn format_rollup_result(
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
