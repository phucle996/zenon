use std::sync::atomic::Ordering;

use hashbrown::HashMap;

use zenon_core::{
    ColType, NamespaceId, PreAggregates, Result, TableSchema, Value, ZenonError, decode_tuple,
};
use zenon_storage::{ColdPaxPage, PAX_PAGE_ROWS, PaxColumn};
use zenon_worker::{ExecResult, simd_filter_gt_i64};

use super::dml::check_read_gate;
use super::pax_scan::pax_col_has_nulls;
use super::read_snapshot::{ReadSnapshot, TabletSnapshot};
use super::{
    DENSE_GROUP_LIMIT, LocalTryResult, ReadGate, WorkerReadMetrics, lookup_snapshot_table,
};

#[inline]
fn check_l4_read_gate(gate: ReadGate<'_>) -> Result<()> {
    match check_read_gate(gate) {
        None => Ok(()),
        Some(LocalTryResult::Handled(Err(e))) => Err(e),
        Some(LocalTryResult::NeedsWriter) => {
            Err(ZenonError::TxConflict("leader read lease expired".into()))
        }
        Some(LocalTryResult::Handled(Ok(_))) => Ok(()),
    }
}

#[inline]
pub(crate) fn encode_l4_value(val: &Value, out: &mut Vec<u8>) {
    match val {
        Value::Null => out.push(0u8),
        Value::Bool(b) => {
            out.push(1u8);
            out.push(u8::from(*b));
        }
        Value::Int32(n) => {
            out.push(2u8);
            out.extend_from_slice(&n.to_le_bytes());
        }
        Value::Int64(n) => {
            out.push(3u8);
            out.extend_from_slice(&n.to_le_bytes());
        }
        Value::Float64(f) => {
            out.push(4u8);
            out.extend_from_slice(&f.to_bits().to_le_bytes());
        }
        Value::Text(s) => {
            out.push(5u8);
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        Value::Bytes(b) => {
            out.push(6u8);
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
        Value::Timestamp(t) => {
            out.push(7u8);
            out.extend_from_slice(&t.to_le_bytes());
        }
        Value::Uuid(u) => {
            out.push(8u8);
            out.extend_from_slice(u);
        }
        Value::Jsonb(b) => {
            out.push(9u8);
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
    }
}

fn encode_l4_pax_row(schema: &TableSchema, page: &ColdPaxPage, row_idx: usize, out: &mut Vec<u8>) {
    out.push(1u8);
    out.extend_from_slice(&(schema.cols.len() as u16).to_le_bytes());
    for (ci, col) in schema.cols.iter().enumerate() {
        let pax_col = &page.columns[ci];
        if pax_col.is_null(row_idx) {
            out.push(0u8);
            continue;
        }
        match (col.col_type, pax_col) {
            (ColType::Bool, PaxColumn::Bool { values, .. }) => {
                out.push(1u8);
                out.push(u8::from(values[row_idx] != 0));
            }
            (ColType::Int32, PaxColumn::I32 { values, .. }) => {
                out.push(2u8);
                out.extend_from_slice(&values[row_idx].to_le_bytes());
            }
            (ColType::Int64, PaxColumn::I64 { values, .. }) => {
                out.push(3u8);
                out.extend_from_slice(&values[row_idx].to_le_bytes());
            }
            (ColType::Float64, PaxColumn::F64 { values, .. }) => {
                out.push(4u8);
                out.extend_from_slice(&values[row_idx].to_bits().to_le_bytes());
            }
            (ColType::Text, PaxColumn::Bytes { offsets, data, .. }) => {
                let s = &data[offsets[row_idx] as usize..offsets[row_idx + 1] as usize];
                out.push(5u8);
                out.extend_from_slice(&(s.len() as u32).to_le_bytes());
                out.extend_from_slice(s);
            }
            (ColType::Bytes, PaxColumn::Bytes { offsets, data, .. }) => {
                let b = &data[offsets[row_idx] as usize..offsets[row_idx + 1] as usize];
                out.push(6u8);
                out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                out.extend_from_slice(b);
            }
            (ColType::Timestamp, PaxColumn::I64 { values, .. }) => {
                out.push(7u8);
                out.extend_from_slice(&values[row_idx].to_le_bytes());
            }
            (ColType::Uuid, PaxColumn::Bytes { offsets, data, .. }) => {
                let b = &data[offsets[row_idx] as usize..offsets[row_idx + 1] as usize];
                out.push(8u8);
                if b.len() == 16 {
                    out.extend_from_slice(b);
                } else {
                    out.extend_from_slice(&[0u8; 16]);
                }
            }
            (ColType::Jsonb, PaxColumn::Bytes { offsets, data, .. }) => {
                let b = &data[offsets[row_idx] as usize..offsets[row_idx + 1] as usize];
                out.push(9u8);
                out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                out.extend_from_slice(b);
            }
            _ => {
                let v = pax_col.get_value(row_idx, col.col_type);
                encode_l4_value(&v, out);
            }
        }
    }
}

fn encode_l4_raw_tuple(schema: &TableSchema, raw: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let fixed_len = schema.layout.fixed_region_bytes as usize;
    let var_dir_len = (schema.layout.var_count as usize) * 4;
    if raw.len() < fixed_len + var_dir_len {
        return Err(ZenonError::Corruption("truncated tuple payload".into()));
    }
    out.push(1u8);
    out.extend_from_slice(&(schema.cols.len() as u16).to_le_bytes());
    for (idx, col) in schema.cols.iter().enumerate() {
        if (raw[idx >> 3] & (1u8 << (idx & 7))) != 0 {
            out.push(0u8);
            continue;
        }
        if col.fixed_offset != u16::MAX {
            let pos = col.fixed_offset as usize;
            match col.col_type {
                ColType::Bool => {
                    out.push(1u8);
                    out.push(u8::from(raw[pos] != 0));
                }
                ColType::Int32 => {
                    out.push(2u8);
                    out.extend_from_slice(&raw[pos..pos + 4]);
                }
                ColType::Int64 => {
                    out.push(3u8);
                    out.extend_from_slice(&raw[pos..pos + 8]);
                }
                ColType::Float64 => {
                    out.push(4u8);
                    out.extend_from_slice(&raw[pos..pos + 8]);
                }
                ColType::Timestamp => {
                    out.push(7u8);
                    out.extend_from_slice(&raw[pos..pos + 8]);
                }
                ColType::Uuid => {
                    out.push(8u8);
                    out.extend_from_slice(&raw[pos..pos + 16]);
                }
                _ => out.push(0u8),
            }
        } else {
            let dir_pos = fixed_len + (col.var_slot as usize) * 4;
            let rel_off =
                u32::from_le_bytes(raw[dir_pos..dir_pos + 4].try_into().unwrap()) as usize;
            if rel_off + 4 > raw.len() {
                return Err(ZenonError::Corruption("corrupt var column offset".into()));
            }
            let len = u32::from_le_bytes(raw[rel_off..rel_off + 4].try_into().unwrap()) as usize;
            let end = rel_off + 4 + len;
            if end > raw.len() {
                return Err(ZenonError::Corruption("corrupt var column length".into()));
            }
            let tag = match col.col_type {
                ColType::Text => 5u8,
                ColType::Bytes => 6u8,
                ColType::Jsonb => 9u8,
                _ => 6u8,
            };
            out.push(tag);
            out.extend_from_slice(&(len as u32).to_le_bytes());
            out.extend_from_slice(&raw[rel_off + 4..end]);
        }
    }
    Ok(())
}

#[inline]
fn encode_pk_i64_stack(schema: &TableSchema, pk: i64, buf: &mut [u8; 9]) -> usize {
    let pk_col = schema.layout.pk_cols.first().copied().unwrap_or(0) as usize;
    let ty = schema
        .cols
        .get(pk_col)
        .map_or(ColType::Int64, |c| c.col_type);
    if ty == ColType::Int32 {
        buf[0] = 0x02;
        let ordered = (pk as i32 as u32) ^ 0x8000_0000;
        buf[1..5].copy_from_slice(&ordered.to_be_bytes());
        5
    } else {
        buf[0] = 0x03;
        let ordered = (pk as u64) ^ 0x8000_0000_0000_0000;
        buf[1..9].copy_from_slice(&ordered.to_be_bytes());
        9
    }
}

pub(crate) fn l4_point_lookup_i64(
    snap: &ReadSnapshot,
    ns_id: NamespaceId,
    metrics: &WorkerReadMetrics,
    gate: ReadGate<'_>,
    table_name: &str,
    pk: i64,
    out: &mut Vec<u8>,
) -> Result<()> {
    check_l4_read_gate(gate)?;
    let table = lookup_snapshot_table(snap, ns_id, table_name)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{table_name}' not found")))?;
    let schema = &table.schema;

    let mut key_stack = [0u8; 9];
    let key_len = encode_pk_i64_stack(schema, pk, &mut key_stack);
    let pk_bytes = &key_stack[..key_len];

    out.clear();
    metrics.queries_executed.fetch_add(1, Ordering::Relaxed);

    if schema.pure_range || schema.layout.partition_cols == schema.layout.pk_cols {
        let tid = table.route_tablet(pk_bytes, pk_bytes);
        if let Some(tablet) = table.tablets.get(&tid) {
            return encode_tablet_pk_lookup(schema, tablet, pk_bytes, out);
        }
        out.extend_from_slice(&[0u8, 0u8, 0u8]);
        return Ok(());
    }

    for bucket in &table.buckets {
        let tid = bucket.route_pk(pk_bytes);
        if let Some(tablet) = table.tablets.get(&tid) {
            encode_tablet_pk_lookup(schema, tablet, pk_bytes, out)?;
            if out.first().copied() == Some(1) {
                return Ok(());
            }
            out.clear();
        }
    }
    out.extend_from_slice(&[0u8, 0u8, 0u8]);
    Ok(())
}

fn encode_tablet_pk_lookup(
    schema: &TableSchema,
    tablet: &TabletSnapshot,
    pk_bytes: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if let Some(entry) = tablet.hot_overlay.get(pk_bytes) {
        return match entry {
            Some(raw) => encode_l4_raw_tuple(schema, raw, out),
            None => {
                out.extend_from_slice(&[0u8, 0u8, 0u8]);
                Ok(())
            }
        };
    }
    if let Some(cold) = tablet.cold.as_ref()
        && let Some((page_idx, row_in_page, global_idx)) = cold.find_row_by_key(pk_bytes)
        && !tablet.is_cold_deleted(global_idx)
    {
        encode_l4_pax_row(schema, &cold.pages[page_idx], row_in_page, out);
        return Ok(());
    }
    out.extend_from_slice(&[0u8, 0u8, 0u8]);
    Ok(())
}

pub(crate) fn l4_agg_full(
    snap: &ReadSnapshot,
    ns_id: NamespaceId,
    metrics: &WorkerReadMetrics,
    gate: ReadGate<'_>,
    table_name: &str,
    col_idx: u16,
    out: &mut Vec<u8>,
) -> Result<()> {
    check_l4_read_gate(gate)?;
    let table = lookup_snapshot_table(snap, ns_id, table_name)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{table_name}' not found")))?;
    let ci = col_idx as usize;
    if ci >= table.schema.cols.len() {
        return Err(ZenonError::InvalidArg(format!(
            "column index {col_idx} out of range for table '{table_name}'"
        )));
    }
    metrics.queries_executed.fetch_add(1, Ordering::Relaxed);

    let pa = if let Some(pre) = table.pre_aggregates.as_ref() {
        metrics.pre_agg_hits.fetch_add(1, Ordering::Relaxed);
        pre[ci]
    } else {
        let mut acc = PreAggregates::default();
        for tablet in table.tablets.values() {
            if tablet.is_pure_clean_cold()
                && let Some(cold) = tablet.cold.as_ref()
            {
                acc.merge(&cold.tablet_pre_aggregates[ci]);
                continue;
            }
            if let Some(cold) = tablet.cold.as_ref() {
                for (page_idx, page) in cold.pages.iter().enumerate() {
                    let dead = tablet.page_dead_count(page_idx, page.row_count);
                    if dead >= page.row_count {
                        continue;
                    }
                    let base = page_idx * PAX_PAGE_ROWS;
                    let pax_col = &page.columns[ci];
                    for r in 0..page.row_count {
                        if dead > 0 && tablet.is_cold_deleted(base + r) {
                            continue;
                        }
                        if pax_col.is_null(r) {
                            acc.add_null();
                            continue;
                        }
                        match pax_col {
                            PaxColumn::I64 { values, .. } => acc.add_i64(values[r]),
                            PaxColumn::I32 { values, .. } => acc.add_i64(values[r] as i64),
                            PaxColumn::F64 { values, .. } => acc.add_f64(values[r]),
                            _ => acc.row_count += 1,
                        }
                    }
                }
            }
            if tablet.hot_overlay.has_live() {
                let mut err_slot: Option<ZenonError> = None;
                tablet.hot_overlay.for_each_live(|_pk, payload| {
                    if err_slot.is_some() {
                        return;
                    }
                    match decode_tuple(&table.schema, payload) {
                        Ok(row) => match row[ci] {
                            Value::Null => acc.add_null(),
                            Value::Int64(v) | Value::Timestamp(v) => acc.add_i64(v),
                            Value::Int32(v) => acc.add_i64(v as i64),
                            Value::Float64(v) => acc.add_f64(v),
                            _ => acc.row_count += 1,
                        },
                        Err(e) => err_slot = Some(e),
                    }
                });
                if let Some(e) = err_slot {
                    return Err(e);
                }
            }
        }
        acc
    };

    out.clear();
    out.extend_from_slice(&pa.row_count.to_le_bytes());
    out.extend_from_slice(&pa.sum_i128.to_le_bytes());
    let min_v = if pa.has_i64 { pa.min_i64 } else { 0 };
    let max_v = if pa.has_i64 { pa.max_i64 } else { 0 };
    out.extend_from_slice(&min_v.to_le_bytes());
    out.extend_from_slice(&max_v.to_le_bytes());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn l4_agg_filtered_gt_i64(
    snap: &ReadSnapshot,
    ns_id: NamespaceId,
    metrics: &WorkerReadMetrics,
    gate: ReadGate<'_>,
    table_name: &str,
    group_col: u16,
    filter_col: u16,
    threshold: i64,
    out: &mut Vec<u8>,
) -> Result<()> {
    check_l4_read_gate(gate)?;
    let table = lookup_snapshot_table(snap, ns_id, table_name)
        .ok_or_else(|| ZenonError::NotFound(format!("table '{table_name}' not found")))?;
    let g_idx = group_col as usize;
    let f_idx = filter_col as usize;
    if g_idx >= table.schema.cols.len() || f_idx >= table.schema.cols.len() {
        return Err(ZenonError::InvalidArg(format!(
            "column index out of range (group={group_col}, filter={filter_col})"
        )));
    }
    metrics.queries_executed.fetch_add(1, Ordering::Relaxed);

    let mut dense_used = [false; DENSE_GROUP_LIMIT];
    let mut dense_counts = [0u64; DENSE_GROUP_LIMIT];
    let mut dense_sums = [0i128; DENSE_GROUP_LIMIT];
    let mut overflow: HashMap<i64, (u64, i128)> = HashMap::new();
    let mut sel_buf = [0u16; PAX_PAGE_ROWS];
    let mut pruned_pages = 0u64;
    let mut batches_yielded = 0u64;

    for tablet in table.tablets.values() {
        if let Some(cold) = tablet.cold.as_ref() {
            for (page_idx, page) in cold.pages.iter().enumerate() {
                if page.row_count == 0 {
                    continue;
                }
                if !page.zone_maps[f_idx].may_match_gt_i64(threshold) {
                    pruned_pages += 1;
                    continue;
                }
                let dead_in_page = tablet.page_dead_count(page_idx, page.row_count);
                if dead_in_page >= page.row_count {
                    continue;
                }
                let base = page_idx * PAX_PAGE_ROWS;
                batches_yielded += 1;

                let matched_len = match &page.columns[f_idx] {
                    PaxColumn::I64 { values, nulls } => {
                        let mut n = simd_filter_gt_i64(values, threshold, &mut sel_buf);
                        let col_has_null = nulls.iter().any(|&w| w != 0);
                        if col_has_null || dead_in_page > 0 {
                            let mut w = 0usize;
                            for i in 0..n {
                                let r = sel_buf[i] as usize;
                                if dead_in_page > 0 && tablet.is_cold_deleted(base + r) {
                                    continue;
                                }
                                if col_has_null && page.columns[f_idx].is_null(r) {
                                    continue;
                                }
                                sel_buf[w] = sel_buf[i];
                                w += 1;
                            }
                            n = w;
                        }
                        n
                    }
                    PaxColumn::I32 { values, nulls } => {
                        let col_has_null = nulls.iter().any(|&w| w != 0);
                        let mut w = 0usize;
                        for (r, &v) in values.iter().enumerate().take(page.row_count) {
                            if (v as i64) <= threshold {
                                continue;
                            }
                            if dead_in_page > 0 && tablet.is_cold_deleted(base + r) {
                                continue;
                            }
                            if col_has_null && page.columns[f_idx].is_null(r) {
                                continue;
                            }
                            sel_buf[w] = r as u16;
                            w += 1;
                        }
                        w
                    }
                    _ => {
                        return Err(ZenonError::InvalidArg(
                            "filter column is not integer".into(),
                        ));
                    }
                };

                if matched_len == 0 {
                    continue;
                }

                let g_col = &page.columns[g_idx];
                let f_col = &page.columns[f_idx];
                let g_has_null = pax_col_has_nulls(g_col);

                for &r_u16 in &sel_buf[..matched_len] {
                    let r = r_u16 as usize;
                    if g_has_null && g_col.is_null(r) {
                        continue;
                    }
                    let g_key = match g_col {
                        PaxColumn::I32 { values, .. } => values[r] as i64,
                        PaxColumn::I64 { values, .. } => values[r],
                        _ => {
                            return Err(ZenonError::InvalidArg(
                                "group column is not integer".into(),
                            ));
                        }
                    };
                    let val = match f_col {
                        PaxColumn::I64 { values, .. } => values[r] as i128,
                        PaxColumn::I32 { values, .. } => values[r] as i128,
                        _ => 0,
                    };
                    if (0..DENSE_GROUP_LIMIT as i64).contains(&g_key) {
                        let idx = g_key as usize;
                        dense_used[idx] = true;
                        dense_counts[idx] += 1;
                        dense_sums[idx] += val;
                    } else {
                        let entry = overflow.entry(g_key).or_insert((0, 0));
                        entry.0 += 1;
                        entry.1 += val;
                    }
                }
            }
        }

        if tablet.hot_overlay.has_live() {
            let mut err_slot: Option<ZenonError> = None;
            tablet.hot_overlay.for_each_live(|_pk, payload| {
                if err_slot.is_some() {
                    return;
                }
                let row = match decode_tuple(&table.schema, payload) {
                    Ok(r) => r,
                    Err(e) => {
                        err_slot = Some(e);
                        return;
                    }
                };
                let Some(fv) = row[f_idx].as_i64() else {
                    return;
                };
                if fv <= threshold {
                    return;
                }
                let Some(gk) = row[g_idx].as_i64() else {
                    return;
                };
                if (0..DENSE_GROUP_LIMIT as i64).contains(&gk) {
                    let idx = gk as usize;
                    dense_used[idx] = true;
                    dense_counts[idx] += 1;
                    dense_sums[idx] += fv as i128;
                } else {
                    let entry = overflow.entry(gk).or_insert((0, 0));
                    entry.0 += 1;
                    entry.1 += fv as i128;
                }
            });
            if let Some(e) = err_slot {
                return Err(e);
            }
        }
    }

    if pruned_pages > 0 {
        metrics
            .pages_pruned
            .fetch_add(pruned_pages, Ordering::Relaxed);
    }
    if batches_yielded > 0 {
        metrics
            .batches_yielded
            .fetch_add(batches_yielded, Ordering::Relaxed);
    }

    let mut group_count = overflow.len() as u32;
    for &u in &dense_used {
        if u {
            group_count += 1;
        }
    }

    out.clear();
    out.extend_from_slice(&group_count.to_le_bytes());
    for idx in 0..DENSE_GROUP_LIMIT {
        if !dense_used[idx] {
            continue;
        }
        out.extend_from_slice(&(idx as i64).to_le_bytes());
        out.extend_from_slice(&dense_counts[idx].to_le_bytes());
        out.extend_from_slice(&dense_sums[idx].to_le_bytes());
    }
    for (g_key, (cnt, sum)) in overflow {
        out.extend_from_slice(&g_key.to_le_bytes());
        out.extend_from_slice(&cnt.to_le_bytes());
        out.extend_from_slice(&sum.to_le_bytes());
    }
    Ok(())
}

pub(crate) fn encode_l4_exec_result(exec: &ExecResult, out: &mut Vec<u8>) {
    out.clear();
    let row_count = exec.rows.len() as u32;
    let col_count = exec.columns.len() as u16;
    out.extend_from_slice(&row_count.to_le_bytes());
    out.extend_from_slice(&col_count.to_le_bytes());
    out.extend_from_slice(&exec.rows_affected.to_le_bytes());
    for row in &exec.rows {
        for val in row {
            encode_l4_value(val, out);
        }
    }
}
