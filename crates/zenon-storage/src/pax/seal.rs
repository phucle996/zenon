use std::sync::Arc;

use zenon_core::{
    PageId, Result, TableSchema, TabletId, TxId, Value, ZenonError, decode_tuple, wyhash_bytes,
};

use crate::btree::RowVersionMeta;
use super::stats::{BloomFilter64, PreAggregates, ZoneMap};

use super::{ColdDeltaOverlay, ColdPaxPage, ColdPaxTablet, HotSealRow, PAX_PAGE_ROWS, PaxColumn};

impl ColdPaxTablet {
    pub fn seal_from_hot(
        tablet_id: TabletId,
        schema: &TableSchema,
        rows: &[HotSealRow<'_>],
        min_active_tx: TxId,
        min_key: Vec<u8>,
        max_key: Vec<u8>,
    ) -> Result<Arc<Self>> {
        let mut live_indices: Vec<usize> = Vec::with_capacity(rows.len());
        for (i, r) in rows.iter().enumerate() {
            if r.meta.has_intent() {
                return Err(ZenonError::TxConflict(format!(
                    "cannot seal tablet {} with unresolved intent tx {}",
                    tablet_id.0, r.meta.intent_tx.0
                )));
            }
            if r.meta.is_live() {
                live_indices.push(i);
            }
        }
        live_indices.sort_by(|&a, &b| rows[a].key.cmp(rows[b].key));

        let col_count = schema.cols.len();
        let mut is_pk_col = vec![false; col_count];
        for &pk_c in &schema.layout.pk_cols {
            if (pk_c as usize) < col_count {
                is_pk_col[pk_c as usize] = true;
            }
        }

        let mut pages = Vec::with_capacity(live_indices.len().div_ceil(PAX_PAGE_ROWS));
        let mut tablet_zone_maps = vec![ZoneMap::default(); col_count];
        let mut tablet_pre_aggregates = vec![PreAggregates::default(); col_count];
        let mut tablet_all_visible = true;

        for (page_idx, chunk) in live_indices.chunks(PAX_PAGE_ROWS).enumerate() {
            let row_count = chunk.len();
            let mut columns: Vec<PaxColumn> = schema
                .cols
                .iter()
                .map(|c| PaxColumn::with_capacity(c.col_type, row_count))
                .collect();
            let mut zone_maps = vec![ZoneMap::default(); col_count];
            let mut bloom_filters = vec![BloomFilter64::default(); col_count];
            let mut pre_aggregates = vec![PreAggregates::default(); col_count];
            let mut pk_offsets = Vec::with_capacity(row_count + 1);
            pk_offsets.push(0u32);
            let mut pk_data = Vec::with_capacity(row_count * 12);
            let mut pk_bloom = BloomFilter64::default();
            let mut tx_ids = Vec::with_capacity(row_count);
            let mut page_all_visible = true;

            for (local_row, &src_idx) in chunk.iter().enumerate() {
                let row = &rows[src_idx];
                if row.meta.tx_id >= min_active_tx {
                    page_all_visible = false;
                }
                tx_ids.push(row.meta.tx_id);
                pk_data.extend_from_slice(row.key);
                pk_offsets.push(pk_data.len() as u32);
                pk_bloom.insert_u64(wyhash_bytes(row.key));

                let decoded = decode_tuple(schema, row.payload)?;
                for (c_idx, val) in decoded.iter().enumerate() {
                    columns[c_idx].push_value(local_row, val)?;
                    record_column_stats(
                        val,
                        is_pk_col[c_idx],
                        &mut zone_maps[c_idx],
                        &mut bloom_filters[c_idx],
                        &mut pre_aggregates[c_idx],
                    );
                }
            }

            if !page_all_visible {
                tablet_all_visible = false;
            } else {
                tx_ids.clear();
                tx_ids.shrink_to_fit();
            }

            for c in 0..col_count {
                merge_zone_map(&mut tablet_zone_maps[c], &zone_maps[c]);
                tablet_pre_aggregates[c].merge(&pre_aggregates[c]);
            }

            let min_pk = if row_count > 0 {
                pk_data[pk_offsets[0] as usize..pk_offsets[1] as usize].to_vec()
            } else {
                Vec::new()
            };
            let max_pk = if row_count > 0 {
                pk_data[pk_offsets[row_count - 1] as usize..pk_offsets[row_count] as usize].to_vec()
            } else {
                Vec::new()
            };

            pages.push(ColdPaxPage {
                page_id: PageId((page_idx + 1) as u64),
                row_count,
                all_visible: page_all_visible,
                min_pk,
                max_pk,
                pk_offsets,
                pk_data,
                row_tx_ids: tx_ids,
                pk_bloom,
                columns,
                zone_maps,
                bloom_filters,
                pre_aggregates,
            });
        }

        Ok(Arc::new(Self {
            tablet_id,
            min_key,
            max_key,
            total_rows: live_indices.len(),
            all_visible: tablet_all_visible,
            pages,
            tablet_zone_maps,
            tablet_pre_aggregates,
        }))
    }
}

impl ColdDeltaOverlay {
    pub fn repack_local(
        &self,
        cold: &ColdPaxTablet,
        schema: &TableSchema,
        min_active_tx: TxId,
    ) -> Result<Arc<ColdPaxTablet>> {
        if self.overlay.has_unresolved_intents() {
            return Err(ZenonError::TxConflict(
                "cannot repack cold tablet with unresolved overlay intents".into(),
            ));
        }

        let mut owned_rows: Vec<(Vec<u8>, RowVersionMeta, Vec<u8>)> = Vec::with_capacity(
            cold.total_rows.saturating_sub(self.dead_count) + self.overlay.len(),
        );
        let mut tuple_buf = Vec::with_capacity(128);

        for (page_idx, page) in cold.pages.iter().enumerate() {
            let base = page_idx * PAX_PAGE_ROWS;
            for local_row in 0..page.row_count {
                let global_idx = base + local_row;
                if self.is_deleted(global_idx) {
                    continue;
                }
                tuple_buf.clear();
                page.encode_row_tuple(schema, local_row, &mut tuple_buf)?;
                owned_rows.push((
                    page.pk_key(local_row).to_vec(),
                    RowVersionMeta::live(page.row_tx_id(local_row)),
                    tuple_buf.clone(),
                ));
            }
        }

        for (key, meta, payload) in self.overlay.scan_raw() {
            if meta.is_live() {
                owned_rows.push((key.to_vec(), meta, payload.to_vec()));
            }
        }

        let refs: Vec<HotSealRow<'_>> = owned_rows
            .iter()
            .map(|(k, m, p)| HotSealRow {
                key: k.as_slice(),
                meta: *m,
                payload: p.as_slice(),
            })
            .collect();

        ColdPaxTablet::seal_from_hot(
            cold.tablet_id,
            schema,
            &refs,
            min_active_tx,
            cold.min_key.clone(),
            cold.max_key.clone(),
        )
    }
}

fn record_column_stats(
    val: &Value,
    is_pk: bool,
    zm: &mut ZoneMap,
    bf: &mut BloomFilter64,
    agg: &mut PreAggregates,
) {
    match val {
        Value::Null => {
            zm.record_null();
            agg.add_null();
        }
        Value::Int32(n) => {
            let v = *n as i64;
            zm.record_i64(v);
            agg.add_i64(v);
            bf.insert_u64(v as u64);
        }
        Value::Int64(n) | Value::Timestamp(n) | Value::Decimal64 { val: n, .. } => {
            zm.record_i64(*n);
            agg.add_i64(*n);
            bf.insert_u64(*n as u64);
        }
        Value::Float64(f) => {
            zm.record_f64(*f);
            agg.add_f64(*f);
            if is_pk {
                bf.insert_u64(f.to_bits());
            }
        }
        Value::Bool(b) => {
            zm.row_count += 1;
            agg.row_count += 1;
            if is_pk {
                bf.insert_u64(u64::from(*b));
            }
        }
        Value::Text(s) => {
            zm.row_count += 1;
            agg.row_count += 1;
            if is_pk {
                bf.insert_u64(wyhash_bytes(s.as_bytes()));
            }
        }
        Value::Bytes(b) | Value::Jsonb(b) => {
            zm.row_count += 1;
            agg.row_count += 1;
            if is_pk {
                bf.insert_u64(wyhash_bytes(b));
            }
        }
        Value::Uuid(u) | Value::Ulid(u) => {
            zm.record_bytes16(*u);
            agg.row_count += 1;
            bf.insert_bytes16(u);
        }
        Value::Decimal128 { raw, .. } => {
            zm.row_count += 1;
            agg.row_count += 1;
            if is_pk {
                bf.insert_bytes16(raw);
            }
        }
    }
}

fn merge_zone_map(dst: &mut ZoneMap, src: &ZoneMap) {
    dst.row_count += src.row_count;
    dst.null_count += src.null_count;
    if src.has_i64 {
        dst.has_i64 = true;
        dst.min_i64 = dst.min_i64.min(src.min_i64);
        dst.max_i64 = dst.max_i64.max(src.max_i64);
    }
    if src.has_f64 {
        dst.has_f64 = true;
        dst.min_f64 = dst.min_f64.min(src.min_f64);
        dst.max_f64 = dst.max_f64.max(src.max_f64);
    }
    if src.has_bytes16 {
        dst.has_bytes16 = true;
        if src.min_bytes16 < dst.min_bytes16 {
            dst.min_bytes16 = src.min_bytes16;
        }
        if src.max_bytes16 > dst.max_bytes16 {
            dst.max_bytes16 = src.max_bytes16;
        }
    }
}
