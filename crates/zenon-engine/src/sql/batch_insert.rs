use hashbrown::HashSet;
use zenon_core::{
    AutoIdKind, Result, StorageEnv, TableId, TxId, Value, ZenonError, encode_tuple_into,
};
use zenon_planner::{BoundExpr, OutputCol};
use zenon_wal::WalChangeOp;
use zenon_worker::{
    ExecResult, PreEncodedPutRow, QueryBackend, coerce_value, eval_expr,
    parallel_encode_write_shards, partition_indices_by_key,
};

use crate::pax::scan::extract_key_bytes;
use crate::{PendingRowChange, ZenonEngine, cdc_bucket_id, estimate_row_ram};

pub(super) struct ParallelBatchInsert<'a> {
    pub(super) tx_id: TxId,
    pub(super) table_id: TableId,
    pub(super) col_indices: &'a [u16],
    pub(super) rows: &'a [Vec<BoundExpr>],
    pub(super) returning: &'a [BoundExpr],
    pub(super) output_cols: &'a [OutputCol],
    pub(super) params: &'a [Value],
}

impl<E: StorageEnv + Send> ZenonEngine<E> {
    pub(super) fn exec_parallel_batch_insert(&mut self, req: ParallelBatchInsert<'_>) -> Result<ExecResult> {
        let ParallelBatchInsert {
            tx_id,
            table_id,
            col_indices,
            rows,
            returning,
            output_cols,
            params,
        } = req;
        let schema = self
            .catalog
            .table_arc(table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?;

        let bigserial_cols: Vec<u16> = schema
            .cols
            .iter()
            .enumerate()
            .filter(|(_, c)| c.auto_id == AutoIdKind::BigSerial)
            .map(|(i, _)| i as u16)
            .collect();
        let saved_bigserial: Vec<(u16, i64)> = bigserial_cols
            .iter()
            .map(|&col_idx| {
                let prev = self
                    .bigserial_counters
                    .get(&(table_id, col_idx))
                    .map_or(0, |c| c.next_val);
                (col_idx, prev)
            })
            .collect();

        struct EvaluatedBatchInsert {
            rows: Vec<Vec<Value>>,
            encoded_pks: Vec<Vec<u8>>,
            bigserial_max: Vec<i64>,
            total_ram: u64,
        }

        let eval_result: Result<EvaluatedBatchInsert> = (|| {
            let mut eval_rows = Vec::with_capacity(rows.len());
            let mut encoded_pks = Vec::with_capacity(rows.len());
            let mut bigserial_max = vec![0i64; bigserial_cols.len()];
            let mut total_ram = 0u64;

            for row_exprs in rows {
                let mut full_row = schema.default_row();
                for (&col_idx, expr) in col_indices.iter().zip(row_exprs.iter()) {
                    let v = match expr {
                        BoundExpr::AutoId(AutoIdKind::BigSerial) => {
                            Value::Int64(self.next_bigserial(table_id, col_idx)?)
                        }
                        other => eval_expr(other, &[], params)?,
                    };
                    full_row[col_idx as usize] =
                        coerce_value(v, schema.cols[col_idx as usize].col_type)?;
                }
                schema.validate_row(&full_row)?;
                for (slot, &col_idx) in bigserial_cols.iter().enumerate() {
                    if let Value::Int64(v) = full_row[col_idx as usize]
                        && v > bigserial_max[slot]
                    {
                        bigserial_max[slot] = v;
                    }
                }
                total_ram = total_ram.saturating_add(estimate_row_ram(&full_row));
                encoded_pks.push(extract_key_bytes(&schema.layout.pk_cols, &full_row));
                eval_rows.push(full_row);
            }
            self.check_ns_write_quota(schema.tenant_id, total_ram)?;
            Ok(EvaluatedBatchInsert {
                rows: eval_rows,
                encoded_pks,
                bigserial_max,
                total_ram,
            })
        })();

        let EvaluatedBatchInsert {
            rows: eval_rows,
            encoded_pks,
            bigserial_max,
            total_ram,
        } = match eval_result {
            Ok(v) => v,
            Err(e) => {
                self.restore_bigserial_counters(table_id, &saved_bigserial);
                return Err(e);
            }
        };

        let shards = partition_indices_by_key(table_id, &encoded_pks, self.wal_cores);
        let same_part_as_pk = schema.layout.partition_cols == schema.layout.pk_cols;
        let encoded_shards =
            parallel_encode_write_shards(&shards, &eval_rows, |_core_idx, indices, all_rows| {
                let mut seen_pks: HashSet<&[u8]> = HashSet::with_capacity(indices.len());
                let mut out = Vec::with_capacity(indices.len());
                for &row_idx in indices {
                    let pk = &encoded_pks[row_idx];
                    if !seen_pks.insert(pk.as_slice()) {
                        return Err(ZenonError::DuplicateKey(format!(
                            "duplicate key in table '{}'",
                            schema.name
                        )));
                    }
                    let row = &all_rows[row_idx];
                    let part_bytes = if same_part_as_pk {
                        pk.clone()
                    } else {
                        extract_key_bytes(&schema.layout.partition_cols, row)
                    };
                    let mut tuple_bytes = Vec::with_capacity(64);
                    encode_tuple_into(&schema, row, &mut tuple_bytes)?;
                    out.push((row_idx, part_bytes, pk.clone(), tuple_bytes));
                }
                Ok(out)
            });

        let encoded_shards = match encoded_shards {
            Ok(v) => v,
            Err(e) => {
                self.restore_bigserial_counters(table_id, &saved_bigserial);
                return Err(e);
            }
        };

        let mut preencoded: Vec<PreEncodedPutRow> = Vec::with_capacity(eval_rows.len());
        let mut ret_rows = if returning.is_empty() {
            Vec::new()
        } else {
            let mut r = Vec::with_capacity(eval_rows.len());
            for row in &eval_rows {
                let mut proj = Vec::with_capacity(returning.len());
                for expr in returning {
                    proj.push(eval_expr(expr, row, params)?);
                }
                r.push(proj);
            }
            r
        };

        let capture_changes = self.should_capture_wal_changes();
        let mut staged_changes: Vec<PendingRowChange> = if capture_changes {
            Vec::with_capacity(eval_rows.len())
        } else {
            Vec::new()
        };
        let mut row_slots: Vec<Option<Vec<Value>>> = eval_rows.into_iter().map(Some).collect();
        for shard_rows in encoded_shards {
            for (row_idx, part_bytes, pk_bytes, tuple_bytes) in shard_rows {
                let Some(row) = row_slots[row_idx].take() else {
                    continue;
                };
                if capture_changes {
                    let bucket_id = cdc_bucket_id(&pk_bytes);
                    staged_changes.push(PendingRowChange {
                        ns_id: schema.tenant_id,
                        table_id,
                        bucket_id,
                        op: WalChangeOp::Insert,
                        pk: pk_bytes.clone(),
                        before: None,
                        after: Some(tuple_bytes.clone()),
                    });
                }
                preencoded.push(PreEncodedPutRow {
                    part_bytes,
                    pk_bytes,
                    row,
                    tuple_bytes,
                });
            }
        }

        if let Err(e) = self
            .tx_mgr
            .tx_put_preencoded_batch(tx_id, table_id, preencoded)
        {
            self.restore_bigserial_counters(table_id, &saved_bigserial);
            ret_rows.clear();
            return Err(e);
        }

        for (slot, &col_idx) in bigserial_cols.iter().enumerate() {
            if bigserial_max[slot] > 0 {
                self.sync_bigserial_max(table_id, col_idx, bigserial_max[slot]);
            }
        }
        self.add_ns_ram_usage(schema.tenant_id, total_ram);
        for pk_bytes in encoded_pks {
            self.mark_tx_dirty(tx_id, table_id, pk_bytes);
        }
        for ch in staged_changes {
            self.record_tx_change(tx_id, ch);
        }
        self.tx_state
            .entry(tx_id)
            .or_default()
            .use_partitioned_wal = true;
        self.parallel_batch_writes += 1;

        let affected = rows.len() as u64;
        Ok(ExecResult {
            columns: output_cols.to_vec(),
            rows: ret_rows,
            rows_affected: affected,
            command_tag: format!("INSERT 0 {affected}"),
            batches_yielded: 0,
        })
    }

    fn restore_bigserial_counters(&mut self, table_id: TableId, saved: &[(u16, i64)]) {
        for &(col_idx, prev) in saved {
            if let Some(counter) = self.bigserial_counters.get_mut(&(table_id, col_idx)) {
                counter.next_val = prev;
            }
        }
    }
}

