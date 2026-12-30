use zenon_box::{BoxWalPush, decode_wal_box_push, encode_wal_box_push};
use zenon_core::{
    AutoIdKind, BoxId, NamespaceId, Result, StorageEnv, TableId, TxId, Value, ZenonError,
    decode_tuple, encode_tuple_into,
};
use zenon_planner::CatalogProvider;
use zenon_wal::WalChangeOp;
use zenon_worker::ExecResult;

pub use zenon_worker::ReplicatedRowOp;

use crate::boxes::PendingBoxOp;
use crate::{DeferredExecOutcome, PendingRowChange, ZenonEngine};

const TAG_ROW_BATCH: u8 = 1;
const TAG_DDL: u8 = 2;
const TAG_ROW_BATCH_IDEMP: u8 = 3;
const ROW_OP_PUT: u8 = 1;
const ROW_OP_DELETE: u8 = 2;
const BOX_OP_PUSH: u8 = 1;
const BOX_OP_ACK: u8 = 2;
const MIN_ROW_OP_LEN: usize = 13;
const MIN_BOX_OP_LEN: usize = 5;

fn take_slice<'a>(buf: &'a [u8], cur: &mut usize, len: usize, msg: &'static str) -> Result<&'a [u8]> {
    let end = cur
        .checked_add(len)
        .ok_or_else(|| ZenonError::Corruption("replicated entry offset overflow".into()))?;
    let slice = buf
        .get(*cur..end)
        .ok_or_else(|| ZenonError::Corruption(msg.into()))?;
    *cur = end;
    Ok(slice)
}

#[inline(always)]
fn read_le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline(always)]
fn read_le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplicatedBoxOp {
    Push(BoxWalPush),
    Ack { box_id: BoxId, seq: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplicatedEntry {
    RowBatch {
        commit_ts: TxId,
        ns_id: u32,
        row_ops: Vec<ReplicatedRowOp>,
        box_ops: Vec<ReplicatedBoxOp>,
        idempotency: Option<(u64, u64, u64)>,
    },
    Ddl {
        commit_ts: TxId,
        ns_id: u32,
        sql: String,
    },
}

impl ReplicatedEntry {
    #[inline(always)]
    pub const fn commit_ts(&self) -> TxId {
        match self {
            Self::RowBatch { commit_ts, .. } | Self::Ddl { commit_ts, .. } => *commit_ts,
        }
    }
}

pub fn encode_replicated_entry(entry: &ReplicatedEntry) -> Vec<u8> {
    match entry {
        ReplicatedEntry::Ddl {
            commit_ts,
            ns_id,
            sql,
        } => {
            let mut hdr = [0u8; 17];
            hdr[0] = TAG_DDL;
            hdr[1..9].copy_from_slice(&commit_ts.0.to_le_bytes());
            hdr[9..13].copy_from_slice(&ns_id.to_le_bytes());
            hdr[13..17].copy_from_slice(&(sql.len() as u32).to_le_bytes());
            let mut out = Vec::with_capacity(17 + sql.len());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(sql.as_bytes());
            out
        }
        ReplicatedEntry::RowBatch {
            commit_ts,
            ns_id,
            row_ops,
            box_ops,
            idempotency,
        } => {
            let mut est = if idempotency.is_some() { 45usize } else { 21usize };
            for op in row_ops {
                match op {
                    ReplicatedRowOp::Put {
                        part_bytes,
                        pk_bytes,
                        tuple_bytes,
                        ..
                    } => est += 17 + part_bytes.len() + pk_bytes.len() + tuple_bytes.len(),
                    ReplicatedRowOp::Delete {
                        part_bytes,
                        pk_bytes,
                        ..
                    } => est += 13 + part_bytes.len() + pk_bytes.len(),
                }
            }
            let encoded_box: Vec<Option<Vec<u8>>> = box_ops
                .iter()
                .map(|b| match b {
                    ReplicatedBoxOp::Push(p) => {
                        let enc = encode_wal_box_push(p);
                        est += 5 + enc.len();
                        Some(enc)
                    }
                    ReplicatedBoxOp::Ack { .. } => {
                        est += 13;
                        None
                    }
                })
                .collect();

            let mut hdr = [0u8; 21];
            hdr[0] = if idempotency.is_some() {
                TAG_ROW_BATCH_IDEMP
            } else {
                TAG_ROW_BATCH
            };
            hdr[1..9].copy_from_slice(&commit_ts.0.to_le_bytes());
            hdr[9..13].copy_from_slice(&ns_id.to_le_bytes());
            hdr[13..17].copy_from_slice(&(row_ops.len() as u32).to_le_bytes());
            hdr[17..21].copy_from_slice(&(box_ops.len() as u32).to_le_bytes());

            let mut out = Vec::with_capacity(est);
            out.extend_from_slice(&hdr);
            if let Some((ph, seq, rows)) = idempotency {
                out.extend_from_slice(&ph.to_le_bytes());
                out.extend_from_slice(&seq.to_le_bytes());
                out.extend_from_slice(&rows.to_le_bytes());
            }
            for op in row_ops {
                match op {
                    ReplicatedRowOp::Put {
                        table_id,
                        part_bytes,
                        pk_bytes,
                        tuple_bytes,
                    } => {
                        let mut rh = [0u8; 17];
                        rh[0] = ROW_OP_PUT;
                        rh[1..5].copy_from_slice(&table_id.0.to_le_bytes());
                        rh[5..9].copy_from_slice(&(part_bytes.len() as u32).to_le_bytes());
                        rh[9..13].copy_from_slice(&(pk_bytes.len() as u32).to_le_bytes());
                        rh[13..17].copy_from_slice(&(tuple_bytes.len() as u32).to_le_bytes());
                        out.extend_from_slice(&rh);
                        out.extend_from_slice(part_bytes);
                        out.extend_from_slice(pk_bytes);
                        out.extend_from_slice(tuple_bytes);
                    }
                    ReplicatedRowOp::Delete {
                        table_id,
                        part_bytes,
                        pk_bytes,
                    } => {
                        let mut rh = [0u8; 13];
                        rh[0] = ROW_OP_DELETE;
                        rh[1..5].copy_from_slice(&table_id.0.to_le_bytes());
                        rh[5..9].copy_from_slice(&(part_bytes.len() as u32).to_le_bytes());
                        rh[9..13].copy_from_slice(&(pk_bytes.len() as u32).to_le_bytes());
                        out.extend_from_slice(&rh);
                        out.extend_from_slice(part_bytes);
                        out.extend_from_slice(pk_bytes);
                    }
                }
            }
            for (bop, enc_opt) in box_ops.iter().zip(encoded_box) {
                match (bop, enc_opt) {
                    (ReplicatedBoxOp::Push(_), Some(enc)) => {
                        let mut bh = [0u8; 5];
                        bh[0] = BOX_OP_PUSH;
                        bh[1..5].copy_from_slice(&(enc.len() as u32).to_le_bytes());
                        out.extend_from_slice(&bh);
                        out.extend_from_slice(&enc);
                    }
                    (ReplicatedBoxOp::Ack { box_id, seq }, _) => {
                        let mut bh = [0u8; 13];
                        bh[0] = BOX_OP_ACK;
                        bh[1..5].copy_from_slice(&box_id.0.to_le_bytes());
                        bh[5..13].copy_from_slice(&seq.to_le_bytes());
                        out.extend_from_slice(&bh);
                    }
                    _ => unreachable!(),
                }
            }
            out
        }
    }
}

pub fn decode_replicated_entry(buf: &[u8]) -> Result<ReplicatedEntry> {
    let Some(&tag) = buf.first() else {
        return Err(ZenonError::Corruption("empty replicated entry".into()));
    };
    match tag {
        TAG_DDL => {
            let Some(hdr) = buf.first_chunk::<17>() else {
                return Err(ZenonError::Corruption("truncated DDL entry".into()));
            };
            let commit_ts = TxId(read_le_u64(&hdr[1..9]));
            let ns_id = read_le_u32(&hdr[9..13]);
            let sql_len = read_le_u32(&hdr[13..17]) as usize;
            if 17usize.checked_add(sql_len) != Some(buf.len()) {
                return Err(ZenonError::Corruption("DDL entry length mismatch".into()));
            }
            let sql = std::str::from_utf8(&buf[17..])
                .map_err(|_| ZenonError::Corruption("invalid UTF-8 in replicated DDL".into()))?
                .to_owned();
            Ok(ReplicatedEntry::Ddl {
                commit_ts,
                ns_id,
                sql,
            })
        }
        TAG_ROW_BATCH | TAG_ROW_BATCH_IDEMP => {
            let has_idemp = tag == TAG_ROW_BATCH_IDEMP;
            let hdr_len = if has_idemp { 45 } else { 21 };
            if buf.len() < hdr_len {
                return Err(ZenonError::Corruption("truncated RowBatch entry".into()));
            }
            let commit_ts = TxId(read_le_u64(&buf[1..9]));
            let ns_id = read_le_u32(&buf[9..13]);
            let row_count = read_le_u32(&buf[13..17]) as usize;
            let box_count = read_le_u32(&buf[17..21]) as usize;
            let idempotency = if has_idemp {
                let ph = read_le_u64(&buf[21..29]);
                let seq = read_le_u64(&buf[29..37]);
                let rows = read_le_u64(&buf[37..45]);
                Some((ph, seq, rows))
            } else {
                None
            };
            let mut cur = hdr_len;
            let rem = buf.len().saturating_sub(cur);
            if row_count
                .checked_mul(MIN_ROW_OP_LEN)
                .and_then(|v| v.checked_add(box_count.checked_mul(MIN_BOX_OP_LEN)?))
                .is_none_or(|need| need > rem)
            {
                return Err(ZenonError::Corruption(
                    "RowBatch counts exceed payload length".into(),
                ));
            }

            let mut row_ops = Vec::with_capacity(row_count);
            for _ in 0..row_count {
                let kind = take_slice(buf, &mut cur, 1, "truncated row op kind")?[0];
                match kind {
                    ROW_OP_PUT => {
                        let hdr = take_slice(buf, &mut cur, 16, "truncated row put header")?;
                        let table_id = TableId(read_le_u32(&hdr[0..4]));
                        let part_len = read_le_u32(&hdr[4..8]) as usize;
                        let pk_len = read_le_u32(&hdr[8..12]) as usize;
                        let tuple_len = read_le_u32(&hdr[12..16]) as usize;
                        let part_bytes =
                            take_slice(buf, &mut cur, part_len, "truncated row part")?.to_vec();
                        let pk_bytes =
                            take_slice(buf, &mut cur, pk_len, "truncated row pk")?.to_vec();
                        let tuple_bytes =
                            take_slice(buf, &mut cur, tuple_len, "truncated row tuple")?.to_vec();
                        row_ops.push(ReplicatedRowOp::Put {
                            table_id,
                            part_bytes,
                            pk_bytes,
                            tuple_bytes,
                        });
                    }
                    ROW_OP_DELETE => {
                        let hdr = take_slice(buf, &mut cur, 12, "truncated row delete header")?;
                        let table_id = TableId(read_le_u32(&hdr[0..4]));
                        let part_len = read_le_u32(&hdr[4..8]) as usize;
                        let pk_len = read_le_u32(&hdr[8..12]) as usize;
                        let part_bytes =
                            take_slice(buf, &mut cur, part_len, "truncated del part")?.to_vec();
                        let pk_bytes =
                            take_slice(buf, &mut cur, pk_len, "truncated del pk")?.to_vec();
                        row_ops.push(ReplicatedRowOp::Delete {
                            table_id,
                            part_bytes,
                            pk_bytes,
                        });
                    }
                    _ => {
                        return Err(ZenonError::Corruption(format!(
                            "unknown replicated row op kind {kind}"
                        )));
                    }
                }
            }

            let mut box_ops = Vec::with_capacity(box_count);
            for _ in 0..box_count {
                let kind = take_slice(buf, &mut cur, 1, "truncated box op kind")?[0];
                match kind {
                    BOX_OP_PUSH => {
                        let len_bytes = take_slice(buf, &mut cur, 4, "truncated box push len")?;
                        let len = read_le_u32(len_bytes) as usize;
                        let slice = take_slice(buf, &mut cur, len, "truncated box push payload")?;
                        box_ops.push(ReplicatedBoxOp::Push(decode_wal_box_push(slice)?));
                    }
                    BOX_OP_ACK => {
                        let hdr = take_slice(buf, &mut cur, 12, "truncated box ack op")?;
                        let box_id = BoxId(read_le_u32(&hdr[0..4]));
                        let seq = read_le_u64(&hdr[4..12]);
                        box_ops.push(ReplicatedBoxOp::Ack { box_id, seq });
                    }
                    _ => {
                        return Err(ZenonError::Corruption(format!(
                            "unknown replicated box op kind {kind}"
                        )));
                    }
                }
            }

            if cur != buf.len() {
                return Err(ZenonError::Corruption("trailing bytes in RowBatch".into()));
            }
            Ok(ReplicatedEntry::RowBatch {
                commit_ts,
                ns_id,
                row_ops,
                box_ops,
                idempotency,
            })
        }
        other => Err(ZenonError::Corruption(format!(
            "unknown replicated entry tag {other}"
        ))),
    }
}

#[derive(Debug, Clone)]
pub struct ExportedTxBatch {
    pub row_ops: Vec<ReplicatedRowOp>,
    pub box_ops: Vec<ReplicatedBoxOp>,
    pub conflict_keys: Vec<(TableId, Vec<u8>)>,
}

impl ExportedTxBatch {
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.row_ops.is_empty() && self.box_ops.is_empty()
    }
}

impl<E: StorageEnv> ZenonEngine<E> {
    pub fn export_tx_for_raft(&self, tx_id: TxId) -> Result<ExportedTxBatch> {
        self.tx_mgr.validate_tx_commit(tx_id)?;
        let (row_ops, conflict_keys) = self.tx_mgr.export_tx_write_set(tx_id);
        let box_ops = self
            .tx_state
            .get(&tx_id)
            .map(|s| {
                s.box_ops
                    .iter()
                    .map(|op| match op {
                        PendingBoxOp::Push(p) => ReplicatedBoxOp::Push(p.clone()),
                        PendingBoxOp::Ack { box_id, seq } => ReplicatedBoxOp::Ack {
                            box_id: *box_id,
                            seq: *seq,
                        },
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(ExportedTxBatch {
            row_ops,
            box_ops,
            conflict_keys,
        })
    }

    pub fn commit_staged_tx_deferred(&mut self, tx_id: TxId) -> Result<DeferredExecOutcome> {
        let c = self.commit_tx_epilogue(tx_id, false)?;
        Ok(DeferredExecOutcome {
            result: ExecResult {
                columns: Vec::new(),
                rows: Vec::new(),
                rows_affected: 0,
                command_tag: "COMMIT".into(),
                batches_yielded: 0,
            },
            wal_dirty: c.wal_dirty,
            full_snapshot_rebuild: false,
            dirty_keys: c.dirty_keys,
            committed_changes: c.committed_changes,
            blocked_waiter: None,
            blocked_autocommit_tx: None,
        })
    }

    pub fn apply_replicated_batch(
        &mut self,
        ns_id: NamespaceId,
        row_ops: &[ReplicatedRowOp],
        box_ops: &[ReplicatedBoxOp],
    ) -> Result<DeferredExecOutcome> {
        let reactivated = if !ns_id.is_system() {
            self.ensure_namespace_active(ns_id)?
        } else {
            false
        };
        if row_ops.is_empty() && box_ops.is_empty() {
            return Ok(DeferredExecOutcome::clean(
                ExecResult {
                    columns: Vec::new(),
                    rows: Vec::new(),
                    rows_affected: 0,
                    command_tag: "COMMIT".into(),
                    batches_yielded: 0,
                },
                reactivated,
            ));
        }

        let tx_id = self.tx_mgr.begin_tx();
        let capture_changes = self.should_capture_wal_changes();
        let stage_res: Result<()> = (|| {
            for op in row_ops {
                match op {
                    ReplicatedRowOp::Put {
                        table_id,
                        part_bytes,
                        pk_bytes,
                        tuple_bytes,
                    } => {
                        let schema = self
                            .catalog
                            .table_by_id(*table_id)
                            .ok_or_else(|| {
                                ZenonError::NotFound(format!("table {} not found", table_id.0))
                            })?
                            .clone();
                        let row = decode_tuple(&schema, tuple_bytes)?;
                        for (col_idx, col) in schema.cols.iter().enumerate() {
                            if col.auto_id == AutoIdKind::BigSerial
                                && let Value::Int64(v) = row[col_idx]
                            {
                                self.sync_bigserial_max(*table_id, col_idx as u16, v);
                            }
                        }
                        if capture_changes {
                            let pk_vals: Vec<Value> = schema
                                .layout
                                .pk_cols
                                .iter()
                                .map(|&c| row[c as usize].clone())
                                .collect();
                            let before = self
                                .tx_mgr
                                .tx_get(tx_id, *table_id, &pk_vals)
                                .ok()
                                .flatten()
                                .and_then(|old_row| {
                                    let mut buf = Vec::with_capacity(64);
                                    encode_tuple_into(&schema, &old_row, &mut buf)
                                        .ok()
                                        .map(|()| buf)
                                });
                            let change_op = if before.is_some() {
                                WalChangeOp::Update
                            } else {
                                WalChangeOp::Insert
                            };
                            let bucket_id = crate::cdc_bucket_id(pk_bytes);
                            self.record_tx_change(
                                tx_id,
                                PendingRowChange {
                                    ns_id: schema.tenant_id,
                                    table_id: *table_id,
                                    bucket_id,
                                    op: change_op,
                                    pk: pk_bytes.clone(),
                                    before,
                                    after: Some(tuple_bytes.clone()),
                                },
                            );
                        }
                        self.tx_mgr.tx_put_replicated(
                            tx_id,
                            *table_id,
                            part_bytes.clone(),
                            pk_bytes.clone(),
                            row,
                            tuple_bytes.clone(),
                        )?;
                        self.add_ns_ram_usage(schema.tenant_id, 64 + tuple_bytes.len() as u64);
                        self.mark_tx_dirty(tx_id, *table_id, pk_bytes.clone());
                    }
                    ReplicatedRowOp::Delete {
                        table_id,
                        part_bytes,
                        pk_bytes,
                    } => {
                        let table_ns = self
                            .catalog
                            .table_by_id(*table_id)
                            .map_or(ns_id, |s| s.tenant_id);
                        if capture_changes {
                            let bucket_id = crate::cdc_bucket_id(pk_bytes);
                            self.record_tx_change(
                                tx_id,
                                PendingRowChange {
                                    ns_id: table_ns,
                                    table_id: *table_id,
                                    bucket_id,
                                    op: WalChangeOp::Delete,
                                    pk: pk_bytes.clone(),
                                    before: None,
                                    after: None,
                                },
                            );
                        }
                        self.tx_mgr.tx_delete_replicated(
                            tx_id,
                            *table_id,
                            part_bytes.clone(),
                            pk_bytes.clone(),
                        )?;
                        self.sub_ns_ram_usage(table_ns, 64);
                        self.mark_tx_dirty(tx_id, *table_id, pk_bytes.clone());
                    }
                }
            }
            if !box_ops.is_empty() {
                let staged = &mut self.tx_state.entry(tx_id).or_default().box_ops;
                for bop in box_ops {
                    match bop {
                        ReplicatedBoxOp::Push(p) => staged.push(PendingBoxOp::Push(p.clone())),
                        ReplicatedBoxOp::Ack { box_id, seq } => staged.push(PendingBoxOp::Ack {
                            box_id: *box_id,
                            seq: *seq,
                        }),
                    }
                }
            }
            Ok(())
        })();

        if let Err(e) = stage_res {
            self.abort_tx(tx_id);
            return Err(e);
        }

        let mut outcome = self.commit_staged_tx_deferred(tx_id)?;
        outcome.full_snapshot_rebuild |= reactivated;
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use zenon_box::BoxOpKind;

    use super::*;

    #[test]
    fn replicated_entry_roundtrip() {
        let batch = ReplicatedEntry::RowBatch {
            commit_ts: TxId(42),
            ns_id: 2,
            row_ops: vec![
                ReplicatedRowOp::Put {
                    table_id: TableId(7),
                    part_bytes: vec![1, 2],
                    pk_bytes: vec![3, 4, 5],
                    tuple_bytes: vec![6, 7, 8, 9],
                },
                ReplicatedRowOp::Delete {
                    table_id: TableId(7),
                    part_bytes: vec![1],
                    pk_bytes: vec![9],
                },
            ],
            box_ops: vec![
                ReplicatedBoxOp::Push(BoxWalPush {
                    box_id: BoxId(3),
                    seq: 11,
                    created_ms: 1_700_000_000_000,
                    source_table: TableId(7),
                    op: BoxOpKind::Insert,
                    key: b"k".to_vec(),
                    payload: b"payload".to_vec(),
                }),
                ReplicatedBoxOp::Ack {
                    box_id: BoxId(3),
                    seq: 10,
                },
            ],
            idempotency: Some((0xDEAD_BEEF, 7, 2)),
        };
        let enc = encode_replicated_entry(&batch);
        assert_eq!(decode_replicated_entry(&enc).unwrap(), batch);

        let ddl = ReplicatedEntry::Ddl {
            commit_ts: TxId(99),
            ns_id: 1,
            sql: "CREATE TABLE t (id BIGSERIAL PRIMARY KEY)".into(),
        };
        let enc_ddl = encode_replicated_entry(&ddl);
        assert_eq!(decode_replicated_entry(&enc_ddl).unwrap(), ddl);
    }

    /// Forged `row_count`/`box_count` headers exceeding payload bounds must fail fast without OOM allocation.
    #[test]
    fn decode_oom_count_rejected() {
        let mut forged = vec![0u8; 21];
        forged[0] = 1;
        forged[13..17].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            decode_replicated_entry(&forged),
            Err(ZenonError::Corruption(_))
        ));

        let mut forged_box = vec![0u8; 21];
        forged_box[0] = 1;
        forged_box[17..21].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            decode_replicated_entry(&forged_box),
            Err(ZenonError::Corruption(_))
        ));
    }
}
