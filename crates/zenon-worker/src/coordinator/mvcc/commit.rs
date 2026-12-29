use std::collections::BTreeSet;

use hashbrown::{HashMap, HashSet};
use zenon_core::{
    BucketId, IndexDef, IndexId, IndexKind, Result, StorageEnv, TableId, TabletId, TxId,
    ZenonError, decode_tuple, extract_index_key_bytes,
};
use zenon_storage::{Snapshot, UndoLog};

use super::super::{
    BaseTableOp, CommitPlan, GlobalIndexOp, KeyVisibility, LocalIndexOp, RowDelta, TxManager,
    TxWriteSet, WriteOp,
};
use super::{concat_bytes, encode_global_index_tuple, encode_index_ref, extract_key_bytes};

impl<E: StorageEnv> TxManager<E> {
    pub(in crate::coordinator) fn validate_and_plan_commit(
        &self,
        tx_id: TxId,
        ws: &TxWriteSet,
    ) -> Result<CommitPlan> {
        let snap = self.tx_table.snapshot(tx_id);
        let mut base_ops = Vec::with_capacity(ws.ops.len());
        let mut global_index_ops = Vec::new();
        let mut local_index_ops = Vec::new();
        let mut base_deltas = Vec::with_capacity(ws.ops.len());
        let mut touched_base_tablets: BTreeSet<(TableId, TabletId)> = BTreeSet::new();

        let mut unique_claimed: HashMap<(IndexId, Vec<u8>), Vec<u8>> = HashMap::new();
        let mut unique_freed: HashSet<(IndexId, Vec<u8>, Vec<u8>)> = HashSet::new();

        for ((table_id, pk_bytes), op) in &ws.ops {
            let store = self
                .tables
                .get(table_id)
                .ok_or_else(|| ZenonError::NotFound(format!("table {}", table_id.0)))?;
            let (part_bytes, new_row, new_tuple) = match op {
                WriteOp::Put {
                    part_bytes,
                    row,
                    tuple_bytes,
                    ..
                } => (part_bytes, Some(row.clone()), Some(tuple_bytes.clone())),
                WriteOp::Delete { part_bytes, .. } => (part_bytes, None, None),
            };

            self.check_write_conflict(*table_id, part_bytes, pk_bytes, tx_id, &snap)?;

            let tablet_id = store.route_tablet(part_bytes, pk_bytes);
            let bucket_id = store.bucket_for_partition_key(part_bytes);
            touched_base_tablets.insert((*table_id, tablet_id));

            let old_row = if let Some(tablet) = store.tablet(tablet_id) {
                match self.resolve_tablet_key(tablet, &store.schema, pk_bytes, &snap)? {
                    KeyVisibility::Visible(raw) => Some(decode_tuple(&store.schema, &raw)?),
                    KeyVisibility::Deleted | KeyVisibility::NotFound => None,
                }
            } else {
                None
            };

            for idx_def in &store.schema.indexes {
                let old_prefix = old_row
                    .as_ref()
                    .filter(|r| idx_def.matches_row(r))
                    .map(|r| extract_index_key_bytes(&idx_def.cols, &idx_def.col_desc, r));
                let new_prefix = new_row
                    .as_ref()
                    .filter(|r| idx_def.matches_row(r))
                    .map(|r| extract_index_key_bytes(&idx_def.cols, &idx_def.col_desc, r));

                if old_prefix.as_ref().map(|x| &x.0) == new_prefix.as_ref().map(|x| &x.0) {
                    continue;
                }

                if let Some((old_p, _)) = old_prefix {
                    if idx_def.unique {
                        unique_freed.insert((idx_def.id, old_p.clone(), pk_bytes.clone()));
                    }
                    let full_key = concat_bytes(&old_p, pk_bytes);
                    match idx_def.kind {
                        IndexKind::Global => {
                            let idx_store =
                                self.global_indexes.get(&idx_def.id).ok_or_else(|| {
                                    ZenonError::NotFound(format!("global index {}", idx_def.id.0))
                                })?;
                            let idx_tid = idx_store.route_tablet(&old_p, &full_key);
                            global_index_ops.push(GlobalIndexOp {
                                table_id: *table_id,
                                index_id: idx_def.id,
                                tablet_id: idx_tid,
                                part_bytes: old_p,
                                key: full_key,
                                tuple_bytes: None,
                            });
                        }
                        IndexKind::Local => {
                            local_index_ops.push(LocalIndexOp::Delete {
                                index_id: idx_def.id,
                                bucket_id,
                                key: full_key,
                            });
                        }
                    }
                }

                if let Some((new_p, has_null)) = new_prefix {
                    if idx_def.unique && !has_null {
                        if let Some(prev_pk) = unique_claimed.get(&(idx_def.id, new_p.clone()))
                            && prev_pk != pk_bytes
                        {
                            return Err(ZenonError::DuplicateKey(format!(
                                "duplicate key in unique index '{}'",
                                idx_def.name
                            )));
                        }
                        unique_claimed.insert((idx_def.id, new_p.clone()), pk_bytes.clone());
                    }
                    let full_key = concat_bytes(&new_p, pk_bytes);
                    match idx_def.kind {
                        IndexKind::Global => {
                            let idx_store =
                                self.global_indexes.get(&idx_def.id).ok_or_else(|| {
                                    ZenonError::NotFound(format!("global index {}", idx_def.id.0))
                                })?;
                            let idx_tid = idx_store.route_tablet(&new_p, &full_key);
                            let idx_tuple =
                                encode_global_index_tuple(&idx_store.schema, part_bytes, pk_bytes)?;
                            global_index_ops.push(GlobalIndexOp {
                                table_id: *table_id,
                                index_id: idx_def.id,
                                tablet_id: idx_tid,
                                part_bytes: new_p,
                                key: full_key,
                                tuple_bytes: Some(idx_tuple),
                            });
                        }
                        IndexKind::Local => {
                            local_index_ops.push(LocalIndexOp::Put {
                                index_id: idx_def.id,
                                bucket_id,
                                key: full_key,
                                payload: encode_index_ref(part_bytes, pk_bytes),
                            });
                        }
                    }
                }
            }

            base_deltas.push(RowDelta {
                table_id: *table_id,
                old_row,
                new_row,
            });
            base_ops.push(BaseTableOp {
                table_id: *table_id,
                tablet_id,
                part_bytes: part_bytes.clone(),
                pk_bytes: pk_bytes.clone(),
                tuple_bytes: new_tuple,
            });
        }

        for ((idx_id, idx_prefix), claim_pk) in &unique_claimed {
            let idx_def = self.index_defs.get(idx_id).unwrap();
            let existing_pks = self.find_latest_index_pks(idx_def, idx_prefix)?;
            for existing_pk in existing_pks {
                if &existing_pk == claim_pk {
                    continue;
                }
                if unique_freed.contains(&(*idx_id, idx_prefix.clone(), existing_pk)) {
                    continue;
                }
                return Err(ZenonError::DuplicateKey(format!(
                    "duplicate key in unique index '{}'",
                    idx_def.name
                )));
            }
        }

        let has_global_index_ops = !global_index_ops.is_empty();
        Ok(CommitPlan {
            base_ops,
            global_index_ops,
            local_index_ops,
            base_deltas,
            touched_base_tablets,
            has_global_index_ops,
        })
    }

    pub(in crate::coordinator) fn apply_local_index_ops(
        &mut self,
        ops: &[LocalIndexOp],
        commit_ts: TxId,
    ) -> Result<()> {
        for op in ops {
            match op {
                LocalIndexOp::Put {
                    index_id,
                    bucket_id,
                    key,
                    payload,
                } => {
                    let k = (*index_id, *bucket_id);
                    if let (Some(tree), Some(undo)) = (
                        self.local_indexes.get_mut(&k),
                        self.local_index_undos.get_mut(&k),
                    ) {
                        tree.put_version(key, payload, commit_ts, undo)?;
                    }
                }
                LocalIndexOp::Delete {
                    index_id,
                    bucket_id,
                    key,
                } => {
                    let k = (*index_id, *bucket_id);
                    if let (Some(tree), Some(undo)) = (
                        self.local_indexes.get_mut(&k),
                        self.local_index_undos.get_mut(&k),
                    ) {
                        tree.delete_version(key, commit_ts, undo)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(in crate::coordinator) fn rebuild_local_indexes(&mut self) -> Result<()> {
        let local_defs: Vec<IndexDef> = self
            .index_defs
            .values()
            .filter(|d| d.kind == IndexKind::Local)
            .cloned()
            .collect();
        if local_defs.is_empty() {
            return Ok(());
        }

        let snap = Snapshot {
            read_ts: TxId(u64::MAX),
            active_txs: Vec::new(),
        };
        let ts = self.hlc.current().max(TxId(1));

        for def in local_defs {
            let Some(store) = self.tables.get(&def.table_id) else {
                continue;
            };
            let schema = store.schema.clone();
            let rows = self.scan_store_raw_visible(store, &snap)?;
            for b in 0..store.buckets.len() {
                let k = (def.id, BucketId(b as u16));
                if let Some(tree) = self.local_indexes.get_mut(&k) {
                    tree.clear();
                }
                if let Some(undo) = self.local_index_undos.get_mut(&k) {
                    *undo = UndoLog::new();
                }
            }
            for (pk_bytes, row) in rows {
                if !def.matches_row(&row) {
                    continue;
                }
                let (idx_prefix, _) = extract_index_key_bytes(&def.cols, &def.col_desc, &row);
                let part_bytes = extract_key_bytes(&schema.layout.partition_cols, &row).0;
                let bucket = self
                    .tables
                    .get(&def.table_id)
                    .unwrap()
                    .bucket_for_partition_key(&part_bytes);
                let full_key = concat_bytes(&idx_prefix, &pk_bytes);
                let ref_bytes = encode_index_ref(&part_bytes, &pk_bytes);
                let k = (def.id, bucket);
                if let (Some(tree), Some(undo)) = (
                    self.local_indexes.get_mut(&k),
                    self.local_index_undos.get_mut(&k),
                ) {
                    tree.put_version(&full_key, &ref_bytes, ts, undo)?;
                }
            }
        }
        Ok(())
    }
}
