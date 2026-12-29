use hashbrown::HashSet;
use zenon_core::{
    BucketId, IndexDef, IndexId, IndexKind, Result, StorageEnv, TX_ID_NONE, TableId, TxId, Value,
    ZenonError, decode_tuple, encode_key_into, encode_tuple_into, extract_index_key_bytes,
    next_prefix_bytes,
};
use zenon_storage::Snapshot;

use crate::tx_table::TxState;

use super::super::{KeyVisibility, PreEncodedPutRow, TxManager, WriteOp};
use super::{derive_part_key_from_pk, extract_key_bytes};

impl<E: StorageEnv> TxManager<E> {
    pub fn tx_put_preencoded_batch(
        &mut self,
        tx_id: TxId,
        table_id: TableId,
        rows: Vec<PreEncodedPutRow>,
    ) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        self.ensure_tx_pending(tx_id)?;
        let store = self
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {}", table_id.0)))?;
        let snap = self.tx_table.snapshot(tx_id);
        let mut batch_pks: HashSet<&[u8]> = HashSet::with_capacity(rows.len());
        let mut batch_unique: HashSet<(IndexId, Vec<u8>)> = HashSet::new();
        let has_unique_indexes = store.schema.indexes.iter().any(|i| i.unique);

        for item in &rows {
            let part_bytes = &item.part_bytes;
            let pk_bytes = &item.pk_bytes;
            let row = &item.row;
            if !batch_pks.insert(pk_bytes.as_slice()) {
                return Err(ZenonError::DuplicateKey(format!(
                    "duplicate key in table '{}'",
                    store.schema.name
                )));
            }
            let ws_op = self
                .write_sets
                .get(&tx_id)
                .and_then(|ws| ws.ops.get(&(table_id, pk_bytes.clone())));
            match ws_op {
                Some(WriteOp::Put { .. }) => {
                    return Err(ZenonError::DuplicateKey(format!(
                        "duplicate key in table '{}'",
                        store.schema.name
                    )));
                }
                Some(WriteOp::Delete { .. }) => {}
                None => {
                    let tid = store.route_tablet(part_bytes, pk_bytes);
                    if let Some(tablet) = store.tablet(tid)
                        && matches!(
                            self.resolve_tablet_key(tablet, &store.schema, pk_bytes, &snap)?,
                            KeyVisibility::Visible(_)
                        )
                    {
                        return Err(ZenonError::DuplicateKey(format!(
                            "duplicate key in table '{}'",
                            store.schema.name
                        )));
                    }
                }
            }
            self.check_write_conflict(table_id, part_bytes, pk_bytes, tx_id, &snap)?;
            if has_unique_indexes {
                for idx_def in &store.schema.indexes {
                    if !idx_def.unique || !idx_def.matches_row(row) {
                        continue;
                    }
                    let (idx_prefix, has_null) =
                        extract_index_key_bytes(&idx_def.cols, &idx_def.col_desc, row);
                    if !has_null && !batch_unique.insert((idx_def.id, idx_prefix)) {
                        return Err(ZenonError::DuplicateKey(format!(
                            "duplicate key in unique index '{}'",
                            idx_def.name
                        )));
                    }
                }
                self.check_unique_indexes_for_put(tx_id, table_id, pk_bytes, row)?;
            }
        }

        drop(batch_pks);

        let ops = &mut self.write_sets.entry(tx_id).or_default().ops;
        for item in rows {
            ops.insert(
                (table_id, item.pk_bytes),
                WriteOp::Put {
                    part_bytes: item.part_bytes,
                    row: item.row,
                    tuple_bytes: item.tuple_bytes,
                },
            );
        }
        Ok(())
    }

    pub fn tx_put(&mut self, tx_id: TxId, table_id: TableId, row: Vec<Value>) -> Result<()> {
        self.ensure_tx_pending(tx_id)?;
        let (part_bytes, pk_bytes, tuple_bytes) = {
            let store = self
                .tables
                .get(&table_id)
                .ok_or_else(|| ZenonError::NotFound(format!("table {}", table_id.0)))?;
            let mut tuple_bytes = Vec::with_capacity(64);
            encode_tuple_into(&store.schema, &row, &mut tuple_bytes)?;
            let pk_bytes = extract_key_bytes(&store.schema.layout.pk_cols, &row).0;
            let part_bytes = extract_key_bytes(&store.schema.layout.partition_cols, &row).0;
            (part_bytes, pk_bytes, tuple_bytes)
        };

        let snap = self.tx_table.snapshot(tx_id);
        self.check_write_conflict(table_id, &part_bytes, &pk_bytes, tx_id, &snap)?;
        self.check_unique_indexes_for_put(tx_id, table_id, &pk_bytes, &row)?;

        self.write_sets.entry(tx_id).or_default().ops.insert(
            (table_id, pk_bytes),
            WriteOp::Put {
                part_bytes,
                row,
                tuple_bytes,
            },
        );
        Ok(())
    }

    pub fn validate_tx_commit(&self, tx_id: TxId) -> Result<()> {
        self.ensure_tx_pending(tx_id)?;
        let Some(ws) = self.write_sets.get(&tx_id) else {
            return Ok(());
        };
        if ws.ops.is_empty() {
            return Ok(());
        }
        self.validate_and_plan_commit(tx_id, ws).map(|_| ())
    }

    pub fn export_tx_write_set(
        &self,
        tx_id: TxId,
    ) -> (Vec<super::super::ReplicatedRowOp>, Vec<(TableId, Vec<u8>)>) {
        let Some(ws) = self.write_sets.get(&tx_id) else {
            return (Vec::new(), Vec::new());
        };
        let mut ops = Vec::with_capacity(ws.ops.len());
        let mut conflict_keys = Vec::with_capacity(ws.ops.len());
        for ((table_id, pk_bytes), op) in &ws.ops {
            conflict_keys.push((*table_id, pk_bytes.clone()));
            match op {
                WriteOp::Put {
                    part_bytes,
                    row,
                    tuple_bytes,
                } => {
                    if let Some(store) = self.tables.get(table_id) {
                        for idx_def in &store.schema.indexes {
                            if idx_def.unique && idx_def.matches_row(row) {
                                let (idx_prefix, has_null) =
                                    extract_index_key_bytes(&idx_def.cols, &idx_def.col_desc, row);
                                if !has_null {
                                    conflict_keys
                                        .push((TableId(u32::MAX - idx_def.id.0), idx_prefix));
                                }
                            }
                        }
                    }
                    ops.push(super::super::ReplicatedRowOp::Put {
                        table_id: *table_id,
                        part_bytes: part_bytes.clone(),
                        pk_bytes: pk_bytes.clone(),
                        tuple_bytes: tuple_bytes.clone(),
                    });
                }
                WriteOp::Delete { part_bytes } => {
                    ops.push(super::super::ReplicatedRowOp::Delete {
                        table_id: *table_id,
                        part_bytes: part_bytes.clone(),
                        pk_bytes: pk_bytes.clone(),
                    });
                }
            }
        }
        (ops, conflict_keys)
    }

    pub fn tx_put_replicated(
        &mut self,
        tx_id: TxId,
        table_id: TableId,
        part_bytes: Vec<u8>,
        pk_bytes: Vec<u8>,
        row: Vec<Value>,
        tuple_bytes: Vec<u8>,
    ) -> Result<()> {
        self.ensure_tx_pending(tx_id)?;
        self.write_sets.entry(tx_id).or_default().ops.insert(
            (table_id, pk_bytes),
            WriteOp::Put {
                part_bytes,
                row,
                tuple_bytes,
            },
        );
        Ok(())
    }

    pub fn tx_delete_replicated(
        &mut self,
        tx_id: TxId,
        table_id: TableId,
        part_bytes: Vec<u8>,
        pk_bytes: Vec<u8>,
    ) -> Result<()> {
        self.ensure_tx_pending(tx_id)?;
        self.write_sets
            .entry(tx_id)
            .or_default()
            .ops
            .insert((table_id, pk_bytes), WriteOp::Delete { part_bytes });
        Ok(())
    }

    pub fn tx_delete(
        &mut self,
        tx_id: TxId,
        table_id: TableId,
        pk_values: &[Value],
    ) -> Result<bool> {
        self.ensure_tx_pending(tx_id)?;
        let store = self
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {}", table_id.0)))?;
        let mut pk_bytes = Vec::with_capacity(32);
        encode_key_into(pk_values, &mut pk_bytes);

        let snap = self.tx_table.snapshot(tx_id);
        if let Some(ws) = self.write_sets.get(&tx_id)
            && let Some(op) = ws.ops.get(&(table_id, pk_bytes.clone()))
        {
            return match op {
                WriteOp::Put { part_bytes, .. } => {
                    let part_bytes = part_bytes.clone();
                    self.check_write_conflict(table_id, &part_bytes, &pk_bytes, tx_id, &snap)?;
                    self.write_sets
                        .entry(tx_id)
                        .or_default()
                        .ops
                        .insert((table_id, pk_bytes), WriteOp::Delete { part_bytes });
                    Ok(true)
                }
                WriteOp::Delete { .. } => Ok(false),
            };
        }

        let found_part = if let Some(part_bytes) =
            derive_part_key_from_pk(&store.schema, pk_values, &pk_bytes)
        {
            self.check_write_conflict(table_id, &part_bytes, &pk_bytes, tx_id, &snap)?;
            let tid = store.route_tablet(&part_bytes, &pk_bytes);
            let tablet = store
                .tablet(tid)
                .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tid.0)))?;
            match self.resolve_tablet_key(tablet, &store.schema, &pk_bytes, &snap)? {
                KeyVisibility::Visible(_) => Some(part_bytes),
                KeyVisibility::Deleted | KeyVisibility::NotFound => None,
            }
        } else {
            let mut found = None;
            for bucket in &store.buckets {
                let tid = bucket.route_pk(&pk_bytes);
                let Some(tablet) = store.tablet(tid) else {
                    continue;
                };
                if let KeyVisibility::Visible(raw) =
                    self.resolve_tablet_key(tablet, &store.schema, &pk_bytes, &snap)?
                {
                    let decoded = decode_tuple(&store.schema, &raw)?;
                    let part = extract_key_bytes(&store.schema.layout.partition_cols, &decoded).0;
                    found = Some(part);
                    break;
                }
            }
            if let Some(ref part) = found {
                self.check_write_conflict(table_id, part, &pk_bytes, tx_id, &snap)?;
            }
            found
        };

        let Some(part_bytes) = found_part else {
            return Ok(false);
        };

        self.write_sets
            .entry(tx_id)
            .or_default()
            .ops
            .insert((table_id, pk_bytes), WriteOp::Delete { part_bytes });
        Ok(true)
    }

    pub(super) fn check_write_conflict(
        &self,
        table_id: TableId,
        part_bytes: &[u8],
        pk_bytes: &[u8],
        tx_id: TxId,
        snap: &Snapshot,
    ) -> Result<()> {
        let store = self
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {}", table_id.0)))?;
        let tid = store.route_tablet(part_bytes, pk_bytes);
        let Some(tablet) = store.tablet(tid) else {
            return Ok(());
        };

        for tree in [&tablet.hot, &tablet.delta.overlay] {
            if let Some((meta, _)) = tree.get_raw(pk_bytes) {
                if meta.has_intent() {
                    let aborted = matches!(
                        self.tx_table.status_for_intent(meta.intent_tx),
                        Some(TxState::Aborted)
                    );
                    if !aborted && meta.intent_tx != tx_id {
                        return Err(ZenonError::TxConflict(format!(
                            "write-write conflict with active intent tx {}",
                            meta.intent_tx.0
                        )));
                    }
                } else if meta.tx_id.0 != TX_ID_NONE
                    && (meta.tx_id > snap.read_ts || snap.active_txs.contains(&meta.tx_id))
                    && self.tx_table.is_committed_ts(meta.tx_id)
                {
                    return Err(ZenonError::TxConflict(format!(
                        "first-committer-wins conflict against tx {}",
                        meta.tx_id.0
                    )));
                }
            }
        }

        if let Some(cold) = tablet.cold.as_ref()
            && let Some((page_idx, row_idx, _)) = cold.find_row_by_key(pk_bytes)
        {
            let row_ts = cold.pages[page_idx].row_tx_id(row_idx);
            if row_ts.0 != TX_ID_NONE
                && (row_ts > snap.read_ts || snap.active_txs.contains(&row_ts))
            {
                return Err(ZenonError::TxConflict(format!(
                    "first-committer-wins conflict against cold tx {}",
                    row_ts.0
                )));
            }
        }
        Ok(())
    }

    fn check_unique_indexes_for_put(
        &self,
        tx_id: TxId,
        table_id: TableId,
        new_pk: &[u8],
        new_row: &[Value],
    ) -> Result<()> {
        let store = self
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {}", table_id.0)))?;

        for idx_def in &store.schema.indexes {
            if !idx_def.unique || !idx_def.matches_row(new_row) {
                continue;
            }
            let (idx_prefix, has_null) =
                extract_index_key_bytes(&idx_def.cols, &idx_def.col_desc, new_row);
            if has_null {
                continue;
            }

            if let Some(ws) = self.write_sets.get(&tx_id) {
                for ((tid, other_pk), op) in &ws.ops {
                    if *tid != table_id || other_pk.as_slice() == new_pk {
                        continue;
                    }
                    if let WriteOp::Put { row, .. } = op
                        && idx_def.matches_row(row)
                    {
                        let (other_prefix, other_null) =
                            extract_index_key_bytes(&idx_def.cols, &idx_def.col_desc, row);
                        if !other_null && other_prefix == idx_prefix {
                            return Err(ZenonError::DuplicateKey(format!(
                                "duplicate key in unique index '{}'",
                                idx_def.name
                            )));
                        }
                    }
                }
            }

            let existing_pks = self.find_latest_index_pks(idx_def, &idx_prefix)?;
            for existing_pk in existing_pks {
                if existing_pk.as_slice() == new_pk {
                    continue;
                }
                if let Some(ws) = self.write_sets.get(&tx_id)
                    && let Some(op) = ws.ops.get(&(table_id, existing_pk.clone()))
                {
                    match op {
                        WriteOp::Delete { .. } => continue,
                        WriteOp::Put { row, .. } => {
                            if !idx_def.matches_row(row) {
                                continue;
                            }
                            let (p, n) =
                                extract_index_key_bytes(&idx_def.cols, &idx_def.col_desc, row);
                            if n || p != idx_prefix {
                                continue;
                            }
                        }
                    }
                }
                return Err(ZenonError::DuplicateKey(format!(
                    "duplicate key in unique index '{}'",
                    idx_def.name
                )));
            }
        }
        Ok(())
    }

    pub(super) fn find_latest_index_pks(
        &self,
        idx_def: &IndexDef,
        idx_prefix: &[u8],
    ) -> Result<Vec<Vec<u8>>> {
        let latest_snap = Snapshot {
            read_ts: TxId(u64::MAX),
            active_txs: Vec::new(),
        };
        let range_end = next_prefix_bytes(idx_prefix);
        let mut out = Vec::new();

        match idx_def.kind {
            IndexKind::Global => {
                let Some(idx_store) = self.global_indexes.get(&idx_def.id) else {
                    return Ok(out);
                };
                let bucket = idx_store.bucket_for_partition_key(idx_prefix);
                for range in &idx_store.buckets[bucket.0 as usize].ranges {
                    if !range.max_key.is_empty() && range.max_key.as_slice() <= idx_prefix {
                        continue;
                    }
                    if let Some(end) = range_end.as_deref()
                        && !range.min_key.is_empty()
                        && range.min_key.as_slice() >= end
                    {
                        continue;
                    }
                    let Some(tablet) = idx_store.tablet(range.tablet_id) else {
                        continue;
                    };
                    let entries = self.scan_tablet_prefix_raw(
                        tablet,
                        &idx_store.schema,
                        idx_prefix,
                        range_end.as_deref(),
                        &latest_snap,
                    )?;
                    for (full_key, _) in entries {
                        if full_key.len() >= idx_prefix.len() {
                            out.push(full_key[idx_prefix.len()..].to_vec());
                        }
                    }
                }
            }
            IndexKind::Local => {
                let Some(store) = self.tables.get(&idx_def.table_id) else {
                    return Ok(out);
                };
                for b in 0..store.buckets.len() {
                    let k = (idx_def.id, BucketId(b as u16));
                    let (Some(tree), Some(undo)) =
                        (self.local_indexes.get(&k), self.local_index_undos.get(&k))
                    else {
                        continue;
                    };
                    let entries = self.scan_btree_prefix_visible(
                        tree,
                        undo,
                        idx_prefix,
                        range_end.as_deref(),
                        &latest_snap,
                    );
                    for (full_key, _) in entries {
                        if full_key.len() >= idx_prefix.len() {
                            out.push(full_key[idx_prefix.len()..].to_vec());
                        }
                    }
                }
            }
        }
        Ok(out)
    }
}
