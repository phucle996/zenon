use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use hashbrown::{HashMap, HashSet};
use zenon_core::{
    BucketId, ColDef, ColType, IndexDef, IndexId, IndexKind, Result, StorageEnv, TX_ID_NONE,
    TableId, TableSchema, TabletId, TxId, Value, ZenonError, decode_tuple, encode_key_into,
    encode_tuple_into,
};
use zenon_storage::{
    HotBTree, RowVersionMeta, Snapshot, TableStore, Tablet, UNDO_PTR_NONE, UndoLog,
};

use crate::tx_table::TxState;

use super::{
    BaseTableOp, CommitPlan, GLOBAL_INDEX_TABLE_MASK, GlobalIndexOp, KeyVisibility, LocalIndexOp,
    RowDelta, TxManager, TxWriteSet, WriteOp,
};

impl<E: StorageEnv> TxManager<E> {
    pub fn tx_get(
        &self,
        tx_id: TxId,
        table_id: TableId,
        pk_values: &[Value],
    ) -> Result<Option<Vec<Value>>> {
        let store = self
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {}", table_id.0)))?;
        let mut pk_bytes = Vec::with_capacity(32);
        encode_key_into(pk_values, &mut pk_bytes);

        if let Some(ws) = self.write_sets.get(&tx_id)
            && let Some(op) = ws.ops.get(&(table_id, pk_bytes.clone()))
        {
            return match op {
                WriteOp::Put { row, .. } => Ok(Some(row.clone())),
                WriteOp::Delete { .. } => Ok(None),
            };
        }

        let snap = self.tx_table.snapshot(tx_id);
        if let Some(part_bytes) = derive_part_key_from_pk(&store.schema, pk_values, &pk_bytes) {
            let tid = store.route_tablet(&part_bytes, &pk_bytes);
            let tablet = store
                .tablet(tid)
                .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tid.0)))?;
            return match self.resolve_tablet_key(tablet, &store.schema, &pk_bytes, &snap)? {
                KeyVisibility::Visible(raw) => Ok(Some(decode_tuple(&store.schema, &raw)?)),
                KeyVisibility::Deleted | KeyVisibility::NotFound => Ok(None),
            };
        }

        for bucket in &store.buckets {
            let tid = bucket.route_pk(&pk_bytes);
            let Some(tablet) = store.tablet(tid) else {
                continue;
            };
            match self.resolve_tablet_key(tablet, &store.schema, &pk_bytes, &snap)? {
                KeyVisibility::Visible(raw) => return Ok(Some(decode_tuple(&store.schema, &raw)?)),
                KeyVisibility::Deleted => return Ok(None),
                KeyVisibility::NotFound => {}
            }
        }
        Ok(None)
    }

    pub fn tx_scan_table(
        &self,
        tx_id: TxId,
        table_id: TableId,
    ) -> Result<Vec<(Vec<u8>, Vec<Value>)>> {
        let store = self
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {}", table_id.0)))?;
        let snap = self.tx_table.snapshot(tx_id);
        let mut merged = self.scan_store_raw_visible(store, &snap)?;

        if let Some(ws) = self.write_sets.get(&tx_id) {
            for ((tid, pk), op) in &ws.ops {
                if *tid != table_id {
                    continue;
                }
                match op {
                    WriteOp::Put { row, .. } => {
                        merged.insert(pk.clone(), row.clone());
                    }
                    WriteOp::Delete { .. } => {
                        merged.remove(pk);
                    }
                }
            }
        }

        Ok(merged.into_iter().collect())
    }

    pub fn tx_lookup_index(
        &self,
        tx_id: TxId,
        table_id: TableId,
        index_id: IndexId,
        key_values: &[Value],
    ) -> Result<Vec<Vec<Value>>> {
        let store = self
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {}", table_id.0)))?;
        let idx_def = self
            .index_defs
            .get(&index_id)
            .ok_or_else(|| ZenonError::NotFound(format!("index {}", index_id.0)))?;
        if idx_def.table_id != table_id {
            return Err(ZenonError::InvalidArg(format!(
                "index {} does not belong to table {}",
                index_id.0, table_id.0
            )));
        }

        let mut idx_prefix = Vec::with_capacity(32);
        encode_key_into(key_values, &mut idx_prefix);
        let range_end = next_prefix_bytes(&idx_prefix);
        let snap = self.tx_table.snapshot(tx_id);

        let mut candidates: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        match idx_def.kind {
            IndexKind::Global => {
                let idx_store = self
                    .global_indexes
                    .get(&index_id)
                    .ok_or_else(|| ZenonError::NotFound(format!("global index {}", index_id.0)))?;
                let bucket = idx_store.bucket_for_partition_key(&idx_prefix);
                for range in &idx_store.buckets[bucket.0 as usize].ranges {
                    if !range.max_key.is_empty()
                        && range.max_key.as_slice() <= idx_prefix.as_slice()
                    {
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
                    let visible = self.scan_tablet_prefix_raw(
                        tablet,
                        &idx_store.schema,
                        &idx_prefix,
                        range_end.as_deref(),
                        &snap,
                    )?;
                    for (_full_key, tuple_bytes) in visible {
                        let (part_bytes, pk_bytes) =
                            decode_global_index_tuple(&idx_store.schema, &tuple_bytes)?;
                        candidates.insert(pk_bytes, part_bytes);
                    }
                }
            }
            IndexKind::Local => {
                for b in 0..store.buckets.len() {
                    let key = (index_id, BucketId(b as u16));
                    let (Some(tree), Some(undo)) = (
                        self.local_indexes.get(&key),
                        self.local_index_undos.get(&key),
                    ) else {
                        continue;
                    };
                    let entries = self.scan_btree_prefix_visible(
                        tree,
                        undo,
                        &idx_prefix,
                        range_end.as_deref(),
                        &snap,
                    );
                    for (_full_key, ref_bytes) in entries {
                        let (part_bytes, pk_bytes) = decode_index_ref(&ref_bytes)?;
                        candidates.insert(pk_bytes, part_bytes);
                    }
                }
            }
        }

        if let Some(ws) = self.write_sets.get(&tx_id) {
            for ((tid, pk), op) in &ws.ops {
                if *tid != table_id {
                    continue;
                }
                match op {
                    WriteOp::Put {
                        part_bytes, row, ..
                    } => {
                        let (row_prefix, _) = extract_key_bytes(&idx_def.cols, row);
                        if row_prefix == idx_prefix {
                            candidates.insert(pk.clone(), part_bytes.clone());
                        } else {
                            candidates.remove(pk);
                        }
                    }
                    WriteOp::Delete { .. } => {
                        candidates.remove(pk);
                    }
                }
            }
        }

        let mut rows = Vec::with_capacity(candidates.len());
        for (pk_bytes, part_bytes) in candidates {
            if let Some(ws) = self.write_sets.get(&tx_id)
                && let Some(op) = ws.ops.get(&(table_id, pk_bytes.clone()))
            {
                if let WriteOp::Put { row, .. } = op {
                    rows.push(row.clone());
                }
                continue;
            }
            let tid = store.route_tablet(&part_bytes, &pk_bytes);
            if let Some(tablet) = store.tablet(tid)
                && let KeyVisibility::Visible(raw) =
                    self.resolve_tablet_key(tablet, &store.schema, &pk_bytes, &snap)?
            {
                rows.push(decode_tuple(&store.schema, &raw)?);
            }
        }

        Ok(rows)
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

    pub(super) fn validate_and_plan_commit(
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
                    .map(|r| extract_key_bytes(&idx_def.cols, r));
                let new_prefix = new_row
                    .as_ref()
                    .map(|r| extract_key_bytes(&idx_def.cols, r));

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

    pub(super) fn apply_local_index_ops(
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
                        tree.put_version(key.clone(), payload.clone(), commit_ts, undo)?;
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

    pub(super) fn rebuild_local_indexes(&mut self) -> Result<()> {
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
                let (idx_prefix, _) = extract_key_bytes(&def.cols, &row);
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
                    tree.put_version(full_key, ref_bytes, ts, undo)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn ensure_tx_pending(&self, tx_id: TxId) -> Result<()> {
        match self.tx_table.status(tx_id) {
            Some(TxState::Pending) => Ok(()),
            Some(TxState::Aborted) => Err(ZenonError::TxAborted(format!("tx {} aborted", tx_id.0))),
            Some(TxState::Committed(_)) => Err(ZenonError::InvalidArg(format!(
                "tx {} already committed",
                tx_id.0
            ))),
            Some(TxState::Staging { .. }) => Err(ZenonError::InvalidArg(format!(
                "tx {} already staging",
                tx_id.0
            ))),
            None => Err(ZenonError::NotFound(format!("tx {} not found", tx_id.0))),
        }
    }

    fn check_write_conflict(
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
            if !idx_def.unique {
                continue;
            }
            let (idx_prefix, has_null) = extract_key_bytes(&idx_def.cols, new_row);
            if has_null {
                continue;
            }

            if let Some(ws) = self.write_sets.get(&tx_id) {
                for ((tid, other_pk), op) in &ws.ops {
                    if *tid != table_id || other_pk.as_slice() == new_pk {
                        continue;
                    }
                    if let WriteOp::Put { row, .. } = op {
                        let (other_prefix, other_null) = extract_key_bytes(&idx_def.cols, row);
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
                            let (p, n) = extract_key_bytes(&idx_def.cols, row);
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

    fn find_latest_index_pks(&self, idx_def: &IndexDef, idx_prefix: &[u8]) -> Result<Vec<Vec<u8>>> {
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

    #[inline]
    fn is_ts_visible(&self, ts: TxId, snap: &Snapshot) -> bool {
        snap.is_visible(ts, |t| self.tx_table.is_committed_ts(t))
    }

    fn resolve_raw_entry(
        &self,
        meta: &RowVersionMeta,
        payload: &[u8],
        undo: &UndoLog,
        snap: &Snapshot,
    ) -> KeyVisibility {
        if meta.has_intent() {
            match self.tx_table.status_for_intent(meta.intent_tx) {
                Some(TxState::Committed(commit_ts)) => {
                    if self.is_ts_visible(*commit_ts, snap) {
                        return if meta.deleted {
                            KeyVisibility::Deleted
                        } else {
                            KeyVisibility::Visible(payload.to_vec())
                        };
                    }
                }
                Some(TxState::Staging {
                    commit_ts,
                    participants,
                }) => {
                    if self.all_participants_staged(meta.intent_tx, *commit_ts, participants)
                        && self.is_ts_visible(*commit_ts, snap)
                    {
                        return if meta.deleted {
                            KeyVisibility::Deleted
                        } else {
                            KeyVisibility::Visible(payload.to_vec())
                        };
                    }
                }
                Some(TxState::Pending | TxState::Aborted) | None => {}
            }
        } else if self.is_ts_visible(meta.tx_id, snap) {
            return if meta.deleted {
                KeyVisibility::Deleted
            } else {
                KeyVisibility::Visible(payload.to_vec())
            };
        }

        let mut ptr = meta.undo_ptr;
        while ptr != UNDO_PTR_NONE {
            let Some(rec) = undo.get(ptr) else {
                break;
            };
            if self.is_ts_visible(rec.prev_tx_id, snap) {
                return if rec.prev_deleted {
                    KeyVisibility::Deleted
                } else {
                    KeyVisibility::Visible(rec.prev_payload.clone())
                };
            }
            ptr = rec.prev_undo_ptr;
        }
        KeyVisibility::NotFound
    }

    fn resolve_tablet_key(
        &self,
        tablet: &Tablet,
        schema: &TableSchema,
        pk_bytes: &[u8],
        snap: &Snapshot,
    ) -> Result<KeyVisibility> {
        if let Some((meta, payload)) = tablet.hot.get_raw(pk_bytes) {
            match self.resolve_raw_entry(meta, payload, &tablet.undo, snap) {
                vis @ (KeyVisibility::Visible(_) | KeyVisibility::Deleted) => return Ok(vis),
                KeyVisibility::NotFound => {}
            }
        }

        if let Some((meta, payload)) = tablet.delta.overlay.get_raw(pk_bytes) {
            match self.resolve_raw_entry(meta, payload, &tablet.undo, snap) {
                vis @ (KeyVisibility::Visible(_) | KeyVisibility::Deleted) => return Ok(vis),
                KeyVisibility::NotFound => {}
            }
        }

        let Some(cold) = tablet.cold.as_ref() else {
            return Ok(KeyVisibility::NotFound);
        };
        let Some((page_idx, row_in_page, _)) = cold.find_row_by_key(pk_bytes) else {
            return Ok(KeyVisibility::NotFound);
        };
        let page = &cold.pages[page_idx];
        let visible = page.all_visible || self.is_ts_visible(page.row_tx_id(row_in_page), snap);
        if !visible {
            return Ok(KeyVisibility::NotFound);
        }
        let mut buf = Vec::with_capacity(64);
        cold.encode_row_tuple(schema, page_idx, row_in_page, &mut buf)?;
        Ok(KeyVisibility::Visible(buf))
    }

    pub(super) fn scan_store_raw_visible(
        &self,
        store: &TableStore,
        snap: &Snapshot,
    ) -> Result<BTreeMap<Vec<u8>, Vec<Value>>> {
        let mut out: BTreeMap<Vec<u8>, Vec<Value>> = BTreeMap::new();
        for tablet in store.tablets_iter() {
            let mut decided: BTreeMap<Vec<u8>, Option<Vec<Value>>> = BTreeMap::new();

            for (k, meta, payload) in tablet.hot.scan_raw() {
                match self.resolve_raw_entry(meta, payload, &tablet.undo, snap) {
                    KeyVisibility::Visible(raw) => {
                        decided.insert(k.to_vec(), Some(decode_tuple(&store.schema, &raw)?));
                    }
                    KeyVisibility::Deleted => {
                        decided.insert(k.to_vec(), None);
                    }
                    KeyVisibility::NotFound => {}
                }
            }

            for (k, meta, payload) in tablet.delta.overlay.scan_raw() {
                if decided.contains_key(k) {
                    continue;
                }
                match self.resolve_raw_entry(meta, payload, &tablet.undo, snap) {
                    KeyVisibility::Visible(raw) => {
                        decided.insert(k.to_vec(), Some(decode_tuple(&store.schema, &raw)?));
                    }
                    KeyVisibility::Deleted => {
                        decided.insert(k.to_vec(), None);
                    }
                    KeyVisibility::NotFound => {}
                }
            }

            if let Some(cold) = tablet.cold.as_ref() {
                for page in &cold.pages {
                    for r in 0..page.row_count {
                        let k = &page.pk_keys[r];
                        if decided.contains_key(k.as_slice()) {
                            continue;
                        }
                        if page.all_visible || self.is_ts_visible(page.row_tx_id(r), snap) {
                            decided.insert(k.clone(), Some(page.decode_row(&store.schema, r)));
                        }
                    }
                }
            }

            for (k, v) in decided {
                if let Some(row) = v {
                    out.insert(k, row);
                }
            }
        }
        Ok(out)
    }

    fn scan_tablet_prefix_raw(
        &self,
        tablet: &Tablet,
        schema: &TableSchema,
        prefix: &[u8],
        end: Option<&[u8]>,
        snap: &Snapshot,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut decided: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();

        for (k, meta, payload) in tablet.hot.scan_raw() {
            if !key_in_range(k, prefix, end) {
                continue;
            }
            match self.resolve_raw_entry(meta, payload, &tablet.undo, snap) {
                KeyVisibility::Visible(raw) => {
                    decided.insert(k.to_vec(), Some(raw));
                }
                KeyVisibility::Deleted => {
                    decided.insert(k.to_vec(), None);
                }
                KeyVisibility::NotFound => {}
            }
        }

        for (k, meta, payload) in tablet.delta.overlay.scan_raw() {
            if !key_in_range(k, prefix, end) || decided.contains_key(k) {
                continue;
            }
            match self.resolve_raw_entry(meta, payload, &tablet.undo, snap) {
                KeyVisibility::Visible(raw) => {
                    decided.insert(k.to_vec(), Some(raw));
                }
                KeyVisibility::Deleted => {
                    decided.insert(k.to_vec(), None);
                }
                KeyVisibility::NotFound => {}
            }
        }

        if let Some(cold) = tablet.cold.as_ref() {
            let mut buf = Vec::with_capacity(64);
            for page in &cold.pages {
                if page.row_count == 0 || page.max_pk.as_slice() < prefix {
                    continue;
                }
                if let Some(end_k) = end
                    && page.min_pk.as_slice() >= end_k
                {
                    continue;
                }
                for r in 0..page.row_count {
                    let k = &page.pk_keys[r];
                    if !key_in_range(k, prefix, end) || decided.contains_key(k.as_slice()) {
                        continue;
                    }
                    if page.all_visible || self.is_ts_visible(page.row_tx_id(r), snap) {
                        buf.clear();
                        page.encode_row_tuple(schema, r, &mut buf)?;
                        decided.insert(k.clone(), Some(buf.clone()));
                    }
                }
            }
        }

        Ok(decided
            .into_iter()
            .filter_map(|(k, v)| v.map(|raw| (k, raw)))
            .collect())
    }

    fn scan_btree_prefix_visible(
        &self,
        tree: &HotBTree,
        undo: &UndoLog,
        prefix: &[u8],
        end: Option<&[u8]>,
        snap: &Snapshot,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        for (k, meta, payload) in tree.scan_raw() {
            if !key_in_range(k, prefix, end) {
                continue;
            }
            if let KeyVisibility::Visible(raw) = self.resolve_raw_entry(meta, payload, undo, snap) {
                out.push((k.to_vec(), raw));
            }
        }
        out
    }
}

#[inline]
fn key_in_range(key: &[u8], start: &[u8], end: Option<&[u8]>) -> bool {
    let lo = Bound::Included(start);
    let hi = match end {
        Some(e) => Bound::Excluded(e),
        None => Bound::Unbounded,
    };
    let ge_lo = match lo {
        Bound::Included(s) => key >= s,
        _ => true,
    };
    let lt_hi = match hi {
        Bound::Excluded(e) => key < e,
        _ => true,
    };
    ge_lo && lt_hi
}

fn next_prefix_bytes(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut out = prefix.to_vec();
    while let Some(last) = out.pop() {
        if last < u8::MAX {
            out.push(last + 1);
            return Some(out);
        }
    }
    None
}

pub(super) fn extract_key_bytes(cols: &[u16], row: &[Value]) -> (Vec<u8>, bool) {
    let mut vals = Vec::with_capacity(cols.len());
    let mut has_null = false;
    for &c in cols {
        let v = row.get(c as usize).cloned().unwrap_or(Value::Null);
        if v.is_null() {
            has_null = true;
        }
        vals.push(v);
    }
    let mut out = Vec::with_capacity(cols.len() * 9);
    encode_key_into(&vals, &mut out);
    (out, has_null)
}

fn derive_part_key_from_pk(
    schema: &TableSchema,
    pk_values: &[Value],
    pk_bytes: &[u8],
) -> Option<Vec<u8>> {
    if schema.layout.partition_cols == schema.layout.pk_cols {
        return Some(pk_bytes.to_vec());
    }
    let mut part_vals = Vec::with_capacity(schema.layout.partition_cols.len());
    for &pcol in &schema.layout.partition_cols {
        let pos = schema.layout.pk_cols.iter().position(|&c| c == pcol)?;
        part_vals.push(pk_values.get(pos)?.clone());
    }
    let mut out = Vec::with_capacity(part_vals.len() * 9);
    encode_key_into(&part_vals, &mut out);
    Some(out)
}

#[inline]
pub(super) fn concat_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out
}

pub(super) fn build_global_index_schema(base: &TableSchema, idx: &IndexDef) -> TableSchema {
    let cols = vec![ColDef {
        name: "pk_ref".into(),
        col_type: ColType::Bytes,
        nullable: false,
        fixed_offset: 0,
        var_slot: 0,
    }];
    TableSchema::new(
        TableId(GLOBAL_INDEX_TABLE_MASK | idx.id.0),
        base.tenant_id,
        base.db_id,
        format!("__gidx_{}_{}", base.name, idx.name),
        cols,
        vec![0],
        vec![0],
        base.bucket_count.max(4),
        false,
    )
}

pub(super) fn encode_index_ref(part_bytes: &[u8], pk_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + part_bytes.len() + pk_bytes.len());
    out.extend_from_slice(&(part_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(part_bytes);
    out.extend_from_slice(pk_bytes);
    out
}

fn decode_index_ref(src: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if src.len() < 4 {
        return Err(ZenonError::Corruption("truncated index ref".into()));
    }
    let part_len = u32::from_le_bytes(src[0..4].try_into().unwrap()) as usize;
    let end = 4usize
        .checked_add(part_len)
        .ok_or_else(|| ZenonError::Corruption("index ref length overflow".into()))?;
    if end > src.len() {
        return Err(ZenonError::Corruption("invalid index ref bounds".into()));
    }
    Ok((src[4..end].to_vec(), src[end..].to_vec()))
}

pub(super) fn encode_global_index_tuple(
    idx_schema: &TableSchema,
    part_bytes: &[u8],
    pk_bytes: &[u8],
) -> Result<Vec<u8>> {
    let ref_bytes = encode_index_ref(part_bytes, pk_bytes);
    let mut out = Vec::with_capacity(ref_bytes.len() + 16);
    encode_tuple_into(idx_schema, &[Value::Bytes(ref_bytes)], &mut out)?;
    Ok(out)
}

fn decode_global_index_tuple(
    idx_schema: &TableSchema,
    tuple_bytes: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let vals = decode_tuple(idx_schema, tuple_bytes)?;
    match vals.first() {
        Some(Value::Bytes(b)) => decode_index_ref(b),
        _ => Err(ZenonError::Corruption("invalid global index tuple".into())),
    }
}
