mod commit;
mod write;

use std::collections::BTreeMap;
use hashbrown::HashSet;

use zenon_core::{
    BucketId, ColDef, ColType, IndexDef, IndexId, IndexKind, Result, StorageEnv, TableId,
    TableSchema, TxId, Value, ZenonError, decode_tuple, derive_part_key_from_pk,
    encode_index_key_into, encode_key_into, encode_tuple_into, extract_index_key_bytes,
    next_prefix_bytes,
};
use zenon_storage::{
    HotBTree, RowVersionMeta, Snapshot, TableStore, Tablet, UNDO_PTR_NONE, UndoLog,
};

use crate::tx_table::TxState;

use super::{GLOBAL_INDEX_TABLE_MASK, KeyVisibility, TxManager, WriteOp};

pub struct TxIndexRangeScan<'a> {
    pub table_id: TableId,
    pub index_id: IndexId,
    pub bucket_filter: Option<BucketId>,
    pub lower: &'a [u8],
    pub upper: Option<&'a [u8]>,
    pub reverse: bool,
    pub limit: Option<usize>,
}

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
        let idx_def = self
            .index_defs
            .get(&index_id)
            .ok_or_else(|| ZenonError::NotFound(format!("index {}", index_id.0)))?;
        let mut idx_prefix = Vec::with_capacity(32);
        encode_index_key_into(key_values, &idx_def.col_desc, &mut idx_prefix);
        let range_end = next_prefix_bytes(&idx_prefix);
        self.tx_scan_index_range(
            tx_id,
            TxIndexRangeScan {
                table_id,
                index_id,
                bucket_filter: None,
                lower: &idx_prefix,
                upper: range_end.as_deref(),
                reverse: false,
                limit: None,
            },
        )
    }

    pub fn tx_scan_index_range(
        &self,
        tx_id: TxId,
        req: TxIndexRangeScan<'_>,
    ) -> Result<Vec<Vec<Value>>> {
        let mut rows = Vec::new();
        self.tx_scan_index_range_visit(tx_id, req, |row| {
            rows.push(row);
            Ok(true)
        })?;
        Ok(rows)
    }

    pub fn tx_scan_index_range_visit<F>(
        &self,
        tx_id: TxId,
        req: TxIndexRangeScan<'_>,
        mut visit: F,
    ) -> Result<()>
    where
        F: FnMut(Vec<Value>) -> Result<bool>,
    {
        let TxIndexRangeScan {
            table_id,
            index_id,
            bucket_filter,
            lower,
            upper,
            reverse,
            limit,
        } = req;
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
        if limit == Some(0) {
            return Ok(());
        }
        if let Some(u) = upper
            && lower >= u
        {
            return Ok(());
        }

        let snap = self.tx_table.snapshot(tx_id);
        let mut ordered: BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
        match idx_def.kind {
            IndexKind::Global => {
                let idx_store = self
                    .global_indexes
                    .get(&index_id)
                    .ok_or_else(|| ZenonError::NotFound(format!("global index {}", index_id.0)))?;
                for b in &idx_store.buckets {
                    for range in &b.ranges {
                        if !range.max_key.is_empty() && range.max_key.as_slice() <= lower {
                            continue;
                        }
                        if let Some(end) = upper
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
                            lower,
                            upper,
                            &snap,
                        )?;
                        for (full_key, tuple_bytes) in visible {
                            let (part_bytes, pk_bytes) =
                                decode_global_index_tuple(&idx_store.schema, &tuple_bytes)?;
                            ordered.insert(full_key, (part_bytes, pk_bytes));
                        }
                    }
                }
            }
            IndexKind::Local => {
                let buckets: Vec<BucketId> = match bucket_filter {
                    Some(b) => vec![b],
                    None => (0..store.buckets.len()).map(|b| BucketId(b as u16)).collect(),
                };
                for b in buckets {
                    let key = (index_id, b);
                    let (Some(tree), Some(undo)) = (
                        self.local_indexes.get(&key),
                        self.local_index_undos.get(&key),
                    ) else {
                        continue;
                    };
                    let entries =
                        self.scan_btree_prefix_visible(tree, undo, lower, upper, &snap);
                    for (full_key, ref_bytes) in entries {
                        let (part_bytes, pk_bytes) = decode_index_ref(&ref_bytes)?;
                        ordered.insert(full_key, (part_bytes, pk_bytes));
                    }
                }
            }
        }

        if let Some(ws) = self.write_sets.get(&tx_id) {
            let mut modified_pks: HashSet<&[u8]> = HashSet::new();
            for (tid, pk) in ws.ops.keys() {
                if *tid == table_id {
                    modified_pks.insert(pk.as_slice());
                }
            }
            if !modified_pks.is_empty() {
                ordered.retain(|_, (_, pk)| !modified_pks.contains(pk.as_slice()));
                for ((tid, pk), op) in &ws.ops {
                    if *tid != table_id {
                        continue;
                    }
                    if let WriteOp::Put {
                        part_bytes, row, ..
                    } = op
                    {
                        if let Some(bf) = bucket_filter
                            && store.bucket_for_partition_key(part_bytes) != bf
                        {
                            continue;
                        }
                        if !idx_def.matches_row(row) {
                            continue;
                        }
                        let (idx_key, _) =
                            extract_index_key_bytes(&idx_def.cols, &idx_def.col_desc, row);
                        if key_in_range(&idx_key, lower, upper) {
                            let full_key = concat_bytes(&idx_key, pk);
                            ordered.insert(full_key, (part_bytes.clone(), pk.clone()));
                        }
                    }
                }
            }
        }

        let mut emitted = 0usize;
        let resolve_row = |part_bytes: &[u8], pk_bytes: &[u8]| -> Result<Option<Vec<Value>>> {
            if let Some(ws) = self.write_sets.get(&tx_id)
                && let Some(op) = ws.ops.get(&(table_id, pk_bytes.to_vec()))
            {
                return Ok(match op {
                    WriteOp::Put { row, .. } => Some(row.clone()),
                    WriteOp::Delete { .. } => None,
                });
            }
            let tid = store.route_tablet(part_bytes, pk_bytes);
            if let Some(tablet) = store.tablet(tid)
                && let KeyVisibility::Visible(raw) =
                    self.resolve_tablet_key(tablet, &store.schema, pk_bytes, &snap)?
            {
                return Ok(Some(decode_tuple(&store.schema, &raw)?));
            }
            Ok(None)
        };

        if !reverse {
            for (part_bytes, pk_bytes) in ordered.values() {
                if let Some(row) = resolve_row(part_bytes, pk_bytes)? {
                    emitted += 1;
                    if !visit(row)? || limit.is_some_and(|l| emitted >= l) {
                        break;
                    }
                }
            }
        } else {
            for (_, (part_bytes, pk_bytes)) in ordered.iter().rev() {
                if let Some(row) = resolve_row(part_bytes, pk_bytes)? {
                    emitted += 1;
                    if !visit(row)? || limit.is_some_and(|l| emitted >= l) {
                        break;
                    }
                }
            }
        }

        Ok(())
    }

    pub(in crate::coordinator) fn ensure_tx_pending(&self, tx_id: TxId) -> Result<()> {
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

    #[inline]
    fn is_ts_visible(&self, ts: TxId, snap: &Snapshot) -> bool {
        snap.is_visible(ts, |t| self.tx_table.is_committed_ts(t))
    }

    fn resolve_raw_entry(
        &self,
        meta: RowVersionMeta,
        payload: &[u8],
        undo: &UndoLog,
        snap: &Snapshot,
    ) -> KeyVisibility {
        if meta.has_intent() {
            match self.tx_table.status_for_intent(meta.intent_tx) {
                Some(TxState::Committed(commit_ts)) => {
                    if self.is_ts_visible(*commit_ts, snap) {
                        return if meta.is_deleted() {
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
                        return if meta.is_deleted() {
                            KeyVisibility::Deleted
                        } else {
                            KeyVisibility::Visible(payload.to_vec())
                        };
                    }
                }
                Some(TxState::Pending | TxState::Aborted) | None => {}
            }
        } else if self.is_ts_visible(meta.tx_id, snap) {
            return if meta.is_deleted() {
                KeyVisibility::Deleted
            } else {
                KeyVisibility::Visible(payload.to_vec())
            };
        }

        let mut ptr = meta.undo_ptr;
        while ptr != UNDO_PTR_NONE {
            let Some((rec, prev_payload)) = undo.get(ptr) else {
                break;
            };
            if self.is_ts_visible(rec.prev_tx_id, snap) {
                return if rec.prev_deleted {
                    KeyVisibility::Deleted
                } else {
                    KeyVisibility::Visible(prev_payload.to_vec())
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

    pub(in crate::coordinator) fn scan_store_raw_visible(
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
                        let k = page.pk_key(r);
                        if decided.contains_key(k) {
                            continue;
                        }
                        if page.all_visible || self.is_ts_visible(page.row_tx_id(r), snap) {
                            decided.insert(k.to_vec(), Some(page.decode_row(&store.schema, r)));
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
        let start = if prefix.is_empty() {
            None
        } else {
            Some(prefix)
        };
        if tablet.delta.overlay.is_empty() && tablet.cold.is_none() {
            let mut out = Vec::new();
            for (k, meta, payload) in tablet.hot.scan_raw_range(start, end) {
                if let KeyVisibility::Visible(raw) =
                    self.resolve_raw_entry(meta, payload, &tablet.undo, snap)
                {
                    out.push((k.to_vec(), raw));
                }
            }
            return Ok(out);
        }

        let mut decided: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();

        for (k, meta, payload) in tablet.hot.scan_raw_range(start, end) {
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

        if !tablet.delta.overlay.is_empty() {
            for (k, meta, payload) in tablet.delta.overlay.scan_raw_range(start, end) {
                if decided.contains_key(k) {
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
                    break;
                }
                let start_r = if prefix.is_empty() || page.min_pk.as_slice() >= prefix {
                    0
                } else {
                    let mut lo = 0usize;
                    let mut hi = page.row_count;
                    while lo < hi {
                        let mid = lo + ((hi - lo) >> 1);
                        if page.pk_key(mid) < prefix {
                            lo = mid + 1;
                        } else {
                            hi = mid;
                        }
                    }
                    lo
                };
                for r in start_r..page.row_count {
                    let k = page.pk_key(r);
                    if let Some(end_k) = end
                        && k >= end_k
                    {
                        break;
                    }
                    if decided.contains_key(k) {
                        continue;
                    }
                    if page.all_visible || self.is_ts_visible(page.row_tx_id(r), snap) {
                        buf.clear();
                        page.encode_row_tuple(schema, r, &mut buf)?;
                        decided.insert(k.to_vec(), Some(buf.clone()));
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
        for (k, meta, payload) in tree.scan_raw_range(Some(prefix), end) {
            if let KeyVisibility::Visible(raw) = self.resolve_raw_entry(meta, payload, undo, snap) {
                out.push((k.to_vec(), raw));
            }
        }
        out
    }
}

#[inline]
fn key_in_range(key: &[u8], start: &[u8], end: Option<&[u8]>) -> bool {
    let ge_lo = key >= start;
    let lt_hi = end.is_none_or(|e| key < e);
    ge_lo && lt_hi
}

pub(super) fn extract_key_bytes(cols: &[u16], row: &[Value]) -> (Vec<u8>, bool) {
    extract_index_key_bytes(cols, &[], row)
}

#[inline]
pub(super) fn concat_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out
}

pub(super) fn build_global_index_schema(base: &TableSchema, idx: &IndexDef) -> TableSchema {
    let cols = vec![ColDef::new("pk_ref", ColType::Bytes, false)];
    TableSchema::new(
        TableId(GLOBAL_INDEX_TABLE_MASK | idx.id.0),
        base.tenant_id,
        base.db_id,
        format!("__gidx_{}_{}", base.name, idx.name),
        cols,
        vec![0],
        zenon_core::PartitionSpec::pure_range(),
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
