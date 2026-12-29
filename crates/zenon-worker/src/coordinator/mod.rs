mod fast_path;
mod mvcc;
pub use mvcc::TxIndexRangeScan;
mod two_pc;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use hashbrown::{HashMap, HashSet};
use zenon_core::{
    BucketId, IndexDef, IndexId, IndexKind, Lsn, RaftTerm, Result, StorageEnv, TableId,
    TableSchema, TabletId, TxId, Value, ZenonError,
};
use zenon_storage::{
    CowSnapshotManifest, DEFAULT_MAX_TABLET_PAGES, HotBTree, PreAggregates, Snapshot, TableStore,
    UndoLog,
};
use zenon_wal::{CoreWal, WalConfig, WalRecord};

use crate::hlc::HlcClock;
use crate::rollup::{RollupDef, RollupStore};
use crate::tx_table::{ParticipantKey, TxTable};

#[cfg(test)]
pub(crate) use two_pc::encode_wal_intent_payload;

use mvcc::{
    build_global_index_schema, concat_bytes, encode_global_index_tuple, encode_index_ref,
    extract_key_bytes,
};

pub(super) const GLOBAL_INDEX_TABLE_MASK: u32 = 0x8000_0000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MaintenanceReport {
    pub repacked_tablets: usize,
    pub coalesced_pairs: usize,
    pub wal_reclaimed_segments: usize,
    pub undo_gc_records: usize,
}

#[derive(Debug, Clone)]
pub struct PreEncodedPutRow {
    pub part_bytes: Vec<u8>,
    pub pk_bytes: Vec<u8>,
    pub row: Vec<Value>,
    pub tuple_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub(super) enum WriteOp {
    Put {
        part_bytes: Vec<u8>,
        row: Vec<Value>,
        tuple_bytes: Vec<u8>,
    },
    Delete {
        part_bytes: Vec<u8>,
    },
}

#[derive(Debug, Default, Clone)]
pub struct TxWriteSet {
    pub(super) ops: BTreeMap<(TableId, Vec<u8>), WriteOp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplicatedRowOp {
    Put {
        table_id: TableId,
        part_bytes: Vec<u8>,
        pk_bytes: Vec<u8>,
        tuple_bytes: Vec<u8>,
    },
    Delete {
        table_id: TableId,
        part_bytes: Vec<u8>,
        pk_bytes: Vec<u8>,
    },
}

#[derive(Debug, Clone)]
pub(super) enum LocalIndexOp {
    Put {
        index_id: IndexId,
        bucket_id: BucketId,
        key: Vec<u8>,
        payload: Vec<u8>,
    },
    Delete {
        index_id: IndexId,
        bucket_id: BucketId,
        key: Vec<u8>,
    },
}

#[derive(Debug, Clone)]
pub(super) struct RowDelta {
    pub(super) table_id: TableId,
    pub(super) old_row: Option<Vec<Value>>,
    pub(super) new_row: Option<Vec<Value>>,
}

#[derive(Debug, Clone)]
pub(super) struct StagedTxContext {
    pub(super) commit_ts: TxId,
    pub(super) participants: Vec<ParticipantKey>,
    pub(super) participant_lsns: Vec<(ParticipantKey, Lsn)>,
    pub(super) base_deltas: Vec<RowDelta>,
    pub(super) local_index_ops: Vec<LocalIndexOp>,
    pub(super) touched_tablets: Vec<(TableId, TabletId)>,
}

pub(super) enum KeyVisibility {
    Visible(Vec<u8>),
    Deleted,
    NotFound,
}

pub(super) struct PreparedIntent {
    pub(super) participant: ParticipantKey,
    pub(super) part_bytes: Vec<u8>,
    pub(super) value: Option<Vec<u8>>,
    pub(super) raft_term: RaftTerm,
}

pub(super) struct DecodedWalIntent {
    pub(super) table_id: TableId,
    pub(super) index_id: Option<IndexId>,
    pub(super) commit_ts: TxId,
    pub(super) part_bytes: Vec<u8>,
    pub(super) key: Vec<u8>,
    pub(super) value: Option<Vec<u8>>,
}

pub(super) struct DecodedWalStage {
    pub(super) commit_ts: TxId,
    pub(super) participants: Vec<ParticipantKey>,
}

pub(super) struct BaseTableOp {
    pub(super) table_id: TableId,
    pub(super) tablet_id: TabletId,
    pub(super) part_bytes: Vec<u8>,
    pub(super) pk_bytes: Vec<u8>,
    pub(super) tuple_bytes: Option<Vec<u8>>,
}

pub(super) struct GlobalIndexOp {
    pub(super) table_id: TableId,
    pub(super) index_id: IndexId,
    pub(super) tablet_id: TabletId,
    pub(super) part_bytes: Vec<u8>,
    pub(super) key: Vec<u8>,
    pub(super) tuple_bytes: Option<Vec<u8>>,
}

pub(super) struct CommitPlan {
    pub(super) base_ops: Vec<BaseTableOp>,
    pub(super) global_index_ops: Vec<GlobalIndexOp>,
    pub(super) local_index_ops: Vec<LocalIndexOp>,
    pub(super) base_deltas: Vec<RowDelta>,
    pub(super) touched_base_tablets: BTreeSet<(TableId, TabletId)>,
    pub(super) has_global_index_ops: bool,
}

pub struct TxManager<E: StorageEnv> {
    pub(super) wal: CoreWal<E>,
    pub(super) hlc: HlcClock,
    pub(super) tx_table: TxTable,
    pub(super) tables: HashMap<TableId, TableStore>,
    pub(super) global_indexes: HashMap<IndexId, TableStore>,
    pub(super) local_indexes: HashMap<(IndexId, BucketId), HotBTree>,
    pub(super) local_index_undos: HashMap<(IndexId, BucketId), UndoLog>,
    pub(super) index_defs: HashMap<IndexId, IndexDef>,
    pub(super) rollups: HashMap<String, RollupStore>,
    pub(super) write_sets: HashMap<TxId, TxWriteSet>,
    pub(super) staged_contexts: HashMap<TxId, StagedTxContext>,
    pub(super) next_snapshot_id: u64,
    pub(super) default_max_pages: usize,
    pub(super) single_tablet_commits: u64,
    pub(super) parallel_2pc_commits: u64,
    pub(super) recovered_box_records: Vec<WalRecord>,
}

impl<E: StorageEnv> TxManager<E> {
    pub fn open(env: E, wal_dir: impl Into<PathBuf>, wal_cfg: WalConfig) -> Result<Self> {
        let wall_ms = env.wall_unix_us() / 1_000;
        let wal = CoreWal::open(env, wal_dir, wal_cfg)?;
        Ok(Self::from_wal(wal, wall_ms))
    }

    pub(super) fn from_wal(wal: CoreWal<E>, wall_us: u64) -> Self {
        Self {
            wal,
            hlc: HlcClock::new(wall_us),
            tx_table: TxTable::new(),
            tables: HashMap::new(),
            global_indexes: HashMap::new(),
            local_indexes: HashMap::new(),
            local_index_undos: HashMap::new(),
            index_defs: HashMap::new(),
            rollups: HashMap::new(),
            write_sets: HashMap::new(),
            staged_contexts: HashMap::new(),
            next_snapshot_id: 1,
            default_max_pages: DEFAULT_MAX_TABLET_PAGES,
            single_tablet_commits: 0,
            parallel_2pc_commits: 0,
            recovered_box_records: Vec::new(),
        }
    }

    #[inline(always)]
    pub fn wal(&self) -> &CoreWal<E> {
        &self.wal
    }

    #[inline(always)]
    pub fn wal_mut(&mut self) -> &mut CoreWal<E> {
        &mut self.wal
    }

    #[inline(always)]
    pub fn hlc(&self) -> &HlcClock {
        &self.hlc
    }

    #[inline(always)]
    pub fn tx_table(&self) -> &TxTable {
        &self.tx_table
    }

    #[inline(always)]
    pub fn table(&self, table_id: TableId) -> Option<&TableStore> {
        self.tables.get(&table_id)
    }

    #[inline(always)]
    pub fn table_mut(&mut self, table_id: TableId) -> Option<&mut TableStore> {
        self.tables.get_mut(&table_id)
    }

    #[inline(always)]
    pub fn take_recovered_box_records(&mut self) -> Vec<WalRecord> {
        std::mem::take(&mut self.recovered_box_records)
    }

    pub fn reclaim_box_wal_before(&mut self, checkpoints: &[(TabletId, Lsn)]) -> Result<usize> {
        if checkpoints.is_empty() {
            return Ok(0);
        }
        self.wal.gc_before(checkpoints)
    }

    #[inline(always)]
    pub fn rollup(&self, name: &str) -> Option<&RollupStore> {
        self.rollups.get(name)
    }

    #[inline(always)]
    pub fn single_tablet_commits(&self) -> u64 {
        self.single_tablet_commits
    }

    #[inline(always)]
    pub fn parallel_2pc_commits(&self) -> u64 {
        self.parallel_2pc_commits
    }

    pub fn into_env(self) -> E {
        self.wal.into_env()
    }

    pub fn close(self) -> Result<E> {
        self.wal.close()
    }

    pub fn create_table(&mut self, mut schema: TableSchema) -> Result<()> {
        if self.tables.contains_key(&schema.id) {
            return Err(ZenonError::DuplicateKey(format!(
                "table {} already exists",
                schema.id.0
            )));
        }
        let declared_indexes = std::mem::take(&mut schema.indexes);
        let store = TableStore::new(schema, self.default_max_pages);
        let table_id = store.schema.id;
        self.tables.insert(table_id, store);
        for idx in declared_indexes {
            self.create_index(idx)?;
        }
        Ok(())
    }

    pub fn alter_table_schema(
        &mut self,
        table_id: TableId,
        new_schema: TableSchema,
        added_default: Option<zenon_core::Value>,
    ) -> Result<()> {
        let Some(store) = self.tables.get_mut(&table_id) else {
            return Err(ZenonError::NotFound(format!("table {}", table_id.0)));
        };
        let old_schema = store.schema.clone();
        struct AlterWalPut {
            tablet_id: TabletId,
            term: RaftTerm,
            part: Vec<u8>,
            pk: Vec<u8>,
            tuple: Vec<u8>,
        }
        let mut wal_puts: Vec<AlterWalPut> = Vec::new();
        if let Some(fill) = added_default {
            for tablet in store.tablets_iter_mut() {
                let tid = tablet.id;
                let term = tablet.raft_term;
                tablet
                    .delta
                    .overlay
                    .transform_live_payloads(|key, raw, out| {
                        let mut row = zenon_core::decode_tuple(&old_schema, raw)?;
                        row.push(fill.clone());
                        zenon_core::encode_tuple_into(&new_schema, &row, out)?;
                        let (part, _) =
                            extract_key_bytes(&new_schema.layout.partition_cols, &row);
                        wal_puts.push(AlterWalPut {
                            tablet_id: tid,
                            term,
                            part,
                            pk: key.to_vec(),
                            tuple: out.clone(),
                        });
                        Ok(())
                    })?;
                tablet.hot.transform_live_payloads(|key, raw, out| {
                    let mut row = zenon_core::decode_tuple(&old_schema, raw)?;
                    row.push(fill.clone());
                    zenon_core::encode_tuple_into(&new_schema, &row, out)?;
                    let (part, _) =
                        extract_key_bytes(&new_schema.layout.partition_cols, &row);
                    wal_puts.push(AlterWalPut {
                        tablet_id: tid,
                        term,
                        part,
                        pk: key.to_vec(),
                        tuple: out.clone(),
                    });
                    Ok(())
                })?;
                tablet.undo.transform_live_payloads(|raw, out| {
                    let mut row = zenon_core::decode_tuple(&old_schema, raw)?;
                    row.push(fill.clone());
                    zenon_core::encode_tuple_into(&new_schema, &row, out)
                })?;
            }
        }
        store.schema = new_schema;
        if !wal_puts.is_empty() {
            let commit_ts = self.hlc.next_ts(self.wal.env().wall_unix_us() / 1_000);
            let mut lsns: Vec<(TabletId, Lsn)> = Vec::with_capacity(wal_puts.len());
            for put in &wal_puts {
                let rec = WalRecord {
                    kind: zenon_wal::WalRecordKind::Put,
                    tablet_id: wal_tablet_id(table_id, None, put.tablet_id),
                    raft_term: put.term,
                    tablet_lsn: Lsn(0),
                    tx_id: commit_ts,
                    payload: zenon_storage::encode_wal_put_payload(
                        table_id, &put.part, &put.pk, &put.tuple,
                    ),
                };
                let lsn = self.wal.append_record(&rec);
                lsns.push((put.tablet_id, lsn));
            }
            self.wal.flush_group_commit(true)?;
            self.tx_table.commit(commit_ts, commit_ts);
            if let Some(store) = self.tables.get_mut(&table_id) {
                for (tid, lsn) in lsns {
                    if let Some(tablet) = store.tablet_mut(tid) {
                        tablet.last_lsn = tablet.last_lsn.max(lsn);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn table_has_any_live_row(&mut self, table_id: TableId) -> Result<bool> {
        let tx = self.begin_tx();
        let rows = self.tx_scan_table(tx, table_id)?;
        let _ = self.abort_tx(tx);
        Ok(!rows.is_empty())
    }

    pub fn table_col_has_null(&mut self, table_id: TableId, col_idx: usize) -> Result<bool> {
        let tx = self.begin_tx();
        let rows = self.tx_scan_table(tx, table_id)?;
        let _ = self.abort_tx(tx);
        Ok(rows
            .iter()
            .any(|(_, r)| r.get(col_idx).is_none_or(zenon_core::Value::is_null)))
    }

    pub fn tx_clone_write_set(&self, tx_id: TxId) -> Option<TxWriteSet> {
        self.write_sets.get(&tx_id).cloned()
    }

    pub fn tx_restore_write_set(&mut self, tx_id: TxId, ws: Option<TxWriteSet>) {
        match ws {
            Some(saved) => {
                self.write_sets.insert(tx_id, saved);
            }
            None => {
                self.write_sets.remove(&tx_id);
            }
        }
    }

    pub fn drop_table(&mut self, table_id: TableId) -> Result<()> {
        let Some(store) = self.tables.remove(&table_id) else {
            return Err(ZenonError::NotFound(format!("table {}", table_id.0)));
        };
        for idx in store.schema.indexes {
            self.index_defs.remove(&idx.id);
            match idx.kind {
                IndexKind::Global => {
                    self.global_indexes.remove(&idx.id);
                }
                IndexKind::Local => {
                    for b in 0..store.buckets.len() {
                        self.local_indexes.remove(&(idx.id, BucketId(b as u16)));
                        self.local_index_undos.remove(&(idx.id, BucketId(b as u16)));
                    }
                }
            }
        }
        self.rollups.retain(|_, r| r.def().table_id != table_id);
        Ok(())
    }

    pub fn create_index(&mut self, index: IndexDef) -> Result<()> {
        if self.index_defs.contains_key(&index.id) {
            return Err(ZenonError::DuplicateKey(format!(
                "index {} already exists",
                index.id.0
            )));
        }
        let (schema_clone, bucket_count, existing_rows) = {
            let store = self
                .tables
                .get(&index.table_id)
                .ok_or_else(|| ZenonError::NotFound(format!("table {}", index.table_id.0)))?;
            for &c in &index.cols {
                if (c as usize) >= store.schema.cols.len() {
                    return Err(ZenonError::InvalidArg(format!(
                        "index column {} out of bounds",
                        c
                    )));
                }
            }
            let snap = Snapshot {
                read_ts: TxId(u64::MAX),
                active_txs: Vec::new(),
            };
            let rows = self.scan_store_raw_visible(store, &snap)?;
            (store.schema.clone(), store.buckets.len(), rows)
        };

        let backfill_ts = self.hlc.next_ts(self.wal.env().wall_unix_us() / 1_000);
        match index.kind {
            IndexKind::Global => {
                let idx_schema = build_global_index_schema(&schema_clone, &index);
                let mut idx_store = TableStore::new(idx_schema, self.default_max_pages);
                let mut seen_unique: HashSet<Vec<u8>> = HashSet::new();
                for (pk_bytes, row) in &existing_rows {
                    if !index.matches_row(row) {
                        continue;
                    }
                    let (idx_prefix, has_null) =
                        zenon_core::extract_index_key_bytes(&index.cols, &index.col_desc, row);
                    if index.unique && !has_null && !seen_unique.insert(idx_prefix.clone()) {
                        return Err(ZenonError::DuplicateKey(format!(
                            "duplicate key in unique index '{}'",
                            index.name
                        )));
                    }
                    let part_bytes = extract_key_bytes(&schema_clone.layout.partition_cols, row).0;
                    let full_key = concat_bytes(&idx_prefix, pk_bytes);
                    let tuple =
                        encode_global_index_tuple(&idx_store.schema, &part_bytes, pk_bytes)?;
                    idx_store.put(&idx_prefix, full_key, tuple, backfill_ts)?;
                }
                self.global_indexes.insert(index.id, idx_store);
            }
            IndexKind::Local => {
                let mut bucket_trees: HashMap<BucketId, (HotBTree, UndoLog)> = HashMap::new();
                for b in 0..bucket_count {
                    bucket_trees.insert(BucketId(b as u16), (HotBTree::new(), UndoLog::new()));
                }
                let mut seen_unique: HashSet<Vec<u8>> = HashSet::new();
                for (pk_bytes, row) in &existing_rows {
                    if !index.matches_row(row) {
                        continue;
                    }
                    let (idx_prefix, has_null) =
                        zenon_core::extract_index_key_bytes(&index.cols, &index.col_desc, row);
                    if index.unique && !has_null && !seen_unique.insert(idx_prefix.clone()) {
                        return Err(ZenonError::DuplicateKey(format!(
                            "duplicate key in unique local index '{}'",
                            index.name
                        )));
                    }
                    let part_bytes = extract_key_bytes(&schema_clone.layout.partition_cols, row).0;
                    let bucket = self
                        .tables
                        .get(&index.table_id)
                        .unwrap()
                        .bucket_for_partition_key(&part_bytes);
                    let full_key = concat_bytes(&idx_prefix, pk_bytes);
                    let ref_bytes = encode_index_ref(&part_bytes, pk_bytes);
                    let (tree, undo) = bucket_trees.get_mut(&bucket).unwrap();
                    tree.put_version(&full_key, &ref_bytes, backfill_ts, undo)?;
                }
                for (b, (tree, undo)) in bucket_trees {
                    self.local_indexes.insert((index.id, b), tree);
                    self.local_index_undos.insert((index.id, b), undo);
                }
            }
        }

        self.index_defs.insert(index.id, index.clone());
        self.tables
            .get_mut(&index.table_id)
            .unwrap()
            .schema
            .indexes
            .push(index);
        Ok(())
    }

    pub fn drop_index(&mut self, index_id: IndexId) -> Result<()> {
        let Some(def) = self.index_defs.remove(&index_id) else {
            return Err(ZenonError::NotFound(format!("index {}", index_id.0)));
        };
        if let Some(store) = self.tables.get_mut(&def.table_id) {
            store.schema.indexes.retain(|i| i.id != index_id);
            match def.kind {
                IndexKind::Global => {
                    self.global_indexes.remove(&index_id);
                }
                IndexKind::Local => {
                    for b in 0..store.buckets.len() {
                        self.local_indexes.remove(&(index_id, BucketId(b as u16)));
                        self.local_index_undos
                            .remove(&(index_id, BucketId(b as u16)));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn create_rollup(&mut self, def: RollupDef) -> Result<()> {
        if self.rollups.contains_key(&def.name) {
            return Err(ZenonError::DuplicateKey(format!(
                "rollup '{}' already exists",
                def.name
            )));
        }
        let store = self
            .tables
            .get(&def.table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {}", def.table_id.0)))?;
        for &c in &def.group_cols {
            if (c as usize) >= store.schema.cols.len() {
                return Err(ZenonError::InvalidArg(format!(
                    "rollup group column {} out of bounds",
                    c
                )));
            }
        }
        if let Some(c) = def.agg_col
            && (c as usize) >= store.schema.cols.len()
        {
            return Err(ZenonError::InvalidArg(format!(
                "rollup agg column {} out of bounds",
                c
            )));
        }

        let snap = Snapshot {
            read_ts: TxId(u64::MAX),
            active_txs: Vec::new(),
        };
        let existing_rows = self.scan_store_raw_visible(store, &snap)?;
        let name = def.name.clone();
        let mut rollup = RollupStore::new(def);
        for row in existing_rows.values() {
            rollup.apply_insert(row);
        }
        self.rollups.insert(name, rollup);
        Ok(())
    }

    pub fn query_rollup(&self, name: &str) -> Result<Vec<(Vec<Value>, PreAggregates)>> {
        let rollup = self
            .rollups
            .get(name)
            .ok_or_else(|| ZenonError::NotFound(format!("rollup '{name}'")))?;
        Ok(rollup.query_all())
    }

    pub fn capture_snapshot(&mut self) -> CowSnapshotManifest {
        let snapshot_id = self.next_snapshot_id;
        self.next_snapshot_id += 1;
        let created_at_ns = self.wal.env().now_ns();
        let read_ts = self.hlc.current();

        let mut ids: Vec<TableId> = self.tables.keys().copied().collect();
        ids.sort();
        let stores: Vec<&TableStore> = ids.iter().filter_map(|id| self.tables.get(id)).collect();
        CowSnapshotManifest::capture(snapshot_id, created_at_ns, read_ts, &stores)
    }

    pub fn seal_cold_tablets(&mut self, table_id: TableId) -> Result<usize> {
        let min_active_tx = self.tx_table.min_active_tx();
        let store = self
            .tables
            .get_mut(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {}", table_id.0)))?;
        let tids: Vec<TabletId> = store
            .tablets_iter()
            .filter(|t| {
                (!t.hot.is_empty()
                    || !t.delta.overlay.is_empty()
                    || t.delta.dead_count() > 0
                    || t.cold.is_none())
                    && (min_active_tx.0 == u64::MAX || t.max_mutating_tx().0 < min_active_tx.0)
            })
            .map(|t| t.id)
            .collect();
        let mut sealed = 0usize;
        for tid in tids {
            store.seal_tablet(tid, min_active_tx)?;
            sealed += 1;
        }
        Ok(sealed)
    }

    pub fn seal_single_tablet(&mut self, table_id: TableId, tablet_id: TabletId) -> Result<bool> {
        let min_active_tx = self.tx_table.min_active_tx();
        let Some(store) = self.tables.get_mut(&table_id) else {
            return Ok(false);
        };
        let Some(tablet) = store.tablet(tablet_id) else {
            return Ok(false);
        };
        if (tablet.hot.is_empty()
            && tablet.delta.overlay.is_empty()
            && tablet.delta.dead_count() == 0
            && tablet.cold.is_some())
            || (min_active_tx.0 != u64::MAX && tablet.max_mutating_tx().0 >= min_active_tx.0)
        {
            return Ok(false);
        }
        store.seal_tablet(tablet_id, min_active_tx)?;
        Ok(true)
    }

    pub fn repack_single_tablet(&mut self, table_id: TableId, tablet_id: TabletId) -> Result<bool> {
        let min_active_tx = self.tx_table.min_active_tx();
        let Some(store) = self.tables.get_mut(&table_id) else {
            return Ok(false);
        };
        let schema = store.schema.clone();
        let Some(tablet) = store.tablet_mut(tablet_id) else {
            return Ok(false);
        };
        if tablet.hot.has_unresolved_intents() || tablet.delta.overlay.has_unresolved_intents() {
            return Ok(false);
        }
        Ok(tablet.repack_cold(&schema, min_active_tx)?.is_some())
    }

    pub fn run_shadow_maintenance(&mut self) -> Result<MaintenanceReport> {
        self.run_maintenance_inner(true)
    }

    pub fn run_maintenance_without_wal_gc(&mut self) -> Result<MaintenanceReport> {
        self.run_maintenance_inner(false)
    }

    pub fn reclaim_wal_before(
        &mut self,
        checkpoint_lsn: Lsn,
        persisted_tables: &[TableId],
        persisted_tablets: &[(TableId, TabletId)],
    ) -> Result<usize> {
        if checkpoint_lsn.0 == 0 {
            return Ok(0);
        }
        let table_set: HashSet<u32> = persisted_tables.iter().map(|t| t.0).collect();
        let mut wal_checkpoints: Vec<(TabletId, Lsn)> = Vec::new();
        for wal_tid in self.wal.indexed_tablets() {
            let scope = (wal_tid.0 >> 32) as u32;
            if (scope & GLOBAL_INDEX_TABLE_MASK) == 0 && table_set.contains(&scope) {
                wal_checkpoints.push((wal_tid, checkpoint_lsn));
            }
        }
        for &(table_id, tid) in persisted_tablets {
            if !table_set.contains(&table_id.0) {
                wal_checkpoints.push((wal_tablet_id(table_id, None, tid), checkpoint_lsn));
            }
        }
        if wal_checkpoints.is_empty() {
            return Ok(0);
        }
        self.wal.gc_before(&wal_checkpoints)
    }

    fn run_maintenance_inner(&mut self, gc_wal: bool) -> Result<MaintenanceReport> {
        let min_active_tx = self.tx_table.min_active_tx();
        let mut report = MaintenanceReport::default();
        let mut wal_checkpoints: Vec<(TabletId, Lsn)> = Vec::new();

        for (&table_id, store) in &mut self.tables {
            let schema = store.schema.clone();
            let tids: Vec<TabletId> = store.tablets_iter().map(|t| t.id).collect();
            for tid in tids {
                if let Some(tablet) = store.tablet_mut(tid) {
                    if !tablet.hot.has_unresolved_intents()
                        && !tablet.delta.overlay.has_unresolved_intents()
                        && tablet.repack_cold(&schema, min_active_tx)?.is_some()
                    {
                        report.repacked_tablets += 1;
                    }
                    report.undo_gc_records += tablet.undo.gc_before(min_active_tx);
                    if gc_wal
                        && tablet.cold.is_some()
                        && tablet.hot.is_empty()
                        && tablet.delta.overlay.is_empty()
                        && tablet.delta.dead_count() == 0
                        && tablet.last_lsn.0 > 0
                    {
                        wal_checkpoints.push((wal_tablet_id(table_id, None, tid), tablet.last_lsn));
                    }
                }
            }
            let bucket_count = store.buckets.len();
            for b in 0..bucket_count {
                while store
                    .coalesce_adjacent(BucketId(b as u16), min_active_tx)?
                    .is_some()
                {
                    report.coalesced_pairs += 1;
                }
            }
        }

        for (&index_id, idx_store) in &mut self.global_indexes {
            let schema = idx_store.schema.clone();
            let base_table_id = self
                .index_defs
                .get(&index_id)
                .map_or(idx_store.schema.id, |d| d.table_id);
            let tids: Vec<TabletId> = idx_store.tablets_iter().map(|t| t.id).collect();
            for tid in tids {
                if let Some(tablet) = idx_store.tablet_mut(tid) {
                    if !tablet.hot.has_unresolved_intents()
                        && !tablet.delta.overlay.has_unresolved_intents()
                        && tablet.repack_cold(&schema, min_active_tx)?.is_some()
                    {
                        report.repacked_tablets += 1;
                    }
                    report.undo_gc_records += tablet.undo.gc_before(min_active_tx);
                    if gc_wal
                        && tablet.cold.is_some()
                        && tablet.hot.is_empty()
                        && tablet.delta.overlay.is_empty()
                        && tablet.delta.dead_count() == 0
                        && tablet.last_lsn.0 > 0
                    {
                        wal_checkpoints.push((
                            wal_tablet_id(base_table_id, Some(index_id), tid),
                            tablet.last_lsn,
                        ));
                    }
                }
            }
            let bucket_count = idx_store.buckets.len();
            for b in 0..bucket_count {
                while idx_store
                    .coalesce_adjacent(BucketId(b as u16), min_active_tx)?
                    .is_some()
                {
                    report.coalesced_pairs += 1;
                }
            }
        }

        for undo in self.local_index_undos.values_mut() {
            report.undo_gc_records += undo.gc_before(min_active_tx);
        }

        if gc_wal && !wal_checkpoints.is_empty() {
            report.wal_reclaimed_segments = self.wal.gc_before(&wal_checkpoints)?;
        }

        Ok(report)
    }
}

#[inline(always)]
pub(super) fn wal_tablet_id(
    table_id: TableId,
    index_id: Option<IndexId>,
    tablet_id: TabletId,
) -> TabletId {
    let scope: u64 = match index_id {
        None => table_id.0 as u64,
        Some(idx) => (GLOBAL_INDEX_TABLE_MASK | idx.0) as u64,
    };
    TabletId((scope << 32) | (tablet_id.0 & 0xFFFF_FFFF))
}
