use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::path::PathBuf;

use hashbrown::{HashMap, HashSet};
use zenon_core::{
    BucketId, ColDef, ColType, IndexDef, IndexId, IndexKind, Lsn, PreAggregates, RaftTerm, Result,
    SpscRing, StorageEnv, TX_ID_NONE, TableId, TableSchema, TabletId, TxId, Value, ZenonError,
    decode_tuple, encode_key_into, encode_tuple_into,
};
use zenon_storage::{
    ColdPaxTablet, CowSnapshotManifest, DEFAULT_MAX_TABLET_PAGES, HotBTree, RowVersionMeta,
    Snapshot, TableStore, Tablet, UNDO_PTR_NONE, UndoLog, decode_wal_delete_payload,
    decode_wal_put_payload, encode_wal_delete_payload, encode_wal_put_payload,
};
use zenon_wal::{CoreWal, WalConfig, WalRecord, WalRecordKind};

use crate::hlc::HlcClock;
use crate::rollup::{RollupDef, RollupStore};
use crate::tx_table::{ParticipantKey, TxState, TxTable};

const DEFAULT_INTENT_CHANNELS: usize = 8;
const INTENT_RING_CAPACITY: usize = 1024;
const GLOBAL_INDEX_TABLE_MASK: u32 = 0x8000_0000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MaintenanceReport {
    pub repacked_tablets: usize,
    pub coalesced_pairs: usize,
    pub wal_reclaimed_segments: usize,
    pub undo_gc_records: usize,
}

#[derive(Debug, Clone)]
enum WriteOp {
    Put {
        part_bytes: Vec<u8>,
        row: Vec<Value>,
        tuple_bytes: Vec<u8>,
    },
    Delete {
        part_bytes: Vec<u8>,
    },
}

#[derive(Debug, Default)]
struct TxWriteSet {
    ops: BTreeMap<(TableId, Vec<u8>), WriteOp>,
}

#[derive(Debug, Clone)]
struct IntentMessage {
    table_id: TableId,
    index_id: Option<IndexId>,
    tablet_id: TabletId,
    key: Vec<u8>,
    value: Option<Vec<u8>>,
    commit_ts: TxId,
}

#[derive(Debug, Clone)]
enum LocalIndexOp {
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
struct RowDelta {
    table_id: TableId,
    old_row: Option<Vec<Value>>,
    new_row: Option<Vec<Value>>,
}

#[derive(Debug, Clone)]
struct StagedTxContext {
    commit_ts: TxId,
    participants: Vec<ParticipantKey>,
    participant_lsns: Vec<(ParticipantKey, Lsn)>,
    base_deltas: Vec<RowDelta>,
    local_index_ops: Vec<LocalIndexOp>,
    touched_tablets: Vec<(TableId, TabletId)>,
}

enum KeyVisibility {
    Visible(Vec<u8>),
    Deleted,
    NotFound,
}

struct PreparedIntent {
    participant: ParticipantKey,
    part_bytes: Vec<u8>,
    value: Option<Vec<u8>>,
    raft_term: RaftTerm,
}

struct DecodedWalIntent {
    table_id: TableId,
    index_id: Option<IndexId>,
    commit_ts: TxId,
    part_bytes: Vec<u8>,
    key: Vec<u8>,
    value: Option<Vec<u8>>,
}

struct DecodedWalStage {
    commit_ts: TxId,
    participants: Vec<ParticipantKey>,
}

pub struct TxManager<E: StorageEnv> {
    wal: CoreWal<E>,
    hlc: HlcClock,
    tx_table: TxTable,
    tables: HashMap<TableId, TableStore>,
    global_indexes: HashMap<IndexId, TableStore>,
    local_indexes: HashMap<(IndexId, BucketId), HotBTree>,
    local_index_undos: HashMap<(IndexId, BucketId), UndoLog>,
    index_defs: HashMap<IndexId, IndexDef>,
    rollups: HashMap<String, RollupStore>,
    intent_channels: Vec<SpscRing<IntentMessage>>,
    write_sets: HashMap<TxId, TxWriteSet>,
    staged_contexts: HashMap<TxId, StagedTxContext>,
    next_snapshot_id: u64,
    default_max_pages: usize,
    single_tablet_commits: u64,
    parallel_2pc_commits: u64,
}

impl<E: StorageEnv> TxManager<E> {
    pub fn open(env: E, wal_dir: impl Into<PathBuf>, wal_cfg: WalConfig) -> Result<Self> {
        let wall_ms = env.wall_unix_us() / 1_000;
        let wal = CoreWal::open(env, wal_dir, wal_cfg)?;
        Ok(Self::from_wal(wal, wall_ms))
    }

    pub fn recover(
        env: E,
        wal_dir: impl Into<PathBuf>,
        wal_cfg: WalConfig,
        schemas: Vec<TableSchema>,
    ) -> Result<Self> {
        Self::recover_with_pax(env, wal_dir, wal_cfg, schemas, Lsn(0), Vec::new())
    }

    pub fn recover_with_pax(
        env: E,
        wal_dir: impl Into<PathBuf>,
        wal_cfg: WalConfig,
        schemas: Vec<TableSchema>,
        pax_checkpoint_lsn: Lsn,
        pax_tablets: Vec<(TableId, ColdPaxTablet)>,
    ) -> Result<Self> {
        let wall_ms = env.wall_unix_us() / 1_000;
        let (wal, records) = CoreWal::recover(env, wal_dir, wal_cfg)?;
        let mut mgr = Self::from_wal(wal, wall_ms);

        for schema in schemas {
            mgr.create_table(schema)?;
        }

        let mut pax_by_table: HashMap<TableId, Vec<ColdPaxTablet>> = HashMap::new();
        for (table_id, cold) in pax_tablets {
            pax_by_table.entry(table_id).or_default().push(cold);
        }
        let mut restored_tablets: HashSet<(TableId, TabletId)> = HashSet::new();
        let mut restored_tables: HashSet<TableId> = HashSet::new();
        for (table_id, tablets) in pax_by_table {
            if let Some(store) = mgr.tables.get_mut(&table_id) {
                for cold in &tablets {
                    for page in &cold.pages {
                        for &tx in &page.row_tx_ids {
                            mgr.hlc.advance_to(tx);
                            mgr.tx_table.commit(tx, tx);
                        }
                    }
                }
                let installed = store.install_cold_pax_tablets(tablets, pax_checkpoint_lsn);
                if installed.len() == store.tablet_count() {
                    restored_tables.insert(table_id);
                }
                for tid in installed {
                    restored_tablets.insert((table_id, tid));
                }
            }
        }

        let mut intents_by_tx: HashMap<TxId, Vec<(Lsn, DecodedWalIntent)>> = HashMap::new();
        let mut stages_by_tx: HashMap<TxId, DecodedWalStage> = HashMap::new();
        let mut aborted_txs: HashSet<TxId> = HashSet::new();

        for rec in &records {
            mgr.hlc.advance_to(rec.tx_id);
            match rec.kind {
                WalRecordKind::TxPrepare => {
                    let intent = decode_wal_intent_payload(&rec.payload)?;
                    mgr.hlc.advance_to(intent.commit_ts);
                    intents_by_tx
                        .entry(rec.tx_id)
                        .or_default()
                        .push((rec.tablet_lsn, intent));
                }
                WalRecordKind::TxStage => {
                    let stage = decode_wal_stage_payload(&rec.payload)?;
                    mgr.hlc.advance_to(stage.commit_ts);
                    stages_by_tx.insert(rec.tx_id, stage);
                }
                WalRecordKind::TxAbort => {
                    aborted_txs.insert(rec.tx_id);
                }
                _ => {}
            }
        }

        let mut committed_2pc: HashSet<TxId> = HashSet::new();
        for (&tx_id, stage) in &stages_by_tx {
            if aborted_txs.contains(&tx_id) {
                continue;
            }
            let Some(tx_intents) = intents_by_tx.get(&tx_id) else {
                continue;
            };
            let present: HashSet<(&TableId, &Option<IndexId>, &[u8])> = tx_intents
                .iter()
                .filter(|(_, i)| i.commit_ts == stage.commit_ts)
                .map(|(_, i)| (&i.table_id, &i.index_id, i.key.as_slice()))
                .collect();
            let all_present = stage
                .participants
                .iter()
                .all(|p| present.contains(&(&p.table_id, &p.index_id, p.key.as_slice())));
            if all_present {
                committed_2pc.insert(tx_id);
            }
        }

        for rec in &records {
            match rec.kind {
                WalRecordKind::Put => {
                    let put = decode_wal_put_payload(&rec.payload)?;
                    if let Some(store) = mgr.tables.get_mut(&put.table_id) {
                        let skip = pax_checkpoint_lsn.0 > 0
                            && rec.tablet_lsn <= pax_checkpoint_lsn
                            && (restored_tables.contains(&put.table_id)
                                || restored_tablets.contains(&(
                                    put.table_id,
                                    store.route_tablet(put.partition_key, put.pk_bytes),
                                )));
                        if skip {
                            mgr.hlc.advance_to(rec.tx_id);
                            continue;
                        }
                        let tid = store.put(
                            put.partition_key,
                            put.pk_bytes.to_vec(),
                            put.tuple_bytes.to_vec(),
                            rec.tx_id,
                        )?;
                        if let Some(t) = store.tablet_mut(tid) {
                            t.last_lsn = t.last_lsn.max(rec.tablet_lsn);
                            t.raft_term = t.raft_term.max(rec.raft_term);
                        }
                        let _ = store.check_and_split(tid);
                        mgr.hlc.advance_to(rec.tx_id);
                        mgr.tx_table.commit(rec.tx_id, rec.tx_id);
                    }
                }
                WalRecordKind::Delete => {
                    let del = decode_wal_delete_payload(&rec.payload)?;
                    if let Some(store) = mgr.tables.get_mut(&del.table_id) {
                        let skip = pax_checkpoint_lsn.0 > 0
                            && rec.tablet_lsn <= pax_checkpoint_lsn
                            && (restored_tables.contains(&del.table_id)
                                || restored_tablets.contains(&(
                                    del.table_id,
                                    store.route_tablet(del.partition_key, del.pk_bytes),
                                )));
                        if skip {
                            mgr.hlc.advance_to(rec.tx_id);
                            continue;
                        }
                        let (tid, _) = store.delete(del.partition_key, del.pk_bytes, rec.tx_id)?;
                        if let Some(t) = store.tablet_mut(tid) {
                            t.last_lsn = t.last_lsn.max(rec.tablet_lsn);
                            t.raft_term = t.raft_term.max(rec.raft_term);
                        }
                        mgr.hlc.advance_to(rec.tx_id);
                        mgr.tx_table.commit(rec.tx_id, rec.tx_id);
                    }
                }
                WalRecordKind::TxStage => {
                    if !committed_2pc.contains(&rec.tx_id) {
                        continue;
                    }
                    let Some(stage) = stages_by_tx.get(&rec.tx_id) else {
                        continue;
                    };
                    let commit_ts = stage.commit_ts;
                    if let Some(tx_intents) = intents_by_tx.get(&rec.tx_id) {
                        for (lsn, intent) in tx_intents {
                            if intent.commit_ts != commit_ts {
                                continue;
                            }
                            match intent.index_id {
                                None => {
                                    if let Some(store) = mgr.tables.get_mut(&intent.table_id) {
                                        let skip = pax_checkpoint_lsn.0 > 0
                                            && rec.tablet_lsn <= pax_checkpoint_lsn
                                            && (restored_tables.contains(&intent.table_id)
                                                || restored_tablets.contains(&(
                                                    intent.table_id,
                                                    store.route_tablet(
                                                        &intent.part_bytes,
                                                        &intent.key,
                                                    ),
                                                )));
                                        if skip {
                                            continue;
                                        }
                                        let tid = match &intent.value {
                                            Some(val) => store.put(
                                                &intent.part_bytes,
                                                intent.key.clone(),
                                                val.clone(),
                                                commit_ts,
                                            )?,
                                            None => {
                                                store
                                                    .delete(
                                                        &intent.part_bytes,
                                                        &intent.key,
                                                        commit_ts,
                                                    )?
                                                    .0
                                            }
                                        };
                                        if let Some(t) = store.tablet_mut(tid) {
                                            t.last_lsn = t.last_lsn.max(*lsn);
                                        }
                                        let _ = store.check_and_split(tid);
                                    }
                                }
                                Some(idx_id) => {
                                    if let Some(idx_store) = mgr.global_indexes.get_mut(&idx_id) {
                                        let tid = match &intent.value {
                                            Some(val) => idx_store.put(
                                                &intent.part_bytes,
                                                intent.key.clone(),
                                                val.clone(),
                                                commit_ts,
                                            )?,
                                            None => {
                                                idx_store
                                                    .delete(
                                                        &intent.part_bytes,
                                                        &intent.key,
                                                        commit_ts,
                                                    )?
                                                    .0
                                            }
                                        };
                                        if let Some(t) = idx_store.tablet_mut(tid) {
                                            t.last_lsn = t.last_lsn.max(*lsn);
                                        }
                                        let _ = idx_store.check_and_split(tid);
                                    }
                                }
                            }
                        }
                    }
                    mgr.hlc.advance_to(rec.tx_id);
                    mgr.hlc.advance_to(commit_ts);
                    mgr.tx_table.commit(rec.tx_id, commit_ts);
                }
                _ => {}
            }
        }

        mgr.rebuild_local_indexes()?;
        Ok(mgr)
    }

    fn from_wal(wal: CoreWal<E>, wall_us: u64) -> Self {
        let mut intent_channels = Vec::with_capacity(DEFAULT_INTENT_CHANNELS);
        for _ in 0..DEFAULT_INTENT_CHANNELS {
            intent_channels.push(SpscRing::with_capacity(INTENT_RING_CAPACITY));
        }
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
            intent_channels,
            write_sets: HashMap::new(),
            staged_contexts: HashMap::new(),
            next_snapshot_id: 1,
            default_max_pages: DEFAULT_MAX_TABLET_PAGES,
            single_tablet_commits: 0,
            parallel_2pc_commits: 0,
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
                    let (idx_prefix, has_null) = extract_key_bytes(&index.cols, row);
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
                    let (idx_prefix, has_null) = extract_key_bytes(&index.cols, row);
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
                    tree.put_version(full_key, ref_bytes, backfill_ts, undo)?;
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

    pub fn begin_tx(&mut self) -> TxId {
        let tx_id = self.hlc.next_ts(self.wal.env().wall_unix_us() / 1_000);
        self.tx_table.begin(tx_id);
        self.write_sets.insert(tx_id, TxWriteSet::default());
        tx_id
    }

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

    pub fn tx_pre_aggregates(
        &self,
        tx_id: TxId,
        table_id: TableId,
        col_idx: usize,
    ) -> Option<PreAggregates> {
        let store = self.tables.get(&table_id)?;
        if col_idx >= store.schema.cols.len() {
            return None;
        }
        if let Some(ws) = self.write_sets.get(&tx_id)
            && ws.ops.keys().any(|(tid, _)| *tid == table_id)
        {
            return None;
        }

        let mut combined = PreAggregates::default();
        let mut any_tablet = false;
        for tablet in store.tablets_iter() {
            any_tablet = true;
            if !tablet.hot.is_empty()
                || tablet.delta.dead_count() > 0
                || !tablet.delta.overlay.is_empty()
            {
                return None;
            }
            let cold = tablet.cold.as_ref()?;
            if !cold.all_visible {
                return None;
            }
            combined.merge(&cold.tablet_pre_aggregates[col_idx]);
        }
        if !any_tablet {
            return None;
        }
        Some(combined)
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

    pub fn stage_tx(&mut self, tx_id: TxId) -> Result<TxId> {
        self.ensure_tx_pending(tx_id)?;
        let ws = self.write_sets.remove(&tx_id).unwrap_or_default();
        if ws.ops.is_empty() {
            let commit_ts = self.hlc.next_ts(self.wal.env().wall_unix_us() / 1_000);
            self.tx_table.commit(tx_id, commit_ts);
            return Ok(commit_ts);
        }

        let plan = match self.validate_and_plan_commit(tx_id, &ws) {
            Ok(p) => p,
            Err(e) => {
                self.tx_table.abort(tx_id);
                return Err(e);
            }
        };

        let commit_ts = self.hlc.next_ts(self.wal.env().wall_unix_us() / 1_000);
        self.execute_stage_2pc(tx_id, commit_ts, plan, true)
    }

    pub fn resolve_staged_tx(&mut self, tx_id: TxId) -> Result<TxId> {
        let Some(ctx) = self.staged_contexts.remove(&tx_id) else {
            if let Some(TxState::Committed(ts)) = self.tx_table.status(tx_id) {
                return Ok(*ts);
            }
            return Err(ZenonError::NotFound(format!(
                "staged tx {} not found",
                tx_id.0
            )));
        };

        let commit_ts = ctx.commit_ts;
        self.tx_table.commit(tx_id, commit_ts);

        for (p, lsn) in &ctx.participant_lsns {
            match p.index_id {
                None => {
                    if let Some(store) = self.tables.get_mut(&p.table_id)
                        && let Some(tablet) = store.tablet_mut(p.tablet_id)
                    {
                        resolve_tablet_intent_commit(tablet, &p.key, commit_ts)?;
                        tablet.last_lsn = tablet.last_lsn.max(*lsn);
                    }
                }
                Some(idx_id) => {
                    if let Some(idx_store) = self.global_indexes.get_mut(&idx_id)
                        && let Some(tablet) = idx_store.tablet_mut(p.tablet_id)
                    {
                        resolve_tablet_intent_commit(tablet, &p.key, commit_ts)?;
                        tablet.last_lsn = tablet.last_lsn.max(*lsn);
                    }
                }
            }
        }

        self.apply_local_index_ops(&ctx.local_index_ops, commit_ts)?;
        self.apply_rollup_deltas(&ctx.base_deltas);

        for (table_id, tablet_id) in ctx.touched_tablets {
            if let Some(store) = self.tables.get_mut(&table_id) {
                let _ = store.check_and_split(tablet_id);
            }
        }

        self.parallel_2pc_commits += 1;
        Ok(commit_ts)
    }

    pub fn commit_tx(&mut self, tx_id: TxId) -> Result<TxId> {
        self.commit_tx_with_sync(tx_id, true)
    }

    pub fn commit_tx_deferred(&mut self, tx_id: TxId) -> Result<TxId> {
        self.commit_tx_with_sync(tx_id, false)
    }

    fn commit_tx_with_sync(&mut self, tx_id: TxId, sync_wal: bool) -> Result<TxId> {
        if self.staged_contexts.contains_key(&tx_id) {
            return self.resolve_staged_tx(tx_id);
        }
        self.ensure_tx_pending(tx_id)?;
        let ws = self.write_sets.remove(&tx_id).unwrap_or_default();
        if ws.ops.is_empty() {
            let commit_ts = self.hlc.next_ts(self.wal.env().wall_unix_us() / 1_000);
            self.tx_table.commit(tx_id, commit_ts);
            return Ok(commit_ts);
        }

        let plan = match self.validate_and_plan_commit(tx_id, &ws) {
            Ok(p) => p,
            Err(e) => {
                self.tx_table.abort(tx_id);
                return Err(e);
            }
        };

        let commit_ts = self.hlc.next_ts(self.wal.env().wall_unix_us() / 1_000);

        if plan.touched_base_tablets.len() == 1 && !plan.has_global_index_ops {
            let mut applied_lsns: Vec<(TableId, TabletId, Lsn)> =
                Vec::with_capacity(plan.base_ops.len());
            for op in &plan.base_ops {
                let store = self.tables.get(&op.table_id).unwrap();
                let tablet = store.tablet(op.tablet_id).unwrap();
                let wal_tid = wal_tablet_id(op.table_id, None, op.tablet_id);
                let rec = match &op.tuple_bytes {
                    Some(tuple) => WalRecord {
                        kind: WalRecordKind::Put,
                        tablet_id: wal_tid,
                        raft_term: tablet.raft_term,
                        tablet_lsn: Lsn(0),
                        tx_id: commit_ts,
                        payload: encode_wal_put_payload(
                            op.table_id,
                            &op.part_bytes,
                            &op.pk_bytes,
                            tuple,
                        ),
                    },
                    None => WalRecord {
                        kind: WalRecordKind::Delete,
                        tablet_id: wal_tid,
                        raft_term: tablet.raft_term,
                        tablet_lsn: Lsn(0),
                        tx_id: commit_ts,
                        payload: encode_wal_delete_payload(
                            op.table_id,
                            &op.part_bytes,
                            &op.pk_bytes,
                        ),
                    },
                };
                let lsn = self.wal.append_record(&rec);
                applied_lsns.push((op.table_id, op.tablet_id, lsn));
            }
            if sync_wal {
                self.wal.flush_group_commit(true)?;
            }

            for (op, (_, _, lsn)) in plan.base_ops.into_iter().zip(applied_lsns) {
                let store = self.tables.get_mut(&op.table_id).unwrap();
                let tablet = store.tablet_mut(op.tablet_id).unwrap();
                match op.tuple_bytes {
                    Some(tuple) => tablet.put(op.pk_bytes, tuple, commit_ts)?,
                    None => {
                        tablet.delete(&op.pk_bytes, commit_ts)?;
                    }
                }
                tablet.last_lsn = tablet.last_lsn.max(lsn);
            }

            self.apply_local_index_ops(&plan.local_index_ops, commit_ts)?;
            self.tx_table.commit(tx_id, commit_ts);
            self.apply_rollup_deltas(&plan.base_deltas);

            for (table_id, tablet_id) in plan.touched_base_tablets {
                if let Some(store) = self.tables.get_mut(&table_id) {
                    let _ = store.check_and_split(tablet_id);
                }
            }

            self.single_tablet_commits += 1;
            return Ok(commit_ts);
        }

        self.execute_stage_2pc(tx_id, commit_ts, plan, sync_wal)?;
        self.resolve_staged_tx(tx_id)
    }

    pub fn abort_tx(&mut self, tx_id: TxId) -> Result<()> {
        self.write_sets.remove(&tx_id);

        if let Some(ctx) = self.staged_contexts.remove(&tx_id) {
            for p in &ctx.participants {
                self.rollback_participant_intent(p, ctx.commit_ts, tx_id)?;
            }
            if let Some(first) = ctx.participants.first() {
                let rec = WalRecord {
                    kind: WalRecordKind::TxAbort,
                    tablet_id: wal_tablet_id(first.table_id, first.index_id, first.tablet_id),
                    raft_term: RaftTerm(0),
                    tablet_lsn: Lsn(0),
                    tx_id,
                    payload: Vec::new(),
                };
                self.wal.append_record(&rec);
                self.wal.flush_group_commit(true)?;
            }
        } else if let Some(TxState::Staging {
            commit_ts,
            participants,
        }) = self.tx_table.status(tx_id).cloned()
        {
            for p in &participants {
                self.rollback_participant_intent(p, commit_ts, tx_id)?;
            }
        }

        self.tx_table.abort(tx_id);
        Ok(())
    }

    fn execute_stage_2pc(
        &mut self,
        tx_id: TxId,
        commit_ts: TxId,
        plan: CommitPlan,
        sync_wal: bool,
    ) -> Result<TxId> {
        let mut prepared: Vec<PreparedIntent> =
            Vec::with_capacity(plan.base_ops.len() + plan.global_index_ops.len());

        for op in plan.base_ops {
            let raft_term = self
                .tables
                .get(&op.table_id)
                .and_then(|s| s.tablet(op.tablet_id))
                .map_or(RaftTerm(0), |t| t.raft_term);
            prepared.push(PreparedIntent {
                participant: ParticipantKey {
                    table_id: op.table_id,
                    index_id: None,
                    tablet_id: op.tablet_id,
                    key: op.pk_bytes,
                },
                part_bytes: op.part_bytes,
                value: op.tuple_bytes,
                raft_term,
            });
        }

        for gop in plan.global_index_ops {
            let raft_term = self
                .global_indexes
                .get(&gop.index_id)
                .and_then(|s| s.tablet(gop.tablet_id))
                .map_or(RaftTerm(0), |t| t.raft_term);
            prepared.push(PreparedIntent {
                participant: ParticipantKey {
                    table_id: gop.table_id,
                    index_id: Some(gop.index_id),
                    tablet_id: gop.tablet_id,
                    key: gop.key,
                },
                part_bytes: gop.part_bytes,
                value: gop.tuple_bytes,
                raft_term,
            });
        }

        let channel_count = self.intent_channels.len();
        let mut applied_intents: Vec<ParticipantKey> = Vec::with_capacity(prepared.len());

        for item in &prepared {
            let msg = IntentMessage {
                table_id: item.participant.table_id,
                index_id: item.participant.index_id,
                tablet_id: item.participant.tablet_id,
                key: item.participant.key.clone(),
                value: item.value.clone(),
                commit_ts,
            };
            let ch = (item.participant.tablet_id.0 as usize) % channel_count;
            if let Err(returned) = self.intent_channels[ch].try_push(msg) {
                if let Err(e) = self.drain_intent_channel(ch, &mut applied_intents) {
                    self.rollback_applied_intents(&applied_intents, commit_ts, tx_id);
                    self.tx_table.abort(tx_id);
                    return Err(e);
                }
                let _ = self.intent_channels[ch].try_push(returned);
            }
        }

        for ch in 0..channel_count {
            if let Err(e) = self.drain_intent_channel(ch, &mut applied_intents) {
                self.rollback_applied_intents(&applied_intents, commit_ts, tx_id);
                self.tx_table.abort(tx_id);
                return Err(e);
            }
        }

        let participants: Vec<ParticipantKey> =
            prepared.iter().map(|p| p.participant.clone()).collect();
        self.tx_table.stage(tx_id, commit_ts, participants.clone());

        let mut participant_lsns = Vec::with_capacity(prepared.len());
        for item in &prepared {
            let payload = encode_wal_intent_payload(
                &item.participant,
                commit_ts,
                &item.part_bytes,
                item.value.as_deref(),
            );
            let rec = WalRecord {
                kind: WalRecordKind::TxPrepare,
                tablet_id: wal_tablet_id(
                    item.participant.table_id,
                    item.participant.index_id,
                    item.participant.tablet_id,
                ),
                raft_term: item.raft_term,
                tablet_lsn: Lsn(0),
                tx_id,
                payload,
            };
            let lsn = self.wal.append_record(&rec);
            participant_lsns.push((item.participant.clone(), lsn));
        }

        let coord_first = &prepared[0];
        let stage_rec = WalRecord {
            kind: WalRecordKind::TxStage,
            tablet_id: wal_tablet_id(
                coord_first.participant.table_id,
                coord_first.participant.index_id,
                coord_first.participant.tablet_id,
            ),
            raft_term: coord_first.raft_term,
            tablet_lsn: Lsn(0),
            tx_id,
            payload: encode_wal_stage_payload(commit_ts, &participants),
        };
        self.wal.append_record(&stage_rec);

        if sync_wal && let Err(e) = self.wal.flush_group_commit(true) {
            self.rollback_applied_intents(&applied_intents, commit_ts, tx_id);
            self.tx_table.abort(tx_id);
            return Err(e);
        }

        self.staged_contexts.insert(
            tx_id,
            StagedTxContext {
                commit_ts,
                participants,
                participant_lsns,
                base_deltas: plan.base_deltas,
                local_index_ops: plan.local_index_ops,
                touched_tablets: plan.touched_base_tablets.into_iter().collect(),
            },
        );
        Ok(commit_ts)
    }

    fn drain_intent_channel(&mut self, ch: usize, applied: &mut Vec<ParticipantKey>) -> Result<()> {
        while let Some(msg) = self.intent_channels[ch].try_pop() {
            let p = ParticipantKey {
                table_id: msg.table_id,
                index_id: msg.index_id,
                tablet_id: msg.tablet_id,
                key: msg.key.clone(),
            };
            match msg.index_id {
                None => {
                    let store = self
                        .tables
                        .get_mut(&msg.table_id)
                        .ok_or_else(|| ZenonError::NotFound(format!("table {}", msg.table_id.0)))?;
                    let tablet = store.tablet_mut(msg.tablet_id).ok_or_else(|| {
                        ZenonError::NotFound(format!("tablet {}", msg.tablet_id.0))
                    })?;
                    write_tablet_intent(tablet, msg.key, msg.value, msg.commit_ts)?;
                }
                Some(idx_id) => {
                    let idx_store = self.global_indexes.get_mut(&idx_id).ok_or_else(|| {
                        ZenonError::NotFound(format!("global index {}", idx_id.0))
                    })?;
                    let tablet = idx_store.tablet_mut(msg.tablet_id).ok_or_else(|| {
                        ZenonError::NotFound(format!("index tablet {}", msg.tablet_id.0))
                    })?;
                    write_tablet_intent(tablet, msg.key, msg.value, msg.commit_ts)?;
                }
            }
            applied.push(p);
        }
        Ok(())
    }

    fn rollback_applied_intents(
        &mut self,
        applied: &[ParticipantKey],
        commit_ts: TxId,
        tx_id: TxId,
    ) {
        for ch in &self.intent_channels {
            while ch.try_pop().is_some() {}
        }
        for p in applied {
            let _ = self.rollback_participant_intent(p, commit_ts, tx_id);
        }
    }

    fn rollback_participant_intent(
        &mut self,
        p: &ParticipantKey,
        commit_ts: TxId,
        tx_id: TxId,
    ) -> Result<()> {
        match p.index_id {
            None => {
                if let Some(store) = self.tables.get_mut(&p.table_id)
                    && let Some(tablet) = store.tablet_mut(p.tablet_id)
                {
                    resolve_tablet_intent_abort(tablet, &p.key, commit_ts, tx_id)?;
                }
            }
            Some(idx_id) => {
                if let Some(idx_store) = self.global_indexes.get_mut(&idx_id)
                    && let Some(tablet) = idx_store.tablet_mut(p.tablet_id)
                {
                    resolve_tablet_intent_abort(tablet, &p.key, commit_ts, tx_id)?;
                }
            }
        }
        Ok(())
    }

    fn validate_and_plan_commit(&self, tx_id: TxId, ws: &TxWriteSet) -> Result<CommitPlan> {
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

    fn apply_local_index_ops(&mut self, ops: &[LocalIndexOp], commit_ts: TxId) -> Result<()> {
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

    fn apply_rollup_deltas(&mut self, deltas: &[RowDelta]) {
        if self.rollups.is_empty() {
            return;
        }
        for delta in deltas {
            for rollup in self.rollups.values_mut() {
                if rollup.def().table_id != delta.table_id {
                    continue;
                }
                if let Some(old) = &delta.old_row {
                    rollup.apply_delete(old);
                }
                if let Some(new) = &delta.new_row {
                    rollup.apply_insert(new);
                }
            }
        }
    }

    fn rebuild_local_indexes(&mut self) -> Result<()> {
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

    fn ensure_tx_pending(&self, tx_id: TxId) -> Result<()> {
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

    fn all_participants_staged(
        &self,
        intent_tx: TxId,
        commit_ts: TxId,
        participants: &[ParticipantKey],
    ) -> bool {
        for p in participants {
            let tablet = match p.index_id {
                None => self
                    .tables
                    .get(&p.table_id)
                    .and_then(|s| s.tablet(p.tablet_id)),
                Some(idx_id) => self
                    .global_indexes
                    .get(&idx_id)
                    .and_then(|s| s.tablet(p.tablet_id)),
            };
            let Some(tablet) = tablet else {
                return false;
            };
            let matched = [&tablet.hot, &tablet.delta.overlay]
                .into_iter()
                .any(|tree| {
                    tree.get_raw(&p.key).is_some_and(|(m, _)| {
                        m.intent_tx == intent_tx
                            || m.intent_tx == commit_ts
                            || (!m.has_intent() && m.tx_id == commit_ts)
                    })
                });
            if !matched {
                return false;
            }
        }
        true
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

    fn scan_store_raw_visible(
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

struct BaseTableOp {
    table_id: TableId,
    tablet_id: TabletId,
    part_bytes: Vec<u8>,
    pk_bytes: Vec<u8>,
    tuple_bytes: Option<Vec<u8>>,
}

struct GlobalIndexOp {
    table_id: TableId,
    index_id: IndexId,
    tablet_id: TabletId,
    part_bytes: Vec<u8>,
    key: Vec<u8>,
    tuple_bytes: Option<Vec<u8>>,
}

struct CommitPlan {
    base_ops: Vec<BaseTableOp>,
    global_index_ops: Vec<GlobalIndexOp>,
    local_index_ops: Vec<LocalIndexOp>,
    base_deltas: Vec<RowDelta>,
    touched_base_tablets: BTreeSet<(TableId, TabletId)>,
    has_global_index_ops: bool,
}

fn write_tablet_intent(
    tablet: &mut Tablet,
    key: Vec<u8>,
    value: Option<Vec<u8>>,
    commit_ts: TxId,
) -> Result<()> {
    let in_cold = tablet
        .cold
        .as_ref()
        .is_some_and(|c| c.find_row_by_key(&key).is_some());
    if in_cold {
        tablet
            .delta
            .overlay
            .write_intent(key, value, commit_ts, &mut tablet.undo)
    } else {
        tablet
            .hot
            .write_intent(key, value, commit_ts, &mut tablet.undo)
    }
}

fn resolve_tablet_intent_commit(tablet: &mut Tablet, key: &[u8], commit_ts: TxId) -> Result<()> {
    if let Some((_, _, global_idx)) = tablet.cold.as_ref().and_then(|c| c.find_row_by_key(key))
        && tablet.delta.overlay.resolve_intent_commit(key, commit_ts)?
    {
        tablet.delta.mark_deleted(global_idx);
        return Ok(());
    }
    let _ = tablet.hot.resolve_intent_commit(key, commit_ts)?;
    Ok(())
}

fn resolve_tablet_intent_abort(
    tablet: &mut Tablet,
    key: &[u8],
    commit_ts: TxId,
    tx_id: TxId,
) -> Result<()> {
    if !tablet
        .hot
        .resolve_intent_abort(key, commit_ts, &tablet.undo)?
    {
        let _ = tablet.hot.resolve_intent_abort(key, tx_id, &tablet.undo)?;
    }
    if !tablet
        .delta
        .overlay
        .resolve_intent_abort(key, commit_ts, &tablet.undo)?
    {
        let _ = tablet
            .delta
            .overlay
            .resolve_intent_abort(key, tx_id, &tablet.undo)?;
    }
    Ok(())
}

#[inline(always)]
fn wal_tablet_id(table_id: TableId, index_id: Option<IndexId>, tablet_id: TabletId) -> TabletId {
    let scope: u64 = match index_id {
        None => table_id.0 as u64,
        Some(idx) => (GLOBAL_INDEX_TABLE_MASK | idx.0) as u64,
    };
    TabletId((scope << 32) | (tablet_id.0 & 0xFFFF_FFFF))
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

fn extract_key_bytes(cols: &[u16], row: &[Value]) -> (Vec<u8>, bool) {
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
fn concat_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out
}

fn build_global_index_schema(base: &TableSchema, idx: &IndexDef) -> TableSchema {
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

fn encode_index_ref(part_bytes: &[u8], pk_bytes: &[u8]) -> Vec<u8> {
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

fn encode_global_index_tuple(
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

pub(crate) fn encode_wal_intent_payload(
    p: &ParticipantKey,
    commit_ts: TxId,
    part_bytes: &[u8],
    value: Option<&[u8]>,
) -> Vec<u8> {
    let val_len = value.map_or(0, |v| v.len());
    let mut out = Vec::with_capacity(38 + part_bytes.len() + p.key.len() + val_len);
    out.extend_from_slice(&p.table_id.0.to_le_bytes());
    match p.index_id {
        Some(idx) => {
            out.push(1);
            out.extend_from_slice(&idx.0.to_le_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&0u32.to_le_bytes());
        }
    }
    out.extend_from_slice(&p.tablet_id.0.to_le_bytes());
    out.extend_from_slice(&commit_ts.0.to_le_bytes());
    out.push(u8::from(value.is_some()));
    out.extend_from_slice(&(part_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(p.key.len() as u32).to_le_bytes());
    out.extend_from_slice(&(val_len as u32).to_le_bytes());
    out.extend_from_slice(part_bytes);
    out.extend_from_slice(&p.key);
    if let Some(v) = value {
        out.extend_from_slice(v);
    }
    out
}

fn decode_wal_intent_payload(src: &[u8]) -> Result<DecodedWalIntent> {
    if src.len() < 38 {
        return Err(ZenonError::Corruption(
            "truncated wal intent payload".into(),
        ));
    }
    let table_id = TableId(u32::from_le_bytes(src[0..4].try_into().unwrap()));
    let has_index = src[4] != 0;
    let raw_idx = u32::from_le_bytes(src[5..9].try_into().unwrap());
    let index_id = has_index.then_some(IndexId(raw_idx));
    let _tablet_id = TabletId(u64::from_le_bytes(src[9..17].try_into().unwrap()));
    let commit_ts = TxId(u64::from_le_bytes(src[17..25].try_into().unwrap()));
    let is_put = src[25] != 0;
    let part_len = u32::from_le_bytes(src[26..30].try_into().unwrap()) as usize;
    let key_len = u32::from_le_bytes(src[30..34].try_into().unwrap()) as usize;
    let val_len = u32::from_le_bytes(src[34..38].try_into().unwrap()) as usize;

    let part_end = 38usize
        .checked_add(part_len)
        .ok_or_else(|| ZenonError::Corruption("wal intent part_len overflow".into()))?;
    let key_end = part_end
        .checked_add(key_len)
        .ok_or_else(|| ZenonError::Corruption("wal intent key_len overflow".into()))?;
    let val_end = key_end
        .checked_add(val_len)
        .ok_or_else(|| ZenonError::Corruption("wal intent val_len overflow".into()))?;
    if val_end != src.len() {
        return Err(ZenonError::Corruption("wal intent length mismatch".into()));
    }

    let part_bytes = src[38..part_end].to_vec();
    let key = src[part_end..key_end].to_vec();
    let value = if is_put {
        Some(src[key_end..val_end].to_vec())
    } else {
        None
    };

    Ok(DecodedWalIntent {
        table_id,
        index_id,
        commit_ts,
        part_bytes,
        key,
        value,
    })
}

fn encode_wal_stage_payload(commit_ts: TxId, participants: &[ParticipantKey]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + participants.len() * 32);
    out.extend_from_slice(&commit_ts.0.to_le_bytes());
    out.extend_from_slice(&(participants.len() as u32).to_le_bytes());
    for p in participants {
        out.extend_from_slice(&p.table_id.0.to_le_bytes());
        match p.index_id {
            Some(idx) => {
                out.push(1);
                out.extend_from_slice(&idx.0.to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        out.extend_from_slice(&p.tablet_id.0.to_le_bytes());
        out.extend_from_slice(&(p.key.len() as u32).to_le_bytes());
        out.extend_from_slice(&p.key);
    }
    out
}

fn decode_wal_stage_payload(src: &[u8]) -> Result<DecodedWalStage> {
    if src.len() < 12 {
        return Err(ZenonError::Corruption("truncated wal stage payload".into()));
    }
    let commit_ts = TxId(u64::from_le_bytes(src[0..8].try_into().unwrap()));
    let count = u32::from_le_bytes(src[8..12].try_into().unwrap()) as usize;
    let mut pos = 12usize;
    let mut participants = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 21 > src.len() {
            return Err(ZenonError::Corruption(
                "truncated wal stage participant".into(),
            ));
        }
        let table_id = TableId(u32::from_le_bytes(src[pos..pos + 4].try_into().unwrap()));
        let has_index = src[pos + 4] != 0;
        let raw_idx = u32::from_le_bytes(src[pos + 5..pos + 9].try_into().unwrap());
        let index_id = has_index.then_some(IndexId(raw_idx));
        let tablet_id = TabletId(u64::from_le_bytes(
            src[pos + 9..pos + 17].try_into().unwrap(),
        ));
        let key_len = u32::from_le_bytes(src[pos + 17..pos + 21].try_into().unwrap()) as usize;
        pos += 21;
        let end = pos
            .checked_add(key_len)
            .ok_or_else(|| ZenonError::Corruption("wal stage key_len overflow".into()))?;
        if end > src.len() {
            return Err(ZenonError::Corruption("truncated wal stage key".into()));
        }
        participants.push(ParticipantKey {
            table_id,
            index_id,
            tablet_id,
            key: src[pos..end].to_vec(),
        });
        pos = end;
    }
    if pos != src.len() {
        return Err(ZenonError::Corruption("wal stage trailing bytes".into()));
    }
    Ok(DecodedWalStage {
        commit_ts,
        participants,
    })
}
