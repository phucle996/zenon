mod snapshot;
mod split;
mod wal_ops;

use std::sync::Arc;

use arc_swap::{ArcSwap, Guard};
use hashbrown::HashMap;
use zenon_core::{
    BucketId, LSN_NONE, Lsn, RaftTerm, Result, TableId, TableSchema, TabletId, TxId, ZenonError,
    hash_partition_bucket,
};

use crate::btree::{HotBTree, RowVersionMeta, Snapshot, UndoLog, VisibleLookup};
use crate::pax::{ColdDeltaOverlay, ColdPaxTablet, PAX_PAGE_ROWS};

pub use snapshot::{CowSnapshotManifest, TableSnapshotEntry, TabletSnapshotEntry};

pub use wal_ops::{
    DecodedWalDelete, DecodedWalPut, decode_wal_delete_payload, decode_wal_put_payload,
    encode_wal_delete_payload, encode_wal_put_payload,
};

pub const PRE_SPLIT_FILL_THRESHOLD: f64 = 0.85;
pub const COALESCE_FILL_THRESHOLD: f64 = 0.15;
pub const DEFAULT_MAX_TABLET_PAGES: usize = 64;

type OwnedLiveRow = (Vec<u8>, RowVersionMeta, Vec<u8>);

#[derive(Debug, Clone)]
pub struct Tablet {
    pub id: TabletId,
    pub table_id: TableId,
    pub bucket_id: BucketId,
    pub min_key: Vec<u8>,
    pub max_key: Vec<u8>,
    pub max_pages: usize,
    pub hot: HotBTree,
    pub cold: Option<Arc<ColdPaxTablet>>,
    pub delta: ColdDeltaOverlay,
    pub undo: UndoLog,
    pub last_lsn: Lsn,
    pub raft_term: RaftTerm,
}

impl Tablet {
    pub fn new(
        id: TabletId,
        table_id: TableId,
        bucket_id: BucketId,
        min_key: Vec<u8>,
        max_key: Vec<u8>,
        max_pages: usize,
    ) -> Self {
        Self {
            id,
            table_id,
            bucket_id,
            min_key,
            max_key,
            max_pages: max_pages.max(1),
            hot: HotBTree::new(),
            cold: None,
            delta: ColdDeltaOverlay::new(0),
            undo: UndoLog::new(),
            last_lsn: Lsn(LSN_NONE),
            raft_term: RaftTerm(0),
        }
    }

    #[inline]
    pub fn row_flags(&self, pk_bytes: &[u8]) -> Option<zenon_core::RowMetaFlags> {
        if let Some((meta, _)) = self.hot.get_raw(pk_bytes) {
            return Some(meta.flags);
        }
        if let Some((meta, _)) = self.delta.overlay.get_raw(pk_bytes) {
            return Some(meta.flags);
        }
        if let Some(cold) = self.cold.as_ref()
            && let Some((_, _, global_idx)) = cold.find_row_by_key(pk_bytes)
        {
            return Some(self.delta.row_flags(global_idx));
        }
        None
    }

    #[inline]
    pub fn set_row_lock_bits(
        &mut self,
        pk_bytes: &[u8],
        locked_ex: bool,
        locked_sh: bool,
        has_waiters: bool,
    ) {
        let clearing = !locked_ex && !locked_sh && !has_waiters;
        let in_hot = self
            .hot
            .set_row_lock_bits(pk_bytes, locked_ex, locked_sh, has_waiters);
        let in_overlay = self
            .delta
            .overlay
            .set_row_lock_bits(pk_bytes, locked_ex, locked_sh, has_waiters);
        if ((!in_hot && !in_overlay) || clearing)
            && let Some(cold) = self.cold.as_ref()
            && let Some((_, _, global_idx)) = cold.find_row_by_key(pk_bytes)
        {
            self.delta
                .set_lock_bits(global_idx, locked_ex, locked_sh, has_waiters);
        }
    }

    #[inline]
    pub fn contains_key(&self, pk_bytes: &[u8]) -> bool {
        let ge_min = self.min_key.is_empty() || pk_bytes >= self.min_key.as_slice();
        let lt_max = self.max_key.is_empty() || pk_bytes < self.max_key.as_slice();
        ge_min && lt_max
    }

    #[inline]
    pub fn estimated_pages(&self) -> usize {
        let cold_pages = self.cold.as_ref().map_or(0, |c| c.pages.len());
        self.hot.estimated_pages() + cold_pages
    }

    #[inline]
    pub fn fill_ratio(&self) -> f64 {
        (self.estimated_pages() as f64) / (self.max_pages.max(1) as f64)
    }

    #[inline]
    pub fn needs_pre_split(&self) -> bool {
        (self.hot.estimated_pages() as f64)
            >= (self.max_pages.max(1) as f64) * PRE_SPLIT_FILL_THRESHOLD
            && self.hot.len() >= 2
    }

    pub fn put_bytes(&mut self, pk_bytes: &[u8], payload: &[u8], tx_id: TxId) -> Result<()> {
        if let Some((_, _, global_idx)) = self
            .cold
            .as_ref()
            .and_then(|c| c.find_row_by_key(pk_bytes))
        {
            self.delta.mark_deleted(global_idx);
            return self
                .delta
                .overlay
                .put_version(pk_bytes, payload, tx_id, &mut self.undo);
        }
        self.hot
            .put_version(pk_bytes, payload, tx_id, &mut self.undo)
    }

    #[inline]
    pub fn put(&mut self, pk_bytes: Vec<u8>, payload: Vec<u8>, tx_id: TxId) -> Result<()> {
        self.put_bytes(&pk_bytes, &payload, tx_id)
    }

    pub fn delete(&mut self, pk_bytes: &[u8], tx_id: TxId) -> Result<bool> {
        if self.hot.delete_version(pk_bytes, tx_id, &mut self.undo)? {
            return Ok(true);
        }
        if let Some((_, _, global_idx)) =
            self.cold.as_ref().and_then(|c| c.find_row_by_key(pk_bytes))
        {
            let newly_marked = self.delta.mark_deleted(global_idx);
            if self
                .delta
                .overlay
                .delete_version(pk_bytes, tx_id, &mut self.undo)?
            {
                return Ok(true);
            }
            if newly_marked {
                self.delta.overlay.insert_tombstone(pk_bytes, tx_id);
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[inline]
    pub fn get_visible(
        &self,
        schema: &TableSchema,
        pk_bytes: &[u8],
        snap: &Snapshot,
    ) -> Result<Option<Vec<u8>>> {
        self.get_visible_with(schema, pk_bytes, snap, |_| true)
    }

    pub fn get_visible_with<F>(
        &self,
        schema: &TableSchema,
        pk_bytes: &[u8],
        snap: &Snapshot,
        committed_check: F,
    ) -> Result<Option<Vec<u8>>>
    where
        F: Fn(TxId) -> bool,
    {
        match self
            .hot
            .lookup_visible_state(pk_bytes, snap, &self.undo, &committed_check)
        {
            VisibleLookup::Value(v) => return Ok(Some(v.to_vec())),
            VisibleLookup::Deleted => return Ok(None),
            VisibleLookup::NotVisible => {}
        }

        match self
            .delta
            .overlay
            .lookup_visible_state(pk_bytes, snap, &self.undo, &committed_check)
        {
            VisibleLookup::Value(v) => return Ok(Some(v.to_vec())),
            VisibleLookup::Deleted => return Ok(None),
            VisibleLookup::NotVisible => {}
        }

        let Some(cold) = self.cold.as_ref() else {
            return Ok(None);
        };
        let Some((page_idx, row_in_page, _global_idx)) = cold.find_row_by_key(pk_bytes) else {
            return Ok(None);
        };
        let page = &cold.pages[page_idx];
        let visible =
            page.all_visible || snap.is_visible(page.row_tx_id(row_in_page), &committed_check);
        if !visible {
            return Ok(None);
        }
        let mut buf = Vec::with_capacity(128);
        cold.encode_row_tuple(schema, page_idx, row_in_page, &mut buf)?;
        Ok(Some(buf))
    }

    pub fn max_mutating_tx(&self) -> TxId {
        TxId(self.hot.max_tx_id().0.max(self.delta.overlay.max_tx_id().0))
    }

    pub fn install_cold_pax(&mut self, cold: Arc<ColdPaxTablet>, checkpoint_lsn: Lsn) {
        let total = cold.total_rows;
        self.min_key = cold.min_key.clone();
        self.max_key = cold.max_key.clone();
        self.cold = Some(cold);
        self.delta = ColdDeltaOverlay::new(total);
        self.hot.clear();
        self.last_lsn = self.last_lsn.max(checkpoint_lsn);
    }

    pub fn repack_cold(
        &mut self,
        schema: &TableSchema,
        min_active_tx: TxId,
    ) -> Result<Option<Arc<ColdPaxTablet>>> {
        let Some(cold) = self.cold.as_ref() else {
            return Ok(None);
        };
        if !self.delta.needs_local_repack() {
            return Ok(None);
        }
        if min_active_tx.0 != u64::MAX && self.max_mutating_tx().0 >= min_active_tx.0 {
            return Ok(None);
        }
        let repacked = self.delta.repack_local(cold, schema, min_active_tx)?;
        let total = repacked.total_rows;
        self.cold = Some(Arc::clone(&repacked));
        self.delta = ColdDeltaOverlay::new(total);
        Ok(Some(repacked))
    }

    pub(crate) fn collect_live_rows(&self, schema: &TableSchema) -> Result<Vec<OwnedLiveRow>> {
        if self.hot.has_unresolved_intents() || self.delta.overlay.has_unresolved_intents() {
            return Err(ZenonError::TxConflict(format!(
                "tablet {} has unresolved intents",
                self.id.0
            )));
        }

        let mut rows = Vec::with_capacity(
            self.hot.len()
                + self.delta.overlay.len()
                + self
                    .cold
                    .as_ref()
                    .map_or(0, |c| c.total_rows.saturating_sub(self.delta.dead_count())),
        );
        let mut tuple_buf = Vec::with_capacity(128);

        if let Some(cold) = self.cold.as_ref() {
            for (page_idx, page) in cold.pages.iter().enumerate() {
                let base = page_idx * PAX_PAGE_ROWS;
                for local_row in 0..page.row_count {
                    if self.delta.is_deleted(base + local_row) {
                        continue;
                    }
                    tuple_buf.clear();
                    page.encode_row_tuple(schema, local_row, &mut tuple_buf)?;
                    rows.push((
                        page.pk_key(local_row).to_vec(),
                        RowVersionMeta::live(page.row_tx_id(local_row)),
                        tuple_buf.clone(),
                    ));
                }
            }
        }

        for (k, m, p) in self.delta.overlay.scan_raw() {
            if m.is_live() {
                rows.push((k.to_vec(), m, p.to_vec()));
            }
        }
        for (k, m, p) in self.hot.scan_raw() {
            if m.is_live() {
                rows.push((k.to_vec(), m, p.to_vec()));
            }
        }
        Ok(rows)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeEntry {
    pub min_key: Vec<u8>,
    pub max_key: Vec<u8>,
    pub tablet_id: TabletId,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BucketRangeTable {
    pub ranges: Vec<RangeEntry>,
}

impl BucketRangeTable {
    #[inline]
    pub fn route_pk(&self, pk_bytes: &[u8]) -> TabletId {
        let idx = self
            .ranges
            .partition_point(|r| r.min_key.as_slice() <= pk_bytes)
            .saturating_sub(1);
        self.ranges[idx].tablet_id
    }
}

pub struct TableStore {
    pub schema: TableSchema,
    pub buckets: Vec<BucketRangeTable>,
    published_routing: Arc<ArcSwap<Vec<BucketRangeTable>>>,
    pub(super) tablets: HashMap<TabletId, Tablet>,
    pub(super) next_tablet_id: u64,
    pub default_max_pages: usize,
}

impl TableStore {
    pub fn new(schema: TableSchema, default_max_pages: usize) -> Self {
        let bucket_count = if schema.pure_range {
            1usize
        } else {
            schema.bucket_count.max(1) as usize
        };
        let max_pages = default_max_pages.max(1);
        let mut buckets = Vec::with_capacity(bucket_count);
        let mut tablets = HashMap::with_capacity(bucket_count);
        let mut next_tablet_id = 1u64;

        for b in 0..bucket_count {
            let tid = TabletId(next_tablet_id);
            next_tablet_id += 1;
            let tablet = Tablet::new(
                tid,
                schema.id,
                BucketId(b as u16),
                Vec::new(),
                Vec::new(),
                max_pages,
            );
            tablets.insert(tid, tablet);
            buckets.push(BucketRangeTable {
                ranges: vec![RangeEntry {
                    min_key: Vec::new(),
                    max_key: Vec::new(),
                    tablet_id: tid,
                }],
            });
        }

        let published_routing = Arc::new(ArcSwap::from_pointee(buckets.clone()));
        Self {
            schema,
            buckets,
            published_routing,
            tablets,
            next_tablet_id,
            default_max_pages: max_pages,
        }
    }

    pub(crate) fn from_parts(
        schema: TableSchema,
        buckets: Vec<BucketRangeTable>,
        tablets: HashMap<TabletId, Tablet>,
        next_tablet_id: u64,
        default_max_pages: usize,
    ) -> Self {
        let published_routing = Arc::new(ArcSwap::from_pointee(buckets.clone()));
        Self {
            schema,
            buckets,
            published_routing,
            tablets,
            next_tablet_id,
            default_max_pages: default_max_pages.max(1),
        }
    }

    #[inline(always)]
    pub fn routing_snapshot(&self) -> Guard<Arc<Vec<BucketRangeTable>>> {
        self.published_routing.load()
    }

    #[inline(always)]
    pub fn shared_routing(&self) -> Arc<ArcSwap<Vec<BucketRangeTable>>> {
        Arc::clone(&self.published_routing)
    }

    #[inline]
    pub fn bucket_for_partition_key(&self, partition_key_bytes: &[u8]) -> BucketId {
        if self.schema.pure_range {
            BucketId(0)
        } else {
            hash_partition_bucket(partition_key_bytes, self.schema.bucket_count)
        }
    }

    #[inline]
    pub fn route_tablet(&self, partition_key_bytes: &[u8], pk_bytes: &[u8]) -> TabletId {
        let bucket = self.bucket_for_partition_key(partition_key_bytes);
        self.buckets[bucket.0 as usize].route_pk(pk_bytes)
    }

    #[inline]
    pub fn tablet(&self, id: TabletId) -> Option<&Tablet> {
        self.tablets.get(&id)
    }

    #[inline]
    pub fn tablet_mut(&mut self, id: TabletId) -> Option<&mut Tablet> {
        self.tablets.get_mut(&id)
    }

    #[inline(always)]
    pub fn tablet_count(&self) -> usize {
        self.tablets.len()
    }

    pub fn tablets_iter(&self) -> impl Iterator<Item = &Tablet> {
        self.tablets.values()
    }

    pub fn tablets_iter_mut(&mut self) -> impl Iterator<Item = &mut Tablet> {
        self.tablets.values_mut()
    }

    #[inline]
    pub fn row_flags(&self, pk_bytes: &[u8]) -> Option<zenon_core::RowMetaFlags> {
        if self.schema.layout.partition_cols == self.schema.layout.pk_cols {
            let tid = self.route_tablet(pk_bytes, pk_bytes);
            return self.tablets.get(&tid).and_then(|t| t.row_flags(pk_bytes));
        }
        for tablet in self.tablets.values() {
            if let Some(flags) = tablet.row_flags(pk_bytes) {
                return Some(flags);
            }
        }
        None
    }

    pub fn set_row_lock_bits(
        &mut self,
        pk_bytes: &[u8],
        lock_ex: bool,
        lock_sh: bool,
        has_waiters: bool,
    ) {
        if self.schema.layout.partition_cols == self.schema.layout.pk_cols {
            let tid = self.route_tablet(pk_bytes, pk_bytes);
            if let Some(tablet) = self.tablets.get_mut(&tid) {
                tablet.set_row_lock_bits(pk_bytes, lock_ex, lock_sh, has_waiters);
            }
            return;
        }
        for tablet in self.tablets.values_mut() {
            tablet.set_row_lock_bits(pk_bytes, lock_ex, lock_sh, has_waiters);
        }
    }

    pub fn put(
        &mut self,
        partition_key: &[u8],
        pk_bytes: Vec<u8>,
        payload: Vec<u8>,
        tx_id: TxId,
    ) -> Result<TabletId> {
        let tid = self.route_tablet(partition_key, &pk_bytes);
        let tablet = self
            .tablets
            .get_mut(&tid)
            .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tid.0)))?;
        tablet.put(pk_bytes, payload, tx_id)?;
        Ok(tid)
    }

    pub fn delete(
        &mut self,
        partition_key: &[u8],
        pk_bytes: &[u8],
        tx_id: TxId,
    ) -> Result<(TabletId, bool)> {
        let tid = self.route_tablet(partition_key, pk_bytes);
        let tablet = self
            .tablets
            .get_mut(&tid)
            .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tid.0)))?;
        let deleted = tablet.delete(pk_bytes, tx_id)?;
        Ok((tid, deleted))
    }

    pub fn get_visible(
        &self,
        partition_key: &[u8],
        pk_bytes: &[u8],
        snap: &Snapshot,
    ) -> Result<Option<Vec<u8>>> {
        let tid = self.route_tablet(partition_key, pk_bytes);
        let tablet = self
            .tablets
            .get(&tid)
            .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tid.0)))?;
        tablet.get_visible(&self.schema, pk_bytes, snap)
    }

    #[inline]
    pub(super) fn publish_routing(&self) {
        self.published_routing.store(Arc::new(self.buckets.clone()));
    }
}
