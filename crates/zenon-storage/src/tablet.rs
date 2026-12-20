use std::path::PathBuf;
use std::sync::Arc;

use arc_swap::{ArcSwap, Guard};
use hashbrown::HashMap;
use zenon_core::{
    BucketId, LSN_NONE, Lsn, RaftTerm, Result, StorageEnv, TX_ID_NONE, TableId, TableSchema,
    TabletId, TxId, ZenonError, encode_key_into, hash_partition_bucket,
};
use zenon_wal::{CoreWal, WalConfig, WalRecord, WalRecordKind};

use crate::btree::{HotBTree, VisibleLookup};
use crate::pax::{ColdDeltaOverlay, ColdPaxTablet, HotSealRow, PAX_PAGE_ROWS};
use crate::undo::{RowVersionMeta, Snapshot, UndoLog};

pub const PRE_SPLIT_FILL_THRESHOLD: f64 = 0.85;
pub const COALESCE_FILL_THRESHOLD: f64 = 0.15;
pub const DEFAULT_MAX_TABLET_PAGES: usize = 64;

type OwnedLiveRow = (Vec<u8>, RowVersionMeta, Vec<u8>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedWalPut<'a> {
    pub table_id: TableId,
    pub partition_key: &'a [u8],
    pub pk_bytes: &'a [u8],
    pub tuple_bytes: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedWalDelete<'a> {
    pub table_id: TableId,
    pub partition_key: &'a [u8],
    pub pk_bytes: &'a [u8],
}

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

    pub fn put(&mut self, pk_bytes: Vec<u8>, payload: Vec<u8>, tx_id: TxId) -> Result<()> {
        if let Some((_, _, global_idx)) = self
            .cold
            .as_ref()
            .and_then(|c| c.find_row_by_key(&pk_bytes))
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

    pub fn delete(&mut self, pk_bytes: &[u8], tx_id: TxId) -> Result<bool> {
        if self.hot.get_raw(pk_bytes).is_some() {
            return self.hot.delete_version(pk_bytes, tx_id, &mut self.undo);
        }
        if let Some((_, _, global_idx)) =
            self.cold.as_ref().and_then(|c| c.find_row_by_key(pk_bytes))
        {
            let newly_marked = self.delta.mark_deleted(global_idx);
            if self.delta.overlay.get_raw(pk_bytes).is_some() {
                return self
                    .delta
                    .overlay
                    .delete_version(pk_bytes, tx_id, &mut self.undo);
            }
            if newly_marked {
                self.delta
                    .overlay
                    .insert_tombstone(pk_bytes.to_vec(), tx_id);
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
                        page.pk_keys[local_row].clone(),
                        RowVersionMeta {
                            tx_id: page.row_tx_id(local_row),
                            undo_ptr: 0,
                            deleted: false,
                            intent_tx: TxId(TX_ID_NONE),
                        },
                        tuple_buf.clone(),
                    ));
                }
            }
        }

        for (k, m, p) in self.delta.overlay.scan_raw() {
            if !m.deleted {
                rows.push((k.to_vec(), *m, p.to_vec()));
            }
        }
        for (k, m, p) in self.hot.scan_raw() {
            if !m.deleted {
                rows.push((k.to_vec(), *m, p.to_vec()));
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
    tablets: HashMap<TabletId, Tablet>,
    next_tablet_id: u64,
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

    pub fn check_and_split(
        &mut self,
        tablet_id: TabletId,
    ) -> Result<Option<(TabletId, TabletId, Vec<u8>)>> {
        let (needs_split, bucket_id, has_cold) = {
            let Some(t) = self.tablets.get(&tablet_id) else {
                return Err(ZenonError::NotFound(format!("tablet {}", tablet_id.0)));
            };
            (t.needs_pre_split(), t.bucket_id, t.cold.is_some())
        };
        if !needs_split {
            return Ok(None);
        }

        let right_id = TabletId(self.next_tablet_id);
        self.next_tablet_id += 1;

        let (split_key, right_hot, old_min, old_max, max_pages, last_lsn, raft_term, cold_split) = {
            let left = self.tablets.get_mut(&tablet_id).unwrap();
            let Some((split_key, right_hot)) = left.hot.split_at_mid() else {
                return Ok(None);
            };
            let old_min = left.min_key.clone();
            let old_max = left.max_key.clone();
            let max_pages = left.max_pages;
            let last_lsn = left.last_lsn;
            let raft_term = left.raft_term;

            let cold_split = if has_cold {
                let mut left_rows = Vec::new();
                let mut right_rows = Vec::new();
                if let Some(cold) = left.cold.as_ref() {
                    let mut buf = Vec::with_capacity(128);
                    for (p_idx, page) in cold.pages.iter().enumerate() {
                        let base = p_idx * PAX_PAGE_ROWS;
                        for r in 0..page.row_count {
                            if left.delta.is_deleted(base + r) {
                                continue;
                            }
                            buf.clear();
                            page.encode_row_tuple(&self.schema, r, &mut buf)?;
                            let item = (
                                page.pk_keys[r].clone(),
                                RowVersionMeta {
                                    tx_id: page.row_tx_id(r),
                                    undo_ptr: 0,
                                    deleted: false,
                                    intent_tx: TxId(TX_ID_NONE),
                                },
                                buf.clone(),
                            );
                            if item.0.as_slice() < split_key.as_slice() {
                                left_rows.push(item);
                            } else {
                                right_rows.push(item);
                            }
                        }
                    }
                }
                for (k, m, p) in left.delta.overlay.scan_raw() {
                    if !m.deleted {
                        let item = (k.to_vec(), *m, p.to_vec());
                        if k < split_key.as_slice() {
                            left_rows.push(item);
                        } else {
                            right_rows.push(item);
                        }
                    }
                }
                let left_refs: Vec<HotSealRow<'_>> = left_rows
                    .iter()
                    .map(|(k, m, p)| HotSealRow {
                        key: k,
                        meta: *m,
                        payload: p,
                    })
                    .collect();
                let right_refs: Vec<HotSealRow<'_>> = right_rows
                    .iter()
                    .map(|(k, m, p)| HotSealRow {
                        key: k,
                        meta: *m,
                        payload: p,
                    })
                    .collect();
                let left_cold = if left_refs.is_empty() {
                    None
                } else {
                    Some(ColdPaxTablet::seal_from_hot(
                        tablet_id,
                        &self.schema,
                        &left_refs,
                        TxId(TX_ID_NONE),
                        old_min.clone(),
                        split_key.clone(),
                    )?)
                };
                let right_cold = if right_refs.is_empty() {
                    None
                } else {
                    Some(ColdPaxTablet::seal_from_hot(
                        right_id,
                        &self.schema,
                        &right_refs,
                        TxId(TX_ID_NONE),
                        split_key.clone(),
                        old_max.clone(),
                    )?)
                };
                Some((left_cold, right_cold))
            } else {
                None
            };

            left.max_key = split_key.clone();
            if let Some((left_cold, _)) = &cold_split {
                let total = left_cold.as_ref().map_or(0, |c| c.total_rows);
                left.cold = left_cold.clone();
                left.delta = ColdDeltaOverlay::new(total);
            }

            (
                split_key, right_hot, old_min, old_max, max_pages, last_lsn, raft_term, cold_split,
            )
        };
        let _ = old_min;

        let mut right_tablet = Tablet::new(
            right_id,
            self.schema.id,
            bucket_id,
            split_key.clone(),
            old_max.clone(),
            max_pages,
        );
        right_tablet.hot = right_hot;
        right_tablet.last_lsn = last_lsn;
        right_tablet.raft_term = raft_term;
        if let Some((_, Some(right_cold))) = cold_split {
            let total = right_cold.total_rows;
            right_tablet.cold = Some(right_cold);
            right_tablet.delta = ColdDeltaOverlay::new(total);
        }
        self.tablets.insert(right_id, right_tablet);

        let ranges = &mut self.buckets[bucket_id.0 as usize].ranges;
        let pos = ranges
            .iter()
            .position(|r| r.tablet_id == tablet_id)
            .ok_or_else(|| ZenonError::Corruption("tablet missing from bucket routing".into()))?;
        ranges[pos].max_key = split_key.clone();
        ranges.insert(
            pos + 1,
            RangeEntry {
                min_key: split_key.clone(),
                max_key: old_max,
                tablet_id: right_id,
            },
        );
        self.publish_routing();
        Ok(Some((tablet_id, right_id, split_key)))
    }

    pub fn seal_tablet(
        &mut self,
        tablet_id: TabletId,
        min_active_tx: TxId,
    ) -> Result<Arc<ColdPaxTablet>> {
        let tablet = self
            .tablets
            .get_mut(&tablet_id)
            .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tablet_id.0)))?;
        let owned_rows = tablet.collect_live_rows(&self.schema)?;
        let refs: Vec<HotSealRow<'_>> = owned_rows
            .iter()
            .map(|(k, m, p)| HotSealRow {
                key: k.as_slice(),
                meta: *m,
                payload: p.as_slice(),
            })
            .collect();
        let sealed = ColdPaxTablet::seal_from_hot(
            tablet_id,
            &self.schema,
            &refs,
            min_active_tx,
            tablet.min_key.clone(),
            tablet.max_key.clone(),
        )?;
        let total = sealed.total_rows;
        tablet.cold = Some(Arc::clone(&sealed));
        tablet.delta = ColdDeltaOverlay::new(total);
        tablet.hot.clear();
        Ok(sealed)
    }

    pub fn install_cold_pax_tablets(
        &mut self,
        cold_tablets: Vec<ColdPaxTablet>,
        checkpoint_lsn: Lsn,
    ) -> Vec<TabletId> {
        if cold_tablets.is_empty() {
            return Vec::new();
        }
        let unsplit_match = cold_tablets.iter().all(|c| {
            c.min_key.is_empty() && c.max_key.is_empty() && self.tablets.contains_key(&c.tablet_id)
        });
        if unsplit_match {
            let mut installed = Vec::with_capacity(cold_tablets.len());
            for cold in cold_tablets {
                let tid = cold.tablet_id;
                if let Some(tablet) = self.tablets.get_mut(&tid) {
                    tablet.install_cold_pax(Arc::new(cold), checkpoint_lsn);
                    installed.push(tid);
                }
            }
            return installed;
        }

        let bucket_count = self.buckets.len().max(1);
        let mut by_bucket: Vec<Vec<ColdPaxTablet>> = vec![Vec::new(); bucket_count];
        let mut part_buf = Vec::with_capacity(32);
        let mut part_vals = Vec::with_capacity(self.schema.layout.partition_cols.len());

        for cold in cold_tablets {
            let b_idx = if self.schema.pure_range {
                0usize
            } else if cold.total_rows > 0
                && let Some(first_page) = cold.pages.iter().find(|p| p.row_count > 0)
            {
                if self.schema.layout.partition_cols == self.schema.layout.pk_cols {
                    self.bucket_for_partition_key(&first_page.pk_keys[0]).0 as usize
                } else {
                    let row = first_page.decode_row(&self.schema, 0);
                    part_vals.clear();
                    for &c in &self.schema.layout.partition_cols {
                        part_vals.push(row[c as usize].clone());
                    }
                    part_buf.clear();
                    encode_key_into(&part_vals, &mut part_buf);
                    self.bucket_for_partition_key(&part_buf).0 as usize
                }
            } else if cold.tablet_id.0 >= 1 && (cold.tablet_id.0 as usize) <= bucket_count {
                (cold.tablet_id.0 - 1) as usize
            } else if !cold.min_key.is_empty()
                && self.schema.layout.partition_cols == self.schema.layout.pk_cols
            {
                self.bucket_for_partition_key(&cold.min_key).0 as usize
            } else {
                0usize
            };
            by_bucket[b_idx.min(bucket_count - 1)].push(cold);
        }

        let mut installed = Vec::new();
        for (b_idx, mut bucket_tablets) in by_bucket.into_iter().enumerate() {
            if bucket_tablets.is_empty() {
                continue;
            }
            bucket_tablets.sort_by(|a, b| a.min_key.cmp(&b.min_key));
            for old_range in &self.buckets[b_idx].ranges {
                self.tablets.remove(&old_range.tablet_id);
            }
            let mut new_ranges = Vec::with_capacity(bucket_tablets.len());
            for cold in bucket_tablets {
                let tid = cold.tablet_id;
                let min_key = cold.min_key.clone();
                let max_key = cold.max_key.clone();
                self.next_tablet_id = self.next_tablet_id.max(tid.0.saturating_add(1));
                let mut tablet = Tablet::new(
                    tid,
                    self.schema.id,
                    BucketId(b_idx as u16),
                    min_key.clone(),
                    max_key.clone(),
                    self.default_max_pages,
                );
                tablet.install_cold_pax(Arc::new(cold), checkpoint_lsn);
                self.tablets.insert(tid, tablet);
                new_ranges.push(RangeEntry {
                    min_key,
                    max_key,
                    tablet_id: tid,
                });
                installed.push(tid);
            }
            self.buckets[b_idx].ranges = new_ranges;
        }
        self.publish_routing();
        installed
    }

    pub fn coalesce_adjacent(
        &mut self,
        bucket_id: BucketId,
        min_active_tx: TxId,
    ) -> Result<Option<(TabletId, TabletId)>> {
        let b_idx = bucket_id.0 as usize;
        if b_idx >= self.buckets.len() {
            return Err(ZenonError::InvalidArg("bucket_id out of range".into()));
        }

        let pair_idx = {
            let ranges = &self.buckets[b_idx].ranges;
            if ranges.len() < 2 {
                return Ok(None);
            }
            let mut found = None;
            for i in 0..ranges.len() - 1 {
                let left_id = ranges[i].tablet_id;
                let right_id = ranges[i + 1].tablet_id;
                let (Some(left), Some(right)) =
                    (self.tablets.get(&left_id), self.tablets.get(&right_id))
                else {
                    continue;
                };
                if left.fill_ratio() < COALESCE_FILL_THRESHOLD
                    && right.fill_ratio() < COALESCE_FILL_THRESHOLD
                    && !left.hot.has_unresolved_intents()
                    && !right.hot.has_unresolved_intents()
                    && !left.delta.overlay.has_unresolved_intents()
                    && !right.delta.overlay.has_unresolved_intents()
                {
                    found = Some((i, left_id, right_id));
                    break;
                }
            }
            found
        };

        let Some((idx, left_id, right_id)) = pair_idx else {
            return Ok(None);
        };

        let right = self
            .tablets
            .remove(&right_id)
            .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", right_id.0)))?;
        let left = self
            .tablets
            .get_mut(&left_id)
            .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", left_id.0)))?;

        let new_max = right.max_key.clone();
        let has_cold = left.cold.is_some() || right.cold.is_some();

        if has_cold {
            let mut combined = left.collect_live_rows(&self.schema)?;
            let mut right_rows = right.collect_live_rows(&self.schema)?;
            combined.append(&mut right_rows);
            let refs: Vec<HotSealRow<'_>> = combined
                .iter()
                .map(|(k, m, p)| HotSealRow {
                    key: k.as_slice(),
                    meta: *m,
                    payload: p.as_slice(),
                })
                .collect();
            let sealed = ColdPaxTablet::seal_from_hot(
                left_id,
                &self.schema,
                &refs,
                min_active_tx,
                left.min_key.clone(),
                new_max.clone(),
            )?;
            let total = sealed.total_rows;
            left.cold = Some(sealed);
            left.delta = ColdDeltaOverlay::new(total);
            left.hot.clear();
        } else {
            left.hot.merge_from(right.hot);
        }

        left.max_key = new_max.clone();
        left.last_lsn = left.last_lsn.max(right.last_lsn);
        left.raft_term = left.raft_term.max(right.raft_term);

        let ranges = &mut self.buckets[b_idx].ranges;
        ranges[idx].max_key = new_max;
        ranges.remove(idx + 1);
        self.publish_routing();
        Ok(Some((left_id, right_id)))
    }

    pub fn put_with_wal<E: StorageEnv>(
        &mut self,
        wal: &mut CoreWal<E>,
        partition_key: &[u8],
        pk_bytes: Vec<u8>,
        payload: Vec<u8>,
        tx_id: TxId,
        sync: bool,
    ) -> Result<(TabletId, Lsn)> {
        let tid = self.route_tablet(partition_key, &pk_bytes);
        let raft_term = self
            .tablets
            .get(&tid)
            .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tid.0)))?
            .raft_term;
        let wal_payload =
            encode_wal_put_payload(self.schema.id, partition_key, &pk_bytes, &payload);
        let rec = WalRecord {
            kind: WalRecordKind::Put,
            tablet_id: tid,
            raft_term,
            tablet_lsn: Lsn(0),
            tx_id,
            payload: wal_payload,
        };
        let lsn = wal.append_record(&rec);
        wal.flush_group_commit(sync)?;

        let tablet = self.tablets.get_mut(&tid).unwrap();
        tablet.put(pk_bytes, payload, tx_id)?;
        tablet.last_lsn = tablet.last_lsn.max(lsn);
        Ok((tid, lsn))
    }

    pub fn delete_with_wal<E: StorageEnv>(
        &mut self,
        wal: &mut CoreWal<E>,
        partition_key: &[u8],
        pk_bytes: &[u8],
        tx_id: TxId,
        sync: bool,
    ) -> Result<(TabletId, Lsn, bool)> {
        let tid = self.route_tablet(partition_key, pk_bytes);
        let raft_term = self
            .tablets
            .get(&tid)
            .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tid.0)))?
            .raft_term;
        let wal_payload = encode_wal_delete_payload(self.schema.id, partition_key, pk_bytes);
        let rec = WalRecord {
            kind: WalRecordKind::Delete,
            tablet_id: tid,
            raft_term,
            tablet_lsn: Lsn(0),
            tx_id,
            payload: wal_payload,
        };
        let lsn = wal.append_record(&rec);
        wal.flush_group_commit(sync)?;

        let tablet = self.tablets.get_mut(&tid).unwrap();
        let deleted = tablet.delete(pk_bytes, tx_id)?;
        tablet.last_lsn = tablet.last_lsn.max(lsn);
        Ok((tid, lsn, deleted))
    }

    pub fn wal_replay(&mut self, records: &[WalRecord]) -> Result<usize> {
        let mut applied = 0usize;
        for rec in records {
            match rec.kind {
                WalRecordKind::Put => {
                    let put = decode_wal_put_payload(&rec.payload)?;
                    if put.table_id != self.schema.id {
                        continue;
                    }
                    let tid = self.route_tablet(put.partition_key, put.pk_bytes);
                    let tablet = self
                        .tablets
                        .get_mut(&tid)
                        .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tid.0)))?;
                    tablet.put(put.pk_bytes.to_vec(), put.tuple_bytes.to_vec(), rec.tx_id)?;
                    tablet.last_lsn = tablet.last_lsn.max(rec.tablet_lsn);
                    tablet.raft_term = tablet.raft_term.max(rec.raft_term);
                    applied += 1;
                }
                WalRecordKind::Delete => {
                    let del = decode_wal_delete_payload(&rec.payload)?;
                    if del.table_id != self.schema.id {
                        continue;
                    }
                    let tid = self.route_tablet(del.partition_key, del.pk_bytes);
                    let tablet = self
                        .tablets
                        .get_mut(&tid)
                        .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tid.0)))?;
                    tablet.delete(del.pk_bytes, rec.tx_id)?;
                    tablet.last_lsn = tablet.last_lsn.max(rec.tablet_lsn);
                    tablet.raft_term = tablet.raft_term.max(rec.raft_term);
                    applied += 1;
                }
                _ => {}
            }
        }
        Ok(applied)
    }

    pub fn recover_from_wal<E: StorageEnv>(
        env: E,
        dir: impl Into<PathBuf>,
        config: WalConfig,
        schema: TableSchema,
        default_max_pages: usize,
    ) -> Result<(CoreWal<E>, Self, usize)> {
        let (wal, records) = CoreWal::recover(env, dir, config)?;
        let mut store = Self::new(schema, default_max_pages);
        let applied = store.wal_replay(&records)?;
        Ok((wal, store, applied))
    }

    #[inline]
    fn publish_routing(&self) {
        self.published_routing.store(Arc::new(self.buckets.clone()));
    }
}

pub fn encode_wal_put_payload(
    table_id: TableId,
    partition_key: &[u8],
    pk_bytes: &[u8],
    tuple_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + partition_key.len() + pk_bytes.len() + tuple_bytes.len());
    out.extend_from_slice(&table_id.0.to_le_bytes());
    out.extend_from_slice(&(partition_key.len() as u32).to_le_bytes());
    out.extend_from_slice(&(pk_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(partition_key);
    out.extend_from_slice(pk_bytes);
    out.extend_from_slice(tuple_bytes);
    out
}

pub fn decode_wal_put_payload(src: &[u8]) -> Result<DecodedWalPut<'_>> {
    if src.len() < 12 {
        return Err(ZenonError::Corruption("truncated wal put payload".into()));
    }
    let table_id = TableId(u32::from_le_bytes(src[0..4].try_into().unwrap()));
    let part_len = u32::from_le_bytes(src[4..8].try_into().unwrap()) as usize;
    let pk_len = u32::from_le_bytes(src[8..12].try_into().unwrap()) as usize;
    let part_end = 12usize
        .checked_add(part_len)
        .ok_or_else(|| ZenonError::Corruption("wal put part_len overflow".into()))?;
    let pk_end = part_end
        .checked_add(pk_len)
        .ok_or_else(|| ZenonError::Corruption("wal put pk_len overflow".into()))?;
    if pk_end > src.len() {
        return Err(ZenonError::Corruption("truncated wal put slices".into()));
    }
    Ok(DecodedWalPut {
        table_id,
        partition_key: &src[12..part_end],
        pk_bytes: &src[part_end..pk_end],
        tuple_bytes: &src[pk_end..],
    })
}

pub fn encode_wal_delete_payload(
    table_id: TableId,
    partition_key: &[u8],
    pk_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + partition_key.len() + pk_bytes.len());
    out.extend_from_slice(&table_id.0.to_le_bytes());
    out.extend_from_slice(&(partition_key.len() as u32).to_le_bytes());
    out.extend_from_slice(&(pk_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(partition_key);
    out.extend_from_slice(pk_bytes);
    out
}

pub fn decode_wal_delete_payload(src: &[u8]) -> Result<DecodedWalDelete<'_>> {
    if src.len() < 12 {
        return Err(ZenonError::Corruption(
            "truncated wal delete payload".into(),
        ));
    }
    let table_id = TableId(u32::from_le_bytes(src[0..4].try_into().unwrap()));
    let part_len = u32::from_le_bytes(src[4..8].try_into().unwrap()) as usize;
    let pk_len = u32::from_le_bytes(src[8..12].try_into().unwrap()) as usize;
    let part_end = 12usize
        .checked_add(part_len)
        .ok_or_else(|| ZenonError::Corruption("wal delete part_len overflow".into()))?;
    let pk_end = part_end
        .checked_add(pk_len)
        .ok_or_else(|| ZenonError::Corruption("wal delete pk_len overflow".into()))?;
    if pk_end != src.len() {
        return Err(ZenonError::Corruption(
            "invalid wal delete payload length".into(),
        ));
    }
    Ok(DecodedWalDelete {
        table_id,
        partition_key: &src[12..part_end],
        pk_bytes: &src[part_end..pk_end],
    })
}
