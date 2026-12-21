use std::sync::Arc;
use std::sync::atomic::Ordering;

use hashbrown::{HashMap, HashSet};
use zenon_core::{
    BucketId, ColType, IndexId, NamespaceId, PreAggregates, Result, StorageEnv, TableId,
    TableSchema, TabletId, TxId, VECTOR_BATCH_SIZE, Value, ZenonError, decode_tuple,
    encode_key_into, hash_partition_bucket,
};
use zenon_planner::{CatalogProvider, DdlPlan, TxControlPlan};
use zenon_storage::{
    BucketRangeTable, ColdPaxPage, ColdPaxTablet, DEFAULT_NS_ID, PAX_PAGE_ROWS, SYSTEM_NS_ID,
    TableStore, Tablet, hash_bytes_u64,
};
use zenon_worker::{
    EvaluatedZonePred, InsertOutcome, PARALLEL_SCAN_MIN_PAGES, PARALLEL_SCAN_MIN_ROWS,
    QueryBackend, RollupDef, TxExecResult, VectorBatch, batch_worker_count, parallel_map_pages,
};

use super::pax_scan::{
    PageSelResult, derive_part_key_from_pk, extract_key_bytes, find_tablet_for_pk,
    pax_page_live_sel, pax_page_to_batch_direct,
};
use super::{
    NamespaceSnapshotEntry, OVERLAY_SHARDS, WorkerReadMetrics, ZenonEngine, ZenonScanCursor,
    lookup_catalog_table_id,
};

#[derive(Clone, Default)]
struct OverlayShard {
    entries: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

#[derive(Clone)]
pub(super) struct HotOverlayMap {
    shards: Vec<Arc<OverlayShard>>,
    live_count: usize,
    total_entries: usize,
}

impl HotOverlayMap {
    fn empty() -> Self {
        let empty_shard = Arc::new(OverlayShard::default());
        Self {
            shards: vec![empty_shard; OVERLAY_SHARDS],
            live_count: 0,
            total_entries: 0,
        }
    }

    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.total_entries == 0
    }

    #[inline(always)]
    pub(super) fn has_live(&self) -> bool {
        self.live_count > 0
    }

    #[inline]
    pub(super) fn get(&self, pk: &[u8]) -> Option<Option<&[u8]>> {
        if self.total_entries == 0 {
            return None;
        }
        let shard_idx = (hash_bytes_u64(pk) as usize) & (OVERLAY_SHARDS - 1);
        let entries = &self.shards[shard_idx].entries;
        if entries.is_empty() {
            return None;
        }
        let pos = entries
            .binary_search_by(|(k, _)| k.as_slice().cmp(pk))
            .ok()?;
        Some(entries[pos].1.as_deref())
    }

    fn upsert(&mut self, pk: Vec<u8>, val: Option<Vec<u8>>) {
        let shard_idx = (hash_bytes_u64(&pk) as usize) & (OVERLAY_SHARDS - 1);
        let shard = Arc::make_mut(&mut self.shards[shard_idx]);
        match shard
            .entries
            .binary_search_by(|(k, _)| k.as_slice().cmp(pk.as_slice()))
        {
            Ok(pos) => {
                let was_live = shard.entries[pos].1.is_some();
                let now_live = val.is_some();
                shard.entries[pos].1 = val;
                if !was_live && now_live {
                    self.live_count += 1;
                } else if was_live && !now_live {
                    self.live_count = self.live_count.saturating_sub(1);
                }
            }
            Err(pos) => {
                if val.is_some() {
                    self.live_count += 1;
                }
                self.total_entries += 1;
                shard.entries.insert(pos, (pk, val));
            }
        }
    }

    pub(super) fn for_each_live<F>(&self, mut f: F)
    where
        F: FnMut(&[u8], &[u8]),
    {
        if self.live_count == 0 {
            return;
        }
        for shard in &self.shards {
            if shard.entries.is_empty() {
                continue;
            }
            for (k, v) in &shard.entries {
                if let Some(payload) = v.as_deref() {
                    f(k.as_slice(), payload);
                }
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct TabletSnapshot {
    pub(crate) cold: Option<Arc<ColdPaxTablet>>,
    pub(crate) deleted_bits: Arc<Vec<u64>>,
    pub(crate) total_cold_rows: usize,
    pub(crate) dead_count: usize,
    pub(super) hot_overlay: HotOverlayMap,
}

impl TabletSnapshot {
    pub(super) fn from_tablet(tablet: &Tablet) -> Self {
        let cold = tablet.cold.clone();
        let total_cold_rows = tablet.delta.total_cold_rows();
        let mut deleted_bits = vec![0u64; total_cold_rows.div_ceil(64)];
        let mut dead_count = 0usize;
        if tablet.delta.dead_count() > 0 {
            for idx in 0..total_cold_rows {
                if tablet.delta.is_deleted(idx) {
                    deleted_bits[idx >> 6] |= 1u64 << (idx & 63);
                    dead_count += 1;
                }
            }
        }

        let mut hot_overlay = HotOverlayMap::empty();
        for (k, meta, payload) in tablet.delta.overlay.scan_raw() {
            if meta.deleted {
                hot_overlay.upsert(k.to_vec(), None);
            } else {
                hot_overlay.upsert(k.to_vec(), Some(payload.to_vec()));
            }
        }
        for (k, meta, payload) in tablet.hot.scan_raw() {
            if meta.deleted {
                hot_overlay.upsert(k.to_vec(), None);
            } else {
                hot_overlay.upsert(k.to_vec(), Some(payload.to_vec()));
            }
        }

        Self {
            cold,
            deleted_bits: Arc::new(deleted_bits),
            total_cold_rows,
            dead_count,
            hot_overlay,
        }
    }

    #[inline(always)]
    pub(super) fn is_cold_deleted(&self, global_row_idx: usize) -> bool {
        if self.dead_count == 0 || global_row_idx >= self.total_cold_rows {
            return false;
        }
        (self.deleted_bits[global_row_idx >> 6] & (1u64 << (global_row_idx & 63))) != 0
    }

    #[inline]
    pub(super) fn page_dead_count(&self, page_idx: usize, row_count: usize) -> usize {
        if self.dead_count == 0 || row_count == 0 {
            return 0;
        }
        let start_word = (page_idx * PAX_PAGE_ROWS) >> 6;
        let full_words = row_count >> 6;
        let rem_bits = row_count & 63;
        let mut count = 0usize;
        for w in 0..full_words {
            if let Some(&word) = self.deleted_bits.get(start_word + w) {
                count += word.count_ones() as usize;
            }
        }
        if rem_bits > 0
            && let Some(&word) = self.deleted_bits.get(start_word + full_words)
        {
            let mask = (1u64 << rem_bits) - 1;
            count += (word & mask).count_ones() as usize;
        }
        count
    }

    fn mark_cold_deleted(&mut self, global_row_idx: usize) {
        if global_row_idx >= self.total_cold_rows {
            return;
        }
        let word = global_row_idx >> 6;
        let mask = 1u64 << (global_row_idx & 63);
        if (self.deleted_bits[word] & mask) != 0 {
            return;
        }
        let bits = Arc::make_mut(&mut self.deleted_bits);
        bits[word] |= mask;
        self.dead_count += 1;
    }

    #[inline]
    pub(super) fn is_pure_clean_cold(&self) -> bool {
        self.dead_count == 0
            && self.hot_overlay.is_empty()
            && self.cold.as_ref().is_some_and(|c| c.all_visible)
    }

    fn lookup_row(&self, schema: &TableSchema, pk_bytes: &[u8]) -> Result<Option<Vec<Value>>> {
        if let Some(entry) = self.hot_overlay.get(pk_bytes) {
            return match entry {
                Some(payload) => Ok(Some(decode_tuple(schema, payload)?)),
                None => Ok(None),
            };
        }
        let Some(cold) = self.cold.as_ref() else {
            return Ok(None);
        };
        let Some((page_idx, row_in_page, global_idx)) = cold.find_row_by_key(pk_bytes) else {
            return Ok(None);
        };
        if self.is_cold_deleted(global_idx) {
            return Ok(None);
        }
        Ok(Some(cold.decode_row(schema, page_idx, row_in_page)))
    }
}

type IndexKeyMap = HashMap<Vec<u8>, Vec<Vec<u8>>>;

#[derive(Clone)]
pub(crate) struct TableSnapshot {
    pub(crate) schema: TableSchema,
    pub(crate) buckets: Vec<BucketRangeTable>,
    pub(crate) tablets: HashMap<TabletId, Arc<TabletSnapshot>>,
    pub(crate) pre_aggregates: Option<Vec<PreAggregates>>,
    pub(crate) indexes: HashMap<IndexId, Arc<IndexKeyMap>>,
}

impl TableSnapshot {
    pub(super) fn from_store(store: &TableStore) -> Self {
        let mut tablets = HashMap::with_capacity(store.tablet_count());
        for tablet in store.tablets_iter() {
            tablets.insert(tablet.id, Arc::new(TabletSnapshot::from_tablet(tablet)));
        }
        let mut snap = Self {
            schema: store.schema.clone(),
            buckets: store.buckets.clone(),
            tablets,
            pre_aggregates: None,
            indexes: HashMap::new(),
        };
        snap.pre_aggregates = snap.compute_pre_aggregates();
        if !snap.schema.indexes.is_empty() {
            snap.rebuild_indexes();
        }
        snap
    }

    fn compute_pre_aggregates(&self) -> Option<Vec<PreAggregates>> {
        if self.tablets.is_empty() {
            return None;
        }
        let col_count = self.schema.cols.len();
        let mut combined = vec![PreAggregates::default(); col_count];
        for tablet in self.tablets.values() {
            if !tablet.is_pure_clean_cold() {
                return None;
            }
            let cold = tablet.cold.as_ref()?;
            for (dst, src) in combined.iter_mut().zip(cold.tablet_pre_aggregates.iter()) {
                dst.merge(src);
            }
        }
        Some(combined)
    }

    fn rebuild_indexes(&mut self) {
        self.indexes.clear();
        if self.schema.indexes.is_empty() {
            return;
        }
        let mut maps: HashMap<IndexId, IndexKeyMap> =
            HashMap::with_capacity(self.schema.indexes.len());
        for idx in &self.schema.indexes {
            maps.insert(idx.id, HashMap::new());
        }
        for tablet in self.tablets.values() {
            if let Some(cold) = tablet.cold.as_ref() {
                for (page_idx, page) in cold.pages.iter().enumerate() {
                    let base = page_idx * PAX_PAGE_ROWS;
                    for r in 0..page.row_count {
                        if tablet.is_cold_deleted(base + r) {
                            continue;
                        }
                        let row = page.decode_row(&self.schema, r);
                        let pk = &page.pk_keys[r];
                        for idx in &self.schema.indexes {
                            let prefix = extract_key_bytes(&idx.cols, &row);
                            maps.get_mut(&idx.id)
                                .unwrap()
                                .entry(prefix)
                                .or_default()
                                .push(pk.clone());
                        }
                    }
                }
            }
            tablet.hot_overlay.for_each_live(|pk, payload| {
                if let Ok(row) = decode_tuple(&self.schema, payload) {
                    for idx in &self.schema.indexes {
                        let prefix = extract_key_bytes(&idx.cols, &row);
                        maps.get_mut(&idx.id)
                            .unwrap()
                            .entry(prefix)
                            .or_default()
                            .push(pk.to_vec());
                    }
                }
            });
        }
        for (id, map) in maps {
            self.indexes.insert(id, Arc::new(map));
        }
    }

    #[inline]
    pub(super) fn route_tablet(&self, part_bytes: &[u8], pk_bytes: &[u8]) -> TabletId {
        let bucket = if self.schema.pure_range {
            0usize
        } else {
            hash_partition_bucket(part_bytes, self.schema.bucket_count).0 as usize
        };
        self.buckets[bucket].route_pk(pk_bytes)
    }

    fn lookup_pk_values(&self, pk_values: &[Value]) -> Result<Option<Vec<Value>>> {
        let mut pk_bytes = Vec::with_capacity(32);
        encode_key_into(pk_values, &mut pk_bytes);
        if let Some(part_bytes) = derive_part_key_from_pk(&self.schema, pk_values, &pk_bytes) {
            let tid = self.route_tablet(&part_bytes, &pk_bytes);
            if let Some(tablet) = self.tablets.get(&tid) {
                return tablet.lookup_row(&self.schema, &pk_bytes);
            }
            return Ok(None);
        }
        self.lookup_pk_bytes(&pk_bytes)
    }

    fn lookup_pk_bytes(&self, pk_bytes: &[u8]) -> Result<Option<Vec<Value>>> {
        if self.schema.pure_range || self.schema.layout.partition_cols == self.schema.layout.pk_cols
        {
            let tid = self.route_tablet(pk_bytes, pk_bytes);
            if let Some(tablet) = self.tablets.get(&tid) {
                return tablet.lookup_row(&self.schema, pk_bytes);
            }
            return Ok(None);
        }
        for bucket in &self.buckets {
            let tid = bucket.route_pk(pk_bytes);
            if let Some(tablet) = self.tablets.get(&tid)
                && let Some(row) = tablet.lookup_row(&self.schema, pk_bytes)?
            {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    pub(super) fn tablets_for_bucket(&self, bucket: Option<BucketId>) -> Vec<&TabletSnapshot> {
        match bucket {
            Some(b) => {
                let mut v = Vec::new();
                if let Some(brt) = self.buckets.get(b.0 as usize) {
                    for r in &brt.ranges {
                        if let Some(t) = self.tablets.get(&r.tablet_id) {
                            v.push(t.as_ref());
                        }
                    }
                }
                v
            }
            None => {
                let mut pairs: Vec<(TabletId, &TabletSnapshot)> = self
                    .tablets
                    .iter()
                    .map(|(&id, t)| (id, t.as_ref()))
                    .collect();
                pairs.sort_unstable_by_key(|(id, _)| *id);
                pairs.into_iter().map(|(_, t)| t).collect()
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct RollupSnapshot {
    pub(crate) def: RollupDef,
    pub(crate) groups: Vec<(Vec<Value>, PreAggregates)>,
}

#[derive(Clone)]
pub(crate) struct ReadSnapshot {
    pub(crate) by_name: HashMap<(NamespaceId, String), TableId>,
    pub(crate) tables: HashMap<TableId, Arc<TableSnapshot>>,
    pub(crate) rollups: HashMap<(NamespaceId, String), Arc<RollupSnapshot>>,
    pub(crate) ns_by_name: HashMap<String, u32>,
    pub(crate) namespaces: Vec<NamespaceSnapshotEntry>,
    pub(crate) active_namespaces: HashSet<u32>,
    pub(crate) wal_checkpoint_lsn: u64,
    pub(crate) pax_checkpoint_lsn: u64,
    pub(crate) pax_manifest_gen: u64,
    pub(crate) epoch: u64,
    pub(crate) last_tx_id: TxId,
}

impl ReadSnapshot {
    pub(crate) fn empty() -> Self {
        let mut ns_by_name = HashMap::new();
        ns_by_name.insert("system".into(), SYSTEM_NS_ID);
        ns_by_name.insert("default".into(), DEFAULT_NS_ID);
        let mut active_namespaces = HashSet::new();
        active_namespaces.insert(SYSTEM_NS_ID);
        Self {
            by_name: HashMap::new(),
            tables: HashMap::new(),
            rollups: HashMap::new(),
            ns_by_name,
            namespaces: vec![
                NamespaceSnapshotEntry {
                    ns_id: SYSTEM_NS_ID,
                    name: "system".into(),
                    state: "Active".into(),
                    ram_bytes: 0,
                    pax_disk_bytes: 0,
                },
                NamespaceSnapshotEntry {
                    ns_id: DEFAULT_NS_ID,
                    name: "default".into(),
                    state: "Dormant".into(),
                    ram_bytes: 0,
                    pax_disk_bytes: 0,
                },
            ],
            active_namespaces,
            wal_checkpoint_lsn: 0,
            pax_checkpoint_lsn: 0,
            pax_manifest_gen: 0,
            epoch: 1,
            last_tx_id: TxId(1),
        }
    }

    #[inline]
    pub(crate) fn table_by_name_in_ns(
        &self,
        ns_id: NamespaceId,
        name: &str,
    ) -> Option<&TableSchema> {
        let id = lookup_catalog_table_id(&self.by_name, ns_id, name)?;
        self.tables.get(&id).map(|t| &t.schema)
    }

    #[inline]
    pub(crate) fn table_id_by_name_in_ns(&self, ns_id: NamespaceId, name: &str) -> Option<TableId> {
        lookup_catalog_table_id(&self.by_name, ns_id, name)
    }

    #[inline]
    pub(crate) fn ns_id_by_name(&self, name: &str) -> Option<u32> {
        if let Some(&id) = self.ns_by_name.get(name) {
            return Some(id);
        }
        if name.bytes().any(|b| b.is_ascii_uppercase()) {
            self.ns_by_name.get(&name.to_ascii_lowercase()).copied()
        } else {
            None
        }
    }
}

impl CatalogProvider for ReadSnapshot {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.table_by_name_in_ns(NamespaceId::DEFAULT, name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.tables.get(&id).map(|t| &t.schema)
    }

    fn schema_epoch(&self) -> u64 {
        self.epoch
    }
}

pub(super) struct NsSnapshotView<'a> {
    pub(super) ns_id: NamespaceId,
    pub(super) snap: &'a ReadSnapshot,
}

impl CatalogProvider for NsSnapshotView<'_> {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.snap.table_by_name_in_ns(self.ns_id, name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.snap.table_by_id(id)
    }

    fn schema_epoch(&self) -> u64 {
        self.snap.epoch
    }

    fn namespace_id(&self) -> u32 {
        self.ns_id.0
    }
}

pub(super) struct SnapshotBackend<'a> {
    pub(super) ns_id: NamespaceId,
    pub(super) snap: &'a ReadSnapshot,
    pub(super) metrics: &'a WorkerReadMetrics,
}

impl CatalogProvider for SnapshotBackend<'_> {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.snap.table_by_name_in_ns(self.ns_id, name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.snap.table_by_id(id)
    }

    fn schema_epoch(&self) -> u64 {
        self.snap.schema_epoch()
    }

    fn namespace_id(&self) -> u32 {
        self.ns_id.0
    }
}

impl QueryBackend for SnapshotBackend<'_> {
    type ScanCursor<'a>
        = ZenonScanCursor
    where
        Self: 'a;

    fn pre_aggregates(&self, table_id: TableId, col_idx: Option<u16>) -> Option<PreAggregates> {
        let table = self.snap.tables.get(&table_id)?;
        let pre = table.pre_aggregates.as_ref()?;
        let pa = *pre.get(col_idx.unwrap_or(0) as usize)?;
        self.metrics.pre_agg_hits.fetch_add(1, Ordering::Relaxed);
        Some(pa)
    }

    fn pk_lookup(&self, table_id: TableId, pk_values: &[Value]) -> Result<Option<Vec<Value>>> {
        let table = self
            .snap
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?;
        table.lookup_pk_values(pk_values)
    }

    fn index_lookup(
        &self,
        table_id: TableId,
        index_id: IndexId,
        _is_local: bool,
        _bucket: Option<BucketId>,
        key_values: &[Value],
    ) -> Result<Vec<Vec<Value>>> {
        let table = self
            .snap
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?;
        let Some(idx_map) = table.indexes.get(&index_id) else {
            return Ok(Vec::new());
        };
        let mut prefix = Vec::with_capacity(32);
        encode_key_into(key_values, &mut prefix);
        let Some(pks) = idx_map.get(&prefix) else {
            return Ok(Vec::new());
        };
        let mut rows = Vec::with_capacity(pks.len());
        for pk_bytes in pks {
            if let Some(row) = table.lookup_pk_bytes(pk_bytes)? {
                rows.push(row);
            }
        }
        Ok(rows)
    }

    fn open_scan<'a>(
        &'a self,
        table_id: TableId,
        bucket: Option<BucketId>,
        zone_preds: &[EvaluatedZonePred],
    ) -> Result<Self::ScanCursor<'a>> {
        let table = self
            .snap
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?;
        let schema = &table.schema;
        let col_types: Vec<ColType> = schema.cols.iter().map(|c| c.col_type).collect();
        let target_tablets = table.tablets_for_bucket(bucket);

        let mut batches = Vec::new();
        let mut hot_rows: Vec<Vec<Value>> = Vec::new();
        let mut pruned_pages = 0u64;

        struct ScanPageRef<'p> {
            tablet: &'p TabletSnapshot,
            page_idx: usize,
            page: &'p ColdPaxPage,
        }

        let mut cold_pages: Vec<ScanPageRef<'_>> = Vec::new();
        let mut total_cold_rows = 0usize;
        for tablet in &target_tablets {
            if let Some(cold) = tablet.cold.as_ref() {
                for (page_idx, page) in cold.pages.iter().enumerate() {
                    if page.row_count == 0 {
                        continue;
                    }
                    total_cold_rows += page.row_count;
                    cold_pages.push(ScanPageRef {
                        tablet,
                        page_idx,
                        page,
                    });
                }
            }
        }

        let decode_slice = |slice: &[ScanPageRef<'_>]| -> Result<(Vec<VectorBatch>, u64)> {
            let mut local_batches = Vec::with_capacity(slice.len());
            let mut local_pruned = 0u64;
            for item in slice {
                let pruned = zone_preds.iter().any(|zp| {
                    !zp.may_match(&item.page.zone_maps[zp.col_idx as usize])
                        || !zp.may_match_bloom(&item.page.bloom_filters[zp.col_idx as usize])
                });
                if pruned {
                    local_pruned += 1;
                    continue;
                }
                let dead_in_page = item
                    .tablet
                    .page_dead_count(item.page_idx, item.page.row_count);
                if dead_in_page >= item.page.row_count {
                    continue;
                }
                let base = item.page_idx * PAX_PAGE_ROWS;
                match pax_page_live_sel(
                    item.page,
                    dead_in_page,
                    |r| item.tablet.is_cold_deleted(base + r),
                    zone_preds,
                ) {
                    PageSelResult::Empty => continue,
                    PageSelResult::AllLive => {
                        local_batches.push(pax_page_to_batch_direct(item.page, &col_types, None)?);
                    }
                    PageSelResult::Selected(sel) => {
                        local_batches.push(pax_page_to_batch_direct(
                            item.page,
                            &col_types,
                            Some(sel),
                        )?);
                    }
                }
            }
            Ok((local_batches, local_pruned))
        };

        let num_workers = batch_worker_count();
        if cold_pages.len() >= PARALLEL_SCAN_MIN_PAGES
            && total_cold_rows >= PARALLEL_SCAN_MIN_ROWS
            && num_workers > 1
        {
            let parts = parallel_map_pages(&cold_pages, num_workers, decode_slice);
            self.metrics
                .parallel_batch_scans
                .fetch_add(1, Ordering::Relaxed);
            for part in parts {
                let (part_batches, part_pruned) = part?;
                batches.extend(part_batches);
                pruned_pages += part_pruned;
            }
        } else if !cold_pages.is_empty() {
            let (local_batches, local_pruned) = decode_slice(&cold_pages)?;
            batches.extend(local_batches);
            pruned_pages += local_pruned;
        }

        for tablet in target_tablets {
            if tablet.hot_overlay.has_live() {
                let mut decode_err: Option<ZenonError> = None;
                tablet.hot_overlay.for_each_live(|_pk, payload| {
                    if decode_err.is_some() {
                        return;
                    }
                    match decode_tuple(schema, payload) {
                        Ok(row) => hot_rows.push(row),
                        Err(e) => decode_err = Some(e),
                    }
                });
                if let Some(e) = decode_err {
                    return Err(e);
                }
            }
        }

        if pruned_pages > 0 {
            self.metrics
                .pages_pruned
                .fetch_add(pruned_pages, Ordering::Relaxed);
        }

        for chunk in hot_rows.chunks(VECTOR_BATCH_SIZE) {
            batches.push(VectorBatch::from_rows(&col_types, chunk)?);
        }

        Ok(ZenonScanCursor {
            batches: batches.into_iter(),
        })
    }

    fn cooperative_yield(&self) {
        self.metrics.batches_yielded.fetch_add(1, Ordering::Relaxed);
    }

    fn insert_row(&mut self, _table_id: TableId, _row: Vec<Value>) -> Result<InsertOutcome> {
        Err(ZenonError::InvalidArg("read-only snapshot backend".into()))
    }

    fn update_row(
        &mut self,
        _table_id: TableId,
        _old_pk: &[Value],
        _new_row: Vec<Value>,
    ) -> Result<Vec<Value>> {
        Err(ZenonError::InvalidArg("read-only snapshot backend".into()))
    }

    fn delete_row(&mut self, _table_id: TableId, _pk: &[Value]) -> Result<bool> {
        Err(ZenonError::InvalidArg("read-only snapshot backend".into()))
    }

    fn exec_ddl(&mut self, _ddl: &DdlPlan) -> Result<String> {
        Err(ZenonError::InvalidArg("read-only snapshot backend".into()))
    }

    fn exec_tx(&mut self, _tx: &TxControlPlan) -> Result<TxExecResult> {
        Err(ZenonError::InvalidArg("read-only snapshot backend".into()))
    }
}

impl<E: StorageEnv> ZenonEngine<E> {
    pub(crate) fn build_read_snapshot(&self) -> ReadSnapshot {
        let mut tables = HashMap::with_capacity(self.catalog.by_id.len());
        for &tid in self.catalog.by_id.keys() {
            if let Some(store) = self.tx_mgr.table(tid) {
                tables.insert(tid, Arc::new(TableSnapshot::from_store(store)));
            }
        }
        let mut rollups = HashMap::with_capacity(self.catalog.rollups.len());
        for def in &self.catalog.rollups {
            if let Some(rstore) = self.tx_mgr.rollup(&def.name)
                && let Some(schema) = self.catalog.by_id.get(&def.table_id)
            {
                rollups.insert(
                    (schema.tenant_id, def.name.clone()),
                    Arc::new(RollupSnapshot {
                        def: def.clone(),
                        groups: rstore.query_all(),
                    }),
                );
            }
        }
        let namespaces = self.list_namespaces();
        let mut ns_by_name = HashMap::with_capacity(namespaces.len());
        let mut active_namespaces = HashSet::with_capacity(namespaces.len());
        for entry in &namespaces {
            ns_by_name.insert(entry.name.clone(), entry.ns_id);
            if entry.state == "Active" {
                active_namespaces.insert(entry.ns_id);
            }
        }
        ReadSnapshot {
            by_name: self.catalog.by_name.clone(),
            tables,
            rollups,
            ns_by_name,
            namespaces,
            active_namespaces,
            wal_checkpoint_lsn: self.wal_checkpoint_lsn().0,
            pax_checkpoint_lsn: self.pax_checkpoint_lsn().0,
            pax_manifest_gen: self.pax_manifest_gen(),
            epoch: self.catalog.epoch,
            last_tx_id: self.tx_mgr.hlc().current(),
        }
    }

    pub(crate) fn apply_dirty_keys_to_snapshot(
        &self,
        base: &ReadSnapshot,
        dirty_keys: &[(TableId, Vec<u8>)],
    ) -> ReadSnapshot {
        if dirty_keys.is_empty() {
            let mut next = base.clone();
            next.last_tx_id = self.tx_mgr.hlc().current();
            return next;
        }

        let mut next = base.clone();
        next.last_tx_id = self.tx_mgr.hlc().current();

        let mut grouped: HashMap<TableId, Vec<&[u8]>> = HashMap::new();
        for (tid, pk) in dirty_keys {
            grouped.entry(*tid).or_default().push(pk.as_slice());
        }

        for (table_id, pks) in grouped {
            let Some(store) = self.tx_mgr.table(table_id) else {
                continue;
            };
            let needs_full = match next.tables.get(&table_id) {
                None => true,
                Some(ts) => ts.buckets != store.buckets || ts.tablets.len() != store.tablet_count(),
            };
            if needs_full {
                next.tables
                    .insert(table_id, Arc::new(TableSnapshot::from_store(store)));
                continue;
            }

            let table_arc = next.tables.get_mut(&table_id).unwrap();
            let table_snap = Arc::make_mut(table_arc);
            let has_indexes = !table_snap.schema.indexes.is_empty();
            let mut seen_pks: HashSet<&[u8]> = HashSet::with_capacity(pks.len());

            for pk_bytes in pks {
                if !seen_pks.insert(pk_bytes) {
                    continue;
                }
                let old_row = if has_indexes {
                    table_snap.lookup_pk_bytes(pk_bytes).ok().flatten()
                } else {
                    None
                };

                let target_tid = find_tablet_for_pk(store, pk_bytes);
                let Some(tablet_id) = target_tid else {
                    continue;
                };
                let Some(src_tablet) = store.tablet(tablet_id) else {
                    continue;
                };

                let latest_val = if let Some((meta, payload)) = src_tablet.hot.get_raw(pk_bytes) {
                    if meta.deleted {
                        Some(None)
                    } else {
                        Some(Some(payload.to_vec()))
                    }
                } else if let Some((meta, payload)) = src_tablet.delta.overlay.get_raw(pk_bytes) {
                    if meta.deleted {
                        Some(None)
                    } else {
                        Some(Some(payload.to_vec()))
                    }
                } else {
                    None
                };

                let new_row = if has_indexes {
                    match &latest_val {
                        Some(Some(payload)) => decode_tuple(&table_snap.schema, payload).ok(),
                        Some(None) => None,
                        None => None,
                    }
                } else {
                    None
                };

                if let Some(tab_arc) = table_snap.tablets.get_mut(&tablet_id) {
                    let cold_changed = match (&tab_arc.cold, &src_tablet.cold) {
                        (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
                        (None, None) => false,
                        _ => true,
                    };
                    if cold_changed {
                        *tab_arc = Arc::new(TabletSnapshot::from_tablet(src_tablet));
                    } else if let Some(val) = latest_val {
                        let tab = Arc::make_mut(tab_arc);
                        if let Some((_, _, global_idx)) =
                            tab.cold.as_ref().and_then(|c| c.find_row_by_key(pk_bytes))
                            && src_tablet.delta.is_deleted(global_idx)
                        {
                            tab.mark_cold_deleted(global_idx);
                        }
                        tab.hot_overlay.upsert(pk_bytes.to_vec(), val);
                    }
                }

                if has_indexes {
                    for idx in &table_snap.schema.indexes {
                        let old_prefix = old_row.as_ref().map(|r| extract_key_bytes(&idx.cols, r));
                        let new_prefix = new_row.as_ref().map(|r| extract_key_bytes(&idx.cols, r));
                        if old_prefix == new_prefix {
                            continue;
                        }
                        if let Some(idx_arc) = table_snap.indexes.get_mut(&idx.id) {
                            let idx_map = Arc::make_mut(idx_arc);
                            if let Some(op) = old_prefix
                                && let Some(list) = idx_map.get_mut(&op)
                            {
                                list.retain(|k| k.as_slice() != pk_bytes);
                                if list.is_empty() {
                                    idx_map.remove(&op);
                                }
                            }
                            if let Some(np) = new_prefix {
                                let list = idx_map.entry(np).or_default();
                                if !list.iter().any(|k| k.as_slice() == pk_bytes) {
                                    list.push(pk_bytes.to_vec());
                                }
                            }
                        }
                    }
                }
            }

            table_snap.pre_aggregates = None;
        }

        if !self.catalog.rollups.is_empty() {
            for def in &self.catalog.rollups {
                if let Some(rstore) = self.tx_mgr.rollup(&def.name)
                    && let Some(schema) = self.catalog.by_id.get(&def.table_id)
                {
                    next.rollups.insert(
                        (schema.tenant_id, def.name.clone()),
                        Arc::new(RollupSnapshot {
                            def: def.clone(),
                            groups: rstore.query_all(),
                        }),
                    );
                }
            }
        }
        next.wal_checkpoint_lsn = self.wal_checkpoint_lsn().0;
        next.pax_checkpoint_lsn = self.pax_checkpoint_lsn().0;
        next.pax_manifest_gen = self.pax_manifest_gen();
        next.namespaces = self.list_namespaces();

        next
    }
}
