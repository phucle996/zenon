use std::sync::Arc;

use hashbrown::{HashMap, HashSet};
use zenon_box::BoxSchema;
use zenon_core::{
    BucketId, IndexId, NamespaceId, Result, StorageEnv, TableId, TableSchema, TabletId, TxId,
    Value, decode_tuple, decode_tuple_mask_into, decode_tuple_projected, derive_part_key_from_pk,
    encode_key_into, extract_index_key_bytes, fast_range_u16, wyhash_bytes,
};
use zenon_planner::CatalogProvider;
use zenon_storage::{
    BucketRangeTable, ColdPaxTablet, DEFAULT_NS_ID, PAX_PAGE_ROWS, PreAggregates, SYSTEM_NS_ID,
    TableStore, Tablet,
};
use zenon_worker::RollupDef;

use crate::pax::scan::find_tablet_for_pk;
use crate::state::hot_overlay::HotOverlayMap;
use crate::state::ordered_index::{OrderedIndexEntry, OrderedIndexMap};
use crate::{NamespaceSnapshotEntry, ZenonEngine, lookup_catalog_table_id};

const SMALL_DIRTY_KEY_CAP: usize = 8;

#[derive(Clone)]
pub(crate) struct TabletSnapshot {
    pub(crate) cold: Option<Arc<ColdPaxTablet>>,
    pub(crate) deleted_bits: Arc<Vec<u64>>,
    pub(crate) total_cold_rows: usize,
    pub(crate) dead_count: usize,
    pub(crate) hot_overlay: HotOverlayMap,
}

impl TabletSnapshot {
    pub(crate) fn from_tablet(tablet: &Tablet) -> Self {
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
            if meta.is_deleted() {
                hot_overlay.upsert(k, None);
            } else {
                hot_overlay.upsert(k, Some(payload));
            }
        }
        for (k, meta, payload) in tablet.hot.scan_raw() {
            if meta.is_deleted() {
                hot_overlay.upsert(k, None);
            } else {
                hot_overlay.upsert(k, Some(payload));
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
    pub(crate) fn is_cold_deleted(&self, global_row_idx: usize) -> bool {
        if self.dead_count == 0 || global_row_idx >= self.total_cold_rows {
            return false;
        }
        self.deleted_bits
            .get(global_row_idx >> 6)
            .is_some_and(|w| (*w & (1u64 << (global_row_idx & 63))) != 0)
    }

    #[inline]
    pub(crate) fn page_dead_count(&self, page_idx: usize, row_count: usize) -> usize {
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
    pub(crate) fn is_pure_clean_cold(&self) -> bool {
        self.dead_count == 0
            && self.hot_overlay.is_empty()
            && self.cold.as_ref().is_some_and(|c| c.all_visible)
    }

    #[inline]
    pub(crate) fn lookup_row_mask_into(
        &self,
        schema: &TableSchema,
        pk_bytes: &[u8],
        col_mask: u64,
        out: &mut Vec<Value>,
    ) -> Result<bool> {
        self.lookup_row_mask_with_hash_into(schema, pk_bytes, wyhash_bytes(pk_bytes), col_mask, out)
    }

    #[inline]
    pub(crate) fn lookup_row_mask_with_hash_into(
        &self,
        schema: &TableSchema,
        pk_bytes: &[u8],
        pk_hash: u64,
        col_mask: u64,
        out: &mut Vec<Value>,
    ) -> Result<bool> {
        if let Some(entry) = self.hot_overlay.get_with_hash(pk_bytes, pk_hash) {
            return match entry {
                Some(payload) => {
                    decode_tuple_mask_into(schema, payload, col_mask, out)?;
                    Ok(true)
                }
                None => Ok(false),
            };
        }
        let Some(cold) = self.cold.as_ref() else {
            return Ok(false);
        };
        let Some((page_idx, row_in_page, global_idx)) =
            cold.find_row_by_key_with_hash(pk_bytes, pk_hash)
        else {
            return Ok(false);
        };
        if self.is_cold_deleted(global_idx) {
            return Ok(false);
        }
        cold.decode_row_mask_into(schema, page_idx, row_in_page, col_mask, out);
        Ok(true)
    }

    fn lookup_row_projected_with_hash(
        &self,
        schema: &TableSchema,
        pk_bytes: &[u8],
        pk_hash: u64,
        col_mask: u64,
    ) -> Result<Option<Vec<Value>>> {
        if let Some(entry) = self.hot_overlay.get_with_hash(pk_bytes, pk_hash) {
            return match entry {
                Some(payload) => Ok(Some(decode_tuple_projected(schema, payload, col_mask)?)),
                None => Ok(None),
            };
        }
        let Some(cold) = self.cold.as_ref() else {
            return Ok(None);
        };
        let Some((page_idx, row_in_page, global_idx)) =
            cold.find_row_by_key_with_hash(pk_bytes, pk_hash)
        else {
            return Ok(None);
        };
        if self.is_cold_deleted(global_idx) {
            return Ok(None);
        }
        let mut out = Vec::with_capacity(schema.cols.len());
        cold.decode_row_mask_into(schema, page_idx, row_in_page, col_mask, &mut out);
        Ok(Some(out))
    }
}

#[derive(Clone)]
struct BucketDenseRange {
    min_key: Box<[u8]>,
    tablet_idx: u32,
}

#[derive(Clone)]
pub struct TableSnapshot {
    pub schema: Arc<TableSchema>,
    pub(crate) buckets: Vec<BucketRangeTable>,
    pub(crate) tablets: Vec<Arc<TabletSnapshot>>,
    tablet_ids: Arc<Vec<TabletId>>,
    bucket_single: Arc<Vec<u32>>,
    bucket_routes: Arc<Vec<Box<[BucketDenseRange]>>>,
    pub(crate) pre_aggregates: Option<Vec<PreAggregates>>,
    pub(crate) indexes: HashMap<IndexId, Arc<OrderedIndexMap>>,
    pub row_count: u64,
}

impl TableSnapshot {
    pub(crate) fn from_store(store: &TableStore, schema: Arc<TableSchema>) -> Self {
        let mut pairs: Vec<(TabletId, Arc<TabletSnapshot>)> =
            Vec::with_capacity(store.tablet_count());
        for tablet in store.tablets_iter() {
            pairs.push((tablet.id, Arc::new(TabletSnapshot::from_tablet(tablet))));
        }
        pairs.sort_unstable_by_key(|(id, _)| id.0);
        let mut tablet_ids = Vec::with_capacity(pairs.len());
        let mut tablets = Vec::with_capacity(pairs.len());
        for (id, snap) in pairs {
            tablet_ids.push(id);
            tablets.push(snap);
        }

        let mut bucket_single = Vec::with_capacity(store.buckets.len());
        let mut bucket_routes: Vec<Box<[BucketDenseRange]>> =
            Vec::with_capacity(store.buckets.len());
        for brt in &store.buckets {
            if brt.ranges.len() == 1 {
                let idx = tablet_ids
                    .binary_search(&brt.ranges[0].tablet_id)
                    .map_or(u32::MAX, |i| i as u32);
                bucket_single.push(idx);
                bucket_routes.push(Box::new([]));
            } else {
                bucket_single.push(u32::MAX);
                let mut ranges = Vec::with_capacity(brt.ranges.len());
                for r in &brt.ranges {
                    if let Ok(idx) = tablet_ids.binary_search(&r.tablet_id) {
                        ranges.push(BucketDenseRange {
                            min_key: r.min_key.clone().into_boxed_slice(),
                            tablet_idx: idx as u32,
                        });
                    }
                }
                bucket_routes.push(ranges.into_boxed_slice());
            }
        }

        let mut snap = Self {
            schema,
            buckets: store.buckets.clone(),
            tablets,
            tablet_ids: Arc::new(tablet_ids),
            bucket_single: Arc::new(bucket_single),
            bucket_routes: Arc::new(bucket_routes),
            pre_aggregates: None,
            indexes: HashMap::new(),
            row_count: 0,
        };
        snap.row_count = snap.compute_row_count();
        snap.pre_aggregates = snap.compute_pre_aggregates();
        if !snap.schema.indexes.is_empty() {
            snap.rebuild_indexes();
        }
        snap
    }

    #[inline(always)]
    fn tablet_index_of(&self, id: TabletId) -> Option<usize> {
        self.tablet_ids.binary_search(&id).ok()
    }

    #[cold]
    #[inline(never)]
    fn route_split_bucket_cold(&self, bucket: usize, pk_bytes: &[u8]) -> Option<usize> {
        let ranges = self.bucket_routes.get(bucket)?;
        if ranges.is_empty() {
            return None;
        }
        let pos = ranges
            .partition_point(|r| r.min_key.as_ref() <= pk_bytes)
            .saturating_sub(1);
        ranges.get(pos).map(|r| r.tablet_idx as usize)
    }

    #[inline(always)]
    fn route_bucket_idx(&self, bucket: usize, pk_bytes: &[u8]) -> Option<usize> {
        let &direct = self.bucket_single.get(bucket)?;
        if direct != u32::MAX {
            return Some(direct as usize);
        }
        self.route_split_bucket_cold(bucket, pk_bytes)
    }

    pub(crate) fn compute_row_count(&self) -> u64 {
        let mut total = 0u64;
        for tablet in &self.tablets {
            let cold_live = tablet.total_cold_rows.saturating_sub(tablet.dead_count) as u64;
            let hot_live = tablet.hot_overlay.live_count() as u64;
            total = total.saturating_add(cold_live).saturating_add(hot_live);
        }
        total
    }

    fn compute_pre_aggregates(&self) -> Option<Vec<PreAggregates>> {
        if self.tablets.is_empty() {
            return None;
        }
        let col_count = self.schema.cols.len();
        let mut combined = vec![PreAggregates::default(); col_count];
        for tablet in &self.tablets {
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
        let mut entries_by_idx: HashMap<IndexId, Vec<OrderedIndexEntry>> =
            HashMap::with_capacity(self.schema.indexes.len());
        for idx in &self.schema.indexes {
            entries_by_idx.insert(idx.id, Vec::new());
        }
        for tablet in &self.tablets {
            if let Some(cold) = tablet.cold.as_ref() {
                for (page_idx, page) in cold.pages.iter().enumerate() {
                    let base = page_idx * PAX_PAGE_ROWS;
                    for r in 0..page.row_count {
                        if tablet.is_cold_deleted(base + r) {
                            continue;
                        }
                        let row = page.decode_row(&self.schema, r);
                        let pk = page.pk_key(r);
                        for idx in &self.schema.indexes {
                            if !idx.matches_row(&row) {
                                continue;
                            }
                            let (idx_key, _) =
                                extract_index_key_bytes(&idx.cols, &idx.col_desc, &row);
                            entries_by_idx.get_mut(&idx.id).unwrap().push(
                                OrderedIndexEntry {
                                    idx_key: idx_key.into_boxed_slice(),
                                    pk_bytes: pk.to_vec().into_boxed_slice(),
                                },
                            );
                        }
                    }
                }
            }
            tablet.hot_overlay.for_each_live(|pk, payload| {
                if let Ok(row) = decode_tuple(&self.schema, payload) {
                    for idx in &self.schema.indexes {
                        if !idx.matches_row(&row) {
                            continue;
                        }
                        let (idx_key, _) =
                            extract_index_key_bytes(&idx.cols, &idx.col_desc, &row);
                        entries_by_idx.get_mut(&idx.id).unwrap().push(
                            OrderedIndexEntry {
                                idx_key: idx_key.into_boxed_slice(),
                                pk_bytes: pk.to_vec().into_boxed_slice(),
                            },
                        );
                    }
                }
            });
        }
        for (id, entries) in entries_by_idx {
            self.indexes
                .insert(id, Arc::new(OrderedIndexMap::from_entries(entries)));
        }
    }

    pub(crate) fn lookup_pk_values_projected(
        &self,
        pk_values: &[Value],
        col_mask: u64,
    ) -> Result<Option<Vec<Value>>> {
        let mut pk_bytes = Vec::with_capacity(32);
        encode_key_into(pk_values, &mut pk_bytes);
        let pk_hash = wyhash_bytes(&pk_bytes);
        if self.schema.pure_range || self.schema.layout.partition_cols == self.schema.layout.pk_cols
        {
            let bucket = if self.schema.pure_range {
                0usize
            } else {
                fast_range_u16(pk_hash, self.schema.bucket_count) as usize
            };
            if let Some(idx) = self.route_bucket_idx(bucket, &pk_bytes)
                && let Some(tablet) = self.tablets.get(idx)
            {
                return tablet.lookup_row_projected_with_hash(
                    &self.schema,
                    &pk_bytes,
                    pk_hash,
                    col_mask,
                );
            }
            return Ok(None);
        }
        if let Some(part_bytes) = derive_part_key_from_pk(&self.schema, pk_values, &pk_bytes) {
            let bucket = fast_range_u16(wyhash_bytes(&part_bytes), self.schema.bucket_count) as usize;
            if let Some(idx) = self.route_bucket_idx(bucket, &pk_bytes)
                && let Some(tablet) = self.tablets.get(idx)
            {
                return tablet.lookup_row_projected_with_hash(
                    &self.schema,
                    &pk_bytes,
                    pk_hash,
                    col_mask,
                );
            }
            return Ok(None);
        }
        self.lookup_pk_bytes_projected_with_hash(&pk_bytes, pk_hash, col_mask)
    }

    pub(crate) fn lookup_pk_bytes(&self, pk_bytes: &[u8]) -> Result<Option<Vec<Value>>> {
        self.lookup_pk_bytes_projected_with_hash(pk_bytes, wyhash_bytes(pk_bytes), u64::MAX)
    }

    fn lookup_pk_bytes_projected_with_hash(
        &self,
        pk_bytes: &[u8],
        pk_hash: u64,
        col_mask: u64,
    ) -> Result<Option<Vec<Value>>> {
        if self.schema.pure_range || self.schema.layout.partition_cols == self.schema.layout.pk_cols
        {
            let bucket = if self.schema.pure_range {
                0usize
            } else {
                fast_range_u16(pk_hash, self.schema.bucket_count) as usize
            };
            if let Some(idx) = self.route_bucket_idx(bucket, pk_bytes)
                && let Some(tablet) = self.tablets.get(idx)
            {
                return tablet.lookup_row_projected_with_hash(
                    &self.schema,
                    pk_bytes,
                    pk_hash,
                    col_mask,
                );
            }
            return Ok(None);
        }
        for bucket in 0..self.buckets.len() {
            if let Some(idx) = self.route_bucket_idx(bucket, pk_bytes)
                && let Some(tablet) = self.tablets.get(idx)
                && let Some(row) = tablet.lookup_row_projected_with_hash(
                    &self.schema,
                    pk_bytes,
                    pk_hash,
                    col_mask,
                )?
            {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    #[inline]
    pub(crate) fn lookup_pk_bytes_mask_into(
        &self,
        pk_bytes: &[u8],
        col_mask: u64,
        out: &mut Vec<Value>,
    ) -> Result<bool> {
        self.lookup_pk_bytes_mask_with_hash_into(pk_bytes, wyhash_bytes(pk_bytes), col_mask, out)
    }

    #[inline]
    pub(crate) fn lookup_pk_bytes_mask_with_hash_into(
        &self,
        pk_bytes: &[u8],
        pk_hash: u64,
        col_mask: u64,
        out: &mut Vec<Value>,
    ) -> Result<bool> {
        if self.schema.pure_range || self.schema.layout.partition_cols == self.schema.layout.pk_cols
        {
            let bucket = if self.schema.pure_range {
                0usize
            } else {
                fast_range_u16(pk_hash, self.schema.bucket_count) as usize
            };
            if let Some(idx) = self.route_bucket_idx(bucket, pk_bytes)
                && let Some(tablet) = self.tablets.get(idx)
            {
                return tablet.lookup_row_mask_with_hash_into(
                    &self.schema,
                    pk_bytes,
                    pk_hash,
                    col_mask,
                    out,
                );
            }
            return Ok(false);
        }
        for bucket in 0..self.buckets.len() {
            if let Some(idx) = self.route_bucket_idx(bucket, pk_bytes)
                && let Some(tablet) = self.tablets.get(idx)
                && tablet.lookup_row_mask_with_hash_into(
                    &self.schema,
                    pk_bytes,
                    pk_hash,
                    col_mask,
                    out,
                )?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn tablets_for_bucket_arcs(
        &self,
        bucket: Option<BucketId>,
    ) -> Vec<Arc<TabletSnapshot>> {
        match bucket {
            Some(b) => {
                let mut v = Vec::new();
                if let Some(brt) = self.buckets.get(b.0 as usize) {
                    for r in &brt.ranges {
                        if let Some(idx) = self.tablet_index_of(r.tablet_id)
                            && let Some(t) = self.tablets.get(idx)
                        {
                            v.push(Arc::clone(t));
                        }
                    }
                }
                v
            }
            None => self.tablets.clone(),
        }
    }

    pub(crate) fn tablets_for_bucket(&self, bucket: Option<BucketId>) -> Vec<&TabletSnapshot> {
        match bucket {
            Some(b) => {
                let mut v = Vec::new();
                if let Some(brt) = self.buckets.get(b.0 as usize) {
                    for r in &brt.ranges {
                        if let Some(idx) = self.tablet_index_of(r.tablet_id)
                            && let Some(t) = self.tablets.get(idx)
                        {
                            v.push(t.as_ref());
                        }
                    }
                }
                v
            }
            None => self.tablets.iter().map(Arc::as_ref).collect(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct RollupSnapshot {
    pub(crate) def: RollupDef,
    pub(crate) groups: Vec<(Vec<Value>, PreAggregates)>,
}

#[derive(Clone)]
pub struct ReadSnapshot {
    pub by_name: Arc<HashMap<(NamespaceId, String), TableId>>,
    pub schemas: Arc<HashMap<TableId, Arc<TableSchema>>>,
    pub tables: HashMap<TableId, Arc<TableSnapshot>>,
    pub boxes: Arc<Vec<BoxSchema>>,
    pub(crate) rollups: Arc<HashMap<(NamespaceId, String), Arc<RollupSnapshot>>>,
    pub ns_by_name: Arc<HashMap<String, u32>>,
    pub namespaces: Arc<Vec<NamespaceSnapshotEntry>>,
    pub active_namespaces: Arc<HashSet<u32>>,
    pub wal_checkpoint_lsn: u64,
    pub pax_checkpoint_lsn: u64,
    pub pax_manifest_gen: u64,
    pub epoch: u64,
    pub last_tx_id: TxId,
}

impl ReadSnapshot {
    pub fn empty() -> Self {
        let mut ns_by_name = HashMap::new();
        ns_by_name.insert("system".into(), SYSTEM_NS_ID);
        ns_by_name.insert("default".into(), DEFAULT_NS_ID);
        let mut active_namespaces = HashSet::new();
        active_namespaces.insert(SYSTEM_NS_ID);
        Self {
            by_name: Arc::new(HashMap::new()),
            schemas: Arc::new(HashMap::new()),
            tables: HashMap::new(),
            boxes: Arc::new(Vec::new()),
            rollups: Arc::new(HashMap::new()),
            ns_by_name: Arc::new(ns_by_name),
            namespaces: Arc::new(vec![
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
            ]),
            active_namespaces: Arc::new(active_namespaces),
            wal_checkpoint_lsn: 0,
            pax_checkpoint_lsn: 0,
            pax_manifest_gen: 0,
            epoch: 1,
            last_tx_id: TxId(1),
        }
    }

    #[inline]
    pub fn table_by_name_in_ns(&self, ns_id: NamespaceId, name: &str) -> Option<&TableSchema> {
        let id = lookup_catalog_table_id(&self.by_name, ns_id, name)?;
        self.tables
            .get(&id)
            .map(|t| t.schema.as_ref())
            .or_else(|| self.schemas.get(&id).map(Arc::as_ref))
    }

    #[inline]
    pub fn schema_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.tables
            .get(&id)
            .map(|t| t.schema.as_ref())
            .or_else(|| self.schemas.get(&id).map(Arc::as_ref))
    }

    #[inline]
    pub(crate) fn schema_arc_by_id(&self, id: TableId) -> Option<Arc<TableSchema>> {
        self.tables
            .get(&id)
            .map(|t| Arc::clone(&t.schema))
            .or_else(|| self.schemas.get(&id).map(Arc::clone))
    }

    #[inline]
    pub fn table_id_by_name_in_ns(&self, ns_id: NamespaceId, name: &str) -> Option<TableId> {
        lookup_catalog_table_id(&self.by_name, ns_id, name)
    }

    #[inline]
    pub fn ns_id_by_name(&self, name: &str) -> Option<u32> {
        if let Some(&id) = self.ns_by_name.get(name) {
            return Some(id);
        }
        if name.bytes().any(|b| b.is_ascii_uppercase()) {
            self.ns_by_name.get(&name.to_ascii_lowercase()).copied()
        } else {
            None
        }
    }

    #[inline]
    pub fn ns_name_by_id(&self, ns_id: u32) -> Option<&str> {
        self.namespaces
            .iter()
            .find(|n| n.ns_id == ns_id)
            .map(|n| n.name.as_str())
    }
}

impl CatalogProvider for ReadSnapshot {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.table_by_name_in_ns(NamespaceId::DEFAULT, name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.schema_by_id(id)
    }

    fn schema_epoch(&self) -> u64 {
        self.epoch
    }

    fn estimated_rows(&self, id: TableId) -> Option<u64> {
        self.tables.get(&id).map(|t| t.row_count)
    }
}

pub(crate) struct NsSnapshotView<'a> {
    pub(crate) ns_id: NamespaceId,
    pub(crate) snap: &'a ReadSnapshot,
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

    fn estimated_rows(&self, id: TableId) -> Option<u64> {
        self.snap.tables.get(&id).map(|t| t.row_count)
    }
}

impl<E: StorageEnv> ZenonEngine<E> {
    pub fn build_read_snapshot(&self) -> ReadSnapshot {
        let mut tables = HashMap::with_capacity(self.catalog.by_id.len());
        for (&tid, schema_arc) in &self.catalog.by_id {
            if let Some(store) = self.tx_mgr.table(tid) {
                tables.insert(
                    tid,
                    Arc::new(TableSnapshot::from_store(store, Arc::clone(schema_arc))),
                );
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
        let mut boxes: Vec<BoxSchema> = self.box_store.schemas().cloned().collect();
        boxes.sort_unstable_by_key(|b| b.id);
        ReadSnapshot {
            by_name: Arc::new(self.catalog.by_name.clone()),
            schemas: Arc::new(self.catalog.by_id.clone()),
            tables,
            boxes: Arc::new(boxes),
            rollups: Arc::new(rollups),
            ns_by_name: Arc::new(ns_by_name),
            namespaces: Arc::new(namespaces),
            active_namespaces: Arc::new(active_namespaces),
            wal_checkpoint_lsn: self.wal_checkpoint_lsn().0,
            pax_checkpoint_lsn: self.pax_checkpoint_lsn().0,
            pax_manifest_gen: self.pax_manifest_gen(),
            epoch: self.catalog.epoch,
            last_tx_id: self.tx_mgr.hlc().current(),
        }
    }

    fn apply_table_dirty_keys(
        &self,
        next: &mut ReadSnapshot,
        table_id: TableId,
        pks: &[&[u8]],
    ) {
        let Some(store) = self.tx_mgr.table(table_id) else {
            return;
        };
        let needs_full = match next.tables.get(&table_id) {
            None => true,
            Some(ts) => ts.buckets != store.buckets || ts.tablets.len() != store.tablet_count(),
        };
        if needs_full {
            let schema_arc = self
                .catalog
                .table_arc(table_id)
                .unwrap_or_else(|| Arc::new(store.schema.clone()));
            next.tables
                .insert(table_id, Arc::new(TableSnapshot::from_store(store, schema_arc)));
            return;
        }

        let Some(table_arc) = next.tables.get_mut(&table_id) else {
            return;
        };
        let table_snap = Arc::make_mut(table_arc);
        let has_indexes = !table_snap.schema.indexes.is_empty();
        let mut seen_pks: Option<HashSet<&[u8]>> = if pks.len() > SMALL_DIRTY_KEY_CAP {
            Some(HashSet::with_capacity(pks.len()))
        } else {
            None
        };

        for (pk_idx, &pk_bytes) in pks.iter().enumerate() {
            if let Some(seen) = seen_pks.as_mut() {
                if !seen.insert(pk_bytes) {
                    continue;
                }
            } else if pk_idx > 0 && pks[..pk_idx].contains(&pk_bytes) {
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
                if meta.is_deleted() {
                    Some(None)
                } else {
                    Some(Some(payload))
                }
            } else if let Some((meta, payload)) = src_tablet.delta.overlay.get_raw(pk_bytes) {
                if meta.is_deleted() {
                    Some(None)
                } else {
                    Some(Some(payload))
                }
            } else {
                None
            };

            let new_row = if has_indexes {
                match latest_val {
                    Some(Some(payload)) => decode_tuple(&table_snap.schema, payload).ok(),
                    Some(None) | None => None,
                }
            } else {
                None
            };

            if let Some(tab_idx) = table_snap.tablet_index_of(tablet_id)
                && let Some(tab_arc) = table_snap.tablets.get_mut(tab_idx)
            {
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
                    tab.hot_overlay.upsert(pk_bytes, val);
                }
            }

            if has_indexes {
                for idx in &table_snap.schema.indexes {
                    let old_prefix = old_row
                        .as_ref()
                        .filter(|r| idx.matches_row(r))
                        .map(|r| extract_index_key_bytes(&idx.cols, &idx.col_desc, r).0);
                    let new_prefix = new_row
                        .as_ref()
                        .filter(|r| idx.matches_row(r))
                        .map(|r| extract_index_key_bytes(&idx.cols, &idx.col_desc, r).0);
                    if old_prefix == new_prefix {
                        continue;
                    }
                    if let Some(idx_arc) = table_snap.indexes.get_mut(&idx.id) {
                        let idx_map = Arc::make_mut(idx_arc);
                        if let Some(op) = old_prefix {
                            idx_map.remove(&op, pk_bytes);
                        }
                        if let Some(np) = new_prefix {
                            idx_map.insert(&np, pk_bytes);
                        }
                    }
                }
            }
        }

        table_snap.row_count = table_snap.compute_row_count();
        table_snap.pre_aggregates = None;
    }

    #[cold]
    #[inline(never)]
    fn apply_many_dirty_keys_cold(
        &self,
        next: &mut ReadSnapshot,
        dirty_keys: &[(TableId, Vec<u8>)],
    ) {
        let mut grouped: HashMap<TableId, Vec<&[u8]>> = HashMap::new();
        for (tid, pk) in dirty_keys {
            grouped.entry(*tid).or_default().push(pk.as_slice());
        }
        for (table_id, pks) in grouped {
            self.apply_table_dirty_keys(next, table_id, &pks);
        }
    }

    pub fn apply_dirty_keys_to_snapshot(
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

        if let [(tid, pk)] = dirty_keys {
            self.apply_table_dirty_keys(&mut next, *tid, &[pk.as_slice()]);
        } else if dirty_keys.len() <= SMALL_DIRTY_KEY_CAP {
            let mut table_ids = [TableId(0); SMALL_DIRTY_KEY_CAP];
            let mut num_tables = 0usize;
            for (tid, _) in dirty_keys {
                if !table_ids[..num_tables].contains(tid) {
                    table_ids[num_tables] = *tid;
                    num_tables += 1;
                }
            }
            let mut pks_buf: [&[u8]; SMALL_DIRTY_KEY_CAP] = [&[]; SMALL_DIRTY_KEY_CAP];
            for &table_id in &table_ids[..num_tables] {
                let mut pk_count = 0usize;
                for (tid, pk) in dirty_keys {
                    if *tid == table_id {
                        pks_buf[pk_count] = pk.as_slice();
                        pk_count += 1;
                    }
                }
                self.apply_table_dirty_keys(&mut next, table_id, &pks_buf[..pk_count]);
            }
        } else {
            self.apply_many_dirty_keys_cold(&mut next, dirty_keys);
        }

        if !self.catalog.rollups.is_empty() {
            let rollups = Arc::make_mut(&mut next.rollups);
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
        }
        next.wal_checkpoint_lsn = self.wal_checkpoint_lsn().0;
        next.pax_checkpoint_lsn = self.pax_checkpoint_lsn().0;
        next.pax_manifest_gen = self.pax_manifest_gen();
        next.namespaces = Arc::new(self.list_namespaces());

        next
    }
}
