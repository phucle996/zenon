use std::sync::Arc;
use std::sync::atomic::Ordering;

use zenon_core::{
    BucketId, ColType, NamespaceId, Result, TableId, TableSchema, VECTOR_BATCH_SIZE, Value,
    ZenonError, decode_split_key_cols_into, encode_row_cols_key_into, fast_range_u16,
    hash_partition_bucket, wyhash_bytes,
};
use zenon_planner::{CatalogProvider, DdlPlan, TxControlPlan};
use zenon_storage::{PAX_PAGE_ROWS, PreAggregates};
use zenon_worker::{
    EvaluatedZonePred, IndexRangeScanReq, InsertOutcome, QueryBackend, TxExecResult, VectorBatch,
};

use crate::pax::scan::{
    PageSelResult, decode_hot_slice_projected, pax_page_live_sel, pax_page_to_batch_projected,
};
use crate::state::hot_overlay::OverlayShard;
use super::{ReadSnapshot, TabletSnapshot};
use crate::{WorkerReadMetrics, ZenonScanCursor};

pub struct LazyScanCursor {
    schema: Arc<TableSchema>,
    col_types: Vec<ColType>,
    needed_mask: Option<Vec<bool>>,
    zone_preds: Vec<EvaluatedZonePred>,
    cold_pages: Vec<(Arc<TabletSnapshot>, usize)>,
    cold_pos: usize,
    hot_shards: Vec<Arc<OverlayShard>>,
    hot_shard_pos: usize,
    hot_entry_pos: usize,
}

impl LazyScanCursor {
    pub(crate) fn next_batch(&mut self) -> Result<Option<VectorBatch>> {
        while self.cold_pos < self.cold_pages.len() {
            let (tablet, page_idx) = &self.cold_pages[self.cold_pos];
            let page_idx = *page_idx;
            self.cold_pos += 1;
            let Some(cold) = tablet.cold.as_ref() else {
                continue;
            };
            let Some(page) = cold.pages.get(page_idx) else {
                continue;
            };
            if page.row_count == 0 {
                continue;
            }
            let pruned = self.zone_preds.iter().any(|zp| {
                let ci = zp.col_idx as usize;
                page.zone_maps.get(ci).is_some_and(|zm| !zp.may_match(zm))
                    || page
                        .bloom_filters
                        .get(ci)
                        .is_some_and(|bf| !zp.may_match_bloom(bf))
            });
            if pruned {
                continue;
            }
            let dead_in_page = tablet.page_dead_count(page_idx, page.row_count);
            if dead_in_page >= page.row_count {
                continue;
            }
            let base = page_idx * PAX_PAGE_ROWS;
            match pax_page_live_sel(
                page,
                dead_in_page,
                |r| tablet.is_cold_deleted(base + r),
                &self.zone_preds,
            ) {
                PageSelResult::Empty => continue,
                PageSelResult::AllLive => {
                    return Ok(Some(pax_page_to_batch_projected(
                        page,
                        &self.schema,
                        &self.col_types,
                        None,
                        self.needed_mask.as_deref(),
                    )?));
                }
                PageSelResult::Selected(sel) => {
                    return Ok(Some(pax_page_to_batch_projected(
                        page,
                        &self.schema,
                        &self.col_types,
                        Some(sel),
                        self.needed_mask.as_deref(),
                    )?));
                }
            }
        }

        let mut payloads: Vec<&[u8]> = Vec::new();
        while self.hot_shard_pos < self.hot_shards.len() && payloads.len() < VECTOR_BATCH_SIZE {
            let shard = &self.hot_shards[self.hot_shard_pos];
            while self.hot_entry_pos < shard.len() && payloads.len() < VECTOR_BATCH_SIZE {
                let idx = self.hot_entry_pos;
                self.hot_entry_pos += 1;
                if let Some(raw) = shard.value_at(idx) {
                    payloads.push(raw);
                }
            }
            if self.hot_entry_pos >= shard.len() {
                self.hot_shard_pos += 1;
                self.hot_entry_pos = 0;
            }
        }

        if payloads.is_empty() {
            return Ok(None);
        }
        Ok(Some(decode_hot_slice_projected(
            &self.schema,
            &self.col_types,
            &payloads,
            self.needed_mask.as_deref(),
        )?))
    }
}

fn build_needed_mask(col_count: usize, needed_cols: Option<&[u16]>) -> Option<Vec<bool>> {
    let cols = needed_cols?;
    if cols.len() >= col_count {
        return None;
    }
    let mut mask = vec![false; col_count];
    for &c in cols {
        if let Some(slot) = mask.get_mut(c as usize) {
            *slot = true;
        }
    }
    Some(mask)
}

pub(crate) struct SnapshotBackend<'a> {
    pub(crate) ns_id: NamespaceId,
    pub(crate) snap: &'a ReadSnapshot,
    pub(crate) metrics: &'a WorkerReadMetrics,
    pub(crate) exec_limits: zenon_worker::ExecLimits,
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

    fn estimated_rows(&self, id: TableId) -> Option<u64> {
        self.snap.tables.get(&id).map(|t| t.row_count)
    }
}

impl QueryBackend for SnapshotBackend<'_> {
    type ScanCursor<'a>
        = ZenonScanCursor
    where
        Self: 'a;

    fn table_arc(&self, id: TableId) -> Option<Arc<TableSchema>> {
        self.snap.schema_arc_by_id(id)
    }

    fn pre_aggregates(&self, table_id: TableId, col_idx: Option<u16>) -> Option<PreAggregates> {
        let table = self.snap.tables.get(&table_id)?;
        let pre = table.pre_aggregates.as_ref()?;
        let pa = *pre.get(col_idx.unwrap_or(0) as usize)?;
        self.metrics.pre_agg_hits.fetch_add(1, Ordering::Relaxed);
        Some(pa)
    }

    fn exec_limits(&self) -> zenon_worker::ExecLimits {
        self.exec_limits
    }

    fn pk_lookup(&self, table_id: TableId, pk_values: &[Value]) -> Result<Option<Vec<Value>>> {
        self.pk_lookup_projected(table_id, pk_values, u64::MAX)
    }

    fn pk_lookup_projected(
        &self,
        table_id: TableId,
        pk_values: &[Value],
        col_mask: u64,
    ) -> Result<Option<Vec<Value>>> {
        let table = self
            .snap
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?;
        table.lookup_pk_values_projected(pk_values, col_mask)
    }

    fn index_range_scan_visit(
        &self,
        req: IndexRangeScanReq<'_>,
        visit: &mut dyn FnMut(&[Value]) -> Result<bool>,
    ) -> Result<()> {
        let table = self
            .snap
            .tables
            .get(&req.table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", req.table_id.0)))?;
        let Some(idx_map) = table.indexes.get(&req.index_id) else {
            return Ok(());
        };
        if req.limit == Some(0) {
            return Ok(());
        }
        let schema = table.schema.as_ref();
        let has_hash_bucket = req.bucket.is_some()
            && !schema.pure_range
            && !schema.layout.partition_cols.is_empty();
        let bucket_on_pk =
            has_hash_bucket && schema.layout.partition_cols == schema.layout.pk_cols;
        let mut effective_mask = req.col_mask;
        if has_hash_bucket && !bucket_on_pk && effective_mask != u64::MAX {
            for &c in &schema.layout.partition_cols {
                if c >= 64 {
                    effective_mask = u64::MAX;
                    break;
                }
                effective_mask |= 1u64 << c;
            }
        }

        if effective_mask != u64::MAX
            && schema.cols.len() <= 64
            && let Some(idx_def) = schema.indexes.iter().find(|i| i.id == req.index_id)
        {
            let mut idx_col_mask = 0u64;
            for &c in &idx_def.cols {
                idx_col_mask |= 1u64 << c;
            }
            let mut pk_col_mask = 0u64;
            for &c in &schema.layout.pk_cols {
                pk_col_mask |= 1u64 << c;
            }
            if (effective_mask & !(idx_col_mask | pk_col_mask)) == 0 {
                let need_idx_mask = effective_mask & idx_col_mask;
                let need_pk_mask = effective_mask & !idx_col_mask;
                let mut row_buf = vec![Value::Null; schema.cols.len()];
                let mut emitted = 0usize;
                let mut visit_err: Option<ZenonError> = None;
                let mut key_buf = Vec::with_capacity(32);
                idx_map.scan_range_entries(
                    req.lower,
                    req.upper,
                    req.reverse,
                    |prefix, key_suffix, pk_bytes| {
                        if bucket_on_pk
                            && let Some(target_bucket) = req.bucket
                            && hash_partition_bucket(pk_bytes, schema.bucket_count) != target_bucket
                        {
                            return true;
                        }
                        if need_idx_mask != 0
                            && let Err(e) = decode_split_key_cols_into(
                                schema,
                                prefix,
                                key_suffix,
                                &idx_def.cols,
                                &idx_def.col_desc,
                                need_idx_mask,
                                &mut row_buf,
                            )
                        {
                            visit_err = Some(e);
                            return false;
                        }
                        if need_pk_mask != 0
                            && let Err(e) = decode_split_key_cols_into(
                                schema,
                                &[],
                                pk_bytes,
                                &schema.layout.pk_cols,
                                &[],
                                need_pk_mask,
                                &mut row_buf,
                            )
                        {
                            visit_err = Some(e);
                            return false;
                        }
                        if has_hash_bucket
                            && !bucket_on_pk
                            && let Some(target_bucket) = req.bucket
                        {
                            encode_row_cols_key_into(
                                &schema.layout.partition_cols,
                                &row_buf,
                                &mut key_buf,
                            );
                            if hash_partition_bucket(&key_buf, schema.bucket_count) != target_bucket
                            {
                                return true;
                            }
                        }
                        emitted += 1;
                        match visit(&row_buf) {
                            Ok(keep_going) => keep_going && req.limit.is_none_or(|l| emitted < l),
                            Err(e) => {
                                visit_err = Some(e);
                                false
                            }
                        }
                    },
                );
                if let Some(e) = visit_err {
                    return Err(e);
                }
                return Ok(());
            }
        }

        let single_tablet = if table.tablets.len() == 1 {
            table.tablets.first().map(Arc::as_ref)
        } else {
            None
        };
        let mut row_buf = Vec::with_capacity(schema.cols.len());
        let mut emitted = 0usize;
        let mut visit_err: Option<ZenonError> = None;
        let mut key_buf = Vec::with_capacity(32);
        idx_map.scan_range_pks(req.lower, req.upper, req.reverse, |pk_bytes| {
            let found = if bucket_on_pk
                && let Some(target_bucket) = req.bucket
            {
                let pk_hash = wyhash_bytes(pk_bytes);
                if fast_range_u16(pk_hash, schema.bucket_count) != target_bucket.0 {
                    return true;
                }
                match single_tablet {
                    Some(tab) => tab.lookup_row_mask_with_hash_into(
                        schema,
                        pk_bytes,
                        pk_hash,
                        effective_mask,
                        &mut row_buf,
                    ),
                    None => table.lookup_pk_bytes_mask_with_hash_into(
                        pk_bytes,
                        pk_hash,
                        effective_mask,
                        &mut row_buf,
                    ),
                }
            } else {
                match single_tablet {
                    Some(tab) => {
                        tab.lookup_row_mask_into(schema, pk_bytes, effective_mask, &mut row_buf)
                    }
                    None => {
                        table.lookup_pk_bytes_mask_into(pk_bytes, effective_mask, &mut row_buf)
                    }
                }
            };
            match found {
                Ok(true) => {
                    if has_hash_bucket
                        && !bucket_on_pk
                        && let Some(target_bucket) = req.bucket
                    {
                        encode_row_cols_key_into(
                            &schema.layout.partition_cols,
                            &row_buf,
                            &mut key_buf,
                        );
                        if hash_partition_bucket(&key_buf, schema.bucket_count) != target_bucket {
                            return true;
                        }
                    }
                    emitted += 1;
                    match visit(&row_buf) {
                        Ok(keep_going) => keep_going && req.limit.is_none_or(|l| emitted < l),
                        Err(e) => {
                            visit_err = Some(e);
                            false
                        }
                    }
                }
                Ok(false) => true,
                Err(e) => {
                    visit_err = Some(e);
                    false
                }
            }
        });
        if let Some(e) = visit_err {
            return Err(e);
        }
        Ok(())
    }

    fn open_scan<'a>(
        &'a self,
        table_id: TableId,
        bucket: Option<BucketId>,
        zone_preds: &[EvaluatedZonePred],
    ) -> Result<Self::ScanCursor<'a>> {
        self.open_scan_projected(table_id, bucket, zone_preds, None)
    }

    fn open_scan_projected<'a>(
        &'a self,
        table_id: TableId,
        bucket: Option<BucketId>,
        zone_preds: &[EvaluatedZonePred],
        needed_cols: Option<&[u16]>,
    ) -> Result<Self::ScanCursor<'a>> {
        let table = self
            .snap
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?;
        let schema = &table.schema;
        let col_types: Vec<ColType> = schema.cols.iter().map(|c| c.col_type).collect();
        let needed_mask = build_needed_mask(col_types.len(), needed_cols);
        let target_tablets = table.tablets_for_bucket_arcs(bucket);

        let mut cold_pages = Vec::new();
        let mut hot_shards = Vec::new();
        for tablet in target_tablets {
            if let Some(cold) = tablet.cold.as_ref() {
                for (page_idx, page) in cold.pages.iter().enumerate() {
                    if page.row_count > 0 {
                        cold_pages.push((Arc::clone(&tablet), page_idx));
                    }
                }
            }
            if tablet.hot_overlay.has_live() {
                for shard in tablet.hot_overlay.shards() {
                    if !shard.is_empty() {
                        hot_shards.push(Arc::clone(shard));
                    }
                }
            }
        }

        Ok(ZenonScanCursor::Lazy(Box::new(LazyScanCursor {
            schema: Arc::clone(schema),
            col_types,
            needed_mask,
            zone_preds: zone_preds.to_vec(),
            cold_pages,
            cold_pos: 0,
            hot_shards,
            hot_shard_pos: 0,
            hot_entry_pos: 0,
        })))
    }

    fn supports_partitioned_scan(&self) -> bool {
        true
    }

    fn open_partition_scans<'a>(
        &'a self,
        table_id: TableId,
        bucket: Option<BucketId>,
        zone_preds: &[EvaluatedZonePred],
        needed_cols: Option<&[u16]>,
        num_partitions: usize,
    ) -> Result<Option<Vec<Self::ScanCursor<'a>>>>
    where
        Self::ScanCursor<'a>: Send,
    {
        let parts = num_partitions.max(1);
        if parts == 1 {
            return Ok(Some(vec![self.open_scan_projected(
                table_id,
                bucket,
                zone_preds,
                needed_cols,
            )?]));
        }
        let table = self
            .snap
            .tables
            .get(&table_id)
            .ok_or_else(|| ZenonError::NotFound(format!("table {} not found", table_id.0)))?;
        let schema = &table.schema;
        let col_types: Vec<ColType> = schema.cols.iter().map(|c| c.col_type).collect();
        let needed_mask = build_needed_mask(col_types.len(), needed_cols);
        let target_tablets = table.tablets_for_bucket_arcs(bucket);

        let mut cold_buckets: Vec<Vec<(Arc<TabletSnapshot>, usize)>> = vec![Vec::new(); parts];
        let mut hot_buckets: Vec<Vec<Arc<OverlayShard>>> = vec![Vec::new(); parts];
        let mut cold_idx = 0usize;
        let mut hot_idx = 0usize;
        for tablet in target_tablets {
            if let Some(cold) = tablet.cold.as_ref() {
                for (page_idx, page) in cold.pages.iter().enumerate() {
                    if page.row_count > 0 {
                        if let Some(bucket) = cold_buckets.get_mut(cold_idx) {
                            bucket.push((Arc::clone(&tablet), page_idx));
                        }
                        cold_idx += 1;
                        if cold_idx == parts {
                            cold_idx = 0;
                        }
                    }
                }
            }
            if tablet.hot_overlay.has_live() {
                for shard in tablet.hot_overlay.shards() {
                    if !shard.is_empty() {
                        if let Some(bucket) = hot_buckets.get_mut(hot_idx) {
                            bucket.push(Arc::clone(shard));
                        }
                        hot_idx += 1;
                        if hot_idx == parts {
                            hot_idx = 0;
                        }
                    }
                }
            }
        }

        self.metrics
            .parallel_batch_scans
            .fetch_add(1, Ordering::Relaxed);

        let cursors = cold_buckets
            .into_iter()
            .zip(hot_buckets)
            .map(|(cold_pages, hot_shards)| {
                ZenonScanCursor::Lazy(Box::new(LazyScanCursor {
                    schema: Arc::clone(schema),
                    col_types: col_types.clone(),
                    needed_mask: needed_mask.clone(),
                    zone_preds: zone_preds.to_vec(),
                    cold_pages,
                    cold_pos: 0,
                    hot_shards,
                    hot_shard_pos: 0,
                    hot_entry_pos: 0,
                }))
            })
            .collect();
        Ok(Some(cursors))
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
