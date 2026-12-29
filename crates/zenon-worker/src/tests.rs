use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use hashbrown::HashMap;
use zenon_core::{
    BucketId, Clock, ColDef, ColType, CoreId, DbId, IndexDef, IndexId, IndexKind, Lsn,
    PreAggregates, RaftTerm, Result, Rng, SECTOR_SIZE, TableId, TableSchema, TabletId, TenantId,
    TxId, VECTOR_BATCH_SIZE, Value, ZenonError, ZoneMap, encode_key_into, hash_partition_bucket,
};
use zenon_planner::{
    CatalogProvider, DdlPlan, PartitionSpec, ScatterTask, TxControlPlan, compile_sql, plan_sql,
};
use zenon_sim::SimulatedEnv;
use zenon_wal::{WalConfig, WalRecord, WalRecordKind};

use crate::coordinator::encode_wal_intent_payload;
use crate::simd::*;
use crate::*;

#[test]
fn guard_arena_chunk_codec() {
    let mut arena = IsolatedWorkerArena::new(4, 16 * 1024).unwrap();
    assert!(arena.has_guard_pages());
    assert_eq!(arena.slot_count(), 4);
    assert_eq!(arena.usable_bytes(), 4 * CHUNK_SLOT_BYTES + 16 * 1024);
    assert_eq!(
        arena.total_mapped_bytes(),
        arena.usable_bytes() + 2 * GUARD_PAGE_BYTES
    );
    assert_eq!(
        arena.base_ptr() as usize - arena.front_guard_ptr() as usize,
        GUARD_PAGE_BYTES
    );
    assert_eq!(
        arena.rear_guard_ptr() as usize - arena.base_ptr() as usize,
        arena.usable_bytes()
    );
    assert_eq!(arena.base_ptr() as usize % GUARD_PAGE_BYTES, 0);
    assert!(arena.slot_slice(4).is_err());

    let s1 = arena.alloc_scratch(128, 64).unwrap();
    assert_eq!(s1.len(), 128);
    assert_eq!(s1.as_ptr() as usize % 64, 0);
    s1.fill(0xAB);
    assert!(arena.scratch_used() >= 128);
    arena.reset_scratch();
    assert_eq!(arena.scratch_used(), 0);

    {
        let (slot, mut outer) = arena.slot_and_scratch_scope(0).unwrap();
        slot[0] = 0x77;
        let a = outer.alloc_slice_copy(b"zenon-raii", 64).unwrap();
        assert_eq!(a, b"zenon-raii");
        assert_eq!(a.as_ptr() as usize % 64, 0);
        let outer_used = outer.used();
        {
            let mut inner = outer.sub_scope();
            let b = inner.alloc_zeroed(256, 64).unwrap();
            assert_eq!(b.len(), 256);
            assert!(b.iter().all(|&x| x == 0));
            assert!(inner.used() >= 256);
        }
        assert_eq!(outer.used(), outer_used);
        assert_eq!(slot[0], 0x77);
    }
    assert_eq!(arena.scratch_used(), 0);

    let payload = vec![0x5Au8; CHUNK_MAX_PAYLOAD];
    let slot0 = arena.slot_mut(0).unwrap();
    assert_eq!(slot0.len(), CHUNK_SLOT_BYTES);
    let n = encode_chunk_frame(77, 3, CHUNK_FLAG_MORE, &payload, slot0).unwrap();
    assert_eq!(n, CHUNK_SLOT_BYTES);

    let (hdr, decoded) = decode_chunk_frame(&arena.slot_slice(0).unwrap()[..n]).unwrap();
    assert_eq!(hdr.magic, CHUNK_MAGIC);
    assert_eq!(hdr.req_id, 77);
    assert_eq!(hdr.chunk_seq, 3);
    assert_eq!(hdr.flags, CHUNK_FLAG_MORE);
    assert_eq!(hdr.payload_len as usize, CHUNK_MAX_PAYLOAD);
    assert_eq!(decoded, payload.as_slice());

    let slot1 = arena.slot_mut(1).unwrap();
    let empty_n = encode_chunk_frame(77, 4, CHUNK_FLAG_EOS_OK, &[], slot1).unwrap();
    assert_eq!(empty_n, CHUNK_HEADER_SIZE);
    let (ehdr, edec) = decode_chunk_frame(&arena.slot_slice(1).unwrap()[..empty_n]).unwrap();
    assert_eq!(ehdr.flags, CHUNK_FLAG_EOS_OK);
    assert!(edec.is_empty());

    arena.slot_mut(0).unwrap()[CHUNK_HEADER_SIZE + 17] ^= 0x01;
    assert!(matches!(
        decode_chunk_frame(&arena.slot_slice(0).unwrap()[..n]),
        Err(ZenonError::Corruption(_))
    ));

    let oversized = vec![0u8; CHUNK_MAX_PAYLOAD + 1];
    assert!(matches!(
        encode_chunk_frame(
            1,
            0,
            CHUNK_FLAG_MORE,
            &oversized,
            arena.slot_mut(2).unwrap()
        ),
        Err(ZenonError::InvalidArg(_))
    ));
}

#[test]
fn worker_spsc_drr_cancel() {
    let mut pool = WorkerPool::new(WorkerPoolConfig {
        num_workers: 2,
        slots_per_worker: 16,
        scratch_bytes_per_worker: 16 * 1024,
        ring_capacity: 64,
        default_initial_credits: 4,
        pin_cores: true,
    })
    .unwrap();
    assert_eq!(pool.worker_count(), 2);
    assert!(pool.arena(CoreId(0)).unwrap().has_guard_pages());
    assert!(pool.arena(CoreId(1)).unwrap().has_guard_pages());

    let heavy_chunks: Vec<Vec<u8>> = (0..10u8).map(|i| vec![i + 1; 1024]).collect();
    let heavy_task = ScatterTask {
        req_id: 100,
        target_core: CoreId(0),
        tablet_id: TabletId(1),
        program_id: 11,
        bucket_id: BucketId(0),
        limit_hint: None,
        initial_credits: 4,
    };
    let _heavy_cancel = pool
        .dispatch_scatter(
            heavy_task,
            WorkerJob::ByteChunks {
                chunks: heavy_chunks,
                priority_oltp: false,
            },
        )
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        pool.poll_responses();
        let st = pool.worker_stats(CoreId(0)).unwrap();
        if st.chunks_emitted == 4 && st.credit_parks > 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "worker did not pause on credit exhaustion: {st:?}"
        );
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(pool.credit_tracker().available(100), 0);
    assert_eq!(pool.credit_tracker().in_flight(100), 4);

    let oltp_task = ScatterTask {
        req_id: 200,
        target_core: CoreId(0),
        tablet_id: TabletId(2),
        program_id: 22,
        bucket_id: BucketId(0),
        limit_hint: Some(1),
        initial_credits: 1,
    };
    pool.dispatch_scatter(
        oltp_task,
        WorkerJob::ByteChunks {
            chunks: vec![b"oltp-fast-row".to_vec()],
            priority_oltp: true,
        },
    )
    .unwrap();

    let mut got_oltp = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if pool.poll_responses() > 0
            && let Some(slot_ref) = pool.next_scheduled_chunk()
        {
            got_oltp = Some(slot_ref);
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    let oltp_slot = got_oltp.expect("priority OLTP chunk must preempt heavy stream");
    assert_eq!(oltp_slot.req_id, 200);
    assert_ne!(oltp_slot.flags & CHUNK_FLAG_PRIORITY_OLTP, 0);
    assert_ne!(oltp_slot.flags & CHUNK_FLAG_EOS_OK, 0);
    {
        let (hdr, payload) = pool.read_chunk_frame(oltp_slot).unwrap();
        assert_eq!(hdr.req_id, 200);
        assert_eq!(payload, b"oltp-fast-row");
    }
    pool.complete_chunk(oltp_slot, true).unwrap();
    pool.finish_request(200);

    let heavy_b_chunks: Vec<Vec<u8>> = (0..4u8).map(|i| vec![0xB0 + i; 512]).collect();
    pool.dispatch_scatter(
        ScatterTask {
            req_id: 300,
            target_core: CoreId(1),
            tablet_id: TabletId(3),
            program_id: 33,
            bucket_id: BucketId(1),
            limit_hint: None,
            initial_credits: 4,
        },
        WorkerJob::ByteChunks {
            chunks: heavy_b_chunks,
            priority_oltp: false,
        },
    )
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        pool.poll_responses();
        if pool.worker_stats(CoreId(1)).unwrap().chunks_emitted == 4 {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    pool.poll_responses();

    let first_drr = pool.next_scheduled_chunk().unwrap();
    let second_drr = pool.next_scheduled_chunk().unwrap();
    assert_ne!(
        first_drr.req_id, second_drr.req_id,
        "DRR must alternate concurrent heavy streams within 1 chunk"
    );
    pool.complete_chunk(first_drr, true).unwrap();
    pool.complete_chunk(second_drr, true).unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        pool.poll_responses();
        if pool.worker_stats(CoreId(0)).unwrap().chunks_emitted >= 6 {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    assert!(
        pool.worker_stats(CoreId(0)).unwrap().chunks_emitted >= 6,
        "replenished credit must resume parked heavy worker"
    );

    pool.cancel_request(100);
    let mut saw_abort = false;
    let mut saw_b_eos_ok = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && (!saw_abort || !saw_b_eos_ok) {
        if let Some(slot_ref) = pool.next_scheduled_chunk() {
            let (hdr, _) = pool.read_chunk_frame(slot_ref).unwrap();
            if hdr.req_id == 100 && (hdr.flags & CHUNK_FLAG_EOS_ABORT) != 0 {
                saw_abort = true;
            }
            if hdr.req_id == 300 && (hdr.flags & CHUNK_FLAG_EOS_OK) != 0 {
                saw_b_eos_ok = true;
            }
            pool.complete_chunk(slot_ref, true).unwrap();
        } else {
            thread::sleep(Duration::from_millis(2));
        }
    }
    assert!(saw_abort, "cancelled request must emit EOS_ABORT trailer");
    assert!(saw_b_eos_ok, "completed request must emit EOS_OK trailer");
    assert!(pool.worker_stats(CoreId(0)).unwrap().cancelled_jobs >= 1);

    pool.shutdown();
}

struct MockPage {
    zone_maps: Vec<ZoneMap>,
    rows: Vec<Vec<Value>>,
}

struct MockTable {
    schema: TableSchema,
    rows: Vec<Vec<Value>>,
    sealed_pre_aggs: Option<Vec<PreAggregates>>,
}

struct MockBackend {
    tables: HashMap<TableId, MockTable>,
    by_name: HashMap<String, TableId>,
    epoch: u64,
    yields: Cell<u64>,
    pages_scanned: Cell<u64>,
    pages_pruned: Cell<u64>,
    preagg_hits: Cell<u64>,
}

impl MockBackend {
    fn new() -> Self {
        Self {
            tables: HashMap::new(),
            by_name: HashMap::new(),
            epoch: 1,
            yields: Cell::new(0),
            pages_scanned: Cell::new(0),
            pages_pruned: Cell::new(0),
            preagg_hits: Cell::new(0),
        }
    }

    fn add_table(&mut self, schema: TableSchema) {
        let id = schema.id;
        let name = schema.name.to_ascii_lowercase();
        self.by_name.insert(name, id);
        self.tables.insert(
            id,
            MockTable {
                schema,
                rows: Vec::new(),
                sealed_pre_aggs: None,
            },
        );
        self.epoch += 1;
    }

    fn seal_pre_aggregates(&mut self, table_id: TableId) {
        let tbl = self.tables.get_mut(&table_id).unwrap();
        let mut aggs = vec![PreAggregates::default(); tbl.schema.cols.len()];
        for row in &tbl.rows {
            for (ci, val) in row.iter().enumerate() {
                match val {
                    Value::Null => aggs[ci].add_null(),
                    Value::Int32(n) => aggs[ci].add_i64(*n as i64),
                    Value::Int64(n) | Value::Timestamp(n) => aggs[ci].add_i64(*n),
                    Value::Float64(f) => aggs[ci].add_f64(*f),
                    _ => aggs[ci].row_count += 1,
                }
            }
        }
        tbl.sealed_pre_aggs = Some(aggs);
    }

    fn build_pages(&self, tbl: &MockTable) -> Vec<MockPage> {
        let mut pages = Vec::new();
        for chunk in tbl.rows.chunks(VECTOR_BATCH_SIZE) {
            let mut zms = vec![ZoneMap::default(); tbl.schema.cols.len()];
            for row in chunk {
                for (ci, val) in row.iter().enumerate() {
                    match val {
                        Value::Null => zms[ci].record_null(),
                        Value::Int32(n) => zms[ci].record_i64(*n as i64),
                        Value::Int64(n) | Value::Timestamp(n) => zms[ci].record_i64(*n),
                        Value::Float64(f) => zms[ci].record_f64(*f),
                        _ => zms[ci].row_count += 1,
                    }
                }
            }
            pages.push(MockPage {
                zone_maps: zms,
                rows: chunk.to_vec(),
            });
        }
        pages
    }
}

fn row_bucket(schema: &TableSchema, row: &[Value]) -> BucketId {
    if schema.pure_range || schema.layout.partition_cols.is_empty() {
        return BucketId(0);
    }
    let vals: Vec<Value> = schema
        .layout
        .partition_cols
        .iter()
        .map(|&c| row[c as usize].clone())
        .collect();
    let mut buf = Vec::new();
    encode_key_into(&vals, &mut buf);
    hash_partition_bucket(&buf, schema.bucket_count)
}

struct MockCursor {
    batches: std::vec::IntoIter<VectorBatch>,
}

impl BatchCursor for MockCursor {
    fn next_batch(&mut self) -> Result<Option<VectorBatch>> {
        Ok(self.batches.next())
    }
}

impl CatalogProvider for MockBackend {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        let id = self.by_name.get(&name.to_ascii_lowercase())?;
        self.tables.get(id).map(|t| &t.schema)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.tables.get(&id).map(|t| &t.schema)
    }

    fn schema_epoch(&self) -> u64 {
        self.epoch
    }
}

impl QueryBackend for MockBackend {
    type ScanCursor<'a> = MockCursor;

    fn pre_aggregates(&self, table_id: TableId, col_idx: Option<u16>) -> Option<PreAggregates> {
        let tbl = self.tables.get(&table_id)?;
        let aggs = tbl.sealed_pre_aggs.as_ref()?;
        self.preagg_hits.set(self.preagg_hits.get() + 1);
        let idx = col_idx.unwrap_or(0) as usize;
        aggs.get(idx).copied()
    }

    fn pk_lookup(&self, table_id: TableId, pk_values: &[Value]) -> Result<Option<Vec<Value>>> {
        let tbl = &self.tables[&table_id];
        for row in &tbl.rows {
            let matches = tbl
                .schema
                .layout
                .pk_cols
                .iter()
                .zip(pk_values.iter())
                .all(|(&c, v)| row[c as usize] == *v);
            if matches {
                return Ok(Some(row.clone()));
            }
        }
        Ok(None)
    }

    fn index_range_scan_visit(
        &self,
        req: crate::IndexRangeScanReq<'_>,
        visit: &mut dyn FnMut(&[Value]) -> Result<bool>,
    ) -> Result<()> {
        let tbl = &self.tables[&req.table_id];
        let idx_def = tbl
            .schema
            .indexes
            .iter()
            .find(|i| i.id == req.index_id)
            .unwrap();
        let mut entries: Vec<(Vec<u8>, Vec<Value>)> = Vec::new();
        for row in &tbl.rows {
            if !idx_def.matches_row(row) {
                continue;
            }
            if let Some(b) = req.bucket
                && row_bucket(&tbl.schema, row) != b
            {
                continue;
            }
            let (mut k, _) = zenon_core::extract_index_key_bytes(
                &idx_def.cols,
                &idx_def.col_desc,
                row,
            );
            let pk_vals: Vec<Value> = tbl
                .schema
                .layout
                .pk_cols
                .iter()
                .map(|&c| row[c as usize].clone())
                .collect();
            encode_key_into(&pk_vals, &mut k);
            if k.as_slice() < req.lower {
                continue;
            }
            if let Some(hi) = req.upper
                && k.as_slice() >= hi
            {
                continue;
            }
            entries.push((k, row.clone()));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        if req.reverse {
            entries.reverse();
        }
        for (visited, (_, row)) in entries.into_iter().enumerate() {
            if req.limit.is_some_and(|l| visited >= l) {
                break;
            }
            if !visit(&row)? {
                break;
            }
        }
        Ok(())
    }

    fn open_scan<'a>(
        &'a self,
        table_id: TableId,
        bucket: Option<BucketId>,
        zone_preds: &[EvaluatedZonePred],
    ) -> Result<Self::ScanCursor<'a>> {
        let tbl = &self.tables[&table_id];
        let col_types: Vec<ColType> = tbl.schema.cols.iter().map(|c| c.col_type).collect();
        let pages = self.build_pages(tbl);
        let mut batches = Vec::new();

        for page in pages {
            let pruned = zone_preds
                .iter()
                .any(|zp| !zp.may_match(&page.zone_maps[zp.col_idx as usize]));
            if pruned {
                self.pages_pruned.set(self.pages_pruned.get() + 1);
                continue;
            }
            self.pages_scanned.set(self.pages_scanned.get() + 1);
            let rows: Vec<Vec<Value>> = if let Some(b) = bucket {
                page.rows
                    .into_iter()
                    .filter(|r| row_bucket(&tbl.schema, r) == b)
                    .collect()
            } else {
                page.rows
            };
            if !rows.is_empty() {
                batches.push(VectorBatch::from_rows(&col_types, &rows)?);
            }
        }
        Ok(MockCursor {
            batches: batches.into_iter(),
        })
    }

    fn cooperative_yield(&self) {
        self.yields.set(self.yields.get() + 1);
    }

    fn insert_row(&mut self, table_id: TableId, row: Vec<Value>) -> Result<InsertOutcome> {
        let tbl = self.tables.get_mut(&table_id).unwrap();
        tbl.sealed_pre_aggs = None;
        let pk: Vec<Value> = tbl
            .schema
            .layout
            .pk_cols
            .iter()
            .map(|&c| row[c as usize].clone())
            .collect();
        for existing in &tbl.rows {
            let epk: Vec<Value> = tbl
                .schema
                .layout
                .pk_cols
                .iter()
                .map(|&c| existing[c as usize].clone())
                .collect();
            if epk == pk {
                return Ok(InsertOutcome::Conflict {
                    existing_pk: epk,
                    existing_row: existing.clone(),
                    conflict_cols: tbl.schema.layout.pk_cols.clone(),
                });
            }
        }
        tbl.rows.push(row.clone());
        Ok(InsertOutcome::Inserted(row))
    }

    fn update_row(
        &mut self,
        table_id: TableId,
        old_pk: &[Value],
        new_row: Vec<Value>,
    ) -> Result<Vec<Value>> {
        let tbl = self.tables.get_mut(&table_id).unwrap();
        tbl.sealed_pre_aggs = None;
        for row in &mut tbl.rows {
            let matches = tbl
                .schema
                .layout
                .pk_cols
                .iter()
                .zip(old_pk.iter())
                .all(|(&c, v)| row[c as usize] == *v);
            if matches {
                *row = new_row.clone();
                return Ok(new_row);
            }
        }
        Ok(new_row)
    }

    fn delete_row(&mut self, table_id: TableId, pk: &[Value]) -> Result<bool> {
        let tbl = self.tables.get_mut(&table_id).unwrap();
        tbl.sealed_pre_aggs = None;
        let before = tbl.rows.len();
        tbl.rows.retain(|row| {
            !tbl.schema
                .layout
                .pk_cols
                .iter()
                .zip(pk.iter())
                .all(|(&c, v)| row[c as usize] == *v)
        });
        Ok(tbl.rows.len() < before)
    }

    fn exec_ddl(&mut self, ddl: &DdlPlan) -> Result<String> {
        match ddl {
            DdlPlan::CreateTable(ct) => {
                let id = TableId(self.tables.len() as u32 + 1);
                let cols: Vec<ColDef> = ct
                    .columns
                    .iter()
                    .map(|c| {
                        ColDef::new(c.name.clone(), c.col_type, !c.not_null).with_auto_id(c.auto_id)
                    })
                    .collect();
                let pk_cols: Vec<u16> = ct
                    .primary_key
                    .iter()
                    .map(|n| cols.iter().position(|c| c.name == *n).unwrap() as u16)
                    .collect();
                let (part_cols, buckets, pure_range) = match &ct.partition {
                    Some(PartitionSpec::Hash { cols: pc, buckets }) => {
                        let idxs = pc
                            .iter()
                            .map(|n| cols.iter().position(|c| c.name == *n).unwrap() as u16)
                            .collect();
                        (idxs, buckets.unwrap_or(16), false)
                    }
                    Some(PartitionSpec::Range) => (Vec::new(), 1, true),
                    None => (pk_cols.clone(), 16, false),
                };
                let schema = TableSchema::new(
                    id,
                    TenantId(1),
                    DbId(1),
                    ct.name.clone(),
                    cols,
                    pk_cols,
                    zenon_core::PartitionSpec {
                        cols: part_cols,
                        bucket_count: buckets,
                        pure_range,
                    },
                );
                self.add_table(schema);
                Ok("CREATE TABLE".into())
            }
            _ => Ok("OK".into()),
        }
    }

    fn exec_tx(&mut self, tx: &TxControlPlan) -> Result<TxExecResult> {
        let tag = match tx {
            TxControlPlan::Begin { .. } => "BEGIN",
            TxControlPlan::Commit => "COMMIT",
            TxControlPlan::Rollback => "ROLLBACK",
            TxControlPlan::Savepoint(_) => "SAVEPOINT",
            TxControlPlan::RollbackToSavepoint(_) => "ROLLBACK",
            TxControlPlan::ReleaseSavepoint(_) => "RELEASE",
            TxControlPlan::Set { .. } => "SET",
            TxControlPlan::Show { .. } => "SHOW",
            TxControlPlan::Copy(_) => "COPY",
        };
        Ok(TxExecResult {
            columns: Vec::new(),
            rows: Vec::new(),
            command_tag: tag.into(),
        })
    }
}

fn col(name: &str, ty: ColType, nullable: bool) -> ColDef {
    ColDef::new(name, ty, nullable)
}

fn make_test_backend() -> MockBackend {
    let mut b = MockBackend::new();

    let mut users = TableSchema::new(
        TableId(1),
        TenantId(1),
        DbId(1),
        "users".into(),
        vec![
            col("id", ColType::Int64, false),
            col("tenant_id", ColType::Int64, false),
            col("email", ColType::Text, false),
            col("tier", ColType::Text, false),
            col("balance", ColType::Int64, false),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![1],
            bucket_count: 16,
            pure_range: false,
        },
    );
    users.indexes.push(IndexDef {
        id: IndexId(10),
        name: "idx_users_email".into(),
        table_id: TableId(1),
        cols: vec![2],
        col_desc: vec![false],
        unique: true,
        kind: IndexKind::Global,
        predicate: Vec::new(),
    });
    users.indexes.push(IndexDef {
        id: IndexId(11),
        name: "idx_users_local_tier".into(),
        table_id: TableId(1),
        cols: vec![3],
        col_desc: vec![false],
        unique: false,
        kind: IndexKind::Local,
        predicate: Vec::new(),
    });
    b.add_table(users);

    let orders = TableSchema::new(
        TableId(2),
        TenantId(1),
        DbId(1),
        "orders".into(),
        vec![
            col("order_id", ColType::Int64, false),
            col("tenant_id", ColType::Int64, false),
            col("user_id", ColType::Int64, false),
            col("amount", ColType::Int64, false),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![1],
            bucket_count: 16,
            pure_range: false,
        },
    );
    b.add_table(orders);
    b
}

#[test]
fn simd_avx2() {
    let sizes = [0usize, 1, 3, 4, 7, 15, 1024, 1025];
    for &n in &sizes {
        let mut data = Vec::with_capacity(n);
        let mut fdata = Vec::with_capacity(n);
        for i in 0..n {
            let v = match i % 7 {
                0 => i64::MIN,
                1 => i64::MAX,
                2 => -100,
                3 => 0,
                4 => 42,
                5 => 100,
                _ => (i as i64) * 3 - 500,
            };
            data.push(v);
            fdata.push((i as f64) * 0.5 - 10.0);
        }

        let mut s_simd = vec![0u16; n];
        let mut s_scal = vec![0u16; n];

        let c1 = simd_filter_eq_i64(&data, 42, &mut s_simd);
        let c2 = scalar_filter_eq_i64(&data, 42, &mut s_scal);
        assert_eq!(&s_simd[..c1], &s_scal[..c2], "eq size={n}");

        let c1 = simd_filter_gt_i64(&data, 0, &mut s_simd);
        let c2 = scalar_filter_gt_i64(&data, 0, &mut s_scal);
        assert_eq!(&s_simd[..c1], &s_scal[..c2], "gt size={n}");

        let c1 = simd_filter_ge_i64(&data, 42, &mut s_simd);
        let c2 = scalar_filter_ge_i64(&data, 42, &mut s_scal);
        assert_eq!(&s_simd[..c1], &s_scal[..c2], "ge size={n}");

        let c1 = simd_filter_lt_i64(&data, 42, &mut s_simd);
        let c2 = scalar_filter_lt_i64(&data, 42, &mut s_scal);
        assert_eq!(&s_simd[..c1], &s_scal[..c2], "lt size={n}");

        let c1 = simd_filter_between_i64(&data, -100, 100, &mut s_simd);
        let c2 = scalar_filter_between_i64(&data, -100, 100, &mut s_scal);
        assert_eq!(&s_simd[..c1], &s_scal[..c2], "between size={n}");

        assert_eq!(
            simd_sum_i64(&data),
            scalar_sum_i64(&data),
            "sum_i64 size={n}"
        );
        assert_eq!(
            simd_min_max_i64(&data),
            scalar_min_max_i64(&data),
            "min_max size={n}"
        );
        let fs1 = simd_sum_f64(&fdata);
        let fs2 = scalar_sum_f64(&fdata);
        assert!((fs1 - fs2).abs() < 1e-9, "sum_f64 size={n}: {fs1} vs {fs2}");
    }

    let overflow_vec = vec![i64::MAX; 1025];
    assert_eq!(simd_sum_i64(&overflow_vec), (i64::MAX as i128) * 1025);
}

#[test]
fn exec_end_to_end() {
    let mut b = make_test_backend();

    let ins_prog = compile_sql(
        &b,
        "INSERT INTO users (id, tenant_id, email, tier, balance) VALUES \
         (1, 10, 'alice@zenon.io', 'pro', 500), \
         (2, 10, 'bob@zenon.io', 'free', 150), \
         (3, 20, 'carol@zenon.io', 'pro', 900) RETURNING id, email",
    )
    .unwrap();
    let r = execute_program(&mut b, &ins_prog, &[]).unwrap();
    assert_eq!(r.rows_affected, 3);
    assert_eq!(r.rows.len(), 3);

    let upsert = plan_sql(
        &b,
        "INSERT INTO users (id, tenant_id, email, tier, balance) VALUES \
         (2, 10, 'bob@zenon.io', 'pro', 300) \
         ON CONFLICT (id) DO UPDATE SET tier = EXCLUDED.tier, balance = users.balance + EXCLUDED.balance \
         RETURNING id, tier, balance",
    )
    .unwrap();
    let r = execute_plan(&mut b, &upsert, &[]).unwrap();
    assert_eq!(
        r.rows[0],
        vec![
            Value::Int64(2),
            Value::Text("pro".into()),
            Value::Int64(450)
        ]
    );

    let do_nothing = plan_sql(
        &b,
        "INSERT INTO users (id, tenant_id, email, tier, balance) VALUES (1, 10, 'dup', 'free', 0) ON CONFLICT DO NOTHING",
    )
    .unwrap();
    assert_eq!(
        execute_plan(&mut b, &do_nothing, &[])
            .unwrap()
            .rows_affected,
        0
    );

    let pk_prog = compile_sql(&b, "SELECT email, balance FROM users WHERE id = $1").unwrap();
    let r = execute_program(&mut b, &pk_prog, &[Value::Int64(2)]).unwrap();
    assert_eq!(
        r.rows,
        vec![vec![Value::Text("bob@zenon.io".into()), Value::Int64(450)]]
    );

    let idx_q = plan_sql(&b, "SELECT id FROM users WHERE email = $1").unwrap();
    let r = execute_plan(&mut b, &idx_q, &[Value::Text("carol@zenon.io".into())]).unwrap();
    assert_eq!(r.rows, vec![vec![Value::Int64(3)]]);

    let mut order_rows = Vec::with_capacity(2050);
    for i in 1..=2050i64 {
        order_rows.push(vec![
            Value::Int64(i),
            Value::Int64(if i % 2 == 0 { 10 } else { 20 }),
            Value::Int64((i % 3) + 1),
            Value::Int64(i * 10),
        ]);
    }
    b.tables.get_mut(&TableId(2)).unwrap().rows = order_rows;
    b.seal_pre_aggregates(TableId(2));

    let preagg = compile_sql(
        &b,
        "SELECT COUNT(*), SUM(amount), MIN(amount), MAX(amount) FROM orders",
    )
    .unwrap();
    let r = execute_program(&mut b, &preagg, &[]).unwrap();
    assert_eq!(b.preagg_hits.get(), 4);
    assert_eq!(b.pages_scanned.get(), 0);
    assert_eq!(
        r.rows[0],
        vec![
            Value::Int64(2050),
            Value::Int64(2050 * 2051 / 2 * 10),
            Value::Int64(10),
            Value::Int64(20500),
        ]
    );

    let zm_scan = plan_sql(
        &b,
        "SELECT order_id FROM orders WHERE amount > 20480 ORDER BY order_id",
    )
    .unwrap();
    let r = execute_plan(&mut b, &zm_scan, &[]).unwrap();
    assert_eq!(
        r.rows,
        vec![vec![Value::Int64(2049)], vec![Value::Int64(2050)]]
    );
    assert!(b.pages_pruned.get() >= 2);
    assert!(b.yields.get() >= 1);

    let join_cte = plan_sql(
        &b,
        "WITH top_orders AS (SELECT user_id, SUM(amount) AS total FROM orders WHERE order_id <= 6 GROUP BY user_id) \
         SELECT u.id, u.email, t.total FROM users u LEFT JOIN top_orders t ON u.id = t.user_id \
         ORDER BY u.id ASC LIMIT 2 OFFSET 1",
    )
    .unwrap();
    let r = execute_plan(&mut b, &join_cte, &[]).unwrap();
    assert_eq!(r.rows.len(), 2);
    assert_eq!(r.rows[0][0], Value::Int64(2));
    assert_eq!(r.rows[0][2], Value::Int64(50));

    let grp = plan_sql(
        &b,
        "SELECT tenant_id, COUNT(*) AS cnt FROM users GROUP BY tenant_id HAVING COUNT(*) >= 2",
    )
    .unwrap();
    let r = execute_plan(&mut b, &grp, &[]).unwrap();
    assert_eq!(r.rows, vec![vec![Value::Int64(10), Value::Int64(2)]]);

    let exp = plan_sql(&b, "EXPLAIN ANALYZE SELECT email FROM users WHERE id = 1").unwrap();
    let r = execute_plan(&mut b, &exp, &[]).unwrap();
    assert!(r.rows.len() >= 2);

    let upd = plan_sql(
        &b,
        "UPDATE users SET balance = balance + 50 WHERE id = 1 RETURNING balance",
    )
    .unwrap();
    let r = execute_plan(&mut b, &upd, &[]).unwrap();
    assert_eq!(r.rows, vec![vec![Value::Int64(550)]]);

    let del = plan_sql(&b, "DELETE FROM users WHERE id = 3 RETURNING id").unwrap();
    let r = execute_plan(&mut b, &del, &[]).unwrap();
    assert_eq!(r.rows, vec![vec![Value::Int64(3)]]);
}

fn test_wal_cfg() -> WalConfig {
    WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 16,
        batch_buf_size: SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    }
}

fn kv_schema(id: u32, name: &str, buckets: u16, pure_range: bool) -> TableSchema {
    let cols = vec![
        ColDef::new("id", ColType::Int64, false),
        ColDef::new("val", ColType::Int64, true),
    ];
    TableSchema::new(
        TableId(id),
        TenantId(1),
        DbId(1),
        name.into(),
        cols,
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: buckets,
            pure_range,
        },
    )
}

fn account_schema(id: u32, buckets: u16) -> TableSchema {
    let cols = vec![
        ColDef::new("id", ColType::Int64, false),
        ColDef::new("tenant", ColType::Int64, false),
        ColDef::new("email", ColType::Text, true),
        ColDef::new("balance", ColType::Int64, false),
    ];
    TableSchema::new(
        TableId(id),
        TenantId(1),
        DbId(1),
        "accounts".into(),
        cols,
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: buckets,
            pure_range: false,
        },
    )
}

#[test]
fn hlc_monotonic() {
    let clock = Arc::new(HlcClock::new(1_000));
    let mut prev = clock.next_ts(1_000);
    assert_eq!(hlc_physical_ms(prev), 1_000);
    assert_eq!(hlc_logical(prev), 1);

    for _ in 0..16 {
        let ts = clock.next_ts(500);
        assert!(ts > prev);
        assert_eq!(hlc_physical_ms(ts), 1_000);
        prev = ts;
    }

    let jumped = clock.next_ts(2_000);
    assert!(jumped > prev);
    assert_eq!(hlc_physical_ms(jumped), 2_000);
    assert_eq!(hlc_logical(jumped), 0);

    let remote = pack_hlc(5_000, 42);
    let obs = clock.observe_remote(remote, 2_000);
    assert!(obs > remote);
    assert_eq!(hlc_physical_ms(obs), 5_000);
    assert_eq!(hlc_logical(obs), 43);

    let near_wrap = pack_hlc(6_000, u16::MAX);
    let wrapped = clock.observe_remote(near_wrap, 2_000);
    assert!(wrapped > near_wrap);
    assert_eq!(hlc_physical_ms(wrapped), 6_001);
    assert_eq!(hlc_logical(wrapped), 0);

    let mut handles = Vec::new();
    for _ in 0..4 {
        let c = Arc::clone(&clock);
        handles.push(thread::spawn(move || {
            let mut local = Vec::with_capacity(256);
            let mut last = TxId(0);
            for i in 0..256u64 {
                let t = c.next_ts(6_000 + (i / 16));
                assert!(t > last);
                last = t;
                local.push(t);
            }
            local
        }));
    }
    let mut all = Vec::new();
    for h in handles {
        all.extend(h.join().unwrap());
    }
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 4 * 256);
}

#[test]
fn single_tablet_fast_path() {
    let env = SimulatedEnv::new(11);
    let dir = PathBuf::from("/sim/tx_single");
    let mut mgr = TxManager::open(env, &dir, test_wal_cfg()).unwrap();
    mgr.create_table(kv_schema(1, "items", 1, true)).unwrap();

    let tx1 = mgr.begin_tx();
    for i in 1..=20i64 {
        mgr.tx_put(tx1, TableId(1), vec![Value::Int64(i), Value::Int64(i * 10)])
            .unwrap();
    }
    assert_eq!(
        mgr.tx_get(tx1, TableId(1), &[Value::Int64(5)]).unwrap(),
        Some(vec![Value::Int64(5), Value::Int64(50)])
    );
    mgr.commit_tx(tx1).unwrap();
    assert_eq!(mgr.single_tablet_commits(), 1);
    assert_eq!(mgr.parallel_2pc_commits(), 0);

    let tx2 = mgr.begin_tx();
    assert!(mgr.tx_delete(tx2, TableId(1), &[Value::Int64(20)]).unwrap());
    mgr.tx_put(tx2, TableId(1), vec![Value::Int64(1), Value::Int64(100)])
        .unwrap();
    mgr.commit_tx(tx2).unwrap();
    assert_eq!(mgr.single_tablet_commits(), 2);
    assert_eq!(mgr.parallel_2pc_commits(), 0);

    assert_eq!(mgr.seal_cold_tablets(TableId(1)).unwrap(), 1);

    let tx3 = mgr.begin_tx();
    let agg = mgr.tx_pre_aggregates(tx3, TableId(1), 1).unwrap();
    assert_eq!(agg.row_count, 19);
    assert_eq!(agg.min_i64, 20);
    assert_eq!(agg.max_i64, 190);
    let expected_sum: i128 = 100 + (2..=19i128).map(|i| i * 10).sum::<i128>();
    assert_eq!(agg.sum_i128, expected_sum);

    let scanned = mgr.tx_scan_table(tx3, TableId(1)).unwrap();
    assert_eq!(scanned.len(), 19);
    mgr.commit_tx(tx3).unwrap();

    let snap = mgr.capture_snapshot();
    assert_eq!(snap.tables.len(), 1);
    let _report = mgr.run_shadow_maintenance().unwrap();
}

#[test]
fn parallel_2pc() {
    let env = SimulatedEnv::new(22);
    let dir = PathBuf::from("/sim/tx_2pc");
    let mut mgr = TxManager::open(env, &dir, test_wal_cfg()).unwrap();
    mgr.create_table(kv_schema(1, "t1", 4, false)).unwrap();
    mgr.create_table(kv_schema(2, "t2", 4, false)).unwrap();

    let init = mgr.begin_tx();
    mgr.tx_put(init, TableId(1), vec![Value::Int64(1), Value::Int64(100)])
        .unwrap();
    mgr.tx_put(init, TableId(2), vec![Value::Int64(1), Value::Int64(200)])
        .unwrap();
    mgr.commit_tx(init).unwrap();
    assert_eq!(mgr.parallel_2pc_commits(), 1);

    let reader_before = mgr.begin_tx();

    let writer = mgr.begin_tx();
    mgr.tx_put(writer, TableId(1), vec![Value::Int64(1), Value::Int64(75)])
        .unwrap();
    mgr.tx_put(writer, TableId(2), vec![Value::Int64(1), Value::Int64(225)])
        .unwrap();
    let stage_ts = mgr.stage_tx(writer).unwrap();
    assert!(matches!(
        mgr.tx_table().status(writer),
        Some(TxState::Staging { commit_ts, .. }) if *commit_ts == stage_ts
    ));

    assert_eq!(
        mgr.tx_get(reader_before, TableId(1), &[Value::Int64(1)])
            .unwrap(),
        Some(vec![Value::Int64(1), Value::Int64(100)])
    );
    assert_eq!(
        mgr.tx_get(reader_before, TableId(2), &[Value::Int64(1)])
            .unwrap(),
        Some(vec![Value::Int64(1), Value::Int64(200)])
    );

    let reader_after = mgr.begin_tx();
    assert_eq!(
        mgr.tx_get(reader_after, TableId(1), &[Value::Int64(1)])
            .unwrap(),
        Some(vec![Value::Int64(1), Value::Int64(75)])
    );
    assert_eq!(
        mgr.tx_get(reader_after, TableId(2), &[Value::Int64(1)])
            .unwrap(),
        Some(vec![Value::Int64(1), Value::Int64(225)])
    );
    assert_eq!(
        mgr.tx_scan_table(reader_after, TableId(1)).unwrap().len(),
        1
    );

    mgr.resolve_staged_tx(writer).unwrap();
    assert_eq!(
        mgr.tx_table().status(writer),
        Some(&TxState::Committed(stage_ts))
    );
    mgr.commit_tx(reader_before).unwrap();
    mgr.commit_tx(reader_after).unwrap();

    let abort_w = mgr.begin_tx();
    mgr.tx_put(
        abort_w,
        TableId(1),
        vec![Value::Int64(1), Value::Int64(999)],
    )
    .unwrap();
    mgr.tx_put(
        abort_w,
        TableId(2),
        vec![Value::Int64(1), Value::Int64(999)],
    )
    .unwrap();
    mgr.stage_tx(abort_w).unwrap();
    mgr.abort_tx(abort_w).unwrap();

    let verify = mgr.begin_tx();
    assert_eq!(
        mgr.tx_get(verify, TableId(1), &[Value::Int64(1)]).unwrap(),
        Some(vec![Value::Int64(1), Value::Int64(75)])
    );
    assert_eq!(
        mgr.tx_get(verify, TableId(2), &[Value::Int64(1)]).unwrap(),
        Some(vec![Value::Int64(1), Value::Int64(225)])
    );
    mgr.commit_tx(verify).unwrap();
}

#[test]
fn hermitage_si() {
    let env = SimulatedEnv::new(33);
    let dir = PathBuf::from("/sim/tx_hermitage");
    let mut mgr = TxManager::open(env, &dir, test_wal_cfg()).unwrap();
    mgr.create_table(kv_schema(1, "test", 4, false)).unwrap();

    let seed = mgr.begin_tx();
    mgr.tx_put(seed, TableId(1), vec![Value::Int64(1), Value::Int64(10)])
        .unwrap();
    mgr.tx_put(seed, TableId(1), vec![Value::Int64(2), Value::Int64(20)])
        .unwrap();
    mgr.commit_tx(seed).unwrap();

    let t1 = mgr.begin_tx();
    let t2 = mgr.begin_tx();
    mgr.tx_put(t1, TableId(1), vec![Value::Int64(1), Value::Int64(11)])
        .unwrap();
    mgr.tx_put(t2, TableId(1), vec![Value::Int64(1), Value::Int64(12)])
        .unwrap();
    mgr.tx_put(t1, TableId(1), vec![Value::Int64(2), Value::Int64(11)])
        .unwrap();
    mgr.commit_tx(t1).unwrap();
    let g0_res = mgr.tx_put(t2, TableId(1), vec![Value::Int64(2), Value::Int64(12)]);
    assert!(matches!(g0_res, Err(ZenonError::TxConflict(_))));
    assert!(matches!(mgr.commit_tx(t2), Err(ZenonError::TxConflict(_))));
    let chk = mgr.begin_tx();
    assert_eq!(
        mgr.tx_get(chk, TableId(1), &[Value::Int64(1)]).unwrap(),
        Some(vec![Value::Int64(1), Value::Int64(11)])
    );
    assert_eq!(
        mgr.tx_get(chk, TableId(1), &[Value::Int64(2)]).unwrap(),
        Some(vec![Value::Int64(2), Value::Int64(11)])
    );
    mgr.commit_tx(chk).unwrap();

    let g1a_w = mgr.begin_tx();
    let g1a_r = mgr.begin_tx();
    mgr.tx_put(g1a_w, TableId(1), vec![Value::Int64(1), Value::Int64(101)])
        .unwrap();
    assert_eq!(
        mgr.tx_get(g1a_r, TableId(1), &[Value::Int64(1)]).unwrap(),
        Some(vec![Value::Int64(1), Value::Int64(11)])
    );
    mgr.abort_tx(g1a_w).unwrap();
    assert_eq!(
        mgr.tx_get(g1a_r, TableId(1), &[Value::Int64(1)]).unwrap(),
        Some(vec![Value::Int64(1), Value::Int64(11)])
    );
    mgr.commit_tx(g1a_r).unwrap();

    let g1b_w = mgr.begin_tx();
    let g1b_r = mgr.begin_tx();
    mgr.tx_put(g1b_w, TableId(1), vec![Value::Int64(1), Value::Int64(101)])
        .unwrap();
    assert_eq!(
        mgr.tx_get(g1b_r, TableId(1), &[Value::Int64(1)]).unwrap(),
        Some(vec![Value::Int64(1), Value::Int64(11)])
    );
    mgr.tx_put(g1b_w, TableId(1), vec![Value::Int64(1), Value::Int64(102)])
        .unwrap();
    mgr.commit_tx(g1b_w).unwrap();
    assert_eq!(
        mgr.tx_get(g1b_r, TableId(1), &[Value::Int64(1)]).unwrap(),
        Some(vec![Value::Int64(1), Value::Int64(11)])
    );
    mgr.commit_tx(g1b_r).unwrap();

    let g1c_1 = mgr.begin_tx();
    let g1c_2 = mgr.begin_tx();
    mgr.tx_put(g1c_1, TableId(1), vec![Value::Int64(1), Value::Int64(201)])
        .unwrap();
    mgr.tx_put(g1c_2, TableId(1), vec![Value::Int64(2), Value::Int64(202)])
        .unwrap();
    assert_eq!(
        mgr.tx_get(g1c_1, TableId(1), &[Value::Int64(2)]).unwrap(),
        Some(vec![Value::Int64(2), Value::Int64(11)])
    );
    assert_eq!(
        mgr.tx_get(g1c_2, TableId(1), &[Value::Int64(1)]).unwrap(),
        Some(vec![Value::Int64(1), Value::Int64(102)])
    );
    mgr.commit_tx(g1c_1).unwrap();
    mgr.commit_tx(g1c_2).unwrap();

    let p4_1 = mgr.begin_tx();
    let p4_2 = mgr.begin_tx();
    let v1 = mgr
        .tx_get(p4_1, TableId(1), &[Value::Int64(1)])
        .unwrap()
        .unwrap()[1]
        .as_i64()
        .unwrap();
    let v2 = mgr
        .tx_get(p4_2, TableId(1), &[Value::Int64(1)])
        .unwrap()
        .unwrap()[1]
        .as_i64()
        .unwrap();
    mgr.tx_put(
        p4_1,
        TableId(1),
        vec![Value::Int64(1), Value::Int64(v1 + 1)],
    )
    .unwrap();
    mgr.tx_put(
        p4_2,
        TableId(1),
        vec![Value::Int64(1), Value::Int64(v2 + 1)],
    )
    .unwrap();
    mgr.commit_tx(p4_1).unwrap();
    assert!(matches!(
        mgr.commit_tx(p4_2),
        Err(ZenonError::TxConflict(_))
    ));

    let rr_r = mgr.begin_tx();
    let first = mgr.tx_get(rr_r, TableId(1), &[Value::Int64(1)]).unwrap();
    let rr_w = mgr.begin_tx();
    mgr.tx_put(rr_w, TableId(1), vec![Value::Int64(1), Value::Int64(500)])
        .unwrap();
    mgr.commit_tx(rr_w).unwrap();
    let second = mgr.tx_get(rr_r, TableId(1), &[Value::Int64(1)]).unwrap();
    assert_eq!(first, second);
    mgr.commit_tx(rr_r).unwrap();

    let reset = mgr.begin_tx();
    mgr.tx_put(reset, TableId(1), vec![Value::Int64(1), Value::Int64(60)])
        .unwrap();
    mgr.tx_put(reset, TableId(1), vec![Value::Int64(2), Value::Int64(40)])
        .unwrap();
    mgr.commit_tx(reset).unwrap();

    let skew_r = mgr.begin_tx();
    let rx = mgr
        .tx_get(skew_r, TableId(1), &[Value::Int64(1)])
        .unwrap()
        .unwrap()[1]
        .as_i64()
        .unwrap();
    let skew_w = mgr.begin_tx();
    mgr.tx_put(skew_w, TableId(1), vec![Value::Int64(1), Value::Int64(50)])
        .unwrap();
    mgr.tx_put(skew_w, TableId(1), vec![Value::Int64(2), Value::Int64(50)])
        .unwrap();
    mgr.commit_tx(skew_w).unwrap();
    let ry = mgr
        .tx_get(skew_r, TableId(1), &[Value::Int64(2)])
        .unwrap()
        .unwrap()[1]
        .as_i64()
        .unwrap();
    assert_eq!(rx + ry, 100);
    assert_eq!((rx, ry), (60, 40));
    mgr.commit_tx(skew_r).unwrap();
}

#[test]
fn unique_index_hybrid() {
    let env = SimulatedEnv::new(44);
    let dir = PathBuf::from("/sim/tx_hybrid_idx");
    let mut mgr = TxManager::open(env, &dir, test_wal_cfg()).unwrap();
    mgr.create_table(account_schema(1, 4)).unwrap();

    let local_idx = IndexDef {
        id: IndexId(1),
        name: "idx_tenant_local".into(),
        table_id: TableId(1),
        cols: vec![1],
        col_desc: vec![false],
        unique: false,
        kind: IndexKind::Local,
        predicate: Vec::new(),
    };
    mgr.create_index(local_idx).unwrap();

    let t0 = mgr.begin_tx();
    mgr.tx_put(
        t0,
        TableId(1),
        vec![
            Value::Int64(1),
            Value::Int64(10),
            Value::Text("alice@zenon.db".into()),
            Value::Int64(100),
        ],
    )
    .unwrap();
    mgr.commit_tx(t0).unwrap();
    assert_eq!(mgr.single_tablet_commits(), 1);
    assert_eq!(mgr.parallel_2pc_commits(), 0);

    let global_unique = IndexDef {
        id: IndexId(2),
        name: "idx_email_global_uniq".into(),
        table_id: TableId(1),
        cols: vec![2],
        col_desc: vec![false],
        unique: true,
        kind: IndexKind::Global,
        predicate: Vec::new(),
    };
    mgr.create_index(global_unique).unwrap();

    let t1 = mgr.begin_tx();
    let dup = mgr.tx_put(
        t1,
        TableId(1),
        vec![
            Value::Int64(2),
            Value::Int64(10),
            Value::Text("alice@zenon.db".into()),
            Value::Int64(50),
        ],
    );
    assert!(matches!(dup, Err(ZenonError::DuplicateKey(_))));

    mgr.tx_put(
        t1,
        TableId(1),
        vec![
            Value::Int64(2),
            Value::Int64(10),
            Value::Text("bob@zenon.db".into()),
            Value::Int64(200),
        ],
    )
    .unwrap();
    mgr.tx_put(
        t1,
        TableId(1),
        vec![
            Value::Int64(3),
            Value::Int64(20),
            Value::Null,
            Value::Int64(300),
        ],
    )
    .unwrap();
    mgr.tx_put(
        t1,
        TableId(1),
        vec![
            Value::Int64(4),
            Value::Int64(20),
            Value::Null,
            Value::Int64(400),
        ],
    )
    .unwrap();
    mgr.commit_tx(t1).unwrap();
    assert_eq!(mgr.parallel_2pc_commits(), 1);

    let t2 = mgr.begin_tx();
    let by_email = mgr
        .tx_lookup_index(
            t2,
            TableId(1),
            IndexId(2),
            &[Value::Text("bob@zenon.db".into())],
        )
        .unwrap();
    assert_eq!(by_email.len(), 1);
    assert_eq!(by_email[0][0], Value::Int64(2));

    let by_tenant = mgr
        .tx_lookup_index(t2, TableId(1), IndexId(1), &[Value::Int64(10)])
        .unwrap();
    assert_eq!(by_tenant.len(), 2);

    mgr.tx_put(
        t2,
        TableId(1),
        vec![
            Value::Int64(2),
            Value::Int64(10),
            Value::Text("bob2@zenon.db".into()),
            Value::Int64(250),
        ],
    )
    .unwrap();
    mgr.commit_tx(t2).unwrap();

    let t3 = mgr.begin_tx();
    assert!(
        mgr.tx_lookup_index(
            t3,
            TableId(1),
            IndexId(2),
            &[Value::Text("bob@zenon.db".into())],
        )
        .unwrap()
        .is_empty()
    );
    let updated = mgr
        .tx_lookup_index(
            t3,
            TableId(1),
            IndexId(2),
            &[Value::Text("bob2@zenon.db".into())],
        )
        .unwrap();
    assert_eq!(updated.len(), 1);
    assert_eq!(updated[0][3], Value::Int64(250));
    mgr.commit_tx(t3).unwrap();
}

#[test]
fn rollup_consistency() {
    let env = SimulatedEnv::new(55);
    let dir = PathBuf::from("/sim/tx_rollup");
    let mut mgr = TxManager::open(env, &dir, test_wal_cfg()).unwrap();

    let cols = vec![
        ColDef::new("id", ColType::Int64, false),
        ColDef::new("dept", ColType::Text, false),
        ColDef::new("amount", ColType::Int64, true),
    ];
    mgr.create_table(TableSchema::new(
        TableId(1),
        TenantId(1),
        DbId(1),
        "sales".into(),
        cols,
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 4,
            pure_range: false,
        },
    ))
    .unwrap();

    mgr.create_rollup(RollupDef {
        name: "sales_by_dept".into(),
        table_id: TableId(1),
        group_cols: vec![1],
        agg_col: Some(2),
    })
    .unwrap();

    let tx1 = mgr.begin_tx();
    mgr.tx_put(
        tx1,
        TableId(1),
        vec![
            Value::Int64(1),
            Value::Text("eng".into()),
            Value::Int64(100),
        ],
    )
    .unwrap();
    mgr.tx_put(
        tx1,
        TableId(1),
        vec![
            Value::Int64(2),
            Value::Text("eng".into()),
            Value::Int64(500),
        ],
    )
    .unwrap();
    mgr.tx_put(
        tx1,
        TableId(1),
        vec![Value::Int64(3), Value::Text("eng".into()), Value::Null],
    )
    .unwrap();
    mgr.tx_put(
        tx1,
        TableId(1),
        vec![
            Value::Int64(4),
            Value::Text("ops".into()),
            Value::Int64(250),
        ],
    )
    .unwrap();
    mgr.commit_tx(tx1).unwrap();

    let tx_abort = mgr.begin_tx();
    mgr.tx_put(
        tx_abort,
        TableId(1),
        vec![
            Value::Int64(5),
            Value::Text("ops".into()),
            Value::Int64(9999),
        ],
    )
    .unwrap();
    mgr.abort_tx(tx_abort).unwrap();

    let tx2 = mgr.begin_tx();
    mgr.tx_put(
        tx2,
        TableId(1),
        vec![
            Value::Int64(2),
            Value::Text("eng".into()),
            Value::Int64(300),
        ],
    )
    .unwrap();
    assert!(mgr.tx_delete(tx2, TableId(1), &[Value::Int64(4)]).unwrap());
    mgr.commit_tx(tx2).unwrap();

    let groups = mgr.query_rollup("sales_by_dept").unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].0, vec![Value::Text("eng".into())]);
    let agg = groups[0].1;
    assert_eq!(agg.row_count, 3);
    assert_eq!(agg.null_count, 1);
    assert_eq!(agg.sum_i128, 400);
    assert_eq!(agg.min_i64, 100);
    assert_eq!(agg.max_i64, 300);
}

#[test]
fn dst_2pc_crash_recovery() {
    let base_schema = || {
        let mut s = account_schema(1, 4);
        s.indexes.push(IndexDef {
            id: IndexId(1),
            name: "idx_email_uniq".into(),
            table_id: TableId(1),
            cols: vec![2],
            col_desc: vec![false],
            unique: true,
            kind: IndexKind::Global,
            predicate: Vec::new(),
        });
        s.indexes.push(IndexDef {
            id: IndexId(2),
            name: "idx_tenant_local".into(),
            table_id: TableId(1),
            cols: vec![1],
            col_desc: vec![false],
            unique: false,
            kind: IndexKind::Local,
            predicate: Vec::new(),
        });
        s
    };

    for seed in 1..=24u64 {
        let dir = PathBuf::from(format!("/sim/dst_2pc_{seed}"));
        let cfg = test_wal_cfg();
        let env = SimulatedEnv::new(seed * 97 + 13);
        let mut mgr = TxManager::open(env, &dir, cfg).unwrap();
        mgr.create_table(base_schema()).unwrap();

        let mut oracle: BTreeMap<i64, (i64, String, i64)> = BTreeMap::new();
        let init_tx = mgr.begin_tx();
        for id in 1..=12i64 {
            let tenant = (id % 3) + 1;
            let email = format!("u{id}_0@zenon.io");
            let bal = 1_000i64;
            mgr.tx_put(
                init_tx,
                TableId(1),
                vec![
                    Value::Int64(id),
                    Value::Int64(tenant),
                    Value::Text(email.clone()),
                    Value::Int64(bal),
                ],
            )
            .unwrap();
            oracle.insert(id, (tenant, email, bal));
        }
        mgr.commit_tx(init_tx).unwrap();

        for step in 1..=20u64 {
            let r = mgr.wal_mut().env_mut().next_u64();
            let a = (r % 12) as i64 + 1;
            let b = ((r / 13) % 12) as i64 + 1;
            let b = if a == b { (a % 12) + 1 } else { b };
            let delta = ((r / 29) % 50) as i64 + 1;
            let action = (r / 7) % 5;

            match action {
                0..=2 => {
                    let tx = mgr.begin_tx();
                    let (ta, _, ba) = oracle[&a].clone();
                    let (tb, _, bb) = oracle[&b].clone();
                    let ea = format!("u{a}_{step}@zenon.io");
                    let eb = format!("u{b}_{step}@zenon.io");
                    mgr.tx_put(
                        tx,
                        TableId(1),
                        vec![
                            Value::Int64(a),
                            Value::Int64(ta),
                            Value::Text(ea.clone()),
                            Value::Int64(ba - delta),
                        ],
                    )
                    .unwrap();
                    mgr.tx_put(
                        tx,
                        TableId(1),
                        vec![
                            Value::Int64(b),
                            Value::Int64(tb),
                            Value::Text(eb.clone()),
                            Value::Int64(bb + delta),
                        ],
                    )
                    .unwrap();

                    if action == 2 {
                        mgr.stage_tx(tx).unwrap();
                        oracle.insert(a, (ta, ea, ba - delta));
                        oracle.insert(b, (tb, eb, bb + delta));

                        let mut sim = mgr.into_env();
                        sim.crash_power_loss();
                        mgr = TxManager::recover(sim, &dir, cfg, vec![base_schema()]).unwrap();
                    } else {
                        mgr.commit_tx(tx).unwrap();
                        oracle.insert(a, (ta, ea, ba - delta));
                        oracle.insert(b, (tb, eb, bb + delta));
                    }
                }
                3 => {
                    let fake_tx = mgr.hlc().next_ts(mgr.wal().env().wall_unix_us() / 1_000);
                    let mut pk = Vec::new();
                    encode_key_into(&[Value::Int64(a)], &mut pk);
                    let p = ParticipantKey {
                        table_id: TableId(1),
                        index_id: None,
                        tablet_id: TabletId(1),
                        key: pk.clone(),
                    };
                    let payload = encode_wal_intent_payload(
                        &p,
                        TxId(fake_tx.0 + 1),
                        &pk,
                        Some(b"incomplete-intent"),
                    );
                    mgr.wal_mut().append_record(&WalRecord {
                        kind: WalRecordKind::TxPrepare,
                        tablet_id: TabletId(1),
                        raft_term: RaftTerm(0),
                        tablet_lsn: Lsn(0),
                        tx_id: fake_tx,
                        payload,
                    });
                    let flush_sync = (r & 1) == 0;
                    mgr.wal_mut().flush_group_commit(flush_sync).unwrap();
                    let seg_path = mgr.wal().active_segment_path().to_path_buf();
                    let off = mgr.wal().active_offset();

                    let mut sim = mgr.into_env();
                    if flush_sync {
                        sim.crash_power_loss();
                    } else {
                        sim.crash_with_torn_sector(
                            &seg_path,
                            off.saturating_sub(SECTOR_SIZE as u64),
                        );
                    }
                    mgr = TxManager::recover(sim, &dir, cfg, vec![base_schema()]).unwrap();
                }
                _ => {
                    let tx = mgr.begin_tx();
                    let (ta, _, ba) = oracle[&a].clone();
                    mgr.tx_put(
                        tx,
                        TableId(1),
                        vec![
                            Value::Int64(a),
                            Value::Int64(ta),
                            Value::Text(format!("aborted_{step}@zenon.io")),
                            Value::Int64(ba + 777),
                        ],
                    )
                    .unwrap();
                    mgr.abort_tx(tx).unwrap();
                }
            }
        }

        let mut sim = mgr.into_env();
        sim.crash_power_loss();
        let mut recovered = TxManager::recover(sim, &dir, cfg, vec![base_schema()]).unwrap();

        let rtx = recovered.begin_tx();
        let scanned = recovered.tx_scan_table(rtx, TableId(1)).unwrap();
        assert_eq!(
            scanned.len(),
            oracle.len(),
            "seed {seed} row count mismatch"
        );

        let mut total_balance = 0i64;
        for (&id, (exp_tenant, exp_email, exp_bal)) in &oracle {
            let row = recovered
                .tx_get(rtx, TableId(1), &[Value::Int64(id)])
                .unwrap()
                .unwrap_or_else(|| panic!("seed {seed} missing row {id}"));
            assert_eq!(row[1], Value::Int64(*exp_tenant));
            assert_eq!(row[2], Value::Text(exp_email.clone()));
            assert_eq!(row[3], Value::Int64(*exp_bal));
            total_balance += *exp_bal;

            let g_rows = recovered
                .tx_lookup_index(
                    rtx,
                    TableId(1),
                    IndexId(1),
                    &[Value::Text(exp_email.clone())],
                )
                .unwrap();
            assert_eq!(
                g_rows.len(),
                1,
                "seed {seed} global index mismatch for id {id}"
            );
            assert_eq!(g_rows[0], row);
        }
        assert_eq!(
            total_balance, 12_000,
            "seed {seed} balance conservation broken"
        );

        for tenant in 1..=3i64 {
            let l_rows = recovered
                .tx_lookup_index(rtx, TableId(1), IndexId(2), &[Value::Int64(tenant)])
                .unwrap();
            let expected_cnt = oracle.values().filter(|(t, _, _)| *t == tenant).count();
            assert_eq!(
                l_rows.len(),
                expected_cnt,
                "seed {seed} local index mismatch for tenant {tenant}"
            );
        }
        recovered.commit_tx(rtx).unwrap();
    }
}

#[test]
fn exec_auto_ids() {
    let mut b = MockBackend::new();
    zenon_core::set_global_node_id(7);
    let run_sql = |backend: &mut MockBackend, sql: &str| {
        let plan = plan_sql(backend, sql).unwrap();
        execute_plan(backend, &plan, &[]).unwrap()
    };

    run_sql(
        &mut b,
        "CREATE TABLE docs (id UUID7 PRIMARY KEY, ul ULID, sf SNOWFLAKE, seq BIGSERIAL, grp TEXT)",
    );

    let r1 = run_sql(
        &mut b,
        "INSERT INTO docs (grp) VALUES ('a'), ('a'), ('b') RETURNING id, ul, sf, seq, grp",
    );
    assert_eq!(r1.rows.len(), 3);
    let Value::Uuid(u0) = r1.rows[0][0] else {
        panic!("expected uuid");
    };
    let Value::Uuid(u1) = r1.rows[1][0] else {
        panic!("expected uuid");
    };
    let Value::Uuid(u2) = r1.rows[2][0] else {
        panic!("expected uuid");
    };
    assert!(u0 < u1 && u1 < u2);
    let Value::Ulid(l0) = r1.rows[0][1] else {
        panic!("expected ulid");
    };
    let Value::Ulid(l1) = r1.rows[1][1] else {
        panic!("expected ulid");
    };
    let Value::Ulid(l2) = r1.rows[2][1] else {
        panic!("expected ulid");
    };
    assert!(l0 < l1 && l1 < l2);
    let sf0 = r1.rows[0][2].as_i64().unwrap();
    let sf1 = r1.rows[1][2].as_i64().unwrap();
    assert!(sf0 < sf1);
    assert_eq!(((sf0 as u64) >> 12) & 0x03FF, 7);
    assert!(r1.rows[0][3].as_i64().unwrap() < r1.rows[1][3].as_i64().unwrap());

    let u1_str = zenon_core::format_uuid_string(&u1);
    let l1_str = zenon_core::format_ulid_string(&l1);
    let point = run_sql(
        &mut b,
        &format!("SELECT CAST(id AS TEXT), CAST(ul AS TEXT) FROM docs WHERE id = '{u1_str}'"),
    );
    assert_eq!(point.rows.len(), 1);
    assert_eq!(point.rows[0][0], Value::Text(u1_str.clone()));
    assert_eq!(point.rows[0][1], Value::Text(l1_str.clone()));

    let range = run_sql(
        &mut b,
        &format!("SELECT id FROM docs WHERE ul >= '{l1_str}' ORDER BY id DESC"),
    );
    assert_eq!(
        range.rows,
        vec![vec![Value::Uuid(u2)], vec![Value::Uuid(u1)]]
    );

    let agg = run_sql(
        &mut b,
        "SELECT grp, COUNT(*), MIN(id), MAX(ul) FROM docs GROUP BY grp ORDER BY grp ASC",
    );
    assert_eq!(agg.rows.len(), 2);
    assert_eq!(
        agg.rows[0],
        vec![
            Value::Text("a".into()),
            Value::Int64(2),
            Value::Uuid(u0),
            Value::Ulid(l1),
        ]
    );

    let funcs = run_sql(&mut b, "SELECT SNOWFLAKE(), UUID7(), UUID4(), ULID()");
    assert!(matches!(funcs.rows[0][0], Value::Int64(v) if v > 0));
    assert!(matches!(funcs.rows[0][1], Value::Uuid(_)));
    assert!(matches!(funcs.rows[0][2], Value::Uuid(_)));
    assert!(matches!(funcs.rows[0][3], Value::Ulid(_)));
}

/// Verifies cached SQL plans compile compound integer WHERE predicates to native x86_64 JIT, matching SQL NULL and overflow semantics.
#[test]
fn jit_filter_and_overflow() {
    let mut b = MockBackend::new();
    let run_sql = |backend: &mut MockBackend, sql: &str| {
        let plan = plan_sql(backend, sql).unwrap();
        execute_plan(backend, &plan, &[]).unwrap()
    };
    run_sql(
        &mut b,
        "CREATE TABLE items (id BIGINT PRIMARY KEY, price BIGINT, qty BIGINT)",
    );
    run_sql(
        &mut b,
        "INSERT INTO items (id, price, qty) VALUES (1, 5, 100), (2, 10, 5), (3, 20, 10), (4, 30, 15), (5, 25, NULL), (6, 60, 10)",
    );

    let mut cache = zenon_planner::PlanCache::new(16);
    let compiled = zenon_planner::plan_sql_cached(
        &b,
        &mut cache,
        "SELECT id FROM items WHERE (price + qty * 2) > $1 AND price BETWEEN 10 AND 50 ORDER BY id",
    )
    .unwrap();
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    assert!(compiled.jit_filter.is_some());

    let res = execute_compiled_plan(&mut b, &compiled, &[Value::Int64(25)]).unwrap();
    assert_eq!(res.rows, vec![vec![Value::Int64(3)], vec![Value::Int64(4)]]);

    run_sql(
        &mut b,
        "INSERT INTO items (id, price, qty) VALUES (7, 9223372036854775807, 1)",
    );
    let ov_err = execute_compiled_plan(&mut b, &compiled, &[Value::Int64(25)]).unwrap_err();
    assert!(matches!(ov_err, ZenonError::NumericOverflow(_)));
}
