use std::cell::Cell;

use hashbrown::HashMap;
use zenon_core::{
    BucketId, ColDef, ColType, DbId, IndexDef, IndexId, IndexKind, PreAggregates, Result, TableId,
    TableSchema, TenantId, VECTOR_BATCH_SIZE, Value, ZoneMap, encode_key_into,
    hash_partition_bucket,
};

use crate::ast::*;
use crate::batch::VectorBatch;
use crate::exec::*;
use crate::ir::*;
use crate::parser::parse_sql;
use crate::planner::{CatalogProvider, plan_sql, plan_sql_cached};
use crate::simd::*;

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

    fn index_lookup(
        &self,
        table_id: TableId,
        index_id: IndexId,
        _is_local: bool,
        bucket: Option<BucketId>,
        key_values: &[Value],
    ) -> Result<Vec<Vec<Value>>> {
        let tbl = &self.tables[&table_id];
        let idx_def = tbl
            .schema
            .indexes
            .iter()
            .find(|i| i.id == index_id)
            .unwrap();
        let mut out = Vec::new();
        for row in &tbl.rows {
            if let Some(b) = bucket
                && row_bucket(&tbl.schema, row) != b
            {
                continue;
            }
            let matches = idx_def
                .cols
                .iter()
                .zip(key_values.iter())
                .all(|(&c, v)| row[c as usize] == *v);
            if matches {
                out.push(row.clone());
            }
        }
        Ok(out)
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
                    .map(|c| ColDef {
                        name: c.name.clone(),
                        col_type: c.col_type,
                        nullable: !c.not_null,
                        fixed_offset: 0,
                        var_slot: 0,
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
                    part_cols,
                    buckets,
                    pure_range,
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
    ColDef {
        name: name.into(),
        col_type: ty,
        nullable,
        fixed_offset: 0,
        var_slot: 0,
    }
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
        vec![1],
        16,
        false,
    );
    users.indexes.push(IndexDef {
        id: IndexId(10),
        name: "idx_users_email".into(),
        table_id: TableId(1),
        cols: vec![2],
        unique: true,
        kind: IndexKind::Global,
    });
    users.indexes.push(IndexDef {
        id: IndexId(11),
        name: "idx_users_local_tier".into(),
        table_id: TableId(1),
        cols: vec![3],
        unique: false,
        kind: IndexKind::Local,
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
        vec![1],
        16,
        false,
    );
    b.add_table(orders);
    b
}

#[test]
fn parse_ddl_dml_queries() {
    let ct = parse_sql(
        "CREATE TABLE IF NOT EXISTS events (id BIGINT PRIMARY KEY, tenant_id BIGINT NOT NULL, payload JSONB, UNIQUE, PRIMARY KEY (id)) PARTITION BY HASH(tenant_id) BUCKETS 32",
    );
    assert!(ct.is_err());

    let ct_ok = parse_sql(
        "CREATE TABLE IF NOT EXISTS events (id BIGINT NOT NULL, tenant_id BIGINT NOT NULL, email TEXT UNIQUE, payload JSONB, PRIMARY KEY (id)) PARTITION BY HASH(tenant_id) BUCKETS 32;",
    )
    .unwrap();
    assert!(matches!(
        ct_ok,
        Statement::CreateTable(CreateTableStmt {
            if_not_exists: true,
            partition: Some(PartitionSpec::Hash {
                buckets: Some(32),
                ..
            }),
            ..
        })
    ));

    assert!(matches!(
        parse_sql("CREATE TABLE logs (ts BIGINT PRIMARY KEY) PARTITION BY RANGE").unwrap(),
        Statement::CreateTable(CreateTableStmt {
            partition: Some(PartitionSpec::Range),
            ..
        })
    ));

    assert!(matches!(
        parse_sql("CREATE UNIQUE LOCAL INDEX IF NOT EXISTS idx_e ON events (tenant_id, email)")
            .unwrap(),
        Statement::CreateIndex(CreateIndexStmt {
            unique: true,
            local: true,
            if_not_exists: true,
            ..
        })
    ));

    assert!(matches!(
        parse_sql(
            "CREATE MATERIALIZED ROLLUP r_sales ON orders (tenant_id) AS (COUNT(*), SUM(amount))"
        )
        .unwrap(),
        Statement::CreateRollup(CreateRollupStmt { .. })
    ));

    assert!(matches!(
        parse_sql("CREATE SNAPSHOT snap_v1 ON orders").unwrap(),
        Statement::CreateSnapshot(CreateSnapshotStmt { table: Some(_), .. })
    ));

    assert!(matches!(
        parse_sql("DROP TABLE IF EXISTS events").unwrap(),
        Statement::DropTable(DropTableStmt {
            if_exists: true,
            ..
        })
    ));
    assert!(matches!(
        parse_sql("DROP INDEX IF EXISTS idx_e").unwrap(),
        Statement::DropIndex(DropIndexStmt {
            if_exists: true,
            ..
        })
    ));

    let ins = parse_sql(
        "INSERT INTO users (id, email) VALUES (1, 'a@b.c'), ($1, $2) ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email RETURNING id, email",
    )
    .unwrap();
    assert!(matches!(
        ins,
        Statement::Insert(InsertStmt {
            on_conflict: Some(_),
            ..
        })
    ));

    assert!(matches!(
        parse_sql("INSERT INTO users VALUES (1, 'x') ON CONFLICT DO NOTHING").unwrap(),
        Statement::Insert(InsertStmt {
            on_conflict: Some(OnConflictClause {
                action: OnConflictAction::DoNothing,
                ..
            }),
            ..
        })
    ));

    let q = parse_sql(
        "WITH big AS (SELECT user_id, SUM(amount) AS total FROM orders GROUP BY user_id HAVING SUM(amount) > 100) \
         SELECT DISTINCT u.id, CASE WHEN b.total >= 500 THEN 'vip' ELSE 'std' END AS grp, CAST(b.total AS DOUBLE), u.id::TEXT \
         FROM users AS u LEFT JOIN big AS b ON u.id = b.user_id \
         WHERE u.email LIKE '%@zenon.io' AND u.id IN (1, 2, 3) AND u.balance BETWEEN 10 AND 1000 AND u.tier IS NOT NULL \
         ORDER BY u.id DESC LIMIT 10 OFFSET 2",
    )
    .unwrap();
    assert!(matches!(
        q,
        Statement::Query(QueryStmt {
            distinct: true,
            limit: Some(10),
            offset: Some(2),
            ..
        })
    ));

    assert!(matches!(
        parse_sql("EXPLAIN ANALYZE SELECT COUNT(*) FROM orders").unwrap(),
        Statement::Explain { analyze: true, .. }
    ));
    assert!(matches!(
        parse_sql("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE").unwrap(),
        Statement::Begin {
            isolation: Some(IsolationLevel::Serializable)
        }
    ));
    assert!(matches!(parse_sql("COMMIT").unwrap(), Statement::Commit));
    assert!(matches!(
        parse_sql("ROLLBACK").unwrap(),
        Statement::Rollback
    ));
    assert!(matches!(
        parse_sql("SET synchronous_commit = 'off'").unwrap(),
        Statement::Set { .. }
    ));
    assert!(matches!(
        parse_sql("SHOW transaction_isolation").unwrap(),
        Statement::Show { .. }
    ));
    assert!(matches!(
        parse_sql("COPY users (id, email) FROM STDIN").unwrap(),
        Statement::Copy(CopyStmt {
            direction: CopyDirection::FromStdin,
            ..
        })
    ));
    assert!(matches!(
        parse_sql("COPY users TO STDOUT").unwrap(),
        Statement::Copy(CopyStmt {
            direction: CopyDirection::ToStdout,
            ..
        })
    ));
}

#[test]
fn planner_shortcuts_and_cache() {
    let backend = make_test_backend();

    let preagg = plan_sql(
        &backend,
        "SELECT COUNT(*), SUM(amount), MIN(amount), MAX(amount) FROM orders",
    )
    .unwrap();
    assert!(matches!(preagg, PhysicalPlan::PreAggregateShortcut { .. }));

    let pk = plan_sql(&backend, "SELECT email FROM users WHERE id = $1").unwrap();
    assert!(matches!(pk, PhysicalPlan::PkPointLookup { .. }));

    let global_idx = plan_sql(&backend, "SELECT id FROM users WHERE email = $1").unwrap();
    assert!(matches!(
        global_idx,
        PhysicalPlan::IndexLookup {
            is_local: false,
            ..
        }
    ));

    let local_idx = plan_sql(
        &backend,
        "SELECT id FROM users WHERE tenant_id = $1 AND tier = 'pro'",
    )
    .unwrap();
    assert!(matches!(
        local_idx,
        PhysicalPlan::IndexLookup {
            is_local: true,
            bucket_prune: Some(_),
            ..
        }
    ));

    let zm_scan = plan_sql(
        &backend,
        "SELECT id FROM users WHERE tenant_id = 7 AND balance BETWEEN 100 AND 500",
    )
    .unwrap();
    match zm_scan {
        PhysicalPlan::ParallelTableScan {
            bucket_prune,
            zone_predicates,
            ..
        } => {
            assert!(bucket_prune.is_some());
            assert_eq!(zone_predicates.len(), 2);
        }
        other => panic!("expected ParallelTableScan, got {other:?}"),
    }

    let coloc = plan_sql(
        &backend,
        "SELECT u.id, o.amount FROM users u INNER JOIN orders o ON u.tenant_id = o.tenant_id",
    )
    .unwrap();
    assert!(matches!(
        coloc,
        PhysicalPlan::Project { input, .. } if matches!(*input, PhysicalPlan::CoLocatedJoin { .. })
    ));

    let hash_j = plan_sql(
        &backend,
        "SELECT u.id, o.amount FROM users u INNER JOIN orders o ON u.id = o.user_id",
    )
    .unwrap();
    assert!(matches!(
        hash_j,
        PhysicalPlan::Project { input, .. } if matches!(*input, PhysicalPlan::HashJoin { .. })
    ));

    assert_eq!(
        normalize_sql_fingerprint("SELECT * FROM users WHERE id = 42"),
        normalize_sql_fingerprint("select * from   users   where id = 999")
    );

    let mut cache = PlanCache::new(16);
    let c1 = plan_sql_cached(
        &backend,
        &mut cache,
        "SELECT email FROM users WHERE id = $1",
    )
    .unwrap();
    let c2 = plan_sql_cached(
        &backend,
        &mut cache,
        "select   email from users where id = $1",
    )
    .unwrap();
    assert_eq!(c1.plan, c2.plan);
    assert_eq!(cache.misses(), 1);
    assert_eq!(cache.hits(), 1);
}

#[test]
fn simd_avx2_equivalence() {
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

    let ins = plan_sql(
        &b,
        "INSERT INTO users (id, tenant_id, email, tier, balance) VALUES \
         (1, 10, 'alice@zenon.io', 'pro', 500), \
         (2, 10, 'bob@zenon.io', 'free', 150), \
         (3, 20, 'carol@zenon.io', 'pro', 900) RETURNING id, email",
    )
    .unwrap();
    let r = execute_plan(&mut b, &ins, &[]).unwrap();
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

    let pk_q = plan_sql(&b, "SELECT email, balance FROM users WHERE id = $1").unwrap();
    let r = execute_plan(&mut b, &pk_q, &[Value::Int64(2)]).unwrap();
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

    let preagg = plan_sql(
        &b,
        "SELECT COUNT(*), SUM(amount), MIN(amount), MAX(amount) FROM orders",
    )
    .unwrap();
    let r = execute_plan(&mut b, &preagg, &[]).unwrap();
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
