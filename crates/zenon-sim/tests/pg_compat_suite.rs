use std::path::{Path, PathBuf};

use zenon_core::{
    BloomFilter64, BucketId, ColDef, ColType, DbId, Lsn, PreAggregates, RaftTerm, SECTOR_SIZE,
    TableId, TableSchema, TabletId, TenantId, TxId, Value, ZenonError, ZoneMap, encode_tuple_into,
};
use zenon_env::LinuxKernelEnv;
use zenon_server::ZenonEngine;
use zenon_sim::SimulatedEnv;
use zenon_sql::ExecResult;
use zenon_storage::{ColdPaxTablet, TableStore};
use zenon_tx::{HlcClock, TxManager, hlc_logical, hlc_physical_ms, pack_hlc};
use zenon_wal::{CoreWal, WalConfig, WalRecord, WalRecordKind};

struct Prng(u64);

impl Prng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

fn test_wal_cfg() -> WalConfig {
    WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 32,
        batch_buf_size: SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    }
}

fn fresh_test_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test_pg_compat")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn exec_ok<E: zenon_env::StorageEnv>(
    engine: &mut ZenonEngine<E>,
    sess: &mut Option<TxId>,
    sql: &str,
) -> ExecResult {
    engine
        .execute_sql_statement(sess, sql, &[])
        .unwrap_or_else(|e| panic!("SQL failed:\n  {sql}\nerror: {e}"))
}

fn exec_params_ok<E: zenon_env::StorageEnv>(
    engine: &mut ZenonEngine<E>,
    sess: &mut Option<TxId>,
    sql: &str,
    params: &[Value],
) -> ExecResult {
    engine
        .execute_sql_statement(sess, sql, params)
        .unwrap_or_else(|e| panic!("SQL failed:\n  {sql}\nerror: {e}"))
}

fn assert_values_bit_identical(a: &[Vec<Value>], b: &[Vec<Value>], ctx: &str) {
    assert_eq!(a.len(), b.len(), "row count mismatch for {ctx}");
    for (ri, (ra, rb)) in a.iter().zip(b.iter()).enumerate() {
        assert_eq!(ra.len(), rb.len(), "col count mismatch row {ri} for {ctx}");
        for (ci, (va, vb)) in ra.iter().zip(rb.iter()).enumerate() {
            let eq = match (va, vb) {
                (Value::Float64(fa), Value::Float64(fb)) => {
                    fa.to_bits() == fb.to_bits() || (fa.is_nan() && fb.is_nan())
                }
                _ => va == vb,
            };
            assert!(
                eq,
                "cell mismatch at row {ri} col {ci} for {ctx}:\n  hot ={va:?}\n  cold={vb:?}"
            );
        }
    }
}

fn assert_partition_invariant(store: &TableStore) {
    for (b_idx, bucket) in store.buckets.iter().enumerate() {
        assert!(!bucket.ranges.is_empty(), "bucket {b_idx} has zero ranges");
        assert!(
            bucket.ranges[0].min_key.is_empty(),
            "bucket {b_idx} first range must start at -inf"
        );
        assert!(
            bucket.ranges.last().unwrap().max_key.is_empty(),
            "bucket {b_idx} last range must end at +inf"
        );
        for i in 0..bucket.ranges.len() {
            let r = &bucket.ranges[i];
            let tablet = store
                .tablet(r.tablet_id)
                .unwrap_or_else(|| panic!("missing tablet {:?}", r.tablet_id));
            assert_eq!(tablet.min_key, r.min_key);
            assert_eq!(tablet.max_key, r.max_key);
            if !r.max_key.is_empty() {
                assert!(r.min_key < r.max_key, "empty or inverted range at {i}");
            }
            if i + 1 < bucket.ranges.len() {
                assert_eq!(
                    r.max_key,
                    bucket.ranges[i + 1].min_key,
                    "gap or overlap between range {i} and {}",
                    i + 1
                );
            }
            for (k, _, _) in tablet.hot.scan_raw() {
                assert!(tablet.contains_key(k), "hot key out of tablet range");
            }
            if let Some(cold) = tablet.cold.as_ref() {
                for page in &cold.pages {
                    for k in &page.pk_keys {
                        assert!(tablet.contains_key(k), "cold key out of tablet range");
                    }
                }
            }
        }
    }
}

#[test]
fn pg_regress_sql_compat_simulated() {
    let dir = fresh_test_dir("regress_sim");
    let mut engine = ZenonEngine::open(SimulatedEnv::new(42), &dir, test_wal_cfg()).unwrap();
    let mut s: Option<TxId> = None;

    assert!(
        exec_ok(&mut engine, &mut s, "SELECT version()").rows[0][0]
            .to_pg_text()
            .unwrap()
            .contains("PostgreSQL")
    );
    assert_eq!(
        exec_ok(&mut engine, &mut s, "SELECT current_database()").rows,
        vec![vec![Value::Text("zenon".into())]]
    );
    assert_eq!(
        exec_ok(&mut engine, &mut s, "SELECT current_schema()").rows,
        vec![vec![Value::Text("public".into())]]
    );
    exec_ok(&mut engine, &mut s, "SET application_name = 'pg_compat'");
    assert_eq!(
        exec_ok(&mut engine, &mut s, "SHOW application_name").rows,
        vec![vec![Value::Text("pg_compat".into())]]
    );

    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT TRUE AND TRUE, TRUE AND FALSE, FALSE AND NULL, TRUE AND NULL, NULL AND FALSE"
        )
        .rows,
        vec![vec![
            Value::Bool(true),
            Value::Bool(false),
            Value::Bool(false),
            Value::Null,
            Value::Bool(false),
        ]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT FALSE OR FALSE, TRUE OR NULL, NULL OR TRUE, FALSE OR NULL, NULL OR FALSE"
        )
        .rows,
        vec![vec![
            Value::Bool(false),
            Value::Bool(true),
            Value::Bool(true),
            Value::Null,
            Value::Null,
        ]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT NOT TRUE, NOT FALSE, NOT NULL, NULL = NULL, NULL <> 1, NULL IS NULL, 1 IS NOT NULL"
        )
        .rows,
        vec![vec![
            Value::Bool(false),
            Value::Bool(true),
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Bool(true),
            Value::Bool(true),
        ]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT 1 IN (1, NULL), 2 IN (1, NULL), 2 NOT IN (1, NULL), 1 NOT IN (1, NULL), NULL IN (1, 2)"
        )
        .rows,
        vec![vec![
            Value::Bool(true),
            Value::Null,
            Value::Null,
            Value::Bool(false),
            Value::Null,
        ]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT 5 BETWEEN 1 AND 10, 0 BETWEEN 1 AND 10, 5 NOT BETWEEN 1 AND 4, NULL BETWEEN 1 AND 10"
        )
        .rows,
        vec![vec![
            Value::Bool(true),
            Value::Bool(false),
            Value::Bool(true),
            Value::Null,
        ]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT CAST('42' AS INT4), CAST(42 AS INT8), CAST(3 AS FLOAT8) + 0.5, 'true'::BOOL, 123::TEXT, CAST('{\"k\":1}' AS JSONB)"
        )
        .rows,
        vec![vec![
            Value::Int32(42),
            Value::Int64(42),
            Value::Float64(3.5),
            Value::Bool(true),
            Value::Text("123".into()),
            Value::Jsonb(b"{\"k\":1}".to_vec()),
        ]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT COALESCE(NULL, NULL, 'fallback'), ABS(-99), LOWER('ZeNoN'), UPPER('edge'), LENGTH('hello'), 'pg' || '_' || 'rust'"
        )
        .rows,
        vec![vec![
            Value::Text("fallback".into()),
            Value::Int64(99),
            Value::Text("zenon".into()),
            Value::Text("EDGE".into()),
            Value::Int64(5),
            Value::Text("pg_rust".into()),
        ]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT -7 + 10, 20 - 6 * 3, 17 / 5, 17 % 5, 10.0 / 4.0"
        )
        .rows,
        vec![vec![
            Value::Int64(3),
            Value::Int64(2),
            Value::Int64(3),
            Value::Int64(2),
            Value::Float64(2.5),
        ]]
    );
    assert!(
        engine
            .execute_sql_statement(&mut s, "SELECT 1 / 0", &[])
            .is_err()
    );
    assert!(
        engine
            .execute_sql_statement(&mut s, "SELECT CAST('not-json' AS JSONB)", &[])
            .is_err()
    );

    exec_ok(
        &mut engine,
        &mut s,
        "CREATE TABLE items ( \
            id INT8 PRIMARY KEY, \
            tenant INT4 NOT NULL, \
            sku TEXT NOT NULL, \
            price FLOAT8, \
            active BOOL NOT NULL, \
            meta JSONB \
        ) PARTITION BY HASH (tenant) BUCKETS 4",
    );
    exec_ok(
        &mut engine,
        &mut s,
        "CREATE UNIQUE INDEX idx_items_sku ON items (sku)",
    );
    exec_ok(
        &mut engine,
        &mut s,
        "CREATE LOCAL INDEX idx_items_tenant_active ON items (tenant, active)",
    );
    exec_ok(
        &mut engine,
        &mut s,
        "CREATE TABLE vendors ( \
            vid INT8 PRIMARY KEY, \
            tenant INT4 NOT NULL, \
            vname TEXT NOT NULL \
        ) PARTITION BY HASH (tenant) BUCKETS 4",
    );
    exec_ok(
        &mut engine,
        &mut s,
        "CREATE MATERIALIZED ROLLUP rollup_items ON items (tenant) AS (COUNT(*), SUM(price))",
    );

    let ins = exec_ok(
        &mut engine,
        &mut s,
        "INSERT INTO items VALUES \
            (1, 10, 'SKU-A01', 12.5, TRUE, '{\"tier\":\"gold\"}'), \
            (2, 10, 'SKU-A02', 25.0, TRUE, '{\"tier\":\"silver\"}'), \
            (3, 10, 'SKU-B01', NULL, FALSE, NULL), \
            (4, 20, 'SKU-B02', 50.0, TRUE, '{\"tier\":\"gold\"}'), \
            (5, 20, 'SKU-C01', 100.0, FALSE, '{\"tier\":\"bronze\"}'), \
            (6, 30, 'SKU-C02', 75.5, TRUE, '{\"tier\":\"platinum\"}') \
         RETURNING id, sku",
    );
    assert_eq!(ins.rows_affected, 6);
    assert_eq!(ins.rows.len(), 6);

    exec_ok(
        &mut engine,
        &mut s,
        "INSERT INTO vendors VALUES (10, 10, 'Acme'), (20, 20, 'Globex'), (40, 40, 'Initech')",
    );

    let dup_pk_nothing = exec_ok(
        &mut engine,
        &mut s,
        "INSERT INTO items VALUES (1, 10, 'SKU-NEW', 999.0, TRUE, NULL) ON CONFLICT (id) DO NOTHING",
    );
    assert_eq!(dup_pk_nothing.rows_affected, 0);

    let dup_pk_upsert = exec_ok(
        &mut engine,
        &mut s,
        "INSERT INTO items VALUES (1, 10, 'SKU-A01', 15.0, TRUE, '{\"tier\":\"gold\"}') \
         ON CONFLICT (id) DO UPDATE SET price = EXCLUDED.price RETURNING id, price",
    );
    assert_eq!(
        dup_pk_upsert.rows,
        vec![vec![Value::Int64(1), Value::Float64(15.0)]]
    );

    let dup_uniq = engine.execute_sql_statement(
        &mut s,
        "INSERT INTO items VALUES (99, 10, 'SKU-A02', 1.0, TRUE, NULL)",
        &[],
    );
    assert!(matches!(dup_uniq, Err(ZenonError::DuplicateKey(_))));

    let dup_uniq_nothing = exec_ok(
        &mut engine,
        &mut s,
        "INSERT INTO items VALUES (99, 10, 'SKU-A02', 1.0, TRUE, NULL) ON CONFLICT DO NOTHING",
    );
    assert_eq!(dup_uniq_nothing.rows_affected, 0);

    let by_sku = exec_ok(
        &mut engine,
        &mut s,
        "SELECT id, price FROM items WHERE sku = 'SKU-B02'",
    );
    assert_eq!(
        by_sku.rows,
        vec![vec![Value::Int64(4), Value::Float64(50.0)]]
    );

    let param_q = exec_params_ok(
        &mut engine,
        &mut s,
        "SELECT sku FROM items WHERE id = $1",
        &[Value::Int64(6)],
    );
    assert_eq!(param_q.rows, vec![vec![Value::Text("SKU-C02".into())]]);

    let like_q = exec_ok(
        &mut engine,
        &mut s,
        "SELECT id FROM items WHERE sku LIKE 'SKU-A__' ORDER BY id ASC",
    );
    assert_eq!(
        like_q.rows,
        vec![vec![Value::Int64(1)], vec![Value::Int64(2)]]
    );
    let not_like_q = exec_ok(
        &mut engine,
        &mut s,
        "SELECT COUNT(*) FROM items WHERE sku NOT LIKE 'SKU-A%'",
    );
    assert_eq!(not_like_q.rows, vec![vec![Value::Int64(4)]]);

    let in_q = exec_ok(
        &mut engine,
        &mut s,
        "SELECT id FROM items WHERE tenant IN (10, 30) AND price IS NOT NULL ORDER BY id DESC",
    );
    assert_eq!(
        in_q.rows,
        vec![
            vec![Value::Int64(6)],
            vec![Value::Int64(2)],
            vec![Value::Int64(1)],
        ]
    );
    let null_price = exec_ok(
        &mut engine,
        &mut s,
        "SELECT id FROM items WHERE price IS NULL",
    );
    assert_eq!(null_price.rows, vec![vec![Value::Int64(3)]]);

    let between_q = exec_ok(
        &mut engine,
        &mut s,
        "SELECT id FROM items WHERE price BETWEEN 20.0 AND 80.0 ORDER BY id ASC",
    );
    assert_eq!(
        between_q.rows,
        vec![
            vec![Value::Int64(2)],
            vec![Value::Int64(4)],
            vec![Value::Int64(6)],
        ]
    );

    let not_between = exec_ok(
        &mut engine,
        &mut s,
        "SELECT id FROM items WHERE price NOT BETWEEN 20.0 AND 80.0 ORDER BY id ASC",
    );
    assert_eq!(
        not_between.rows,
        vec![vec![Value::Int64(1)], vec![Value::Int64(5)]]
    );

    let not_in = exec_ok(
        &mut engine,
        &mut s,
        "SELECT id FROM items WHERE tenant NOT IN (10, 20) ORDER BY id ASC",
    );
    assert_eq!(not_in.rows, vec![vec![Value::Int64(6)]]);

    let neq_ops = exec_ok(
        &mut engine,
        &mut s,
        "SELECT COUNT(*) FROM items WHERE tenant <> 10 AND sku != 'SKU-C02'",
    );
    assert_eq!(neq_ops.rows, vec![vec![Value::Int64(2)]]);

    let nulls_order = exec_ok(
        &mut engine,
        &mut s,
        "SELECT id FROM items WHERE tenant = 10 ORDER BY price ASC NULLS FIRST",
    );
    assert_eq!(
        nulls_order.rows,
        vec![
            vec![Value::Int64(3)],
            vec![Value::Int64(1)],
            vec![Value::Int64(2)],
        ]
    );

    let nulls_last = exec_ok(
        &mut engine,
        &mut s,
        "SELECT id FROM items WHERE tenant = 10 ORDER BY price DESC NULLS LAST",
    );
    assert_eq!(
        nulls_last.rows,
        vec![
            vec![Value::Int64(2)],
            vec![Value::Int64(1)],
            vec![Value::Int64(3)],
        ]
    );

    let count_distinct = exec_ok(
        &mut engine,
        &mut s,
        "SELECT COUNT(DISTINCT tenant) FROM items",
    );
    assert_eq!(count_distinct.rows, vec![vec![Value::Int64(3)]]);

    let jsonb_col = exec_ok(
        &mut engine,
        &mut s,
        "SELECT id, meta FROM items WHERE id = 1",
    );
    assert_eq!(
        jsonb_col.rows,
        vec![vec![
            Value::Int64(1),
            Value::Jsonb(b"{\"tier\":\"gold\"}".to_vec()),
        ]]
    );

    let multi_ord = exec_ok(
        &mut engine,
        &mut s,
        "SELECT id FROM items WHERE price IS NOT NULL ORDER BY active DESC, price ASC",
    );
    assert_eq!(
        multi_ord.rows,
        vec![
            vec![Value::Int64(1)],
            vec![Value::Int64(2)],
            vec![Value::Int64(4)],
            vec![Value::Int64(6)],
            vec![Value::Int64(5)],
        ]
    );

    let del_zero = exec_ok(&mut engine, &mut s, "DELETE FROM items WHERE id = 999999");
    assert_eq!(del_zero.rows_affected, 0);

    exec_ok(
        &mut engine,
        &mut s,
        "CREATE TABLE IF NOT EXISTS items (id INT8 PRIMARY KEY)",
    );
    exec_ok(
        &mut engine,
        &mut s,
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_items_sku ON items (sku)",
    );
    exec_ok(
        &mut engine,
        &mut s,
        "CREATE MATERIALIZED ROLLUP IF NOT EXISTS rollup_items ON items (tenant) AS (COUNT(*))",
    );
    exec_ok(&mut engine, &mut s, "DROP TABLE IF EXISTS nonexistent_tbl");
    exec_ok(&mut engine, &mut s, "DROP INDEX IF EXISTS nonexistent_idx");

    let case_q = exec_ok(
        &mut engine,
        &mut s,
        "SELECT id, \
            CASE WHEN price IS NULL THEN 'missing' WHEN price >= 75.0 THEN 'high' ELSE 'low' END AS bucket, \
            CASE tenant WHEN 10 THEN 't10' WHEN 20 THEN 't20' ELSE 'other' END AS tlabel \
         FROM items WHERE id IN (1, 3, 5, 6) ORDER BY id ASC",
    );
    assert_eq!(
        case_q.rows,
        vec![
            vec![
                Value::Int64(1),
                Value::Text("low".into()),
                Value::Text("t10".into()),
            ],
            vec![
                Value::Int64(3),
                Value::Text("missing".into()),
                Value::Text("t10".into()),
            ],
            vec![
                Value::Int64(5),
                Value::Text("high".into()),
                Value::Text("t20".into()),
            ],
            vec![
                Value::Int64(6),
                Value::Text("high".into()),
                Value::Text("other".into()),
            ],
        ]
    );

    let distinct_q = exec_ok(
        &mut engine,
        &mut s,
        "SELECT DISTINCT tenant FROM items ORDER BY tenant ASC",
    );
    assert_eq!(
        distinct_q.rows,
        vec![
            vec![Value::Int32(10)],
            vec![Value::Int32(20)],
            vec![Value::Int32(30)],
        ]
    );

    let limit_off = exec_ok(
        &mut engine,
        &mut s,
        "SELECT id FROM items ORDER BY id DESC LIMIT 2 OFFSET 2",
    );
    assert_eq!(
        limit_off.rows,
        vec![vec![Value::Int64(4)], vec![Value::Int64(3)]]
    );

    let grp_having = exec_ok(
        &mut engine,
        &mut s,
        "SELECT tenant, COUNT(*) AS total_rows, COUNT(price) AS priced_rows, SUM(price), MIN(price), MAX(price), AVG(price) \
         FROM items GROUP BY tenant HAVING COUNT(*) >= 2 ORDER BY tenant ASC",
    );
    assert_eq!(
        grp_having.rows,
        vec![
            vec![
                Value::Int32(10),
                Value::Int64(3),
                Value::Int64(2),
                Value::Float64(40.0),
                Value::Float64(15.0),
                Value::Float64(25.0),
                Value::Float64(20.0),
            ],
            vec![
                Value::Int32(20),
                Value::Int64(2),
                Value::Int64(2),
                Value::Float64(150.0),
                Value::Float64(50.0),
                Value::Float64(100.0),
                Value::Float64(75.0),
            ],
        ]
    );

    let inner_j = exec_ok(
        &mut engine,
        &mut s,
        "SELECT i.id, v.vname FROM items i INNER JOIN vendors v ON i.tenant = v.tenant \
         WHERE i.active = TRUE ORDER BY i.id ASC",
    );
    assert_eq!(
        inner_j.rows,
        vec![
            vec![Value::Int64(1), Value::Text("Acme".into())],
            vec![Value::Int64(2), Value::Text("Acme".into())],
            vec![Value::Int64(4), Value::Text("Globex".into())],
        ]
    );

    let left_j = exec_ok(
        &mut engine,
        &mut s,
        "SELECT i.id, v.vname FROM items i LEFT JOIN vendors v ON i.tenant = v.vid \
         WHERE i.id IN (1, 6) ORDER BY i.id ASC",
    );
    assert_eq!(
        left_j.rows,
        vec![
            vec![Value::Int64(1), Value::Text("Acme".into())],
            vec![Value::Int64(6), Value::Null],
        ]
    );

    let cte_q = exec_ok(
        &mut engine,
        &mut s,
        "WITH active_items AS (SELECT tenant, price FROM items WHERE active = TRUE AND price IS NOT NULL) \
         SELECT v.vname, SUM(a.price) AS active_sum \
         FROM vendors v LEFT JOIN active_items a ON v.tenant = a.tenant \
         GROUP BY v.vname ORDER BY vname ASC",
    );
    assert_eq!(
        cte_q.rows,
        vec![
            vec![Value::Text("Acme".into()), Value::Float64(40.0)],
            vec![Value::Text("Globex".into()), Value::Float64(50.0)],
            vec![Value::Text("Initech".into()), Value::Null],
        ]
    );

    let upd = exec_ok(
        &mut engine,
        &mut s,
        "UPDATE items SET price = 30.0 WHERE id = 3 RETURNING id, price",
    );
    assert_eq!(upd.rows_affected, 1);
    assert_eq!(upd.rows, vec![vec![Value::Int64(3), Value::Float64(30.0)]]);

    let del = exec_ok(
        &mut engine,
        &mut s,
        "DELETE FROM items WHERE id = 5 RETURNING id, sku",
    );
    assert_eq!(del.rows_affected, 1);
    assert_eq!(
        del.rows,
        vec![vec![Value::Int64(5), Value::Text("SKU-C01".into())]]
    );

    let explain = exec_ok(
        &mut engine,
        &mut s,
        "EXPLAIN SELECT COUNT(*), SUM(price) FROM items",
    );
    assert!(!explain.rows.is_empty());
    assert!(
        explain.rows[0][0]
            .to_pg_text()
            .unwrap()
            .contains("PreAggregateShortcut")
    );

    let explain_analyze = exec_ok(
        &mut engine,
        &mut s,
        "EXPLAIN ANALYZE SELECT id FROM items WHERE id = 1",
    );
    assert!(explain_analyze.rows.len() >= 2);
    assert!(
        explain_analyze
            .rows
            .last()
            .unwrap()
            .first()
            .unwrap()
            .to_pg_text()
            .unwrap()
            .contains("Execution:")
    );

    let rollup_rows = exec_ok(&mut engine, &mut s, "SELECT * FROM rollup_items");
    assert_eq!(rollup_rows.rows.len(), 3);
    let rollup_direct = engine.query_rollup("rollup_items").unwrap();
    assert_eq!(rollup_direct.len(), 3);
    let t10 = rollup_direct
        .iter()
        .find(|(g, _)| g == &vec![Value::Int32(10)])
        .unwrap();
    assert_eq!(t10.1.row_count, 3);
    assert!((t10.1.sum_f64 - 70.0).abs() < 1e-9);

    let snap_res = exec_ok(&mut engine, &mut s, "CREATE SNAPSHOT snap_pg_compat");
    assert_eq!(snap_res.command_tag, "CREATE SNAPSHOT");
    assert!(dir.join("snapshots/snap_pg_compat.json").exists());

    let drop_idx = exec_ok(&mut engine, &mut s, "DROP INDEX idx_items_tenant_active");
    assert_eq!(drop_idx.command_tag, "DROP INDEX");
    let drop_tbl = exec_ok(&mut engine, &mut s, "DROP TABLE IF EXISTS vendors");
    assert_eq!(drop_tbl.command_tag, "DROP TABLE");
}

#[test]
fn pg_compat_linux_kernel_env() {
    let dir = fresh_test_dir("linux_kernel_env");
    let env = LinuxKernelEnv::new(2026).unwrap();
    let mut engine = ZenonEngine::open(env, &dir, test_wal_cfg()).unwrap();
    let mut s: Option<TxId> = None;

    exec_ok(
        &mut engine,
        &mut s,
        "CREATE TABLE ledger ( \
            id INT8 PRIMARY KEY, \
            acct INT8 NOT NULL, \
            tag TEXT NOT NULL, \
            amount INT8 NOT NULL, \
            meta JSONB \
        ) PARTITION BY HASH (acct) BUCKETS 4",
    );
    exec_ok(
        &mut engine,
        &mut s,
        "CREATE UNIQUE INDEX idx_ledger_tag ON ledger (tag)",
    );
    exec_ok(
        &mut engine,
        &mut s,
        "CREATE LOCAL INDEX idx_ledger_acct_amt ON ledger (acct, amount)",
    );

    for i in 1..=64i64 {
        let acct = (i % 4) + 1;
        let sql = format!(
            "INSERT INTO ledger VALUES ({i}, {acct}, 'tx-{i:04}', {}, '{{\"seq\":{i}}}')",
            i * 10
        );
        exec_ok(&mut engine, &mut s, &sql);
    }

    exec_ok(
        &mut engine,
        &mut s,
        "UPDATE ledger SET amount = amount + 5 WHERE id <= 10",
    );
    exec_ok(&mut engine, &mut s, "DELETE FROM ledger WHERE id > 60");

    let hot_summary = exec_ok(
        &mut engine,
        &mut s,
        "SELECT COUNT(*), SUM(amount), MIN(amount), MAX(amount) FROM ledger",
    );
    assert_eq!(engine.seal_table("ledger").unwrap(), 4);
    let cold_summary = exec_ok(
        &mut engine,
        &mut s,
        "SELECT COUNT(*), SUM(amount), MIN(amount), MAX(amount) FROM ledger",
    );
    assert_values_bit_identical(&hot_summary.rows, &cold_summary.rows, "linux hot vs cold");
    assert!(engine.stats().pre_agg_hits >= 4);

    exec_ok(&mut engine, &mut s, "CREATE SNAPSHOT linux_snap_1");
    let _ = engine.close().unwrap();

    let env2 = LinuxKernelEnv::new(2027).unwrap();
    let mut reopened = ZenonEngine::open(env2, &dir, test_wal_cfg()).unwrap();
    let mut s2: Option<TxId> = None;
    let recovered = exec_ok(
        &mut reopened,
        &mut s2,
        "SELECT COUNT(*), SUM(amount), MIN(amount), MAX(amount) FROM ledger",
    );
    assert_values_bit_identical(&hot_summary.rows, &recovered.rows, "linux restart recovery");

    let by_tag = exec_ok(
        &mut reopened,
        &mut s2,
        "SELECT id, amount FROM ledger WHERE tag = 'tx-0005'",
    );
    assert_eq!(by_tag.rows, vec![vec![Value::Int64(5), Value::Int64(55)]]);
    let _ = reopened.close().unwrap();
}

#[test]
fn pg_isolation_hermitage_sql() {
    let dir = fresh_test_dir("hermitage_sql");
    let mut engine = ZenonEngine::open(SimulatedEnv::new(777), &dir, test_wal_cfg()).unwrap();
    let mut admin: Option<TxId> = None;

    exec_ok(
        &mut engine,
        &mut admin,
        "CREATE TABLE kv (k INT8 PRIMARY KEY, v INT8 NOT NULL) PARTITION BY HASH (k) BUCKETS 4",
    );
    exec_ok(
        &mut engine,
        &mut admin,
        "INSERT INTO kv VALUES (1, 10), (2, 20)",
    );

    let (mut t1, mut t2) = (None, None);
    exec_ok(&mut engine, &mut t1, "BEGIN");
    exec_ok(&mut engine, &mut t2, "BEGIN");
    exec_ok(&mut engine, &mut t1, "UPDATE kv SET v = 11 WHERE k = 1");
    exec_ok(&mut engine, &mut t2, "UPDATE kv SET v = 12 WHERE k = 1");
    exec_ok(&mut engine, &mut t1, "UPDATE kv SET v = 21 WHERE k = 2");
    exec_ok(&mut engine, &mut t1, "COMMIT");
    let g0_w = engine.execute_sql_statement(&mut t2, "UPDATE kv SET v = 22 WHERE k = 2", &[]);
    assert!(matches!(g0_w, Err(ZenonError::TxConflict(_))));
    let g0_c = engine.execute_sql_statement(&mut t2, "COMMIT", &[]);
    assert!(matches!(g0_c, Err(ZenonError::TxConflict(_))));
    assert_eq!(
        exec_ok(&mut engine, &mut admin, "SELECT k, v FROM kv ORDER BY k").rows,
        vec![
            vec![Value::Int64(1), Value::Int64(11)],
            vec![Value::Int64(2), Value::Int64(21)],
        ]
    );

    let (mut w, mut r) = (None, None);
    exec_ok(&mut engine, &mut w, "BEGIN");
    exec_ok(&mut engine, &mut r, "BEGIN");
    exec_ok(&mut engine, &mut w, "UPDATE kv SET v = 999 WHERE k = 1");
    assert_eq!(
        exec_ok(&mut engine, &mut r, "SELECT v FROM kv WHERE k = 1").rows,
        vec![vec![Value::Int64(11)]]
    );
    exec_ok(&mut engine, &mut w, "ROLLBACK");
    assert_eq!(
        exec_ok(&mut engine, &mut r, "SELECT v FROM kv WHERE k = 1").rows,
        vec![vec![Value::Int64(11)]]
    );
    exec_ok(&mut engine, &mut r, "COMMIT");

    let (mut w, mut r) = (None, None);
    exec_ok(&mut engine, &mut w, "BEGIN");
    exec_ok(&mut engine, &mut r, "BEGIN");
    exec_ok(&mut engine, &mut w, "UPDATE kv SET v = 101 WHERE k = 1");
    assert_eq!(
        exec_ok(&mut engine, &mut r, "SELECT v FROM kv WHERE k = 1").rows,
        vec![vec![Value::Int64(11)]]
    );
    exec_ok(&mut engine, &mut w, "UPDATE kv SET v = 102 WHERE k = 1");
    exec_ok(&mut engine, &mut w, "COMMIT");
    assert_eq!(
        exec_ok(&mut engine, &mut r, "SELECT v FROM kv WHERE k = 1").rows,
        vec![vec![Value::Int64(11)]]
    );
    exec_ok(&mut engine, &mut r, "COMMIT");

    let (mut c1, mut c2) = (None, None);
    exec_ok(&mut engine, &mut c1, "BEGIN");
    exec_ok(&mut engine, &mut c2, "BEGIN");
    exec_ok(&mut engine, &mut c1, "UPDATE kv SET v = 201 WHERE k = 1");
    exec_ok(&mut engine, &mut c2, "UPDATE kv SET v = 202 WHERE k = 2");
    assert_eq!(
        exec_ok(&mut engine, &mut c1, "SELECT v FROM kv WHERE k = 2").rows,
        vec![vec![Value::Int64(21)]]
    );
    assert_eq!(
        exec_ok(&mut engine, &mut c2, "SELECT v FROM kv WHERE k = 1").rows,
        vec![vec![Value::Int64(102)]]
    );
    exec_ok(&mut engine, &mut c1, "COMMIT");
    exec_ok(&mut engine, &mut c2, "COMMIT");

    let (mut p1, mut p2) = (None, None);
    exec_ok(&mut engine, &mut p1, "BEGIN");
    exec_ok(&mut engine, &mut p2, "BEGIN");
    let v1 = exec_ok(&mut engine, &mut p1, "SELECT v FROM kv WHERE k = 1").rows[0][0]
        .as_i64()
        .unwrap();
    let v2 = exec_ok(&mut engine, &mut p2, "SELECT v FROM kv WHERE k = 1").rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(v1, v2);
    exec_ok(
        &mut engine,
        &mut p1,
        &format!("UPDATE kv SET v = {} WHERE k = 1", v1 + 10),
    );
    exec_ok(
        &mut engine,
        &mut p2,
        &format!("UPDATE kv SET v = {} WHERE k = 1", v2 + 20),
    );
    exec_ok(&mut engine, &mut p1, "COMMIT");
    let p4_err = engine.execute_sql_statement(&mut p2, "COMMIT", &[]);
    assert!(matches!(p4_err, Err(ZenonError::TxConflict(_))));
    assert_eq!(
        exec_ok(&mut engine, &mut admin, "SELECT v FROM kv WHERE k = 1").rows,
        vec![vec![Value::Int64(v1 + 10)]]
    );

    let (mut rr, mut rw) = (None, None);
    exec_ok(&mut engine, &mut rr, "BEGIN");
    let first_read = exec_ok(&mut engine, &mut rr, "SELECT v FROM kv WHERE k = 1").rows;
    exec_ok(&mut engine, &mut rw, "BEGIN");
    exec_ok(&mut engine, &mut rw, "UPDATE kv SET v = 555 WHERE k = 1");
    exec_ok(&mut engine, &mut rw, "COMMIT");
    let second_read = exec_ok(&mut engine, &mut rr, "SELECT v FROM kv WHERE k = 1").rows;
    assert_eq!(first_read, second_read);
    exec_ok(&mut engine, &mut rr, "COMMIT");

    exec_ok(&mut engine, &mut admin, "UPDATE kv SET v = 60 WHERE k = 1");
    exec_ok(&mut engine, &mut admin, "UPDATE kv SET v = 40 WHERE k = 2");
    let (mut sr, mut sw) = (None, None);
    exec_ok(&mut engine, &mut sr, "BEGIN");
    let rx = exec_ok(&mut engine, &mut sr, "SELECT v FROM kv WHERE k = 1").rows[0][0]
        .as_i64()
        .unwrap();
    exec_ok(&mut engine, &mut sw, "BEGIN");
    exec_ok(&mut engine, &mut sw, "UPDATE kv SET v = 50 WHERE k = 1");
    exec_ok(&mut engine, &mut sw, "UPDATE kv SET v = 50 WHERE k = 2");
    exec_ok(&mut engine, &mut sw, "COMMIT");
    let ry = exec_ok(&mut engine, &mut sr, "SELECT v FROM kv WHERE k = 2").rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!((rx, ry), (60, 40));
    assert_eq!(rx + ry, 100);
    exec_ok(&mut engine, &mut sr, "COMMIT");

    exec_ok(&mut engine, &mut admin, "UPDATE kv SET v = 1 WHERE k = 1");
    exec_ok(&mut engine, &mut admin, "UPDATE kv SET v = 1 WHERE k = 2");
    let (mut ws1, mut ws2) = (None, None);
    exec_ok(&mut engine, &mut ws1, "BEGIN");
    exec_ok(&mut engine, &mut ws2, "BEGIN");
    let sum1 = exec_ok(&mut engine, &mut ws1, "SELECT SUM(v) FROM kv").rows[0][0]
        .as_i64()
        .unwrap();
    let sum2 = exec_ok(&mut engine, &mut ws2, "SELECT SUM(v) FROM kv").rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(sum1, 2);
    assert_eq!(sum2, 2);
    exec_ok(&mut engine, &mut ws1, "UPDATE kv SET v = 0 WHERE k = 1");
    exec_ok(&mut engine, &mut ws2, "UPDATE kv SET v = 0 WHERE k = 2");
    exec_ok(&mut engine, &mut ws1, "COMMIT");
    exec_ok(&mut engine, &mut ws2, "COMMIT");
    assert_eq!(
        exec_ok(&mut engine, &mut admin, "SELECT SUM(v) FROM kv").rows,
        vec![vec![Value::Int64(0)]]
    );
}

#[test]
fn hot_vs_cold_pax_differential_oracle() {
    let dir_hot = fresh_test_dir("diff_oracle_hot");
    let dir_cold = fresh_test_dir("diff_oracle_cold");
    let mut hot = ZenonEngine::open(SimulatedEnv::new(9001), &dir_hot, test_wal_cfg()).unwrap();
    let mut cold = ZenonEngine::open(SimulatedEnv::new(9002), &dir_cold, test_wal_cfg()).unwrap();
    let (mut sh, mut sc) = (None, None);

    let ddl_dims = "CREATE TABLE regions ( \
        rid INT8 PRIMARY KEY, \
        rname TEXT NOT NULL \
    ) PARTITION BY HASH (rid) BUCKETS 4";
    let ddl_facts = "CREATE TABLE events ( \
        id INT8 PRIMARY KEY, \
        region INT8 NOT NULL, \
        cat INT4 NOT NULL, \
        amount INT8, \
        score FLOAT8, \
        flag BOOL NOT NULL, \
        tag TEXT NOT NULL \
    ) PARTITION BY HASH (region) BUCKETS 2";

    exec_ok(&mut hot, &mut sh, ddl_dims);
    exec_ok(&mut cold, &mut sc, ddl_dims);
    exec_ok(&mut hot, &mut sh, ddl_facts);
    exec_ok(&mut cold, &mut sc, ddl_facts);

    let dim_ins = "INSERT INTO regions VALUES \
        (0, 'us-east'), (1, 'us-west'), (2, 'eu-central'), (3, 'ap-south'), \
        (4, 'ap-east'), (5, 'sa-east'), (6, 'me-central'), (7, 'af-south')";
    exec_ok(&mut hot, &mut sh, dim_ins);
    exec_ok(&mut cold, &mut sc, dim_ins);

    let mut rng = Prng::new(0xD1FF_0ACE_2026);
    const TOTAL_ROWS: usize = 3_200;
    const CHUNK: usize = 100;

    for start in (1..=TOTAL_ROWS).step_by(CHUNK) {
        let end = (start + CHUNK - 1).min(TOTAL_ROWS);
        let mut sql = String::from("INSERT INTO events VALUES ");
        for id in start..=end {
            if id > start {
                sql.push_str(", ");
            }
            let region = (rng.next_u64() % 8) as i64;
            let cat = (rng.next_u64() % 12) as i32;
            let amount_str = if rng.range(16) == 0 {
                "NULL".to_string()
            } else {
                let v = ((rng.next_u64() % 20_000) as i64) - 5_000;
                v.to_string()
            };
            let score_str = if rng.range(20) == 0 {
                "NULL".to_string()
            } else {
                let s = ((rng.next_u64() % 1000) as f64) * 0.25;
                format!("{s:.2}")
            };
            let flag = if (rng.next_u64() & 1) == 0 {
                "TRUE"
            } else {
                "FALSE"
            };
            let tag = format!("k_{:02}_{:04}", cat, id % 97);
            sql.push_str(&format!(
                "({id}, {region}, {cat}, {amount_str}, {score_str}, {flag}, '{tag}')"
            ));
        }
        exec_ok(&mut hot, &mut sh, &sql);
        exec_ok(&mut cold, &mut sc, &sql);
    }

    assert!(cold.seal_table("events").unwrap() >= 1);
    assert!(cold.seal_table("regions").unwrap() >= 1);

    let queries = generate_differential_queries(&mut rng, 120);

    for (qi, sql) in queries.iter().enumerate() {
        let rh = exec_ok(&mut hot, &mut sh, sql);
        let rc = exec_ok(&mut cold, &mut sc, sql);
        assert_values_bit_identical(&rh.rows, &rc.rows, &format!("phase1-sealed q[{qi}]: {sql}"));
    }
    assert!(cold.stats().pre_agg_hits > 0);
    assert!(cold.stats().pages_pruned > 0);

    let mut touched_deleted = vec![false; TOTAL_ROWS + 1];
    for _ in 0..400 {
        let id = 1 + rng.range(TOTAL_ROWS);
        let new_amt = ((rng.next_u64() % 30_000) as i64) - 10_000;
        let new_flag = if (rng.next_u64() & 1) == 0 {
            "TRUE"
        } else {
            "FALSE"
        };
        let sql =
            format!("UPDATE events SET amount = {new_amt}, flag = {new_flag} WHERE id = {id}");
        exec_ok(&mut hot, &mut sh, &sql);
        exec_ok(&mut cold, &mut sc, &sql);
    }
    for _ in 0..850 {
        let id = 1 + rng.range(TOTAL_ROWS);
        if touched_deleted[id] {
            continue;
        }
        touched_deleted[id] = true;
        let sql = format!("DELETE FROM events WHERE id = {id}");
        exec_ok(&mut hot, &mut sh, &sql);
        exec_ok(&mut cold, &mut sc, &sql);
    }
    for extra in (TOTAL_ROWS + 1)..=(TOTAL_ROWS + 60) {
        let region = (rng.next_u64() % 8) as i64;
        let cat = (rng.next_u64() % 12) as i32;
        let amt = (extra as i64) * 3;
        let sql = format!(
            "INSERT INTO events VALUES ({extra}, {region}, {cat}, {amt}, 42.5, TRUE, 'hot_{extra}')"
        );
        exec_ok(&mut hot, &mut sh, &sql);
        exec_ok(&mut cold, &mut sc, &sql);
    }

    for (qi, sql) in queries.iter().enumerate() {
        let rh = exec_ok(&mut hot, &mut sh, sql);
        let rc = exec_ok(&mut cold, &mut sc, sql);
        assert_values_bit_identical(
            &rh.rows,
            &rc.rows,
            &format!("phase2-overlay q[{qi}]: {sql}"),
        );
    }

    let maint = cold.run_shadow_maintenance().unwrap();
    assert!(
        maint.repacked_tablets >= 1,
        "expected >=1 cold tablet repacked at >20% dead ratio, got {maint:?}"
    );
    assert!(cold.seal_table("events").unwrap() >= 1);

    for (qi, sql) in queries.iter().enumerate() {
        let rh = exec_ok(&mut hot, &mut sh, sql);
        let rc = exec_ok(&mut cold, &mut sc, sql);
        assert_values_bit_identical(
            &rh.rows,
            &rc.rows,
            &format!("phase3-repacked q[{qi}]: {sql}"),
        );
    }
}

fn generate_differential_queries(rng: &mut Prng, count: usize) -> Vec<String> {
    let mut queries = vec![
        "SELECT COUNT(*), COUNT(amount), SUM(amount), MIN(amount), MAX(amount) FROM events".into(),
        "SELECT COUNT(*), MIN(score), MAX(score) FROM events".into(),
        "SELECT COUNT(*) FROM events WHERE amount IS NULL".into(),
        "SELECT COUNT(*) FROM events WHERE amount > 14500".into(),
        "SELECT COUNT(*) FROM events WHERE amount > 50000".into(),
        "SELECT id, amount FROM events WHERE id > 3150 ORDER BY id ASC".into(),
        "SELECT id, amount FROM events WHERE id < 40 ORDER BY id ASC".into(),
        "SELECT id, amount FROM events WHERE amount < -4800 ORDER BY id ASC".into(),
        "SELECT region, COUNT(*), SUM(amount), MIN(amount), MAX(amount) FROM events GROUP BY region ORDER BY region ASC".into(),
        "SELECT cat, COUNT(*) AS c, SUM(amount) AS s FROM events WHERE flag = TRUE GROUP BY cat HAVING COUNT(*) > 50 ORDER BY cat DESC".into(),
        "SELECT e.id, r.rname, e.amount FROM events e INNER JOIN regions r ON e.region = r.rid WHERE e.id BETWEEN 100 AND 160 ORDER BY e.id ASC".into(),
        "SELECT e.id, r.rname FROM events e LEFT JOIN regions r ON e.region = r.rid WHERE e.cat IN (1, 5, 9) ORDER BY e.id DESC LIMIT 25 OFFSET 5".into(),
        "WITH big AS (SELECT region, COUNT(*) AS cnt FROM events WHERE amount >= 5000 GROUP BY region) \
         SELECT r.rname, b.cnt FROM regions r LEFT JOIN big b ON r.rid = b.region ORDER BY r.rid ASC".into(),
    ];

    while queries.len() < count {
        let kind = rng.range(10);
        let q = match kind {
            0 => {
                let lo = ((rng.next_u64() % 18_000) as i64) - 5_000;
                let hi = lo + 250 + (rng.next_u64() % 3_000) as i64;
                let lim = 10 + rng.range(30);
                format!(
                    "SELECT id, region, amount FROM events WHERE amount BETWEEN {lo} AND {hi} ORDER BY id ASC LIMIT {lim}"
                )
            }
            1 => {
                let thresh = ((rng.next_u64() % 20_000) as i64) - 5_000;
                let reg = (rng.next_u64() % 8) as i64;
                format!(
                    "SELECT COUNT(*), SUM(amount), MIN(amount), MAX(amount) FROM events WHERE region = {reg} AND amount > {thresh}"
                )
            }
            2 => {
                let c1 = (rng.next_u64() % 12) as i32;
                let c2 = (rng.next_u64() % 12) as i32;
                let off = rng.range(15);
                format!(
                    "SELECT id, cat, tag FROM events WHERE cat IN ({c1}, {c2}) ORDER BY id DESC LIMIT 20 OFFSET {off}"
                )
            }
            3 => {
                let id = 1 + rng.range(3_260);
                format!("SELECT id, region, amount, flag, tag FROM events WHERE id = {id}")
            }
            4 => {
                let min_cnt = 10 + (rng.next_u64() % 120) as i64;
                format!(
                    "SELECT region, cat, COUNT(*), SUM(amount) FROM events GROUP BY region, cat HAVING COUNT(*) >= {min_cnt} ORDER BY region ASC, cat ASC"
                )
            }
            5 => {
                let lo_id = 1 + rng.range(3_000);
                let hi_id = lo_id + 40 + rng.range(120);
                format!(
                    "SELECT e.id, r.rname, e.amount FROM events e INNER JOIN regions r ON e.region = r.rid WHERE e.id BETWEEN {lo_id} AND {hi_id} AND e.flag = TRUE ORDER BY e.id ASC"
                )
            }
            6 => {
                let prefix = format!("k_{:02}_%", rng.range(12));
                format!("SELECT COUNT(*), MIN(id), MAX(id) FROM events WHERE tag LIKE '{prefix}'")
            }
            7 => {
                let cut = ((rng.next_u64() % 15_000) as i64) - 3_000;
                let lim = 10 + rng.range(20);
                format!(
                    "SELECT id, CASE WHEN amount IS NULL THEN 0 WHEN amount > {cut} THEN 1 ELSE -1 END AS bucket \
                     FROM events ORDER BY id ASC LIMIT {lim}"
                )
            }
            8 => {
                let reg = (rng.next_u64() % 8) as i64;
                format!("SELECT DISTINCT cat FROM events WHERE region = {reg} ORDER BY cat ASC")
            }
            _ => {
                let lim = 15 + rng.range(25);
                let flag = if (rng.next_u64() & 1) == 0 {
                    "TRUE"
                } else {
                    "FALSE"
                };
                format!(
                    "SELECT id, amount, score FROM events WHERE flag = {flag} AND amount IS NOT NULL ORDER BY amount DESC, id ASC LIMIT {lim}"
                )
            }
        };
        queries.push(q);
    }
    queries
}

#[test]
fn formal_invariants_property_checks() {
    let hlc = HlcClock::new(10_000);
    let mut prev = hlc.next_ts(10_000);
    for wall in [9_000u64, 10_000, 10_000, 12_000, 11_000, 12_000] {
        let next = hlc.next_ts(wall);
        assert!(next > prev);
        prev = next;
    }
    let remote = pack_hlc(50_000, u16::MAX);
    let after_remote = hlc.observe_remote(remote, 12_000);
    assert!(after_remote > remote);
    assert_eq!(hlc_physical_ms(after_remote), 50_001);
    assert_eq!(hlc_logical(after_remote), 0);
    let max_ticks = 1u128 << 48;
    let us_wrap_secs = max_ticks / 1_000_000;
    assert_eq!(us_wrap_secs, 281_474_976);
    assert_eq!(us_wrap_secs / (365 * 86_400), 8);
    let ms_wrap_years_365 = max_ticks / (365 * 86_400 * 1_000);
    assert_eq!(ms_wrap_years_365, 8_925);

    let schema = TableSchema::new(
        TableId(1),
        TenantId(1),
        DbId(1),
        "part_test".into(),
        vec![
            ColDef {
                name: "k".into(),
                col_type: ColType::Int64,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "v".into(),
                col_type: ColType::Text,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
        ],
        vec![0],
        vec![0],
        2,
        false,
    );
    let mut store = TableStore::new(schema.clone(), 2);
    assert_partition_invariant(&store);
    let big_str = "x".repeat(512);
    let mut payload = Vec::with_capacity(600);
    for i in 1..=250u64 {
        let key = i.to_be_bytes().to_vec();
        payload.clear();
        encode_tuple_into(
            &schema,
            &[Value::Int64(i as i64), Value::Text(big_str.clone())],
            &mut payload,
        )
        .unwrap();
        let tid = store
            .put(&key, key.clone(), payload.clone(), TxId(i))
            .unwrap();
        let _ = store.check_and_split(tid).unwrap();
        assert_partition_invariant(&store);
    }
    assert!(store.tablet_count() > 2);
    for i in 1..=245u64 {
        let key = i.to_be_bytes();
        let _ = store.delete(&key, &key, TxId(1000 + i)).unwrap();
    }
    for b in 0..store.buckets.len() {
        let tids: Vec<TabletId> = store.buckets[b]
            .ranges
            .iter()
            .map(|r| r.tablet_id)
            .collect();
        for tid in tids {
            let _ = store.seal_tablet(tid, TxId(u64::MAX)).unwrap();
        }
        while store
            .coalesce_adjacent(BucketId(b as u16), TxId(u64::MAX))
            .unwrap()
            .is_some()
        {
            assert_partition_invariant(&store);
        }
    }
    assert_partition_invariant(&store);

    let mut rng = Prng::new(0xB100_0006);
    let mut page_aggs = Vec::new();
    let mut full_agg = PreAggregates::default();
    let mut all_vals = Vec::new();
    for _ in 0..6 {
        let mut zm = ZoneMap::default();
        let mut bf = BloomFilter64::default();
        let mut pa = PreAggregates::default();
        let mut page_vals = Vec::new();
        for _ in 0..256 {
            let v = ((rng.next_u64() % 100_000) as i64) - 50_000;
            zm.record_i64(v);
            bf.insert_u64(v as u64);
            pa.add_i64(v);
            full_agg.add_i64(v);
            page_vals.push(v);
            all_vals.push(v);
        }
        for &v in &page_vals {
            assert!(zm.may_match_eq_i64(v));
            assert!(zm.may_match_ge_i64(v));
            assert!(zm.may_match_le_i64(v));
            assert!(bf.may_contain_u64(v as u64));
        }
        page_aggs.push(pa);
    }
    let mut merged = PreAggregates::default();
    for pa in &page_aggs {
        merged.merge(pa);
    }
    assert_eq!(merged, full_agg);
    assert_eq!(merged.row_count as usize, all_vals.len());
    assert_eq!(
        merged.sum_i128,
        all_vals.iter().map(|&v| v as i128).sum::<i128>()
    );
    assert_eq!(merged.min_i64, *all_vals.iter().min().unwrap());
    assert_eq!(merged.max_i64, *all_vals.iter().max().unwrap());

    let wal_dir = PathBuf::from("/sim/prop_2pc_agree");
    let env = SimulatedEnv::new(404);
    let mut mgr = TxManager::open(env, &wal_dir, test_wal_cfg()).unwrap();
    let s1 = TableSchema::new(
        TableId(1),
        TenantId(1),
        DbId(1),
        "a".into(),
        vec![
            ColDef {
                name: "k".into(),
                col_type: ColType::Int64,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "v".into(),
                col_type: ColType::Int64,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
        ],
        vec![0],
        vec![0],
        2,
        false,
    );
    let mut s2 = s1.clone();
    s2.id = TableId(2);
    s2.name = "b".into();
    mgr.create_table(s1.clone()).unwrap();
    mgr.create_table(s2.clone()).unwrap();

    let tx_stage = mgr.begin_tx();
    mgr.tx_put(
        tx_stage,
        TableId(1),
        vec![Value::Int64(1), Value::Int64(77)],
    )
    .unwrap();
    mgr.tx_put(
        tx_stage,
        TableId(2),
        vec![Value::Int64(1), Value::Int64(88)],
    )
    .unwrap();
    let _stage_ts = mgr.stage_tx(tx_stage).unwrap();

    let live_r = mgr.begin_tx();
    let live_a = mgr.tx_get(live_r, TableId(1), &[Value::Int64(1)]).unwrap();
    let live_b = mgr.tx_get(live_r, TableId(2), &[Value::Int64(1)]).unwrap();
    assert_eq!(live_a, Some(vec![Value::Int64(1), Value::Int64(77)]));
    assert_eq!(live_b, Some(vec![Value::Int64(1), Value::Int64(88)]));

    let active_path = mgr.wal().active_segment_path().to_path_buf();
    let durable_len = mgr.wal().env().durable_file_len(&active_path).unwrap_or(0);
    let mut sim_env = mgr.into_env();
    sim_env.crash_with_torn_sector(&active_path, durable_len);

    let mut rec_mgr = TxManager::recover(sim_env, &wal_dir, test_wal_cfg(), vec![s1, s2]).unwrap();
    let rec_r = rec_mgr.begin_tx();
    assert_eq!(
        rec_mgr
            .tx_get(rec_r, TableId(1), &[Value::Int64(1)])
            .unwrap(),
        live_a
    );
    assert_eq!(
        rec_mgr
            .tx_get(rec_r, TableId(2), &[Value::Int64(1)])
            .unwrap(),
        live_b
    );

    let _: fn(&ColdPaxTablet) -> usize = |t| t.total_rows;
    let wdir = Path::new("/sim/prop_wal_prefix");
    let mut wal = CoreWal::open(SimulatedEnv::new(505), wdir, test_wal_cfg()).unwrap();
    let synced_rec = WalRecord {
        kind: WalRecordKind::Put,
        tablet_id: TabletId(1),
        raft_term: RaftTerm(1),
        tablet_lsn: Lsn(1),
        tx_id: TxId(1),
        payload: b"committed".to_vec(),
    };
    wal.append_record(&synced_rec);
    wal.flush_group_commit(true).unwrap();

    let unsynced_rec = WalRecord {
        kind: WalRecordKind::Put,
        tablet_id: TabletId(1),
        raft_term: RaftTerm(1),
        tablet_lsn: Lsn(2),
        tx_id: TxId(2),
        payload: b"uncommitted-torn".to_vec(),
    };
    wal.append_record(&unsynced_rec);
    wal.flush_group_commit(false).unwrap();

    let ap = wal.active_segment_path().to_path_buf();
    let dlen = wal.env().durable_file_len(&ap).unwrap();
    let mut wenv = wal.into_env();
    wenv.crash_with_torn_sector(&ap, dlen);
    let (_, recovered) = CoreWal::recover(wenv, wdir, test_wal_cfg()).unwrap();
    assert_eq!(recovered, vec![synced_rec]);
}
