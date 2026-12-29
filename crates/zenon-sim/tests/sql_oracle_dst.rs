use std::path::PathBuf;

use zenon_core::{
    BucketId, ColDef, ColType, DbId, SECTOR_SIZE, StorageEnv, TableId, TableSchema, TabletId,
    TenantId, TxId, Value, ZenonError, encode_tuple_into,
};
use zenon_engine::ZenonEngine;
use zenon_sim::SimulatedEnv;
use zenon_storage::{BloomFilter64, PreAggregates, TableStore, ZoneMap};
use zenon_wal::{LinuxKernelEnv, WalConfig};
use zenon_worker::{ExecResult, TxManager};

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

fn wal_cfg() -> WalConfig {
    WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 32,
        batch_buf_size: SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    }
}

fn test_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test_sql_oracle")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn exec_ok<E: StorageEnv + Send>(
    engine: &mut ZenonEngine<E>,
    sess: &mut Option<TxId>,
    sql: &str,
) -> ExecResult {
    engine
        .execute_sql_statement(sess, sql, &[])
        .unwrap_or_else(|e| panic!("SQL failed:\n  {sql}\nerror: {e}"))
}

fn assert_bit_eq(a: &[Vec<Value>], b: &[Vec<Value>], ctx: &str) {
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
                "cell mismatch row {ri} col {ci} for {ctx}: {va:?} vs {vb:?}"
            );
        }
    }
}

fn assert_partition_invariant(store: &TableStore) {
    for (b_idx, bucket) in store.buckets.iter().enumerate() {
        assert!(!bucket.ranges.is_empty(), "bucket {b_idx} empty");
        assert!(bucket.ranges[0].min_key.is_empty());
        assert!(bucket.ranges.last().unwrap().max_key.is_empty());
        for i in 0..bucket.ranges.len() {
            let r = &bucket.ranges[i];
            let tablet = store.tablet(r.tablet_id).expect("missing tablet");
            assert_eq!(tablet.min_key, r.min_key);
            assert_eq!(tablet.max_key, r.max_key);
            if !r.max_key.is_empty() {
                assert!(r.min_key < r.max_key);
            }
            if i + 1 < bucket.ranges.len() {
                assert_eq!(r.max_key, bucket.ranges[i + 1].min_key);
            }
            for (k, _, _) in tablet.hot.scan_raw() {
                assert!(tablet.contains_key(k));
            }
            if let Some(cold) = tablet.cold.as_ref() {
                for page in &cold.pages {
                    for k in page.iter_pk_keys() {
                        assert!(tablet.contains_key(k));
                    }
                }
            }
        }
    }
}

#[test]
fn sql_semantics_sim() {
    let dir = test_dir("semantics_sim");
    let mut engine = ZenonEngine::open(SimulatedEnv::new(42), &dir, wal_cfg()).unwrap();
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
    exec_ok(&mut engine, &mut s, "SET application_name = 'sql_oracle'");
    assert_eq!(
        exec_ok(&mut engine, &mut s, "SHOW application_name").rows,
        vec![vec![Value::Text("sql_oracle".into())]]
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
            Value::Bool(false)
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
            Value::Null
        ]]
    );
    assert_eq!(
        exec_ok(&mut engine, &mut s, "SELECT NOT TRUE, NOT FALSE, NOT NULL, NULL = NULL, NULL <> 1, NULL IS NULL, 1 IS NOT NULL").rows,
        vec![vec![Value::Bool(false), Value::Bool(true), Value::Null, Value::Null, Value::Null, Value::Bool(true), Value::Bool(true)]]
    );
    assert_eq!(
        exec_ok(&mut engine, &mut s, "SELECT 1 IN (1, NULL), 2 IN (1, NULL), 2 NOT IN (1, NULL), 1 NOT IN (1, NULL), NULL IN (1, 2)").rows,
        vec![vec![Value::Bool(true), Value::Null, Value::Null, Value::Bool(false), Value::Null]]
    );
    assert_eq!(
        exec_ok(&mut engine, &mut s, "SELECT 5 BETWEEN 1 AND 10, 0 BETWEEN 1 AND 10, 5 NOT BETWEEN 1 AND 4, NULL BETWEEN 1 AND 10").rows,
        vec![vec![Value::Bool(true), Value::Bool(false), Value::Bool(true), Value::Null]]
    );
    assert_eq!(
        exec_ok(&mut engine, &mut s, "SELECT CAST('42' AS INT4), CAST(42 AS INT8), CAST(3 AS FLOAT8) + 0.5, 'true'::BOOL, 123::TEXT, CAST('{\"k\":1}' AS JSONB)").rows,
        vec![vec![Value::Int32(42), Value::Int64(42), Value::Float64(3.5), Value::Bool(true), Value::Text("123".into()), Value::Jsonb(b"{\"k\":1}".to_vec())]]
    );
    assert_eq!(
        exec_ok(&mut engine, &mut s, "SELECT COALESCE(NULL, NULL, 'fallback'), ABS(-99), LOWER('ZeNoN'), UPPER('edge'), LENGTH('hello'), 'zenon' || '_' || 'edge'").rows,
        vec![vec![Value::Text("fallback".into()), Value::Int64(99), Value::Text("zenon".into()), Value::Text("EDGE".into()), Value::Int64(5), Value::Text("zenon_edge".into())]]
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
            Value::Float64(2.5)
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
        "CREATE TABLE items (id INT8 PRIMARY KEY, tenant INT4 NOT NULL, sku TEXT NOT NULL, price FLOAT8, active BOOL NOT NULL, meta JSONB) PARTITION BY HASH (tenant) BUCKETS 4",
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
        "CREATE TABLE vendors (vid INT8 PRIMARY KEY, tenant INT4 NOT NULL, vname TEXT NOT NULL) PARTITION BY HASH (tenant) BUCKETS 4",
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
    assert_eq!((ins.rows_affected, ins.rows.len()), (6, 6));
    exec_ok(
        &mut engine,
        &mut s,
        "INSERT INTO vendors VALUES (10, 10, 'Acme'), (20, 20, 'Globex'), (40, 40, 'Initech')",
    );

    assert_eq!(
        exec_ok(&mut engine, &mut s, "INSERT INTO items VALUES (1, 10, 'SKU-NEW', 999.0, TRUE, NULL) ON CONFLICT (id) DO NOTHING").rows_affected,
        0
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "INSERT INTO items VALUES (1, 10, 'SKU-A01', 15.0, TRUE, '{\"tier\":\"gold\"}') ON CONFLICT (id) DO UPDATE SET price = EXCLUDED.price RETURNING id, price"
        ).rows,
        vec![vec![Value::Int64(1), Value::Float64(15.0)]]
    );
    assert!(matches!(
        engine.execute_sql_statement(
            &mut s,
            "INSERT INTO items VALUES (99, 10, 'SKU-A02', 1.0, TRUE, NULL)",
            &[]
        ),
        Err(ZenonError::DuplicateKey(_))
    ));
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "INSERT INTO items VALUES (99, 10, 'SKU-A02', 1.0, TRUE, NULL) ON CONFLICT DO NOTHING"
        )
        .rows_affected,
        0
    );

    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT id, price FROM items WHERE sku = 'SKU-B02'"
        )
        .rows,
        vec![vec![Value::Int64(4), Value::Float64(50.0)]]
    );
    assert_eq!(
        engine
            .execute_sql_statement(
                &mut s,
                "SELECT sku FROM items WHERE id = $1",
                &[Value::Int64(6)]
            )
            .unwrap()
            .rows,
        vec![vec![Value::Text("SKU-C02".into())]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT id FROM items WHERE sku LIKE 'SKU-A__' ORDER BY id ASC"
        )
        .rows,
        vec![vec![Value::Int64(1)], vec![Value::Int64(2)]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT COUNT(*) FROM items WHERE sku NOT LIKE 'SKU-A%'"
        )
        .rows,
        vec![vec![Value::Int64(4)]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT id FROM items WHERE tenant IN (10, 30) AND price IS NOT NULL ORDER BY id DESC"
        )
        .rows,
        vec![
            vec![Value::Int64(6)],
            vec![Value::Int64(2)],
            vec![Value::Int64(1)]
        ]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT id FROM items WHERE price IS NULL"
        )
        .rows,
        vec![vec![Value::Int64(3)]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT id FROM items WHERE price BETWEEN 20.0 AND 80.0 ORDER BY id ASC"
        )
        .rows,
        vec![
            vec![Value::Int64(2)],
            vec![Value::Int64(4)],
            vec![Value::Int64(6)]
        ]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT id FROM items WHERE price NOT BETWEEN 20.0 AND 80.0 ORDER BY id ASC"
        )
        .rows,
        vec![vec![Value::Int64(1)], vec![Value::Int64(5)]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT id FROM items WHERE tenant NOT IN (10, 20) ORDER BY id ASC"
        )
        .rows,
        vec![vec![Value::Int64(6)]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT COUNT(*) FROM items WHERE tenant <> 10 AND sku != 'SKU-C02'"
        )
        .rows,
        vec![vec![Value::Int64(2)]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT id FROM items WHERE tenant = 10 ORDER BY price ASC NULLS FIRST"
        )
        .rows,
        vec![
            vec![Value::Int64(3)],
            vec![Value::Int64(1)],
            vec![Value::Int64(2)]
        ]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT id FROM items WHERE tenant = 10 ORDER BY price DESC NULLS LAST"
        )
        .rows,
        vec![
            vec![Value::Int64(2)],
            vec![Value::Int64(1)],
            vec![Value::Int64(3)]
        ]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT COUNT(DISTINCT tenant) FROM items"
        )
        .rows,
        vec![vec![Value::Int64(3)]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT id, meta FROM items WHERE id = 1"
        )
        .rows,
        vec![vec![
            Value::Int64(1),
            Value::Jsonb(b"{\"tier\":\"gold\"}".to_vec())
        ]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT id FROM items WHERE price IS NOT NULL ORDER BY active DESC, price ASC"
        )
        .rows,
        vec![
            vec![Value::Int64(1)],
            vec![Value::Int64(2)],
            vec![Value::Int64(4)],
            vec![Value::Int64(6)],
            vec![Value::Int64(5)]
        ]
    );
    assert_eq!(
        exec_ok(&mut engine, &mut s, "DELETE FROM items WHERE id = 999999").rows_affected,
        0
    );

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

    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT id, CASE WHEN price IS NULL THEN 'missing' WHEN price >= 75.0 THEN 'high' ELSE 'low' END AS bucket, \
             CASE tenant WHEN 10 THEN 't10' WHEN 20 THEN 't20' ELSE 'other' END AS tlabel \
             FROM items WHERE id IN (1, 3, 5, 6) ORDER BY id ASC"
        ).rows,
        vec![
            vec![Value::Int64(1), Value::Text("low".into()), Value::Text("t10".into())],
            vec![Value::Int64(3), Value::Text("missing".into()), Value::Text("t10".into())],
            vec![Value::Int64(5), Value::Text("high".into()), Value::Text("t20".into())],
            vec![Value::Int64(6), Value::Text("high".into()), Value::Text("other".into())],
        ]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT DISTINCT tenant FROM items ORDER BY tenant ASC"
        )
        .rows,
        vec![
            vec![Value::Int32(10)],
            vec![Value::Int32(20)],
            vec![Value::Int32(30)]
        ]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT id FROM items ORDER BY id DESC LIMIT 2 OFFSET 2"
        )
        .rows,
        vec![vec![Value::Int64(4)], vec![Value::Int64(3)]]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT tenant, COUNT(*), COUNT(price), SUM(price), MIN(price), MAX(price), AVG(price) \
             FROM items GROUP BY tenant HAVING COUNT(*) >= 2 ORDER BY tenant ASC"
        )
        .rows,
        vec![
            vec![
                Value::Int32(10),
                Value::Int64(3),
                Value::Int64(2),
                Value::Float64(40.0),
                Value::Float64(15.0),
                Value::Float64(25.0),
                Value::Float64(20.0)
            ],
            vec![
                Value::Int32(20),
                Value::Int64(2),
                Value::Int64(2),
                Value::Float64(150.0),
                Value::Float64(50.0),
                Value::Float64(100.0),
                Value::Float64(75.0)
            ],
        ]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT i.id, v.vname FROM items i INNER JOIN vendors v ON i.tenant = v.tenant WHERE i.active = TRUE ORDER BY i.id ASC"
        ).rows,
        vec![
            vec![Value::Int64(1), Value::Text("Acme".into())],
            vec![Value::Int64(2), Value::Text("Acme".into())],
            vec![Value::Int64(4), Value::Text("Globex".into())],
        ]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "SELECT i.id, v.vname FROM items i LEFT JOIN vendors v ON i.tenant = v.vid WHERE i.id IN (1, 6) ORDER BY i.id ASC"
        ).rows,
        vec![
            vec![Value::Int64(1), Value::Text("Acme".into())],
            vec![Value::Int64(6), Value::Null],
        ]
    );
    assert_eq!(
        exec_ok(
            &mut engine,
            &mut s,
            "WITH active_items AS (SELECT tenant, price FROM items WHERE active = TRUE AND price IS NOT NULL) \
             SELECT v.vname, SUM(a.price) FROM vendors v LEFT JOIN active_items a ON v.tenant = a.tenant \
             GROUP BY v.vname ORDER BY vname ASC"
        ).rows,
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
    assert_eq!(
        (upd.rows_affected, upd.rows),
        (1, vec![vec![Value::Int64(3), Value::Float64(30.0)]])
    );
    let del = exec_ok(
        &mut engine,
        &mut s,
        "DELETE FROM items WHERE id = 5 RETURNING id, sku",
    );
    assert_eq!(
        (del.rows_affected, del.rows),
        (
            1,
            vec![vec![Value::Int64(5), Value::Text("SKU-C01".into())]]
        )
    );

    assert!(
        exec_ok(
            &mut engine,
            &mut s,
            "EXPLAIN SELECT COUNT(*), SUM(price) FROM items"
        )
        .rows[0][0]
            .to_pg_text()
            .unwrap()
            .contains("PreAggregateShortcut")
    );
    let ea = exec_ok(
        &mut engine,
        &mut s,
        "EXPLAIN ANALYZE SELECT id FROM items WHERE id = 1",
    );
    assert!(ea.rows.len() >= 2);
    assert!(
        ea.rows.last().unwrap()[0]
            .to_pg_text()
            .unwrap()
            .contains("Execution:")
    );

    assert_eq!(
        exec_ok(&mut engine, &mut s, "SELECT * FROM rollup_items")
            .rows
            .len(),
        3
    );
    let rollup_direct = engine.query_rollup("rollup_items").unwrap();
    assert_eq!(rollup_direct.len(), 3);
    let t10 = rollup_direct
        .iter()
        .find(|(g, _)| g == &vec![Value::Int32(10)])
        .unwrap();
    assert_eq!(t10.1.row_count, 3);
    assert!((t10.1.sum_f64 - 70.0).abs() < 1e-9);

    assert_eq!(
        exec_ok(&mut engine, &mut s, "CREATE SNAPSHOT snap_sql_oracle").command_tag,
        "CREATE SNAPSHOT"
    );
    assert!(dir.join("snapshots/snap_sql_oracle.json").exists());
    assert_eq!(
        exec_ok(&mut engine, &mut s, "DROP INDEX idx_items_tenant_active").command_tag,
        "DROP INDEX"
    );
    assert_eq!(
        exec_ok(&mut engine, &mut s, "DROP TABLE IF EXISTS vendors").command_tag,
        "DROP TABLE"
    );
}

#[test]
fn sql_linux_env_dst() {
    let dir = test_dir("linux_kernel_env");
    let mut engine =
        ZenonEngine::open(LinuxKernelEnv::new(2026).unwrap(), &dir, wal_cfg()).unwrap();
    let mut s: Option<TxId> = None;

    exec_ok(
        &mut engine,
        &mut s,
        "CREATE TABLE ledger (id INT8 PRIMARY KEY, acct INT8 NOT NULL, tag TEXT NOT NULL, amount INT8 NOT NULL, meta JSONB) PARTITION BY HASH (acct) BUCKETS 4",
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
        let sql = format!(
            "INSERT INTO ledger VALUES ({i}, {}, 'tx-{i:04}', {}, '{{\"seq\":{i}}}')",
            (i % 4) + 1,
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

    let hot = exec_ok(
        &mut engine,
        &mut s,
        "SELECT COUNT(*), SUM(amount), MIN(amount), MAX(amount) FROM ledger",
    );
    assert_eq!(engine.seal_table("ledger").unwrap(), 4);
    let cold = exec_ok(
        &mut engine,
        &mut s,
        "SELECT COUNT(*), SUM(amount), MIN(amount), MAX(amount) FROM ledger",
    );
    assert_bit_eq(&hot.rows, &cold.rows, "linux hot vs cold");
    assert!(engine.stats().pre_agg_hits >= 4);

    exec_ok(&mut engine, &mut s, "CREATE SNAPSHOT linux_snap_1");
    let _ = engine.close().unwrap();

    let mut reopened =
        ZenonEngine::open(LinuxKernelEnv::new(2027).unwrap(), &dir, wal_cfg()).unwrap();
    let mut s2: Option<TxId> = None;
    let recovered = exec_ok(
        &mut reopened,
        &mut s2,
        "SELECT COUNT(*), SUM(amount), MIN(amount), MAX(amount) FROM ledger",
    );
    assert_bit_eq(&hot.rows, &recovered.rows, "linux restart recovery");
    assert_eq!(
        exec_ok(
            &mut reopened,
            &mut s2,
            "SELECT id, amount FROM ledger WHERE tag = 'tx-0005'"
        )
        .rows,
        vec![vec![Value::Int64(5), Value::Int64(55)]]
    );
    let _ = reopened.close().unwrap();
}

/// Guards Hermitage Snapshot Isolation anomalies (G0 dirty write via row lock, G1a/b/c,
/// P4 first-committer-wins lost update, repeatable read, read skew, and write skew behavior).
#[test]
fn hermitage_si_sql() {
    let dir = test_dir("hermitage_sql");
    let mut engine = ZenonEngine::open(SimulatedEnv::new(777), &dir, wal_cfg()).unwrap();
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
    assert!(matches!(
        engine.execute_sql_statement(&mut t2, "UPDATE kv SET v = 12 WHERE k = 1", &[]),
        Err(ZenonError::LockNotAvailable(_))
    ));
    exec_ok(&mut engine, &mut t1, "UPDATE kv SET v = 21 WHERE k = 2");
    exec_ok(&mut engine, &mut t1, "COMMIT");
    assert!(matches!(
        engine.execute_sql_statement(&mut t2, "UPDATE kv SET v = 22 WHERE k = 2", &[]),
        Err(ZenonError::TxConflict(_))
    ));
    assert!(matches!(
        engine.execute_sql_statement(&mut t2, "UPDATE kv SET v = 12 WHERE k = 1", &[]),
        Err(ZenonError::TxConflict(_))
    ));
    exec_ok(&mut engine, &mut t2, "ROLLBACK");
    assert_eq!(
        exec_ok(&mut engine, &mut admin, "SELECT k, v FROM kv ORDER BY k").rows,
        vec![
            vec![Value::Int64(1), Value::Int64(11)],
            vec![Value::Int64(2), Value::Int64(21)]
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
    assert!(matches!(
        engine.execute_sql_statement(
            &mut p2,
            &format!("UPDATE kv SET v = {} WHERE k = 1", v2 + 20),
            &[],
        ),
        Err(ZenonError::LockNotAvailable(_))
    ));
    exec_ok(&mut engine, &mut p1, "COMMIT");
    assert!(matches!(
        engine.execute_sql_statement(
            &mut p2,
            &format!("UPDATE kv SET v = {} WHERE k = 1", v2 + 20),
            &[],
        ),
        Err(ZenonError::TxConflict(_))
    ));
    exec_ok(&mut engine, &mut p2, "ROLLBACK");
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
    assert_eq!(
        first_read,
        exec_ok(&mut engine, &mut rr, "SELECT v FROM kv WHERE k = 1").rows
    );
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
    exec_ok(&mut engine, &mut sr, "COMMIT");

    exec_ok(&mut engine, &mut admin, "UPDATE kv SET v = 1 WHERE k = 1");
    exec_ok(&mut engine, &mut admin, "UPDATE kv SET v = 1 WHERE k = 2");
    let (mut ws1, mut ws2) = (None, None);
    exec_ok(&mut engine, &mut ws1, "BEGIN");
    exec_ok(&mut engine, &mut ws2, "BEGIN");
    assert_eq!(
        exec_ok(&mut engine, &mut ws1, "SELECT SUM(v) FROM kv").rows[0][0]
            .as_i64()
            .unwrap(),
        2
    );
    assert_eq!(
        exec_ok(&mut engine, &mut ws2, "SELECT SUM(v) FROM kv").rows[0][0]
            .as_i64()
            .unwrap(),
        2
    );
    exec_ok(&mut engine, &mut ws1, "UPDATE kv SET v = 0 WHERE k = 1");
    exec_ok(&mut engine, &mut ws2, "UPDATE kv SET v = 0 WHERE k = 2");
    exec_ok(&mut engine, &mut ws1, "COMMIT");
    exec_ok(&mut engine, &mut ws2, "COMMIT");
    assert_eq!(
        exec_ok(&mut engine, &mut admin, "SELECT SUM(v) FROM kv").rows,
        vec![vec![Value::Int64(0)]]
    );
}

/// Guards Hot-vs-Cold PAX equivalence across sealed pages, hot overlay updates/deletes,
/// zone-map/pre-aggregate pruning, and shadow repack maintenance.
#[test]
fn hot_cold_oracle_dst() {
    let dir_hot = test_dir("diff_oracle_hot");
    let dir_cold = test_dir("diff_oracle_cold");
    let mut hot = ZenonEngine::open(SimulatedEnv::new(9001), &dir_hot, wal_cfg()).unwrap();
    let mut cold = ZenonEngine::open(SimulatedEnv::new(9002), &dir_cold, wal_cfg()).unwrap();
    let (mut sh, mut sc) = (None, None);

    let ddl_dims = "CREATE TABLE regions (rid INT8 PRIMARY KEY, rname TEXT NOT NULL) PARTITION BY HASH (rid) BUCKETS 4";
    let ddl_facts = "CREATE TABLE events (id INT8 PRIMARY KEY, region INT8 NOT NULL, cat INT4 NOT NULL, amount INT8, score FLOAT8, flag BOOL NOT NULL, tag TEXT NOT NULL) PARTITION BY HASH (region) BUCKETS 2";
    exec_ok(&mut hot, &mut sh, ddl_dims);
    exec_ok(&mut cold, &mut sc, ddl_dims);
    exec_ok(&mut hot, &mut sh, ddl_facts);
    exec_ok(&mut cold, &mut sc, ddl_facts);

    let dim_ins = "INSERT INTO regions VALUES (0, 'us-east'), (1, 'us-west'), (2, 'eu-central'), (3, 'ap-south'), (4, 'ap-east'), (5, 'sa-east'), (6, 'me-central'), (7, 'af-south')";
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
            let amount = if rng.range(16) == 0 {
                "NULL".to_string()
            } else {
                (((rng.next_u64() % 20_000) as i64) - 5_000).to_string()
            };
            let score = if rng.range(20) == 0 {
                "NULL".to_string()
            } else {
                format!("{:.2}", ((rng.next_u64() % 1000) as f64) * 0.25)
            };
            let flag = if (rng.next_u64() & 1) == 0 {
                "TRUE"
            } else {
                "FALSE"
            };
            sql.push_str(&format!(
                "({id}, {region}, {cat}, {amount}, {score}, {flag}, 'k_{cat:02}_{:04}')",
                id % 97
            ));
        }
        exec_ok(&mut hot, &mut sh, &sql);
        exec_ok(&mut cold, &mut sc, &sql);
    }

    assert!(cold.seal_table("events").unwrap() >= 1);
    assert!(cold.seal_table("regions").unwrap() >= 1);

    let queries = generate_oracle_queries(&mut rng, 120);
    for (qi, sql) in queries.iter().enumerate() {
        let rh = exec_ok(&mut hot, &mut sh, sql);
        let rc = exec_ok(&mut cold, &mut sc, sql);
        assert_bit_eq(&rh.rows, &rc.rows, &format!("sealed q[{qi}]: {sql}"));
    }
    assert!(cold.stats().pre_agg_hits > 0);
    assert!(cold.stats().pages_pruned > 0);

    let mut touched_deleted = vec![false; TOTAL_ROWS + 1];
    for _ in 0..400 {
        let id = 1 + rng.range(TOTAL_ROWS);
        let amt = ((rng.next_u64() % 30_000) as i64) - 10_000;
        let flag = if (rng.next_u64() & 1) == 0 {
            "TRUE"
        } else {
            "FALSE"
        };
        let sql = format!("UPDATE events SET amount = {amt}, flag = {flag} WHERE id = {id}");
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
        let sql = format!(
            "INSERT INTO events VALUES ({extra}, {}, {}, {}, 42.5, TRUE, 'hot_{extra}')",
            (rng.next_u64() % 8) as i64,
            (rng.next_u64() % 12) as i32,
            (extra as i64) * 3
        );
        exec_ok(&mut hot, &mut sh, &sql);
        exec_ok(&mut cold, &mut sc, &sql);
    }

    for (qi, sql) in queries.iter().enumerate() {
        let rh = exec_ok(&mut hot, &mut sh, sql);
        let rc = exec_ok(&mut cold, &mut sc, sql);
        assert_bit_eq(&rh.rows, &rc.rows, &format!("overlay q[{qi}]: {sql}"));
    }

    let maint = cold.run_shadow_maintenance().unwrap();
    assert!(
        maint.repacked_tablets >= 1,
        "expected repack, got {maint:?}"
    );
    assert!(cold.seal_table("events").unwrap() >= 1);

    for (qi, sql) in queries.iter().enumerate() {
        let rh = exec_ok(&mut hot, &mut sh, sql);
        let rc = exec_ok(&mut cold, &mut sc, sql);
        assert_bit_eq(&rh.rows, &rc.rows, &format!("repacked q[{qi}]: {sql}"));
    }
}

fn generate_oracle_queries(rng: &mut Prng, count: usize) -> Vec<String> {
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
        "WITH big AS (SELECT region, COUNT(*) AS cnt FROM events WHERE amount >= 5000 GROUP BY region) SELECT r.rname, b.cnt FROM regions r LEFT JOIN big b ON r.rid = b.region ORDER BY r.rid ASC".into(),
    ];

    while queries.len() < count {
        let q = match rng.range(10) {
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
            3 => format!(
                "SELECT id, region, amount, flag, tag FROM events WHERE id = {}",
                1 + rng.range(3_260)
            ),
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
            6 => format!(
                "SELECT COUNT(*), MIN(id), MAX(id) FROM events WHERE tag LIKE 'k_{:02}_%'",
                rng.range(12)
            ),
            7 => {
                let cut = ((rng.next_u64() % 15_000) as i64) - 3_000;
                let lim = 10 + rng.range(20);
                format!(
                    "SELECT id, CASE WHEN amount IS NULL THEN 0 WHEN amount > {cut} THEN 1 ELSE -1 END AS bucket FROM events ORDER BY id ASC LIMIT {lim}"
                )
            }
            8 => format!(
                "SELECT DISTINCT cat FROM events WHERE region = {} ORDER BY cat ASC",
                (rng.next_u64() % 8) as i64
            ),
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
fn partition_and_2pc_invariants() {
    let schema = TableSchema::new(
        TableId(1),
        TenantId(1),
        DbId(1),
        "part_test".into(),
        vec![
            ColDef::new("k", ColType::Int64, false),
            ColDef::new("v", ColType::Text, false),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 2,
            pure_range: false,
        },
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
    let mut mgr = TxManager::open(SimulatedEnv::new(404), &wal_dir, wal_cfg()).unwrap();
    let s1 = TableSchema::new(
        TableId(1),
        TenantId(1),
        DbId(1),
        "a".into(),
        vec![
            ColDef::new("k", ColType::Int64, false),
            ColDef::new("v", ColType::Int64, false),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 2,
            pure_range: false,
        },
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
    let _ = mgr.stage_tx(tx_stage).unwrap();

    let live_r = mgr.begin_tx();
    let live_a = mgr.tx_get(live_r, TableId(1), &[Value::Int64(1)]).unwrap();
    let live_b = mgr.tx_get(live_r, TableId(2), &[Value::Int64(1)]).unwrap();
    assert_eq!(live_a, Some(vec![Value::Int64(1), Value::Int64(77)]));
    assert_eq!(live_b, Some(vec![Value::Int64(1), Value::Int64(88)]));

    let active_path = mgr.wal().active_segment_path().to_path_buf();
    let durable_len = mgr.wal().env().durable_file_len(&active_path).unwrap_or(0);
    let mut sim_env = mgr.into_env();
    sim_env.crash_with_torn_sector(&active_path, durable_len);

    let mut rec_mgr = TxManager::recover(sim_env, &wal_dir, wal_cfg(), vec![s1, s2]).unwrap();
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
}

fn exec_local_snap(snap: &zenon_engine::ReadSnapshot, sql: &str) -> ExecResult {
    let mut plan_cache = zenon_planner::PlanCache::new(64);
    let mut session_vars = hashbrown::HashMap::new();
    let metrics = zenon_engine::WorkerReadMetrics::default();
    let obs = zenon_observability::ObservabilityRuntime::new(
        1,
        zenon_observability::LogLevel::Error,
        zenon_observability::LogFormat::Text,
        10_000,
        false,
    );
    let (log_tx, _log_rx) = zenon_observability::create_core_log_channel(
        0,
        zenon_observability::LogLevel::Error,
        zenon_observability::LogFormat::Text,
    );
    let mut ctx = zenon_engine::LocalReadCtx {
        worker_id: 0,
        snap,
        ns_id: zenon_core::NamespaceId::DEFAULT,
        plan_cache: &mut plan_cache,
        session_vars: &mut session_vars,
        metrics: &metrics,
        observability: &obs,
        log_tx: &log_tx,
        gate: zenon_engine::ReadGate::Standalone,
    };
    match zenon_engine::try_execute_local(&mut ctx, sql, &[]) {
        zenon_engine::LocalTryResult::Handled(Ok(res)) => res,
        zenon_engine::LocalTryResult::Handled(Err(e)) => {
            panic!("local read failed:\n  {sql}\nerror: {e}")
        }
        zenon_engine::LocalTryResult::NeedsWriter => {
            panic!("expected ReadSnapshot local read, got NeedsWriter:\n  {sql}")
        }
    }
}

fn apply_sync_with_snap(
    eng: &mut ZenonEngine<SimulatedEnv>,
    snap: &mut zenon_engine::ReadSnapshot,
    sess: &mut Option<TxId>,
    sql: &str,
) {
    let out = eng
        .execute_sql_statement_deferred(zenon_core::NamespaceId::DEFAULT, sess, sql, &[])
        .unwrap_or_else(|e| panic!("deferred exec failed:\n  {sql}\nerror: {e}"));
    if out.wal_dirty {
        eng.flush_wal_group_commit().unwrap();
    }
    if out.full_snapshot_rebuild {
        *snap = eng.build_read_snapshot();
    } else if !out.dirty_keys.is_empty() {
        *snap = eng.apply_dirty_keys_to_snapshot(snap, &out.dirty_keys);
    }
}

fn sort_rows_canonical(rows: &mut [Vec<Value>]) {
    rows.sort_by(|a, b| {
        for (x, y) in a.iter().zip(b.iter()) {
            let ord = format!("{x:?}").cmp(&format!("{y:?}"));
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        a.len().cmp(&b.len())
    });
}

/// Guards ReadSnapshot covering/projected index scans (col_mask, tzcnt, ASC/DESC, partial, PAX, ALTER, PK update)
/// against a full-scan oracle, plus SQLancer TLP 3-valued NULL logic and INT64_MIN/-1 & DECIMAL64 overflow traps.
#[test]
fn index_tlp_oracle() {
    let dir_idx = test_dir("idx_cov_tlp_indexed");
    let dir_pln = test_dir("idx_cov_tlp_plain");
    let mut idx = ZenonEngine::open(SimulatedEnv::new(0xC0DE_1001), &dir_idx, wal_cfg()).unwrap();
    let mut pln = ZenonEngine::open(SimulatedEnv::new(0xC0DE_1002), &dir_pln, wal_cfg()).unwrap();
    let (mut si, mut sp) = (None, None);

    let ddl = "CREATE TABLE orders (\
        id INT8 PRIMARY KEY, \
        tenant INT8 NOT NULL, \
        status INT8, \
        amount INT8, \
        dec_amt DECIMAL64(2), \
        score FLOAT8, \
        tag TEXT, \
        note TEXT\
    ) PARTITION BY HASH (id) BUCKETS 4";
    exec_ok(&mut idx, &mut si, ddl);
    exec_ok(&mut pln, &mut sp, ddl);

    exec_ok(
        &mut idx,
        &mut si,
        "CREATE INDEX idx_ts ON orders (tenant ASC, status DESC)",
    );
    exec_ok(
        &mut idx,
        &mut si,
        "CREATE INDEX idx_active_amt ON orders (tenant, amount) WHERE status > 0",
    );
    exec_ok(
        &mut idx,
        &mut si,
        "CREATE UNIQUE INDEX idx_tag ON orders (tag)",
    );
    exec_ok(
        &mut idx,
        &mut si,
        "CREATE INDEX idx_note ON orders (note)",
    );

    let mut snap_idx = idx.build_read_snapshot();
    let mut snap_pln = pln.build_read_snapshot();

    let mut rng = Prng::new(0xCAFE_BABE_2026);
    for id in 1..=240i64 {
        let tenant = (rng.next_u64() % 6) as i64;
        let status = match rng.range(7) {
            0 => "NULL".to_string(),
            1 => "-1".to_string(),
            2 => "0".to_string(),
            r => (r as i64).to_string(),
        };
        let amount = if rng.range(8) == 0 {
            "NULL".to_string()
        } else {
            (((rng.next_u64() % 5000) as i64) - 1000).to_string()
        };
        let dec_amt = if rng.range(9) == 0 {
            "NULL".to_string()
        } else {
            format!("{:.2}", (((rng.next_u64() % 10_000) as i64) - 2500) as f64 / 100.0)
        };
        let score = match rng.range(10) {
            0 => "NULL".to_string(),
            1 => "-0.0".to_string(),
            2 => "0.0".to_string(),
            _ => format!("{:.2}", (((rng.next_u64() % 400) as i64) - 200) as f64 * 0.25),
        };
        let tag = if rng.range(5) == 0 {
            "NULL".to_string()
        } else {
            format!("'u_tag_{id}'")
        };
        let note = match id {
            1 => "'tiếng Việt 🚀'".to_string(),
            2 => "'has''quote_%_\\\\'".to_string(),
            3 => "'zzzz_end_\u{FFFF}'".to_string(),
            _ if rng.range(6) == 0 => "NULL".to_string(),
            _ => format!("'n_{}_{:03}'", tenant, id % 31),
        };
        let ins = format!(
            "INSERT INTO orders VALUES ({id}, {tenant}, {status}, {amount}, {dec_amt}, {score}, {tag}, {note})"
        );
        apply_sync_with_snap(&mut idx, &mut snap_idx, &mut si, &ins);
        apply_sync_with_snap(&mut pln, &mut snap_pln, &mut sp, &ins);
    }

    let check_all = |label: &str, s_idx: &zenon_engine::ReadSnapshot, s_pln: &zenon_engine::ReadSnapshot| {
        let queries = [
            "SELECT COUNT(*) FROM orders WHERE tenant = 1",
            "SELECT COUNT(*) FROM orders WHERE tenant = 2 AND status >= 3",
            "SELECT id, tenant, status FROM orders WHERE tenant = 1 ORDER BY status DESC, id ASC",
            "SELECT id, tenant, status FROM orders WHERE tenant = 3 AND status <= 4 ORDER BY status ASC, id ASC",
            "SELECT status, COUNT(*) FROM orders WHERE tenant = 2 GROUP BY status ORDER BY status ASC",
            "SELECT status, COUNT(*), SUM(amount), MIN(dec_amt), MAX(dec_amt) FROM orders WHERE tenant = 1 GROUP BY status ORDER BY status ASC",
            "SELECT id, amount, note FROM orders WHERE tenant = 2 AND status > 0 AND amount >= 500 ORDER BY id ASC",
            "SELECT id, tag FROM orders WHERE tag = 'u_tag_42'",
            "SELECT COUNT(*) FROM orders WHERE tag IS NULL",
            "SELECT id, note FROM orders WHERE note LIKE 'n_1_%' ORDER BY id ASC",
            "SELECT id, note FROM orders WHERE note LIKE 'tiếng%' ORDER BY id ASC",
            "SELECT id, score FROM orders WHERE score = 0.0 ORDER BY id ASC",
            "SELECT DISTINCT status FROM orders WHERE tenant = 0 ORDER BY status ASC",
            "SELECT id, tenant, status, amount, dec_amt, score, tag, note FROM orders WHERE id IN (1, 2, 3, 42, 100, 240) ORDER BY id ASC",
            "SELECT id FROM orders WHERE tenant = 4 AND status IS NOT NULL ORDER BY status DESC, id ASC LIMIT 15 OFFSET 3",
            "WITH hi AS (SELECT tenant, SUM(amount) AS s FROM orders WHERE status > 0 GROUP BY tenant) SELECT tenant, s FROM hi ORDER BY tenant ASC",
        ];
        for (qi, q) in queries.iter().enumerate() {
            let ri = exec_local_snap(s_idx, q);
            let rp = exec_local_snap(s_pln, q);
            assert_bit_eq(&ri.rows, &rp.rows, &format!("{label} q[{qi}]: {q}"));
        }

        let mut all_ids = exec_local_snap(s_idx, "SELECT id FROM orders").rows;
        sort_rows_canonical(&mut all_ids);
        let tlp_preds = [
            "tenant = 1 AND status > 3",
            "status != 4 OR amount < 0",
            "status IN (3, 5) AND amount BETWEEN -500 AND 1500",
            "tag IS NOT NULL AND note LIKE 'n_2_%'",
            "dec_amt >= 10.00 OR score = 0.0",
            "tenant = 2 AND status > 0 AND amount > 100",
            "NOT (status = 3 AND tenant = 1)",
            "amount > 0 AND status IS NULL",
        ];
        for pred in tlp_preds {
            let mut r_true =
                exec_local_snap(s_idx, &format!("SELECT id FROM orders WHERE ({pred})")).rows;
            let mut r_false =
                exec_local_snap(s_idx, &format!("SELECT id FROM orders WHERE NOT ({pred})")).rows;
            let mut r_null =
                exec_local_snap(s_idx, &format!("SELECT id FROM orders WHERE ({pred}) IS NULL"))
                    .rows;
            let mut combined = Vec::with_capacity(r_true.len() + r_false.len() + r_null.len());
            combined.append(&mut r_true);
            combined.append(&mut r_false);
            combined.append(&mut r_null);
            sort_rows_canonical(&mut combined);
            assert_bit_eq(&combined, &all_ids, &format!("{label} TLP pred: {pred}"));
        }
    };

    check_all("phase1_initial_inc_snap", &snap_idx, &snap_pln);

    let mut_sqls = [
        "UPDATE orders SET tenant = 1, status = 5, amount = 2222 WHERE id = 10",
        "UPDATE orders SET status = NULL, tag = NULL WHERE id = 20",
        "UPDATE orders SET status = 4, tag = 'u_tag_new_30' WHERE id = 30",
        "UPDATE orders SET tenant = 2, note = 'n_2_updated' WHERE id = 40",
        "DELETE FROM orders WHERE id IN (5, 15, 25, 35, 45)",
        "BEGIN",
        "UPDATE orders SET status = 6, amount = 9999 WHERE id = 50",
        "SAVEPOINT sp1",
        "UPDATE orders SET status = -1, tenant = 5 WHERE id = 60",
        "DELETE FROM orders WHERE id = 70",
        "INSERT INTO orders VALUES (999, 1, 5, 100, 1.00, 1.0, 'u_sp_rolled', 'n_1_sp')",
        "ROLLBACK TO SAVEPOINT sp1",
        "COMMIT",
        "BEGIN",
        "DELETE FROM orders WHERE id = 80",
        "UPDATE orders SET status = 9 WHERE id = 90",
        "ROLLBACK",
    ];
    for sql in mut_sqls {
        apply_sync_with_snap(&mut idx, &mut snap_idx, &mut si, sql);
        apply_sync_with_snap(&mut pln, &mut snap_pln, &mut sp, sql);
    }
    check_all("phase2_mutations_savepoint_inc_snap", &snap_idx, &snap_pln);

    let fresh_idx = idx.build_read_snapshot();
    check_all("phase2_fresh_vs_inc_snap", &fresh_idx, &snap_pln);

    assert!(idx.seal_table("orders").unwrap() >= 1);
    assert!(pln.seal_table("orders").unwrap() >= 1);
    snap_idx = idx.build_read_snapshot();
    snap_pln = pln.build_read_snapshot();
    check_all("phase3_sealed_cold_pax", &snap_idx, &snap_pln);

    for sql in [
        "UPDATE orders SET status = 5, amount = 4321 WHERE id = 11",
        "DELETE FROM orders WHERE id = 12",
        "INSERT INTO orders VALUES (241, 1, 5, 777, 7.77, -0.0, 'u_tag_241', 'n_1_241')",
    ] {
        apply_sync_with_snap(&mut idx, &mut snap_idx, &mut si, sql);
        apply_sync_with_snap(&mut pln, &mut snap_pln, &mut sp, sql);
    }
    check_all("phase4_hot_over_cold_pax", &snap_idx, &snap_pln);

    for sql in [
        "ALTER TABLE orders ADD COLUMN extra INT8 DEFAULT 7",
        "INSERT INTO orders (id, tenant, status, amount, dec_amt, score, tag, note, extra) VALUES (242, 1, 6, 888, 8.88, 0.0, 'u_tag_242', 'n_1_242', 99)",
        "UPDATE orders SET id = 500, status = 4 WHERE id = 10",
    ] {
        apply_sync_with_snap(&mut idx, &mut snap_idx, &mut si, sql);
        apply_sync_with_snap(&mut pln, &mut snap_pln, &mut sp, sql);
    }
    check_all("phase5_alter_table_and_pk_update", &snap_idx, &snap_pln);
    let extra_idx = exec_local_snap(&snap_idx, "SELECT id, extra FROM orders WHERE id IN (1, 242, 500) ORDER BY id");
    let extra_pln = exec_local_snap(&snap_pln, "SELECT id, extra FROM orders WHERE id IN (1, 242, 500) ORDER BY id");
    assert_bit_eq(&extra_idx.rows, &extra_pln.rows, "phase5_extra_col");

    exec_ok(
        &mut idx,
        &mut si,
        "INSERT INTO orders (id, tenant, status, amount, dec_amt, score, tag, note, extra) VALUES (900, 9, 1, -9223372036854775807, 92233720368547758.07, 0.0, 'u_math', 'm', 1)",
    );
    exec_ok(
        &mut idx,
        &mut si,
        "UPDATE orders SET amount = amount - 1 WHERE id = 900",
    );
    for bad_math in [
        "SELECT (-9223372036854775807 - 1) / -1",
        "SELECT (-9223372036854775807 - 1) % -1",
        "SELECT 9223372036854775807 + 1",
        "SELECT -9223372036854775807 - 2",
        "SELECT 1 / 0",
        "SELECT 1 % 0",
        "SELECT amount / -1 FROM orders WHERE id = 900",
        "SELECT amount % -1 FROM orders WHERE id = 900",
        "SELECT amount - 1 FROM orders WHERE id = 900",
        "SELECT dec_amt + 0.01 FROM orders WHERE id = 900",
    ] {
        assert!(
            idx.execute_sql_statement(&mut si, bad_math, &[]).is_err(),
            "expected arithmetic error, got Ok for: {bad_math}"
        );
    }
}
