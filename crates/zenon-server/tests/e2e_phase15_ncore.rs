mod common;

use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use common::{Znw1Client, temp_data_dir, test_wal_config};
use zenon_server::{AuthMode, NodeId, ServerConfig, ZenonServer};
use zenon_transport::WireValue;

fn start_ncore_server(data_dir: PathBuf, cores: usize) -> ZenonServer {
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir,
        cores,
        auth: AuthMode::Trust,
        wal_config: test_wal_config(),
        node_id: NodeId(1),
        seal_threshold: 1_000_000,
        shadow_interval: Duration::from_secs(60),
        ..ServerConfig::default()
    };
    ZenonServer::start(cfg).expect("server start failed")
}

#[test]
fn e2e_phase15_parallel_pax_agg_equivalence() {
    let data_dir = temp_data_dir("p15_pax_agg");
    let server = start_ncore_server(data_dir, 4);
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    let ddl = cli.query(
        "CREATE TABLE items (id BIGINT PRIMARY KEY, bucket BIGINT NOT NULL, val BIGINT NOT NULL)",
    );
    assert!(ddl.is_ok(), "CREATE TABLE failed: {:?}", ddl.error_msg);

    const TOTAL_ROWS: i64 = 6_144;
    const BATCH_SIZE: i64 = 512;
    const BUCKETS: usize = 16;

    let mut exp_cnt = [0i64; BUCKETS];
    let mut exp_sum = [0i64; BUCKETS];
    let mut exp_min = [i64::MAX; BUCKETS];
    let mut exp_max = [i64::MIN; BUCKETS];

    let mut sql = String::with_capacity(32 * 1024);
    for start in (1..=TOTAL_ROWS).step_by(BATCH_SIZE as usize) {
        sql.clear();
        sql.push_str("INSERT INTO items (id, bucket, val) VALUES ");
        let end = (start + BATCH_SIZE - 1).min(TOTAL_ROWS);
        for id in start..=end {
            let bucket = (id % BUCKETS as i64) as usize;
            let val = (id * 37 + 19) % 1000;
            if val >= 100 {
                exp_cnt[bucket] += 1;
                exp_sum[bucket] += val;
                exp_min[bucket] = exp_min[bucket].min(val);
                exp_max[bucket] = exp_max[bucket].max(val);
            }
            if id > start {
                sql.push(',');
            }
            write!(&mut sql, "({id},{bucket},{val})").unwrap();
        }
        let rep = cli.query(&sql);
        assert!(rep.is_ok(), "batch INSERT failed: {:?}", rep.error_msg);
        assert_eq!(rep.rows_affected, (end - start + 1) as u64);
    }

    let sealed = server.seal_all().expect("seal_all failed");
    assert!(sealed >= 1, "expected >= 1 Cold-PAX tablet sealed");

    let agg = cli.query(
        "SELECT bucket, COUNT(*), SUM(val), MIN(val), MAX(val) \
         FROM items WHERE val >= 100 GROUP BY bucket ORDER BY bucket",
    );
    assert!(agg.is_ok(), "grouped agg query failed: {:?}", agg.error_msg);
    assert_eq!(agg.rows.len(), BUCKETS);
    for b in 0..BUCKETS {
        assert_eq!(
            agg.rows[b],
            vec![
                WireValue::Int64(b as i64),
                WireValue::Int64(exp_cnt[b]),
                WireValue::Int64(exp_sum[b]),
                WireValue::Int64(exp_min[b]),
                WireValue::Int64(exp_max[b]),
            ],
            "bucket {b} aggregate mismatch"
        );
    }

    let total_cnt: i64 = exp_cnt.iter().sum();
    let total_sum: i64 = exp_sum.iter().sum();
    let global_min: i64 = *exp_min.iter().min().unwrap();
    let global_max: i64 = *exp_max.iter().max().unwrap();
    let ungrouped =
        cli.query("SELECT COUNT(*), SUM(val), MIN(val), MAX(val) FROM items WHERE val >= 100");
    assert!(
        ungrouped.is_ok(),
        "ungrouped agg failed: {:?}",
        ungrouped.error_msg
    );
    assert_eq!(
        ungrouped.rows,
        vec![vec![
            WireValue::Int64(total_cnt),
            WireValue::Int64(total_sum),
            WireValue::Int64(global_min),
            WireValue::Int64(global_max),
        ]]
    );

    let stats = server.stats().expect("stats failed").engine;
    assert_eq!(stats.wal_cores, 4);
    assert!(
        stats.parallel_batch_scans >= 2,
        "expected parallel_batch_scans >= 2, got {:?}",
        stats
    );
    assert!(
        stats.parallel_batch_writes >= 12,
        "expected parallel_batch_writes >= 12, got {:?}",
        stats
    );
    assert!(
        stats.partitioned_wal_commits > 0,
        "expected partitioned_wal_commits > 0, got {:?}",
        stats
    );

    drop(cli);
    server.shutdown();
}

#[test]
fn e2e_phase15_parallel_batch_insert_key_affinity_and_rollback() {
    let data_dir = temp_data_dir("p15_batch_write_rb");
    let server = start_ncore_server(data_dir.clone(), 4);
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    let ddl = cli.query(
        "CREATE TABLE events (id BIGSERIAL PRIMARY KEY, bucket BIGINT NOT NULL, payload TEXT NOT NULL)",
    );
    assert!(ddl.is_ok(), "CREATE TABLE failed: {:?}", ddl.error_msg);

    let mut sql = String::with_capacity(16 * 1024);
    sql.push_str("INSERT INTO events (bucket, payload) VALUES ");
    for i in 0..256i64 {
        if i > 0 {
            sql.push(',');
        }
        write!(&mut sql, "({},'ev-{i}')", i % 16).unwrap();
    }
    let ins = cli.query(&sql);
    assert!(
        ins.is_ok(),
        "256-row batch INSERT failed: {:?}",
        ins.error_msg
    );
    assert_eq!(ins.rows_affected, 256);

    let stats = server.stats().expect("stats failed").engine;
    assert_eq!(stats.wal_cores, 4);
    assert!(
        stats.parallel_batch_writes > 0,
        "expected parallel_batch_writes > 0, got {:?}",
        stats
    );
    assert!(
        stats.partitioned_wal_commits > 0,
        "expected partitioned_wal_commits > 0, got {:?}",
        stats
    );

    let rows = cli.query("SELECT id, bucket, payload FROM events ORDER BY id ASC");
    assert!(rows.is_ok(), "SELECT failed: {:?}", rows.error_msg);
    assert_eq!(rows.rows.len(), 256);
    for (idx, row) in rows.rows.iter().enumerate() {
        let expected_id = (idx + 1) as i64;
        assert_eq!(row[0], WireValue::Int64(expected_id));
        assert_eq!(row[1], WireValue::Int64((idx % 16) as i64));
        assert_eq!(row[2], WireValue::Text(format!("ev-{idx}")));
    }

    let mut dup_intra_sql = String::with_capacity(8 * 1024);
    dup_intra_sql.push_str("INSERT INTO events (id, bucket, payload) VALUES ");
    for i in 0..128i64 {
        if i > 0 {
            dup_intra_sql.push(',');
        }
        let pk = if i == 99 { 1050 } else { 1000 + i };
        write!(&mut dup_intra_sql, "({pk},{},'bad-{i}')", i % 16).unwrap();
    }
    let intra_rep = cli.query(&dup_intra_sql);
    assert!(
        !intra_rep.is_ok(),
        "mid-batch intra-shard duplicate PK must be rejected"
    );
    assert_eq!(
        cli.query("SELECT COUNT(*) FROM events").rows,
        vec![vec![WireValue::Int64(256)]],
        "failed intra-batch duplicate PK must leak 0 rows"
    );

    let mut dup_existing_sql = String::with_capacity(8 * 1024);
    dup_existing_sql.push_str("INSERT INTO events (id, bucket, payload) VALUES ");
    for i in 0..128i64 {
        if i > 0 {
            dup_existing_sql.push(',');
        }
        let pk = if i == 64 { 42 } else { 2000 + i };
        write!(&mut dup_existing_sql, "({pk},{},'clash-{i}')", i % 16).unwrap();
    }
    let existing_rep = cli.query(&dup_existing_sql);
    assert!(
        !existing_rep.is_ok(),
        "mid-batch collision against existing PK must be rejected"
    );
    assert_eq!(
        cli.query("SELECT COUNT(*) FROM events").rows,
        vec![vec![WireValue::Int64(256)]],
        "failed existing-PK collision batch must leak 0 rows"
    );

    drop(cli);
    server.shutdown();

    let server2 = start_ncore_server(data_dir, 4);
    let mut cli2 = Znw1Client::connect_trust(server2.listen_addr());
    let recovered = cli2.query("SELECT id, bucket, payload FROM events ORDER BY id ASC");
    assert!(
        recovered.is_ok(),
        "post-restart SELECT failed: {:?}",
        recovered.error_msg
    );
    assert_eq!(recovered.rows.len(), 256);
    for (idx, row) in recovered.rows.iter().enumerate() {
        assert_eq!(row[0], WireValue::Int64((idx + 1) as i64));
        assert_eq!(row[1], WireValue::Int64((idx % 16) as i64));
        assert_eq!(row[2], WireValue::Text(format!("ev-{idx}")));
    }

    let next_ins =
        cli2.query("INSERT INTO events (bucket, payload) VALUES (3, 'after-restart') RETURNING id");
    assert!(
        next_ins.is_ok(),
        "post-restart BIGSERIAL INSERT failed: {:?}",
        next_ins.error_msg
    );
    assert_eq!(next_ins.rows, vec![vec![WireValue::Int64(257)]]);

    drop(cli2);
    server2.shutdown();
}

#[test]
fn e2e_phase15_ncore_wal_cluster_and_wcte_atomicity() {
    let data_dir = temp_data_dir("p15_ncore_wcte");
    let server = start_ncore_server(data_dir.clone(), 4);
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    assert!(
        cli.query(
            "CREATE TABLE orders (id BIGSERIAL PRIMARY KEY, acct_id BIGINT NOT NULL, amount BIGINT NOT NULL)"
        )
        .is_ok()
    );
    assert!(
        cli.query(
            "CREATE TABLE ledger (id BIGINT PRIMARY KEY, order_id BIGINT NOT NULL, acct_id BIGINT NOT NULL, delta BIGINT NOT NULL)"
        )
        .is_ok()
    );

    let mut batch_sql = String::with_capacity(8 * 1024);
    batch_sql.push_str("INSERT INTO orders (acct_id, amount) VALUES ");
    let mut expected_order_sum = 0i64;
    for i in 1..=128i64 {
        let acct = (i % 8) + 1;
        let amt = i * 10;
        expected_order_sum += amt;
        if i > 1 {
            batch_sql.push(',');
        }
        write!(&mut batch_sql, "({acct},{amt})").unwrap();
    }
    let batch_rep = cli.query(&batch_sql);
    assert!(
        batch_rep.is_ok(),
        "128-row orders batch INSERT failed: {:?}",
        batch_rep.error_msg
    );
    assert_eq!(batch_rep.rows_affected, 128);

    let before_wcte = server.stats().expect("stats before wcte").engine;
    assert_eq!(before_wcte.wal_cores, 4);
    assert!(before_wcte.parallel_batch_writes >= 1);
    assert!(before_wcte.partitioned_wal_commits > 0);

    let wcte_ok = "\
        WITH o AS (\
          INSERT INTO orders (acct_id, amount) VALUES (99, 5000) RETURNING id, acct_id, amount\
        ), l AS (\
          INSERT INTO ledger (id, order_id, acct_id, delta) SELECT 1, id, acct_id, amount FROM o RETURNING id\
        ) \
        SELECT id, acct_id, amount FROM o";
    let wcte_rep = cli.query(wcte_ok);
    assert!(wcte_rep.is_ok(), "wCTE failed: {:?}", wcte_rep.error_msg);
    assert_eq!(
        wcte_rep.rows,
        vec![vec![
            WireValue::Int64(129),
            WireValue::Int64(99),
            WireValue::Int64(5000),
        ]]
    );
    expected_order_sum += 5000;

    let after_wcte = server.stats().expect("stats after wcte").engine;
    assert!(
        after_wcte.partitioned_wal_commits > before_wcte.partitioned_wal_commits,
        "wCTE on N-core server must commit via PartitionedWalCluster"
    );

    let wcte_fail = "\
        WITH o AS (\
          INSERT INTO orders (id, acct_id, amount) VALUES (9999, 77, 8888) RETURNING id, acct_id, amount\
        ), l AS (\
          INSERT INTO ledger (id, order_id, acct_id, delta) SELECT 1, id, acct_id, amount FROM o RETURNING id\
        ) \
        SELECT id FROM o";
    let fail_rep = cli.query(wcte_fail);
    assert!(
        !fail_rep.is_ok(),
        "wCTE with step-2 ledger PK conflict must fail atomically"
    );
    assert_eq!(
        cli.query("SELECT COUNT(*) FROM orders").rows,
        vec![vec![WireValue::Int64(129)]],
        "failed wCTE must roll back step-1 orders row completely"
    );
    assert_eq!(
        cli.query("SELECT COUNT(*) FROM ledger").rows,
        vec![vec![WireValue::Int64(1)]]
    );

    let wal_shards_dir = data_dir.join("wal_shards");
    for core_idx in 0..4usize {
        assert!(
            wal_shards_dir
                .join(format!("wal_core_{core_idx:02}"))
                .is_dir(),
            "missing partitioned WAL shard dir wal_core_{core_idx:02}"
        );
    }

    drop(cli);
    server.shutdown();

    let server2 = start_ncore_server(data_dir, 4);
    let mut cli2 = Znw1Client::connect_trust(server2.listen_addr());
    assert_eq!(
        cli2.query("SELECT COUNT(*), SUM(amount) FROM orders").rows,
        vec![vec![
            WireValue::Int64(129),
            WireValue::Int64(expected_order_sum),
        ]]
    );
    assert_eq!(
        cli2.query("SELECT id, order_id, acct_id, delta FROM ledger")
            .rows,
        vec![vec![
            WireValue::Int64(1),
            WireValue::Int64(129),
            WireValue::Int64(99),
            WireValue::Int64(5000),
        ]]
    );
    assert_eq!(
        cli2.query("SELECT COUNT(*) FROM orders WHERE id = 9999")
            .rows,
        vec![vec![WireValue::Int64(0)]]
    );

    drop(cli2);
    server2.shutdown();
}
