mod common;

use std::fmt::Write as _;
use std::time::Duration;

use common::{Znw1Client, Znw1Reply, temp_data_dir, test_wal_config};
use zenon_server::{AuthMode, NodeId, ServerConfig, ZenonServer};
use zenon_transport::WireValue;

fn start_server(tag: &str, cores: usize) -> ZenonServer {
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: temp_data_dir(tag),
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

fn explain_text(rep: &Znw1Reply) -> String {
    assert!(rep.is_ok(), "EXPLAIN failed: {:?}", rep.error_msg);
    rep.rows
        .iter()
        .filter_map(|r| match r.first() {
            Some(WireValue::Text(s)) => Some(s.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn join_inner_left_right() {
    let server = start_server("join_basic", 1);
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    assert!(
        cli.query("CREATE TABLE l (id BIGINT PRIMARY KEY, name TEXT)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE TABLE r (id BIGINT PRIMARY KEY, l_id BIGINT, val BIGINT)")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO l (id, name) VALUES (1,'a'),(2,'b'),(3,'c')")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO r (id, l_id, val) VALUES (10,1,100),(11,2,200),(12,4,400)")
            .is_ok()
    );

    let inner = cli.query("SELECT * FROM l INNER JOIN r ON l.id = r.l_id ORDER BY l.id, r.id");
    assert!(inner.is_ok(), "INNER JOIN failed: {:?}", inner.error_msg);
    assert_eq!(inner.col_names(), vec!["id", "name", "id", "l_id", "val"]);
    assert_eq!(
        inner.rows,
        vec![
            vec![
                WireValue::Int64(1),
                WireValue::Text("a".into()),
                WireValue::Int64(10),
                WireValue::Int64(1),
                WireValue::Int64(100),
            ],
            vec![
                WireValue::Int64(2),
                WireValue::Text("b".into()),
                WireValue::Int64(11),
                WireValue::Int64(2),
                WireValue::Int64(200),
            ],
        ]
    );

    let left = cli.query("SELECT * FROM l LEFT OUTER JOIN r ON l.id = r.l_id ORDER BY l.id, r.id");
    assert!(left.is_ok(), "LEFT JOIN failed: {:?}", left.error_msg);
    assert_eq!(left.col_names(), vec!["id", "name", "id", "l_id", "val"]);
    assert_eq!(
        left.rows,
        vec![
            vec![
                WireValue::Int64(1),
                WireValue::Text("a".into()),
                WireValue::Int64(10),
                WireValue::Int64(1),
                WireValue::Int64(100),
            ],
            vec![
                WireValue::Int64(2),
                WireValue::Text("b".into()),
                WireValue::Int64(11),
                WireValue::Int64(2),
                WireValue::Int64(200),
            ],
            vec![
                WireValue::Int64(3),
                WireValue::Text("c".into()),
                WireValue::Null,
                WireValue::Null,
                WireValue::Null,
            ],
        ]
    );

    let right = cli.query("SELECT * FROM l RIGHT OUTER JOIN r ON l.id = r.l_id ORDER BY r.id");
    assert!(right.is_ok(), "RIGHT JOIN failed: {:?}", right.error_msg);
    assert_eq!(right.col_names(), vec!["id", "name", "id", "l_id", "val"]);
    assert_eq!(
        right.rows,
        vec![
            vec![
                WireValue::Int64(1),
                WireValue::Text("a".into()),
                WireValue::Int64(10),
                WireValue::Int64(1),
                WireValue::Int64(100),
            ],
            vec![
                WireValue::Int64(2),
                WireValue::Text("b".into()),
                WireValue::Int64(11),
                WireValue::Int64(2),
                WireValue::Int64(200),
            ],
            vec![
                WireValue::Null,
                WireValue::Null,
                WireValue::Int64(12),
                WireValue::Int64(4),
                WireValue::Int64(400),
            ],
        ]
    );

    drop(cli);
    server.shutdown();
}

#[test]
fn join_chained_multi_table() {
    let server = start_server("join_chain", 1);
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    assert!(
        cli.query("CREATE TABLE t1 (id BIGINT PRIMARY KEY, name TEXT)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE TABLE t2 (id BIGINT PRIMARY KEY, t1_id BIGINT, amount BIGINT)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE TABLE t3 (id BIGINT PRIMARY KEY, t2_id BIGINT, tag TEXT)")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO t1 (id, name) VALUES (1,'u1'),(2,'u2'),(3,'u3')")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO t2 (id, t1_id, amount) VALUES (10,1,50),(11,1,75),(12,2,20)")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO t3 (id, t2_id, tag) VALUES (100,10,'vip'),(101,12,'new')")
            .is_ok()
    );

    let rep = cli.query(
        "SELECT t1.id, t1.name, t2.id, t2.amount, t3.tag \
         FROM t1 JOIN t2 ON t1.id = t2.t1_id \
         LEFT JOIN t3 ON t2.id = t3.t2_id \
         ORDER BY t2.id",
    );
    assert!(rep.is_ok(), "chained JOIN failed: {:?}", rep.error_msg);
    assert_eq!(
        rep.rows,
        vec![
            vec![
                WireValue::Int64(1),
                WireValue::Text("u1".into()),
                WireValue::Int64(10),
                WireValue::Int64(50),
                WireValue::Text("vip".into()),
            ],
            vec![
                WireValue::Int64(1),
                WireValue::Text("u1".into()),
                WireValue::Int64(11),
                WireValue::Int64(75),
                WireValue::Null,
            ],
            vec![
                WireValue::Int64(2),
                WireValue::Text("u2".into()),
                WireValue::Int64(12),
                WireValue::Int64(20),
                WireValue::Text("new".into()),
            ],
        ]
    );

    drop(cli);
    server.shutdown();
}

#[test]
fn join_order_offset_limit() {
    let server = start_server("join_order_limit", 1);
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    assert!(
        cli.query("CREATE TABLE a (id BIGINT PRIMARY KEY, k BIGINT)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE TABLE b (id BIGINT PRIMARY KEY, k BIGINT, score BIGINT)")
            .is_ok()
    );

    let mut ins_a = String::from("INSERT INTO a (id, k) VALUES ");
    let mut ins_b = String::from("INSERT INTO b (id, k, score) VALUES ");
    for i in 1..=20i64 {
        if i > 1 {
            ins_a.push(',');
            ins_b.push(',');
        }
        write!(&mut ins_a, "({i},{i})").unwrap();
        write!(&mut ins_b, "({i},{i},{})", i * 10).unwrap();
    }
    assert!(cli.query(&ins_a).is_ok());
    assert!(cli.query(&ins_b).is_ok());

    let rep = cli.query(
        "SELECT a.id, b.score FROM a JOIN b ON a.k = b.k \
         ORDER BY b.score DESC LIMIT 3 OFFSET 2",
    );
    assert!(
        rep.is_ok(),
        "JOIN ORDER OFFSET LIMIT failed: {:?}",
        rep.error_msg
    );
    assert_eq!(
        rep.rows,
        vec![
            vec![WireValue::Int64(18), WireValue::Int64(180)],
            vec![WireValue::Int64(17), WireValue::Int64(170)],
            vec![WireValue::Int64(16), WireValue::Int64(160)],
        ]
    );

    let early = cli.query("SELECT a.id, b.score FROM a JOIN b ON a.k = b.k LIMIT 4");
    assert!(early.is_ok(), "JOIN LIMIT failed: {:?}", early.error_msg);
    assert_eq!(early.rows.len(), 4);
    for row in &early.rows {
        let (WireValue::Int64(id), WireValue::Int64(score)) = (&row[0], &row[1]) else {
            panic!("unexpected row: {row:?}");
        };
        assert_eq!(*score, id * 10);
    }

    drop(cli);
    server.shutdown();
}

#[test]
fn join_group_agg() {
    let server = start_server("join_agg", 1);
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    assert!(
        cli.query("CREATE TABLE dept (id BIGINT PRIMARY KEY, name TEXT)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE TABLE emp (id BIGINT PRIMARY KEY, dept_id BIGINT, sal BIGINT)")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO dept (id, name) VALUES (1,'eng'),(2,'ops')")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO emp (id, dept_id, sal) VALUES (1,1,100),(2,1,200),(3,1,300),(4,2,50),(5,2,150)")
            .is_ok()
    );

    let rep = cli.query(
        "SELECT dept.name, COUNT(*), SUM(emp.sal), AVG(emp.sal) \
         FROM dept JOIN emp ON dept.id = emp.dept_id \
         GROUP BY dept.name ORDER BY name",
    );
    assert!(rep.is_ok(), "JOIN GROUP BY failed: {:?}", rep.error_msg);
    assert_eq!(
        rep.rows,
        vec![
            vec![
                WireValue::Text("eng".into()),
                WireValue::Int64(3),
                WireValue::Int64(600),
                WireValue::Float64(200.0),
            ],
            vec![
                WireValue::Text("ops".into()),
                WireValue::Int64(2),
                WireValue::Int64(200),
                WireValue::Float64(100.0),
            ],
        ]
    );

    drop(cli);
    server.shutdown();
}

#[test]
fn join_null_keys() {
    let server = start_server("join_nulls", 1);
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    assert!(
        cli.query("CREATE TABLE nl (id BIGINT PRIMARY KEY, k BIGINT)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE TABLE nr (id BIGINT PRIMARY KEY, k BIGINT)")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO nl (id, k) VALUES (1,10),(2,NULL)")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO nr (id, k) VALUES (100,10),(101,NULL)")
            .is_ok()
    );

    let inner = cli.query("SELECT nl.id, nr.id FROM nl INNER JOIN nr ON nl.k = nr.k");
    assert!(
        inner.is_ok(),
        "NULL INNER JOIN failed: {:?}",
        inner.error_msg
    );
    assert_eq!(
        inner.rows,
        vec![vec![WireValue::Int64(1), WireValue::Int64(100)]]
    );

    let left = cli.query("SELECT nl.id, nr.id FROM nl LEFT JOIN nr ON nl.k = nr.k ORDER BY nl.id");
    assert!(left.is_ok(), "NULL LEFT JOIN failed: {:?}", left.error_msg);
    assert_eq!(
        left.rows,
        vec![
            vec![WireValue::Int64(1), WireValue::Int64(100)],
            vec![WireValue::Int64(2), WireValue::Null],
        ]
    );

    let right =
        cli.query("SELECT nl.id, nr.id FROM nl RIGHT JOIN nr ON nl.k = nr.k ORDER BY nr.id");
    assert!(
        right.is_ok(),
        "NULL RIGHT JOIN failed: {:?}",
        right.error_msg
    );
    assert_eq!(
        right.rows,
        vec![
            vec![WireValue::Int64(1), WireValue::Int64(100)],
            vec![WireValue::Null, WireValue::Int64(101)],
        ]
    );

    drop(cli);
    server.shutdown();
}

#[test]
fn join_composite_residual() {
    let server = start_server("join_comp_res", 1);
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    assert!(
        cli.query("CREATE TABLE a (id BIGINT PRIMARY KEY, k1 BIGINT, k2 TEXT, v BIGINT)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE TABLE b (id BIGINT PRIMARY KEY, k1 BIGINT, k2 TEXT, v BIGINT)")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO a (id, k1, k2, v) VALUES (1,1,'x',10),(2,1,'y',20),(3,2,'x',50)")
            .is_ok()
    );
    assert!(
        cli.query(
            "INSERT INTO b (id, k1, k2, v) VALUES (10,1,'x',5),(11,1,'x',25),(12,1,'y',30),(13,2,'x',40)"
        )
        .is_ok()
    );

    let inner = cli.query(
        "SELECT a.id, b.id FROM a JOIN b ON a.k1 = b.k1 AND a.k2 = b.k2 AND b.v > a.v \
         ORDER BY a.id, b.id",
    );
    assert!(
        inner.is_ok(),
        "composite INNER JOIN failed: {:?}",
        inner.error_msg
    );
    assert_eq!(
        inner.rows,
        vec![
            vec![WireValue::Int64(1), WireValue::Int64(11)],
            vec![WireValue::Int64(2), WireValue::Int64(12)],
        ]
    );

    let left = cli.query(
        "SELECT a.id, b.id FROM a LEFT JOIN b ON a.k1 = b.k1 AND a.k2 = b.k2 AND b.v > a.v \
         ORDER BY a.id, b.id",
    );
    assert!(
        left.is_ok(),
        "composite LEFT JOIN failed: {:?}",
        left.error_msg
    );
    assert_eq!(
        left.rows,
        vec![
            vec![WireValue::Int64(1), WireValue::Int64(11)],
            vec![WireValue::Int64(2), WireValue::Int64(12)],
            vec![WireValue::Int64(3), WireValue::Null],
        ]
    );

    drop(cli);
    server.shutdown();
}

#[test]
fn join_parallel_large() {
    let server = start_server("join_par", 4);
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    assert!(
        cli.query("CREATE TABLE probe (id BIGINT PRIMARY KEY, k BIGINT NOT NULL)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE TABLE dim (k BIGINT PRIMARY KEY, weight BIGINT NOT NULL)")
            .is_ok()
    );

    let mut dim_sql = String::with_capacity(4 * 1024);
    dim_sql.push_str("INSERT INTO dim (k, weight) VALUES ");
    for k in 0..100i64 {
        if k > 0 {
            dim_sql.push(',');
        }
        write!(&mut dim_sql, "({k},{})", k + 1).unwrap();
    }
    assert!(cli.query(&dim_sql).is_ok());

    const PROBE_ROWS: i64 = 5_000;
    const BATCH: i64 = 500;
    let mut expected_sum = 0i64;
    let mut sql = String::with_capacity(32 * 1024);
    for start in (1..=PROBE_ROWS).step_by(BATCH as usize) {
        sql.clear();
        sql.push_str("INSERT INTO probe (id, k) VALUES ");
        let end = (start + BATCH - 1).min(PROBE_ROWS);
        for id in start..=end {
            let k = id % 100;
            expected_sum += k + 1;
            if id > start {
                sql.push(',');
            }
            write!(&mut sql, "({id},{k})").unwrap();
        }
        let rep = cli.query(&sql);
        assert!(
            rep.is_ok(),
            "probe batch INSERT failed: {:?}",
            rep.error_msg
        );
    }

    let rep = cli.query("SELECT COUNT(*), SUM(dim.weight) FROM probe JOIN dim ON probe.k = dim.k");
    assert!(rep.is_ok(), "parallel JOIN failed: {:?}", rep.error_msg);
    assert_eq!(
        rep.rows,
        vec![vec![
            WireValue::Int64(PROBE_ROWS),
            WireValue::Int64(expected_sum),
        ]]
    );

    drop(cli);
    server.shutdown();
}

#[test]
fn join_explain_plans() {
    let server = start_server("join_explain", 1);
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    assert!(
        cli.query("CREATE TABLE p1 (id BIGINT PRIMARY KEY, k BIGINT)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE TABLE p2 (id BIGINT PRIMARY KEY, k BIGINT, v BIGINT)")
            .is_ok()
    );

    let stream_plan = explain_text(
        &cli.query("EXPLAIN SELECT p1.id, p2.v FROM p1 JOIN p2 ON p1.k = p2.k LIMIT 5"),
    );
    assert!(
        stream_plan.contains("HashJoin") && stream_plan.contains("sink=StreamChunks, limit=5"),
        "unexpected stream plan:\n{stream_plan}"
    );

    let ord_plan =
        explain_text(&cli.query(
            "EXPLAIN SELECT p1.id, p2.v FROM p1 JOIN p2 ON p1.k = p2.k ORDER BY p2.v LIMIT 5",
        ));
    assert!(
        ord_plan.contains("HashJoin") && ord_plan.contains("sink=OrderedMaterialize"),
        "unexpected ordered plan:\n{ord_plan}"
    );

    let agg_plan = explain_text(
        &cli.query("EXPLAIN SELECT p1.k, SUM(p2.v) FROM p1 JOIN p2 ON p1.k = p2.k GROUP BY p1.k"),
    );
    assert!(
        agg_plan.contains("HashJoin") && agg_plan.contains("sink=Aggregate"),
        "unexpected agg plan:\n{agg_plan}"
    );

    let right_plan = explain_text(
        &cli.query("EXPLAIN SELECT p1.id, p2.id FROM p1 RIGHT JOIN p2 ON p1.id = p2.id"),
    );
    assert!(
        right_plan.contains("CoLocatedJoin")
            && right_plan.contains("sink=StreamChunks")
            && right_plan.contains("Right, keys=1, build=Right")
            && right_plan.contains("cols=1"),
        "unexpected right co-located plan:\n{right_plan}"
    );

    drop(cli);
    server.shutdown();
}
