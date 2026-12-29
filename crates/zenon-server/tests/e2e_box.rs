mod common;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

use common::{temp_data_dir, test_wal_config};
use zenon_client::{ClientConfig, WireValue, ZenonConn};
use zenon_server::{AuthMode, NodeId, ServerConfig, ZenonServer};

fn start_box_server(dir: std::path::PathBuf) -> (ZenonServer, SocketAddr) {
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir,
        cores: 1,
        wal_config: test_wal_config(),
        auth: AuthMode::Trust,
        node_id: NodeId(1),
        ..ServerConfig::default()
    };
    let server = ZenonServer::start(cfg).expect("start server");
    let addr = server.listen_addr();
    (server, addr)
}

fn connect_sdk(addr: SocketAddr, ns_name: &str, producer_id: &str) -> ZenonConn {
    let cfg = ClientConfig {
        addr: addr.to_string(),
        ns_name: if ns_name.is_empty() {
            "default".into()
        } else {
            ns_name.to_owned()
        },
        user: "zenon".into(),
        producer_id: producer_id.to_owned(),
        ..ClientConfig::default()
    };
    ZenonConn::connect(&cfg).expect("sdk connect")
}

/// Guards many-to-many Box rules, DAG cycle rejection, DEDUP key idempotency,
/// transaction rollback atomicity, CTE POP/INSERT, prepared PUSH, and AS JSON debug view.
#[test]
fn box_rules_cte() {
    let dir = temp_data_dir("box_rules");
    let (server, addr) = start_box_server(dir.clone());
    let mut c = connect_sdk(addr, "", "admin");

    c.query("CREATE TABLE orders (id BIGINT PRIMARY KEY, amount BIGINT)")
        .unwrap();
    c.query("CREATE TABLE payments (id BIGINT PRIMARY KEY, ref TEXT)")
        .unwrap();
    c.query("CREATE TABLE mirror_orders (id BIGINT PRIMARY KEY, amount BIGINT)")
        .unwrap();
    c.query("CREATE TABLE audit (id BIGINT PRIMARY KEY, body BYTES)")
        .unwrap();

    assert!(c.query("CREATE BOX bad_box").is_err());
    c.query("CREATE BOX events_box RETENTION '24h' DEDUP")
        .unwrap();
    c.query("CREATE BOX inbox_box RETENTION '1h' DEDUP")
        .unwrap();
    c.query("CREATE BOX cte_box RETENTION '24h'").unwrap();

    c.query(
        "CREATE BOX RULE r_orders WHEN TABLE orders ON INSERT, UPDATE PUSH INTO events_box KEY id",
    )
    .unwrap();
    c.query("CREATE BOX RULE r_payments WHEN TABLE payments ON INSERT PUSH INTO events_box KEY id")
        .unwrap();
    c.query(
        "CREATE BOX RULE r_inbox WHEN BOX inbox_box ON PUSH APPLY INTO TABLE mirror_orders ON CONFLICT DO NOTHING CONSUME",
    )
    .unwrap();

    let cycle_err = c
        .query("CREATE BOX RULE r_cycle WHEN BOX events_box ON PUSH APPLY INTO TABLE orders")
        .unwrap_err();
    assert!(
        cycle_err.to_string().contains("cycle"),
        "expected DAG cycle error, got: {cycle_err}"
    );

    let tx_rb = c.begin_tx().unwrap();
    c.query_tx(tx_rb, "INSERT INTO orders VALUES (99, 999)")
        .unwrap();
    c.rollback_tx(tx_rb).unwrap();
    assert!(
        c.query("BOX PEEK events_box LIMIT 10")
            .unwrap()
            .rows
            .is_empty()
    );

    c.query("INSERT INTO orders VALUES (1, 250)").unwrap();
    c.query("INSERT INTO payments VALUES (2, 'paid')").unwrap();

    let peek_raw = c.query("BOX PEEK events_box LIMIT 10").unwrap();
    assert_eq!(peek_raw.rows.len(), 2);
    let WireValue::Bytes(ref raw_order_tuple) = peek_raw.rows[0][2] else {
        panic!("expected raw bytes tuple payload");
    };

    let peek_json = c.query("BOX PEEK events_box LIMIT 10 AS JSON").unwrap();
    assert_eq!(peek_json.rows.len(), 2);
    let WireValue::Text(ref json_str) = peek_json.rows[0][2] else {
        panic!("expected json debug string");
    };
    assert!(json_str.contains("\"id\":1") && json_str.contains("\"amount\":250"));

    let seq_in = c.box_push("inbox_box", b"ord-1", raw_order_tuple).unwrap();
    assert!(seq_in >= 1);
    let seq_dup = c.box_push("inbox_box", b"ord-1", raw_order_tuple).unwrap();
    assert_eq!(seq_dup, 0, "duplicate key must be ignored by DEDUP");
    assert!(
        c.query("BOX PEEK inbox_box LIMIT 10")
            .unwrap()
            .rows
            .is_empty(),
        "CONSUME rule must ack inbox entry atomically"
    );
    let mirrored = c.query("SELECT id, amount FROM mirror_orders").unwrap();
    assert_eq!(
        mirrored.rows,
        vec![vec![WireValue::Int64(1), WireValue::Int64(250)]]
    );

    c.box_push("cte_box", b"k1", b"\xDE\xAD").unwrap();
    c.box_push("cte_box", b"k2", b"\xBE\xEF").unwrap();
    let cte_res = c
        .query(
            "WITH b AS (BOX POP cte_box LIMIT 2), \
             ins AS (INSERT INTO audit (id, body) SELECT seq, payload FROM b RETURNING id) \
             SELECT id FROM ins",
        )
        .unwrap();
    assert_eq!(cte_res.rows.len(), 2);
    assert!(
        c.query("BOX PEEK cte_box LIMIT 10")
            .unwrap()
            .rows
            .is_empty()
    );
    let audit_rows = c.query("SELECT id, body FROM audit ORDER BY id").unwrap();
    assert_eq!(audit_rows.rows[0][1], WireValue::Bytes(vec![0xDE, 0xAD]));
    assert_eq!(audit_rows.rows[1][1], WireValue::Bytes(vec![0xBE, 0xEF]));

    let explain = c
        .query("EXPLAIN BOX PUSH cte_box KEY $1 PAYLOAD $2")
        .unwrap();
    assert!(
        explain
            .rows
            .iter()
            .any(|r| matches!(r.first(), Some(WireValue::Text(s)) if s.contains("BoxOp::Push")))
    );
    let prep = c.prepare("BOX PUSH cte_box KEY $1 PAYLOAD $2").unwrap();
    let p1 = c
        .exec_prepared(
            prep.stmt_id,
            &[
                WireValue::Text("pk3".into()),
                WireValue::Bytes(vec![0xCA, 0xFE]),
            ],
        )
        .unwrap();
    assert_eq!(p1.rows, vec![vec![WireValue::Int64(3)]]);

    let direct_dml = c
        .query(
            "WITH popped AS (BOX POP cte_box LIMIT 1) \
             INSERT INTO audit (id, body) SELECT seq, payload FROM popped",
        )
        .unwrap();
    assert_eq!(direct_dml.rows_affected, 1);
    assert_eq!(direct_dml.tag, "INSERT 0 1");
    let audit_after = c.query("SELECT id, body FROM audit ORDER BY id").unwrap();
    assert_eq!(audit_after.rows.len(), 3);
    assert_eq!(audit_after.rows[2][1], WireValue::Bytes(vec![0xCA, 0xFE]));

    c.query("DROP TABLE payments").unwrap();
    let boxes = c.query("SHOW BOXES").unwrap();
    assert_eq!(boxes.rows.len(), 3, "dropping table must not drop boxes");

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Guards exclusive 1-of-N Box watch delivery (zero fan-out), normal query multiplexing
/// on active watch connections, and automatic redelivery of unacked entries on watcher disconnect.
#[test]
fn box_watch_redelivery() {
    let dir = temp_data_dir("box_watch");
    let (server, addr) = start_box_server(dir.clone());

    let mut producer = connect_sdk(addr, "", "producer-0");
    producer
        .query("CREATE BOX jobs_box RETENTION '1h'")
        .unwrap();

    let mut w1 = connect_sdk(addr, "", "worker-1");
    let mut w2 = connect_sdk(addr, "", "worker-2");
    let h1 = w1.box_watch_open("jobs_box", 4, 2_000).unwrap();
    let h2 = w2.box_watch_open("jobs_box", 4, 2_000).unwrap();
    assert_eq!(h1.box_id, h2.box_id);

    for i in 0..6u8 {
        let payload = vec![0xAA, i, 0x55];
        producer
            .box_push("jobs_box", &[b'k', b'0' + i], &payload)
            .unwrap();
    }

    let q_res = w1.query("SELECT 123").unwrap();
    assert_eq!(q_res.rows, vec![vec![WireValue::Int64(123)]]);

    let mut seen_w1 = Vec::new();
    let mut seen_w2 = Vec::new();
    while let Some((sid, ev)) = w1.next_box_event(Some(Duration::from_millis(80))).unwrap() {
        assert_eq!(sid, h1.stream_id);
        assert_eq!(ev.payload.len(), 3);
        assert_eq!(ev.payload[0], 0xAA);
        seen_w1.push(ev.seq);
    }
    while let Some((sid, ev)) = w2.next_box_event(Some(Duration::from_millis(80))).unwrap() {
        assert_eq!(sid, h2.stream_id);
        assert_eq!(ev.payload.len(), 3);
        assert_eq!(ev.payload[0], 0xAA);
        seen_w2.push(ev.seq);
    }

    assert!(!seen_w1.is_empty() && !seen_w2.is_empty());
    assert_eq!(seen_w1.len() + seen_w2.len(), 6);
    let union: HashSet<u64> = seen_w1.iter().chain(seen_w2.iter()).copied().collect();
    assert_eq!(union.len(), 6, "1-of-N delivery must have zero fan-out");

    w2.box_ack(h2.box_id, &seen_w2).unwrap();
    drop(w1);

    let mut redelivered = HashSet::new();
    while redelivered.len() < seen_w1.len() {
        let Some((sid, ev)) = w2.next_box_event(Some(Duration::from_secs(2))).unwrap() else {
            break;
        };
        assert_eq!(sid, h2.stream_id);
        redelivered.insert(ev.seq);
    }
    let expected_redeliv: HashSet<u64> = seen_w1.into_iter().collect();
    assert_eq!(
        redelivered, expected_redeliv,
        "unacked events from disconnected watcher must redeliver to live watcher"
    );
    let seqs: Vec<u64> = redelivered.into_iter().collect();
    w2.box_ack(h2.box_id, &seqs).unwrap();
    w2.box_watch_close(h2).unwrap();

    assert!(
        producer
            .query("BOX PEEK jobs_box LIMIT 10")
            .unwrap()
            .rows
            .is_empty()
    );

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Guards Box WAL durability across full server restart and strict cross-namespace Box isolation.
#[test]
fn box_wal_durability() {
    let dir = temp_data_dir("box_durability");
    {
        let (server, addr) = start_box_server(dir.clone());
        let mut sys = connect_sdk(addr, "system", "sys-admin");
        sys.query("CREATE NAMESPACE ns_a").unwrap();
        sys.query("CREATE NAMESPACE ns_b").unwrap();

        let mut ca = connect_sdk(addr, "ns_a", "prod-a");
        let mut cb = connect_sdk(addr, "ns_b", "prod-b");
        ca.query("CREATE BOX durable_box RETENTION '3d' DEDUP")
            .unwrap();
        cb.query("CREATE BOX durable_box RETENTION '3d'").unwrap();

        let s1 = ca.box_push("durable_box", b"k1", b"\x01\x02").unwrap();
        let s2 = ca.box_push("durable_box", b"k2", b"\x03\x04").unwrap();
        assert_eq!(s1, 1);
        assert_eq!(s2, 2);
        ca.query("BOX ACK durable_box SEQ 1").unwrap();

        cb.box_push("durable_box", b"b1", b"\xFF").unwrap();
        server.shutdown();
    }

    {
        let (server, addr) = start_box_server(dir.clone());
        let mut ca = connect_sdk(addr, "ns_a", "prod-a");
        let mut cb = connect_sdk(addr, "ns_b", "prod-b");

        let rows_a = ca.query("BOX PEEK durable_box LIMIT 10").unwrap().rows;
        assert_eq!(rows_a.len(), 1);
        assert_eq!(rows_a[0][0], WireValue::Int64(2));
        assert_eq!(rows_a[0][1], WireValue::Bytes(b"k2".to_vec()));
        assert_eq!(rows_a[0][2], WireValue::Bytes(vec![0x03, 0x04]));

        assert_eq!(
            ca.box_push("durable_box", b"k2", b"dup").unwrap(),
            0,
            "DEDUP must survive WAL recovery"
        );

        let rows_b = cb.query("BOX PEEK durable_box LIMIT 10").unwrap().rows;
        assert_eq!(rows_b.len(), 1);
        assert_eq!(rows_b[0][2], WireValue::Bytes(vec![0xFF]));

        server.shutdown();
    }

    let _ = std::fs::remove_dir_all(&dir);
}
