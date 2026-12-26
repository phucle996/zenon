use std::env;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use zenon_client::{
    ClientConfig, NotifyFrame, SDK_VERSION, WatchFrame, WatchOpenOptions, WatchOpenOutcome,
    WireValue, ZenonError, ZenonPool,
};
use zenon_core::{UlidGen, Uuid7Gen};

#[test]
fn live_e2e() {
    let Ok(addr) = env::var("ZENON_ADDR") else {
        return;
    };
    assert_eq!(SDK_VERSION, "0.3.0");

    let ns_name = env::var("ZENON_NS").unwrap_or_else(|_| "default".into());
    let user = env::var("ZENON_USER").unwrap_or_else(|_| "zenon".into());
    let password = env::var("ZENON_PASSWORD").ok().filter(|s| !s.is_empty());

    let cfg = ClientConfig {
        addr: addr.clone(),
        ns_name: ns_name.clone(),
        user,
        password,
        producer_id: "sdk-rust-live".into(),
        max_conns: 8,
        ..ClientConfig::default()
    };
    let pool = Arc::new(ZenonPool::connect(cfg).unwrap());
    pool.ping().unwrap();

    pool.query(
        "CREATE TABLE IF NOT EXISTS sdk_rust_items (
            id BIGSERIAL PRIMARY KEY,
            sf SNOWFLAKE NOT NULL,
            u7 UUID7 NOT NULL,
            u4 UUID4 NOT NULL,
            ul ULID NOT NULL,
            active BOOLEAN NOT NULL,
            score DOUBLE PRECISION,
            label TEXT NOT NULL,
            raw BYTEA
        )",
    )
    .unwrap();
    pool.query(
        "CREATE TABLE IF NOT EXISTS sdk_rust_audit (
            id BIGSERIAL PRIMARY KEY,
            item_id BIGINT NOT NULL,
            kind TEXT NOT NULL
        )",
    )
    .unwrap();
    pool.query(
        "CREATE TABLE IF NOT EXISTS sdk_rust_likes (
            item_id BIGINT NOT NULL,
            username TEXT NOT NULL,
            PRIMARY KEY (item_id, username)
        )",
    )
    .unwrap();

    let u7_param = Uuid7Gen::next_id();
    let ul_param = UlidGen::next_id();
    let ins_res = pool
        .query_params(
            "INSERT INTO sdk_rust_items (sf, u7, u4, ul, active, score, label, raw)
             VALUES (SNOWFLAKE(), $1, UUID4(), $2, $3, $4, $5, $6)
             RETURNING id, sf, u7, u4, ul, active, score, label, raw",
            &[
                WireValue::Uuid(u7_param),
                WireValue::Ulid(ul_param),
                WireValue::Bool(true),
                WireValue::Float64(42.5),
                WireValue::Text("alpha".into()),
                WireValue::Bytes(b"\x01\x02\x03".to_vec()),
            ],
        )
        .unwrap();
    assert_eq!(ins_res.rows.len(), 1);
    let item_id = ins_res.get_i64(0, 0).unwrap().unwrap();
    assert!(item_id >= 1);
    assert!(ins_res.get_i64(0, 1).unwrap().unwrap() > 0);
    assert_eq!(ins_res.get_uuid(0, 2).unwrap(), Some(u7_param));
    assert!(ins_res.get_uuid(0, 3).unwrap().is_some());
    assert_eq!(ins_res.get_ulid(0, 4).unwrap(), Some(ul_param));
    assert_eq!(ins_res.get_bool(0, 5).unwrap(), Some(true));
    assert_eq!(ins_res.get_f64(0, 6).unwrap(), Some(42.5));
    assert_eq!(ins_res.get_str(0, 7).unwrap().as_deref(), Some("alpha"));
    assert_eq!(ins_res.get_bytes(0, 8).unwrap(), Some(&[1u8, 2, 3][..]));
    assert!(!ins_res.raw_chunks.is_empty());
    assert!(!ins_res.raw_chunks[0].bytes.is_empty());

    let stmt = pool
        .prepare("SELECT id, label, score FROM sdk_rust_items WHERE id = $1")
        .unwrap();
    let sel_res = pool
        .exec_prepared(&stmt, &[WireValue::Int64(item_id)])
        .unwrap();
    assert_eq!(sel_res.get_str(0, 1).unwrap().as_deref(), Some("alpha"));

    let null_res = pool
        .query_params(
            "INSERT INTO sdk_rust_items (sf, u7, u4, ul, active, score, label, raw)
             VALUES (SNOWFLAKE(), UUID7(), UUID4(), ULID(), FALSE, $1, $2, $3)
             RETURNING id, score, raw",
            &[
                WireValue::Null,
                WireValue::Text("nullable".into()),
                WireValue::Null,
            ],
        )
        .unwrap();
    assert!(null_res.is_null(0, 1).unwrap());
    assert!(null_res.is_null(0, 2).unwrap());

    let wcte_res = pool
        .query_params(
            "WITH ins AS (
                INSERT INTO sdk_rust_items (sf, u7, u4, ul, active, score, label, raw)
                VALUES (SNOWFLAKE(), UUID7(), UUID4(), ULID(), TRUE, 9.5, $1, NULL)
                RETURNING id, label
             ), aud AS (
                INSERT INTO sdk_rust_audit (item_id, kind)
                SELECT id, 'created' FROM ins RETURNING id
             )
             SELECT id, label FROM ins",
            &[WireValue::Text("wcte_post".into())],
        )
        .unwrap();
    let wcte_id = wcte_res.get_i64(0, 0).unwrap().unwrap();
    assert_eq!(
        wcte_res.get_str(0, 1).unwrap().as_deref(),
        Some("wcte_post")
    );
    let aud_cnt = pool
        .query_params(
            "SELECT COUNT(*) FROM sdk_rust_audit WHERE item_id = $1",
            &[WireValue::Int64(wcte_id)],
        )
        .unwrap();
    assert_eq!(aud_cnt.get_i64(0, 0).unwrap(), Some(1));

    let toggle_sql = "WITH del AS (
            DELETE FROM sdk_rust_likes WHERE item_id = $1 AND username = $2 RETURNING item_id
        ), ins AS (
            INSERT INTO sdk_rust_likes (item_id, username)
            SELECT $1, $2 WHERE NOT EXISTS (SELECT 1 FROM del) RETURNING item_id
        ), aud AS (
            INSERT INTO sdk_rust_audit (item_id, kind)
            SELECT item_id, 'like' FROM ins RETURNING id
        )
        SELECT EXISTS (SELECT 1 FROM ins) AS liked";
    let t1 = pool
        .query_params(
            toggle_sql,
            &[WireValue::Int64(wcte_id), WireValue::Text("alice".into())],
        )
        .unwrap();
    assert_eq!(t1.get_bool(0, 0).unwrap(), Some(true));
    let t2 = pool
        .query_params(
            toggle_sql,
            &[WireValue::Int64(wcte_id), WireValue::Text("alice".into())],
        )
        .unwrap();
    assert_eq!(t2.get_bool(0, 0).unwrap(), Some(false));
    let like_aud = pool
        .query_params(
            "SELECT COUNT(*) FROM sdk_rust_audit WHERE item_id = $1 AND kind = 'like'",
            &[WireValue::Int64(wcte_id)],
        )
        .unwrap();
    assert_eq!(like_aud.get_i64(0, 0).unwrap(), Some(1));

    {
        let mut tx = pool.begin_tx().unwrap();
        let rb = tx
            .query_params(
                "INSERT INTO sdk_rust_audit (item_id, kind) VALUES ($1, $2) RETURNING id",
                &[WireValue::Int64(wcte_id), WireValue::Text("rb".into())],
            )
            .unwrap();
        assert_eq!(rb.rows.len(), 1);
        tx.rollback().unwrap();
    }
    let rb_cnt = pool
        .query_params(
            "SELECT COUNT(*) FROM sdk_rust_audit WHERE kind = $1",
            &[WireValue::Text("rb".into())],
        )
        .unwrap();
    assert_eq!(rb_cnt.get_i64(0, 0).unwrap(), Some(0));

    {
        let mut tx = pool.begin_tx().unwrap();
        tx.query_params(
            "INSERT INTO sdk_rust_audit (item_id, kind) VALUES ($1, $2)",
            &[WireValue::Int64(wcte_id), WireValue::Text("cm".into())],
        )
        .unwrap();
        tx.commit().unwrap();
    }
    let cm_cnt = pool
        .query_params(
            "SELECT COUNT(*) FROM sdk_rust_audit WHERE kind = $1",
            &[WireValue::Text("cm".into())],
        )
        .unwrap();
    assert_eq!(cm_cnt.get_i64(0, 0).unwrap(), Some(1));

    if let (Ok(ro_user), Ok(ro_pass)) = (env::var("ZENON_RO_USER"), env::var("ZENON_RO_PASSWORD")) {
        let ro_pool = ZenonPool::connect(ClientConfig {
            addr,
            ns_name,
            user: ro_user,
            password: Some(ro_pass),
            producer_id: "sdk-rust-live-ro".into(),
            max_conns: 2,
            ..ClientConfig::default()
        })
        .unwrap();
        let err = ro_pool
            .query("INSERT INTO sdk_rust_audit (item_id, kind) VALUES (1, 'deny')")
            .unwrap_err();
        match err {
            ZenonError::AuthFailed(msg) => assert!(msg.contains("42501")),
            other => panic!("expected permission denied, got {other:?}"),
        }
        ro_pool.close();
    }

    let handles: Vec<_> = (0..8)
        .map(|tid| {
            let p = Arc::clone(&pool);
            thread::spawn(move || {
                for i in 0..10 {
                    let r = p
                        .query_params(
                            "INSERT INTO sdk_rust_audit (item_id, kind) VALUES ($1, $2) RETURNING id",
                            &[
                                WireValue::Int64(tid * 100 + i),
                                WireValue::Text("conc".into()),
                            ],
                        )
                        .unwrap();
                    assert_eq!(r.rows.len(), 1);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    let mut listener = pool.open_listen("rust_sdk_ch", None).unwrap();
    {
        let mut tx = pool.begin_tx().unwrap();
        tx.notify("rust_sdk_ch", b"aborted").unwrap();
        tx.rollback().unwrap();
    }
    {
        let mut tx = pool.begin_tx().unwrap();
        tx.notify("rust_sdk_ch", b"committed_rust").unwrap();
        tx.commit().unwrap();
    }
    let frame = listener
        .next_notify(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("notify event");
    match frame {
        NotifyFrame::Push(p) => {
            assert_eq!(p.payload, b"committed_rust");
            assert_eq!(p.producer.as_str(), pool.producer_id());
        }
        other => panic!("unexpected notify frame: {other:?}"),
    }
    listener.close();

    let mut watch = pool
        .open_watch(WatchOpenOptions::table("sdk_rust_items"))
        .unwrap();
    assert_eq!(watch.outcome(), WatchOpenOutcome::Fresh);
    pool.query_params(
        "INSERT INTO sdk_rust_items (sf, u7, u4, ul, active, score, label, raw)
         VALUES (SNOWFLAKE(), UUID7(), UUID4(), ULID(), TRUE, 7.0, $1, NULL)",
        &[WireValue::Text("watch_ev1".into())],
    )
    .unwrap();
    let lsn1 = match watch
        .next_event(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("watch event 1")
    {
        WatchFrame::Event(e) => {
            assert_eq!(e.producer.as_str(), pool.producer_id());
            e.lsn.0
        }
        other => panic!("unexpected watch frame: {other:?}"),
    };
    watch.ack(lsn1).unwrap();
    watch.close();
    let conc_cnt = pool
        .query("SELECT COUNT(*) FROM sdk_rust_audit WHERE kind = 'conc'")
        .unwrap();
    assert_eq!(conc_cnt.get_i64(0, 0).unwrap(), Some(80));

    let sqli_label = "'; DROP TABLE sdk_rust_items; --";
    let sqli_ins = pool
        .query_params(
            "INSERT INTO sdk_rust_items (sf, u7, u4, ul, active, score, label, raw)
             VALUES (SNOWFLAKE(), UUID7(), UUID4(), ULID(), TRUE, 1.0, $1, NULL)
             RETURNING id, label",
            &[WireValue::Text(sqli_label.into())],
        )
        .unwrap();
    assert_eq!(sqli_ins.get_str(0, 1).unwrap().as_deref(), Some(sqli_label));

    let taut = pool
        .query_params(
            "SELECT id FROM sdk_rust_items WHERE label = $1",
            &[WireValue::Text("alpha' OR '1'='1".into())],
        )
        .unwrap();
    assert_eq!(taut.rows.len(), 0);

    let stacked = pool.query("SELECT 1; DROP TABLE sdk_rust_items");
    assert!(matches!(stacked, Err(ZenonError::InvalidSql(_))));
    let still_there = pool.query("SELECT COUNT(*) FROM sdk_rust_items").unwrap();
    assert!(still_there.get_i64(0, 0).unwrap().unwrap() >= 3);
    pool.close();
}
