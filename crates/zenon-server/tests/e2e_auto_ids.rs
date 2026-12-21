mod common;

use std::collections::HashSet;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use common::{Znw1Client, temp_data_dir, test_wal_config};
use zenon_core::{format_ulid_string, format_uuid_string, parse_ulid_str, parse_uuid_str};
use zenon_server::{AuthMode, NodeId, ServerConfig, ZenonServer};
use zenon_transport::{WireColType, WireValue};

static AUTO_ID_TEST_LOCK: Mutex<()> = Mutex::new(());

struct CapturedItemRow {
    id: i64,
    sf: i64,
    u7: [u8; 16],
    u4: [u8; 16],
    ul: [u8; 16],
    label: String,
}

struct SavedLedgerRow {
    id: i64,
    u7: [u8; 16],
    u4: [u8; 16],
    ul: [u8; 16],
    label: String,
}

fn start_server(data_dir: std::path::PathBuf, node_id: u32, cores: usize) -> ZenonServer {
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir,
        cores,
        auth: AuthMode::Trust,
        wal_config: test_wal_config(),
        node_id: NodeId(node_id),
        ..ServerConfig::default()
    };
    ZenonServer::start(cfg).expect("server start failed")
}

#[test]
fn e2e_all_five_auto_id_types_and_returning() {
    let _guard = AUTO_ID_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let data_dir = temp_data_dir("auto_ids_five");
    let expected_node_id = 317u32;
    let server = start_server(data_dir.clone(), expected_node_id, 1);
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    let ddl = cli.query(
        "CREATE TABLE items (\
            id BIGSERIAL PRIMARY KEY, \
            sf SNOWFLAKE, \
            u7 UUID7, \
            u4 UUID4, \
            ul ULID, \
            label TEXT\
        )",
    );
    assert!(ddl.is_ok(), "CREATE TABLE failed: {:?}", ddl.error_msg);

    let mut prev_sf = 0i64;
    let mut prev_u7 = [0u8; 16];
    let mut prev_ul = [0u8; 16];
    let mut prev_ul_str = String::new();
    let mut u4_set: HashSet<[u8; 16]> = HashSet::new();
    let mut captured: Vec<CapturedItemRow> = Vec::new();

    for i in 1..=10i64 {
        let sql = format!(
            "INSERT INTO items (label) VALUES ('item-{i}') RETURNING id, sf, u7, u4, ul, label"
        );
        let rep = cli.query(&sql);
        assert!(rep.is_ok(), "INSERT RETURNING failed: {:?}", rep.error_msg);
        assert_eq!(rep.rows.len(), 1);
        assert_eq!(
            rep.columns.iter().map(|c| c.col_type).collect::<Vec<_>>(),
            vec![
                WireColType::Int64,
                WireColType::Int64,
                WireColType::Uuid,
                WireColType::Uuid,
                WireColType::Ulid,
                WireColType::Text,
            ]
        );

        let row = &rep.rows[0];
        let WireValue::Int64(id) = row[0] else {
            panic!("expected Int64 id, got {:?}", row[0]);
        };
        let WireValue::Int64(sf) = row[1] else {
            panic!("expected Int64 sf, got {:?}", row[1]);
        };
        let WireValue::Uuid(u7) = row[2] else {
            panic!("expected Uuid u7, got {:?}", row[2]);
        };
        let WireValue::Uuid(u4) = row[3] else {
            panic!("expected Uuid u4, got {:?}", row[3]);
        };
        let WireValue::Ulid(ul) = row[4] else {
            panic!("expected Ulid ul, got {:?}", row[4]);
        };
        let WireValue::Text(ref label) = row[5] else {
            panic!("expected Text label, got {:?}", row[5]);
        };

        assert_eq!(id, i);
        assert_eq!(label, &format!("item-{i}"));
        assert!(sf > prev_sf, "snowflake must strictly increase");
        assert_eq!(
            ((sf as u64) >> 12) & 0x03FF,
            u64::from(expected_node_id & 0x03FF),
            "snowflake node_id mismatch"
        );
        assert_eq!(u7[6] >> 4, 7, "u7 must be UUID version 7");
        assert_eq!(u7[8] >> 6, 0b10, "u7 must have RFC 4122 variant");
        if i > 1 {
            assert!(u7 > prev_u7, "u7 must increase chronologically");
        }
        assert_eq!(u4[6] >> 4, 4, "u4 must be UUID version 4");
        assert_eq!(u4[8] >> 6, 0b10, "u4 must have RFC 4122 variant");
        assert!(u4_set.insert(u4), "u4 must be unique");

        let ul_str = format_ulid_string(&ul);
        assert_eq!(ul_str.len(), 26);
        assert_eq!(parse_ulid_str(&ul_str), Some(ul));
        if i > 1 {
            assert!(ul > prev_ul, "ulid bytes must increase chronologically");
            assert!(
                ul_str > prev_ul_str,
                "ulid string must increase chronologically"
            );
        }

        prev_sf = sf;
        prev_u7 = u7;
        prev_ul = ul;
        prev_ul_str = ul_str;
        captured.push(CapturedItemRow {
            id,
            sf,
            u7,
            u4,
            ul,
            label: label.clone(),
        });
    }

    let scalar = cli.query("SELECT SNOWFLAKE(), UUID7(), UUID4(), ULID()");
    assert!(
        scalar.is_ok(),
        "scalar auto-ID SELECT failed: {:?}",
        scalar.error_msg
    );
    assert_eq!(scalar.rows.len(), 1);
    let WireValue::Int64(sc_sf) = scalar.rows[0][0] else {
        panic!("expected Int64 from SNOWFLAKE()");
    };
    let WireValue::Uuid(sc_u7) = scalar.rows[0][1] else {
        panic!("expected Uuid from UUID7()");
    };
    let WireValue::Uuid(sc_u4) = scalar.rows[0][2] else {
        panic!("expected Uuid from UUID4()");
    };
    let WireValue::Ulid(sc_ul) = scalar.rows[0][3] else {
        panic!("expected Ulid from ULID()");
    };
    assert_eq!(
        ((sc_sf as u64) >> 12) & 0x03FF,
        u64::from(expected_node_id & 0x03FF)
    );
    assert_eq!(sc_u7[6] >> 4, 7);
    assert_eq!(sc_u4[6] >> 4, 4);
    assert_eq!(format_ulid_string(&sc_ul).len(), 26);

    let explicit_u7_str = "01941234-5678-7abc-8def-0123456789ab";
    let explicit_u4_str = "550e8400-e29b-41d4-a716-446655440000";
    let explicit_ul_str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let explicit_u7 = parse_uuid_str(explicit_u7_str).unwrap();
    let explicit_u4 = parse_uuid_str(explicit_u4_str).unwrap();
    let explicit_ul = parse_ulid_str(explicit_ul_str).unwrap();

    let exp_ins = cli.query(&format!(
        "INSERT INTO items (u7, u4, ul, label) VALUES ('{explicit_u7_str}', '{explicit_u4_str}', '{explicit_ul_str}', 'explicit') RETURNING id, u7, u4, ul"
    ));
    assert!(
        exp_ins.is_ok(),
        "explicit UUID/ULID insert failed: {:?}",
        exp_ins.error_msg
    );
    assert_eq!(exp_ins.rows[0][0], WireValue::Int64(11));
    assert_eq!(exp_ins.rows[0][1], WireValue::Uuid(explicit_u7));
    assert_eq!(exp_ins.rows[0][2], WireValue::Uuid(explicit_u4));
    assert_eq!(exp_ins.rows[0][3], WireValue::Ulid(explicit_ul));

    let lit_lookup = cli.query(&format!(
        "SELECT id, label FROM items WHERE u7 = '{explicit_u7_str}'"
    ));
    assert!(
        lit_lookup.is_ok(),
        "WHERE u7 failed: {:?}",
        lit_lookup.error_msg
    );
    assert_eq!(lit_lookup.rows.len(), 1);
    assert_eq!(lit_lookup.rows[0][0], WireValue::Int64(11));
    assert_eq!(lit_lookup.rows[0][1], WireValue::Text("explicit".into()));

    let prep_u7 = cli
        .prepare("SELECT id, label FROM items WHERE u7 = $1")
        .expect("prepare u7 lookup failed");
    let by_text = cli.exec_prepared(
        prep_u7.stmt_id,
        &[WireValue::Text(explicit_u7_str.to_owned())],
    );
    assert!(
        by_text.is_ok(),
        "prepared text UUID lookup failed: {:?}",
        by_text.error_msg
    );
    assert_eq!(by_text.rows.len(), 1);
    assert_eq!(by_text.rows[0][0], WireValue::Int64(11));

    let by_bin = cli.exec_prepared(prep_u7.stmt_id, &[WireValue::Uuid(explicit_u7)]);
    assert!(
        by_bin.is_ok(),
        "prepared binary UUID lookup failed: {:?}",
        by_bin.error_msg
    );
    assert_eq!(by_bin.rows.len(), 1);
    assert_eq!(by_bin.rows[0][0], WireValue::Int64(11));

    let prep_ul = cli
        .prepare("SELECT id, label FROM items WHERE ul = $1")
        .expect("prepare ul lookup failed");
    let ul_by_text = cli.exec_prepared(
        prep_ul.stmt_id,
        &[WireValue::Text(explicit_ul_str.to_owned())],
    );
    assert!(
        ul_by_text.is_ok(),
        "prepared text ULID lookup failed: {:?}",
        ul_by_text.error_msg
    );
    assert_eq!(ul_by_text.rows.len(), 1);
    assert_eq!(ul_by_text.rows[0][0], WireValue::Int64(11));

    let ul_by_bin = cli.exec_prepared(prep_ul.stmt_id, &[WireValue::Ulid(explicit_ul)]);
    assert!(
        ul_by_bin.is_ok(),
        "prepared binary ULID lookup failed: {:?}",
        ul_by_bin.error_msg
    );
    assert_eq!(ul_by_bin.rows.len(), 1);
    assert_eq!(ul_by_bin.rows[0][0], WireValue::Int64(11));

    let all_rows = cli.query("SELECT id, sf, u7, u4, ul, label FROM items ORDER BY id");
    assert!(
        all_rows.is_ok(),
        "columnar SELECT failed: {:?}",
        all_rows.error_msg
    );
    assert_eq!(all_rows.rows.len(), 11);
    for (idx, row) in captured.iter().enumerate() {
        assert_eq!(all_rows.rows[idx][0], WireValue::Int64(row.id));
        assert_eq!(all_rows.rows[idx][1], WireValue::Int64(row.sf));
        assert_eq!(all_rows.rows[idx][2], WireValue::Uuid(row.u7));
        assert_eq!(all_rows.rows[idx][3], WireValue::Uuid(row.u4));
        assert_eq!(all_rows.rows[idx][4], WireValue::Ulid(row.ul));
        assert_eq!(all_rows.rows[idx][5], WireValue::Text(row.label.clone()));
    }

    let bad_uuid = cli.query("INSERT INTO items (u7, label) VALUES ('not-a-uuid', 'bad')");
    assert!(!bad_uuid.is_ok(), "malformed UUID literal must be rejected");
    let bad_ulid = cli.query("INSERT INTO items (ul, label) VALUES ('not-a-valid-ulid', 'bad')");
    assert!(!bad_ulid.is_ok(), "malformed ULID literal must be rejected");
    let bad_param_u7 = cli.exec_prepared(prep_u7.stmt_id, &[WireValue::Text("bad-uuid".into())]);
    assert!(
        !bad_param_u7.is_ok(),
        "malformed UUID prepared param must be rejected"
    );
    let bad_param_ul = cli.exec_prepared(prep_ul.stmt_id, &[WireValue::Text("bad-ulid".into())]);
    assert!(
        !bad_param_ul.is_ok(),
        "malformed ULID prepared param must be rejected"
    );

    cli.close();
    server.shutdown();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn e2e_concurrent_bigserial_and_snowflake_zero_collisions() {
    let _guard = AUTO_ID_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let data_dir = temp_data_dir("auto_ids_concurrent");
    let server = start_server(data_dir.clone(), 42, 2);
    let addr = server.listen_addr();

    let mut admin = Znw1Client::connect_trust(addr);
    let ddl = admin.query(
        "CREATE TABLE events (\
            id BIGSERIAL PRIMARY KEY, \
            sf SNOWFLAKE, \
            u7 UUID7, \
            ul ULID, \
            worker INT\
        )",
    );
    assert!(ddl.is_ok(), "CREATE TABLE failed: {:?}", ddl.error_msg);
    admin.close();

    const THREADS: usize = 16;
    const PER_THREAD: usize = 20;
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);

    for t in 0..THREADS {
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut cli = Znw1Client::connect_trust(addr);
            b.wait();
            let mut local = Vec::with_capacity(PER_THREAD);
            for _ in 0..PER_THREAD {
                let rep = cli.query(&format!(
                    "INSERT INTO events (worker) VALUES ({t}) RETURNING id, sf, u7, ul"
                ));
                assert!(
                    rep.is_ok(),
                    "concurrent insert failed on worker {t}: {:?}",
                    rep.error_msg
                );
                assert_eq!(rep.rows.len(), 1);
                let WireValue::Int64(id) = rep.rows[0][0] else {
                    panic!("expected Int64 id");
                };
                let WireValue::Int64(sf) = rep.rows[0][1] else {
                    panic!("expected Int64 sf");
                };
                let WireValue::Uuid(u7) = rep.rows[0][2] else {
                    panic!("expected Uuid u7");
                };
                let WireValue::Ulid(ul) = rep.rows[0][3] else {
                    panic!("expected Ulid ul");
                };
                local.push((id, sf, u7, ul));
            }
            cli.close();
            local
        }));
    }

    let mut ids = HashSet::with_capacity(THREADS * PER_THREAD);
    let mut sfs = HashSet::with_capacity(THREADS * PER_THREAD);
    let mut u7s = HashSet::with_capacity(THREADS * PER_THREAD);
    let mut uls = HashSet::with_capacity(THREADS * PER_THREAD);

    for h in handles {
        for (id, sf, u7, ul) in h.join().expect("worker thread panicked") {
            assert!(ids.insert(id), "duplicate BIGSERIAL id {id}");
            assert!(sfs.insert(sf), "duplicate SNOWFLAKE id {sf}");
            assert!(u7s.insert(u7), "duplicate UUID7");
            assert!(uls.insert(ul), "duplicate ULID");
        }
    }

    let total = THREADS * PER_THREAD;
    assert_eq!(ids.len(), total);
    assert_eq!(sfs.len(), total);
    assert_eq!(u7s.len(), total);
    assert_eq!(uls.len(), total);

    let mut check = Znw1Client::connect_trust(addr);
    let cnt = check.query("SELECT COUNT(*) FROM events");
    assert!(cnt.is_ok(), "COUNT failed: {:?}", cnt.error_msg);
    assert_eq!(cnt.rows[0][0], WireValue::Int64(total as i64));
    check.close();

    server.shutdown();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn e2e_bigserial_explicit_sync_and_pax_restart_recovery() {
    let _guard = AUTO_ID_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let data_dir = temp_data_dir("auto_ids_pax_restart");

    let mut saved: Vec<SavedLedgerRow> = Vec::new();
    {
        let server = start_server(data_dir.clone(), 77, 1);
        let mut cli = Znw1Client::connect_trust(server.listen_addr());

        let ddl = cli.query(
            "CREATE TABLE ledger (\
                id BIGSERIAL PRIMARY KEY, \
                u7 UUID7, \
                u4 UUID4, \
                ul ULID, \
                label TEXT\
            )",
        );
        assert!(ddl.is_ok(), "CREATE TABLE failed: {:?}", ddl.error_msg);

        for i in 1..=5i64 {
            let label = format!("row-{i}");
            let rep = cli.query(&format!(
                "INSERT INTO ledger (label) VALUES ('{label}') RETURNING id, u7, u4, ul"
            ));
            assert!(rep.is_ok(), "insert {i} failed: {:?}", rep.error_msg);
            let WireValue::Int64(id) = rep.rows[0][0] else {
                panic!("expected Int64");
            };
            let WireValue::Uuid(u7) = rep.rows[0][1] else {
                panic!("expected Uuid u7");
            };
            let WireValue::Uuid(u4) = rep.rows[0][2] else {
                panic!("expected Uuid u4");
            };
            let WireValue::Ulid(ul) = rep.rows[0][3] else {
                panic!("expected Ulid ul");
            };
            assert_eq!(id, i);
            saved.push(SavedLedgerRow {
                id,
                u7,
                u4,
                ul,
                label,
            });
        }

        let jump = cli.query(
            "INSERT INTO ledger (id, label) VALUES (5000, 'explicit') RETURNING id, u7, u4, ul",
        );
        assert!(jump.is_ok(), "explicit insert failed: {:?}", jump.error_msg);
        let WireValue::Int64(jump_id) = jump.rows[0][0] else {
            panic!("expected Int64");
        };
        let WireValue::Uuid(jump_u7) = jump.rows[0][1] else {
            panic!("expected Uuid u7");
        };
        let WireValue::Uuid(jump_u4) = jump.rows[0][2] else {
            panic!("expected Uuid u4");
        };
        let WireValue::Ulid(jump_ul) = jump.rows[0][3] else {
            panic!("expected Ulid ul");
        };
        assert_eq!(jump_id, 5000);
        saved.push(SavedLedgerRow {
            id: jump_id,
            u7: jump_u7,
            u4: jump_u4,
            ul: jump_ul,
            label: "explicit".into(),
        });

        let next_rep =
            cli.query("INSERT INTO ledger (label) VALUES ('after_jump') RETURNING id, u7, u4, ul");
        assert!(
            next_rep.is_ok(),
            "post-explicit insert failed: {:?}",
            next_rep.error_msg
        );
        let WireValue::Int64(next_id) = next_rep.rows[0][0] else {
            panic!("expected Int64");
        };
        let WireValue::Uuid(next_u7) = next_rep.rows[0][1] else {
            panic!("expected Uuid u7");
        };
        let WireValue::Uuid(next_u4) = next_rep.rows[0][2] else {
            panic!("expected Uuid u4");
        };
        let WireValue::Ulid(next_ul) = next_rep.rows[0][3] else {
            panic!("expected Ulid ul");
        };
        assert_eq!(next_id, 5001);
        saved.push(SavedLedgerRow {
            id: next_id,
            u7: next_u7,
            u4: next_u4,
            ul: next_ul,
            label: "after_jump".into(),
        });

        let sealed = server.seal_all().expect("seal_all failed");
        assert!(sealed > 0, "expected Cold-PAX sealing to seal tablets");

        cli.close();
        server.shutdown();
    }

    {
        let server = start_server(data_dir.clone(), 77, 1);
        let mut cli = Znw1Client::connect_trust(server.listen_addr());

        let rep = cli.query("SELECT id, u7, u4, ul, label FROM ledger ORDER BY id");
        assert!(
            rep.is_ok(),
            "post-restart SELECT failed: {:?}",
            rep.error_msg
        );
        assert_eq!(rep.rows.len(), saved.len());
        for (idx, row) in saved.iter().enumerate() {
            assert_eq!(rep.rows[idx][0], WireValue::Int64(row.id));
            assert_eq!(rep.rows[idx][1], WireValue::Uuid(row.u7));
            assert_eq!(rep.rows[idx][2], WireValue::Uuid(row.u4));
            assert_eq!(rep.rows[idx][3], WireValue::Ulid(row.ul));
            assert_eq!(rep.rows[idx][4], WireValue::Text(row.label.clone()));
        }

        let target_u7_str = format_uuid_string(&saved[5].u7);
        let pax_lookup = cli.query(&format!(
            "SELECT id, label FROM ledger WHERE u7 = '{target_u7_str}'"
        ));
        assert!(
            pax_lookup.is_ok(),
            "Cold-PAX UUID lookup failed: {:?}",
            pax_lookup.error_msg
        );
        assert_eq!(pax_lookup.rows.len(), 1);
        assert_eq!(pax_lookup.rows[0][0], WireValue::Int64(5000));
        assert_eq!(pax_lookup.rows[0][1], WireValue::Text("explicit".into()));

        let after_restart = cli
            .query("INSERT INTO ledger (label) VALUES ('after_restart') RETURNING id, u7, u4, ul");
        assert!(
            after_restart.is_ok(),
            "post-restart insert failed: {:?}",
            after_restart.error_msg
        );
        assert_eq!(after_restart.rows[0][0], WireValue::Int64(5002));

        cli.close();
        server.shutdown();
    }

    let _ = std::fs::remove_dir_all(&data_dir);
}
