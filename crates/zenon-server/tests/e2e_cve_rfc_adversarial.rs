mod common;
#[path = "common/raft.rs"]
mod raft_harness;

use std::io::Write as _;
use std::net::{SocketAddr, TcpStream};
use std::thread;
use std::time::Duration;

use common::{
    LockWireClient, Znw1Client, build_znw1_frame, read_raw_znw1_frame, temp_data_dir,
    test_wal_config, wait_until,
};
use raft_harness::start_3node_quorum_cluster;
use zenon_client::{ClientConfig, WireValue, ZenonConn, ZenonPool};
use zenon_core::RowLockMode;
use zenon_server::{AuthMode, NodeId, ServerConfig, ZenonServer};
use zenon_transport::{
    HelloReq, LockEventStatus, NativeFlags, NativeOp, ZNW1_HEADER_SIZE, ZNW1_MAGIC,
};

fn sdk_conn(addr: SocketAddr, ns: &str, user: &str, pw: &str, producer: &str) -> ZenonConn {
    ZenonConn::connect(&ClientConfig {
        addr: addr.to_string(),
        ns_name: ns.to_owned(),
        user: user.to_owned(),
        password: if pw.is_empty() {
            None
        } else {
            Some(pw.to_owned())
        },
        producer_id: producer.to_owned(),
        ..ClientConfig::default()
    })
    .expect("sdk connect")
}

/// Guards ZNW1 protocol and parser boundaries against CVE-2021-23214 (pre-auth pipelining),
/// CVE-2021-32027 (oversized frame), CVE-2025-1094/RFC 3629 (invalid UTF-8/NUL), and CVE-2022-21569 (deep nesting DoS).
#[test]
fn proto_auth_dos() {
    let dir = temp_data_dir("cve_proto");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir.clone(),
        cores: 1,
        wal_config: test_wal_config(),
        auth: AuthMode::Identity {
            root_password: "secret_root_pw".into(),
        },
        ..ServerConfig::default()
    };
    let server = ZenonServer::start(cfg).unwrap();
    let addr = server.listen_addr();

    {
        let mut raw = TcpStream::connect(addr).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let hello = HelloReq {
            client_version: 1,
            capabilities: 0x07,
            user: "root".into(),
            ns_name: "default".into(),
            producer_id: "mitm-p1".into(),
        };
        let mut hp = Vec::new();
        hello.encode(&mut hp).unwrap();
        let mut pipelined = build_znw1_frame(0, 0, 0, NativeOp::Hello, NativeFlags::EOS, &hp);
        let inj = build_znw1_frame(
            1,
            1,
            0,
            NativeOp::Query,
            NativeFlags::EOS,
            b"CREATE TABLE pwned (id BIGINT PRIMARY KEY)",
        );
        pipelined.extend_from_slice(&inj);
        raw.write_all(&pipelined).unwrap();

        let (h1, _) = read_raw_znw1_frame(&mut raw).expect("HelloAck");
        assert_eq!(h1.op, NativeOp::Hello as u8);
        if let Some((h2, _)) = read_raw_znw1_frame(&mut raw) {
            assert_eq!(
                h2.op,
                NativeOp::ErrorResp as u8,
                "pre-auth pipelined query must be rejected"
            );
        }
    }

    {
        let mut raw = TcpStream::connect(addr).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut bad_hdr = [0u8; ZNW1_HEADER_SIZE];
        bad_hdr[0..4].copy_from_slice(&ZNW1_MAGIC.to_le_bytes());
        bad_hdr[12] = NativeOp::Query as u8;
        bad_hdr[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        let _ = raw.write_all(&bad_hdr);
        if let Some((h, _)) = read_raw_znw1_frame(&mut raw) {
            assert_eq!(h.op, NativeOp::ErrorResp as u8);
        }
    }

    let mut root = Znw1Client::connect_plain(addr, "root", "secret_root_pw", "system").unwrap();
    let check_pwned = root.query("SELECT * FROM pwned");
    assert!(!check_pwned.is_ok(), "pre-auth table must not exist");

    {
        let mut cli = Znw1Client::connect_plain(addr, "root", "secret_root_pw", "system").unwrap();
        let bad_utf8: &[u8] = b"SELECT '\xFF\xFE\xC0\xAF'";
        let r_utf8 = cli.query_raw_bytes(bad_utf8);
        assert!(
            !r_utf8.is_ok(),
            "invalid UTF-8 query must be rejected cleanly"
        );
        let nul_sql: &[u8] = b"SELECT 1\0; CREATE TABLE pwned2 (id BIGINT PRIMARY KEY)";
        let r_nul = cli.query_raw_bytes(nul_sql);
        assert!(
            !r_nul.is_ok() || !root.query("SELECT * FROM pwned2").is_ok(),
            "NUL byte must never split/inject a second statement"
        );
    }

    let deep = format!("SELECT {}1{}", "(".repeat(256), ")".repeat(256));
    let _ = root.query(&deep);
    let healthy = root.query("SELECT 42");
    assert!(healthy.is_ok(), "server must stay healthy after DoS probes");
    assert_eq!(healthy.rows, vec![vec![WireValue::Int64(42)]]);

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Guards RBAC and plan-cache isolation against CVE-2024-10976/2018-1058 (cached plan & wCTE bypass,
/// live REVOKE on FastLocal prepared stmts, cross-namespace access, and ALTER/DROP INDEX col_mask invalidation).
#[test]
fn rbac_plan_cache() {
    let dir = temp_data_dir("cve_rbac");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir.clone(),
        cores: 1,
        wal_config: test_wal_config(),
        auth: AuthMode::Identity {
            root_password: "root_pw".into(),
        },
        ..ServerConfig::default()
    };
    let server = ZenonServer::start(cfg).unwrap();
    let addr = server.listen_addr();

    let mut sys = Znw1Client::connect_plain(addr, "root", "root_pw", "system").unwrap();
    assert!(
        sys.query("CREATE ROLE ro_role LEVEL 50 WITH PERMISSIONS SELECT")
            .is_ok()
    );
    assert!(
        sys.query("CREATE ROLE owner_role LEVEL 10 WITH PERMISSIONS CREATE_TABLE, DROP_TABLE, CREATE_INDEX, DROP_INDEX, ALTER_TABLE, CREATE_ROLE, DROP_ROLE, CREATE_USER, DROP_USER, GRANT_PERM, REVOKE_PERM, SELECT, INSERT, UPDATE, DELETE")
            .is_ok()
    );
    assert!(
        sys.query("CREATE USER owner_a PASSWORD 'oa_pw' ROLE owner_role")
            .is_ok()
    );
    assert!(
        sys.query("CREATE USER owner_b PASSWORD 'ob_pw' ROLE owner_role")
            .is_ok()
    );
    assert!(
        sys.query("CREATE NAMESPACE ns_a OWNER owner_a").is_ok()
    );
    assert!(
        sys.query("CREATE NAMESPACE ns_b OWNER owner_b").is_ok()
    );

    let mut oa = Znw1Client::connect_plain(addr, "owner_a", "oa_pw", "ns_a").unwrap();
    assert!(
        oa.query("CREATE ROLE reader_a LEVEL 100 WITH PERMISSIONS USAGE")
            .is_ok()
            || oa
                .query("CREATE ROLE reader_a LEVEL 100 WITH PERMISSIONS SELECT")
                .is_ok()
    );
    assert!(
        oa.query("CREATE ROLE grant_only LEVEL 100 WITH PERMISSIONS INSERT")
            .is_ok()
    );
    assert!(
        oa.query("CREATE USER alice PASSWORD 'alice_pw' ROLE reader_a")
            .is_ok()
    );
    assert!(
        oa.query("CREATE USER bob PASSWORD 'bob_pw' ROLE grant_only")
            .is_ok()
    );
    assert!(
        oa.query("CREATE TABLE secrets (id BIGINT PRIMARY KEY, k BIGINT, val BIGINT, note TEXT)")
            .is_ok()
    );
    assert!(
        oa.query("CREATE INDEX idx_secrets_k ON secrets (k)")
            .is_ok()
    );
    assert!(
        oa.query("INSERT INTO secrets VALUES (1, 10, 100, 'top'), (2, 20, 200, 'mid')")
            .is_ok()
    );

    assert!(
        oa.query("UPDATE secrets SET val = 101 WHERE id = 1")
            .is_ok()
    );
    assert!(
        oa.query("WITH u AS (UPDATE secrets SET val = val + 1 WHERE id = 1 RETURNING id) SELECT id FROM u")
            .is_ok()
    );

    let mut alice = Znw1Client::connect_plain(addr, "alice", "alice_pw", "ns_a").unwrap();
    assert!(
        alice
            .query("SELECT id, val FROM secrets WHERE k = 10")
            .is_ok()
    );

    let upd_denied = alice.query("UPDATE secrets SET val = 101 WHERE id = 1");
    assert_eq!(
        upd_denied.error_sqlstate.as_deref(),
        Some("42501"),
        "cached UPDATE plan must not bypass RBAC"
    );
    let wcte_denied = alice.query(
        "WITH u AS (UPDATE secrets SET val = val + 1 WHERE id = 1 RETURNING id) SELECT id FROM u",
    );
    assert_eq!(
        wcte_denied.error_sqlstate.as_deref(),
        Some("42501"),
        "cached wCTE write plan must not bypass RBAC"
    );

    assert!(
        oa.query("GRANT SELECT ON TABLE secrets TO ROLE grant_only")
            .is_ok()
    );
    let mut bob = Znw1Client::connect_plain(addr, "bob", "bob_pw", "ns_a").unwrap();
    let prep_bob = bob
        .prepare("SELECT id, val FROM secrets WHERE k = $1")
        .expect("bob prepare");
    let ok_before = bob.exec_prepared(prep_bob.stmt_id, &[WireValue::Int64(10)]);
    assert!(ok_before.is_ok());

    assert!(
        oa.query("REVOKE SELECT ON TABLE secrets FROM ROLE grant_only")
            .is_ok()
    );
    let denied_after_revoke = bob.exec_prepared(prep_bob.stmt_id, &[WireValue::Int64(10)]);
    assert_eq!(
        denied_after_revoke.error_sqlstate.as_deref(),
        Some("42501"),
        "live REVOKE must immediately block existing FastLocal prepared statement"
    );

    let mut ob = Znw1Client::connect_plain(addr, "owner_b", "ob_pw", "ns_b").unwrap();
    let cross_ns = ob.query("SELECT * FROM secrets");
    assert!(
        !cross_ns.is_ok(),
        "ns_b must not see ns_a tables"
    );

    let prep_oa = oa
        .prepare("SELECT id, val FROM secrets WHERE k = $1")
        .expect("oa prepare");
    assert!(
        oa.query("ALTER TABLE secrets ADD COLUMN extra BIGINT DEFAULT 55")
            .is_ok()
    );
    assert!(oa.query("DROP INDEX idx_secrets_k").is_ok());
    let after_ddl = oa.exec_prepared(prep_oa.stmt_id, &[WireValue::Int64(10)]);
    assert!(
        after_ddl.is_ok(),
        "prepared statement must re-plan cleanly after ALTER TABLE + DROP INDEX: {:?}",
        after_ddl.error_msg
    );
    assert_eq!(
        after_ddl.rows,
        vec![vec![WireValue::Int64(1), WireValue::Int64(102)]]
    );

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Guards Zenon Box atomicity across SAVEPOINT/ROLLBACK TO, WAL restart durability, cross-NS box isolation,
/// and producer advisory-lock FenceToken monotonicity with stale-release rejection after lease expiry.
#[test]
fn box_savepoint_fence() {
    let dir = temp_data_dir("zenon_box_lock");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir.clone(),
        cores: 1,
        wal_config: test_wal_config(),
        auth: AuthMode::Trust,
        node_id: NodeId(1),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg.clone()).unwrap();
    let addr = server.listen_addr();

    let mut sys = sdk_conn(addr, "system", "zenon", "", "sys-adm");
    sys.query("CREATE NAMESPACE ns_one").unwrap();
    sys.query("CREATE NAMESPACE ns_two").unwrap();

    let mut c1 = sdk_conn(addr, "ns_one", "zenon", "", "p-one");
    c1.query("CREATE TABLE orders (id BIGINT PRIMARY KEY, amt BIGINT)")
        .unwrap();
    c1.query("CREATE BOX ev_box RETENTION '24h' DEDUP").unwrap();
    c1.query("CREATE BOX RULE r_ord WHEN TABLE orders ON INSERT PUSH INTO ev_box KEY id")
        .unwrap();

    let tx = c1.begin_tx().unwrap();
    c1.query_tx(tx, "INSERT INTO orders VALUES (1, 100)")
        .unwrap();
    c1.query_tx(tx, "SAVEPOINT sp1").unwrap();
    c1.query_tx(tx, "INSERT INTO orders VALUES (2, 200)")
        .unwrap();
    c1.query_tx(tx, "ROLLBACK TO SAVEPOINT sp1").unwrap();
    c1.commit_tx(tx).unwrap();

    let rows = c1.query("SELECT id, amt FROM orders ORDER BY id").unwrap();
    assert_eq!(rows.rows, vec![vec![WireValue::Int64(1), WireValue::Int64(100)]]);
    let box_rows = c1.query("BOX PEEK ev_box LIMIT 10").unwrap();
    assert_eq!(
        box_rows.rows.len(),
        1,
        "ROLLBACK TO SAVEPOINT must also roll back staged Box rule entries"
    );

    let mut c2 = sdk_conn(addr, "ns_two", "zenon", "", "p-two");
    assert!(
        c2.query("BOX PEEK ev_box LIMIT 10").is_err(),
        "ns_two must not access ns_one's box"
    );

    let mut la = LockWireClient::connect(addr, "ns_one", "prod-a");
    let mut lb = LockWireClient::connect(addr, "ns_one", "prod-b");
    let mut l_other_ns = LockWireClient::connect(addr, "ns_two", "prod-c");

    let ev_a = la.acquire_exclusive_nowait(42, 120);
    assert_eq!(ev_a.status, LockEventStatus::Granted);
    let fence1 = ev_a.fence_token;
    assert!(fence1 >= 1);

    let ev_ns2 = l_other_ns.acquire_exclusive_nowait(42, 2_000);
    assert_eq!(
        ev_ns2.status,
        LockEventStatus::Granted,
        "advisory locks must be isolated per namespace"
    );

    let ev_b_conflict = lb.acquire_exclusive_nowait(42, 2_000);
    assert_eq!(ev_b_conflict.status, LockEventStatus::Denied);

    drop(la);
    thread::sleep(Duration::from_millis(220));
    let ev_b = lb.acquire_exclusive_nowait(42, 2_000);
    assert_eq!(ev_b.status, LockEventStatus::Granted);
    let fence2 = ev_b.fence_token;
    assert!(
        fence2 > fence1,
        "fence token must strictly increase after producer disconnect lease expiry: {fence2} <= {fence1}"
    );

    let mut la_reconn = LockWireClient::connect(addr, "ns_one", "prod-a");
    let _ = la_reconn.release(42, Some(RowLockMode::Exclusive));

    let still_held = la_reconn.acquire_exclusive_nowait(42, 2_000);
    assert_eq!(
        still_held.status,
        LockEventStatus::Denied,
        "stale release from expired producer must not drop new holder's lock"
    );

    server.shutdown();

    let server2 = ZenonServer::start(cfg).unwrap();
    let addr2 = server2.listen_addr();
    let mut c1_rec = sdk_conn(addr2, "ns_one", "zenon", "", "p-one-rec");
    let rec_box = c1_rec.query("BOX PEEK ev_box LIMIT 10").unwrap();
    assert_eq!(
        rec_box.rows.len(),
        1,
        "Box entry must survive server restart via WAL"
    );

    server2.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Guards 3-node Multi-Raft leader failover consistency across covering/projected/full-scan indexes,
/// Box rule delivery, and exactly-once (producer_id, req_seq) deduplication at Raft log apply time.
#[test]
fn raft_failover_sync() {
    let (mut servers, dirs) = start_3node_quorum_cluster("cve_raft", 1);

    let seed_list = servers
        .iter()
        .map(|s| s.listen_addr().to_string())
        .collect::<Vec<_>>()
        .join(",");
    let pool = ZenonPool::connect(ClientConfig {
        addr: seed_list.clone(),
        ns_name: "default".into(),
        user: "zenon".into(),
        producer_id: "raft-adv-pool".into(),
        ..ClientConfig::default()
    })
    .unwrap();

    pool.query("CREATE TABLE ledger (id BIGINT PRIMARY KEY, acct BIGINT NOT NULL, st BIGINT, amt BIGINT)")
        .unwrap();
    pool.query("CREATE INDEX idx_acct_st ON ledger (acct ASC, st DESC)")
        .unwrap();
    pool.query("CREATE INDEX idx_active ON ledger (acct, amt) WHERE st > 0")
        .unwrap();
    pool.query("CREATE BOX ledger_box RETENTION '24h' DEDUP")
        .unwrap();
    pool.query("CREATE BOX RULE r_led WHEN TABLE ledger ON INSERT PUSH INTO ledger_box KEY id")
        .unwrap();

    pool.query("INSERT INTO ledger VALUES (1, 10, 1, 100), (2, 10, 2, 250), (3, 10, 0, 50), (4, 20, 3, 400)")
        .unwrap();
    pool.query("UPDATE ledger SET st = 4, amt = 300 WHERE id = 2")
        .unwrap();
    pool.query("DELETE FROM ledger WHERE id = 3").unwrap();

    let mut idemp = ZenonConn::connect(&ClientConfig {
        addr: seed_list,
        ns_name: "default".into(),
        user: "zenon".into(),
        producer_id: "raft-idemp-p1".into(),
        ..ClientConfig::default()
    })
    .unwrap();
    let w1 = idemp
        .query_idempotent("INSERT INTO ledger VALUES (5, 10, 5, 500)", 77)
        .unwrap();
    assert_eq!(w1.rows_affected, 1);

    let leader_idx = servers
        .iter()
        .position(|s| {
            s.topology_snapshot()
                .tablet(zenon_server::DATA_TABLET_ID)
                .and_then(|t| t.leader)
                == Some(s.topology_snapshot().local_node)
        })
        .unwrap();
    let killed = servers.remove(leader_idx);
    killed.shutdown();

    assert!(wait_until(Duration::from_secs(8), || {
        servers.iter().any(|s| {
            s.topology_snapshot()
                .tablet(zenon_server::DATA_TABLET_ID)
                .and_then(|t| t.leader)
                == Some(s.topology_snapshot().local_node)
        })
    }));

    let surviving = servers
        .iter()
        .map(|s| s.listen_addr().to_string())
        .collect::<Vec<_>>()
        .join(",");
    let mut after = ZenonConn::connect(&ClientConfig {
        addr: surviving,
        ns_name: "default".into(),
        user: "zenon".into(),
        producer_id: "raft-idemp-p1".into(),
        ..ClientConfig::default()
    })
    .unwrap();

    let w_retry = after
        .query_idempotent("INSERT INTO ledger VALUES (5, 10, 5, 500)", 77)
        .unwrap();
    assert_eq!(w_retry.rows_affected, 1);

    let cov = after
        .query("SELECT id, acct, st FROM ledger WHERE acct = 10 ORDER BY st DESC, id ASC")
        .unwrap();
    assert_eq!(
        cov.rows,
        vec![
            vec![WireValue::Int64(5), WireValue::Int64(10), WireValue::Int64(5)],
            vec![WireValue::Int64(2), WireValue::Int64(10), WireValue::Int64(4)],
            vec![WireValue::Int64(1), WireValue::Int64(10), WireValue::Int64(1)],
        ],
        "covering index scan after Raft leader failover must match exact committed state"
    );

    let agg = after
        .query("SELECT acct, COUNT(*), SUM(amt) FROM ledger WHERE st > 0 GROUP BY acct ORDER BY acct ASC")
        .unwrap();
    assert_eq!(
        agg.rows,
        vec![
            vec![WireValue::Int64(10), WireValue::Int64(3), WireValue::Int64(900)],
            vec![WireValue::Int64(20), WireValue::Int64(1), WireValue::Int64(400)],
        ]
    );

    let box_after = after.query("BOX PEEK ledger_box LIMIT 10").unwrap();
    assert_eq!(
        box_after.rows.len(),
        5,
        "idempotent retry after Raft failover must not duplicate Box entries"
    );

    for s in servers {
        s.shutdown();
    }
    for d in dirs {
        let _ = std::fs::remove_dir_all(&d);
    }
}
