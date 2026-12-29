mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::{
    Znw1Client, fetch_topology, reserve_ports, temp_data_dir, test_wal_config, wait_until,
};
use zenon_server::{
    AuthMode, FailureDomain, NodeId, PeerSpec, ReplicaRole, ServerConfig, TopologyMode, ZenonServer,
};
use zenon_transport::WireValue;

fn start_single(data_dir: std::path::PathBuf) -> ZenonServer {
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir,
        cores: 2,
        auth: AuthMode::Trust,
        wal_config: test_wal_config(),
        max_slab_conns: 32,
        seal_threshold: 1000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };
    ZenonServer::start(cfg).unwrap()
}

fn explain_text(cli: &mut Znw1Client, sql: &str) -> String {
    let rep = cli.query(sql);
    assert!(rep.is_ok(), "explain failed: {:?}", rep.error_msg);
    rep.text_rows()
        .into_iter()
        .filter_map(|mut r| r.pop().flatten())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn ordered_composite_and_partial_index() {
    let dir = temp_data_dir("ordered_idx");
    let srv = start_single(dir.clone());
    let addr = srv.listen_addr();
    let mut cli = Znw1Client::connect_trust(addr);

    assert!(
        cli.query(
            "CREATE TABLE events (id BIGINT PRIMARY KEY, tenant_id BIGINT NOT NULL, created_at BIGINT NOT NULL, score BIGINT, title TEXT NOT NULL)"
        )
        .is_ok()
    );
    assert!(
        cli.query("CREATE INDEX idx_tenant_ts ON events (tenant_id ASC, created_at ASC)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE INDEX idx_tenant_score ON events (tenant_id ASC, score DESC)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE INDEX idx_title ON events (title ASC)")
            .is_ok()
    );

    let titles = [
        "phở bò",
        "phở gà",
        "bún chả",
        "phở tái",
        "cơm tấm",
        "phở nạm",
        "bánh mì",
        "phở gầu",
    ];
    for i in 1..=20i64 {
        let tenant = if i <= 12 { 1 } else { 2 };
        let ts = 1000 + i * 10;
        let score_sql = if i % 4 == 0 {
            "NULL".to_string()
        } else {
            (i * 10).to_string()
        };
        let title = titles[(i as usize - 1) % titles.len()];
        let sql = format!(
            "INSERT INTO events (id, tenant_id, created_at, score, title) VALUES ({i}, {tenant}, {ts}, {score_sql}, '{title}')"
        );
        assert!(cli.query(&sql).is_ok(), "insert failed: {sql}");
    }

    let exp = explain_text(
        &mut cli,
        "EXPLAIN SELECT id, created_at FROM events WHERE tenant_id = 1 AND created_at < 1100 ORDER BY created_at DESC LIMIT 3",
    );
    assert!(exp.contains("IndexLookup"), "expected IndexLookup:\n{exp}");
    assert!(exp.contains("DESC"), "expected reverse scan:\n{exp}");
    assert!(!exp.contains("Sort"), "expected sort elimination:\n{exp}");

    let page = cli.query(
        "SELECT id, created_at FROM events WHERE tenant_id = 1 AND created_at < 1100 ORDER BY created_at DESC LIMIT 3",
    );
    assert!(page.is_ok(), "{:?}", page.error_msg);
    assert_eq!(
        page.rows,
        vec![
            vec![WireValue::Int64(9), WireValue::Int64(1090)],
            vec![WireValue::Int64(8), WireValue::Int64(1080)],
            vec![WireValue::Int64(7), WireValue::Int64(1070)],
        ]
    );

    let stmt_id = cli
        .prepare(
            "SELECT id FROM events WHERE tenant_id = $1 AND created_at BETWEEN $2 AND $3 ORDER BY created_at ASC",
        )
        .unwrap()
        .stmt_id;
    let prep_res = cli.exec_prepared(
        stmt_id,
        &[
            WireValue::Int64(1),
            WireValue::Int64(1030),
            WireValue::Int64(1050),
        ],
    );
    assert!(prep_res.is_ok(), "{:?}", prep_res.error_msg);
    assert_eq!(
        prep_res.rows,
        vec![
            vec![WireValue::Int64(3)],
            vec![WireValue::Int64(4)],
            vec![WireValue::Int64(5)],
        ]
    );

    let score_exp = explain_text(
        &mut cli,
        "EXPLAIN SELECT id, score FROM events WHERE tenant_id = 1 AND score < 70 ORDER BY score DESC",
    );
    assert!(
        score_exp.contains("IndexLookup"),
        "expected DESC index:\n{score_exp}"
    );
    assert!(
        !score_exp.contains("Sort"),
        "expected sort elimination on DESC index:\n{score_exp}"
    );
    let score_res = cli.query(
        "SELECT id, score FROM events WHERE tenant_id = 1 AND score < 70 ORDER BY score DESC",
    );
    assert!(score_res.is_ok(), "{:?}", score_res.error_msg);
    assert_eq!(
        score_res.rows,
        vec![
            vec![WireValue::Int64(6), WireValue::Int64(60)],
            vec![WireValue::Int64(5), WireValue::Int64(50)],
            vec![WireValue::Int64(3), WireValue::Int64(30)],
            vec![WireValue::Int64(2), WireValue::Int64(20)],
            vec![WireValue::Int64(1), WireValue::Int64(10)],
        ]
    );

    let like_exp = explain_text(
        &mut cli,
        "EXPLAIN SELECT id FROM events WHERE title LIKE 'phở%'",
    );
    assert!(
        like_exp.contains("IndexLookup"),
        "expected LIKE prefix index:\n{like_exp}"
    );
    let like_res = cli.query("SELECT id FROM events WHERE title LIKE 'phở%'");
    assert!(like_res.is_ok(), "{:?}", like_res.error_msg);
    assert_eq!(like_res.rows.len(), 13);

    assert!(
        cli.query(
            "CREATE TABLE users (id BIGINT PRIMARY KEY, email TEXT NOT NULL, name TEXT NOT NULL, deleted_at BIGINT)"
        )
        .is_ok()
    );
    assert!(
        cli.query("CREATE UNIQUE INDEX idx_active_email ON users (email) WHERE deleted_at IS NULL")
            .is_ok()
    );

    assert!(
        cli.query("INSERT INTO users (id, email, name, deleted_at) VALUES (1, 'a@x.io', 'A1', 100)")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO users (id, email, name, deleted_at) VALUES (2, 'a@x.io', 'A2', 200)")
            .is_ok()
    );
    assert!(
        cli.query(
            "INSERT INTO users (id, email, name, deleted_at) VALUES (3, 'a@x.io', 'A3', NULL)"
        )
        .is_ok()
    );
    let dup_active = cli.query(
        "INSERT INTO users (id, email, name, deleted_at) VALUES (4, 'a@x.io', 'A4', NULL)",
    );
    assert!(!dup_active.is_ok(), "duplicate active email must fail");

    assert!(
        cli.query("UPDATE users SET deleted_at = 300 WHERE id = 3")
            .is_ok()
    );
    assert!(
        cli.query(
            "INSERT INTO users (id, email, name, deleted_at) VALUES (4, 'a@x.io', 'A4', NULL)"
        )
        .is_ok()
    );

    let p_hit = explain_text(
        &mut cli,
        "EXPLAIN SELECT id FROM users WHERE email = 'a@x.io' AND deleted_at IS NULL",
    );
    assert!(p_hit.contains("IndexLookup"), "expected partial hit:\n{p_hit}");
    let p_miss = explain_text(&mut cli, "EXPLAIN SELECT id FROM users WHERE email = 'a@x.io'");
    assert!(
        p_miss.contains("ParallelTableScan"),
        "expected fallback scan without partial pred:\n{p_miss}"
    );
    let active_rows = cli.query("SELECT id FROM users WHERE email = 'a@x.io' AND deleted_at IS NULL");
    assert_eq!(active_rows.rows, vec![vec![WireValue::Int64(4)]]);
    let all_rows = cli.query("SELECT id FROM users WHERE email = 'a@x.io'");
    assert_eq!(all_rows.rows.len(), 4);

    let pk_conflict_wrong_target = cli.query(
        "INSERT INTO users (id, email, name, deleted_at) VALUES (4, 'other@x.io', 'Overwrite', NULL) ON CONFLICT (email) DO UPDATE SET name = EXCLUDED.name",
    );
    assert!(
        !pk_conflict_wrong_target.is_ok(),
        "PK conflict must NOT trigger ON CONFLICT (email)"
    );
    let email_conflict_ok = cli.query(
        "INSERT INTO users (id, email, name, deleted_at) VALUES (5, 'a@x.io', 'UpdatedA4', NULL) ON CONFLICT (email) DO UPDATE SET name = EXCLUDED.name",
    );
    assert!(
        email_conflict_ok.is_ok(),
        "ON CONFLICT (email) failed: {:?}",
        email_conflict_ok.error_msg
    );
    let check_name = cli.query("SELECT name FROM users WHERE id = 4");
    assert_eq!(
        check_name.rows,
        vec![vec![WireValue::Text("UpdatedA4".into())]]
    );

    assert!(
        cli.query("CREATE TABLE jobs (id BIGINT PRIMARY KEY, status TEXT NOT NULL)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE INDEX idx_jobs_status_id ON jobs (status ASC, id ASC)")
            .is_ok()
    );
    for i in 1..=6i64 {
        assert!(
            cli.query(&format!(
                "INSERT INTO jobs (id, status) VALUES ({i}, 'pending')"
            ))
            .is_ok()
        );
    }

    let mut c1 = Znw1Client::connect_trust(addr);
    let mut c2 = Znw1Client::connect_trust(addr);
    let tx1 = c1.begin_tx().unwrap();
    let tx2 = c2.begin_tx().unwrap();
    let q = "SELECT id FROM jobs WHERE status = 'pending' ORDER BY id ASC LIMIT 2 FOR UPDATE SKIP LOCKED";
    let r1 = c1.query_tx(tx1, q);
    assert!(r1.is_ok(), "{:?}", r1.error_msg);
    assert_eq!(
        r1.rows,
        vec![vec![WireValue::Int64(1)], vec![WireValue::Int64(2)]]
    );
    let r2 = c2.query_tx(tx2, q);
    assert!(r2.is_ok(), "{:?}", r2.error_msg);
    assert_eq!(
        r2.rows,
        vec![vec![WireValue::Int64(3)], vec![WireValue::Int64(4)]]
    );
    c1.commit_tx(tx1).unwrap();
    c2.commit_tx(tx2).unwrap();

    drop(c1);
    drop(c2);
    drop(cli);
    srv.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ordered_index_recovery() {
    let dir = temp_data_dir("ordered_idx_rec");
    {
        let srv = start_single(dir.clone());
        let mut cli = Znw1Client::connect_trust(srv.listen_addr());
        assert!(
            cli.query(
                "CREATE TABLE items (id BIGINT PRIMARY KEY, grp BIGINT NOT NULL, rank BIGINT NOT NULL, code TEXT NOT NULL, archived BIGINT)"
            )
            .is_ok()
        );
        assert!(
            cli.query("CREATE INDEX idx_grp_rank ON items (grp ASC, rank DESC)")
                .is_ok()
        );
        assert!(
            cli.query("CREATE UNIQUE INDEX idx_live_code ON items (code) WHERE archived IS NULL")
                .is_ok()
        );
        assert!(
            cli.query("INSERT INTO items (id, grp, rank, code, archived) VALUES (1, 10, 50, 'c1', NULL), (2, 10, 90, 'c2', NULL), (3, 10, 70, 'c1', 1)")
                .is_ok()
        );
        drop(cli);
        srv.shutdown();
    }

    {
        let srv = start_single(dir.clone());
        let mut cli = Znw1Client::connect_trust(srv.listen_addr());
        let res = cli.query(
            "SELECT id, rank FROM items WHERE grp = 10 AND rank <= 80 ORDER BY rank DESC",
        );
        assert!(res.is_ok(), "{:?}", res.error_msg);
        assert_eq!(
            res.rows,
            vec![
                vec![WireValue::Int64(3), WireValue::Int64(70)],
                vec![WireValue::Int64(1), WireValue::Int64(50)],
            ]
        );
        let dup = cli.query(
            "INSERT INTO items (id, grp, rank, code, archived) VALUES (4, 10, 10, 'c1', NULL)",
        );
        assert!(
            !dup.is_ok(),
            "partial unique index must survive WAL/catalog recovery"
        );
        assert!(
            cli.query(
                "INSERT INTO items (id, grp, rank, code, archived) VALUES (4, 10, 10, 'c1', 2)"
            )
            .is_ok()
        );
        drop(cli);
        srv.shutdown();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ordered_index_raft_cluster() {
    let dir = temp_data_dir("ordered_idx_raft");
    let ports = reserve_ports(9);
    let client_addrs: [SocketAddr; 3] = [
        format!("127.0.0.1:{}", ports[0]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[1]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[2]).parse().unwrap(),
    ];
    let peer_addrs: [SocketAddr; 3] = [
        format!("127.0.0.1:{}", ports[3]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[4]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[5]).parse().unwrap(),
    ];
    let admin_addrs: [SocketAddr; 3] = [
        format!("127.0.0.1:{}", ports[6]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[7]).parse().unwrap(),
        format!("127.0.0.1:{}", ports[8]).parse().unwrap(),
    ];
    let roles = [
        ReplicaRole::Voter,
        ReplicaRole::HotStandby,
        ReplicaRole::Voter,
    ];
    let peers: Vec<PeerSpec> = (0..3)
        .map(|i| PeerSpec {
            node_id: NodeId((i + 1) as u32),
            peer_addr: peer_addrs[i],
            client_addr: client_addrs[i],
            role: roles[i],
            domain: FailureDomain {
                region: "us-east-1".into(),
                zone: format!("az-{i}"),
                rack: format!("r{i}"),
            },
        })
        .collect();
    let psk = b"zenon-ordered-idx-raft".to_vec();
    let servers: Vec<ZenonServer> = (0..3)
        .map(|i| {
            let cfg = ServerConfig {
                listen_addr: client_addrs[i],
                data_dir: dir.join(format!("node_{}", i + 1)),
                cores: 1,
                auth: AuthMode::Trust,
                admin_addr: Some(admin_addrs[i]),
                wal_config: test_wal_config(),
                max_slab_conns: 32,
                seal_threshold: 100_000,
                shadow_interval: Duration::from_secs(30),
                topology_mode: TopologyMode::Quorum,
                node_id: NodeId((i + 1) as u32),
                peer_listen_addr: Some(peer_addrs[i]),
                peers: peers.clone(),
                peer_psk: Some(psk.clone()),
                max_staleness_ms: 5000,
                ..ServerConfig::default()
            };
            ZenonServer::start(cfg).unwrap()
        })
        .collect();

    let mut leader_idx = 0usize;
    assert!(wait_until(Duration::from_secs(5), || {
        for (i, addr) in admin_addrs.iter().enumerate() {
            if fetch_topology(*addr)["raft_role"] == "Leader" {
                leader_idx = i;
                return true;
            }
        }
        false
    }));
    let follower_idx = (leader_idx + 1) % 3;

    let mut leader_cli = Znw1Client::connect_trust(client_addrs[leader_idx]);
    assert!(
        leader_cli
            .query(
                "CREATE TABLE feed (id BIGINT PRIMARY KEY, tenant BIGINT NOT NULL, ts BIGINT NOT NULL, slug TEXT NOT NULL, deleted_at BIGINT)"
            )
            .is_ok()
    );
    assert!(
        leader_cli
            .query("CREATE INDEX idx_feed_ts ON feed (tenant ASC, ts DESC)")
            .is_ok()
    );
    assert!(
        leader_cli
            .query("CREATE UNIQUE INDEX idx_feed_slug ON feed (slug) WHERE deleted_at IS NULL")
            .is_ok()
    );
    assert!(
        leader_cli
            .query(
                "INSERT INTO feed (id, tenant, ts, slug, deleted_at) VALUES (1, 7, 100, 's1', NULL), (2, 7, 300, 's2', NULL), (3, 7, 200, 's1', 99)"
            )
            .is_ok()
    );

    let q_ord = "SELECT id, ts FROM feed WHERE tenant = 7 AND ts >= 150 ORDER BY ts DESC";
    let q_part = "SELECT id FROM feed WHERE slug = 's1' AND deleted_at IS NULL";
    let expected_ord = vec![
        vec![WireValue::Int64(2), WireValue::Int64(300)],
        vec![WireValue::Int64(3), WireValue::Int64(200)],
    ];
    assert_eq!(leader_cli.query(q_ord).rows, expected_ord);
    assert_eq!(
        leader_cli.query(q_part).rows,
        vec![vec![WireValue::Int64(1)]]
    );

    let mut follower_cli = Znw1Client::connect_trust(client_addrs[follower_idx]);
    assert!(wait_until(Duration::from_secs(5), || {
        let r1 = follower_cli.query(q_ord);
        let r2 = follower_cli.query(q_part);
        r1.is_ok()
            && r2.is_ok()
            && r1.rows == expected_ord
            && r2.rows == vec![vec![WireValue::Int64(1)]]
    }));

    drop(leader_cli);
    drop(follower_cli);
    for s in servers {
        s.shutdown();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn index_soundness_and_gaps_e2e() {
    let dir = temp_data_dir("idx_gaps");
    let srv = start_single(dir.clone());
    let addr = srv.listen_addr();
    let mut cli = Znw1Client::connect_trust(addr);

    assert!(
        cli.query(
            "CREATE TABLE accounts (id BIGINT PRIMARY KEY, tenant BIGINT NOT NULL, bal DECIMAL64(2) NOT NULL, ver BIGINT NOT NULL)"
        )
        .is_ok()
    );
    assert!(
        cli.query("CREATE INDEX idx_acc_tenant_bal ON accounts (tenant ASC, bal ASC)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE INDEX idx_acc_low_bal ON accounts (bal ASC) WHERE bal < 100.00")
            .is_ok()
    );
    assert!(
        cli.query(
            "CREATE TABLE ledger (id BIGINT PRIMARY KEY, acc_id BIGINT NOT NULL, tenant BIGINT NOT NULL, amt BIGINT NOT NULL)"
        )
        .is_ok()
    );
    assert!(
        cli.query("CREATE INDEX idx_ledger_tenant ON ledger (tenant ASC)")
            .is_ok()
    );

    assert!(
        cli.query(
            "INSERT INTO accounts (id, tenant, bal, ver) VALUES (1, 7, 25.00, 1), (2, 7, 75.00, 1), (3, 7, 250.00, 1), (4, 8, 50.00, 1), (5, 9, 400.00, 1)"
        )
        .is_ok()
    );
    assert!(
        cli.query(
            "INSERT INTO ledger (id, acc_id, tenant, amt) VALUES (10, 1, 7, 100), (11, 2, 7, 200), (12, 4, 8, 300)"
        )
        .is_ok()
    );

    let key0 = |row: &Vec<WireValue>| match row[0] {
        WireValue::Int64(v) => v,
        _ => i64::MIN,
    };

    let exp_unsound = explain_text(&mut cli, "EXPLAIN SELECT id FROM accounts WHERE bal < 500");
    assert!(
        exp_unsound.contains("ParallelTableScan"),
        "bal < 500 must not use partial bal < 100.00:\n{exp_unsound}"
    );
    let r_500 = cli.query("SELECT id FROM accounts WHERE bal < 500").rows;
    assert_eq!(r_500.len(), 5);

    let exp_low = explain_text(
        &mut cli,
        "EXPLAIN SELECT id FROM accounts WHERE bal BETWEEN 10 AND 80",
    );
    assert!(exp_low.contains("IndexLookup"), "{exp_low}");
    let mut r_low = cli
        .query("SELECT id FROM accounts WHERE bal BETWEEN 10 AND 80")
        .rows;
    r_low.sort_by_key(key0);
    assert_eq!(
        r_low,
        vec![
            vec![WireValue::Int64(1)],
            vec![WireValue::Int64(2)],
            vec![WireValue::Int64(4)],
        ]
    );

    let exp_join = explain_text(
        &mut cli,
        "EXPLAIN SELECT a.id, l.amt FROM accounts a JOIN ledger l ON a.id = l.acc_id WHERE a.tenant = 7 AND l.tenant = 7",
    );
    assert!(
        !exp_join.contains("ParallelTableScan"),
        "JOIN should use indexes on both sides:\n{exp_join}"
    );
    let mut r_join = cli
        .query(
            "SELECT a.id, l.amt FROM accounts a JOIN ledger l ON a.id = l.acc_id WHERE a.tenant = 7 AND l.tenant = 7",
        )
        .rows;
    r_join.sort_by_key(key0);
    assert_eq!(
        r_join,
        vec![
            vec![WireValue::Int64(1), WireValue::Int64(100)],
            vec![WireValue::Int64(2), WireValue::Int64(200)],
        ]
    );

    let exp_in_pk = explain_text(
        &mut cli,
        "EXPLAIN SELECT id FROM accounts WHERE id IN (1, 1, 4, NULL)",
    );
    assert!(exp_in_pk.contains("PkMultiLookup"), "{exp_in_pk}");
    let r_in_pk = cli.query("SELECT id FROM accounts WHERE id IN (1, 1, 4, NULL)");
    assert_eq!(
        r_in_pk.rows,
        vec![vec![WireValue::Int64(1)], vec![WireValue::Int64(4)]]
    );

    let exp_or_idx = explain_text(
        &mut cli,
        "EXPLAIN SELECT id FROM accounts WHERE tenant = 7 OR tenant = 8",
    );
    assert!(exp_or_idx.contains("IndexLookup"), "{exp_or_idx}");
    let r_or_idx = cli
        .query("SELECT id FROM accounts WHERE tenant = 7 OR tenant = 8")
        .rows;
    assert_eq!(r_or_idx.len(), 4);

    let exp_upd_pk = explain_text(
        &mut cli,
        "EXPLAIN UPDATE accounts SET ver = ver + 1 WHERE id = 1 AND ver = 1",
    );
    assert!(exp_upd_pk.contains("pk_fast_path=true"), "{exp_upd_pk}");
    assert_eq!(
        cli.query("UPDATE accounts SET ver = ver + 1 WHERE id = 1 AND ver = 99")
            .rows_affected,
        0
    );
    assert_eq!(
        cli.query("UPDATE accounts SET ver = ver + 1 WHERE id = 1 AND ver = 1")
            .rows_affected,
        1
    );

    let exp_wcte = explain_text(
        &mut cli,
        "EXPLAIN WITH u AS (UPDATE accounts SET ver = ver + 10 WHERE tenant = 8 RETURNING id, ver) SELECT id, ver FROM u",
    );
    assert!(exp_wcte.contains("access=Index("), "{exp_wcte}");
    let r_wcte = cli.query(
        "WITH u AS (UPDATE accounts SET ver = ver + 10 WHERE tenant = 8 RETURNING id, ver) SELECT id, ver FROM u",
    );
    assert_eq!(
        r_wcte.rows,
        vec![vec![WireValue::Int64(4), WireValue::Int64(11)]]
    );

    assert_eq!(
        cli.query("DELETE FROM accounts WHERE id IN (2, 2, 5)")
            .rows_affected,
        2
    );
    assert_eq!(
        cli.query("SELECT COUNT(*) FROM accounts").rows,
        vec![vec![WireValue::Int64(3)]]
    );

    drop(cli);
    srv.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
