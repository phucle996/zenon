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

fn start_single(data_dir: std::path::PathBuf, seal_threshold: usize) -> ZenonServer {
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir,
        cores: 2,
        auth: AuthMode::Trust,
        wal_config: test_wal_config(),
        max_slab_conns: 32,
        seal_threshold,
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
fn decimal_checked_math_and_dml_index() {
    let dir = temp_data_dir("pure_oltp_dec");
    let srv = start_single(dir.clone(), 1000);
    let mut cli = Znw1Client::connect_trust(srv.listen_addr());

    assert!(
        cli.query(
            "CREATE TABLE ledger (id BIGINT PRIMARY KEY, tenant BIGINT NOT NULL, bal DECIMAL64(2) NOT NULL DEFAULT 0.00 CHECK (bal >= 0), rate DECIMAL128(18) NOT NULL DEFAULT '1.000000000000000000', ver BIGINT NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'open')"
        )
        .is_ok()
    );
    assert!(
        cli.query("CREATE INDEX idx_ledger_tenant_bal ON ledger (tenant ASC, bal DESC)")
            .is_ok()
    );

    assert!(
        cli.query("INSERT INTO ledger (id, tenant, bal, rate, ver) VALUES (1, 7, 0.10, '1000000000.000000000000000001', 2)")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO ledger (id, tenant) VALUES (2, 7)")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO ledger (id, tenant, bal) VALUES (3, 7, 250.50), (4, 7, 100.00), (5, 9, 500.00)")
            .is_ok()
    );

    let def_row = cli.query("SELECT bal, rate, ver, status FROM ledger WHERE id = 2");
    assert!(def_row.is_ok(), "{:?}", def_row.error_msg);
    assert_eq!(
        def_row.text_rows(),
        vec![vec![
            Some("0.00".into()),
            Some("1.000000000000000000".into()),
            Some("1".into()),
            Some("open".into()),
        ]]
    );

    let exact_add = cli.query("SELECT bal + 0.20, rate * '2.500000000000000000' FROM ledger WHERE id = 1");
    assert!(exact_add.is_ok(), "{:?}", exact_add.error_msg);
    assert_eq!(
        exact_add.text_rows(),
        vec![vec![
            Some("0.30".into()),
            Some("2500000000.000000000000000003".into()),
        ]]
    );

    let sum_res = cli.query("SELECT SUM(bal) FROM ledger WHERE tenant = 7");
    assert!(sum_res.is_ok(), "{:?}", sum_res.error_msg);
    assert_eq!(sum_res.text_rows(), vec![vec![Some("350.60".into())]]);

    let ord = cli.query(
        "SELECT id, bal FROM ledger WHERE tenant = 7 AND bal >= 100.00 ORDER BY bal DESC",
    );
    assert!(ord.is_ok(), "{:?}", ord.error_msg);
    assert_eq!(
        ord.text_rows(),
        vec![
            vec![Some("3".into()), Some("250.50".into())],
            vec![Some("4".into()), Some("100.00".into())],
        ]
    );

    let bad_chk = cli.query("INSERT INTO ledger (id, tenant, bal) VALUES (99, 7, -0.01)");
    assert_eq!(bad_chk.error_sqlstate.as_deref(), Some("23514"));

    let bad_upd_chk = cli.query("UPDATE ledger SET bal = bal - 5.00 WHERE id = 1");
    assert_eq!(bad_upd_chk.error_sqlstate.as_deref(), Some("23514"));

    let ovf = cli.query("SELECT 9223372036854775807 + 1");
    assert_eq!(ovf.error_sqlstate.as_deref(), Some("22003"));

    let div0 = cli.query("SELECT 10 / 0");
    assert_eq!(div0.error_sqlstate.as_deref(), Some("22012"));

    let stale_upsert = cli.query(
        "INSERT INTO ledger (id, tenant, bal, ver) VALUES (1, 7, 999.00, 1) ON CONFLICT (id) DO UPDATE SET bal = EXCLUDED.bal, ver = EXCLUDED.ver WHERE EXCLUDED.ver > ver",
    );
    assert!(stale_upsert.is_ok(), "{:?}", stale_upsert.error_msg);
    assert_eq!(stale_upsert.rows_affected, 0);
    assert_eq!(
        cli.query("SELECT bal, ver FROM ledger WHERE id = 1")
            .text_rows(),
        vec![vec![Some("0.10".into()), Some("2".into())]]
    );

    let fresh_upsert = cli.query(
        "INSERT INTO ledger (id, tenant, bal, ver) VALUES (1, 7, 42.75, 3) ON CONFLICT (id) DO UPDATE SET bal = EXCLUDED.bal, ver = EXCLUDED.ver WHERE EXCLUDED.ver > ver",
    );
    assert!(fresh_upsert.is_ok(), "{:?}", fresh_upsert.error_msg);
    assert_eq!(fresh_upsert.rows_affected, 1);
    assert_eq!(
        cli.query("SELECT bal, ver FROM ledger WHERE id = 1")
            .text_rows(),
        vec![vec![Some("42.75".into()), Some("3".into())]]
    );

    let upd_exp = explain_text(
        &mut cli,
        "EXPLAIN UPDATE ledger SET status = 'vip' WHERE tenant = 7 AND bal >= 100.00",
    );
    assert!(
        upd_exp.contains("index_id=Some("),
        "expected UPDATE via secondary index:\n{upd_exp}"
    );
    let upd_rep = cli.query("UPDATE ledger SET status = 'vip' WHERE tenant = 7 AND bal >= 100.00");
    assert!(upd_rep.is_ok(), "{:?}", upd_rep.error_msg);
    assert_eq!(upd_rep.rows_affected, 2);

    let del_exp = explain_text(
        &mut cli,
        "EXPLAIN DELETE FROM ledger WHERE tenant = 7 AND bal < 1.00",
    );
    assert!(
        del_exp.contains("index_id=Some("),
        "expected DELETE via secondary index:\n{del_exp}"
    );
    let del_rep = cli.query("DELETE FROM ledger WHERE tenant = 7 AND bal < 1.00");
    assert!(del_rep.is_ok(), "{:?}", del_rep.error_msg);
    assert_eq!(del_rep.rows_affected, 1);

    let remaining = cli.query("SELECT id, status FROM ledger WHERE tenant = 7 ORDER BY id ASC");
    assert_eq!(
        remaining.text_rows(),
        vec![
            vec![Some("1".into()), Some("open".into())],
            vec![Some("3".into()), Some("vip".into())],
            vec![Some("4".into()), Some("vip".into())],
        ]
    );

    drop(cli);
    srv.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn online_alter_table_and_recovery() {
    let dir = temp_data_dir("pure_oltp_alter");
    {
        let srv = start_single(dir.clone(), 4);
        let mut cli = Znw1Client::connect_trust(srv.listen_addr());
        assert!(
            cli.query(
                "CREATE TABLE accounts (id BIGINT PRIMARY KEY, note TEXT, score BIGINT)"
            )
            .is_ok()
        );
        for i in 1..=6i64 {
            let score = if i == 6 { "NULL".to_string() } else { (i * 10).to_string() };
            assert!(
                cli.query(&format!(
                    "INSERT INTO accounts (id, note, score) VALUES ({i}, 'n{i}', {score})"
                ))
                .is_ok()
            );
        }

        assert!(
            !cli.query("ALTER TABLE accounts ADD COLUMN bad BIGINT NOT NULL")
                .is_ok(),
            "ADD COLUMN NOT NULL without DEFAULT on non-empty table must fail"
        );
        assert!(
            cli.query("ALTER TABLE accounts ADD COLUMN tier TEXT NOT NULL DEFAULT 'free' CHECK (tier != 'banned')")
                .is_ok()
        );
        let after_add = cli.query("SELECT id, tier FROM accounts WHERE id = 1");
        assert_eq!(
            after_add.text_rows(),
            vec![vec![Some("1".into()), Some("free".into())]]
        );

        assert!(
            cli.query("ALTER TABLE accounts RENAME COLUMN tier TO plan")
                .is_ok()
        );
        assert!(
            cli.query("ALTER TABLE accounts DROP COLUMN note")
                .is_ok()
        );
        assert!(
            !cli.query("ALTER TABLE accounts ALTER COLUMN score SET NOT NULL")
                .is_ok(),
            "SET NOT NULL must fail when NULL exists"
        );
        assert!(
            cli.query("UPDATE accounts SET score = 60 WHERE id = 6")
                .is_ok()
        );
        assert!(
            cli.query("ALTER TABLE accounts ALTER COLUMN score SET NOT NULL")
                .is_ok()
        );
        assert!(
            !cli.query("INSERT INTO accounts (id, score, plan) VALUES (7, NULL, 'pro')")
                .is_ok()
        );
        assert!(
            cli.query("INSERT INTO accounts (id, score, plan) VALUES (7, 70, 'pro')")
                .is_ok()
        );
        let banned = cli.query("INSERT INTO accounts (id, score, plan) VALUES (8, 80, 'banned')");
        assert_eq!(banned.error_sqlstate.as_deref(), Some("23514"));

        drop(cli);
        srv.shutdown();
    }

    {
        let srv = start_single(dir.clone(), 4);
        let mut cli = Znw1Client::connect_trust(srv.listen_addr());
        let rows = cli.query("SELECT * FROM accounts WHERE id IN (1, 7) ORDER BY id ASC");
        assert!(rows.is_ok(), "{:?}", rows.error_msg);
        assert_eq!(rows.col_names(), vec!["id", "score", "plan"]);
        assert_eq!(
            rows.text_rows(),
            vec![
                vec![Some("1".into()), Some("10".into()), Some("free".into())],
                vec![Some("7".into()), Some("70".into()), Some("pro".into())],
            ]
        );
        assert!(
            cli.query("ALTER TABLE accounts ALTER COLUMN score DROP NOT NULL")
                .is_ok()
        );
        assert!(
            cli.query("INSERT INTO accounts (id, score) VALUES (8, NULL)")
                .is_ok()
        );
        drop(cli);
        srv.shutdown();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn savepoint_work_mem_and_raft_decimal() {
    let dir = temp_data_dir("pure_oltp_sp");
    let srv = start_single(dir.clone(), 1000);
    let mut cli = Znw1Client::connect_trust(srv.listen_addr());

    assert!(
        cli.query("CREATE TABLE items (id BIGINT PRIMARY KEY, val BIGINT NOT NULL)")
            .is_ok()
    );
    let tx = cli.begin_tx().unwrap();
    assert!(cli.query_tx(tx, "INSERT INTO items VALUES (1, 10)").is_ok());
    assert!(cli.query_tx(tx, "SAVEPOINT sp1").is_ok());
    assert!(cli.query_tx(tx, "INSERT INTO items VALUES (2, 20)").is_ok());
    assert!(cli.query_tx(tx, "SAVEPOINT sp2").is_ok());
    assert!(cli.query_tx(tx, "INSERT INTO items VALUES (3, 30)").is_ok());
    assert!(cli.query_tx(tx, "ROLLBACK TO SAVEPOINT sp1").is_ok());
    assert!(cli.query_tx(tx, "INSERT INTO items VALUES (4, 40)").is_ok());
    assert!(cli.query_tx(tx, "RELEASE SAVEPOINT sp1").is_ok());
    cli.commit_tx(tx).unwrap();

    let sp_rows = cli.query("SELECT id FROM items ORDER BY id ASC");
    assert_eq!(
        sp_rows.rows,
        vec![vec![WireValue::Int64(1)], vec![WireValue::Int64(4)]]
    );

    let mut sql = String::from("INSERT INTO items VALUES ");
    for i in 10..410i64 {
        if i > 10 {
            sql.push(',');
        }
        use std::fmt::Write;
        let _ = write!(sql, "({i}, {i})");
    }
    assert!(cli.query(&sql).is_ok());
    assert!(cli.query("SET work_mem_kb = 1").is_ok());
    let oom = cli.query("SELECT id FROM items ORDER BY val DESC");
    assert_eq!(oom.error_sqlstate.as_deref(), Some("53200"));
    assert!(cli.query("SET work_mem_kb = 0").is_ok());
    let ok = cli.query("SELECT id FROM items ORDER BY val DESC LIMIT 2");
    assert!(ok.is_ok(), "{:?}", ok.error_msg);
    assert_eq!(ok.rows.len(), 2);

    drop(cli);
    srv.shutdown();
    let _ = std::fs::remove_dir_all(&dir);

    let rdir = temp_data_dir("pure_oltp_raft");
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
    let psk = b"zenon-pure-oltp-raft".to_vec();
    let servers: Vec<ZenonServer> = (0..3)
        .map(|i| {
            let cfg = ServerConfig {
                listen_addr: client_addrs[i],
                data_dir: rdir.join(format!("node_{}", i + 1)),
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

    let mut lcli = Znw1Client::connect_trust(client_addrs[leader_idx]);
    assert!(
        lcli.query("CREATE TABLE wallets (id BIGINT PRIMARY KEY, amt DECIMAL(10, 2) NOT NULL)")
            .is_ok()
    );
    assert!(
        lcli.query("INSERT INTO wallets VALUES (1, 12.34), (2, 56.78)")
            .is_ok()
    );
    let r_alt = lcli.query("ALTER TABLE wallets ADD COLUMN cur TEXT NOT NULL DEFAULT 'VND'");
    assert!(r_alt.is_ok(), "alter failed: {:?}", r_alt.error_msg);

    let mut fcli = Znw1Client::connect_trust(client_addrs[follower_idx]);
    assert!(wait_until(Duration::from_secs(5), || {
        let r = fcli.query("SELECT id, amt, cur FROM wallets ORDER BY id ASC");
        r.is_ok()
            && r.text_rows()
                == vec![
                    vec![Some("1".into()), Some("12.34".into()), Some("VND".into())],
                    vec![Some("2".into()), Some("56.78".into()), Some("VND".into())],
                ]
    }));

    drop(lcli);
    drop(fcli);
    for s in servers {
        s.shutdown();
    }
    let _ = std::fs::remove_dir_all(&rdir);
}
