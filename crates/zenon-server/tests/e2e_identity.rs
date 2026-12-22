mod common;

use std::net::SocketAddr;
use std::time::Duration;

use serde_json::Value as JsonValue;
use zenon_server::{
    AuthMode, FailureDomain, NodeId, PeerSpec, ReplicaRole, ServerConfig, TopologyMode, ZenonServer,
};
use zenon_transport::WireValue;

use common::{Znw1Client, http_request, reserve_ports, temp_data_dir, test_wal_config, wait_until};

#[test]
fn scram_rbac_revoke() {
    let data_dir = temp_data_dir("znw1_rbac");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        admin_addr: Some("127.0.0.1:0".parse().unwrap()),
        data_dir: data_dir.clone(),
        cores: 1,
        auth: AuthMode::Identity {
            root_password: "root_secret".into(),
        },
        wal_config: test_wal_config(),
        max_slab_conns: 64,
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg.clone()).unwrap();
    let addr = server.listen_addr();
    let admin_addr = server.admin_addr().unwrap();

    let (st, ep_body) = http_request(admin_addr, "GET", "/identity/epoch");
    assert_eq!(st, 200);
    assert!(!ep_body.contains("role_level"));
    assert!(!ep_body.contains("root_secret"));
    let ep_json: JsonValue = serde_json::from_str(&ep_body).unwrap();
    assert_eq!(ep_json["epoch"].as_u64(), Some(1));
    assert_eq!(ep_json["users"].as_u64(), Some(1));
    assert_eq!(ep_json["global_roles"].as_u64(), Some(1));

    let mut sys_root = Znw1Client::connect_plain(addr, "root", "root_secret", "system").unwrap();
    let owner_perms = "CREATE_TABLE, DROP_TABLE, CREATE_ROLE, DROP_ROLE, CREATE_USER, DROP_USER, GRANT_PERM, REVOKE_PERM, RESET_PASSWORD, SELECT, INSERT, UPDATE, DELETE";
    assert!(
        sys_root
            .query(&format!(
                "CREATE ROLE app_owner_r LEVEL 50000 WITH PERMISSIONS {owner_perms}"
            ))
            .is_ok()
    );
    assert!(
        sys_root
            .query("CREATE USER app_owner PASSWORD 'owner_pw' ROLE app_owner_r")
            .is_ok()
    );
    assert!(
        sys_root
            .query("CREATE NAMESPACE app_ns OWNER app_owner")
            .is_ok()
    );

    let mut root = Znw1Client::connect_plain(addr, "app_owner", "owner_pw", "app_ns").unwrap();
    let r = root.query("CREATE TABLE items (id BIGINT PRIMARY KEY, val BIGINT)");
    assert!(r.is_ok(), "create table err: {:?}", r.error_msg);

    let r = root.query(
        "CREATE ROLE admin_a LEVEL 1000 WITH PERMISSIONS CREATE_ROLE, DROP_ROLE, CREATE_USER, DROP_USER, GRANT_PERM, REVOKE_PERM, SELECT, INSERT",
    );
    assert!(r.is_ok(), "{:?}", r.error_msg);
    let r = root.query(
        "CREATE ROLE admin_b LEVEL 1000 WITH PERMISSIONS CREATE_ROLE, DROP_ROLE, CREATE_USER, DROP_USER, GRANT_PERM, REVOKE_PERM, SELECT, INSERT",
    );
    assert!(r.is_ok(), "{:?}", r.error_msg);
    let r = root.query("CREATE USER alice PASSWORD 'alice_pw' ROLE admin_a");
    assert!(r.is_ok(), "{:?}", r.error_msg);
    let r = root.query("CREATE USER bob PASSWORD 'bob_pw' ROLE admin_b");
    assert!(r.is_ok(), "{:?}", r.error_msg);

    let mut alice = Znw1Client::connect_plain(addr, "alice", "alice_pw", "app_ns").unwrap();

    let roles_res = alice.query("SHOW ROLES");
    assert!(roles_res.is_ok());
    assert!(
        !roles_res
            .col_names()
            .iter()
            .any(|c| c.eq_ignore_ascii_case("role_level"))
    );
    assert!(
        roles_res.rows.is_empty(),
        "alice must not see root or peers: {:?}",
        roles_res.rows
    );

    let users_res = alice.query("SHOW USERS");
    assert!(users_res.is_ok());
    assert!(
        !users_res
            .col_names()
            .iter()
            .any(|c| c.eq_ignore_ascii_case("role_level") || c.eq_ignore_ascii_case("scram"))
    );
    assert!(
        users_res.rows.is_empty(),
        "alice must not see root or bob: {:?}",
        users_res.rows
    );

    for denied_sql in [
        "DROP ROLE admin_b",
        "GRANT SELECT TO ROLE admin_b",
        "DROP USER bob",
        "DROP USER app_owner",
        "DROP ROLE app_owner_r",
    ] {
        let res = alice.query(denied_sql);
        assert_eq!(
            res.error_sqlstate.as_deref(),
            Some("42P01"),
            "expected NotFound for `{denied_sql}`, got {:?} / {:?}",
            res.error_sqlstate,
            res.error_msg
        );
    }

    for rank_sql in [
        "CREATE ROLE cloned LEVEL 1000 WITH PERMISSIONS SELECT",
        "CREATE ROLE super_clone LEVEL 65535 WITH PERMISSIONS SELECT",
    ] {
        let res = alice.query(rank_sql);
        assert_eq!(
            res.error_sqlstate.as_deref(),
            Some("42501"),
            "expected rank violation for `{rank_sql}`, got {:?} / {:?}",
            res.error_sqlstate,
            res.error_msg
        );
    }

    let esc = alice.query("CREATE ROLE escalated WITH PERMISSIONS DROP_TABLE");
    assert_eq!(esc.error_sqlstate.as_deref(), Some("42501"));

    let r = alice.query("CREATE ROLE reader WITH PERMISSIONS SELECT");
    assert!(r.is_ok(), "{:?}", r.error_msg);
    let r = alice.query("CREATE USER charlie PASSWORD 'charlie_pw' ROLE reader");
    assert!(r.is_ok(), "{:?}", r.error_msg);

    let alice_roles = alice.query("SHOW ROLES");
    let alice_role_rows = alice_roles.text_rows();
    assert_eq!(alice_role_rows.len(), 1);
    assert_eq!(alice_role_rows[0][2].as_deref(), Some("reader"));

    let mut charlie = Znw1Client::connect_plain(addr, "charlie", "charlie_pw", "app_ns").unwrap();
    let sel = charlie.query("SELECT * FROM items");
    assert!(sel.is_ok(), "{:?}", sel.error_msg);

    let ins_denied = charlie.query("INSERT INTO items (id, val) VALUES (1, 100)");
    assert_eq!(ins_denied.error_sqlstate.as_deref(), Some("42501"));

    let r = alice.query("GRANT INSERT ON TABLE items TO ROLE reader");
    assert!(r.is_ok(), "{:?}", r.error_msg);

    let ins_ok = charlie.query("INSERT INTO items (id, val) VALUES (1, 100)");
    assert!(ins_ok.is_ok(), "{:?}", ins_ok.error_msg);

    let r = alice.query("REVOKE INSERT ON TABLE items FROM ROLE reader");
    assert!(r.is_ok(), "{:?}", r.error_msg);

    let ins_revoked = charlie.query("INSERT INTO items (id, val) VALUES (2, 200)");
    assert_eq!(ins_revoked.error_sqlstate.as_deref(), Some("42501"));

    let r = alice.query("DROP USER charlie");
    assert!(r.is_ok(), "{:?}", r.error_msg);

    let kicked = charlie.query("SELECT * FROM items");
    assert_eq!(kicked.error_sqlstate.as_deref(), Some("28P01"));
    assert!(
        kicked
            .error_msg
            .as_deref()
            .unwrap_or("")
            .contains("session revoked")
    );
    let after_kick = charlie.query("SELECT * FROM items");
    assert!(
        after_kick.closed,
        "expected dropped user session to close after revocation"
    );

    let mut saw_rate_limit = false;
    for _ in 0..8 {
        let err = Znw1Client::connect_plain(addr, "alice", "wrong_pw", "app_ns")
            .err()
            .unwrap();
        assert_eq!(err.0, "28P01");
        if err.1.contains("rate limited") {
            saw_rate_limit = true;
            break;
        }
    }
    assert!(
        saw_rate_limit,
        "expected preemptive auth rate limiter to trigger"
    );

    alice.close();
    root.close();
    sys_root.close();
    server.shutdown();

    let raw_bin = std::fs::read(data_dir.join("identity.bin")).unwrap();
    for secret in ["root_secret", "alice_pw", "bob_pw", "charlie_pw"] {
        assert!(
            !raw_bin
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "plaintext secret leaked in identity.bin"
        );
    }

    let restarted = ZenonServer::start(cfg).unwrap();
    let restart_addr = restarted.listen_addr();
    let mut alice2 =
        Znw1Client::connect_plain(restart_addr, "alice", "alice_pw", "app_ns").unwrap();
    let rows = alice2.query("SELECT id, val FROM items");
    assert!(rows.is_ok());
    assert_eq!(
        rows.text_rows(),
        vec![vec![Some("1".into()), Some("100".into())]]
    );
    assert!(Znw1Client::connect_plain(restart_addr, "charlie", "charlie_pw", "app_ns").is_err());

    alice2.close();
    restarted.shutdown();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn password_auth_revoke() {
    let data_dir = temp_data_dir("znw1_pw_rbac");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.clone(),
        cores: 1,
        auth: AuthMode::Identity {
            root_password: "root_secret".into(),
        },
        wal_config: test_wal_config(),
        max_slab_conns: 64,
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let addr = server.listen_addr();

    let mut sys = Znw1Client::connect_plain(addr, "root", "root_secret", "system").unwrap();
    assert!(
        sys.query(
            "CREATE ROLE pw_owner_r LEVEL 500 WITH PERMISSIONS SELECT, INSERT, UPDATE, CREATE_TABLE, CREATE_ROLE, CREATE_USER, DROP_USER"
        )
        .is_ok()
    );
    assert!(
        sys.query("CREATE USER pw_owner PASSWORD 'owner_pw' ROLE pw_owner_r")
            .is_ok()
    );
    assert!(sys.query("CREATE NAMESPACE pw_ns OWNER pw_owner").is_ok());
    sys.close();

    let mut root = Znw1Client::connect_plain(addr, "pw_owner", "owner_pw", "pw_ns").unwrap();
    assert!(
        root.query("CREATE TABLE metrics_t (id BIGINT PRIMARY KEY, val BIGINT NOT NULL)")
            .is_ok()
    );
    assert!(
        root.query("INSERT INTO metrics_t (id, val) VALUES (1, 10)")
            .is_ok()
    );
    assert!(
        root.query("CREATE ROLE reader LEVEL 100 WITH PERMISSIONS SELECT")
            .is_ok()
    );
    assert!(
        root.query("CREATE USER reader_user PASSWORD 'reader_pass' ROLE reader")
            .is_ok()
    );

    let mut raw = Znw1Client::connect_plain_raw(addr).unwrap();
    raw.hello("reader_user", "pw_ns").unwrap();
    let unauth = raw.query("SELECT id, val FROM metrics_t WHERE id = 1");
    assert!(!unauth.is_ok());
    assert!(
        unauth
            .error_msg
            .as_deref()
            .unwrap_or("")
            .contains("authentication required")
    );

    let mut bad_pw = Znw1Client::connect_plain_raw(addr).unwrap();
    bad_pw.hello("reader_user", "pw_ns").unwrap();
    assert!(bad_pw.auth_password("wrong_pass").is_err());

    let mut pw_cli = Znw1Client::connect_plain_raw(addr).unwrap();
    pw_cli.hello("reader_user", "pw_ns").unwrap();
    pw_cli.auth_password("reader_pass").unwrap();

    let sel = pw_cli.query("SELECT id, val FROM metrics_t WHERE id = 1");
    assert!(sel.is_ok(), "{:?}", sel.error_msg);
    assert_eq!(
        sel.rows,
        vec![vec![WireValue::Int64(1), WireValue::Int64(10)]]
    );

    let upd = pw_cli.query("UPDATE metrics_t SET val = 15 WHERE id = 1");
    assert_eq!(upd.error_sqlstate.as_deref(), Some("42501"));
    assert!(
        upd.error_msg
            .as_deref()
            .unwrap_or("")
            .contains("permission denied")
    );

    assert!(root.query("DROP USER reader_user").is_ok());

    let kicked = pw_cli.query("SELECT id, val FROM metrics_t WHERE id = 1");
    assert_eq!(kicked.error_sqlstate.as_deref(), Some("28P01"));
    assert!(
        kicked
            .error_msg
            .as_deref()
            .unwrap_or("")
            .contains("session revoked")
    );

    root.close();
    server.shutdown();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn cluster_meta_raft_identity() {
    let base_dir = temp_data_dir("cluster_3node");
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
    let zones = ["az-a", "az-b", "az-c"];
    let peers: Vec<PeerSpec> = (0..3)
        .map(|i| PeerSpec {
            node_id: NodeId((i + 1) as u32),
            peer_addr: peer_addrs[i],
            client_addr: client_addrs[i],
            role: roles[i],
            domain: FailureDomain {
                region: "us-east-1".into(),
                zone: zones[i].into(),
                rack: format!("r{}", i + 1),
            },
        })
        .collect();

    let psk = b"zenon-phase5-cluster-psk".to_vec();
    let servers: Vec<ZenonServer> = (0..3)
        .map(|i| {
            let cfg = ServerConfig {
                listen_addr: client_addrs[i],
                data_dir: base_dir.join(format!("node_{}", i + 1)),
                cores: 1,
                auth: AuthMode::Identity {
                    root_password: "cluster_root".into(),
                },
                admin_addr: Some(admin_addrs[i]),
                wal_config: test_wal_config(),
                max_slab_conns: 64,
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
    let elected = wait_until(Duration::from_secs(6), || {
        let mut leaders = Vec::new();
        for (i, addr) in admin_addrs.iter().enumerate() {
            let (st, body) = http_request(*addr, "GET", "/topology");
            if st == 200
                && let Ok(v) = serde_json::from_str::<JsonValue>(&body)
                && v["raft_role"] == "Leader"
            {
                leaders.push(i);
            }
        }
        if leaders.len() == 1 {
            leader_idx = leaders[0];
            true
        } else {
            false
        }
    });
    assert!(elected, "3-node quorum cluster failed to elect leader");
    let follower_idx = (leader_idx + 1) % 3;

    let mut sys =
        Znw1Client::connect_plain(client_addrs[leader_idx], "root", "cluster_root", "system")
            .unwrap();
    assert!(
        sys.query(
            "CREATE ROLE edge_owner_r LEVEL 500 WITH PERMISSIONS SELECT, INSERT, CREATE_TABLE, CREATE_ROLE, CREATE_USER, DROP_USER"
        )
        .is_ok()
    );
    assert!(
        sys.query("CREATE USER edge_owner PASSWORD 'owner_pw' ROLE edge_owner_r")
            .is_ok()
    );
    assert!(
        sys.query("CREATE NAMESPACE edge_ns OWNER edge_owner")
            .is_ok()
    );

    let mut root = Znw1Client::connect_plain(
        client_addrs[leader_idx],
        "edge_owner",
        "owner_pw",
        "edge_ns",
    )
    .unwrap();
    assert!(
        root.query("CREATE TABLE edge_items (id BIGINT PRIMARY KEY, val BIGINT)")
            .is_ok()
    );
    assert!(
        root.query("INSERT INTO edge_items (id, val) VALUES (7, 77)")
            .is_ok()
    );
    let r = root.query("CREATE ROLE edge_reader LEVEL 100 WITH PERMISSIONS SELECT");
    assert!(r.is_ok(), "{:?}", r.error_msg);
    let r = root.query("CREATE USER dave PASSWORD 'dave_pw' ROLE edge_reader");
    assert!(r.is_ok(), "{:?}", r.error_msg);

    let (_, leader_ep_body) = http_request(admin_addrs[leader_idx], "GET", "/identity/epoch");
    let leader_ep: JsonValue = serde_json::from_str(&leader_ep_body).unwrap();
    let target_epoch = leader_ep["epoch"].as_u64().unwrap();
    assert!(target_epoch >= 5);

    let replicated = wait_until(Duration::from_secs(5), || {
        let (st, body) = http_request(admin_addrs[follower_idx], "GET", "/identity/epoch");
        if st != 200 {
            return false;
        }
        assert!(!body.contains("role_level"));
        assert!(!body.contains("cluster_root"));
        let v: JsonValue = serde_json::from_str(&body).unwrap();
        v["epoch"].as_u64() == Some(target_epoch) && v["users"].as_u64() == Some(3)
    });
    assert!(
        replicated,
        "Meta-Raft identity epoch did not replicate to follower"
    );

    let mut dave =
        Znw1Client::connect_plain(client_addrs[follower_idx], "dave", "dave_pw", "edge_ns")
            .unwrap();
    let data_ready = wait_until(Duration::from_secs(5), || {
        let res = dave.query("SELECT id, val FROM edge_items");
        res.is_ok() && res.text_rows() == vec![vec![Some("7".into()), Some("77".into())]]
    });
    assert!(
        data_ready,
        "dave SELECT on follower did not observe replicated row"
    );

    let ins_denied = dave.query("INSERT INTO edge_items (id, val) VALUES (8, 88)");
    assert_eq!(ins_denied.error_sqlstate.as_deref(), Some("42501"));

    let r = root.query("DROP USER dave");
    assert!(r.is_ok(), "{:?}", r.error_msg);

    let (_, drop_ep_body) = http_request(admin_addrs[leader_idx], "GET", "/identity/epoch");
    let drop_epoch = serde_json::from_str::<JsonValue>(&drop_ep_body).unwrap()["epoch"]
        .as_u64()
        .unwrap();
    assert!(drop_epoch > target_epoch);

    let drop_replicated = wait_until(Duration::from_secs(5), || {
        let (st, body) = http_request(admin_addrs[follower_idx], "GET", "/identity/epoch");
        if st != 200 {
            return false;
        }
        serde_json::from_str::<JsonValue>(&body).unwrap()["epoch"].as_u64() == Some(drop_epoch)
    });
    assert!(drop_replicated, "DROP USER did not replicate to follower");

    let kicked = dave.query("SELECT id, val FROM edge_items");
    assert_eq!(kicked.error_sqlstate.as_deref(), Some("28P01"));
    assert!(
        kicked
            .error_msg
            .as_deref()
            .unwrap_or("")
            .contains("session revoked")
    );
    let after_kick = dave.query("SELECT id, val FROM edge_items");
    assert!(after_kick.closed, "dave session on follower must be kicked");

    root.close();
    for s in servers {
        s.shutdown();
    }
    let _ = std::fs::remove_dir_all(&base_dir);
}
