mod common;

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

use serde_json::Value as JsonValue;
use zenon_core::NamespaceId;
use zenon_server::{AuthMode, NamespaceQuota, ServerConfig, ZenonServer};
use zenon_storage::namespace_dir;
use zenon_transport::{CtlOp, CtlStatus, UdsClient};

use common::{Znw1Client, temp_data_dir, test_wal_config};

#[test]
fn ns_hard_isolation_and_quota() {
    let data_dir = temp_data_dir("ns_iso_quota");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.clone(),
        cores: 1,
        auth: AuthMode::Trust,
        wal_config: test_wal_config(),
        max_slab_conns: 64,
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let addr = server.listen_addr();

    let mut cli = Znw1Client::connect_trust(addr);
    assert!(cli.query("CREATE NAMESPACE ns_alpha").is_ok());
    assert!(cli.query("CREATE NAMESPACE ns_beta").is_ok());

    assert!(cli.query("USE NAMESPACE ns_alpha").is_ok());
    assert!(
        cli.query("CREATE TABLE orders (id BIGINT PRIMARY KEY, note TEXT)")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO orders (id, note) VALUES (1, 'alpha-one'), (2, 'alpha-two')")
            .is_ok()
    );

    assert!(cli.query("USE NAMESPACE ns_beta").is_ok());
    assert!(
        cli.query("CREATE TABLE orders (id BIGINT PRIMARY KEY, note TEXT)")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO orders (id, note) VALUES (1, 'beta-only')")
            .is_ok()
    );

    let beta_rows = cli.query("SELECT id, note FROM orders ORDER BY id");
    assert!(beta_rows.is_ok());
    assert_eq!(
        beta_rows.text_rows(),
        vec![vec![Some("1".into()), Some("beta-only".into())]]
    );

    assert!(cli.query("USE NAMESPACE ns_alpha").is_ok());
    let alpha_rows = cli.query("SELECT id, note FROM orders ORDER BY id");
    assert!(alpha_rows.is_ok());
    assert_eq!(
        alpha_rows.text_rows(),
        vec![
            vec![Some("1".into()), Some("alpha-one".into())],
            vec![Some("2".into()), Some("alpha-two".into())],
        ]
    );

    let ns_list = server.list_namespaces().unwrap();
    let alpha_id = ns_list.iter().find(|n| n.name == "ns_alpha").unwrap().ns_id;
    let beta_id = ns_list.iter().find(|n| n.name == "ns_beta").unwrap().ns_id;
    assert_ne!(alpha_id, beta_id);
    assert!(namespace_dir(&data_dir, alpha_id).join("pax").is_dir());
    assert!(namespace_dir(&data_dir, beta_id).join("pax").is_dir());

    let alpha_ram = ns_list
        .iter()
        .find(|n| n.name == "ns_alpha")
        .unwrap()
        .ram_bytes;
    server
        .set_namespace_quota(
            NamespaceId(alpha_id),
            NamespaceQuota {
                max_ram_bytes: alpha_ram + 32,
                ..NamespaceQuota::default()
            },
        )
        .unwrap();

    let quota_err = cli.query("INSERT INTO orders (id, note) VALUES (3, 'overflow-payload-xyz')");
    assert_eq!(quota_err.error_sqlstate.as_deref(), Some("53300"));
    assert!(
        quota_err
            .error_msg
            .as_deref()
            .unwrap_or("")
            .contains("quota exceeded")
    );

    assert!(cli.query("USE NAMESPACE ns_beta").is_ok());
    let beta_ok = cli.query("INSERT INTO orders (id, note) VALUES (2, 'beta-unaffected')");
    assert!(
        beta_ok.is_ok(),
        "beta must be unaffected by alpha quota: {:?}",
        beta_ok.error_msg
    );
    let beta_after = cli.query("SELECT id, note FROM orders ORDER BY id");
    assert_eq!(beta_after.rows.len(), 2);

    cli.close();
    server.shutdown();
    let _ = fs::remove_dir_all(&data_dir);
}

#[test]
fn ns_uniform_user_binding_and_switch() {
    let data_dir = temp_data_dir("ns_uniform_rbac");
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

    let mut root = Znw1Client::connect_plain(addr, "root", "root_secret", "").unwrap();
    for sql in [
        "CREATE NAMESPACE ns_alpha",
        "CREATE NAMESPACE ns_beta",
        "CREATE NAMESPACE ns_gamma",
        "USE NAMESPACE ns_alpha",
        "CREATE TABLE orders (id BIGINT PRIMARY KEY, val BIGINT)",
        "INSERT INTO orders (id, val) VALUES (10, 100)",
        "USE NAMESPACE ns_beta",
        "CREATE TABLE orders (id BIGINT PRIMARY KEY, val BIGINT)",
        "INSERT INTO orders (id, val) VALUES (20, 200)",
    ] {
        let r = root.query(sql);
        assert!(r.is_ok(), "{sql} -> {:?}", r.error_msg);
    }

    let ns_list = server.list_namespaces().unwrap();
    let alpha_id = ns_list.iter().find(|n| n.name == "ns_alpha").unwrap().ns_id;
    let beta_id = ns_list.iter().find(|n| n.name == "ns_beta").unwrap().ns_id;

    for sql in [
        format!(
            "CREATE NAMESPACE {alpha_id} ROLE alpha_admin LEVEL 200 WITH PERMISSIONS SELECT, INSERT, CREATE_TABLE"
        ),
        format!("CREATE NAMESPACE {alpha_id} ROLE alpha_ro LEVEL 50 WITH PERMISSIONS SELECT"),
        format!("CREATE NAMESPACE {beta_id} ROLE beta_ro LEVEL 50 WITH PERMISSIONS SELECT"),
        "CREATE GLOBAL ROLE sys_auditor LEVEL 100 WITH PERMISSIONS SELECT".into(),
        format!("CREATE USER alice PASSWORD 'alice_pw' ROLE NAMESPACE {alpha_id} alpha_admin"),
        "GRANT NAMESPACE ns_beta ROLE beta_ro TO USER alice".into(),
        "USE NAMESPACE system".into(),
        "CREATE USER sys_only PASSWORD 'sys_pw' ROLE GLOBAL sys_auditor".into(),
    ] {
        let r = root.query(&sql);
        assert!(r.is_ok(), "{sql} -> {:?}", r.error_msg);
    }

    let mut alice = Znw1Client::connect_plain(addr, "alice", "alice_pw", "ns_alpha").unwrap();
    assert!(
        alice
            .query("INSERT INTO orders (id, val) VALUES (11, 110)")
            .is_ok()
    );
    let a_sel = alice.query("SELECT id, val FROM orders ORDER BY id");
    assert_eq!(
        a_sel.text_rows(),
        vec![
            vec![Some("10".into()), Some("100".into())],
            vec![Some("11".into()), Some("110".into())],
        ]
    );

    let show_ns = alice.query("SHOW NAMESPACES");
    assert!(show_ns.is_ok());
    let show_rows = show_ns.text_rows();
    let visible_names: Vec<&str> = show_rows.iter().filter_map(|r| r[1].as_deref()).collect();
    assert_eq!(visible_names, vec!["ns_alpha", "ns_beta"]);

    let gamma_denied = alice.query("USE NAMESPACE ns_gamma");
    assert_eq!(gamma_denied.error_sqlstate.as_deref(), Some("42P01"));
    let sys_denied = alice.query("SELECT * FROM system.namespaces");
    assert_eq!(sys_denied.error_sqlstate.as_deref(), Some("42P01"));

    assert!(alice.query("USE NAMESPACE ns_beta").is_ok());
    let b_sel = alice.query("SELECT id, val FROM orders");
    assert!(b_sel.is_ok());
    assert_eq!(
        b_sel.text_rows(),
        vec![vec![Some("20".into()), Some("200".into())]]
    );
    let b_ins = alice.query("INSERT INTO orders (id, val) VALUES (21, 210)");
    assert_eq!(b_ins.error_sqlstate.as_deref(), Some("42501"));

    assert!(Znw1Client::connect_plain(addr, "sys_only", "sys_pw", "ns_alpha").is_err());
    let mut sys_only = Znw1Client::connect_plain(addr, "sys_only", "sys_pw", "system").unwrap();
    let s_ns = sys_only.query("SELECT * FROM system.namespaces");
    assert!(s_ns.is_ok(), "{:?}", s_ns.error_msg);
    assert!(s_ns.rows.len() >= 5);
    let s_hw = sys_only.query("SELECT * FROM system.hardware");
    assert!(s_hw.is_ok(), "{:?}", s_hw.error_msg);
    assert_eq!(s_hw.rows.len(), 1);
    let s_roles = sys_only.query("SELECT * FROM system.roles");
    assert!(s_roles.is_ok(), "{:?}", s_roles.error_msg);
    assert!(
        !s_roles
            .col_names()
            .iter()
            .any(|c| c.eq_ignore_ascii_case("role_level"))
    );
    let s_users = sys_only.query("SELECT * FROM system.users");
    assert!(s_users.is_ok(), "{:?}", s_users.error_msg);
    assert!(
        !s_users
            .col_names()
            .iter()
            .any(|c| c.eq_ignore_ascii_case("role_level") || c.eq_ignore_ascii_case("scram"))
    );
    let s_wal = sys_only.query("SELECT * FROM system.wal");
    assert!(s_wal.is_ok());
    let s_nodes = sys_only.query("SELECT * FROM system.nodes");
    assert!(s_nodes.is_ok());

    let no_fallback = sys_only.query("USE NAMESPACE ns_alpha");
    assert_eq!(no_fallback.error_sqlstate.as_deref(), Some("42P01"));

    assert!(
        root.query("GRANT NAMESPACE ns_alpha ROLE alpha_ro TO USER sys_only")
            .is_ok()
    );
    assert!(sys_only.query("USE NAMESPACE ns_alpha").is_ok());
    assert_eq!(sys_only.query("SELECT id FROM orders").rows.len(), 2);

    assert!(
        root.query("GRANT NAMESPACE system ROLE sys_auditor TO USER alice")
            .is_ok()
    );
    let alice_sys_ns = alice.query("SELECT * FROM system.namespaces");
    assert!(alice_sys_ns.is_ok(), "{:?}", alice_sys_ns.error_msg);
    let alice_sys_hw = alice.query("SELECT * FROM system.hardware");
    assert!(alice_sys_hw.is_ok());
    let alice_sys_roles = alice.query("SELECT * FROM system.roles");
    assert!(alice_sys_roles.is_ok());
    assert!(
        !alice_sys_roles
            .col_names()
            .iter()
            .any(|c| c.eq_ignore_ascii_case("role_level"))
    );

    assert!(
        root.query("REVOKE NAMESPACE ns_beta FROM USER alice")
            .is_ok()
    );
    let kicked = alice.query("SELECT * FROM orders");
    assert_eq!(kicked.error_sqlstate.as_deref(), Some("28P01"));
    let after_kick = alice.query("SELECT * FROM orders");
    assert!(after_kick.closed);
    assert!(Znw1Client::connect_plain(addr, "alice", "alice_pw", "ns_beta").is_err());

    let mut alice2 = Znw1Client::connect_plain(addr, "alice", "alice_pw", "ns_alpha").unwrap();
    assert_eq!(
        alice2
            .query("USE NAMESPACE ns_beta")
            .error_sqlstate
            .as_deref(),
        Some("42P01")
    );

    alice2.close();
    sys_only.close();
    root.close();
    server.shutdown();
    let _ = fs::remove_dir_all(&data_dir);
}

#[test]
fn ns_hibernate_hardlink_drop_and_uds_ctl() {
    let data_dir = temp_data_dir("ns_hib_snap_uds");
    let uds_path = data_dir.join("zenond.sock");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        uds_socket: Some(uds_path.clone()),
        data_dir: data_dir.clone(),
        cores: 1,
        auth: AuthMode::Trust,
        wal_config: test_wal_config(),
        max_slab_conns: 64,
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let addr = server.listen_addr();

    let mut cli = Znw1Client::connect_trust(addr);
    assert!(cli.query("CREATE NAMESPACE ns_alpha").is_ok());
    assert!(cli.query("USE NAMESPACE ns_alpha").is_ok());
    assert!(
        cli.query("CREATE TABLE events (id BIGINT PRIMARY KEY, payload TEXT)")
            .is_ok()
    );
    assert!(
        cli.query(
            "INSERT INTO events (id, payload) VALUES (1, 'evt-1'), (2, 'evt-2'), (3, 'evt-3')"
        )
        .is_ok()
    );

    let ns_list = server.list_namespaces().unwrap();
    let alpha_id = ns_list.iter().find(|n| n.name == "ns_alpha").unwrap().ns_id;
    let alpha_dir = namespace_dir(&data_dir, alpha_id);

    let t0 = Instant::now();
    let snap_dir = server
        .snapshot_namespace_hardlink(NamespaceId(alpha_id), "snap_v1")
        .unwrap();
    let snap_elapsed = t0.elapsed();
    assert!(
        snap_elapsed < Duration::from_millis(500),
        "hardlink snapshot took {snap_elapsed:?}"
    );
    assert!(snap_dir.join("manifest.bin").is_file());

    let pax_dir = alpha_dir.join("pax");
    let mut hardlink_checked = false;
    for entry in fs::read_dir(&snap_dir).unwrap() {
        let entry = entry.unwrap();
        let fname = entry.file_name();
        let name = fname.to_string_lossy();
        if name.ends_with(".pax") {
            let snap_ino = fs::metadata(entry.path()).unwrap().ino();
            let src_ino = fs::metadata(pax_dir.join(&*name)).unwrap().ino();
            assert_eq!(snap_ino, src_ino, "snapshot pax file must be a hardlink");
            hardlink_checked = true;
        }
    }
    assert!(
        hardlink_checked,
        "expected at least one hardlinked .pax file"
    );

    let disk_bytes = server.hibernate_namespace(NamespaceId(alpha_id)).unwrap();
    assert!(disk_bytes > 0);

    let mut uds = UdsClient::connect(&uds_path).unwrap();
    let (status, body) = uds.request(CtlOp::Namespaces, &[]).unwrap();
    assert_eq!(status, CtlStatus::Ok);
    let parsed: JsonValue = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["total_count"].as_u64(), Some(3));
    let alpha_entry = parsed["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"].as_str() == Some("ns_alpha"))
        .unwrap();
    assert_eq!(alpha_entry["state"].as_str(), Some("Dormant"));
    assert_eq!(alpha_entry["ram_bytes"].as_u64(), Some(0));
    assert!(alpha_entry["pax_disk_bytes"].as_u64().unwrap() > 0);

    let reloaded = cli.query("SELECT id, payload FROM events ORDER BY id");
    assert!(reloaded.is_ok(), "{:?}", reloaded.error_msg);
    assert_eq!(
        reloaded.text_rows(),
        vec![
            vec![Some("1".into()), Some("evt-1".into())],
            vec![Some("2".into()), Some("evt-2".into())],
            vec![Some("3".into()), Some("evt-3".into())],
        ]
    );

    let (status2, body2) = uds.request(CtlOp::Namespaces, &[]).unwrap();
    assert_eq!(status2, CtlStatus::Ok);
    let parsed2: JsonValue = serde_json::from_slice(&body2).unwrap();
    let alpha_after = parsed2["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"].as_str() == Some("ns_alpha"))
        .unwrap();
    assert_eq!(alpha_after["state"].as_str(), Some("Active"));
    assert!(alpha_after["ram_bytes"].as_u64().unwrap() > 0);

    assert!(cli.query("USE NAMESPACE default").is_ok());
    let drop_res = cli.query("DROP NAMESPACE ns_alpha");
    assert!(drop_res.is_ok(), "{:?}", drop_res.error_msg);
    assert!(
        !alpha_dir.exists(),
        "expected hex namespace directory {} to be removed on DROP NAMESPACE",
        alpha_dir.display()
    );

    let (status3, body3) = uds.request(CtlOp::Namespaces, &[]).unwrap();
    assert_eq!(status3, CtlStatus::Ok);
    let parsed3: JsonValue = serde_json::from_slice(&body3).unwrap();
    assert_eq!(parsed3["total_count"].as_u64(), Some(2));
    assert!(
        !parsed3["namespaces"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"].as_str() == Some("ns_alpha"))
    );

    cli.close();
    server.shutdown();
    let _ = fs::remove_dir_all(&data_dir);
}
