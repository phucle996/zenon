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
fn ns_isolation_quota() {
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

    let mut default_cli = Znw1Client::connect_trust(addr);
    let non_sys_create = default_cli.query("CREATE NAMESPACE forbidden_from_default");
    assert_eq!(non_sys_create.error_sqlstate.as_deref(), Some("42501"));
    default_cli.close();

    let mut sys = Znw1Client::connect_plain(addr, "zenon", "", "system").unwrap();
    assert!(sys.query("CREATE NAMESPACE ns_alpha").is_ok());
    assert!(sys.query("CREATE NAMESPACE ns_beta").is_ok());

    let mut alpha_cli = Znw1Client::connect_plain(addr, "zenon", "", "ns_alpha").unwrap();
    assert!(
        alpha_cli
            .query("CREATE TABLE orders (id BIGINT PRIMARY KEY, note TEXT)")
            .is_ok()
    );
    assert!(
        alpha_cli
            .query("INSERT INTO orders (id, note) VALUES (1, 'alpha-one'), (2, 'alpha-two')")
            .is_ok()
    );

    let mut beta_cli = Znw1Client::connect_plain(addr, "zenon", "", "ns_beta").unwrap();
    assert!(
        beta_cli
            .query("CREATE TABLE orders (id BIGINT PRIMARY KEY, note TEXT)")
            .is_ok()
    );
    assert!(
        beta_cli
            .query("INSERT INTO orders (id, note) VALUES (1, 'beta-only')")
            .is_ok()
    );

    let beta_rows = beta_cli.query("SELECT id, note FROM orders ORDER BY id");
    assert!(beta_rows.is_ok());
    assert_eq!(
        beta_rows.text_rows(),
        vec![vec![Some("1".into()), Some("beta-only".into())]]
    );

    let alpha_rows = alpha_cli.query("SELECT id, note FROM orders ORDER BY id");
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

    let quota_err =
        alpha_cli.query("INSERT INTO orders (id, note) VALUES (3, 'overflow-payload-xyz')");
    assert_eq!(quota_err.error_sqlstate.as_deref(), Some("53300"));
    assert!(
        quota_err
            .error_msg
            .as_deref()
            .unwrap_or("")
            .contains("quota exceeded")
    );

    let beta_ok = beta_cli.query("INSERT INTO orders (id, note) VALUES (2, 'beta-unaffected')");
    assert!(
        beta_ok.is_ok(),
        "beta must be unaffected by alpha quota: {:?}",
        beta_ok.error_msg
    );
    let beta_after = beta_cli.query("SELECT id, note FROM orders ORDER BY id");
    assert_eq!(beta_after.rows.len(), 2);

    alpha_cli.close();
    beta_cli.close();
    sys.close();
    server.shutdown();
    let _ = fs::remove_dir_all(&data_dir);
}

#[test]
fn ns_user_isolation_and_owner_transfer() {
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

    assert!(
        Znw1Client::connect_plain(addr, "root", "root_secret", "default").is_err(),
        "root must only log into system (ns=0)"
    );

    let mut root = Znw1Client::connect_plain(addr, "root", "root_secret", "system").unwrap();
    assert!(!root.query("CREATE NAMESPACE missing_owner_ns").is_ok());

    for sql in [
        "CREATE ROLE bad_sys_role LEVEL 500 WITH PERMISSIONS SELECT, BACKUP_ADMIN",
        "CREATE USER bad_owner PASSWORD 'pw' ROLE bad_sys_role",
    ] {
        let r = root.query(sql);
        assert!(r.is_ok(), "{sql} -> {:?}", r.error_msg);
    }
    let bad_ns = root.query("CREATE NAMESPACE fail_fast_ns OWNER bad_owner");
    assert_eq!(bad_ns.error_sqlstate.as_deref(), Some("42501"));
    assert!(
        !server
            .list_namespaces()
            .unwrap()
            .iter()
            .any(|n| n.name == "fail_fast_ns"),
        "fail-fast check must reject before creating namespace on disk"
    );

    let owner_perms =
        "SELECT, INSERT, CREATE_TABLE, CREATE_ROLE, DROP_ROLE, CREATE_USER, DROP_USER, GRANT_PERM";
    for sql in [
        format!("CREATE ROLE alpha_owner_r LEVEL 200 WITH PERMISSIONS {owner_perms}"),
        "CREATE USER owner_a PASSWORD 'alpha_pw' ROLE alpha_owner_r".into(),
        "CREATE NAMESPACE ns_alpha OWNER owner_a".into(),
        format!("CREATE ROLE beta_owner_r LEVEL 200 WITH PERMISSIONS {owner_perms}"),
        "CREATE USER owner_b PASSWORD 'beta_pw' ROLE beta_owner_r".into(),
        "CREATE NAMESPACE ns_beta OWNER owner_b".into(),
        "CREATE ROLE sys_auditor LEVEL 100 WITH PERMISSIONS SELECT".into(),
        "CREATE USER sys_only PASSWORD 'sys_pw' ROLE sys_auditor".into(),
    ] {
        let r = root.query(&sql);
        assert!(r.is_ok(), "{sql} -> {:?}", r.error_msg);
    }

    assert!(
        Znw1Client::connect_plain(addr, "owner_a", "alpha_pw", "system").is_err(),
        "transferred owner_a must not log back into system"
    );
    assert!(
        Znw1Client::connect_plain(addr, "owner_a", "alpha_pw", "ns_beta").is_err(),
        "owner_a must not access ns_beta"
    );
    assert!(
        Znw1Client::connect_plain(addr, "root", "root_secret", "ns_alpha").is_err(),
        "root must not enter tenant namespace ns_alpha"
    );

    let mut owner_a = Znw1Client::connect_plain(addr, "owner_a", "alpha_pw", "ns_alpha").unwrap();
    for sql in [
        "CREATE TABLE orders (id BIGINT PRIMARY KEY, val BIGINT)",
        "INSERT INTO orders (id, val) VALUES (10, 100), (11, 110)",
        "CREATE ROLE ro LEVEL 50 WITH PERMISSIONS SELECT",
        "CREATE USER app PASSWORD 'app_alpha_pw' ROLE ro",
    ] {
        let r = owner_a.query(sql);
        assert!(r.is_ok(), "{sql} -> {:?}", r.error_msg);
    }

    let mut owner_b = Znw1Client::connect_plain(addr, "owner_b", "beta_pw", "ns_beta").unwrap();
    for sql in [
        "CREATE TABLE orders (id BIGINT PRIMARY KEY, val BIGINT)",
        "INSERT INTO orders (id, val) VALUES (20, 200)",
        "CREATE ROLE ro LEVEL 50 WITH PERMISSIONS SELECT",
        "CREATE USER app PASSWORD 'app_beta_pw' ROLE ro",
    ] {
        let r = owner_b.query(sql);
        assert!(r.is_ok(), "{sql} -> {:?}", r.error_msg);
    }

    assert!(!owner_a.query("USE NAMESPACE ns_beta").is_ok());
    assert_eq!(
        owner_a
            .query("CREATE NAMESPACE rogue_ns OWNER owner_a")
            .error_sqlstate
            .as_deref(),
        Some("42501")
    );
    assert_eq!(
        owner_a
            .query("SELECT * FROM system.namespaces")
            .error_sqlstate
            .as_deref(),
        Some("42P01")
    );

    let show_ns_a = owner_a.query("SHOW NAMESPACES");
    assert!(show_ns_a.is_ok());
    let show_rows_a = show_ns_a.text_rows();
    let visible_a: Vec<&str> = show_rows_a.iter().filter_map(|r| r[1].as_deref()).collect();
    assert_eq!(visible_a, vec!["ns_alpha"]);

    let mut app_a = Znw1Client::connect_plain(addr, "app", "app_alpha_pw", "ns_alpha").unwrap();
    let mut app_b = Znw1Client::connect_plain(addr, "app", "app_beta_pw", "ns_beta").unwrap();
    assert!(Znw1Client::connect_plain(addr, "app", "app_alpha_pw", "ns_beta").is_err());
    assert_eq!(app_a.query("SELECT id FROM orders").rows.len(), 2);
    assert_eq!(app_b.query("SELECT id FROM orders").rows.len(), 1);
    assert_eq!(
        app_b
            .query("INSERT INTO orders (id, val) VALUES (21, 210)")
            .error_sqlstate
            .as_deref(),
        Some("42501")
    );

    assert!(Znw1Client::connect_plain(addr, "sys_only", "sys_pw", "ns_alpha").is_err());
    let mut sys_only = Znw1Client::connect_plain(addr, "sys_only", "sys_pw", "system").unwrap();
    let s_ns = sys_only.query("SELECT * FROM system.namespaces");
    assert!(s_ns.is_ok(), "{:?}", s_ns.error_msg);
    assert!(s_ns.rows.len() >= 4);
    assert_eq!(
        sys_only.query("SELECT * FROM system.hardware").rows.len(),
        1
    );
    let s_roles = sys_only.query("SELECT * FROM system.roles");
    assert!(s_roles.is_ok());
    assert!(
        !s_roles
            .col_names()
            .iter()
            .any(|c| c.eq_ignore_ascii_case("role_level"))
    );
    let s_users = sys_only.query("SELECT * FROM system.users");
    assert!(s_users.is_ok());
    assert!(
        !s_users
            .col_names()
            .iter()
            .any(|c| c.eq_ignore_ascii_case("role_level") || c.eq_ignore_ascii_case("scram"))
    );
    assert!(sys_only.query("SELECT * FROM system.wal").is_ok());
    assert!(sys_only.query("SELECT * FROM system.nodes").is_ok());

    assert!(root.query("DROP NAMESPACE ns_beta").is_ok());
    assert!(Znw1Client::connect_plain(addr, "owner_b", "beta_pw", "ns_beta").is_err());
    assert!(Znw1Client::connect_plain(addr, "app", "app_beta_pw", "ns_beta").is_err());
    assert_eq!(app_a.query("SELECT id FROM orders").rows.len(), 2);

    app_a.close();
    app_b.close();
    owner_a.close();
    owner_b.close();
    sys_only.close();
    root.close();
    server.shutdown();
    let _ = fs::remove_dir_all(&data_dir);
}

#[test]
fn ns_hibernate_drop_ctl() {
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

    let mut sys = Znw1Client::connect_plain(addr, "zenon", "", "system").unwrap();
    assert!(sys.query("CREATE NAMESPACE ns_alpha").is_ok());

    let mut cli = Znw1Client::connect_plain(addr, "zenon", "", "ns_alpha").unwrap();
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

    cli.close();
    let drop_res = sys.query("DROP NAMESPACE ns_alpha");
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

    sys.close();
    server.shutdown();
    let _ = fs::remove_dir_all(&data_dir);
}

#[test]
fn feudal_ns_governance_e2e() {
    let data_dir = temp_data_dir("feudal_ns_gov");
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
    let mut root = Znw1Client::connect_plain(addr, "root", "root_secret", "system").unwrap();

    for sql in [
        "CREATE ROLE min_lo LEVEL 400 WITH PERMISSIONS SYSTEM_ADMIN, GRANT_PERM, REVOKE_PERM, RESET_PASSWORD, MANAGE_QUOTA, SELECT, INSERT",
        "CREATE USER minister_lo PASSWORD 'mlo' ROLE min_lo",
        "CREATE ROLE min_hi LEVEL 900 WITH PERMISSIONS SYSTEM_ADMIN, GRANT_PERM, REVOKE_PERM, RESET_PASSWORD, MANAGE_QUOTA, SELECT, INSERT, DELETE",
        "CREATE USER minister_hi PASSWORD 'mhi' ROLE min_hi",
        "CREATE ROLE o1_role LEVEL 500 WITH PERMISSIONS SELECT, INSERT, DELETE, CREATE_TABLE, CREATE_ROLE, CREATE_USER, GRANT_PERM",
        "CREATE USER owner1 PASSWORD 'o1pw' ROLE o1_role",
        "CREATE NAMESPACE ns_feudal OWNER owner1",
    ] {
        let r = root.query(sql);
        assert!(r.is_ok(), "{sql} -> {:?}", r.error_msg);
    }

    let mut owner1 = Znw1Client::connect_plain(addr, "owner1", "o1pw", "ns_feudal").unwrap();
    for sql in [
        "CREATE TABLE ledger (id BIGINT PRIMARY KEY, note TEXT)",
        "INSERT INTO ledger (id, note) VALUES (1, 'init')",
        "CREATE ROLE app_rw LEVEL 100 WITH PERMISSIONS SELECT, INSERT",
        "CREATE USER app PASSWORD 'apppw' ROLE app_rw",
    ] {
        let r = owner1.query(sql);
        assert!(r.is_ok(), "{sql} -> {:?}", r.error_msg);
    }

    let mut app = Znw1Client::connect_plain(addr, "app", "apppw", "ns_feudal").unwrap();
    assert!(
        app.query("INSERT INTO ledger (id, note) VALUES (2, 'ok')")
            .is_ok()
    );
    assert_eq!(
        owner1
            .query("ALTER NAMESPACE ns_feudal SUSPEND")
            .error_sqlstate
            .as_deref(),
        Some("42501")
    );

    let mut min_lo = Znw1Client::connect_plain(addr, "minister_lo", "mlo", "system").unwrap();
    for denied in [
        "ALTER NAMESPACE ns_feudal SUSPEND",
        "ALTER NAMESPACE ns_feudal REVOKE INSERT",
        "ALTER NAMESPACE ns_feudal RESET OWNER PASSWORD 'x'",
        "ALTER NAMESPACE ns_feudal SET MAX_RAM_MB 64",
        "DROP NAMESPACE ns_feudal",
    ] {
        let r = min_lo.query(denied);
        assert_eq!(r.error_sqlstate.as_deref(), Some("42501"), "{denied}");
    }

    let mut min_hi = Znw1Client::connect_plain(addr, "minister_hi", "mhi", "system").unwrap();
    assert!(
        min_hi
            .query("ALTER NAMESPACE ns_feudal REVOKE INSERT")
            .is_ok()
    );
    assert_eq!(
        app.query("INSERT INTO ledger (id, note) VALUES (3, 'clamped')")
            .error_sqlstate
            .as_deref(),
        Some("42501"),
        "revoking INSERT from owner must O(1) clamp child app immediately"
    );
    assert_eq!(app.query("SELECT id FROM ledger").rows.len(), 2);

    assert!(
        min_hi
            .query("ALTER NAMESPACE ns_feudal GRANT INSERT")
            .is_ok()
    );
    assert!(
        app.query("INSERT INTO ledger (id, note) VALUES (3, 'restored')")
            .is_ok()
    );

    assert!(min_hi.query("ALTER NAMESPACE ns_feudal SUSPEND").is_ok());
    let show_sus = min_hi.query("SHOW NAMESPACES");
    assert!(
        show_sus
            .text_rows()
            .iter()
            .any(|r| r[1].as_deref() == Some("ns_feudal") && r[2].as_deref() == Some("Suspended"))
    );
    assert!(Znw1Client::connect_plain(addr, "app", "apppw", "ns_feudal").is_err());
    let kicked = app.query("SELECT id FROM ledger");
    assert_eq!(kicked.error_sqlstate.as_deref(), Some("28P01"));
    app.close();

    assert!(min_hi.query("ALTER NAMESPACE ns_feudal RESUME").is_ok());
    assert!(
        min_hi
            .query("ALTER NAMESPACE ns_feudal RESET OWNER PASSWORD 'o1pw_new'")
            .is_ok()
    );
    assert!(Znw1Client::connect_plain(addr, "owner1", "o1pw", "ns_feudal").is_err());
    let mut owner1_new =
        Znw1Client::connect_plain(addr, "owner1", "o1pw_new", "ns_feudal").unwrap();
    assert_eq!(owner1_new.query("SELECT id FROM ledger").rows.len(), 3);
    assert!(
        min_hi
            .query("ALTER NAMESPACE ns_feudal SET MAX_RAM_MB 256 MAX_CONNS 32")
            .is_ok()
    );

    for sql in [
        "CREATE ROLE o2_role LEVEL 600 WITH PERMISSIONS SELECT",
        "CREATE USER owner2 PASSWORD 'o2pw' ROLE o2_role",
    ] {
        let r = root.query(sql);
        assert!(r.is_ok(), "{sql} -> {:?}", r.error_msg);
    }
    assert!(
        min_hi
            .query("ALTER NAMESPACE ns_feudal TRANSFER OWNER TO owner2")
            .is_ok()
    );
    assert!(Znw1Client::connect_plain(addr, "owner1", "o1pw_new", "ns_feudal").is_err());
    assert!(Znw1Client::connect_plain(addr, "owner1", "o1pw_new", "system").is_err());
    assert_eq!(
        owner1_new
            .query("SELECT id FROM ledger")
            .error_sqlstate
            .as_deref(),
        Some("28P01")
    );
    owner1_new.close();

    let mut owner2 = Znw1Client::connect_plain(addr, "owner2", "o2pw", "ns_feudal").unwrap();
    assert_eq!(owner2.query("SELECT id FROM ledger").rows.len(), 3);
    let mut app_after = Znw1Client::connect_plain(addr, "app", "apppw", "ns_feudal").unwrap();
    assert_eq!(app_after.query("SELECT id FROM ledger").rows.len(), 3);
    assert_eq!(
        app_after
            .query("INSERT INTO ledger (id, note) VALUES (4, 'clamped_by_o2')")
            .error_sqlstate
            .as_deref(),
        Some("42501")
    );

    app_after.close();
    owner2.close();
    owner1.close();
    min_lo.close();
    min_hi.close();
    root.close();
    server.shutdown();
    let _ = fs::remove_dir_all(&data_dir);
}
