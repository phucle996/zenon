mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value as JsonValue;
use zenon_config::{ZenonConfig, load_with_lkg_fallback};
use zenon_core::bootstrap_probe;
use zenon_server::{AdminStats, AuthMode, ServerConfig, ZenonServer};
use zenon_tls::{
    ALPN_ZENON_NATIVE, ClientAuthMode, TlsEngine, TlsFilePaths, TlsPemBundle, pki_gen,
};
use zenon_transport::{CtlOp, CtlStatus, UdsClient, WireValue};

use common::{Znw1Client, reserve_ports, temp_data_dir, test_wal_config};

#[test]
fn toml_lkg_fallback() {
    let root = temp_data_dir("p9_toml_lkg");
    let data_dir = root.join("data");
    let cert_dir = root.join("certs");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&cert_dir).unwrap();

    let ca = pki_gen::generate_ca("zenon-p9-ca").unwrap();
    let srv_cert =
        pki_gen::issue_leaf(&ca, 0x1001, "zenon-srv", &["localhost"], &[], false).unwrap();
    let cert_path = cert_dir.join("server.crt");
    let key_path = cert_dir.join("server.key");
    let ca_path = cert_dir.join("ca.crt");
    fs::write(&cert_path, &srv_cert.cert_pem).unwrap();
    fs::write(&key_path, &srv_cert.key_pem).unwrap();
    fs::write(&ca_path, &ca.cert_pem).unwrap();

    let listen_port = reserve_ports(1)[0];
    let uds_path = root.join("zenond.sock");
    let toml_path = root.join("zenon.toml");
    let lkg_path = data_dir.join("config.lkg.bin");

    let toml_src = format!(
        r#"
[node]
node_id = 3
data_dir = "{}"
uds_socket = "{}"

[transport]
listen = "127.0.0.1:{listen_port}"
max_conns = 128

[wal]
segment_size_mb = 1
batch_buf_kb = 16

[storage]
seal_threshold = 2048
logistics_interval_ms = 500

[identity]
auth_mode = "identity"
user = "root"
password = "root-secret-password"

[tls]
cert_path = "{}"
key_path = "{}"
client_ca_path = "{}"
client_auth = "mtls-cert"
ktls_mode = "off"
"#,
        data_dir.display(),
        uds_path.display(),
        cert_path.display(),
        key_path.display(),
        ca_path.display(),
    );
    fs::write(&toml_path, &toml_src).unwrap();

    let hw = bootstrap_probe().unwrap();
    let (zcfg, used_lkg) = load_with_lkg_fallback(&toml_path, &lkg_path, hw).unwrap();
    assert!(!used_lkg);
    assert!(lkg_path.exists());
    assert_eq!(zcfg.node.node_id, 3);
    assert_eq!(zcfg.effective_uds_socket(), uds_path);

    let srv_cfg = ServerConfig::from_zenon_config(&zcfg, hw).unwrap();
    assert!(srv_cfg.client_tls.is_some());
    assert_eq!(srv_cfg.uds_socket.as_deref(), Some(uds_path.as_path()));

    let server = ZenonServer::start(srv_cfg).unwrap();
    assert_eq!(server.uds_socket_path(), Some(uds_path.as_path()));
    let mode = fs::metadata(&uds_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let stats = server.stats().unwrap();
    assert!(stats.worker_guard_pages);
    server.shutdown();
    assert!(!uds_path.exists());

    fs::write(&toml_path, "[node]\ninvalid_broken_key = 999\n").unwrap();
    assert!(ZenonConfig::from_toml_file(&toml_path).is_err());

    let (recovered, used_lkg) = load_with_lkg_fallback(&toml_path, &lkg_path, hw).unwrap();
    assert!(used_lkg);
    assert_eq!(recovered, zcfg);

    let mut recovered_srv_cfg = ServerConfig::from_zenon_config(&recovered, hw).unwrap();
    recovered_srv_cfg.listen_addr = "127.0.0.1:0".parse().unwrap();
    recovered_srv_cfg.uds_socket = None;
    let standalone_srv = ZenonServer::start(recovered_srv_cfg).unwrap();
    assert!(standalone_srv.uds_socket_path().is_none());
    assert!(standalone_srv.stats().unwrap().worker_guard_pages);
    standalone_srv.shutdown();

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn uds_ctl_and_tls_revoke() {
    let root = temp_data_dir("p9_uds_all_ops");
    let data_dir = root.join("data");
    let cert_dir = root.join("certs");
    let uds_path = root.join("zenond.sock");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&cert_dir).unwrap();

    let ca = pki_gen::generate_ca("zenon-uds-ca").unwrap();
    let srv1 = pki_gen::issue_leaf(&ca, 0x2001, "srv-1", &["localhost"], &[], false).unwrap();
    let srv2 = pki_gen::issue_leaf(&ca, 0x2002, "srv-2", &["localhost"], &[], false).unwrap();
    let root_cert = pki_gen::issue_leaf(
        &ca,
        0x2010,
        "root",
        &["localhost"],
        &["spiffe://zenon/user/root"],
        true,
    )
    .unwrap();
    let alice_cert = pki_gen::issue_leaf(
        &ca,
        0x2020,
        "alice",
        &["localhost"],
        &["spiffe://zenon/user/alice"],
        true,
    )
    .unwrap();

    let cert_path = cert_dir.join("server.crt");
    let key_path = cert_dir.join("server.key");
    let ca_path = cert_dir.join("ca.crt");
    fs::write(&cert_path, &srv1.cert_pem).unwrap();
    fs::write(&key_path, &srv1.key_pem).unwrap();
    fs::write(&ca_path, &ca.cert_pem).unwrap();

    let client_tls = Arc::new(
        TlsEngine::from_files(
            TlsFilePaths {
                cert_path: cert_path.clone(),
                key_path: key_path.clone(),
                client_ca_path: Some(ca_path.clone()),
                peer_ca_path: None,
            },
            ClientAuthMode::MtlsCertIdentity,
            vec![ALPN_ZENON_NATIVE.to_vec()],
            false,
        )
        .unwrap(),
    );

    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.clone(),
        cores: 1,
        auth: AuthMode::Identity {
            root_password: "root-pw".into(),
        },
        client_tls: Some(Arc::clone(&client_tls)),
        uds_socket: Some(uds_path.clone()),
        wal_config: test_wal_config(),
        seal_threshold: 10_000,
        shadow_interval: Duration::from_secs(60),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let addr = server.listen_addr();

    let mode = fs::metadata(&uds_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let mk_client_engine = |leaf: &pki_gen::GeneratedLeaf| {
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: leaf.cert_pem.clone(),
                key_pem: leaf.key_pem.clone(),
                client_ca_pem: None,
                peer_ca_pem: Some(ca.cert_pem.clone()),
            },
            ClientAuthMode::None,
            vec![ALPN_ZENON_NATIVE.to_vec()],
            false,
        )
        .unwrap()
    };

    let root_cli_tls = mk_client_engine(&root_cert);
    let alice_cli_tls = mk_client_engine(&alice_cert);

    let mut root_conn =
        Znw1Client::connect_tls(addr, &root_cli_tls, "localhost", "root", "", "system").unwrap();
    for sql in [
        "CREATE ROLE reader LEVEL 100 WITH PERMISSIONS SELECT, CREATE_TABLE, INSERT",
        "CREATE USER alice PASSWORD 'unused' ROLE reader",
        "CREATE NAMESPACE app_mtls OWNER alice",
    ] {
        let r = root_conn.query(sql);
        assert!(r.is_ok(), "sql failed: {sql} -> {:?}", r.error_msg);
    }

    let mut alice_conn =
        Znw1Client::connect_tls(addr, &alice_cli_tls, "localhost", "alice", "", "app_mtls")
            .unwrap();
    for sql in [
        "CREATE TABLE items (id BIGINT PRIMARY KEY, val BIGINT NOT NULL)",
        "INSERT INTO items (id, val) VALUES (1, 777)",
    ] {
        let r = alice_conn.query(sql);
        assert!(r.is_ok(), "sql failed: {sql} -> {:?}", r.error_msg);
    }
    let sel = alice_conn.query("SELECT id, val FROM items WHERE id = 1");
    assert!(sel.is_ok(), "{:?}", sel.error_msg);
    assert_eq!(
        sel.rows,
        vec![vec![WireValue::Int64(1), WireValue::Int64(777)]]
    );

    let mut ctl = UdsClient::connect(&uds_path).unwrap();

    let (st, body) = ctl.request(CtlOp::Ping, b"").unwrap();
    assert_eq!(st, CtlStatus::Ok);
    assert_eq!(body, b"pong");

    let (st, body) = ctl.request(CtlOp::Status, b"").unwrap();
    assert_eq!(st, CtlStatus::Ok);
    let status_json: JsonValue = serde_json::from_slice(&body).unwrap();
    assert_eq!(status_json["status"], "ok");
    assert_eq!(status_json["node_id"], 1);
    assert_eq!(status_json["topology_mode"], "standalone");
    assert_eq!(status_json["cores"], 1);
    assert!(status_json["tls_epoch"].as_u64().unwrap() >= 1);
    assert!(status_json["identity_epoch"].as_u64().unwrap() >= 1);

    let (st, body) = ctl.request(CtlOp::Hardware, b"").unwrap();
    assert_eq!(st, CtlStatus::Ok);
    let hw_json: JsonValue = serde_json::from_slice(&body).unwrap();
    assert!(hw_json["cpu"]["logical_cpus"].as_u64().unwrap() >= 1);

    let (st, body) = ctl.request(CtlOp::Metrics, b"").unwrap();
    assert_eq!(st, CtlStatus::Ok);
    let metrics: AdminStats = serde_json::from_slice(&body).unwrap();
    assert!(metrics.worker_guard_pages);

    let (st, body) = ctl.request(CtlOp::Topology, b"").unwrap();
    assert_eq!(st, CtlStatus::Ok);
    let topo_json: JsonValue = serde_json::from_slice(&body).unwrap();
    assert!(topo_json.is_object());

    let (st, body) = ctl.request(CtlOp::WalStats, b"").unwrap();
    assert_eq!(st, CtlStatus::Ok);
    let wal_json: JsonValue = serde_json::from_slice(&body).unwrap();
    assert!(wal_json.get("wal_reclaimed_segments").is_some());
    assert!(wal_json.get("wal_preconverted_slots").is_some());
    assert!(wal_json.get("pax_checkpoint_lsn").is_some());
    assert!(wal_json.get("pax_manifest_gen").is_some());

    let (st, body) = ctl.request(CtlOp::IdentityEpoch, b"").unwrap();
    assert_eq!(st, CtlStatus::Ok);
    let id_json: JsonValue = serde_json::from_slice(&body).unwrap();
    assert!(id_json["epoch"].as_u64().unwrap() >= 1);
    assert!(id_json["users"].as_u64().unwrap() >= 2);
    assert!(id_json["global_roles"].as_u64().unwrap() >= 1);

    let (st, body) = ctl.request(CtlOp::Seal, b"").unwrap();
    assert_eq!(st, CtlStatus::Ok);
    let seal_json: JsonValue = serde_json::from_slice(&body).unwrap();
    assert!(seal_json["pax_manifest_gen"].as_u64().unwrap() >= 1);

    let (st, body) = ctl.request(CtlOp::Snapshot, b"snap-p9").unwrap();
    assert_eq!(st, CtlStatus::Ok);
    let snap_json: JsonValue = serde_json::from_slice(&body).unwrap();
    assert!(snap_json["snapshot_id"].as_u64().unwrap() >= 1);
    assert!(!snap_json["tables"].as_array().unwrap().is_empty());

    let epoch_before_reload = client_tls.epoch();
    fs::write(&cert_path, &srv2.cert_pem).unwrap();
    fs::write(&key_path, &srv2.key_pem).unwrap();
    let (st, body) = ctl.request(CtlOp::TlsReload, b"").unwrap();
    assert_eq!(st, CtlStatus::Ok);
    let reload_json: JsonValue = serde_json::from_slice(&body).unwrap();
    assert_eq!(reload_json["reloaded"], true);
    let epoch_after_reload = reload_json["client_tls_epoch"].as_u64().unwrap();
    assert!(epoch_after_reload > epoch_before_reload);

    let alice_hex = alice_cert.serial.to_hex();
    let (st, body) = ctl.request(CtlOp::TlsRevoke, alice_hex.as_bytes()).unwrap();
    assert_eq!(st, CtlStatus::Ok);
    let revoke_json: JsonValue = serde_json::from_slice(&body).unwrap();
    assert_eq!(revoke_json["revoked"], alice_hex);
    assert!(revoke_json["tls_epoch"].as_u64().unwrap() > epoch_after_reload);

    let rev = alice_conn.query("SELECT id, val FROM items WHERE id = 1");
    assert!(!rev.is_ok());
    if let Some(ref msg) = rev.error_msg {
        assert!(
            msg.contains("certificate revoked"),
            "expected certificate revoked, got {msg}"
        );
    }
    let followup = alice_conn.query("SELECT id, val FROM items WHERE id = 1");
    assert!(
        followup.closed,
        "revoked ZNW1 connection must be closed, got {followup:?}"
    );

    let reconn = Znw1Client::connect_tls(addr, &alice_cli_tls, "localhost", "alice", "", "");
    assert!(reconn.is_err(), "revoked client cert reconnect must fail");

    server.shutdown();
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn uds_ctl_errors_and_shutdown() {
    let root = temp_data_dir("p9_uds_err_shutdown");
    let data_dir = root.join("data");
    let uds_path = root.join("zenond.sock");
    fs::create_dir_all(&data_dir).unwrap();

    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir,
        cores: 1,
        uds_socket: Some(uds_path.clone()),
        wal_config: test_wal_config(),
        shadow_interval: Duration::from_secs(60),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let mut ctl = UdsClient::connect(&uds_path).unwrap();

    let (st, _) = ctl.request(CtlOp::Snapshot, b"   ").unwrap();
    assert_eq!(st, CtlStatus::InvalidArg);

    let (st, _) = ctl.request(CtlOp::TransferLeader, b"not-a-num").unwrap();
    assert_eq!(st, CtlStatus::InvalidArg);

    let (st, _) = ctl.request(CtlOp::TransferLeader, b"2").unwrap();
    assert_eq!(st, CtlStatus::InvalidArg);

    let (st, _) = ctl.request(CtlOp::TlsRevoke, b"zzzz").unwrap();
    assert_eq!(st, CtlStatus::InvalidArg);

    let (st, _) = ctl.request(CtlOp::TlsReload, b"").unwrap();
    assert_eq!(st, CtlStatus::Unsupported);

    let (st, body) = ctl.request(CtlOp::Shutdown, b"").unwrap();
    assert_eq!(st, CtlStatus::Ok);
    let shut_json: JsonValue = serde_json::from_slice(&body).unwrap();
    assert_eq!(shut_json["shutting_down"], true);
    assert!(server.is_shutdown());

    server.shutdown();
    assert!(!uds_path.exists());
    let _ = fs::remove_dir_all(&root);
}
