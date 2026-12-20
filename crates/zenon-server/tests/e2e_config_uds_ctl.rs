use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value as JsonValue;
use zenon_config::{ZenonConfig, load_with_lkg_fallback};
use zenon_core::{SECTOR_SIZE, bootstrap_probe};
use zenon_server::{AdminStats, AuthMode, ServerConfig, ZenonServer};
use zenon_tls::{
    ALPN_ZENON_L4, AcceptedTlsStream, ClientAuthMode, TlsEngine, TlsFilePaths, TlsPemBundle,
    TlsStream, pki_gen,
};
use zenon_transport::{CtlOp, CtlStatus, L4ReqOp, UdsClient, encode_l4_req};
use zenon_wal::WalConfig;
use zenon_worker::{
    CHUNK_FLAG_EOS_ABORT, CHUNK_FLAG_EOS_OK, CHUNK_HEADER_SIZE, CHUNK_SLOT_BYTES, ChunkHeader,
    decode_chunk_frame,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "zenon_p9_{tag}_{}_{}_{}",
        std::process::id(),
        seq,
        nanos
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn test_wal_config() -> WalConfig {
    WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 32,
        batch_buf_size: SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    }
}

fn connect_l4_tls(
    addr: SocketAddr,
    cli_engine: &TlsEngine,
    sni: &str,
) -> std::result::Result<AcceptedTlsStream, zenon_core::ZenonError> {
    let tcp = TcpStream::connect(addr)?;
    let _ = tcp.set_nodelay(true);
    tcp.set_read_timeout(Some(Duration::from_secs(3)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(3)))?;
    cli_engine.connect_blocking(tcp, sni)
}

fn l4_tls_roundtrip(
    stream: &mut TlsStream,
    req_id: u32,
    op: L4ReqOp,
    payload: &[u8],
) -> std::io::Result<(ChunkHeader, Vec<u8>)> {
    let mut req_buf = vec![0u8; CHUNK_SLOT_BYTES];
    let n = encode_l4_req(req_id, 0, 1, op, payload, &mut req_buf)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    stream.write_all(&req_buf[..n])?;
    stream.flush()?;

    let mut hdr_bytes = [0u8; CHUNK_HEADER_SIZE];
    stream.read_exact(&mut hdr_bytes)?;
    let payload_len = u16::from_le_bytes([hdr_bytes[14], hdr_bytes[15]]) as usize;
    let total = CHUNK_HEADER_SIZE + payload_len;
    let mut frame = vec![0u8; total];
    frame[..CHUNK_HEADER_SIZE].copy_from_slice(&hdr_bytes);
    if payload_len > 0 {
        stream.read_exact(&mut frame[CHUNK_HEADER_SIZE..])?;
    }
    let (hdr, body) =
        decode_chunk_frame(&frame).map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok((hdr, body.to_vec()))
}

fn encode_point_lookup(table: &str, pk: i64) -> Vec<u8> {
    let mut req = Vec::with_capacity(10 + table.len());
    req.extend_from_slice(&(table.len() as u16).to_le_bytes());
    req.extend_from_slice(table.as_bytes());
    req.extend_from_slice(&pk.to_le_bytes());
    req
}

fn decode_two_i64_row(payload: &[u8]) -> Option<(i64, i64)> {
    assert!(payload.len() >= 3);
    if payload[0] == 0 {
        return None;
    }
    assert_eq!(payload[0], 1);
    assert_eq!(u16::from_le_bytes([payload[1], payload[2]]), 2);
    assert_eq!(payload[3], 3);
    let id = i64::from_le_bytes(payload[4..12].try_into().unwrap());
    assert_eq!(payload[12], 3);
    let val = i64::from_le_bytes(payload[13..21].try_into().unwrap());
    Some((id, val))
}

#[test]
fn e2e_toml_config_sot_and_lkg_fallback() {
    let root = temp_dir("toml_lkg");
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

    let pg_port = free_port();
    let l4_port = free_port();
    let uds_path = root.join("zenond.sock");
    let toml_path = root.join("zenon.toml");
    let lkg_path = data_dir.join("config.lkg.bin");

    let toml_src = format!(
        r#"
[node]
node_id = 3
data_dir = "{}"
cores = 1
uds_socket = "{}"

[transport]
pg_listen = "127.0.0.1:{pg_port}"
l4_listen = "127.0.0.1:{l4_port}"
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
    assert!(srv_cfg.l4_tls.is_some());
    assert!(srv_cfg.pg_tls.is_some());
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
    recovered_srv_cfg.l4_listen_addr = Some("127.0.0.1:0".parse().unwrap());
    recovered_srv_cfg.uds_socket = None;
    let standalone_srv = ZenonServer::start(recovered_srv_cfg).unwrap();
    assert!(standalone_srv.uds_socket_path().is_none());
    assert!(standalone_srv.stats().unwrap().worker_guard_pages);
    standalone_srv.shutdown();

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn e2e_uds_debugger_ctl_all_ops_and_tls_revoke() {
    let root = temp_dir("uds_all_ops");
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

    let l4_tls = Arc::new(
        TlsEngine::from_files(
            TlsFilePaths {
                cert_path: cert_path.clone(),
                key_path: key_path.clone(),
                client_ca_path: Some(ca_path.clone()),
                peer_ca_path: None,
            },
            ClientAuthMode::MtlsCertIdentity,
            vec![ALPN_ZENON_L4.to_vec()],
            false,
        )
        .unwrap(),
    );

    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        l4_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        data_dir: data_dir.clone(),
        cores: 1,
        auth: AuthMode::Identity {
            root_password: "root-pw".into(),
        },
        l4_tls: Some(Arc::clone(&l4_tls)),
        uds_socket: Some(uds_path.clone()),
        wal_config: test_wal_config(),
        seal_threshold: 10_000,
        shadow_interval: Duration::from_secs(60),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let l4_addr = server.l4_listen_addr().unwrap();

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
            vec![ALPN_ZENON_L4.to_vec()],
            false,
        )
        .unwrap()
    };

    let root_cli = mk_client_engine(&root_cert);
    let alice_cli = mk_client_engine(&alice_cert);

    let mut root_conn = connect_l4_tls(l4_addr, &root_cli, "localhost").unwrap();
    for (req_id, sql) in [
        (1, "CREATE GLOBAL ROLE reader WITH PERMISSIONS SELECT"),
        (2, "CREATE USER alice PASSWORD 'unused' ROLE GLOBAL reader"),
        (
            3,
            "CREATE TABLE items (id BIGINT PRIMARY KEY, val BIGINT NOT NULL)",
        ),
        (4, "INSERT INTO items (id, val) VALUES (1, 777)"),
    ] {
        let (hdr, body) = l4_tls_roundtrip(
            &mut root_conn.stream,
            req_id,
            L4ReqOp::SqlQuery,
            sql.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            hdr.flags & CHUNK_FLAG_EOS_OK,
            CHUNK_FLAG_EOS_OK,
            "sql failed: {} -> {}",
            sql,
            String::from_utf8_lossy(&body)
        );
    }

    let mut alice_conn = connect_l4_tls(l4_addr, &alice_cli, "localhost").unwrap();
    let lookup_payload = encode_point_lookup("items", 1);
    let (hdr, body) = l4_tls_roundtrip(
        &mut alice_conn.stream,
        10,
        L4ReqOp::PointLookupI64,
        &lookup_payload,
    )
    .unwrap();
    assert_eq!(hdr.flags & CHUNK_FLAG_EOS_OK, CHUNK_FLAG_EOS_OK);
    assert_eq!(decode_two_i64_row(&body), Some((1, 777)));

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

    let epoch_before_reload = l4_tls.epoch();
    fs::write(&cert_path, &srv2.cert_pem).unwrap();
    fs::write(&key_path, &srv2.key_pem).unwrap();
    let (st, body) = ctl.request(CtlOp::TlsReload, b"").unwrap();
    assert_eq!(st, CtlStatus::Ok);
    let reload_json: JsonValue = serde_json::from_slice(&body).unwrap();
    assert_eq!(reload_json["reloaded"], true);
    let epoch_after_reload = reload_json["l4_tls_epoch"].as_u64().unwrap();
    assert!(epoch_after_reload > epoch_before_reload);

    let alice_hex = alice_cert.serial.to_hex();
    let (st, body) = ctl.request(CtlOp::TlsRevoke, alice_hex.as_bytes()).unwrap();
    assert_eq!(st, CtlStatus::Ok);
    let revoke_json: JsonValue = serde_json::from_slice(&body).unwrap();
    assert_eq!(revoke_json["revoked"], alice_hex);
    assert!(revoke_json["tls_epoch"].as_u64().unwrap() > epoch_after_reload);

    if let Ok((hdr, err_body)) = l4_tls_roundtrip(
        &mut alice_conn.stream,
        11,
        L4ReqOp::PointLookupI64,
        &lookup_payload,
    ) {
        assert_eq!(hdr.flags & CHUNK_FLAG_EOS_ABORT, CHUNK_FLAG_EOS_ABORT);
        assert!(
            String::from_utf8_lossy(&err_body).contains("certificate revoked"),
            "expected certificate revoked, got {}",
            String::from_utf8_lossy(&err_body)
        );
    }
    let followup = l4_tls_roundtrip(
        &mut alice_conn.stream,
        12,
        L4ReqOp::PointLookupI64,
        &lookup_payload,
    );
    assert!(followup.is_err(), "revoked L4 connection must be closed");

    if let Ok(mut reconn) = connect_l4_tls(l4_addr, &alice_cli, "localhost") {
        let res = l4_tls_roundtrip(&mut reconn.stream, 1, L4ReqOp::Ping, &[]);
        assert!(res.is_err(), "revoked client cert reconnect must fail");
    }

    server.shutdown();
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn e2e_uds_ctl_error_paths_and_shutdown() {
    let root = temp_dir("uds_err_shutdown");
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
