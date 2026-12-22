mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde_json::Value as JsonValue;
use zenon_server::{
    AuthMode, FailureDomain, NodeId, PeerSpec, ReplicaRole, ServerConfig, TopologyMode, ZenonServer,
};
use zenon_tls::{
    ALPN_ZENON_NATIVE, ALPN_ZENON_PEER, AcceptedTlsStream, ClientAuthMode, TlsEngine, TlsPemBundle,
    pki_gen,
};
use zenon_transport::{AUTH_REQUIRED_CERT_IDENTITY, AUTH_REQUIRED_SCRAM, WireValue};

use common::{
    Znw1Client, fetch_topology, host_ktls_enabled, reserve_ports, temp_data_dir, test_wal_config,
    wait_for_rows, wait_until,
};

fn connect_peer_tls(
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

#[test]
fn mtls_cert_reload_revoke() {
    let data_dir = temp_data_dir("tls_znw1_cert_id");
    let enable_ktls = host_ktls_enabled();

    let ca = pki_gen::generate_ca("zenon-native-ca").unwrap();
    let rogue_ca = pki_gen::generate_ca("zenon-rogue-ca").unwrap();
    let srv1 = pki_gen::issue_leaf(&ca, 10, "zenon-srv-1", &["localhost"], &[], false).unwrap();
    let srv2 = pki_gen::issue_leaf(&ca, 11, "zenon-srv-2", &["localhost"], &[], false).unwrap();
    let root_cert = pki_gen::issue_leaf(
        &ca,
        20,
        "root",
        &["localhost"],
        &["spiffe://zenon/user/root"],
        true,
    )
    .unwrap();
    let alice_cert = pki_gen::issue_leaf(
        &ca,
        21,
        "alice",
        &["localhost"],
        &["spiffe://zenon/user/alice"],
        true,
    )
    .unwrap();
    let rogue_cert = pki_gen::issue_leaf(
        &rogue_ca,
        99,
        "mallory",
        &["localhost"],
        &["spiffe://zenon/user/alice"],
        true,
    )
    .unwrap();

    let client_tls = Arc::new(
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: srv1.cert_pem,
                key_pem: srv1.key_pem,
                client_ca_pem: Some(ca.cert_pem.clone()),
                peer_ca_pem: None,
            },
            ClientAuthMode::MtlsCertIdentity,
            vec![ALPN_ZENON_NATIVE.to_vec()],
            enable_ktls,
        )
        .unwrap(),
    );

    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.clone(),
        cores: 2,
        auth: AuthMode::Identity {
            root_password: "root-secret".into(),
        },
        client_tls: Some(Arc::clone(&client_tls)),
        wal_config: test_wal_config(),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let addr = server.listen_addr();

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
            enable_ktls,
        )
        .unwrap()
    };

    let root_cli = mk_client_engine(&root_cert);
    let alice_cli = mk_client_engine(&alice_cert);
    let rogue_cli = mk_client_engine(&rogue_cert);

    let mut root_conn = Znw1Client::connect_tls_raw(addr, &root_cli, "localhost").unwrap();
    assert_eq!(root_conn.alpn.as_deref(), Some(ALPN_ZENON_NATIVE));
    let root_ack = root_conn.hello("root", "system").unwrap();
    assert_eq!(root_ack.auth_required, AUTH_REQUIRED_CERT_IDENTITY);

    for sql in [
        "CREATE ROLE reader LEVEL 100 WITH PERMISSIONS SELECT, INSERT, CREATE_TABLE",
        "CREATE USER alice PASSWORD 'unused-pw' ROLE reader",
        "CREATE NAMESPACE tls_ns OWNER alice",
    ] {
        let r = root_conn.query(sql);
        assert!(r.is_ok(), "sql failed: {sql} -> {:?}", r.error_msg);
    }

    assert!(
        Znw1Client::connect_tls(addr, &rogue_cli, "localhost", "alice", "", "tls_ns").is_err(),
        "untrusted CA client must be rejected"
    );

    let mut alice_conn =
        Znw1Client::connect_tls(addr, &alice_cli, "localhost", "alice", "", "tls_ns").unwrap();
    assert_eq!(alice_conn.alpn.as_deref(), Some(ALPN_ZENON_NATIVE));
    for sql in [
        "CREATE TABLE docs (id BIGINT PRIMARY KEY, val BIGINT NOT NULL)",
        "INSERT INTO docs (id, val) VALUES (1, 100)",
    ] {
        let r = alice_conn.query(sql);
        assert!(r.is_ok(), "sql failed: {sql} -> {:?}", r.error_msg);
    }

    let sel = alice_conn.query("SELECT id, val FROM docs WHERE id = 1");
    assert!(sel.is_ok(), "{:?}", sel.error_msg);
    assert_eq!(
        sel.rows,
        vec![vec![WireValue::Int64(1), WireValue::Int64(100)]]
    );

    let upd = alice_conn.query("UPDATE docs SET val = 150 WHERE id = 1");
    assert_eq!(upd.error_sqlstate.as_deref(), Some("42501"));
    assert!(
        upd.error_msg
            .as_deref()
            .unwrap_or("")
            .contains("permission denied")
    );

    let ep_before = server.client_tls().unwrap().epoch();
    let ep_after = server
        .client_tls()
        .unwrap()
        .reload_from_pem(&TlsPemBundle {
            cert_pem: srv2.cert_pem,
            key_pem: srv2.key_pem,
            client_ca_pem: Some(ca.cert_pem.clone()),
            peer_ca_pem: None,
        })
        .unwrap();
    assert!(ep_after > ep_before);

    let sel2 = alice_conn.query("SELECT id, val FROM docs WHERE id = 1");
    assert!(sel2.is_ok());
    assert_eq!(
        sel2.rows,
        vec![vec![WireValue::Int64(1), WireValue::Int64(100)]]
    );

    let mut fresh_alice =
        Znw1Client::connect_tls(addr, &alice_cli, "localhost", "alice", "", "tls_ns").unwrap();
    assert_eq!(fresh_alice.peer_cert_serial, Some(srv2.serial));
    let sel3 = fresh_alice.query("SELECT id, val FROM docs WHERE id = 1");
    assert!(sel3.is_ok());
    assert_eq!(
        sel3.rows,
        vec![vec![WireValue::Int64(1), WireValue::Int64(100)]]
    );

    let ep_revoked = server
        .client_tls()
        .unwrap()
        .revoke_serial(alice_cert.serial);
    assert!(ep_revoked > ep_after);

    let rev = alice_conn.query("SELECT id, val FROM docs WHERE id = 1");
    assert!(!rev.is_ok());
    if let Some(ref msg) = rev.error_msg {
        assert!(
            msg.contains("certificate revoked"),
            "expected certificate revoked, got {msg}"
        );
    }

    let followup = alice_conn.query("SELECT id, val FROM docs WHERE id = 1");
    assert!(
        followup.closed,
        "revoked ZNW1 connection must be closed, got {followup:?}"
    );

    assert!(
        Znw1Client::connect_tls(addr, &alice_cli, "localhost", "alice", "", "tls_ns").is_err(),
        "revoked client cert reconnect must fail"
    );

    server.shutdown();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn mtls_scram_2fa_revoke() {
    let data_dir = temp_data_dir("tls_2fa_znw1");
    let enable_ktls = host_ktls_enabled();

    let ca = pki_gen::generate_ca("zenon-2fa-ca").unwrap();
    let srv = pki_gen::issue_leaf(&ca, 100, "zenon-srv", &["localhost"], &[], false).unwrap();
    let root_cert = pki_gen::issue_leaf(
        &ca,
        101,
        "root",
        &["localhost"],
        &["spiffe://zenon/user/root"],
        true,
    )
    .unwrap();
    let alice_cert = pki_gen::issue_leaf(
        &ca,
        102,
        "alice",
        &["localhost"],
        &["spiffe://zenon/user/alice"],
        true,
    )
    .unwrap();

    let client_tls = Arc::new(
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: srv.cert_pem,
                key_pem: srv.key_pem,
                client_ca_pem: Some(ca.cert_pem.clone()),
                peer_ca_pem: None,
            },
            ClientAuthMode::MtlsWithScram,
            vec![ALPN_ZENON_NATIVE.to_vec()],
            enable_ktls,
        )
        .unwrap(),
    );

    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.clone(),
        cores: 2,
        auth: AuthMode::Identity {
            root_password: "root-2fa-pw".into(),
        },
        client_tls: Some(Arc::clone(&client_tls)),
        wal_config: test_wal_config(),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let addr = server.listen_addr();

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
            enable_ktls,
        )
        .unwrap()
    };

    let root_cli = mk_client_engine(&root_cert);
    let alice_cli = mk_client_engine(&alice_cert);

    let mut root_conn = Znw1Client::connect_tls(
        addr,
        &root_cli,
        "localhost",
        "root",
        "root-2fa-pw",
        "system",
    )
    .unwrap();
    for sql in [
        "CREATE ROLE reader LEVEL 100 WITH PERMISSIONS SELECT, INSERT, CREATE_TABLE",
        "CREATE USER alice PASSWORD 'alice-2fa-pw' ROLE reader",
        "CREATE NAMESPACE tls2fa_ns OWNER alice",
    ] {
        let r = root_conn.query(sql);
        assert!(r.is_ok(), "setup sql failed: {sql} -> {:?}", r.error_msg);
    }

    assert!(
        Znw1Client::connect_plain(addr, "alice", "alice-2fa-pw", "tls2fa_ns").is_err(),
        "plaintext TCP must fail against TLS-enabled listener"
    );

    let mut mismatch = Znw1Client::connect_tls_raw(addr, &alice_cli, "localhost").unwrap();
    let mismatch_err = mismatch
        .hello("root", "system")
        .expect_err("cert identity mismatch must be rejected in 2-factor mTLS");
    assert!(
        mismatch_err.1.contains("certificate identity mismatch"),
        "unexpected error: {mismatch_err:?}"
    );

    let mut alice_2fa = Znw1Client::connect_tls_raw(addr, &alice_cli, "localhost").unwrap();
    let ack = alice_2fa.hello("alice", "tls2fa_ns").unwrap();
    assert_eq!(ack.auth_required, AUTH_REQUIRED_SCRAM);

    let unauth = alice_2fa.query("SELECT id, val FROM items WHERE id = 7");
    assert!(!unauth.is_ok());
    assert!(
        unauth
            .error_msg
            .as_deref()
            .unwrap_or("")
            .contains("authentication required"),
        "2-factor ZNW1 must reject unauthenticated query, got {:?}",
        unauth.error_msg
    );

    alice_2fa.auth_scram("alice-2fa-pw").unwrap();
    for sql in [
        "CREATE TABLE items (id BIGINT PRIMARY KEY, val BIGINT NOT NULL)",
        "INSERT INTO items (id, val) VALUES (7, 777)",
    ] {
        let r = alice_2fa.query(sql);
        assert!(r.is_ok(), "setup sql failed: {sql} -> {:?}", r.error_msg);
    }

    let sel = alice_2fa.query("SELECT id, val FROM items WHERE id = 7");
    assert!(sel.is_ok(), "{:?}", sel.error_msg);
    assert_eq!(
        sel.rows,
        vec![vec![WireValue::Int64(7), WireValue::Int64(777)]]
    );

    let denied = alice_2fa.query("DELETE FROM items WHERE id = 7");
    assert_eq!(denied.error_sqlstate.as_deref(), Some("42501"));

    server
        .client_tls()
        .unwrap()
        .revoke_serial(alice_cert.serial);
    let revoked = alice_2fa.query("SELECT id, val FROM items WHERE id = 7");
    assert!(!revoked.is_ok());
    if let Some(ref msg) = revoked.error_msg {
        assert!(msg.contains("certificate revoked"), "got {msg}");
    }
    let after_rev = alice_2fa.query("SELECT id, val FROM items WHERE id = 7");
    assert!(after_rev.closed);

    server.shutdown();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn cluster_mtls_peer_revoke() {
    let base_dir = temp_data_dir("tls_cluster_3node");
    let enable_ktls = host_ktls_enabled();

    let ca = pki_gen::generate_ca("zenon-cluster-ca").unwrap();
    let node_certs: Vec<pki_gen::GeneratedLeaf> = (1..=3u32)
        .map(|id| {
            let dns = format!("node-{id}.zenon.internal");
            let uri = format!("spiffe://zenon/node/{id}");
            pki_gen::issue_leaf(
                &ca,
                500 + u64::from(id),
                &format!("node-{id}"),
                &[dns.as_str(), "localhost"],
                &[uri.as_str()],
                true,
            )
            .unwrap()
        })
        .collect();
    let rogue99_cert = pki_gen::issue_leaf(
        &ca,
        599,
        "node-99",
        &["node-99.zenon.internal", "localhost"],
        &["spiffe://zenon/node/99"],
        true,
    )
    .unwrap();

    let peer_engines: Vec<Arc<TlsEngine>> = node_certs
        .iter()
        .map(|leaf| {
            Arc::new(
                TlsEngine::from_pem(
                    &TlsPemBundle {
                        cert_pem: leaf.cert_pem.clone(),
                        key_pem: leaf.key_pem.clone(),
                        client_ca_pem: Some(ca.cert_pem.clone()),
                        peer_ca_pem: Some(ca.cert_pem.clone()),
                    },
                    ClientAuthMode::MtlsCertIdentity,
                    vec![ALPN_ZENON_PEER.to_vec()],
                    enable_ktls,
                )
                .unwrap(),
            )
        })
        .collect();

    let ports = reserve_ports(9);
    let roles = [
        ReplicaRole::Voter,
        ReplicaRole::HotStandby,
        ReplicaRole::Voter,
    ];
    let peers: Vec<PeerSpec> = (0..3)
        .map(|i| PeerSpec {
            node_id: NodeId((i + 1) as u32),
            peer_addr: SocketAddr::from(([127, 0, 0, 1], ports[i * 3])),
            client_addr: SocketAddr::from(([127, 0, 0, 1], ports[i * 3 + 1])),
            role: roles[i],
            domain: FailureDomain {
                region: "us-east-1".into(),
                zone: format!("az-{}", (b'a' + i as u8) as char),
                rack: format!("r{}", i + 1),
            },
        })
        .collect();

    let mut servers = Vec::with_capacity(3);
    for i in 0..3 {
        let cfg = ServerConfig {
            listen_addr: peers[i].client_addr,
            data_dir: base_dir.join(format!("node{}", i + 1)),
            cores: 1,
            auth: AuthMode::Trust,
            admin_addr: Some(SocketAddr::from(([127, 0, 0, 1], ports[i * 3 + 2]))),
            wal_config: test_wal_config(),
            max_slab_conns: 64,
            seal_threshold: 100_000,
            shadow_interval: Duration::from_secs(60),
            topology_mode: TopologyMode::Quorum,
            node_id: peers[i].node_id,
            peer_listen_addr: Some(peers[i].peer_addr),
            peers: peers.clone(),
            peer_tls: Some(Arc::clone(&peer_engines[i])),
            max_staleness_ms: 5000,
            ..ServerConfig::default()
        };
        servers.push(ZenonServer::start(cfg).unwrap());
    }

    let admin_addrs: Vec<SocketAddr> = servers.iter().map(|s| s.admin_addr().unwrap()).collect();
    let client_addrs: Vec<SocketAddr> = servers.iter().map(|s| s.listen_addr()).collect();
    let peer_addrs: Vec<SocketAddr> = servers
        .iter()
        .map(|s| s.peer_listen_addr().unwrap())
        .collect();

    let elected = wait_until(Duration::from_secs(5), || {
        let topos: Vec<JsonValue> = admin_addrs.iter().map(|&a| fetch_topology(a)).collect();
        let leader = topos
            .iter()
            .find(|t| t["raft_role"] == "Leader")
            .and_then(|t| t["local_node"].as_u64());
        let Some(lid) = leader else {
            return false;
        };
        topos.iter().all(|t| t["leader_id"].as_u64() == Some(lid))
    });
    assert!(elected, "3-node mTLS cluster failed to elect a leader");

    let leader_idx = admin_addrs
        .iter()
        .position(|&a| fetch_topology(a)["raft_role"] == "Leader")
        .unwrap();

    let mut leader_cli = Znw1Client::connect_trust(client_addrs[leader_idx]);
    let ddl = leader_cli.query("CREATE TABLE kv (id BIGINT PRIMARY KEY, val BIGINT NOT NULL)");
    assert!(ddl.is_ok(), "ddl err: {:?}", ddl.error_msg);
    let ins = leader_cli.query("INSERT INTO kv (id, val) VALUES (1, 10), (2, 20)");
    assert!(ins.is_ok(), "ins err: {:?}", ins.error_msg);

    let expected = vec![
        vec![Some("1".into()), Some("10".into())],
        vec![Some("2".into()), Some("20".into())],
    ];
    for &addr in &client_addrs {
        wait_for_rows(
            addr,
            "SELECT id, val FROM kv ORDER BY id",
            &expected,
            Duration::from_secs(4),
        );
    }

    let rogue_engine = TlsEngine::from_pem(
        &TlsPemBundle {
            cert_pem: rogue99_cert.cert_pem,
            key_pem: rogue99_cert.key_pem,
            client_ca_pem: Some(ca.cert_pem.clone()),
            peer_ca_pem: Some(ca.cert_pem.clone()),
        },
        ClientAuthMode::MtlsCertIdentity,
        vec![ALPN_ZENON_PEER.to_vec()],
        enable_ktls,
    )
    .unwrap();
    if let Ok(mut rogue_conn) =
        connect_peer_tls(peer_addrs[0], &rogue_engine, "node-1.zenon.internal")
    {
        let mut buf = [0u8; 16];
        let _ = rogue_conn.stream.write_all(b"rogue-probe");
        let _ = rogue_conn.stream.flush();
        let read_res = rogue_conn.stream.read(&mut buf);
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "rogue node-99 must be dropped by LinuxPeerMesh, got {read_res:?}"
        );
    }

    let victim_idx = (0..3).find(|&i| i != leader_idx).unwrap();
    let victim_serial = node_certs[victim_idx].serial;
    for (i, srv) in servers.iter().enumerate() {
        if i != victim_idx {
            srv.peer_tls().unwrap().revoke_serial(victim_serial);
        }
    }

    let victim_cli_engine = TlsEngine::from_pem(
        &TlsPemBundle {
            cert_pem: node_certs[victim_idx].cert_pem.clone(),
            key_pem: node_certs[victim_idx].key_pem.clone(),
            client_ca_pem: Some(ca.cert_pem.clone()),
            peer_ca_pem: Some(ca.cert_pem),
        },
        ClientAuthMode::MtlsCertIdentity,
        vec![ALPN_ZENON_PEER.to_vec()],
        enable_ktls,
    )
    .unwrap();
    let leader_sni = format!("node-{}.zenon.internal", leader_idx + 1);
    if let Ok(mut revoked_conn) =
        connect_peer_tls(peer_addrs[leader_idx], &victim_cli_engine, &leader_sni)
    {
        let mut buf = [0u8; 16];
        let _ = revoked_conn.stream.write_all(b"probe");
        let _ = revoked_conn.stream.flush();
        let res = revoked_conn.stream.read(&mut buf);
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "revoked peer cert must be rejected, got {res:?}"
        );
    }

    let ins2 = leader_cli.query("INSERT INTO kv (id, val) VALUES (3, 30)");
    assert!(
        ins2.is_ok(),
        "2/3 remaining quorum should commit: {:?}",
        ins2.error_msg
    );
    let expected3 = vec![
        vec![Some("1".into()), Some("10".into())],
        vec![Some("2".into()), Some("20".into())],
        vec![Some("3".into()), Some("30".into())],
    ];
    for (i, &addr) in client_addrs.iter().enumerate() {
        if i != victim_idx {
            wait_for_rows(
                addr,
                "SELECT id, val FROM kv ORDER BY id",
                &expected3,
                Duration::from_secs(4),
            );
        }
    }
    thread::sleep(Duration::from_millis(120));
    let mut victim_cli = Znw1Client::connect_trust(client_addrs[victim_idx]);
    let victim_rows = victim_cli.query("SELECT id, val FROM kv ORDER BY id");
    assert_ne!(
        victim_rows.text_rows(),
        expected3,
        "revoked peer node must not receive new replicated writes"
    );

    leader_cli.close();
    victim_cli.close();
    for s in servers {
        s.shutdown();
    }
    let _ = std::fs::remove_dir_all(&base_dir);
}
