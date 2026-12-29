use std::io::{Read, Write};
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use rustls::{ClientConnection, ProtocolVersion, StreamOwned};
use rustls_pki_types::ServerName;
use zenon_core::{ZenonError, bootstrap_probe};

use crate::*;

/// Verifies X.509 DER parsing, serial normalization, and SPIFFE node/user identity extraction.
#[test]
fn pki_gen_and_x509_parse() {
    let ca = pki_gen::generate_ca("zenon-test-ca").unwrap();
    let node_leaf = pki_gen::issue_leaf(
        &ca,
        0x0102_0304_0506_0708,
        "node-7",
        &["node-7.zenon.internal"],
        &["spiffe://zenon/node/7"],
        true,
    )
    .unwrap();
    let user_leaf = pki_gen::issue_leaf(
        &ca,
        42,
        "fallback-cn",
        &["localhost"],
        &["spiffe://zenon/user/alice"],
        true,
    )
    .unwrap();

    let node_der =
        rustls_pemfile::certs(&mut std::io::BufReader::new(node_leaf.cert_pem.as_slice()))
            .next()
            .unwrap()
            .unwrap();
    let parsed_node = parse_peer_cert_der(node_der.as_ref()).unwrap();
    assert_eq!(parsed_node.serial, node_leaf.serial);
    assert_eq!(parsed_node.serial.to_hex(), "0102030405060708");
    assert_eq!(parsed_node.common_name.as_deref(), Some("node-7"));
    assert_eq!(parsed_node.extract_node_id(), Some(7));
    assert_eq!(parsed_node.extract_identity_username(), Some("node-7"));

    let user_der =
        rustls_pemfile::certs(&mut std::io::BufReader::new(user_leaf.cert_pem.as_slice()))
            .next()
            .unwrap()
            .unwrap();
    let parsed_user = parse_peer_cert_der(user_der.as_ref()).unwrap();
    assert_eq!(parsed_user.serial, CertSerial::from_u64(42));
    assert_eq!(parsed_user.extract_identity_username(), Some("alice"));
    assert_eq!(parsed_user.extract_node_id(), None);
}

/// Verifies both TLS 1.2 and TLS 1.3 work in one-way TLS and mTLS modes with Zenon ALPN,
/// and rejects untrusted peer certificates in mTLS mode.
#[test]
fn tls12_and_tls13_modes() {
    let ca = pki_gen::generate_ca("zenon-root").unwrap();
    let rogue_ca = pki_gen::generate_ca("rogue-root").unwrap();
    let srv_leaf =
        pki_gen::issue_leaf(&ca, 10, "zenon-srv", &["localhost"], &[], false).unwrap();
    let cli_leaf = pki_gen::issue_leaf(
        &ca,
        20,
        "alice",
        &["localhost"],
        &["spiffe://zenon/user/alice"],
        true,
    )
    .unwrap();
    let rogue_leaf =
        pki_gen::issue_leaf(&rogue_ca, 99, "mallory", &["localhost"], &[], true).unwrap();

    let oneway_srv = Arc::new(
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: srv_leaf.cert_pem.clone(),
                key_pem: srv_leaf.key_pem.clone(),
                client_ca_pem: None,
                peer_ca_pem: None,
            },
            ClientAuthMode::None,
            vec![ALPN_ZENON_NATIVE.to_vec()],
            false,
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_ref = Arc::clone(&oneway_srv);
    let h = thread::spawn(move || {
        for _ in 0..2 {
            let (tcp, _) = listener.accept().unwrap();
            let mut acc = srv_ref.accept_blocking(tcp).unwrap();
            assert_eq!(acc.alpn.as_deref(), Some(ALPN_ZENON_NATIVE));
            assert!(acc.peer_cert.is_none());
            let mut buf = [0u8; 4];
            acc.stream.read_exact(&mut buf).unwrap();
            acc.stream.write_all(&buf).unwrap();
            acc.stream.flush().unwrap();
        }
    });
    for (policy, expected_ver) in [
        (TlsVersionPolicy::Tls12Only, ProtocolVersion::TLSv1_2),
        (TlsVersionPolicy::Tls13Only, ProtocolVersion::TLSv1_3),
    ] {
        let cfg = build_client_config_with_policy(
            &ca.cert_pem,
            None,
            vec![ALPN_ZENON_NATIVE.to_vec()],
            policy,
        )
        .unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        let sni = ServerName::try_from("localhost").unwrap().to_owned();
        let mut stream = StreamOwned::new(ClientConnection::new(cfg, sni).unwrap(), tcp);
        stream.write_all(b"ping").unwrap();
        stream.flush().unwrap();
        let mut resp = [0u8; 4];
        stream.read_exact(&mut resp).unwrap();
        assert_eq!(&resp, b"ping");
        assert_eq!(stream.conn.protocol_version(), Some(expected_ver));
    }
    h.join().unwrap();

    let mtls_srv = Arc::new(
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: srv_leaf.cert_pem,
                key_pem: srv_leaf.key_pem,
                client_ca_pem: Some(ca.cert_pem.clone()),
                peer_ca_pem: None,
            },
            ClientAuthMode::MtlsCertIdentity,
            vec![ALPN_ZENON_NATIVE.to_vec()],
            false,
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_ref = Arc::clone(&mtls_srv);
    let h = thread::spawn(move || {
        for _ in 0..2 {
            let (tcp, _) = listener.accept().unwrap();
            let mut acc = srv_ref.accept_blocking(tcp).unwrap();
            assert_eq!(acc.alpn.as_deref(), Some(ALPN_ZENON_NATIVE));
            assert_eq!(
                acc.peer_cert
                    .as_ref()
                    .and_then(|c| c.extract_identity_username()),
                Some("alice")
            );
            let mut buf = [0u8; 4];
            acc.stream.read_exact(&mut buf).unwrap();
            acc.stream.write_all(b"pong").unwrap();
            acc.stream.flush().unwrap();
        }
        let (tcp_rogue, _) = listener.accept().unwrap();
        assert!(matches!(
            srv_ref.accept_blocking(tcp_rogue),
            Err(ZenonError::AuthFailed(_))
        ));
    });

    for (policy, expected_ver) in [
        (TlsVersionPolicy::Tls12Only, ProtocolVersion::TLSv1_2),
        (TlsVersionPolicy::Tls13Only, ProtocolVersion::TLSv1_3),
    ] {
        let cfg = build_client_config_with_policy(
            &ca.cert_pem,
            Some((&cli_leaf.cert_pem, &cli_leaf.key_pem)),
            vec![ALPN_ZENON_NATIVE.to_vec()],
            policy,
        )
        .unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        let sni = ServerName::try_from("localhost").unwrap().to_owned();
        let mut stream = StreamOwned::new(ClientConnection::new(cfg, sni).unwrap(), tcp);
        stream.write_all(b"ping").unwrap();
        stream.flush().unwrap();
        let mut resp = [0u8; 4];
        stream.read_exact(&mut resp).unwrap();
        assert_eq!(&resp, b"pong");
        assert_eq!(stream.conn.protocol_version(), Some(expected_ver));
    }

    let rogue_engine = TlsEngine::from_pem(
        &TlsPemBundle {
            cert_pem: rogue_leaf.cert_pem,
            key_pem: rogue_leaf.key_pem,
            client_ca_pem: None,
            peer_ca_pem: Some(ca.cert_pem),
        },
        ClientAuthMode::None,
        vec![ALPN_ZENON_NATIVE.to_vec()],
        false,
    )
    .unwrap();
    let tcp_rogue = TcpStream::connect(addr).unwrap();
    let _ = rogue_engine.connect_blocking(tcp_rogue, "localhost");
    h.join().unwrap();
}

/// Verifies lock-free epoch bump on cert hot-reload and immediate peer serial revocation.
#[test]
fn hot_reload_and_revocation() {
    let ca = pki_gen::generate_ca("zenon-reload-ca").unwrap();
    let srv1 = pki_gen::issue_leaf(&ca, 100, "srv-1", &["localhost"], &[], false).unwrap();
    let srv2 = pki_gen::issue_leaf(&ca, 101, "srv-2", &["localhost"], &[], false).unwrap();
    let cli1 = pki_gen::issue_leaf(
        &ca,
        200,
        "node-1",
        &["node-1.zenon.internal"],
        &["spiffe://zenon/node/1"],
        true,
    )
    .unwrap();

    let srv_engine = Arc::new(
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: srv1.cert_pem,
                key_pem: srv1.key_pem,
                client_ca_pem: Some(ca.cert_pem.clone()),
                peer_ca_pem: None,
            },
            ClientAuthMode::MtlsWithScram,
            vec![ALPN_ZENON_PEER.to_vec()],
            false,
        )
        .unwrap(),
    );

    let cli_engine = TlsEngine::from_pem(
        &TlsPemBundle {
            cert_pem: cli1.cert_pem,
            key_pem: cli1.key_pem,
            client_ca_pem: None,
            peer_ca_pem: Some(ca.cert_pem.clone()),
        },
        ClientAuthMode::None,
        vec![ALPN_ZENON_PEER.to_vec()],
        false,
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_ref = Arc::clone(&srv_engine);
    let h = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let mut acc = srv_ref.accept_blocking(tcp).unwrap();
        let mut meta = acc.session_meta();
        assert!(check_tls_epoch_asm(&meta, srv_ref.epoch()));

        let ep2 = srv_ref
            .reload_from_pem(&TlsPemBundle {
                cert_pem: srv2.cert_pem,
                key_pem: srv2.key_pem,
                client_ca_pem: Some(ca.cert_pem),
                peer_ca_pem: None,
            })
            .unwrap();
        assert!(ep2 > meta.cached_tls_epoch);
        assert!(!check_tls_epoch_asm(&meta, ep2));
        assert!(srv_ref.check_tls_session(&mut meta).is_ok());
        assert_eq!(meta.cached_tls_epoch, ep2);

        let mut buf = [0u8; 2];
        acc.stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ok");
        acc.stream.write_all(b"hi").unwrap();
        acc.stream.flush().unwrap();

        let ep3 = srv_ref.revoke_serial(cli1.serial);
        assert!(ep3 > ep2);
        assert!(matches!(
            srv_ref.check_tls_session(&mut meta),
            Err(ZenonError::AuthFailed(_))
        ));

        let (tcp2, _) = listener.accept().unwrap();
        assert!(matches!(
            srv_ref.accept_blocking(tcp2),
            Err(ZenonError::AuthFailed(_))
        ));
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let mut cli = cli_engine.connect_blocking(tcp, "localhost").unwrap();
    cli.stream.write_all(b"ok").unwrap();
    cli.stream.flush().unwrap();
    let mut resp = [0u8; 2];
    cli.stream.read_exact(&mut resp).unwrap();
    assert_eq!(&resp, b"hi");

    let tcp2 = TcpStream::connect(addr).unwrap();
    let _ = cli_engine.connect_blocking(tcp2, "localhost");
    h.join().unwrap();
}

/// Verifies per-IP TLS handshake rate limiting and exponential failure backoff.
#[test]
fn handshake_limiter() {
    let mut lim = TlsHandshakeLimiter::with_config(1_000, 3, 2, 500, 4_000);
    let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
    let other = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 11));

    assert!(lim.check_and_record_attempt(ip, 100).is_ok());
    assert!(lim.check_and_record_attempt(ip, 200).is_ok());
    assert!(lim.check_and_record_attempt(ip, 300).is_ok());
    assert!(lim.check_and_record_attempt(ip, 400).is_err());
    assert!(lim.check_and_record_attempt(other, 400).is_ok());

    lim.record_success(other);
    assert_eq!(lim.record_failure(other, 1_000), 0);
    assert_eq!(lim.record_failure(other, 1_001), 0);
    let lock1 = lim.record_failure(other, 1_002);
    assert_eq!(lock1, 1_502);
    assert!(lim.check_allowed(other, 1_501).is_err());
    assert!(lim.check_allowed(other, 1_502).is_ok());
    assert_eq!(lim.failure_count(other), 3);
}

/// Verifies Linux kTLS struct ABI sizes, secret zeroization, and TLS 1.3 kTLS loopback.
#[test]
fn ktls_abi_and_loopback() {
    assert_eq!(size_of::<TlsCryptoInfo>(), 4);
    assert_eq!(size_of::<Tls12CryptoInfoAesGcm128>(), 40);
    assert_eq!(size_of::<Tls12CryptoInfoAesGcm256>(), 56);
    assert_eq!(size_of::<Tls12CryptoInfoChacha20Poly1305>(), 56);
    assert_eq!(size_of::<TlsSessionMeta>(), 32);

    let mut secret = [0xAAu8; 32];
    zeroize_bytes(&mut secret);
    assert_eq!(secret, [0u8; 32]);

    let expect_ktls = bootstrap_probe()
        .map(|p| p.kernel.ktls_available)
        .unwrap_or(false);

    let ca = pki_gen::generate_ca("zenon-ktls-ca").unwrap();
    let srv = pki_gen::issue_leaf(&ca, 501, "srv", &["localhost"], &[], false).unwrap();
    let cli = pki_gen::issue_leaf(&ca, 502, "cli", &["localhost"], &[], true).unwrap();

    let srv_engine = Arc::new(
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: srv.cert_pem,
                key_pem: srv.key_pem,
                client_ca_pem: Some(ca.cert_pem.clone()),
                peer_ca_pem: None,
            },
            ClientAuthMode::MtlsCertIdentity,
            vec![ALPN_ZENON_NATIVE.to_vec()],
            true,
        )
        .unwrap(),
    );
    let cli_engine = TlsEngine::from_pem(
        &TlsPemBundle {
            cert_pem: cli.cert_pem,
            key_pem: cli.key_pem,
            client_ca_pem: None,
            peer_ca_pem: Some(ca.cert_pem),
        },
        ClientAuthMode::None,
        vec![ALPN_ZENON_NATIVE.to_vec()],
        true,
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let payload = vec![0x5Au8; 65_536];
    let payload_srv = payload.clone();

    let h = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let mut acc = srv_engine.accept_blocking(tcp).unwrap();
        assert_eq!(acc.ktls_active, expect_ktls);
        assert_eq!(acc.stream.is_ktls(), expect_ktls);
        let mut buf = vec![0u8; payload_srv.len()];
        acc.stream.read_exact(&mut buf).unwrap();
        assert_eq!(buf, payload_srv);
        acc.stream.write_all(&buf).unwrap();
        acc.stream.flush().unwrap();
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let mut client = cli_engine.connect_blocking(tcp, "localhost").unwrap();
    assert_eq!(client.ktls_active, expect_ktls);
    assert_eq!(client.stream.is_ktls(), expect_ktls);
    client.stream.write_all(&payload).unwrap();
    client.stream.flush().unwrap();
    let mut echoed = vec![0u8; payload.len()];
    client.stream.read_exact(&mut echoed).unwrap();
    assert_eq!(echoed, payload);
    h.join().unwrap();
}
