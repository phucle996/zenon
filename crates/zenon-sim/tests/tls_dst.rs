use std::io::{BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use zenon_core::ZenonError;
use zenon_identity::{ActorContext, IdentityEngine, PermMask, ROOT_LEVEL, check_perm_fast};
use zenon_sim::SimRng;
use zenon_tls::{
    ALPN_ZENON_NATIVE, ALPN_ZENON_PEER, CertSerial, ClientAuthMode, ParsedPeerCert, TlsEngine,
    TlsHandshakeLimiter, TlsPemBundle, TlsSessionMeta, check_tls_epoch_asm, check_tls_epoch_fast,
    parse_peer_cert_der, pki_gen,
};

fn pem_to_der(cert_pem: &[u8]) -> Vec<u8> {
    rustls_pemfile::certs(&mut BufReader::new(cert_pem))
        .next()
        .unwrap()
        .unwrap()
        .as_ref()
        .to_vec()
}

#[test]
fn tls_der_mtls_fuzz() {
    let mut rng = SimRng::new(0x5A06_7150);

    let ca = pki_gen::generate_ca("zenon-phase6-ca").unwrap();
    let rogue_ca = pki_gen::generate_ca("zenon-rogue-ca").unwrap();

    let sample_leaf = pki_gen::issue_leaf(
        &ca,
        0x8001_0203_0405_0607,
        "fuzz-target",
        &["node-7.zenon.internal"],
        &["spiffe://zenon/node/7"],
        true,
    )
    .unwrap();
    let valid_der = pem_to_der(&sample_leaf.cert_pem);
    let parsed_sample = parse_peer_cert_der(&valid_der).unwrap();
    assert_eq!(parsed_sample.serial, sample_leaf.serial);
    assert_eq!(parsed_sample.extract_node_id(), Some(7));

    assert!(parse_peer_cert_der(&[]).is_err());
    assert!(parse_peer_cert_der(&[0x30]).is_err());
    let mut trailing = valid_der.clone();
    trailing.push(0x00);
    assert!(matches!(
        parse_peer_cert_der(&trailing),
        Err(ZenonError::Corruption(_))
    ));

    let mut bad_len = valid_der.clone();
    bad_len[1] = 0x80;
    assert!(parse_peer_cert_der(&bad_len).is_err());
    let mut huge_len = vec![0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0x02, 0x01, 0x01];
    assert!(parse_peer_cert_der(&huge_len).is_err());
    huge_len[1] = 0x85;
    assert!(parse_peer_cert_der(&huge_len).is_err());

    let mut fuzz_rejections = 0usize;
    for i in 0..80usize {
        let cut = if i < 20 {
            i
        } else {
            rng.range(valid_der.len())
        };
        assert!(
            parse_peer_cert_der(&valid_der[..cut]).is_err(),
            "truncated DER len={cut} must fail"
        );
        fuzz_rejections += 1;
    }

    for _ in 0..120 {
        let mut mutated = valid_der.clone();
        let flips = 1 + rng.range(4);
        for _ in 0..flips {
            let pos = rng.range(mutated.len());
            let mask = 1u8 << rng.range(8);
            mutated[pos] ^= mask;
        }
        let _ = parse_peer_cert_der(&mutated);
        fuzz_rejections += 1;
    }

    for _ in 0..100 {
        let len = rng.range(512);
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (rng.next_u64() & 0xFF) as u8;
        }
        assert!(parse_peer_cert_der(&buf).is_err());
        fuzz_rejections += 1;
    }
    assert!(fuzz_rejections >= 300);

    assert!(CertSerial::from_slice(&[]).is_err());
    assert!(CertSerial::from_slice(&[0x11; 21]).is_err());
    for _ in 0..64 {
        let raw_u64 = rng.next_u64() | 1;
        let canonical = CertSerial::from_u64(raw_u64);
        let mut padded = vec![0x00, 0x00];
        padded.extend_from_slice(&raw_u64.to_be_bytes());
        assert_eq!(CertSerial::from_slice(&padded).unwrap(), canonical);
    }

    let srv_peer = pki_gen::issue_leaf(
        &ca,
        10,
        "node-1",
        &["localhost", "node-1.zenon.internal"],
        &["spiffe://zenon/node/1"],
        true,
    )
    .unwrap();
    let node7_leaf = pki_gen::issue_leaf(
        &ca,
        11,
        "node-7",
        &["localhost"],
        &["spiffe://zenon/node/7"],
        true,
    )
    .unwrap();
    let node9_dns_leaf = pki_gen::issue_leaf(
        &ca,
        12,
        "node-9",
        &["localhost", "node-9.zenon.internal"],
        &[],
        true,
    )
    .unwrap();
    let rogue_node7 = pki_gen::issue_leaf(
        &rogue_ca,
        13,
        "node-7",
        &["localhost"],
        &["spiffe://zenon/node/7"],
        true,
    )
    .unwrap();
    let bad_node_san = pki_gen::issue_leaf(
        &ca,
        14,
        "node-bad",
        &["localhost"],
        &["spiffe://zenon/node/not_a_num"],
        true,
    )
    .unwrap();
    assert_eq!(
        parse_peer_cert_der(&pem_to_der(&bad_node_san.cert_pem))
            .unwrap()
            .extract_node_id(),
        None
    );

    let peer_srv_engine = Arc::new(
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: srv_peer.cert_pem.clone(),
                key_pem: srv_peer.key_pem.clone(),
                client_ca_pem: Some(ca.cert_pem.clone()),
                peer_ca_pem: Some(ca.cert_pem.clone()),
            },
            ClientAuthMode::MtlsWithScram,
            vec![ALPN_ZENON_PEER.to_vec()],
            false,
        )
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let srv_ref = Arc::clone(&peer_srv_engine);

    let peer_srv_thread = thread::spawn(move || {
        let (tcp1, _) = listener.accept().unwrap();
        let mut acc1 = srv_ref.accept_blocking(tcp1).unwrap();
        assert_eq!(acc1.alpn.as_deref(), Some(ALPN_ZENON_PEER));
        let nid1 = acc1.peer_cert.as_ref().and_then(|c| c.extract_node_id());
        assert_eq!(nid1, Some(7));
        assert_ne!(nid1, Some(9));
        acc1.stream.write_all(b"n7").unwrap();
        acc1.stream.flush().unwrap();

        let (tcp2, _) = listener.accept().unwrap();
        let mut acc2 = srv_ref.accept_blocking(tcp2).unwrap();
        let nid2 = acc2.peer_cert.as_ref().and_then(|c| c.extract_node_id());
        assert_eq!(nid2, Some(9));
        acc2.stream.write_all(b"n9").unwrap();
        acc2.stream.flush().unwrap();

        let (tcp3, _) = listener.accept().unwrap();
        assert!(matches!(
            srv_ref.accept_blocking(tcp3),
            Err(ZenonError::AuthFailed(_))
        ));
    });

    for (leaf, expected_reply) in [(&node7_leaf, b"n7"), (&node9_dns_leaf, b"n9")] {
        let cli_eng = TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: leaf.cert_pem.clone(),
                key_pem: leaf.key_pem.clone(),
                client_ca_pem: None,
                peer_ca_pem: Some(ca.cert_pem.clone()),
            },
            ClientAuthMode::None,
            vec![ALPN_ZENON_PEER.to_vec()],
            false,
        )
        .unwrap();
        let tcp = TcpStream::connect(peer_addr).unwrap();
        let mut conn = cli_eng.connect_blocking(tcp, "localhost").unwrap();
        let mut buf = [0u8; 2];
        conn.stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, expected_reply);
    }

    let rogue_eng = TlsEngine::from_pem(
        &TlsPemBundle {
            cert_pem: rogue_node7.cert_pem,
            key_pem: rogue_node7.key_pem,
            client_ca_pem: None,
            peer_ca_pem: Some(ca.cert_pem.clone()),
        },
        ClientAuthMode::None,
        vec![ALPN_ZENON_PEER.to_vec()],
        false,
    )
    .unwrap();
    let tcp_rogue = TcpStream::connect(peer_addr).unwrap();
    let _ = rogue_eng.connect_blocking(tcp_rogue, "localhost");
    peer_srv_thread.join().unwrap();

    let id_eng = Arc::new(IdentityEngine::new_with_root("root-p6-pw", None).unwrap());
    let root = ActorContext::root();
    let (owner_r, _) = id_eng
        .create_role(
            &root,
            "ns5_owner",
            Some(10),
            PermMask::CREATE_ROLE
                | PermMask::CREATE_USER
                | PermMask::REVOKE_PERM
                | PermMask::SELECT,
        )
        .unwrap();
    let (owner_u, _) = id_eng
        .create_user(&root, "owner5", "owner-pw", owner_r)
        .unwrap();
    id_eng.transfer_namespace_owner(&root, "owner5", 5).unwrap();
    let owner5_actor = id_eng
        .snapshot()
        .resolve_session_for_namespace(owner_u, 5)
        .unwrap()
        .to_actor();
    let (viewer_rid, _) = id_eng
        .create_role(&owner5_actor, "viewer", Some(50), PermMask::SELECT)
        .unwrap();
    let (peer_rid, _) = id_eng
        .create_role(&owner5_actor, "peer_viewer", Some(50), PermMask::SELECT)
        .unwrap();
    let (alice_uid, _) = id_eng
        .create_user(&owner5_actor, "alice", "alice-pw", viewer_rid)
        .unwrap();

    let alice_cert = pki_gen::issue_leaf(
        &ca,
        30,
        "root",
        &["localhost"],
        &["spiffe://zenon/user/alice"],
        true,
    )
    .unwrap();
    let ghost_cert = pki_gen::issue_leaf(
        &ca,
        31,
        "ghost",
        &["localhost"],
        &["spiffe://zenon/user/ghost"],
        true,
    )
    .unwrap();
    let slash_spoof_cert = pki_gen::issue_leaf(
        &ca,
        32,
        "unregistered_cn",
        &["localhost"],
        &["spiffe://zenon/user/root/admin"],
        true,
    )
    .unwrap();

    let id_srv = Arc::new(
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: srv_peer.cert_pem.clone(),
                key_pem: srv_peer.key_pem.clone(),
                client_ca_pem: Some(ca.cert_pem.clone()),
                peer_ca_pem: None,
            },
            ClientAuthMode::MtlsCertIdentity,
            vec![ALPN_ZENON_NATIVE.to_vec()],
            false,
        )
        .unwrap(),
    );

    let id_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let id_addr = id_listener.local_addr().unwrap();
    let id_srv_ref = Arc::clone(&id_srv);
    let id_eng_ref = Arc::clone(&id_eng);

    let id_thread = thread::spawn(move || {
        let (tcp_a, _) = id_listener.accept().unwrap();
        let mut acc_a = id_srv_ref.accept_blocking(tcp_a).unwrap();
        let parsed_a = acc_a.peer_cert.as_ref().unwrap();
        assert_eq!(parsed_a.extract_node_id(), None);
        let uname = parsed_a.extract_identity_username().unwrap();
        assert_eq!(uname, "alice");
        let snap = id_eng_ref.snapshot();
        let (uid, tid, rid, lvl, mask, _) = snap.authenticate_user_in_ns(5, uname).unwrap();
        assert_eq!((uid, tid, rid), (alice_uid, 5, viewer_rid));
        assert!(lvl > ROOT_LEVEL);
        assert_eq!(mask, PermMask::SELECT);
        let cache = snap.refresh_session(uid).unwrap();
        assert!(check_perm_fast(&cache, &snap, PermMask::SELECT, None).is_ok());
        assert!(check_perm_fast(&cache, &snap, PermMask::INSERT, None).is_err());
        assert!(check_perm_fast(&cache, &snap, PermMask::DROP_ROLE, None).is_err());
        assert!(matches!(
            id_eng_ref.get_visible_role(&cache.to_actor(), peer_rid, 5),
            Err(ZenonError::NotFound(_))
        ));

        id_eng_ref
            .revoke_perm(&owner5_actor, viewer_rid, None, PermMask::SELECT)
            .unwrap();
        let snap2 = id_eng_ref.snapshot();
        assert!(check_perm_fast(&cache, &snap2, PermMask::SELECT, None).is_err());
        acc_a.stream.write_all(b"ok").unwrap();
        acc_a.stream.flush().unwrap();

        let (tcp_g, _) = id_listener.accept().unwrap();
        let acc_g = id_srv_ref.accept_blocking(tcp_g).unwrap();
        let g_name = acc_g
            .peer_cert
            .as_ref()
            .unwrap()
            .extract_identity_username()
            .unwrap();
        assert_eq!(g_name, "ghost");
        assert!(
            id_eng_ref
                .snapshot()
                .authenticate_user_in_ns(5, g_name)
                .is_none()
        );

        let (tcp_s, _) = id_listener.accept().unwrap();
        let acc_s = id_srv_ref.accept_blocking(tcp_s).unwrap();
        let s_name = acc_s
            .peer_cert
            .as_ref()
            .unwrap()
            .extract_identity_username()
            .unwrap();
        assert_eq!(s_name, "unregistered_cn");
        assert!(
            id_eng_ref
                .snapshot()
                .authenticate_user_in_ns(5, s_name)
                .is_none()
        );
    });

    for (leaf, read_ack) in [
        (&alice_cert, true),
        (&ghost_cert, false),
        (&slash_spoof_cert, false),
    ] {
        let cli_eng = TlsEngine::from_pem(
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
        .unwrap();
        let tcp = TcpStream::connect(id_addr).unwrap();
        let mut conn = cli_eng.connect_blocking(tcp, "localhost").unwrap();
        if read_ack {
            let mut ack = [0u8; 2];
            conn.stream.read_exact(&mut ack).unwrap();
            assert_eq!(&ack, b"ok");
        }
    }
    id_thread.join().unwrap();

    let srv_v2 = pki_gen::issue_leaf(&ca, 40, "srv-v2", &["localhost"], &[], false).unwrap();
    let rev_engine = Arc::new(
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: srv_peer.cert_pem.clone(),
                key_pem: srv_peer.key_pem.clone(),
                client_ca_pem: Some(ca.cert_pem.clone()),
                peer_ca_pem: None,
            },
            ClientAuthMode::MtlsWithScram,
            vec![ALPN_ZENON_PEER.to_vec()],
            false,
        )
        .unwrap(),
    );
    assert_eq!(rev_engine.epoch(), 1);

    assert!(
        rev_engine
            .reload_from_pem(&TlsPemBundle {
                cert_pem: b"not-a-pem".to_vec(),
                key_pem: b"not-a-key".to_vec(),
                client_ca_pem: Some(ca.cert_pem.clone()),
                peer_ca_pem: None,
            })
            .is_err()
    );
    assert_eq!(rev_engine.epoch(), 1);

    let ep_reload = rev_engine
        .reload_from_pem(&TlsPemBundle {
            cert_pem: srv_v2.cert_pem.clone(),
            key_pem: srv_v2.key_pem.clone(),
            client_ca_pem: Some(ca.cert_pem.clone()),
            peer_ca_pem: None,
        })
        .unwrap();
    assert_eq!(ep_reload, 2);

    let live_revoked_leaf = pki_gen::issue_leaf(
        &ca,
        0x9000_0000_0000_0042,
        "live-revoked",
        &["localhost"],
        &["spiffe://zenon/node/42"],
        true,
    )
    .unwrap();
    let live_kept_leaf = pki_gen::issue_leaf(
        &ca,
        0x9000_0000_0000_0043,
        "live-kept",
        &["localhost"],
        &["spiffe://zenon/node/43"],
        true,
    )
    .unwrap();

    let mut serials: Vec<CertSerial> = vec![live_revoked_leaf.serial, live_kept_leaf.serial];
    while serials.len() < 60 {
        let s = CertSerial::from_u64((rng.next_u64() | 1) ^ 0x8000_0000_0000_0000);
        if !serials.contains(&s) {
            serials.push(s);
        }
    }

    let mut metas: Vec<(CertSerial, TlsSessionMeta, bool)> = serials
        .iter()
        .map(|&s| {
            let fake_cert = ParsedPeerCert {
                serial: s,
                common_name: None,
                san_uris: Vec::new(),
                san_dns: Vec::new(),
            };
            let meta = TlsSessionMeta::new(ep_reload, Some(&fake_cert));
            (s, meta, false)
        })
        .collect();

    let mut prev_ep = ep_reload;
    for idx in 0..metas.len() {
        if idx == 1 || (idx >= 55) {
            continue;
        }
        let target_serial = metas[idx].0;
        let next_ep = rev_engine.revoke_serial(target_serial);
        assert_eq!(next_ep, prev_ep + 1);
        prev_ep = next_ep;
        metas[idx].2 = true;
        assert!(rev_engine.is_serial_revoked(&target_serial));

        for (s, meta, is_revoked) in &mut metas {
            assert!(!check_tls_epoch_fast(meta.cached_tls_epoch, next_ep));
            assert!(!check_tls_epoch_asm(meta, next_ep));
            let res = rev_engine.check_tls_session(meta);
            if *is_revoked {
                assert!(
                    matches!(res, Err(ZenonError::AuthFailed(_))),
                    "revoked serial {} must fail immediately",
                    s.to_hex()
                );
                assert!(meta.cached_tls_epoch < next_ep);
            } else {
                assert!(res.is_ok());
                assert_eq!(meta.cached_tls_epoch, next_ep);
                assert!(check_tls_epoch_fast(meta.cached_tls_epoch, next_ep));
            }
        }
    }

    let ep_after_reload = rev_engine
        .reload_from_pem(&TlsPemBundle {
            cert_pem: srv_peer.cert_pem,
            key_pem: srv_peer.key_pem,
            client_ca_pem: Some(ca.cert_pem.clone()),
            peer_ca_pem: None,
        })
        .unwrap();
    assert_eq!(ep_after_reload, prev_ep + 1);
    for (s, _, is_revoked) in &metas {
        assert_eq!(rev_engine.is_serial_revoked(s), *is_revoked);
    }

    let rev_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rev_addr = rev_listener.local_addr().unwrap();
    let rev_srv_ref = Arc::clone(&rev_engine);
    let rev_thread = thread::spawn(move || {
        let (tcp_bad, _) = rev_listener.accept().unwrap();
        assert!(matches!(
            rev_srv_ref.accept_blocking(tcp_bad),
            Err(ZenonError::AuthFailed(_))
        ));

        let (tcp_ok, _) = rev_listener.accept().unwrap();
        let mut acc_ok = rev_srv_ref.accept_blocking(tcp_ok).unwrap();
        let mut live_meta = acc_ok.session_meta();
        assert!(rev_srv_ref.check_tls_session(&mut live_meta).is_ok());
        acc_ok.stream.write_all(b"go").unwrap();
        acc_ok.stream.flush().unwrap();

        let kick_ep = rev_srv_ref.revoke_serial(live_meta.peer_serial);
        assert!(kick_ep > live_meta.cached_tls_epoch);
        assert!(matches!(
            rev_srv_ref.check_tls_session(&mut live_meta),
            Err(ZenonError::AuthFailed(_))
        ));
    });

    let bad_cli = TlsEngine::from_pem(
        &TlsPemBundle {
            cert_pem: live_revoked_leaf.cert_pem,
            key_pem: live_revoked_leaf.key_pem,
            client_ca_pem: None,
            peer_ca_pem: Some(ca.cert_pem.clone()),
        },
        ClientAuthMode::None,
        vec![ALPN_ZENON_PEER.to_vec()],
        false,
    )
    .unwrap();
    let tcp_bad = TcpStream::connect(rev_addr).unwrap();
    let _ = bad_cli.connect_blocking(tcp_bad, "localhost");

    let ok_cli = TlsEngine::from_pem(
        &TlsPemBundle {
            cert_pem: live_kept_leaf.cert_pem,
            key_pem: live_kept_leaf.key_pem,
            client_ca_pem: None,
            peer_ca_pem: Some(ca.cert_pem),
        },
        ClientAuthMode::None,
        vec![ALPN_ZENON_PEER.to_vec()],
        false,
    )
    .unwrap();
    let tcp_ok = TcpStream::connect(rev_addr).unwrap();
    let mut conn_ok = ok_cli.connect_blocking(tcp_ok, "localhost").unwrap();
    let mut go = [0u8; 2];
    conn_ok.stream.read_exact(&mut go).unwrap();
    assert_eq!(&go, b"go");
    rev_thread.join().unwrap();

    let mut limiter = TlsHandshakeLimiter::with_config(1_000, 4, 2, 200, 3_200);
    for ip_idx in 1..=64u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 42, 0, ip_idx));
        let base_t = 10_000 + (ip_idx as u64) * 10;

        for attempt in 0..4u64 {
            assert!(
                limiter
                    .check_and_record_attempt(ip, base_t + attempt)
                    .is_ok()
            );
        }
        assert!(matches!(
            limiter.check_and_record_attempt(ip, base_t + 4),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(limiter.check_allowed(ip, base_t + 5).is_err());

        limiter.record_success(ip);
        assert_eq!(limiter.failure_count(ip), 0);

        let t_fail = base_t + 2_000;
        assert_eq!(limiter.record_failure(ip, t_fail), 0);
        assert_eq!(limiter.record_failure(ip, t_fail + 1), 0);
        let lock1 = limiter.record_failure(ip, t_fail + 2);
        assert_eq!(lock1, t_fail + 2 + 200);
        assert!(limiter.check_allowed(ip, lock1 - 1).is_err());
        assert!(limiter.check_allowed(ip, lock1).is_ok());

        let lock2 = limiter.record_failure(ip, lock1);
        assert_eq!(lock2, lock1 + 400);
        let lock3 = limiter.record_failure(ip, lock2);
        assert_eq!(lock3, lock2 + 800);

        let unrelated = IpAddr::V4(Ipv4Addr::new(10, 99, 0, ip_idx));
        assert!(limiter.check_allowed(unrelated, lock2).is_ok());
    }
}
