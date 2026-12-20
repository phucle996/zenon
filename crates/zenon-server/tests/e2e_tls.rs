use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value as JsonValue;
use zenon_core::{SECTOR_SIZE, bootstrap_probe};
use zenon_server::{
    AuthMode, FailureDomain, NodeId, PeerSpec, ReplicaRole, ServerConfig, TopologyMode, ZenonServer,
};
use zenon_tls::{
    ALPN_POSTGRESQL, ALPN_ZENON_L4, ALPN_ZENON_PEER, AcceptedTlsStream, ClientAuthMode, TlsEngine,
    TlsPemBundle, TlsStream, pki_gen,
};
use zenon_transport::{L4ReqOp, encode_l4_auth_payload, encode_l4_req};
use zenon_wal::WalConfig;
use zenon_wire::{PROTOCOL_V3_0, SSL_REQUEST_CODE, TenantLimits};
use zenon_worker::{
    CHUNK_FLAG_EOS_ABORT, CHUNK_FLAG_EOS_OK, CHUNK_HEADER_SIZE, CHUNK_SLOT_BYTES, ChunkHeader,
    decode_chunk_frame,
};

fn temp_data_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("zenon_{tag}_{}_{}", std::process::id(), nanos));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn host_ktls_enabled() -> bool {
    bootstrap_probe()
        .map(|p| p.kernel.ktls_available)
        .unwrap_or(false)
}

fn reserve_ports(count: usize) -> Vec<u16> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    listeners
        .iter()
        .map(|l| l.local_addr().unwrap().port())
        .collect()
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

fn encode_update_i64(table: &str, pk: i64, delta: i64) -> Vec<u8> {
    let mut req = Vec::with_capacity(18 + table.len());
    req.extend_from_slice(&(table.len() as u16).to_le_bytes());
    req.extend_from_slice(table.as_bytes());
    req.extend_from_slice(&pk.to_le_bytes());
    req.extend_from_slice(&delta.to_le_bytes());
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

fn extract_err_field(body: &[u8], code: u8) -> String {
    let mut pos = 0;
    while pos < body.len() && body[pos] != 0 {
        let ftype = body[pos];
        pos += 1;
        let start = pos;
        while pos < body.len() && body[pos] != 0 {
            pos += 1;
        }
        if ftype == code {
            return String::from_utf8_lossy(&body[start..pos]).into_owned();
        }
        pos += 1;
    }
    String::new()
}

struct PgReply {
    rows: Vec<Vec<Option<String>>>,
    error_severity: Option<String>,
    error_sqlstate: Option<String>,
    error_msg: Option<String>,
    closed: bool,
}

fn pg_write_startup<W: Write>(w: &mut W, user: &str) -> std::io::Result<()> {
    let mut body = Vec::new();
    body.extend_from_slice(&PROTOCOL_V3_0.to_be_bytes());
    body.extend_from_slice(b"user\0");
    body.extend_from_slice(user.as_bytes());
    body.push(0);
    body.extend_from_slice(b"database\0zenon\0\0");
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&((4 + body.len()) as i32).to_be_bytes());
    frame.extend_from_slice(&body);
    w.write_all(&frame)?;
    w.flush()
}

fn pg_try_read_msg<R: Read>(r: &mut R) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    if r.read_exact(&mut hdr).is_err() {
        return None;
    }
    let tag = hdr[0];
    let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len - 4];
    if !body.is_empty() && r.read_exact(&mut body).is_err() {
        return None;
    }
    Some((tag, body))
}

fn pg_query_stream<S: Read + Write>(s: &mut S, sql: &str) -> PgReply {
    let mut out = Vec::with_capacity(6 + sql.len());
    out.push(b'Q');
    out.extend_from_slice(&((5 + sql.len()) as i32).to_be_bytes());
    out.extend_from_slice(sql.as_bytes());
    out.push(0);
    if s.write_all(&out).is_err() || s.flush().is_err() {
        return PgReply {
            rows: Vec::new(),
            error_severity: None,
            error_sqlstate: None,
            error_msg: None,
            closed: true,
        };
    }

    let mut reply = PgReply {
        rows: Vec::new(),
        error_severity: None,
        error_sqlstate: None,
        error_msg: None,
        closed: false,
    };
    loop {
        let Some((tag, body)) = pg_try_read_msg(s) else {
            reply.closed = true;
            return reply;
        };
        match tag {
            b'D' => {
                let count = i16::from_be_bytes([body[0], body[1]]) as usize;
                let mut pos = 2usize;
                let mut cols = Vec::with_capacity(count);
                for _ in 0..count {
                    let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if len < 0 {
                        cols.push(None);
                    } else {
                        let end = pos + len as usize;
                        cols.push(Some(String::from_utf8_lossy(&body[pos..end]).into_owned()));
                        pos = end;
                    }
                }
                reply.rows.push(cols);
            }
            b'E' => {
                reply.error_severity = Some(extract_err_field(&body, b'S'));
                reply.error_sqlstate = Some(extract_err_field(&body, b'C'));
                reply.error_msg = Some(extract_err_field(&body, b'M'));
                if reply.error_severity.as_deref() == Some("FATAL") {
                    reply.closed = true;
                    return reply;
                }
            }
            b'Z' => return reply,
            _ => {}
        }
    }
}

fn pg_connect_trust(addr: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(addr).unwrap();
    let _ = stream.set_nodelay(true);
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    pg_write_startup(&mut stream, "zenon").unwrap();
    loop {
        let (tag, body) = pg_try_read_msg(&mut stream).unwrap();
        if tag == b'E' {
            panic!("startup error: {}", extract_err_field(&body, b'M'));
        }
        if tag == b'Z' {
            return stream;
        }
    }
}

fn pg_connect_starttls_cert_identity(
    addr: SocketAddr,
    cli_engine: &TlsEngine,
    user: &str,
) -> std::result::Result<TlsStream, (String, String)> {
    let mut tcp = TcpStream::connect(addr).unwrap();
    let _ = tcp.set_nodelay(true);
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();

    let mut ssl = Vec::with_capacity(8);
    ssl.extend_from_slice(&8i32.to_be_bytes());
    ssl.extend_from_slice(&SSL_REQUEST_CODE.to_be_bytes());
    tcp.write_all(&ssl).unwrap();
    let mut ack = [0u8; 1];
    tcp.read_exact(&mut ack).unwrap();
    assert_eq!(ack[0], b'S');

    let mut tls = cli_engine
        .connect_blocking(tcp, "localhost")
        .map_err(|e| ("08006".to_owned(), e.to_string()))?;
    pg_write_startup(&mut tls.stream, user).map_err(|e| ("08006".to_owned(), e.to_string()))?;

    loop {
        let Some((tag, body)) = pg_try_read_msg(&mut tls.stream) else {
            return Err(("08006".into(), "closed during startup".into()));
        };
        match tag {
            b'R' => {
                let code = u32::from_be_bytes(body[0..4].try_into().unwrap());
                assert_eq!(
                    code, 0,
                    "expected passwordless AuthenticationOk, got {code}"
                );
            }
            b'E' => {
                return Err((
                    extract_err_field(&body, b'C'),
                    extract_err_field(&body, b'M'),
                ));
            }
            b'Z' => return Ok(tls.stream),
            _ => {}
        }
    }
}

fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, body.to_owned())
}

fn fetch_topology(admin_addr: SocketAddr) -> JsonValue {
    let (status, body) = http_get(admin_addr, "/topology");
    assert_eq!(status, 200, "GET /topology failed: {body}");
    serde_json::from_str(&body).unwrap()
}

fn wait_until<F>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    pred()
}

fn wait_for_rows(addr: SocketAddr, sql: &str, expected: &[Vec<Option<String>>], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    let mut last = Vec::new();
    while Instant::now() < deadline {
        let mut s = pg_connect_trust(addr);
        let reply = pg_query_stream(&mut s, sql);
        let _ = s.write_all(&[b'X', 0, 0, 0, 4]);
        if reply.error_sqlstate.is_none() {
            if reply.rows == expected {
                return;
            }
            last = reply.rows;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("rows did not converge on {addr}: got {last:?}, expected {expected:?}");
}

#[test]
fn e2e_l4_tls13_mtls_cert_identity_reload_and_revocation() {
    let data_dir = temp_data_dir("tls_l4_cert_id");
    let enable_ktls = host_ktls_enabled();

    let ca = pki_gen::generate_ca("zenon-l4-ca").unwrap();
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

    let l4_tls = Arc::new(
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: srv1.cert_pem,
                key_pem: srv1.key_pem,
                client_ca_pem: Some(ca.cert_pem.clone()),
                peer_ca_pem: None,
            },
            ClientAuthMode::MtlsCertIdentity,
            vec![ALPN_ZENON_L4.to_vec()],
            enable_ktls,
        )
        .unwrap(),
    );

    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        l4_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        data_dir: data_dir.clone(),
        cores: 2,
        auth: AuthMode::Identity {
            root_password: "root-secret".into(),
        },
        l4_tls: Some(Arc::clone(&l4_tls)),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let l4_addr = server.l4_listen_addr().unwrap();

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
            enable_ktls,
        )
        .unwrap()
    };

    let root_cli = mk_client_engine(&root_cert);
    let alice_cli = mk_client_engine(&alice_cert);
    let rogue_cli = mk_client_engine(&rogue_cert);

    let mut root_conn = connect_l4_tls(l4_addr, &root_cli, "localhost").unwrap();
    assert_eq!(root_conn.alpn.as_deref(), Some(ALPN_ZENON_L4));
    for (req_id, sql) in [
        (1, "CREATE GLOBAL ROLE reader WITH PERMISSIONS SELECT"),
        (
            2,
            "CREATE USER alice PASSWORD 'unused-pw' ROLE GLOBAL reader",
        ),
        (
            3,
            "CREATE TABLE docs (id BIGINT PRIMARY KEY, val BIGINT NOT NULL)",
        ),
        (4, "INSERT INTO docs (id, val) VALUES (1, 100)"),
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

    if let Ok(mut rogue_conn) = connect_l4_tls(l4_addr, &rogue_cli, "localhost") {
        let res = l4_tls_roundtrip(&mut rogue_conn.stream, 1, L4ReqOp::Ping, &[]);
        assert!(res.is_err(), "untrusted CA client must be rejected");
    }

    let mut alice_conn = connect_l4_tls(l4_addr, &alice_cli, "localhost").unwrap();
    assert_eq!(alice_conn.alpn.as_deref(), Some(ALPN_ZENON_L4));

    let lookup_payload = encode_point_lookup("docs", 1);
    let (hdr, body) = l4_tls_roundtrip(
        &mut alice_conn.stream,
        10,
        L4ReqOp::PointLookupI64,
        &lookup_payload,
    )
    .unwrap();
    assert_eq!(hdr.flags & CHUNK_FLAG_EOS_OK, CHUNK_FLAG_EOS_OK);
    assert_eq!(decode_two_i64_row(&body), Some((1, 100)));

    let upd_payload = encode_update_i64("docs", 1, 50);
    let (hdr, err_body) =
        l4_tls_roundtrip(&mut alice_conn.stream, 11, L4ReqOp::UpdateI64, &upd_payload).unwrap();
    assert_eq!(hdr.flags & CHUNK_FLAG_EOS_ABORT, CHUNK_FLAG_EOS_ABORT);
    assert!(
        String::from_utf8_lossy(&err_body).contains("permission denied"),
        "expected permission denied, got {}",
        String::from_utf8_lossy(&err_body)
    );

    let ep_before = server.l4_tls().unwrap().epoch();
    let ep_after = server
        .l4_tls()
        .unwrap()
        .reload_from_pem(&TlsPemBundle {
            cert_pem: srv2.cert_pem,
            key_pem: srv2.key_pem,
            client_ca_pem: Some(ca.cert_pem.clone()),
            peer_ca_pem: None,
        })
        .unwrap();
    assert!(ep_after > ep_before);

    let (hdr, body) = l4_tls_roundtrip(
        &mut alice_conn.stream,
        12,
        L4ReqOp::PointLookupI64,
        &lookup_payload,
    )
    .unwrap();
    assert_eq!(hdr.flags & CHUNK_FLAG_EOS_OK, CHUNK_FLAG_EOS_OK);
    assert_eq!(decode_two_i64_row(&body), Some((1, 100)));

    let mut fresh_alice = connect_l4_tls(l4_addr, &alice_cli, "localhost").unwrap();
    assert_eq!(
        fresh_alice.peer_cert.as_ref().map(|c| c.serial),
        Some(srv2.serial)
    );
    let (hdr, body) = l4_tls_roundtrip(
        &mut fresh_alice.stream,
        13,
        L4ReqOp::PointLookupI64,
        &lookup_payload,
    )
    .unwrap();
    assert_eq!(hdr.flags & CHUNK_FLAG_EOS_OK, CHUNK_FLAG_EOS_OK);
    assert_eq!(decode_two_i64_row(&body), Some((1, 100)));

    let ep_revoked = server.l4_tls().unwrap().revoke_serial(alice_cert.serial);
    assert!(ep_revoked > ep_after);

    if let Ok((hdr, body)) = l4_tls_roundtrip(
        &mut alice_conn.stream,
        14,
        L4ReqOp::PointLookupI64,
        &lookup_payload,
    ) {
        assert_eq!(hdr.flags & CHUNK_FLAG_EOS_ABORT, CHUNK_FLAG_EOS_ABORT);
        assert!(
            String::from_utf8_lossy(&body).contains("certificate revoked"),
            "expected certificate revoked, got {}",
            String::from_utf8_lossy(&body)
        );
    }

    let followup = l4_tls_roundtrip(
        &mut alice_conn.stream,
        15,
        L4ReqOp::PointLookupI64,
        &lookup_payload,
    );
    assert!(followup.is_err(), "revoked L4 connection must be closed");

    if let Ok(mut reconn) = connect_l4_tls(l4_addr, &alice_cli, "localhost") {
        let res = l4_tls_roundtrip(&mut reconn.stream, 1, L4ReqOp::Ping, &[]);
        assert!(res.is_err(), "revoked client cert reconnect must fail");
    }

    server.shutdown();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn e2e_l4_mtls_2factor_and_pgv3_starttls_mtls() {
    let data_dir = temp_data_dir("tls_2fa_pgv3");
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

    let l4_tls = Arc::new(
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: srv.cert_pem.clone(),
                key_pem: srv.key_pem.clone(),
                client_ca_pem: Some(ca.cert_pem.clone()),
                peer_ca_pem: None,
            },
            ClientAuthMode::MtlsWithScram,
            vec![ALPN_ZENON_L4.to_vec()],
            enable_ktls,
        )
        .unwrap(),
    );

    let pg_tls = Arc::new(
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: srv.cert_pem,
                key_pem: srv.key_pem,
                client_ca_pem: Some(ca.cert_pem.clone()),
                peer_ca_pem: None,
            },
            ClientAuthMode::MtlsCertIdentity,
            vec![ALPN_POSTGRESQL.to_vec()],
            false,
        )
        .unwrap(),
    );

    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        l4_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        data_dir: data_dir.clone(),
        cores: 2,
        auth: AuthMode::Identity {
            root_password: "root-2fa-pw".into(),
        },
        l4_tls: Some(Arc::clone(&l4_tls)),
        pg_tls: Some(Arc::clone(&pg_tls)),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let pg_addr = server.listen_addr();
    let l4_addr = server.l4_listen_addr().unwrap();

    let root_pg_cli = TlsEngine::from_pem(
        &TlsPemBundle {
            cert_pem: root_cert.cert_pem.clone(),
            key_pem: root_cert.key_pem.clone(),
            client_ca_pem: None,
            peer_ca_pem: Some(ca.cert_pem.clone()),
        },
        ClientAuthMode::None,
        vec![ALPN_POSTGRESQL.to_vec()],
        false,
    )
    .unwrap();

    let alice_pg_cli = TlsEngine::from_pem(
        &TlsPemBundle {
            cert_pem: alice_cert.cert_pem.clone(),
            key_pem: alice_cert.key_pem.clone(),
            client_ca_pem: None,
            peer_ca_pem: Some(ca.cert_pem.clone()),
        },
        ClientAuthMode::None,
        vec![ALPN_POSTGRESQL.to_vec()],
        false,
    )
    .unwrap();

    let alice_l4_cli = TlsEngine::from_pem(
        &TlsPemBundle {
            cert_pem: alice_cert.cert_pem,
            key_pem: alice_cert.key_pem,
            client_ca_pem: None,
            peer_ca_pem: Some(ca.cert_pem),
        },
        ClientAuthMode::None,
        vec![ALPN_ZENON_L4.to_vec()],
        enable_ktls,
    )
    .unwrap();

    let mut root_pg = pg_connect_starttls_cert_identity(pg_addr, &root_pg_cli, "root").unwrap();
    for sql in [
        "CREATE GLOBAL ROLE reader WITH PERMISSIONS SELECT",
        "CREATE USER alice PASSWORD 'alice-2fa-pw' ROLE GLOBAL reader",
        "CREATE TABLE items (id BIGINT PRIMARY KEY, val BIGINT NOT NULL)",
        "INSERT INTO items (id, val) VALUES (7, 777)",
    ] {
        let r = pg_query_stream(&mut root_pg, sql);
        assert!(
            r.error_sqlstate.is_none(),
            "setup sql failed: {sql} -> {:?}",
            r.error_msg
        );
    }

    let mut plain_tcp = TcpStream::connect(pg_addr).unwrap();
    plain_tcp
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    pg_write_startup(&mut plain_tcp, "alice").unwrap();
    let (tag, body) = pg_try_read_msg(&mut plain_tcp).unwrap();
    assert_eq!(tag, b'E');
    assert!(
        extract_err_field(&body, b'M').contains("mTLS client certificate required"),
        "expected mTLS required error, got {}",
        extract_err_field(&body, b'M')
    );

    let mut alice_pg = pg_connect_starttls_cert_identity(pg_addr, &alice_pg_cli, "alice").unwrap();
    let sel = pg_query_stream(&mut alice_pg, "SELECT id, val FROM items WHERE id = 7");
    assert!(sel.error_sqlstate.is_none());
    assert_eq!(sel.rows, vec![vec![Some("7".into()), Some("777".into())]]);

    let denied = pg_query_stream(&mut alice_pg, "INSERT INTO items (id, val) VALUES (8, 888)");
    assert_eq!(denied.error_sqlstate.as_deref(), Some("42501"));

    let mut alice_l4 = connect_l4_tls(l4_addr, &alice_l4_cli, "localhost").unwrap();
    let pt = encode_point_lookup("items", 7);
    let (hdr, body) =
        l4_tls_roundtrip(&mut alice_l4.stream, 1, L4ReqOp::PointLookupI64, &pt).unwrap();
    assert_eq!(hdr.flags & CHUNK_FLAG_EOS_ABORT, CHUNK_FLAG_EOS_ABORT);
    assert!(
        String::from_utf8_lossy(&body).contains("authentication required"),
        "2-factor L4 must reject unauthenticated query, got {}",
        String::from_utf8_lossy(&body)
    );

    let mut auth_payload = Vec::new();
    encode_l4_auth_payload("alice", "alice-2fa-pw", &mut auth_payload);
    let (hdr, body) = l4_tls_roundtrip(
        &mut alice_l4.stream,
        2,
        L4ReqOp::AuthPassword,
        &auth_payload,
    )
    .unwrap();
    assert_eq!(hdr.flags & CHUNK_FLAG_EOS_OK, CHUNK_FLAG_EOS_OK);
    assert_eq!(body, b"OK");

    let (hdr, body) =
        l4_tls_roundtrip(&mut alice_l4.stream, 3, L4ReqOp::PointLookupI64, &pt).unwrap();
    assert_eq!(hdr.flags & CHUNK_FLAG_EOS_OK, CHUNK_FLAG_EOS_OK);
    assert_eq!(decode_two_i64_row(&body), Some((7, 777)));

    server.pg_tls().unwrap().revoke_serial(alice_cert.serial);
    let revoked = pg_query_stream(&mut alice_pg, "SELECT id, val FROM items WHERE id = 7");
    assert!(revoked.closed);
    assert!(
        revoked
            .error_msg
            .as_deref()
            .is_some_and(|m| m.contains("certificate revoked"))
            || revoked.error_msg.is_none()
    );

    server.shutdown();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn e2e_cluster_3node_mtls_peer_mesh_and_revocation() {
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
            tenant_limits: TenantLimits::default(),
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

    let mut leader_cli = pg_connect_trust(client_addrs[leader_idx]);
    let ddl = pg_query_stream(
        &mut leader_cli,
        "CREATE TABLE kv (id BIGINT PRIMARY KEY, val BIGINT NOT NULL)",
    );
    assert!(ddl.error_sqlstate.is_none(), "ddl err: {:?}", ddl.error_msg);
    let ins = pg_query_stream(
        &mut leader_cli,
        "INSERT INTO kv (id, val) VALUES (1, 10), (2, 20)",
    );
    assert!(ins.error_sqlstate.is_none(), "ins err: {:?}", ins.error_msg);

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
        connect_l4_tls(peer_addrs[0], &rogue_engine, "node-1.zenon.internal")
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
        connect_l4_tls(peer_addrs[leader_idx], &victim_cli_engine, &leader_sni)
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

    let ins2 = pg_query_stream(&mut leader_cli, "INSERT INTO kv (id, val) VALUES (3, 30)");
    assert!(
        ins2.error_sqlstate.is_none(),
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
    let mut victim_pg = pg_connect_trust(client_addrs[victim_idx]);
    let victim_rows = pg_query_stream(&mut victim_pg, "SELECT id, val FROM kv ORDER BY id");
    assert_ne!(
        victim_rows.rows, expected3,
        "revoked peer node must not receive new replicated writes"
    );

    let _ = leader_cli.write_all(&[b'X', 0, 0, 0, 4]);
    let _ = victim_pg.write_all(&[b'X', 0, 0, 0, 4]);
    for s in servers {
        s.shutdown();
    }
    let _ = std::fs::remove_dir_all(&base_dir);
}
