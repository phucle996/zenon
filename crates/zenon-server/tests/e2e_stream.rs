mod common;

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use common::{Znw1Client, temp_data_dir, test_wal_config};
use zenon_config::{StreamConfig, StreamSinkConfig};
use zenon_core::{NamespaceId, TableId};
use zenon_server::{AuthMode, NodeId, ServerConfig, ZenonServer};
use zenon_stream::{
    NotifyDeliveryMode, ProducerId, WatchDeliveryMode, WatchGranularity, WireListenOpen,
    WireNotifyPush, WireNotifySend, WireWatchAck, WireWatchEvent, WireWatchOpen,
};
use zenon_transport::{
    AUTH_REQUIRED_NONE, AUTH_REQUIRED_SCRAM, HelloAck, HelloReq, NativeFlags, NativeFrameHeader,
    NativeOp, OkAckPayload, ZNW1_HEADER_SIZE, ZNW1_MAGIC, decode_znw1_frame, encode_znw1_frame,
};

struct RawStreamClient {
    sock: TcpStream,
    buf: Vec<u8>,
    ns_id: u32,
}

impl RawStreamClient {
    fn connect_scram(
        addr: SocketAddr,
        user: &str,
        password: &str,
        ns_name: &str,
        producer_id: &str,
    ) -> Self {
        let sock = TcpStream::connect(addr).expect("tcp connect");
        sock.set_nodelay(true).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut cli = Self {
            sock,
            buf: Vec::with_capacity(8192),
            ns_id: 0,
        };
        let hello = HelloReq {
            client_version: 1,
            capabilities: 0x07,
            user: user.to_owned(),
            ns_name: ns_name.to_owned(),
            producer_id: producer_id.to_owned(),
        };
        let mut p = Vec::new();
        hello.encode(&mut p).unwrap();
        cli.send(0, 0, 0, NativeOp::Hello, NativeFlags::EOS, &p);
        let (hdr, body) = cli.recv_non_hint();
        assert_eq!(hdr.op, NativeOp::Hello as u8, "expected HelloAck");
        let ack = HelloAck::decode(&body).unwrap();
        cli.ns_id = ack.ns_id;
        if ack.auth_required == AUTH_REQUIRED_SCRAM {
            let (mut sc, first) = zenon_identity::ScramClient::start(password).unwrap();
            cli.send(
                0,
                cli.ns_id,
                0,
                NativeOp::AuthScramStart,
                NativeFlags::EOS,
                &first,
            );
            let (sh, sb) = cli.recv_non_hint();
            assert_eq!(sh.op, NativeOp::AuthScramContinue as u8);
            let server_first = std::str::from_utf8(&sb).unwrap();
            let final_msg = sc.handle_server_first(server_first).unwrap();
            cli.send(
                0,
                cli.ns_id,
                0,
                NativeOp::AuthScramContinue,
                NativeFlags::EOS,
                &final_msg,
            );
            let (fh, fb) = cli.recv_non_hint();
            assert_eq!(
                fh.op,
                NativeOp::OkAck as u8,
                "SCRAM auth failed: {:?}",
                String::from_utf8_lossy(&fb)
            );
            cli.ns_id = fh.ns_id;
        } else {
            assert_eq!(ack.auth_required, AUTH_REQUIRED_NONE);
        }
        cli
    }

    fn send(
        &mut self,
        stream_id: u32,
        ns_id: u32,
        tx_id: u64,
        op: NativeOp,
        flags: u8,
        payload: &[u8],
    ) {
        let hdr = NativeFrameHeader {
            magic: ZNW1_MAGIC,
            stream_id,
            ns_id,
            op: op as u8,
            flags: flags | NativeFlags::CRC32C,
            bucket_id: 0,
            tx_id,
            payload_len: payload.len() as u32,
            crc32c: 0,
        };
        let mut frame = vec![0u8; ZNW1_HEADER_SIZE + payload.len()];
        let n = encode_znw1_frame(&hdr, payload, &mut frame).unwrap();
        self.sock.write_all(&frame[..n]).unwrap();
    }

    fn try_recv(&mut self, timeout: Duration) -> Option<(NativeFrameHeader, Vec<u8>)> {
        self.sock.set_read_timeout(Some(timeout)).unwrap();
        let deadline = Instant::now() + timeout;
        loop {
            if self.buf.len() >= ZNW1_HEADER_SIZE {
                let pay_len = u32::from_le_bytes(self.buf[24..28].try_into().unwrap()) as usize;
                let total = ZNW1_HEADER_SIZE + pay_len;
                if self.buf.len() >= total {
                    let (hdr, body) = decode_znw1_frame(&self.buf[..total]).unwrap();
                    let owned = body.to_vec();
                    self.buf.drain(..total);
                    if hdr.op == NativeOp::TopologyHint as u8 {
                        continue;
                    }
                    return Some((hdr, owned));
                }
            }
            if Instant::now() >= deadline {
                return None;
            }
            let mut tmp = [0u8; 4096];
            match self.sock.read(&mut tmp) {
                Ok(0) => return None,
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return None;
                }
                Err(_) => return None,
            }
        }
    }

    fn recv_non_hint(&mut self) -> (NativeFrameHeader, Vec<u8>) {
        self.try_recv(Duration::from_secs(3))
            .expect("expected znw1 frame")
    }

    fn query_ok(&mut self, sql: &str) {
        self.send(
            1,
            self.ns_id,
            0,
            NativeOp::Query,
            NativeFlags::EOS,
            sql.as_bytes(),
        );
        loop {
            let (hdr, body) = self.recv_non_hint();
            assert_ne!(
                hdr.op,
                NativeOp::ErrorResp as u8,
                "query '{sql}' failed: {:?}",
                String::from_utf8_lossy(&body)
            );
            if (hdr.flags & NativeFlags::EOS) != 0 {
                return;
            }
        }
    }
}

#[test]
fn live_watch_notify_isolation_failover_resume_and_oneway_sink() {
    let sink_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock sink");
    let sink_addr = sink_listener.local_addr().unwrap();
    let sink_handle = thread::spawn(move || {
        sink_listener.set_nonblocking(false).unwrap();
        let (mut s, _) = sink_listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = s.write_all(b"INJECTED_INBOUND_GARBAGE_FRAME");
        let mut received = Vec::new();
        let mut tmp = [0u8; 2048];
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match s.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    received.extend_from_slice(&tmp[..n]);
                    if received.windows(4).any(|w| w == b"PUB ") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&received).into_owned()
    });

    let dir = temp_data_dir("live_stream_e2e");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir,
        cores: 2,
        auth: AuthMode::Identity {
            root_password: "root_secret".into(),
        },
        wal_config: test_wal_config(),
        node_id: NodeId(1),
        seal_threshold: 1_000_000,
        shadow_interval: Duration::from_secs(60),
        stream: StreamConfig {
            enabled: true,
            replay_max_events_per_ns: 256,
            resume_ttl_ms: 30_000,
            coalesce_interval_ms: 5,
            sinks: vec![StreamSinkConfig {
                name: "alpha-nats".into(),
                kind: "nats".into(),
                ns_id: 2,
                endpoint: sink_addr.to_string(),
                topic: "zenon.alpha.orders".into(),
                outbound_only: true,
                ..StreamSinkConfig::default()
            }],
        },
        ..ServerConfig::default()
    };
    let server = ZenonServer::start(cfg).expect("server start");
    let addr = server.listen_addr();

    let mut root = Znw1Client::connect_plain(addr, "root", "root_secret", "system").unwrap();
    let stream_perms = "SELECT, INSERT, UPDATE, DELETE, CREATE_TABLE, WATCH, LISTEN, NOTIFY";
    assert!(
        root.query(&format!(
            "CREATE ROLE r_alpha LEVEL 50 WITH PERMISSIONS {stream_perms}"
        ))
        .is_ok()
    );
    assert!(
        root.query("CREATE USER user_a PASSWORD 'pass_a' ROLE r_alpha")
            .is_ok()
    );
    assert!(root.query("CREATE NAMESPACE ns_alpha OWNER user_a").is_ok());
    assert!(
        root.query(&format!(
            "CREATE ROLE r_beta LEVEL 50 WITH PERMISSIONS {stream_perms}"
        ))
        .is_ok()
    );
    assert!(
        root.query("CREATE USER user_b PASSWORD 'pass_b' ROLE r_beta")
            .is_ok()
    );
    assert!(root.query("CREATE NAMESPACE ns_beta OWNER user_b").is_ok());
    let ns_list = server.list_namespaces().unwrap();
    let alpha_id = ns_list.iter().find(|n| n.name == "ns_alpha").unwrap().ns_id;
    let beta_id = ns_list.iter().find(|n| n.name == "ns_beta").unwrap().ns_id;
    assert_eq!(alpha_id, 2);
    assert_eq!(beta_id, 3);

    let mut owner_a = Znw1Client::connect_plain(addr, "user_a", "pass_a", "ns_alpha").unwrap();
    assert!(
        owner_a
            .query("CREATE TABLE orders (id BIGINT PRIMARY KEY, amt BIGINT)")
            .is_ok()
    );
    let mut owner_b = Znw1Client::connect_plain(addr, "user_b", "pass_b", "ns_beta").unwrap();
    assert!(
        owner_b
            .query("CREATE TABLE orders (id BIGINT PRIMARY KEY, amt BIGINT)")
            .is_ok()
    );
    owner_a.close();
    owner_b.close();

    let mut pod_a1 =
        RawStreamClient::connect_scram(addr, "user_a", "pass_a", "ns_alpha", "pod-a-1");
    let mut pod_a2 =
        RawStreamClient::connect_scram(addr, "user_a", "pass_a", "ns_alpha", "pod-a-2");
    let mut pool_oltp_a =
        RawStreamClient::connect_scram(addr, "user_a", "pass_a", "ns_alpha", "pod-a-1");
    let mut pod_b1 = RawStreamClient::connect_scram(addr, "user_b", "pass_b", "ns_beta", "pod-b-1");

    let ns_alpha_id = pod_a1.ns_id;
    let ns_beta_id = pod_b1.ns_id;
    assert_eq!(NamespaceId(ns_alpha_id), NamespaceId(alpha_id));
    assert_eq!(NamespaceId(ns_beta_id), NamespaceId(beta_id));

    let mut w_bad = Vec::new();
    WireWatchOpen {
        table_name: "orders".into(),
        mode: WatchDeliveryMode::Broadcast,
        granularity: WatchGranularity::OrderedDelta,
        resume_from_lsn: None,
    }
    .encode_into(&mut w_bad);
    pod_a1.send(
        10,
        ns_beta_id,
        0,
        NativeOp::WatchOpen,
        NativeFlags::EOS,
        &w_bad,
    );
    let (bad_hdr, _) = pod_a1.recv_non_hint();
    assert_eq!(bad_hdr.op, NativeOp::ErrorResp as u8);

    let grp = ProducerId::new("billing").unwrap();
    let mut w_grp = Vec::new();
    WireWatchOpen {
        table_name: "orders".into(),
        mode: WatchDeliveryMode::Group(grp),
        granularity: WatchGranularity::OrderedDelta,
        resume_from_lsn: None,
    }
    .encode_into(&mut w_grp);
    pod_a1.send(
        11,
        ns_alpha_id,
        0,
        NativeOp::WatchOpen,
        NativeFlags::EOS,
        &w_grp,
    );
    let (h1, b1) = pod_a1.recv_non_hint();
    assert_eq!(h1.op, NativeOp::OkAck as u8);
    assert_eq!(OkAckPayload::decode(&b1).unwrap().tag, "WATCH OPEN");

    pod_a2.send(
        12,
        ns_alpha_id,
        0,
        NativeOp::WatchOpen,
        NativeFlags::EOS,
        &w_grp,
    );
    let (h2, _) = pod_a2.recv_non_hint();
    assert_eq!(h2.op, NativeOp::OkAck as u8);

    let mut w_beta = Vec::new();
    WireWatchOpen {
        table_name: "orders".into(),
        mode: WatchDeliveryMode::Broadcast,
        granularity: WatchGranularity::OrderedDelta,
        resume_from_lsn: None,
    }
    .encode_into(&mut w_beta);
    pod_b1.send(
        13,
        ns_beta_id,
        0,
        NativeOp::WatchOpen,
        NativeFlags::EOS,
        &w_beta,
    );
    let (hb, _) = pod_b1.recv_non_hint();
    assert_eq!(hb.op, NativeOp::OkAck as u8);

    pool_oltp_a.query_ok("INSERT INTO orders VALUES (1, 500)");
    let got_a1 = pod_a1.try_recv(Duration::from_millis(250));
    let got_a2 = pod_a2.try_recv(Duration::from_millis(250));
    assert_ne!(
        got_a1.is_some(),
        got_a2.is_some(),
        "WatchGroup must deliver to exactly 1 member"
    );
    let (ev_hdr, ev_body) = got_a1.or(got_a2).unwrap();
    assert_eq!(ev_hdr.op, NativeOp::WatchEvent as u8);
    assert_eq!(ev_hdr.ns_id, ns_alpha_id);
    let ev = WireWatchEvent::decode(&ev_body).unwrap();
    assert_eq!(ev.producer.as_str(), "pod-a-1");
    assert_eq!(ev.table_id, TableId(1));

    assert!(pool_oltp_a.try_recv(Duration::from_millis(80)).is_none());
    assert!(pod_b1.try_recv(Duration::from_millis(80)).is_none());

    let mut ack_buf = Vec::new();
    WireWatchAck {
        table_id: TableId(1),
        mode: WatchDeliveryMode::Group(grp),
        lsn: ev.lsn.0,
    }
    .encode_into(&mut ack_buf);
    pod_a1.send(
        11,
        ns_alpha_id,
        0,
        NativeOp::WatchAck,
        NativeFlags::EOS,
        &ack_buf,
    );
    let (ah, _) = pod_a1.recv_non_hint();
    assert_eq!(ah.op, NativeOp::OkAck as u8);
    drop(pod_a1);
    thread::sleep(Duration::from_millis(50));

    pool_oltp_a.query_ok("INSERT INTO orders VALUES (2, 700)");
    pool_oltp_a.query_ok("INSERT INTO orders VALUES (3, 900)");
    let mut a2_events = Vec::new();
    for _ in 0..2 {
        let (h, b) = pod_a2.recv_non_hint();
        assert_eq!(h.op, NativeOp::WatchEvent as u8);
        a2_events.push(WireWatchEvent::decode(&b).unwrap());
    }
    assert_eq!(a2_events.len(), 2);

    let mut pod_a1_reborn =
        RawStreamClient::connect_scram(addr, "user_a", "pass_a", "ns_alpha", "pod-a-1");
    pod_a1_reborn.send(
        21,
        ns_alpha_id,
        0,
        NativeOp::WatchOpen,
        NativeFlags::EOS,
        &w_grp,
    );
    let (rh, rb) = pod_a1_reborn.recv_non_hint();
    assert_eq!(rh.op, NativeOp::OkAck as u8);
    let ack_p = OkAckPayload::decode(&rb).unwrap();
    assert_eq!(ack_p.tag, "WATCH RESUMED");
    assert_eq!(ack_p.rows_affected, 2);
    for _ in 0..2 {
        let (eh, eb) = pod_a1_reborn.recv_non_hint();
        assert_eq!(eh.op, NativeOp::WatchEvent as u8);
        assert_eq!(eh.stream_id, 21);
        let rev = WireWatchEvent::decode(&eb).unwrap();
        assert!(rev.lsn.0 > ev.lsn.0);
    }

    let mut listen_buf = Vec::new();
    WireListenOpen {
        channel: "jobs".into(),
        mode: NotifyDeliveryMode::Broadcast,
    }
    .encode_into(&mut listen_buf);
    pod_a2.send(
        30,
        ns_alpha_id,
        0,
        NativeOp::ListenOpen,
        NativeFlags::EOS,
        &listen_buf,
    );
    assert_eq!(pod_a2.recv_non_hint().0.op, NativeOp::OkAck as u8);
    pod_b1.send(
        31,
        ns_beta_id,
        0,
        NativeOp::ListenOpen,
        NativeFlags::EOS,
        &listen_buf,
    );
    assert_eq!(pod_b1.recv_non_hint().0.op, NativeOp::OkAck as u8);

    pool_oltp_a.send(40, ns_alpha_id, 0, NativeOp::BeginTx, NativeFlags::EOS, &[]);
    let (bh, _) = pool_oltp_a.recv_non_hint();
    assert_eq!(bh.op, NativeOp::OkAck as u8);
    let tx1 = bh.tx_id;
    let mut n_abort = Vec::new();
    WireNotifySend {
        channel: "jobs".into(),
        payload: b"rolled_back".to_vec(),
    }
    .encode_into(&mut n_abort);
    pool_oltp_a.send(
        40,
        ns_alpha_id,
        tx1,
        NativeOp::NotifySend,
        NativeFlags::EOS,
        &n_abort,
    );
    assert_eq!(pool_oltp_a.recv_non_hint().0.op, NativeOp::OkAck as u8);
    pool_oltp_a.send(
        40,
        ns_alpha_id,
        tx1,
        NativeOp::RollbackTx,
        NativeFlags::EOS,
        &[],
    );
    assert_eq!(pool_oltp_a.recv_non_hint().0.op, NativeOp::OkAck as u8);
    assert!(pod_a2.try_recv(Duration::from_millis(80)).is_none());

    pool_oltp_a.send(41, ns_alpha_id, 0, NativeOp::BeginTx, NativeFlags::EOS, &[]);
    let (bh2, _) = pool_oltp_a.recv_non_hint();
    let tx2 = bh2.tx_id;
    let mut n_ok = Vec::new();
    WireNotifySend {
        channel: "jobs".into(),
        payload: b"job#42".to_vec(),
    }
    .encode_into(&mut n_ok);
    pool_oltp_a.send(
        41,
        ns_alpha_id,
        tx2,
        NativeOp::NotifySend,
        NativeFlags::EOS,
        &n_ok,
    );
    assert_eq!(pool_oltp_a.recv_non_hint().0.op, NativeOp::OkAck as u8);
    pool_oltp_a.send(
        41,
        ns_alpha_id,
        tx2,
        NativeOp::CommitTx,
        NativeFlags::EOS,
        &[],
    );
    assert_eq!(pool_oltp_a.recv_non_hint().0.op, NativeOp::OkAck as u8);

    let (nh, nb) = pod_a2.recv_non_hint();
    assert_eq!(nh.op, NativeOp::NotifyPush as u8);
    assert_eq!(nh.stream_id, 30);
    let pushed = WireNotifyPush::decode(&nb).unwrap();
    assert_eq!(pushed.producer.as_str(), "pod-a-1");
    assert_eq!(pushed.payload, b"job#42");
    assert!(pod_b1.try_recv(Duration::from_millis(80)).is_none());

    let sink_payload = sink_handle.join().unwrap();
    assert!(
        sink_payload.contains("PUB zenon.alpha.orders")
            && sink_payload.contains("\"namespace\":\"ns_alpha\"")
            && sink_payload.contains("\"table\":\"orders\"")
            && sink_payload.contains("\"producer\":\"pod-a-1\"")
            && sink_payload.contains("\"op\":\"insert\"")
            && sink_payload.contains("\"before\":null")
            && sink_payload.contains("\"after\":{\"id\":1,\"amt\":500}"),
        "sink received: {sink_payload}"
    );

    server.shutdown();
}

#[test]
fn cdc_wal_ring_before_after_and_ack() {
    use std::io::Write as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use zenon_wal::WalRingBroker;

    let hook_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let hook_addr = hook_listener.local_addr().unwrap();
    let stop_hook = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop_hook);

    let hook_handle = std::thread::spawn(move || {
        hook_listener.set_nonblocking(true).unwrap();
        let mut bodies: Vec<String> = Vec::new();
        let mut rejected_once = false;
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline && !stop_flag.load(Ordering::Acquire) {
            let Ok((mut s, _)) = hook_listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            while Instant::now() < deadline && !stop_flag.load(Ordering::Acquire) {
                match s.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        while let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
                            let content_len = hdr_str
                                .lines()
                                .find_map(|l| {
                                    l.strip_prefix("Content-Length:")
                                        .and_then(|v| v.trim().parse::<usize>().ok())
                                })
                                .unwrap_or(0);
                            let total = hdr_end + 4 + content_len;
                            if buf.len() < total {
                                break;
                            }
                            let body =
                                String::from_utf8_lossy(&buf[hdr_end + 4..total]).into_owned();
                            buf.drain(..total);
                            if !rejected_once {
                                rejected_once = true;
                                let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                                break;
                            }
                            bodies.push(body);
                            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n");
                        }
                        if bodies.len() >= 3 {
                            return bodies;
                        }
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        if bodies.len() >= 3 {
                            return bodies;
                        }
                    }
                    Err(_) => break,
                }
            }
            if bodies.len() >= 3 {
                break;
            }
        }
        bodies
    });

    let dir = temp_data_dir("cdc_before_after");
    let ckpt_path = dir.join("wal_readers.ckpt");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir,
        cores: 1,
        auth: AuthMode::Identity {
            root_password: "root_secret".into(),
        },
        wal_config: test_wal_config(),
        node_id: NodeId(1),
        seal_threshold: 1_000_000,
        shadow_interval: Duration::from_secs(60),
        stream: StreamConfig {
            enabled: true,
            replay_max_events_per_ns: 256,
            resume_ttl_ms: 30_000,
            coalesce_interval_ms: 5,
            sinks: vec![StreamSinkConfig {
                name: "alpha-hook".into(),
                kind: "webhook".into(),
                ns_id: 0,
                namespace: "ns_alpha".into(),
                endpoint: hook_addr.to_string(),
                topic: "/cdc".into(),
                outbound_only: true,
                max_lag_entries: 1024,
                ack_protocol: true,
            }],
        },
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).expect("server start");
    let addr = server.listen_addr();

    let mut root = Znw1Client::connect_plain(addr, "root", "root_secret", "system").unwrap();
    assert!(
        root.query(
            "CREATE ROLE r_a LEVEL 10 WITH PERMISSIONS SELECT, INSERT, UPDATE, DELETE, CREATE_TABLE"
        )
        .is_ok()
    );
    assert!(root.query("CREATE USER ua PASSWORD 'pa' ROLE r_a").is_ok());
    assert!(root.query("CREATE NAMESPACE ns_alpha OWNER ua").is_ok());
    root.close();

    let mut alpha = RawStreamClient::connect_scram(addr, "ua", "pa", "ns_alpha", "cdc-app-1");
    let ns_a = alpha.ns_id;
    alpha.send(
        1,
        ns_a,
        0,
        NativeOp::Query,
        NativeFlags::EOS,
        b"CREATE TABLE items (id BIGINT PRIMARY KEY, amt BIGINT)",
    );
    assert_eq!(alpha.recv_non_hint().0.op, NativeOp::OkAck as u8);

    alpha.send(
        2,
        ns_a,
        0,
        NativeOp::Query,
        NativeFlags::EOS,
        b"INSERT INTO items (id, amt) VALUES (1, 100)",
    );
    assert_eq!(alpha.recv_non_hint().0.op, NativeOp::OkAck as u8);

    alpha.send(3, ns_a, 0, NativeOp::BeginTx, NativeFlags::EOS, &[]);
    let tx_rb = alpha.recv_non_hint().0.tx_id;
    alpha.send(
        3,
        ns_a,
        tx_rb,
        NativeOp::Query,
        NativeFlags::EOS,
        b"INSERT INTO items (id, amt) VALUES (999, 999)",
    );
    assert_eq!(alpha.recv_non_hint().0.op, NativeOp::OkAck as u8);
    alpha.send(3, ns_a, tx_rb, NativeOp::RollbackTx, NativeFlags::EOS, &[]);
    assert_eq!(alpha.recv_non_hint().0.op, NativeOp::OkAck as u8);

    alpha.send(4, ns_a, 0, NativeOp::BeginTx, NativeFlags::EOS, &[]);
    let tx_cm = alpha.recv_non_hint().0.tx_id;
    alpha.send(
        4,
        ns_a,
        tx_cm,
        NativeOp::Query,
        NativeFlags::EOS,
        b"UPDATE items SET amt = 250 WHERE id = 1",
    );
    assert_eq!(alpha.recv_non_hint().0.op, NativeOp::OkAck as u8);
    alpha.send(
        4,
        ns_a,
        tx_cm,
        NativeOp::Query,
        NativeFlags::EOS,
        b"DELETE FROM items WHERE id = 1",
    );
    assert_eq!(alpha.recv_non_hint().0.op, NativeOp::OkAck as u8);
    alpha.send(4, ns_a, tx_cm, NativeOp::CommitTx, NativeFlags::EOS, &[]);
    assert_eq!(alpha.recv_non_hint().0.op, NativeOp::OkAck as u8);
    drop(alpha);

    let bodies = hook_handle.join().unwrap();
    stop_hook.store(true, Ordering::Release);
    server.shutdown();

    assert_eq!(bodies.len(), 3, "expected 3 CDC events, got: {bodies:?}");
    assert!(
        bodies[0].contains("\"namespace\":\"ns_alpha\"")
            && bodies[0].contains("\"table\":\"items\"")
            && bodies[0].contains("\"producer\":\"cdc-app-1\"")
            && bodies[0].contains("\"op\":\"insert\"")
            && bodies[0].contains("\"before\":null")
            && bodies[0].contains("\"after\":{\"id\":1,\"amt\":100}"),
        "event 0: {}",
        bodies[0]
    );
    assert!(
        bodies[1].contains("\"op\":\"update\"")
            && bodies[1].contains("\"before\":{\"id\":1,\"amt\":100}")
            && bodies[1].contains("\"after\":{\"id\":1,\"amt\":250}"),
        "event 1: {}",
        bodies[1]
    );
    assert!(
        bodies[2].contains("\"op\":\"delete\"")
            && bodies[2].contains("\"before\":{\"id\":1,\"amt\":250}")
            && bodies[2].contains("\"after\":null"),
        "event 2: {}",
        bodies[2]
    );

    let saved = WalRingBroker::load_checkpoints(&ckpt_path).unwrap();
    assert!(
        saved
            .iter()
            .any(|c| c.name == "cdc:alpha-hook" && c.acked_lsn >= 3),
        "saved checkpoints: {saved:?}"
    );
}
