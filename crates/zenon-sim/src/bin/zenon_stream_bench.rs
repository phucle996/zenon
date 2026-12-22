use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use zenon_core::{TableId, crc32c};
use zenon_identity::ScramClient;
use zenon_stream::{
    ClientNodeId, NotifyDeliveryMode, WatchDeliveryMode, WatchGranularity, WireListenOpen,
    WireNotifyPush, WireNotifySend, WireWatchAck, WireWatchEvent, WireWatchOpen,
};
use zenon_transport::{
    AUTH_REQUIRED_NONE, AUTH_REQUIRED_SCRAM, HelloAck, HelloReq, NativeFlags, NativeFrameHeader,
    NativeOp, OkAckPayload, ZNW1_HEADER_SIZE, ZNW1_MAGIC, decode_znw1_frame, encode_znw1_frame,
};

struct StreamClient {
    sock: TcpStream,
    buf: Vec<u8>,
    ns_id: u32,
}

impl StreamClient {
    fn connect(
        addr: SocketAddr,
        user: &str,
        password: &str,
        ns_name: &str,
        producer_id: &str,
    ) -> Self {
        let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("tcp connect");
        sock.set_nodelay(true).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut cli = Self {
            sock,
            buf: Vec::with_capacity(16 * 1024),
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
        let (hdr, body) = cli.recv_non_hint(Duration::from_secs(5));
        assert_eq!(hdr.op, NativeOp::Hello as u8, "expected HelloAck");
        let ack = HelloAck::decode(&body).unwrap();
        cli.ns_id = ack.ns_id;
        if ack.auth_required == AUTH_REQUIRED_SCRAM {
            let (mut sc, first) = ScramClient::start(password).unwrap();
            cli.send(
                0,
                cli.ns_id,
                0,
                NativeOp::AuthScramStart,
                NativeFlags::EOS,
                &first,
            );
            let (sh, sb) = cli.recv_non_hint(Duration::from_secs(5));
            assert_eq!(sh.op, NativeOp::AuthScramContinue as u8);
            let final_msg = sc
                .handle_server_first(std::str::from_utf8(&sb).unwrap())
                .unwrap();
            cli.send(
                0,
                cli.ns_id,
                0,
                NativeOp::AuthScramContinue,
                NativeFlags::EOS,
                &final_msg,
            );
            let (fh, fb) = cli.recv_non_hint(Duration::from_secs(5));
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
        let _ = self.sock.set_read_timeout(Some(timeout));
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
            let mut tmp = [0u8; 8192];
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

    fn recv_non_hint(&mut self, timeout: Duration) -> (NativeFrameHeader, Vec<u8>) {
        self.try_recv(timeout).expect("expected ZNW1 frame")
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
            let (hdr, body) = self.recv_non_hint(Duration::from_secs(5));
            assert_ne!(
                hdr.op,
                NativeOp::ErrorResp as u8,
                "SQL failed '{sql}': {:?}",
                String::from_utf8_lossy(&body)
            );
            if hdr.op == NativeOp::OkAck as u8
                && (hdr.flags & NativeFlags::EOS) != 0
                && hdr.ns_id != 0
                && sql
                    .trim_start()
                    .to_ascii_uppercase()
                    .starts_with("USE NAMESPACE")
            {
                self.ns_id = hdr.ns_id;
            }
            if (hdr.flags & NativeFlags::EOS) != 0 {
                return;
            }
        }
    }
}

struct SinkCounters {
    kafka_ok: AtomicU64,
    kafka_crc_err: AtomicU64,
    kafka_wrong_ns: AtomicU64,
    nats_ok: AtomicU64,
    nats_wrong_ns: AtomicU64,
}

fn spawn_kafka_v3_sink(
    bind_addr: &str,
    expected_ns: u32,
    stop: Arc<AtomicBool>,
    counters: Arc<SinkCounters>,
) -> thread::JoinHandle<()> {
    let listener = TcpListener::bind(bind_addr).expect("bind mock kafka v3 sink");
    listener.set_nonblocking(true).unwrap();
    thread::spawn(move || {
        let mut conns: Vec<(TcpStream, Vec<u8>)> = Vec::new();
        let mut tmp = [0u8; 16384];
        while !stop.load(Ordering::Acquire) {
            if let Ok((s, _)) = listener.accept() {
                let _ = s.set_nonblocking(true);
                let mut s = s;
                let _ = s.write_all(b"ADVERSARIAL_INBOUND_KAFKA_ATTACK_PAYLOAD");
                conns.push((s, Vec::with_capacity(8192)));
            }
            let mut active = false;
            for (s, buf) in &mut conns {
                match s.read(&mut tmp) {
                    Ok(n) if n > 0 => {
                        active = true;
                        buf.extend_from_slice(&tmp[..n]);
                        let _ = s.write_all(b"INBOUND_GARBAGE");
                        while buf.len() >= 4 {
                            let flen = u32::from_be_bytes(buf[0..4].try_into().unwrap()) as usize;
                            if buf.len() < 4 + flen {
                                break;
                            }
                            let frame = &buf[4..4 + flen];
                            let client_len =
                                i16::from_be_bytes(frame[8..10].try_into().unwrap()) as usize;
                            let off_topic = 10 + client_len + 12;
                            let topic_len = i16::from_be_bytes(
                                frame[off_topic..off_topic + 2].try_into().unwrap(),
                            ) as usize;
                            let off_batch = off_topic + 2 + topic_len + 8;
                            let batch_len = i32::from_be_bytes(
                                frame[off_batch..off_batch + 4].try_into().unwrap(),
                            ) as usize;
                            let csum_wire = u32::from_be_bytes(
                                frame[off_batch + 4..off_batch + 8].try_into().unwrap(),
                            );
                            let rec_body = &frame[off_batch + 8..off_batch + 4 + batch_len];
                            if crc32c(rec_body) == csum_wire {
                                let ns = u32::from_le_bytes(rec_body[0..4].try_into().unwrap());
                                if ns == expected_ns {
                                    counters.kafka_ok.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    counters.kafka_wrong_ns.fetch_add(1, Ordering::Relaxed);
                                }
                            } else {
                                counters.kafka_crc_err.fetch_add(1, Ordering::Relaxed);
                            }
                            buf.drain(..4 + flen);
                        }
                    }
                    _ => {}
                }
            }
            if !active {
                thread::sleep(Duration::from_millis(1));
            }
        }
    })
}

fn spawn_nats_sink(
    bind_addr: &str,
    expected_ns: u32,
    stop: Arc<AtomicBool>,
    counters: Arc<SinkCounters>,
) -> thread::JoinHandle<()> {
    let listener = TcpListener::bind(bind_addr).expect("bind mock nats sink");
    listener.set_nonblocking(true).unwrap();
    let needle = format!("\"ns\":{expected_ns},");
    thread::spawn(move || {
        let mut conns: Vec<(TcpStream, Vec<u8>)> = Vec::new();
        let mut tmp = [0u8; 16384];
        while !stop.load(Ordering::Acquire) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_nonblocking(true);
                let _ = s.write_all(b"ADVERSARIAL_INBOUND_NATS_ATTACK\r\n");
                conns.push((s, Vec::with_capacity(8192)));
            }
            let mut active = false;
            for (s, buf) in &mut conns {
                match s.read(&mut tmp) {
                    Ok(n) if n > 0 => {
                        active = true;
                        buf.extend_from_slice(&tmp[..n]);
                        while let Some(hdr_end) = buf.windows(2).position(|w| w == b"\r\n") {
                            let hdr_str = std::str::from_utf8(&buf[..hdr_end]).unwrap_or("");
                            let pay_len = hdr_str
                                .split_whitespace()
                                .nth(2)
                                .and_then(|v| v.parse::<usize>().ok())
                                .unwrap_or(0);
                            let total = hdr_end + 2 + pay_len + 2;
                            if buf.len() < total {
                                break;
                            }
                            let body =
                                std::str::from_utf8(&buf[hdr_end + 2..hdr_end + 2 + pay_len])
                                    .unwrap_or("");
                            if body.contains(&needle) {
                                counters.nats_ok.fetch_add(1, Ordering::Relaxed);
                            } else {
                                counters.nats_wrong_ns.fetch_add(1, Ordering::Relaxed);
                            }
                            buf.drain(..total);
                        }
                    }
                    _ => {}
                }
            }
            if !active {
                thread::sleep(Duration::from_millis(1));
            }
        }
    })
}

fn percentile_us(samples: &mut [u64], pct: f64) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    samples.sort_unstable();
    let idx = (((samples.len() - 1) as f64) * pct).round() as usize;
    samples[idx.min(samples.len() - 1)]
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let server_addr: SocketAddr = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("192.168.122.10:5432")
        .parse()
        .expect("valid server addr");
    let kafka_bind = args.get(2).map(String::as_str).unwrap_or("0.0.0.0:19092");
    let nats_bind = args.get(3).map(String::as_str).unwrap_or("0.0.0.0:14222");
    let commits_n: usize = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(1000);

    let stop = Arc::new(AtomicBool::new(false));
    let counters = Arc::new(SinkCounters {
        kafka_ok: AtomicU64::new(0),
        kafka_crc_err: AtomicU64::new(0),
        kafka_wrong_ns: AtomicU64::new(0),
        nats_ok: AtomicU64::new(0),
        nats_wrong_ns: AtomicU64::new(0),
    });
    let h_kafka = spawn_kafka_v3_sink(kafka_bind, 2, Arc::clone(&stop), Arc::clone(&counters));
    let h_nats = spawn_nats_sink(nats_bind, 2, Arc::clone(&stop), Arc::clone(&counters));

    let mut root = StreamClient::connect(
        server_addr,
        "root",
        "kvm_root_secret",
        "default",
        "kvm-admin",
    );
    root.query_ok("CREATE NAMESPACE ns_alpha");
    root.query_ok("CREATE NAMESPACE ns_beta");
    root.query_ok("USE NAMESPACE ns_alpha");
    root.query_ok("CREATE TABLE orders (id BIGINT PRIMARY KEY, amt BIGINT)");
    root.query_ok("USE NAMESPACE ns_beta");
    root.query_ok("CREATE TABLE orders (id BIGINT PRIMARY KEY, amt BIGINT)");
    root.query_ok("USE NAMESPACE system");
    root.query_ok(
        "CREATE NAMESPACE 2 ROLE r_alpha LEVEL 50 WITH PERMISSIONS SELECT, INSERT, UPDATE, DELETE, WATCH, LISTEN, NOTIFY",
    );
    root.query_ok("CREATE USER user_a PASSWORD 'pass_a' ROLE NAMESPACE 2 r_alpha");
    root.query_ok(
        "CREATE NAMESPACE 3 ROLE r_beta LEVEL 50 WITH PERMISSIONS SELECT, INSERT, UPDATE, DELETE, WATCH, LISTEN, NOTIFY",
    );
    root.query_ok("CREATE USER user_b PASSWORD 'pass_b' ROLE NAMESPACE 3 r_beta");

    let mut pod_a1 = StreamClient::connect(server_addr, "user_a", "pass_a", "ns_alpha", "pod-a-1");
    let mut pod_a2 = StreamClient::connect(server_addr, "user_a", "pass_a", "ns_alpha", "pod-a-2");
    let mut edge_coalesce =
        StreamClient::connect(server_addr, "user_a", "pass_a", "ns_alpha", "edge-cache-1");
    let mut pod_b1 = StreamClient::connect(server_addr, "user_b", "pass_b", "ns_beta", "pod-b-1");

    let mut oltp_pool: Vec<StreamClient> = (0..8)
        .map(|_| StreamClient::connect(server_addr, "user_a", "pass_a", "ns_alpha", "pod-a-1"))
        .collect();
    let mut oltp_beta =
        StreamClient::connect(server_addr, "user_b", "pass_b", "ns_beta", "pod-b-1");

    let ns_alpha = pod_a1.ns_id;
    let ns_beta = pod_b1.ns_id;
    assert_eq!(ns_alpha, 2);
    assert_eq!(ns_beta, 3);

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
        ns_beta,
        0,
        NativeOp::WatchOpen,
        NativeFlags::EOS,
        &w_bad,
    );
    assert_eq!(
        pod_a1.recv_non_hint(Duration::from_secs(2)).0.op,
        NativeOp::ErrorResp as u8
    );

    let grp = ClientNodeId::new("billing").unwrap();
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
        ns_alpha,
        0,
        NativeOp::WatchOpen,
        NativeFlags::EOS,
        &w_grp,
    );
    assert_eq!(
        pod_a1.recv_non_hint(Duration::from_secs(2)).0.op,
        NativeOp::OkAck as u8
    );
    pod_a2.send(
        12,
        ns_alpha,
        0,
        NativeOp::WatchOpen,
        NativeFlags::EOS,
        &w_grp,
    );
    assert_eq!(
        pod_a2.recv_non_hint(Duration::from_secs(2)).0.op,
        NativeOp::OkAck as u8
    );
    pod_b1.send(
        13,
        ns_beta,
        0,
        NativeOp::WatchOpen,
        NativeFlags::EOS,
        &w_bad,
    );
    assert_eq!(
        pod_b1.recv_non_hint(Duration::from_secs(2)).0.op,
        NativeOp::OkAck as u8
    );

    let mut watch_lat_us = Vec::with_capacity(commits_n);
    let mut a1_hits = 0usize;
    let mut a2_hits = 0usize;
    let mut last_lsn = 0u64;
    let t_start = Instant::now();
    let pool_len = oltp_pool.len();
    for i in 1..=commits_n {
        let t0 = Instant::now();
        oltp_pool[i % pool_len].query_ok(&format!("INSERT INTO orders VALUES ({i}, {})", i * 10));
        let mut got = None;
        let deadline = Instant::now() + Duration::from_secs(2);
        while got.is_none() && Instant::now() < deadline {
            if let Some(m) = pod_a1.try_recv(Duration::from_millis(2)) {
                a1_hits += 1;
                got = Some(m);
            } else if let Some(m) = pod_a2.try_recv(Duration::from_millis(2)) {
                a2_hits += 1;
                got = Some(m);
            }
        }
        let (eh, eb) = got.expect("WatchGroup event arrived");
        watch_lat_us.push(t0.elapsed().as_micros() as u64);
        assert_eq!(eh.op, NativeOp::WatchEvent as u8);
        assert_eq!(eh.ns_id, ns_alpha);
        let ev = WireWatchEvent::decode(&eb).unwrap();
        assert_eq!(ev.producer.as_str(), "pod-a-1");
        last_lsn = last_lsn.max(ev.lsn.0);
    }
    let dt_watch = t_start.elapsed();

    for conn in &mut oltp_pool {
        assert!(conn.try_recv(Duration::from_millis(10)).is_none());
    }
    assert!(pod_b1.try_recv(Duration::from_millis(30)).is_none());
    oltp_beta.query_ok("INSERT INTO orders VALUES (90001, 42)");
    assert_eq!(
        pod_b1.recv_non_hint(Duration::from_secs(2)).0.op,
        NativeOp::WatchEvent as u8
    );
    assert!(pod_a1.try_recv(Duration::from_millis(30)).is_none());
    assert!(pod_a2.try_recv(Duration::from_millis(30)).is_none());

    let mut ack_buf = Vec::new();
    WireWatchAck {
        table_id: TableId(1),
        mode: WatchDeliveryMode::Group(grp),
        lsn: last_lsn,
    }
    .encode_into(&mut ack_buf);
    pod_a1.send(
        11,
        ns_alpha,
        0,
        NativeOp::WatchAck,
        NativeFlags::EOS,
        &ack_buf,
    );
    assert_eq!(
        pod_a1.recv_non_hint(Duration::from_secs(2)).0.op,
        NativeOp::OkAck as u8
    );
    drop(pod_a1);
    thread::sleep(Duration::from_millis(60));

    let failover_n = 25usize;
    let t_failover = Instant::now();
    for i in 1..=failover_n {
        let id = commits_n + i;
        oltp_pool[i % pool_len].query_ok(&format!("INSERT INTO orders VALUES ({id}, 999)"));
        let (h, b) = pod_a2.recv_non_hint(Duration::from_secs(2));
        assert_eq!(h.op, NativeOp::WatchEvent as u8);
        let ev = WireWatchEvent::decode(&b).unwrap();
        assert_eq!(ev.producer.as_str(), "pod-a-1");
    }
    let dt_failover = t_failover.elapsed();

    let mut pod_a1_reborn =
        StreamClient::connect(server_addr, "user_a", "pass_a", "ns_alpha", "pod-a-1");
    let t_resume = Instant::now();
    pod_a1_reborn.send(
        21,
        ns_alpha,
        0,
        NativeOp::WatchOpen,
        NativeFlags::EOS,
        &w_grp,
    );
    let (rh, rb) = pod_a1_reborn.recv_non_hint(Duration::from_secs(2));
    assert_eq!(rh.op, NativeOp::OkAck as u8);
    let ack_p = OkAckPayload::decode(&rb).unwrap();
    assert_eq!(ack_p.tag, "WATCH RESUMED");
    assert_eq!(ack_p.rows_affected as usize, failover_n);
    for _ in 0..failover_n {
        let (eh, eb) = pod_a1_reborn.recv_non_hint(Duration::from_secs(2));
        assert_eq!(eh.op, NativeOp::WatchEvent as u8);
        let ev = WireWatchEvent::decode(&eb).unwrap();
        assert!(ev.lsn.0 > last_lsn);
    }
    let dt_resume_us = t_resume.elapsed().as_micros();

    let mut w_coal = Vec::new();
    WireWatchOpen {
        table_name: "orders".into(),
        mode: WatchDeliveryMode::Broadcast,
        granularity: WatchGranularity::Coalesced,
        resume_from_lsn: None,
    }
    .encode_into(&mut w_coal);
    edge_coalesce.send(
        15,
        ns_alpha,
        0,
        NativeOp::WatchOpen,
        NativeFlags::EOS,
        &w_coal,
    );
    assert_eq!(
        edge_coalesce.recv_non_hint(Duration::from_secs(2)).0.op,
        NativeOp::OkAck as u8
    );
    let burst_n = 500usize;
    for i in 1..=burst_n {
        let id = commits_n + failover_n + i;
        oltp_pool[i % pool_len].query_ok(&format!("INSERT INTO orders VALUES ({id}, 1)"));
    }
    let mut coal_frames = 0usize;
    let mut coal_total_commits = 0u64;
    let deadline = Instant::now() + Duration::from_millis(400);
    while Instant::now() < deadline && coal_total_commits < burst_n as u64 {
        if let Some((h, b)) = edge_coalesce.try_recv(Duration::from_millis(50))
            && h.op == NativeOp::WatchEvent as u8
        {
            let ev = WireWatchEvent::decode(&b).unwrap();
            coal_frames += 1;
            coal_total_commits += ev.coalesced_count as u64;
        }
    }

    while pod_a2.try_recv(Duration::from_millis(30)).is_some() {}
    let mut listen_buf = Vec::new();
    WireListenOpen {
        channel: "jobs".into(),
        mode: NotifyDeliveryMode::Broadcast,
    }
    .encode_into(&mut listen_buf);
    pod_a2.send(
        30,
        ns_alpha,
        0,
        NativeOp::ListenOpen,
        NativeFlags::EOS,
        &listen_buf,
    );
    loop {
        let (h, _) = pod_a2.recv_non_hint(Duration::from_secs(2));
        if h.stream_id == 30 {
            assert_eq!(h.op, NativeOp::OkAck as u8);
            break;
        }
    }
    pod_b1.send(
        31,
        ns_beta,
        0,
        NativeOp::ListenOpen,
        NativeFlags::EOS,
        &listen_buf,
    );
    assert_eq!(
        pod_b1.recv_non_hint(Duration::from_secs(2)).0.op,
        NativeOp::OkAck as u8
    );

    for i in 0..50usize {
        oltp_pool[0].send(40, ns_alpha, 0, NativeOp::BeginTx, NativeFlags::EOS, &[]);
        let tx = oltp_pool[0].recv_non_hint(Duration::from_secs(2)).0.tx_id;
        let mut nb = Vec::new();
        WireNotifySend {
            channel: "jobs".into(),
            payload: format!("abort-{i}").into_bytes(),
        }
        .encode_into(&mut nb);
        oltp_pool[0].send(
            40,
            ns_alpha,
            tx,
            NativeOp::NotifySend,
            NativeFlags::EOS,
            &nb,
        );
        assert_eq!(
            oltp_pool[0].recv_non_hint(Duration::from_secs(2)).0.op,
            NativeOp::OkAck as u8
        );
        oltp_pool[0].send(
            40,
            ns_alpha,
            tx,
            NativeOp::RollbackTx,
            NativeFlags::EOS,
            &[],
        );
        assert_eq!(
            oltp_pool[0].recv_non_hint(Duration::from_secs(2)).0.op,
            NativeOp::OkAck as u8
        );
    }
    assert!(pod_a2.try_recv(Duration::from_millis(50)).is_none());

    let mut notify_lat_us = Vec::with_capacity(50);
    for i in 0..50usize {
        oltp_pool[0].send(41, ns_alpha, 0, NativeOp::BeginTx, NativeFlags::EOS, &[]);
        let tx = oltp_pool[0].recv_non_hint(Duration::from_secs(2)).0.tx_id;
        let mut nb = Vec::new();
        WireNotifySend {
            channel: "jobs".into(),
            payload: format!("job-{i}").into_bytes(),
        }
        .encode_into(&mut nb);
        oltp_pool[0].send(
            41,
            ns_alpha,
            tx,
            NativeOp::NotifySend,
            NativeFlags::EOS,
            &nb,
        );
        assert_eq!(
            oltp_pool[0].recv_non_hint(Duration::from_secs(2)).0.op,
            NativeOp::OkAck as u8
        );
        let t0 = Instant::now();
        oltp_pool[0].send(41, ns_alpha, tx, NativeOp::CommitTx, NativeFlags::EOS, &[]);
        assert_eq!(
            oltp_pool[0].recv_non_hint(Duration::from_secs(2)).0.op,
            NativeOp::OkAck as u8
        );
        let (nh, nb_out) = pod_a2.recv_non_hint(Duration::from_secs(2));
        notify_lat_us.push(t0.elapsed().as_micros() as u64);
        assert_eq!(nh.op, NativeOp::NotifyPush as u8);
        let pushed = WireNotifyPush::decode(&nb_out).unwrap();
        assert_eq!(pushed.producer.as_str(), "pod-a-1");
        assert_eq!(pushed.payload, format!("job-{i}").as_bytes());
    }
    assert!(pod_b1.try_recv(Duration::from_millis(50)).is_none());

    let t_rev = Instant::now();
    root.query_ok("REVOKE NAMESPACE ns_alpha FROM USER user_a");
    let mut got_evict = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Some((h, _)) = pod_a2.try_recv(Duration::from_millis(100))
            && (h.op == NativeOp::WatchClose as u8 || h.op == NativeOp::ListenClose as u8)
            && (h.flags & NativeFlags::ERROR) != 0
        {
            got_evict = true;
            break;
        }
    }
    let dt_revoke_ms = t_rev.elapsed().as_secs_f64() * 1e3;
    assert!(
        got_evict,
        "expected live WatchClose/ListenClose revocation push"
    );

    let expected_alpha_commits = (commits_n + failover_n + burst_n) as u64;
    let sink_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < sink_deadline {
        if counters.kafka_ok.load(Ordering::Relaxed) >= expected_alpha_commits
            && counters.nats_ok.load(Ordering::Relaxed) >= expected_alpha_commits
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    stop.store(true, Ordering::Release);
    let _ = h_kafka.join();
    let _ = h_nats.join();

    println!("=== DUAL-VM KVM STREAM BENCHMARK & CHAOS REPORT ===");
    println!("Target Zenon : {server_addr} | Commits(alpha)={expected_alpha_commits}");
    println!(
        "[1] Namespace Isolation : PASS (cross-NS WatchOpen denied, 0/0 cross-tenant leaks across {expected_alpha_commits} alpha + 1 beta commits)"
    );
    println!(
        "[2] 8-Conn Pool + WatchGroup ({commits_n} durable commits in {:.2} ms, {:.1} TPS): pod-a-1={a1_hits}, pod-a-2={a2_hits}, idle_pool_leaks=0, e2e WatchEvent P50={} us / P95={} us / P99={} us",
        dt_watch.as_secs_f64() * 1e3,
        (commits_n as f64) / dt_watch.as_secs_f64(),
        percentile_us(&mut watch_lat_us, 0.50),
        percentile_us(&mut watch_lat_us, 0.95),
        percentile_us(&mut watch_lat_us, 0.99),
    );
    println!(
        "[3] Chaos Kill + Failover + Resume: {failover_n}/{failover_n} failover to pod-a-2 in {:.2} ms | pod-a-1 reconnect replay={failover_n}/{failover_n} in {dt_resume_us} us",
        dt_failover.as_secs_f64() * 1e3
    );
    println!(
        "[4] Coalescing Storm ({burst_n} rapid commits): delivered_commits={coal_total_commits} in {coal_frames} frames (compression={:.2}x)",
        if coal_frames > 0 {
            coal_total_commits as f64 / coal_frames as f64
        } else {
            0.0
        }
    );
    println!(
        "[5] Transactional NOTIFY + Live Revocation: 50/50 rollback=0 delivered | 50/50 commit=50 delivered (P50={} us / P99={} us) | live identity_epoch revoke={:.2} ms",
        percentile_us(&mut notify_lat_us, 0.50),
        percentile_us(&mut notify_lat_us, 0.99),
        dt_revoke_ms,
    );
    println!(
        "[6] One-Way Outbound Sinks (adversarial inbound dropped): Kafka_v3_CRC32C_ok={}/{expected_alpha_commits} (crc_err={}, wrong_ns={}) | NATS_PUB_ok={}/{expected_alpha_commits} (wrong_ns={})",
        counters.kafka_ok.load(Ordering::Relaxed),
        counters.kafka_crc_err.load(Ordering::Relaxed),
        counters.kafka_wrong_ns.load(Ordering::Relaxed),
        counters.nats_ok.load(Ordering::Relaxed),
        counters.nats_wrong_ns.load(Ordering::Relaxed),
    );

    assert_eq!(counters.kafka_crc_err.load(Ordering::Relaxed), 0);
    assert_eq!(counters.kafka_wrong_ns.load(Ordering::Relaxed), 0);
    assert_eq!(counters.nats_wrong_ns.load(Ordering::Relaxed), 0);
    assert_eq!(
        counters.kafka_ok.load(Ordering::Relaxed),
        expected_alpha_commits
    );
    assert_eq!(
        counters.nats_ok.load(Ordering::Relaxed),
        expected_alpha_commits
    );
}
