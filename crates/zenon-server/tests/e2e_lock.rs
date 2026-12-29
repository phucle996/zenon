mod common;

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use common::{Znw1Client, temp_data_dir, test_wal_config};
use zenon_core::{RowLockMode, RowLockPolicy};
use zenon_server::{AuthMode, NodeId, ServerConfig, ZenonServer};
use zenon_transport::{
    AUTH_REQUIRED_NONE, ErrorRespPayload, HelloAck, HelloReq, LockAcquireReq, LockEventPayload,
    LockEventStatus, LockReleaseReq, NativeFlags, NativeFrameHeader, NativeOp, OkAckPayload,
    WireValue, ZNW1_HEADER_SIZE, ZNW1_MAGIC, decode_columnar_chunk, decode_row_chunk,
    decode_znw1_frame, encode_znw1_frame,
};

struct LockClient {
    sock: TcpStream,
    buf: Vec<u8>,
    ns_id: u32,
    next_stream_id: u32,
}

impl LockClient {
    fn connect(addr: SocketAddr, ns_name: &str, producer_id: &str) -> Self {
        let sock = TcpStream::connect(addr).expect("tcp connect");
        sock.set_nodelay(true).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut cli = Self {
            sock,
            buf: Vec::with_capacity(8192),
            ns_id: 0,
            next_stream_id: 1,
        };
        let hello = HelloReq {
            client_version: 1,
            capabilities: 0x07,
            user: "zenon".into(),
            ns_name: ns_name.to_owned(),
            producer_id: producer_id.to_owned(),
        };
        let mut p = Vec::new();
        hello.encode(&mut p).unwrap();
        cli.send(0, 0, 0, NativeOp::Hello, NativeFlags::EOS, &p);
        let (hdr, body) = cli.recv_frame(Duration::from_secs(3)).expect("HelloAck");
        assert_eq!(hdr.op, NativeOp::Hello as u8);
        let ack = HelloAck::decode(&body).unwrap();
        assert_eq!(ack.auth_required, AUTH_REQUIRED_NONE);
        cli.ns_id = ack.ns_id;
        cli
    }

    fn alloc_stream(&mut self) -> u32 {
        let s = self.next_stream_id;
        self.next_stream_id += 1;
        s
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

    fn recv_frame(&mut self, timeout: Duration) -> Option<(NativeFrameHeader, Vec<u8>)> {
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
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= deadline {
                        return None;
                    }
                }
                Err(_) => return None,
            }
        }
    }

    fn begin_tx(&mut self) -> u64 {
        let sid = self.alloc_stream();
        self.send(sid, self.ns_id, 0, NativeOp::BeginTx, NativeFlags::EOS, &[]);
        let (hdr, body) = self.recv_frame(Duration::from_secs(3)).expect("begin ack");
        assert_eq!(hdr.op, NativeOp::OkAck as u8);
        let ok = OkAckPayload::decode(&body).unwrap();
        assert_eq!(ok.tag, "BEGIN");
        hdr.tx_id
    }

    fn commit_tx(&mut self, tx_id: u64) {
        let sid = self.alloc_stream();
        self.send(
            sid,
            self.ns_id,
            tx_id,
            NativeOp::CommitTx,
            NativeFlags::EOS,
            &[],
        );
        let (hdr, body) = self.recv_frame(Duration::from_secs(3)).expect("commit ack");
        assert_eq!(
            hdr.op,
            NativeOp::OkAck as u8,
            "commit failed: {:?}",
            ErrorRespPayload::decode(&body)
        );
    }

    fn rollback_tx(&mut self, tx_id: u64) {
        let sid = self.alloc_stream();
        self.send(
            sid,
            self.ns_id,
            tx_id,
            NativeOp::RollbackTx,
            NativeFlags::EOS,
            &[],
        );
        let (hdr, _) = self
            .recv_frame(Duration::from_secs(3))
            .expect("rollback ack");
        assert_eq!(hdr.op, NativeOp::OkAck as u8);
    }

    fn query_tx(&mut self, tx_id: u64, sql: &str) -> Result<Vec<Vec<WireValue>>, String> {
        let sid = self.alloc_stream();
        self.send(
            sid,
            self.ns_id,
            tx_id,
            NativeOp::Query,
            NativeFlags::EOS,
            sql.as_bytes(),
        );
        let mut rows = Vec::new();
        let mut cols = None;
        loop {
            let (hdr, body) = self
                .recv_frame(Duration::from_secs(5))
                .expect("query reply");
            if hdr.op == NativeOp::ErrorResp as u8 {
                let err = ErrorRespPayload::decode(&body).unwrap();
                let state = std::str::from_utf8(&err.sqlstate).unwrap_or("?????");
                return Err(format!("{state}: {}", err.message));
            }
            if hdr.op == NativeOp::OkAck as u8 {
                return Ok(rows);
            }
            if hdr.op == NativeOp::ChunkData as u8 {
                let (c, r) = if (hdr.flags & NativeFlags::COLUMNAR) != 0 {
                    decode_columnar_chunk(&body, cols.as_deref()).unwrap()
                } else {
                    decode_row_chunk(&body, cols.as_deref()).unwrap()
                };
                if cols.is_none() {
                    cols = Some(c);
                }
                rows.extend(r);
                if (hdr.flags & NativeFlags::EOS) != 0 {
                    return Ok(rows);
                }
            }
        }
    }

    fn send_lock_acquire(&mut self, stream_id: u32, req: LockAcquireReq) {
        let mut payload = Vec::new();
        req.encode(&mut payload);
        self.send(
            stream_id,
            self.ns_id,
            0,
            NativeOp::LockAcquire,
            NativeFlags::EOS,
            &payload,
        );
    }

    fn send_lock_release(&mut self, stream_id: u32, req: LockReleaseReq) {
        let mut payload = Vec::new();
        req.encode(&mut payload);
        self.send(
            stream_id,
            self.ns_id,
            0,
            NativeOp::LockRelease,
            NativeFlags::EOS,
            &payload,
        );
    }

    fn recv_lock_event(&mut self, timeout: Duration) -> (u32, LockEventPayload) {
        let (hdr, body) = self.recv_frame(timeout).expect("expected LockEvent");
        assert_eq!(hdr.op, NativeOp::LockEvent as u8);
        (hdr.stream_id, LockEventPayload::decode(&body).unwrap())
    }
}

fn start_lock_server(tag: &str) -> (ZenonServer, SocketAddr, std::path::PathBuf) {
    let dir = temp_data_dir(tag);
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir.clone(),
        cores: 1,
        wal_config: test_wal_config(),
        auth: AuthMode::Trust,
        node_id: NodeId(1),
        ..ServerConfig::default()
    };
    let server = ZenonServer::start(cfg).expect("start server");
    let addr = server.listen_addr();
    (server, addr, dir)
}

/// Guards row-lock modes (FOR UPDATE / FOR SHARE), NOWAIT conflict, and SKIP LOCKED behavior.
#[test]
fn row_lock_modes() {
    let (server, addr, dir) = start_lock_server("lock_modes");
    let mut admin = Znw1Client::connect_trust(addr);
    assert!(
        admin
            .query("CREATE TABLE jobs (id BIGINT PRIMARY KEY, name TEXT)")
            .is_ok()
    );
    assert!(
        admin
            .query("INSERT INTO jobs VALUES (1, 'a'), (2, 'b'), (3, 'c')")
            .is_ok()
    );

    let mut c1 = LockClient::connect(addr, "", "worker-1");
    let mut c2 = LockClient::connect(addr, "", "worker-2");
    let mut c3 = LockClient::connect(addr, "", "worker-3");

    let tx1 = c1.begin_tx();
    let r1 = c1
        .query_tx(tx1, "SELECT id FROM jobs ORDER BY id LIMIT 1 FOR UPDATE")
        .unwrap();
    assert_eq!(r1, vec![vec![WireValue::Int64(1)]]);

    let tx2 = c2.begin_tx();
    let err = c2
        .query_tx(tx2, "SELECT id FROM jobs WHERE id = 1 FOR UPDATE NOWAIT")
        .unwrap_err();
    assert!(err.starts_with("55P03:"), "expected 55P03, got {err}");

    let r2 = c2
        .query_tx(
            tx2,
            "SELECT id FROM jobs ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED",
        )
        .unwrap();
    assert_eq!(r2, vec![vec![WireValue::Int64(2)]]);

    let tx3 = c3.begin_tx();
    let r3 = c3
        .query_tx(
            tx3,
            "SELECT id FROM jobs ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED",
        )
        .unwrap();
    assert_eq!(r3, vec![vec![WireValue::Int64(3)]]);

    c1.commit_tx(tx1);
    c2.commit_tx(tx2);
    c3.commit_tx(tx3);

    let s1 = c1.begin_tx();
    let s2 = c2.begin_tx();
    let s3 = c3.begin_tx();
    assert_eq!(
        c1.query_tx(s1, "SELECT id FROM jobs WHERE id = 1 FOR SHARE")
            .unwrap(),
        vec![vec![WireValue::Int64(1)]]
    );
    assert_eq!(
        c2.query_tx(s2, "SELECT id FROM jobs WHERE id = 1 FOR SHARE")
            .unwrap(),
        vec![vec![WireValue::Int64(1)]]
    );
    let err = c3
        .query_tx(s3, "SELECT id FROM jobs WHERE id = 1 FOR UPDATE NOWAIT")
        .unwrap_err();
    assert!(err.starts_with("55P03:"), "expected 55P03, got {err}");

    c1.rollback_tx(s1);
    c2.rollback_tx(s2);
    c3.rollback_tx(s3);

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Guards row-lock waiter wakeup on commit/rollback, SI first-committer-wins conflict after unlock,
/// deadlock cycle detection, and lock wait timeout enforcement.
#[test]
fn row_lock_deadlock() {
    let (server, addr, dir) = start_lock_server("lock_wait");
    let mut admin = Znw1Client::connect_trust(addr);
    assert!(
        admin
            .query("CREATE TABLE accounts (id BIGINT PRIMARY KEY, bal BIGINT)")
            .is_ok()
    );
    assert!(
        admin
            .query("INSERT INTO accounts VALUES (1, 100), (2, 200)")
            .is_ok()
    );

    let mut c1 = LockClient::connect(addr, "", "tx-1");
    let tx1 = c1.begin_tx();
    assert_eq!(
        c1.query_tx(tx1, "SELECT bal FROM accounts WHERE id = 1 FOR UPDATE")
            .unwrap(),
        vec![vec![WireValue::Int64(100)]]
    );

    let t_wait_rb = thread::spawn(move || {
        let mut c2 = LockClient::connect(addr, "", "tx-2");
        let tx2 = c2.begin_tx();
        let rows = c2
            .query_tx(tx2, "SELECT bal FROM accounts WHERE id = 1 FOR UPDATE")
            .unwrap();
        c2.commit_tx(tx2);
        rows
    });
    thread::sleep(Duration::from_millis(40));
    c1.rollback_tx(tx1);
    assert_eq!(t_wait_rb.join().unwrap(), vec![vec![WireValue::Int64(100)]]);

    let tx1 = c1.begin_tx();
    assert!(
        c1.query_tx(tx1, "UPDATE accounts SET bal = 150 WHERE id = 1")
            .is_ok()
    );
    let t_wait_si = thread::spawn(move || {
        let mut c2 = LockClient::connect(addr, "", "tx-si");
        let tx2 = c2.begin_tx();
        let res = c2.query_tx(tx2, "SELECT bal FROM accounts WHERE id = 1 FOR UPDATE");
        c2.rollback_tx(tx2);
        res
    });
    thread::sleep(Duration::from_millis(40));
    c1.commit_tx(tx1);
    let si_err = t_wait_si.join().unwrap().unwrap_err();
    assert!(
        si_err.starts_with("40001:"),
        "expected SI conflict 40001, got {si_err}"
    );

    let tx_d1 = c1.begin_tx();
    let mut c2 = LockClient::connect(addr, "", "tx-deadlock");
    let tx_d2 = c2.begin_tx();
    c1.query_tx(tx_d1, "SELECT id FROM accounts WHERE id = 1 FOR UPDATE")
        .unwrap();
    c2.query_tx(tx_d2, "SELECT id FROM accounts WHERE id = 2 FOR UPDATE")
        .unwrap();

    let t_deadlock = thread::spawn(move || {
        let res = c1.query_tx(tx_d1, "SELECT id FROM accounts WHERE id = 2 FOR UPDATE");
        c1.rollback_tx(tx_d1);
        (c1, res)
    });
    thread::sleep(Duration::from_millis(40));
    let dl_err = c2
        .query_tx(tx_d2, "SELECT id FROM accounts WHERE id = 1 FOR UPDATE")
        .unwrap_err();
    assert!(
        dl_err.starts_with("40P01:"),
        "expected deadlock 40P01, got {dl_err}"
    );
    c2.rollback_tx(tx_d2);
    let (mut c1, r_d1) = t_deadlock.join().unwrap();
    assert!(r_d1.is_ok());

    let tx_hold = c1.begin_tx();
    c1.query_tx(tx_hold, "SELECT id FROM accounts WHERE id = 1 FOR UPDATE")
        .unwrap();
    c2.query_tx(0, "SET lock_timeout = '80ms'").unwrap();
    let tx_to = c2.begin_tx();
    let to_err = c2
        .query_tx(tx_to, "SELECT id FROM accounts WHERE id = 1 FOR UPDATE")
        .unwrap_err();
    assert!(
        to_err.starts_with("55P03:"),
        "expected timeout 55P03, got {to_err}"
    );
    c2.rollback_tx(tx_to);
    c1.rollback_tx(tx_hold);

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Guards producer-scoped advisory locks across reconnects, ZNW1 streaming lock events,
/// and namespace isolation for identical advisory lock keys.
#[test]
fn advisory_lock_producer() {
    let (server, addr, dir) = start_lock_server("lock_producer");
    let mut sys = LockClient::connect(addr, "system", "admin");
    sys.query_tx(0, "CREATE NAMESPACE tenant_a").unwrap();
    sys.query_tx(0, "CREATE NAMESPACE tenant_b").unwrap();

    let mut a1 = LockClient::connect(addr, "tenant_a", "pool-a");
    let mut a2 = LockClient::connect(addr, "tenant_a", "pool-a");
    let mut b1 = LockClient::connect(addr, "tenant_a", "pool-b");
    let mut other_ns = LockClient::connect(addr, "tenant_b", "pool-b");

    assert_eq!(
        a1.query_tx(0, "SELECT pg_advisory_lock(777)").unwrap(),
        vec![vec![WireValue::Bool(true)]]
    );
    assert_eq!(
        b1.query_tx(0, "SELECT pg_try_advisory_lock(777)").unwrap(),
        vec![vec![WireValue::Bool(false)]]
    );
    assert_eq!(
        other_ns
            .query_tx(0, "SELECT pg_try_advisory_lock(777)")
            .unwrap(),
        vec![vec![WireValue::Bool(true)]]
    );

    let locks_a = a1.query_tx(0, "SELECT * FROM zenon_locks").unwrap();
    let locks_b = other_ns.query_tx(0, "SELECT * FROM zenon_locks").unwrap();
    assert_eq!(locks_a.len(), 1);
    assert_eq!(locks_b.len(), 1);
    assert_eq!(locks_a[0][5], WireValue::Text("pool-a".into()));
    assert_eq!(locks_b[0][5], WireValue::Text("pool-b".into()));

    assert_eq!(
        a2.query_tx(0, "SELECT pg_advisory_unlock(777)").unwrap(),
        vec![vec![WireValue::Bool(true)]]
    );
    assert_eq!(
        b1.query_tx(0, "SELECT pg_try_advisory_lock(777)").unwrap(),
        vec![vec![WireValue::Bool(true)]]
    );
    assert_eq!(
        b1.query_tx(0, "SELECT pg_advisory_unlock(777)").unwrap(),
        vec![vec![WireValue::Bool(true)]]
    );

    a1.send_lock_acquire(
        10,
        LockAcquireReq {
            key: 900,
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::Wait,
            timeout_ms: 5_000,
            lease_ms: 15_000,
        },
    );
    let (sid1, ev1) = a1.recv_lock_event(Duration::from_secs(3));
    assert_eq!(sid1, 10);
    assert_eq!(ev1.status, LockEventStatus::Granted);
    assert!(ev1.fence_token >= 1);

    b1.send_lock_acquire(
        11,
        LockAcquireReq {
            key: 900,
            mode: RowLockMode::Exclusive,
            policy: RowLockPolicy::Wait,
            timeout_ms: 5_000,
            lease_ms: 15_000,
        },
    );
    let (sid2, ev2) = b1.recv_lock_event(Duration::from_secs(3));
    assert_eq!(sid2, 11);
    assert_eq!(ev2.status, LockEventStatus::Queued);
    assert!(ev2.waiter_id >= 1);

    assert_eq!(
        b1.query_tx(0, "SELECT 42").unwrap(),
        vec![vec![WireValue::Int64(42)]]
    );

    let mut b2 = LockClient::connect(addr, "tenant_a", "pool-b");
    drop(b1);
    drop(a1);
    thread::sleep(Duration::from_millis(30));

    a2.send_lock_release(
        12,
        LockReleaseReq {
            key: 900,
            mode: Some(RowLockMode::Exclusive),
            release_all: false,
        },
    );
    let (sid_rel, ev_rel) = a2.recv_lock_event(Duration::from_secs(3));
    assert_eq!(sid_rel, 12);
    assert_eq!(ev_rel.status, LockEventStatus::Released);

    let (sid_grant, ev_grant) = b2.recv_lock_event(Duration::from_secs(3));
    assert_eq!(sid_grant, 11);
    assert_eq!(ev_grant.status, LockEventStatus::Granted);
    assert!(
        ev_grant.fence_token > ev1.fence_token,
        "fence token must strictly increase: {} <= {}",
        ev_grant.fence_token,
        ev1.fence_token
    );

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
