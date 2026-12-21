#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value as JsonValue;
use zenon_core::{SECTOR_SIZE, bootstrap_probe};
use zenon_identity::ScramClient;
use zenon_tls::{CertSerial, TlsEngine, TlsStream};
use zenon_transport::{
    AUTH_REQUIRED_CERT_IDENTITY, AUTH_REQUIRED_NONE, AUTH_REQUIRED_PASSWORD, AUTH_REQUIRED_SCRAM,
    ErrorRespPayload, HelloAck, HelloReq, NativeFlags, NativeFrameHeader, NativeOp, OkAckPayload,
    PrepareAck, PrepareReq, TopologyHintPayload, WireColDesc, WireValue, ZNW1_HEADER_SIZE,
    ZNW1_MAGIC, ZNW1_MAX_FRAME_BYTES, decode_columnar_chunk, decode_row_chunk, decode_znw1_frame,
    encode_params, encode_znw1_frame,
};
use zenon_wal::WalConfig;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn temp_data_dir(tag: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "zenon_{tag}_{}_{}_{}",
        std::process::id(),
        nanos,
        seq
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn test_wal_config() -> WalConfig {
    WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 32,
        batch_buf_size: SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    }
}

pub fn host_ktls_enabled() -> bool {
    bootstrap_probe()
        .map(|p| p.kernel.ktls_available)
        .unwrap_or(false)
}

pub fn reserve_ports(count: usize) -> Vec<u16> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    listeners
        .iter()
        .map(|l| l.local_addr().unwrap().port())
        .collect()
}

pub fn wire_value_to_text(v: &WireValue) -> Option<String> {
    match v {
        WireValue::Null => None,
        WireValue::Bool(b) => Some(if *b { "true" } else { "false" }.to_owned()),
        WireValue::Int64(n) | WireValue::Timestamp(n) => Some(n.to_string()),
        WireValue::Float64(f) => Some(f.to_string()),
        WireValue::Text(s) => Some(s.clone()),
        WireValue::Bytes(b) => Some(String::from_utf8_lossy(b).into_owned()),
        WireValue::Uuid(u) => Some(zenon_core::format_uuid_string(u)),
        WireValue::Ulid(u) => Some(zenon_core::format_ulid_string(u)),
    }
}

enum Znw1Io {
    Plain(TcpStream),
    Tls(Box<TlsStream>),
}

impl Read for Znw1Io {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Znw1Io {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

#[derive(Debug, Default)]
pub struct Znw1Reply {
    pub columns: Vec<WireColDesc>,
    pub rows: Vec<Vec<WireValue>>,
    pub rows_affected: u64,
    pub tag: String,
    pub error_sqlstate: Option<String>,
    pub error_code: Option<u16>,
    pub error_msg: Option<String>,
    pub closed: bool,
}

impl Znw1Reply {
    pub fn is_ok(&self) -> bool {
        self.error_sqlstate.is_none() && !self.closed
    }

    pub fn col_names(&self) -> Vec<String> {
        self.columns.iter().map(|c| c.name.clone()).collect()
    }

    pub fn text_rows(&self) -> Vec<Vec<Option<String>>> {
        self.rows
            .iter()
            .map(|r| r.iter().map(wire_value_to_text).collect())
            .collect()
    }
}

pub struct Znw1Client {
    io: Znw1Io,
    pub use_crc: bool,
    pub session_id: u64,
    pub ns_id: u32,
    pub next_stream_id: u32,
    pub topology_epoch: u64,
    pub identity_epoch: u64,
    pub alpn: Option<Vec<u8>>,
    pub peer_cert_serial: Option<CertSerial>,
    pub ktls_active: bool,
    pub hints: Vec<TopologyHintPayload>,
}

impl Znw1Client {
    pub fn connect_plain_raw(addr: SocketAddr) -> std::io::Result<Self> {
        let tcp = TcpStream::connect(addr)?;
        let _ = tcp.set_nodelay(true);
        tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
        Ok(Self {
            io: Znw1Io::Plain(tcp),
            use_crc: true,
            session_id: 0,
            ns_id: 1,
            next_stream_id: 1,
            topology_epoch: 0,
            identity_epoch: 0,
            alpn: None,
            peer_cert_serial: None,
            ktls_active: false,
            hints: Vec::new(),
        })
    }

    pub fn connect_tls_raw(
        addr: SocketAddr,
        cli_engine: &TlsEngine,
        sni: &str,
    ) -> std::result::Result<Self, zenon_core::ZenonError> {
        let tcp = TcpStream::connect(addr)?;
        let _ = tcp.set_nodelay(true);
        tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
        let acc = cli_engine.connect_blocking(tcp, sni)?;
        Ok(Self {
            io: Znw1Io::Tls(Box::new(acc.stream)),
            use_crc: false,
            session_id: 0,
            ns_id: 1,
            next_stream_id: 1,
            topology_epoch: 0,
            identity_epoch: 0,
            alpn: acc.alpn,
            peer_cert_serial: acc.peer_cert.map(|c| c.serial),
            ktls_active: acc.ktls_active,
            hints: Vec::new(),
        })
    }

    pub fn connect_trust(addr: SocketAddr) -> Self {
        Self::connect_plain(addr, "zenon", "", "").expect("trust connect failed")
    }

    pub fn connect_plain(
        addr: SocketAddr,
        user: &str,
        password: &str,
        ns_name: &str,
    ) -> Result<Self, (String, String)> {
        let mut cli = Self::connect_plain_raw(addr).map_err(|e| ("08006".into(), e.to_string()))?;
        cli.authenticate(user, password, ns_name)?;
        Ok(cli)
    }

    pub fn connect_tls(
        addr: SocketAddr,
        cli_engine: &TlsEngine,
        sni: &str,
        user: &str,
        password: &str,
        ns_name: &str,
    ) -> Result<Self, (String, String)> {
        let mut cli = Self::connect_tls_raw(addr, cli_engine, sni)
            .map_err(|e| ("08006".into(), e.to_string()))?;
        cli.authenticate(user, password, ns_name)?;
        Ok(cli)
    }

    fn authenticate(
        &mut self,
        user: &str,
        password: &str,
        ns_name: &str,
    ) -> Result<(), (String, String)> {
        let ack = self.hello(user, ns_name)?;
        match ack.auth_required {
            AUTH_REQUIRED_NONE | AUTH_REQUIRED_CERT_IDENTITY => Ok(()),
            AUTH_REQUIRED_PASSWORD => {
                self.auth_password(password)?;
                Ok(())
            }
            AUTH_REQUIRED_SCRAM => {
                self.auth_scram(password)?;
                Ok(())
            }
            other => Err(("08P01".into(), format!("unsupported auth_required {other}"))),
        }
    }

    fn alloc_stream_id(&mut self) -> u32 {
        let id = self.next_stream_id;
        self.next_stream_id = if id == u32::MAX { 1 } else { id + 1 };
        id
    }

    pub fn send_frame(
        &mut self,
        stream_id: u32,
        ns_id: u32,
        tx_id: u64,
        op: NativeOp,
        extra_flags: u8,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let flags = extra_flags | if self.use_crc { NativeFlags::CRC32C } else { 0 };
        let hdr = NativeFrameHeader {
            magic: ZNW1_MAGIC,
            stream_id,
            ns_id,
            op: op as u8,
            flags,
            bucket_id: 0,
            tx_id,
            payload_len: payload.len() as u32,
            crc32c: 0,
        };
        let mut buf = vec![0u8; ZNW1_HEADER_SIZE + payload.len()];
        let n = encode_znw1_frame(&hdr, payload, &mut buf)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.io.write_all(&buf[..n])?;
        self.io.flush()
    }

    pub fn try_read_frame(&mut self) -> Option<(NativeFrameHeader, Vec<u8>)> {
        loop {
            let mut hdr_bytes = [0u8; ZNW1_HEADER_SIZE];
            if self.io.read_exact(&mut hdr_bytes).is_err() {
                return None;
            }
            let payload_len = u32::from_le_bytes(hdr_bytes[24..28].try_into().unwrap()) as usize;
            if payload_len + ZNW1_HEADER_SIZE > ZNW1_MAX_FRAME_BYTES {
                return None;
            }
            let mut frame = vec![0u8; ZNW1_HEADER_SIZE + payload_len];
            frame[..ZNW1_HEADER_SIZE].copy_from_slice(&hdr_bytes);
            if payload_len > 0 && self.io.read_exact(&mut frame[ZNW1_HEADER_SIZE..]).is_err() {
                return None;
            }
            let Ok((hdr, body)) = decode_znw1_frame(&frame) else {
                return None;
            };
            if hdr.op == NativeOp::TopologyHint as u8 && hdr.stream_id == 0 {
                if let Ok(hint) = TopologyHintPayload::decode(body) {
                    self.topology_epoch = hint.topology_epoch;
                    self.identity_epoch = hint.identity_epoch;
                    self.hints.push(hint);
                }
                continue;
            }
            return Some((hdr, body.to_vec()));
        }
    }

    pub fn hello(&mut self, user: &str, ns_name: &str) -> Result<HelloAck, (String, String)> {
        let effective_ns = if ns_name == "zenon" { "" } else { ns_name };
        let req = HelloReq {
            client_version: 1,
            capabilities: 0x07,
            user: user.to_owned(),
            ns_name: effective_ns.to_owned(),
        };
        let mut payload = Vec::new();
        req.encode(&mut payload)
            .map_err(|e| ("08P01".into(), e.to_string()))?;
        self.send_frame(0, 0, 0, NativeOp::Hello, NativeFlags::EOS, &payload)
            .map_err(|e| ("08006".into(), e.to_string()))?;
        let Some((hdr, body)) = self.try_read_frame() else {
            return Err(("08006".into(), "connection closed during Hello".into()));
        };
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(decode_error_pair(&body));
        }
        let ack = HelloAck::decode(&body).map_err(|e| ("08P01".into(), e.to_string()))?;
        self.session_id = ack.session_id;
        self.ns_id = ack.ns_id;
        self.topology_epoch = ack.topology_epoch;
        self.identity_epoch = ack.identity_epoch;
        Ok(ack)
    }

    pub fn auth_password(&mut self, password: &str) -> Result<OkAckPayload, (String, String)> {
        self.send_frame(
            0,
            self.ns_id,
            0,
            NativeOp::AuthPassword,
            NativeFlags::EOS,
            password.as_bytes(),
        )
        .map_err(|e| ("08006".into(), e.to_string()))?;
        let Some((hdr, body)) = self.try_read_frame() else {
            return Err((
                "08006".into(),
                "connection closed during AuthPassword".into(),
            ));
        };
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(decode_error_pair(&body));
        }
        self.ns_id = hdr.ns_id;
        OkAckPayload::decode(&body).map_err(|e| ("08P01".into(), e.to_string()))
    }

    pub fn auth_scram(&mut self, password: &str) -> Result<OkAckPayload, (String, String)> {
        let (mut scram, init_payload) =
            ScramClient::start(password).map_err(|e| ("28P01".into(), e.to_string()))?;
        self.send_frame(
            0,
            self.ns_id,
            0,
            NativeOp::AuthScramStart,
            NativeFlags::EOS,
            &init_payload,
        )
        .map_err(|e| ("08006".into(), e.to_string()))?;

        let Some((hdr1, body1)) = self.try_read_frame() else {
            return Err((
                "08006".into(),
                "connection closed during SCRAM start".into(),
            ));
        };
        if hdr1.op == NativeOp::ErrorResp as u8 {
            return Err(decode_error_pair(&body1));
        }
        let srv_first = std::str::from_utf8(&body1)
            .map_err(|_| ("28P01".into(), "invalid UTF-8 in SCRAM server-first".into()))?;
        let final_payload = scram
            .handle_server_first(srv_first)
            .map_err(|e| ("28P01".into(), e.to_string()))?;

        self.send_frame(
            0,
            self.ns_id,
            0,
            NativeOp::AuthScramContinue,
            NativeFlags::EOS,
            &final_payload,
        )
        .map_err(|e| ("08006".into(), e.to_string()))?;

        let Some((hdr2, body2)) = self.try_read_frame() else {
            return Err((
                "08006".into(),
                "connection closed during SCRAM continue".into(),
            ));
        };
        if hdr2.op == NativeOp::ErrorResp as u8 {
            return Err(decode_error_pair(&body2));
        }
        let ok = OkAckPayload::decode(&body2).map_err(|e| ("08P01".into(), e.to_string()))?;
        if ok.tag.starts_with("v=") {
            scram
                .verify_server_final(&ok.tag)
                .map_err(|e| ("28P01".into(), e.to_string()))?;
        }
        self.ns_id = hdr2.ns_id;
        Ok(ok)
    }

    pub fn ping(&mut self) -> Result<(), (String, String)> {
        let sid = self.alloc_stream_id();
        self.send_frame(sid, self.ns_id, 0, NativeOp::Ping, NativeFlags::EOS, &[])
            .map_err(|e| ("08006".into(), e.to_string()))?;
        let Some((hdr, body)) = self.try_read_frame() else {
            return Err(("08006".into(), "connection closed during Ping".into()));
        };
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(decode_error_pair(&body));
        }
        Ok(())
    }

    fn read_query_reply(&mut self) -> Znw1Reply {
        let mut reply = Znw1Reply::default();
        loop {
            let Some((hdr, body)) = self.try_read_frame() else {
                reply.closed = true;
                return reply;
            };
            if hdr.op == NativeOp::ErrorResp as u8 {
                if let Ok(err) = ErrorRespPayload::decode(&body) {
                    let st = String::from_utf8_lossy(&err.sqlstate).into_owned();
                    reply.error_sqlstate = Some(st);
                    reply.error_code = Some(err.code);
                    reply.error_msg = Some(err.message);
                } else {
                    reply.error_sqlstate = Some("XX000".into());
                    reply.error_msg = Some("malformed error payload".into());
                }
                return reply;
            }
            if hdr.op == NativeOp::OkAck as u8 {
                if !body.is_empty()
                    && let Ok(ack) = OkAckPayload::decode(&body)
                {
                    if ack.tag == "USE NAMESPACE" {
                        self.ns_id = hdr.ns_id;
                    }
                    reply.rows_affected = ack.rows_affected;
                    reply.tag = ack.tag;
                }
                return reply;
            }
            if hdr.op == NativeOp::ChunkData as u8 {
                let hint = if reply.columns.is_empty() {
                    None
                } else {
                    Some(reply.columns.as_slice())
                };
                let decoded = if (hdr.flags & NativeFlags::COLUMNAR) != 0 {
                    decode_columnar_chunk(&body, hint)
                } else {
                    decode_row_chunk(&body, hint)
                };
                match decoded {
                    Ok((cols, mut rows)) => {
                        if reply.columns.is_empty() && !cols.is_empty() {
                            reply.columns = cols;
                        }
                        reply.rows.append(&mut rows);
                    }
                    Err(e) => {
                        reply.error_sqlstate = Some("08P01".into());
                        reply.error_msg = Some(e.to_string());
                        return reply;
                    }
                }
                if (hdr.flags & NativeFlags::EOS) != 0 {
                    reply.rows_affected = reply.rows.len() as u64;
                    return reply;
                }
                continue;
            }
            reply.error_sqlstate = Some("08P01".into());
            reply.error_msg = Some(format!("unexpected ZNW1 op {}", hdr.op));
            return reply;
        }
    }

    pub fn query(&mut self, sql: &str) -> Znw1Reply {
        self.query_in_ns(self.ns_id, sql)
    }

    pub fn query_in_ns(&mut self, ns_id: u32, sql: &str) -> Znw1Reply {
        let sid = self.alloc_stream_id();
        if self
            .send_frame(
                sid,
                ns_id,
                0,
                NativeOp::Query,
                NativeFlags::EOS,
                sql.as_bytes(),
            )
            .is_err()
        {
            return Znw1Reply {
                closed: true,
                ..Znw1Reply::default()
            };
        }
        self.read_query_reply()
    }

    pub fn query_tx(&mut self, tx_id: u64, sql: &str) -> Znw1Reply {
        let sid = self.alloc_stream_id();
        if self
            .send_frame(
                sid,
                self.ns_id,
                tx_id,
                NativeOp::Query,
                NativeFlags::EOS,
                sql.as_bytes(),
            )
            .is_err()
        {
            return Znw1Reply {
                closed: true,
                ..Znw1Reply::default()
            };
        }
        self.read_query_reply()
    }

    pub fn prepare(&mut self, sql: &str) -> Result<PrepareAck, (String, String)> {
        let sid = self.alloc_stream_id();
        let req = PrepareReq {
            sql: sql.to_owned(),
        };
        let mut payload = Vec::new();
        req.encode(&mut payload)
            .map_err(|e| ("08P01".into(), e.to_string()))?;
        self.send_frame(
            sid,
            self.ns_id,
            0,
            NativeOp::Prepare,
            NativeFlags::EOS,
            &payload,
        )
        .map_err(|e| ("08006".into(), e.to_string()))?;
        let Some((hdr, body)) = self.try_read_frame() else {
            return Err(("08006".into(), "connection closed during Prepare".into()));
        };
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(decode_error_pair(&body));
        }
        PrepareAck::decode(&body).map_err(|e| ("08P01".into(), e.to_string()))
    }

    pub fn exec_prepared(&mut self, stmt_id: u32, params: &[WireValue]) -> Znw1Reply {
        self.exec_prepared_tx(0, stmt_id, params)
    }

    pub fn exec_prepared_tx(
        &mut self,
        tx_id: u64,
        stmt_id: u32,
        params: &[WireValue],
    ) -> Znw1Reply {
        let sid = self.alloc_stream_id();
        let mut payload = Vec::with_capacity(64);
        payload.extend_from_slice(&stmt_id.to_le_bytes());
        if encode_params(params, &mut payload).is_err() {
            return Znw1Reply {
                error_sqlstate: Some("08P01".into()),
                error_msg: Some("param encode failed".into()),
                ..Znw1Reply::default()
            };
        }
        if self
            .send_frame(
                sid,
                self.ns_id,
                tx_id,
                NativeOp::ExecPrepared,
                NativeFlags::EOS,
                &payload,
            )
            .is_err()
        {
            return Znw1Reply {
                closed: true,
                ..Znw1Reply::default()
            };
        }
        self.read_query_reply()
    }

    pub fn begin_tx(&mut self) -> Result<u64, (String, String)> {
        let sid = self.alloc_stream_id();
        self.send_frame(sid, self.ns_id, 0, NativeOp::BeginTx, NativeFlags::EOS, &[])
            .map_err(|e| ("08006".into(), e.to_string()))?;
        let Some((hdr, body)) = self.try_read_frame() else {
            return Err(("08006".into(), "connection closed during BeginTx".into()));
        };
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(decode_error_pair(&body));
        }
        let ack = OkAckPayload::decode(&body).map_err(|e| ("08P01".into(), e.to_string()))?;
        Ok(if ack.tx_id != 0 { ack.tx_id } else { hdr.tx_id })
    }

    pub fn commit_tx(&mut self, tx_id: u64) -> Result<(), (String, String)> {
        let sid = self.alloc_stream_id();
        self.send_frame(
            sid,
            self.ns_id,
            tx_id,
            NativeOp::CommitTx,
            NativeFlags::EOS,
            &[],
        )
        .map_err(|e| ("08006".into(), e.to_string()))?;
        let Some((hdr, body)) = self.try_read_frame() else {
            return Err(("08006".into(), "connection closed during CommitTx".into()));
        };
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(decode_error_pair(&body));
        }
        Ok(())
    }

    pub fn rollback_tx(&mut self, tx_id: u64) -> Result<(), (String, String)> {
        let sid = self.alloc_stream_id();
        self.send_frame(
            sid,
            self.ns_id,
            tx_id,
            NativeOp::RollbackTx,
            NativeFlags::EOS,
            &[],
        )
        .map_err(|e| ("08006".into(), e.to_string()))?;
        let Some((hdr, body)) = self.try_read_frame() else {
            return Err(("08006".into(), "connection closed during RollbackTx".into()));
        };
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(decode_error_pair(&body));
        }
        Ok(())
    }

    pub fn close(mut self) {
        let _ = self.send_frame(0, self.ns_id, 0, NativeOp::Close, NativeFlags::EOS, &[]);
    }
}

fn decode_error_pair(body: &[u8]) -> (String, String) {
    match ErrorRespPayload::decode(body) {
        Ok(err) => (
            String::from_utf8_lossy(&err.sqlstate).into_owned(),
            err.message,
        ),
        Err(e) => ("XX000".into(), e.to_string()),
    }
}

pub fn http_request(addr: SocketAddr, method: &str, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body.to_owned())
}

pub fn fetch_topology(admin_addr: SocketAddr) -> JsonValue {
    let (status, body) = http_request(admin_addr, "GET", "/topology");
    assert_eq!(status, 200, "GET /topology failed: {body}");
    serde_json::from_str(&body).unwrap()
}

pub fn fetch_metrics_json(admin_addr: SocketAddr) -> JsonValue {
    let (status, body) = http_request(admin_addr, "GET", "/metrics");
    assert_eq!(status, 200, "GET /metrics failed: {body}");
    serde_json::from_str(&body).unwrap()
}

pub fn wait_until<F>(timeout: Duration, mut pred: F) -> bool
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

pub fn wait_for_rows(
    addr: SocketAddr,
    sql: &str,
    expected: &[Vec<Option<String>>],
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    let mut last = Vec::new();
    while Instant::now() < deadline {
        if let Ok(mut client) = Znw1Client::connect_plain(addr, "zenon", "", "") {
            let reply = client.query(sql);
            client.close();
            if reply.is_ok() {
                let rows = reply.text_rows();
                if rows == expected {
                    return;
                }
                last = rows;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("rows did not converge on {addr}: got {last:?}, expected {expected:?}");
}
