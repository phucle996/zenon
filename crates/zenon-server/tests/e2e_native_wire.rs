mod common;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use common::{host_ktls_enabled, temp_data_dir, test_wal_config};
use zenon_identity::ScramClient;
use zenon_server::{AuthMode, ServerConfig, ZenonServer};
use zenon_tls::{AlpnProtocol, ClientAuthMode, TlsEngine, TlsPemBundle, TlsStream, pki_gen};
use zenon_transport::{
    AUTH_REQUIRED_CERT_IDENTITY, AUTH_REQUIRED_NONE, AUTH_REQUIRED_SCRAM, ErrorRespPayload,
    ExecPreparedReq, HelloAck, HelloReq, NativeFlags, NativeFrameHeader, NativeOp, OkAckPayload,
    PrepareAck, PrepareReq, TopologyHintPayload, WireColDesc, WireValue, ZNW1_HEADER_SIZE,
    ZNW1_MAGIC, ZNW1_MAX_FRAME_BYTES, decode_columnar_chunk, decode_row_chunk, decode_znw1_frame,
    encode_znw1_frame,
};

enum ClientIo {
    Plain(TcpStream),
    Tls(Box<TlsStream>),
}

impl Read for ClientIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for ClientIo {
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

struct NativeClient {
    io: ClientIo,
    use_crc: bool,
    ns_id: u32,
    hints: Vec<TopologyHintPayload>,
}

struct QueryFrames {
    cols: Vec<WireColDesc>,
    rows: Vec<Vec<WireValue>>,
    chunk_count: usize,
    all_columnar: bool,
    any_columnar: bool,
    any_crc_flag: bool,
}

impl NativeClient {
    fn connect_plain(addr: SocketAddr) -> Self {
        let tcp = TcpStream::connect(addr).unwrap();
        let _ = tcp.set_nodelay(true);
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        Self {
            io: ClientIo::Plain(tcp),
            use_crc: true,
            ns_id: 1,
            hints: Vec::new(),
        }
    }

    fn connect_tls(addr: SocketAddr, cli_engine: &TlsEngine) -> (Self, Option<AlpnProtocol>, bool) {
        let tcp = TcpStream::connect(addr).unwrap();
        let _ = tcp.set_nodelay(true);
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let acc = cli_engine.connect_blocking(tcp, "localhost").unwrap();
        let is_ktls = matches!(acc.stream, TlsStream::Ktls(_));
        let alpn = acc.alpn;
        (
            Self {
                io: ClientIo::Tls(Box::new(acc.stream)),
                use_crc: false,
                ns_id: 1,
                hints: Vec::new(),
            },
            alpn,
            is_ktls,
        )
    }

    fn send_frame(
        &mut self,
        stream_id: u32,
        ns_id: u32,
        tx_id: u64,
        op: NativeOp,
        extra_flags: u8,
        payload: &[u8],
    ) {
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
        let n = encode_znw1_frame(&hdr, payload, &mut buf).unwrap();
        self.io.write_all(&buf[..n]).unwrap();
        self.io.flush().unwrap();
    }

    fn read_raw_frame(&mut self) -> (NativeFrameHeader, Vec<u8>) {
        let mut hdr_bytes = [0u8; ZNW1_HEADER_SIZE];
        self.io.read_exact(&mut hdr_bytes).unwrap();
        let payload_len = u32::from_le_bytes(hdr_bytes[24..28].try_into().unwrap()) as usize;
        assert!(payload_len + ZNW1_HEADER_SIZE <= ZNW1_MAX_FRAME_BYTES);
        let mut frame = vec![0u8; ZNW1_HEADER_SIZE + payload_len];
        frame[..ZNW1_HEADER_SIZE].copy_from_slice(&hdr_bytes);
        if payload_len > 0 {
            self.io.read_exact(&mut frame[ZNW1_HEADER_SIZE..]).unwrap();
        }
        let (hdr, body) = decode_znw1_frame(&frame).unwrap();
        (hdr, body.to_vec())
    }

    fn read_non_hint_frame(&mut self) -> (NativeFrameHeader, Vec<u8>) {
        loop {
            let (hdr, body) = self.read_raw_frame();
            if hdr.op == NativeOp::TopologyHint as u8 {
                assert_eq!(hdr.stream_id, 0);
                self.hints.push(TopologyHintPayload::decode(&body).unwrap());
                continue;
            }
            return (hdr, body);
        }
    }

    fn hello(&mut self, user: &str, ns_name: &str) -> Result<HelloAck, ErrorRespPayload> {
        let req = HelloReq {
            client_version: 1,
            capabilities: 0x07,
            user: user.to_owned(),
            ns_name: ns_name.to_owned(),
            producer_id: "test-native-wire".to_owned(),
        };
        let mut payload = Vec::new();
        req.encode(&mut payload).unwrap();
        self.send_frame(0, 0, 0, NativeOp::Hello, NativeFlags::EOS, &payload);
        let (hdr, body) = self.read_non_hint_frame();
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(ErrorRespPayload::decode(&body).unwrap());
        }
        assert_eq!(hdr.op, NativeOp::Hello as u8);
        if !self.use_crc {
            assert_eq!(hdr.flags & NativeFlags::CRC32C, 0);
            assert_eq!(hdr.crc32c, 0);
        }
        let ack = HelloAck::decode(&body).unwrap();
        self.ns_id = ack.ns_id;
        Ok(ack)
    }

    fn auth_scram(&mut self, password: &str) -> Result<OkAckPayload, ErrorRespPayload> {
        let (mut scram, init_payload) = ScramClient::start(password).unwrap();
        self.send_frame(
            0,
            self.ns_id,
            0,
            NativeOp::AuthScramStart,
            NativeFlags::EOS,
            &init_payload,
        );
        let (hdr, body) = self.read_non_hint_frame();
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(ErrorRespPayload::decode(&body).unwrap());
        }
        assert_eq!(hdr.op, NativeOp::AuthScramContinue as u8);
        let srv_first = std::str::from_utf8(&body).unwrap();
        let final_payload = scram.handle_server_first(srv_first).unwrap();
        self.send_frame(
            0,
            self.ns_id,
            0,
            NativeOp::AuthScramContinue,
            NativeFlags::EOS,
            &final_payload,
        );
        let (hdr2, body2) = self.read_non_hint_frame();
        if hdr2.op == NativeOp::ErrorResp as u8 {
            return Err(ErrorRespPayload::decode(&body2).unwrap());
        }
        assert_eq!(hdr2.op, NativeOp::OkAck as u8);
        if !self.use_crc {
            assert_eq!(hdr2.flags & NativeFlags::CRC32C, 0);
            assert_eq!(hdr2.crc32c, 0);
        }
        let ok = OkAckPayload::decode(&body2).unwrap();
        scram.verify_server_final(&ok.tag).unwrap();
        self.ns_id = hdr2.ns_id;
        Ok(ok)
    }

    fn exec_ok(
        &mut self,
        stream_id: u32,
        ns_id: u32,
        tx_id: u64,
        sql: &str,
    ) -> Result<OkAckPayload, ErrorRespPayload> {
        self.send_frame(
            stream_id,
            ns_id,
            tx_id,
            NativeOp::Query,
            NativeFlags::EOS,
            sql.as_bytes(),
        );
        let (hdr, body) = self.read_non_hint_frame();
        assert_eq!(hdr.stream_id, stream_id);
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(ErrorRespPayload::decode(&body).unwrap());
        }
        assert_eq!(hdr.op, NativeOp::OkAck as u8);
        assert_ne!(hdr.flags & NativeFlags::EOS, 0);
        Ok(OkAckPayload::decode(&body).unwrap())
    }

    fn query_rows(
        &mut self,
        stream_id: u32,
        ns_id: u32,
        tx_id: u64,
        sql: &str,
    ) -> Result<QueryFrames, ErrorRespPayload> {
        self.send_frame(
            stream_id,
            ns_id,
            tx_id,
            NativeOp::Query,
            NativeFlags::EOS,
            sql.as_bytes(),
        );
        self.collect_chunks(stream_id)
    }

    fn collect_chunks(&mut self, expected_stream_id: u32) -> Result<QueryFrames, ErrorRespPayload> {
        let mut cols: Vec<WireColDesc> = Vec::new();
        let mut rows: Vec<Vec<WireValue>> = Vec::new();
        let mut chunk_count = 0usize;
        let mut all_columnar = true;
        let mut any_columnar = false;
        let mut any_crc_flag = false;

        loop {
            let (hdr, body) = self.read_non_hint_frame();
            assert_eq!(hdr.stream_id, expected_stream_id);
            if hdr.op == NativeOp::ErrorResp as u8 {
                return Err(ErrorRespPayload::decode(&body).unwrap());
            }
            assert_eq!(hdr.op, NativeOp::ChunkData as u8);
            let is_col = (hdr.flags & NativeFlags::COLUMNAR) != 0;
            all_columnar &= is_col;
            any_columnar |= is_col;
            if (hdr.flags & NativeFlags::CRC32C) != 0 {
                any_crc_flag = true;
            }
            let hint = if cols.is_empty() {
                None
            } else {
                Some(cols.as_slice())
            };
            let (c, r) = if is_col {
                decode_columnar_chunk(&body, hint).unwrap()
            } else {
                decode_row_chunk(&body, hint).unwrap()
            };
            if cols.is_empty() {
                cols = c;
            }
            rows.extend(r);
            chunk_count += 1;
            if (hdr.flags & NativeFlags::EOS) != 0 {
                break;
            }
        }
        Ok(QueryFrames {
            cols,
            rows,
            chunk_count,
            all_columnar,
            any_columnar,
            any_crc_flag,
        })
    }

    fn prepare(&mut self, stream_id: u32, sql: &str) -> PrepareAck {
        let req = PrepareReq {
            sql: sql.to_owned(),
        };
        let mut payload = Vec::new();
        req.encode(&mut payload).unwrap();
        self.send_frame(
            stream_id,
            self.ns_id,
            0,
            NativeOp::Prepare,
            NativeFlags::EOS,
            &payload,
        );
        let (hdr, body) = self.read_non_hint_frame();
        assert_eq!(hdr.stream_id, stream_id);
        assert_eq!(hdr.op, NativeOp::Prepare as u8);
        assert_ne!(hdr.flags & NativeFlags::EOS, 0);
        PrepareAck::decode(&body).unwrap()
    }

    fn exec_prepared_ok(
        &mut self,
        stream_id: u32,
        tx_id: u64,
        stmt_id: u32,
        params: Vec<WireValue>,
    ) -> OkAckPayload {
        let req = ExecPreparedReq { stmt_id, params };
        let mut payload = Vec::new();
        req.encode(&mut payload).unwrap();
        self.send_frame(
            stream_id,
            self.ns_id,
            tx_id,
            NativeOp::ExecPrepared,
            NativeFlags::EOS,
            &payload,
        );
        let (hdr, body) = self.read_non_hint_frame();
        assert_eq!(hdr.stream_id, stream_id);
        assert_eq!(hdr.op, NativeOp::OkAck as u8);
        OkAckPayload::decode(&body).unwrap()
    }

    fn exec_prepared_rows(
        &mut self,
        stream_id: u32,
        tx_id: u64,
        stmt_id: u32,
        params: Vec<WireValue>,
    ) -> QueryFrames {
        let req = ExecPreparedReq { stmt_id, params };
        let mut payload = Vec::new();
        req.encode(&mut payload).unwrap();
        self.send_frame(
            stream_id,
            self.ns_id,
            tx_id,
            NativeOp::ExecPrepared,
            NativeFlags::EOS,
            &payload,
        );
        self.collect_chunks(stream_id).unwrap()
    }

    fn begin_tx(&mut self, stream_id: u32) -> u64 {
        self.send_frame(
            stream_id,
            self.ns_id,
            0,
            NativeOp::BeginTx,
            NativeFlags::EOS,
            &[],
        );
        let (hdr, body) = self.read_non_hint_frame();
        assert_eq!(hdr.stream_id, stream_id);
        assert_eq!(hdr.op, NativeOp::OkAck as u8);
        let ok = OkAckPayload::decode(&body).unwrap();
        assert_eq!(ok.tag, "BEGIN");
        assert!(ok.tx_id > 0);
        assert_eq!(hdr.tx_id, ok.tx_id);
        ok.tx_id
    }

    fn commit_tx(&mut self, stream_id: u32, tx_id: u64) {
        self.send_frame(
            stream_id,
            self.ns_id,
            tx_id,
            NativeOp::CommitTx,
            NativeFlags::EOS,
            &[],
        );
        let (hdr, body) = self.read_non_hint_frame();
        assert_eq!(hdr.stream_id, stream_id);
        assert_eq!(hdr.op, NativeOp::OkAck as u8);
        let ok = OkAckPayload::decode(&body).unwrap();
        assert_eq!(ok.tag, "COMMIT");
        assert_eq!(ok.tx_id, tx_id);
    }

    fn rollback_tx(&mut self, stream_id: u32, tx_id: u64) {
        self.send_frame(
            stream_id,
            self.ns_id,
            tx_id,
            NativeOp::RollbackTx,
            NativeFlags::EOS,
            &[],
        );
        let (hdr, body) = self.read_non_hint_frame();
        assert_eq!(hdr.stream_id, stream_id);
        assert_eq!(hdr.op, NativeOp::OkAck as u8);
        let ok = OkAckPayload::decode(&body).unwrap();
        assert_eq!(ok.tag, "ROLLBACK");
        assert_eq!(ok.tx_id, tx_id);
    }

    fn ping(&mut self, stream_id: u32) -> OkAckPayload {
        self.send_frame(
            stream_id,
            self.ns_id,
            0,
            NativeOp::Ping,
            NativeFlags::EOS,
            &[],
        );
        let (hdr, body) = self.read_non_hint_frame();
        assert_eq!(hdr.stream_id, stream_id);
        assert_eq!(hdr.op, NativeOp::OkAck as u8);
        assert_ne!(hdr.flags & NativeFlags::EOS, 0);
        OkAckPayload::decode(&body).unwrap()
    }
}

#[test]
fn znw1_multiplex_columnar_tx() {
    let dir = temp_data_dir("znw1_native_only");

    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir.clone(),
        cores: 1,
        auth: AuthMode::Trust,
        wal_config: test_wal_config(),
        ..ServerConfig::default()
    };
    let server = ZenonServer::start(cfg).unwrap();
    let native_addr = server.listen_addr();

    let mut cli = NativeClient::connect_plain(native_addr);
    let ack = cli.hello("zenon", "").unwrap();
    assert_eq!(ack.server_version, 1);
    assert_eq!(ack.ns_id, 1);
    assert_eq!(ack.max_streams, 64);
    assert_eq!(ack.auth_required, AUTH_REQUIRED_NONE);

    let pong = cli.ping(1);
    assert_eq!(pong.tag, "PONG");

    let created = cli
        .exec_ok(
            2,
            1,
            0,
            "CREATE TABLE items (id BIGINT PRIMARY KEY, label TEXT, score DOUBLE PRECISION, active BOOL)",
        )
        .unwrap();
    assert_eq!(created.tag, "CREATE TABLE");

    let ins_prep = cli.prepare(
        3,
        "INSERT INTO items (id, label, score, active) VALUES ($1, $2, $3, $4)",
    );
    assert_eq!(ins_prep.param_count, 4);

    let pad = "x".repeat(420);
    for i in 1..=100i64 {
        let label = if i % 10 == 0 {
            WireValue::Null
        } else {
            WireValue::Text(format!("row-{i:03}-{pad}"))
        };
        let score = if i % 20 == 0 {
            WireValue::Null
        } else {
            WireValue::Float64(i as f64 * 1.5)
        };
        let active = WireValue::Bool(i % 2 == 0);
        let ok = cli.exec_prepared_ok(
            4,
            0,
            ins_prep.stmt_id,
            vec![WireValue::Int64(i), label, score, active],
        );
        assert_eq!(ok.rows_affected, 1);
    }

    let full = cli
        .query_rows(
            5,
            1,
            0,
            "SELECT id, label, score, active FROM items ORDER BY id",
        )
        .unwrap();
    assert_eq!(full.cols.len(), 4);
    assert_eq!(full.rows.len(), 100);
    assert!(full.chunk_count >= 2);
    assert!(full.all_columnar);
    assert!(full.any_crc_flag);
    assert_eq!(full.rows[0][0], WireValue::Int64(1));
    assert_eq!(full.rows[0][2], WireValue::Float64(1.5));
    assert_eq!(full.rows[0][3], WireValue::Bool(false));
    assert_eq!(full.rows[9][1], WireValue::Null);
    assert_eq!(full.rows[19][2], WireValue::Null);
    assert_eq!(full.rows[99][0], WireValue::Int64(100));

    let sel_prep = cli.prepare(
        6,
        "SELECT id, label, score, active FROM items WHERE id = $1",
    );
    assert_eq!(sel_prep.param_count, 1);
    assert_eq!(sel_prep.columns.len(), 4);

    let single = cli.exec_prepared_rows(7, 0, sel_prep.stmt_id, vec![WireValue::Int64(42)]);
    assert_eq!(single.chunk_count, 1);
    assert!(!single.any_columnar);
    assert_eq!(single.rows.len(), 1);
    assert_eq!(single.rows[0][0], WireValue::Int64(42));
    assert_eq!(single.rows[0][2], WireValue::Float64(63.0));
    assert_eq!(single.rows[0][3], WireValue::Bool(true));

    let mut batch_payload = Vec::new();
    for (sid, target_id) in [(51u32, 7i64), (52u32, 13i64), (53u32, 91i64)] {
        let req = ExecPreparedReq {
            stmt_id: sel_prep.stmt_id,
            params: vec![WireValue::Int64(target_id)],
        };
        let mut p = Vec::new();
        req.encode(&mut p).unwrap();
        let sub_hdr = NativeFrameHeader {
            magic: ZNW1_MAGIC,
            stream_id: sid,
            ns_id: 1,
            op: NativeOp::ExecPrepared as u8,
            flags: NativeFlags::EOS | NativeFlags::CRC32C,
            bucket_id: 0,
            tx_id: 0,
            payload_len: p.len() as u32,
            crc32c: 0,
        };
        let mut sub_frame = vec![0u8; ZNW1_HEADER_SIZE + p.len()];
        let n = encode_znw1_frame(&sub_hdr, &p, &mut sub_frame).unwrap();
        batch_payload.extend_from_slice(&(n as u32).to_le_bytes());
        batch_payload.extend_from_slice(&sub_frame[..n]);
    }
    cli.send_frame(
        50,
        1,
        0,
        NativeOp::BatchExec,
        NativeFlags::EOS,
        &batch_payload,
    );

    let mut batch_results: HashMap<u32, i64> = HashMap::new();
    for _ in 0..3 {
        let (hdr, body) = cli.read_non_hint_frame();
        assert_eq!(hdr.op, NativeOp::ChunkData as u8);
        assert_ne!(hdr.flags & NativeFlags::EOS, 0);
        let (_, r) = decode_row_chunk(&body, None).unwrap();
        assert_eq!(r.len(), 1);
        let WireValue::Int64(got_id) = r[0][0] else {
            panic!("expected i64");
        };
        batch_results.insert(hdr.stream_id, got_id);
    }
    assert_eq!(batch_results.get(&51), Some(&7));
    assert_eq!(batch_results.get(&52), Some(&13));
    assert_eq!(batch_results.get(&53), Some(&91));

    let mut pipelined = Vec::new();
    for (sid, target_id) in [(61u32, 3i64), (62u32, 19i64), (63u32, 77i64)] {
        let sql = format!("SELECT id FROM items WHERE id = {target_id}");
        let hdr = NativeFrameHeader {
            magic: ZNW1_MAGIC,
            stream_id: sid,
            ns_id: 1,
            op: NativeOp::Query as u8,
            flags: NativeFlags::EOS | NativeFlags::CRC32C,
            bucket_id: 0,
            tx_id: 0,
            payload_len: sql.len() as u32,
            crc32c: 0,
        };
        let mut frame = vec![0u8; ZNW1_HEADER_SIZE + sql.len()];
        let n = encode_znw1_frame(&hdr, sql.as_bytes(), &mut frame).unwrap();
        pipelined.extend_from_slice(&frame[..n]);
    }
    cli.io.write_all(&pipelined).unwrap();
    cli.io.flush().unwrap();
    let mut pipe_results: HashMap<u32, i64> = HashMap::new();
    for _ in 0..3 {
        let (hdr, body) = cli.read_non_hint_frame();
        assert_eq!(hdr.op, NativeOp::ChunkData as u8);
        let (_, r) = decode_row_chunk(&body, None).unwrap();
        let WireValue::Int64(got_id) = r[0][0] else {
            panic!("expected i64");
        };
        pipe_results.insert(hdr.stream_id, got_id);
    }
    assert_eq!(pipe_results.get(&61), Some(&3));
    assert_eq!(pipe_results.get(&62), Some(&19));
    assert_eq!(pipe_results.get(&63), Some(&77));

    let tx_rb = cli.begin_tx(70);
    let _ = cli
        .exec_ok(
            71,
            1,
            tx_rb,
            "INSERT INTO items (id, label, score, active) VALUES (999, 'rolled-back', 9.9, false)",
        )
        .unwrap();
    cli.rollback_tx(72, tx_rb);
    let check_rb = cli
        .query_rows(73, 1, 0, "SELECT id FROM items WHERE id = 999")
        .unwrap();
    assert!(check_rb.rows.is_empty());

    let tx_cm = cli.begin_tx(80);
    let _ = cli
        .exec_ok(
            81,
            1,
            tx_cm,
            "INSERT INTO items (id, label, score, active) VALUES (1000, 'committed', 10.0, true)",
        )
        .unwrap();
    cli.commit_tx(82, tx_cm);
    let check_cm = cli
        .query_rows(83, 1, 0, "SELECT id, label FROM items WHERE id = 1000")
        .unwrap();
    assert_eq!(check_cm.rows.len(), 1);
    assert_eq!(check_cm.rows[0][0], WireValue::Int64(1000));
    assert_eq!(check_cm.rows[0][1], WireValue::Text("committed".into()));

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn znw1_tls_ktls_ns_rbac() {
    let dir = temp_data_dir("znw1_tls_rbac");
    let ca = pki_gen::generate_ca("zenon-znw1-ca").unwrap();
    let srv_leaf = pki_gen::issue_leaf(&ca, 100, "zenon-srv", &["localhost"], &[], false).unwrap();
    let root_leaf = pki_gen::issue_leaf(
        &ca,
        101,
        "root",
        &["localhost"],
        &["spiffe://zenon/user/root"],
        true,
    )
    .unwrap();
    let alice_leaf = pki_gen::issue_leaf(
        &ca,
        102,
        "alice",
        &["localhost"],
        &["spiffe://zenon/user/alice"],
        true,
    )
    .unwrap();

    let enable_ktls = host_ktls_enabled();
    let root_cli_tls = TlsEngine::from_pem(
        &TlsPemBundle {
            cert_pem: root_leaf.cert_pem,
            key_pem: root_leaf.key_pem,
            client_ca_pem: None,
            peer_ca_pem: Some(ca.cert_pem.clone()),
        },
        ClientAuthMode::None,
        AlpnProtocol::Native,
        enable_ktls,
    )
    .unwrap();
    let alice_cli_tls = TlsEngine::from_pem(
        &TlsPemBundle {
            cert_pem: alice_leaf.cert_pem,
            key_pem: alice_leaf.key_pem,
            client_ca_pem: None,
            peer_ca_pem: Some(ca.cert_pem.clone()),
        },
        ClientAuthMode::None,
        AlpnProtocol::Native,
        enable_ktls,
    )
    .unwrap();

    let srv_tls_scram = Arc::new(
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: srv_leaf.cert_pem.clone(),
                key_pem: srv_leaf.key_pem.clone(),
                client_ca_pem: Some(ca.cert_pem.clone()),
                peer_ca_pem: None,
            },
            ClientAuthMode::MtlsWithScram,
            AlpnProtocol::Native,
            enable_ktls,
        )
        .unwrap(),
    );

    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        client_tls: Some(srv_tls_scram),
        data_dir: dir.clone(),
        cores: 1,
        auth: AuthMode::Identity {
            root_password: "root_secret".into(),
        },
        wal_config: test_wal_config(),
        ..ServerConfig::default()
    };
    let server = ZenonServer::start(cfg).unwrap();
    let native_addr = server.listen_addr();

    let (mut root_cli, root_alpn, _ktls) = NativeClient::connect_tls(native_addr, &root_cli_tls);
    assert_eq!(root_alpn, Some(AlpnProtocol::Native));
    let root_hello = root_cli.hello("root", "system").unwrap();
    assert_eq!(root_hello.auth_required, AUTH_REQUIRED_SCRAM);
    root_cli.auth_scram("root_secret").unwrap();

    for sql in [
        "CREATE ROLE alpha_rw LEVEL 200 WITH PERMISSIONS SELECT, INSERT, CREATE_TABLE",
        "CREATE USER alice PASSWORD 'alice_pw' ROLE alpha_rw",
        "CREATE NAMESPACE ns_alpha OWNER alice",
        "CREATE ROLE beta_rw LEVEL 200 WITH PERMISSIONS SELECT, INSERT, CREATE_TABLE",
        "CREATE USER beta_owner PASSWORD 'beta_pw' ROLE beta_rw",
        "CREATE NAMESPACE ns_beta OWNER beta_owner",
        "CREATE ROLE gamma_rw LEVEL 200 WITH PERMISSIONS SELECT, INSERT, CREATE_TABLE",
        "CREATE USER gamma_owner PASSWORD 'gamma_pw' ROLE gamma_rw",
        "CREATE NAMESPACE ns_gamma OWNER gamma_owner",
    ] {
        root_cli.exec_ok(1, 0, 0, sql).unwrap();
    }

    let ns_list = server.list_namespaces().unwrap();
    let alpha_id = ns_list.iter().find(|n| n.name == "ns_alpha").unwrap().ns_id;
    let beta_id = ns_list.iter().find(|n| n.name == "ns_beta").unwrap().ns_id;
    let gamma_id = ns_list.iter().find(|n| n.name == "ns_gamma").unwrap().ns_id;

    let (mut alice_alpha, alpn_a, _) = NativeClient::connect_tls(native_addr, &alice_cli_tls);
    assert_eq!(alpn_a, Some(AlpnProtocol::Native));
    let a_hello = alice_alpha.hello("alice", "ns_alpha").unwrap();
    assert_eq!(a_hello.auth_required, AUTH_REQUIRED_SCRAM);
    assert_eq!(a_hello.ns_id, alpha_id);
    alice_alpha.auth_scram("alice_pw").unwrap();
    let init_id_epoch = a_hello.identity_epoch;

    alice_alpha
        .exec_ok(
            5,
            alpha_id,
            0,
            "CREATE TABLE secrets (id BIGINT PRIMARY KEY, body TEXT)",
        )
        .unwrap();
    alice_alpha
        .exec_ok(
            6,
            alpha_id,
            0,
            "INSERT INTO secrets (id, body) VALUES (1, 'alpha-only')",
        )
        .unwrap();

    let alpha_res = alice_alpha
        .query_rows(10, alpha_id, 0, "SELECT id, body FROM secrets")
        .unwrap();
    assert!(!alpha_res.any_crc_flag);
    assert_eq!(alpha_res.rows.len(), 1);
    assert_eq!(alpha_res.rows[0][1], WireValue::Text("alpha-only".into()));

    let beta_hdr_err = alice_alpha
        .query_rows(11, beta_id, 0, "SELECT id, body FROM secrets")
        .err()
        .expect("cross-namespace frame to ns_beta must be forbidden");
    assert_eq!(&beta_hdr_err.sqlstate, b"42501");

    let gamma_hdr_err = alice_alpha
        .query_rows(12, gamma_id, 0, "SELECT id, body FROM secrets")
        .err()
        .expect("cross-namespace frame to ns_gamma must be forbidden");
    assert_eq!(&gamma_hdr_err.sqlstate, b"42501");

    let (mut alice_gamma, _, _) = NativeClient::connect_tls(native_addr, &alice_cli_tls);
    let g_hello = alice_gamma.hello("alice", "ns_gamma").unwrap();
    assert_eq!(g_hello.auth_required, AUTH_REQUIRED_SCRAM);
    let g_err = alice_gamma
        .auth_scram("alice_pw")
        .expect_err("alice must be rejected on unbound ns_gamma");
    assert!(
        &g_err.sqlstate == b"28P01" || &g_err.sqlstate == b"42P01",
        "unexpected sqlstate {:?}",
        std::str::from_utf8(&g_err.sqlstate)
    );

    root_cli
        .exec_ok(
            20,
            0,
            0,
            "CREATE ROLE hint_bump_role LEVEL 10 WITH PERMISSIONS SELECT",
        )
        .unwrap();

    let mut received_hint = None;
    for _ in 0..20 {
        let _ = alice_alpha.ping(30);
        if let Some(h) = alice_alpha.hints.last().cloned()
            && h.identity_epoch > init_id_epoch
        {
            received_hint = Some(h);
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let hint = received_hint.expect("proactive TopologyHint push on identity_epoch bump");
    assert!(hint.identity_epoch > init_id_epoch);
    assert_eq!(hint.leader_native_addr, native_addr.to_string());

    drop(alice_alpha);
    drop(root_cli);
    server.shutdown();

    let srv_tls_cert = Arc::new(
        TlsEngine::from_pem(
            &TlsPemBundle {
                cert_pem: srv_leaf.cert_pem,
                key_pem: srv_leaf.key_pem,
                client_ca_pem: Some(ca.cert_pem),
                peer_ca_pem: None,
            },
            ClientAuthMode::MtlsCertIdentity,
            AlpnProtocol::Native,
            enable_ktls,
        )
        .unwrap(),
    );
    let cfg_cert = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        client_tls: Some(srv_tls_cert),
        data_dir: dir.clone(),
        cores: 1,
        auth: AuthMode::Identity {
            root_password: "root_secret".into(),
        },
        wal_config: test_wal_config(),
        ..ServerConfig::default()
    };
    let server2 = ZenonServer::start(cfg_cert).unwrap();
    let native_addr2 = server2.listen_addr();

    let (mut cert_alice, alpn_c, _) = NativeClient::connect_tls(native_addr2, &alice_cli_tls);
    assert_eq!(alpn_c, Some(AlpnProtocol::Native));
    let cert_hello = cert_alice.hello("alice", "ns_alpha").unwrap();
    assert_eq!(cert_hello.auth_required, AUTH_REQUIRED_CERT_IDENTITY);
    assert_eq!(cert_hello.ns_id, alpha_id);
    let cert_rows = cert_alice
        .query_rows(1, alpha_id, 0, "SELECT id, body FROM secrets")
        .unwrap();
    assert!(!cert_rows.any_crc_flag);
    assert_eq!(cert_rows.rows[0][1], WireValue::Text("alpha-only".into()));

    let (mut cert_gamma, _, _) = NativeClient::connect_tls(native_addr2, &alice_cli_tls);
    let cert_g_err = cert_gamma
        .hello("alice", "ns_gamma")
        .expect_err("mTLS Cert-Identity must enforce zero-fallback on unbound ns_gamma");
    assert!(
        &cert_g_err.sqlstate == b"28P01" || &cert_g_err.sqlstate == b"42P01",
        "unexpected sqlstate {:?}",
        std::str::from_utf8(&cert_g_err.sqlstate)
    );

    server2.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn znw1_disconnect_tx_rollback() {
    let dir = temp_data_dir("znw1_dirty_tx_drop");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir.clone(),
        cores: 1,
        auth: AuthMode::Trust,
        wal_config: test_wal_config(),
        ..ServerConfig::default()
    };
    let server = ZenonServer::start(cfg).unwrap();
    let native_addr = server.listen_addr();

    let mut c1 = NativeClient::connect_plain(native_addr);
    c1.hello("zenon", "").unwrap();
    c1.exec_ok(
        1,
        1,
        0,
        "CREATE TABLE tx_drop (id BIGINT PRIMARY KEY, val TEXT)",
    )
    .unwrap();
    c1.exec_ok(
        2,
        1,
        0,
        "INSERT INTO tx_drop (id, val) VALUES (1, 'committed')",
    )
    .unwrap();

    let tx_id = c1.begin_tx(3);
    c1.exec_ok(
        4,
        1,
        tx_id,
        "INSERT INTO tx_drop (id, val) VALUES (2, 'uncommitted-dirty')",
    )
    .unwrap();
    let in_tx = c1
        .query_rows(5, 1, tx_id, "SELECT id, val FROM tx_drop ORDER BY id")
        .unwrap();
    assert_eq!(in_tx.rows.len(), 2);

    drop(c1);

    let mut c2 = NativeClient::connect_plain(native_addr);
    c2.hello("zenon", "").unwrap();

    let mut reclaimed = false;
    for attempt in 0..40 {
        match c2.exec_ok(
            10 + attempt,
            1,
            0,
            "INSERT INTO tx_drop (id, val) VALUES (2, 'reclaimed-after-rollback')",
        ) {
            Ok(_) => {
                reclaimed = true;
                break;
            }
            Err(_) => thread::sleep(Duration::from_millis(15)),
        }
    }
    assert!(
        reclaimed,
        "abandoned dirty TX must be auto-rolled back on socket disconnect"
    );

    let after = c2
        .query_rows(100, 1, 0, "SELECT id, val FROM tx_drop ORDER BY id")
        .unwrap();
    assert_eq!(after.rows.len(), 2);
    assert_eq!(after.rows[0][0], WireValue::Int64(1));
    assert_eq!(after.rows[0][1], WireValue::Text("committed".into()));
    assert_eq!(after.rows[1][0], WireValue::Int64(2));
    assert_eq!(
        after.rows[1][1],
        WireValue::Text("reclaimed-after-rollback".into())
    );

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Verifies frontline L1d bitmask zombie reaper closes silent connections past idle timeout while keeping Ping-active connections alive.
#[test]
fn zombie_conn_idle_timeout() {
    assert_eq!(
        ServerConfig::default().conn_idle_timeout_ms,
        zenon_pool::DEFAULT_CONN_IDLE_TIMEOUT_MS
    );
    assert_eq!(zenon_pool::DEFAULT_CONN_IDLE_TIMEOUT_MS, 15_000);

    let dir = temp_data_dir("znw1_zombie_timeout");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir.clone(),
        cores: 2,
        conn_idle_timeout_ms: 300,
        ..ServerConfig::default()
    };
    let server = ZenonServer::start(cfg).unwrap();
    let addr = server.listen_addr();

    let mut zombie = NativeClient::connect_plain(addr);
    zombie.hello("zenon", "").unwrap();

    let mut alive = NativeClient::connect_plain(addr);
    alive.hello("zenon", "").unwrap();

    for step in 0..5u32 {
        thread::sleep(Duration::from_millis(120));
        alive.send_frame(step + 1, alive.ns_id, 0, NativeOp::Ping, NativeFlags::EOS, &[]);
        let (hdr, _) = alive.read_non_hint_frame();
        assert_eq!(hdr.op, NativeOp::OkAck as u8);
    }

    let ok = alive.query_rows(99, alive.ns_id, 0, "SELECT 1").unwrap();
    assert_eq!(ok.rows.len(), 1);

    let mut probe = [0u8; 16];
    let z_read = match &mut zombie.io {
        ClientIo::Plain(s) => {
            s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
            s.read(&mut probe)
        }
        ClientIo::Tls(_) => unreachable!(),
    };
    assert!(
        matches!(z_read, Ok(0) | Err(_)),
        "silent zombie connection must be closed by idle reaper, got {z_read:?}"
    );

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
