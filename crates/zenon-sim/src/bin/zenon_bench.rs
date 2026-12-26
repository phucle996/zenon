use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use zenon_identity::ScramClient;
use zenon_tls::{ALPN_ZENON_NATIVE, ClientAuthMode, TlsEngine, TlsPemBundle, TlsStream, pki_gen};
use zenon_transport::{
    AUTH_REQUIRED_CERT_IDENTITY, AUTH_REQUIRED_NONE, AUTH_REQUIRED_PASSWORD, AUTH_REQUIRED_SCRAM,
    ErrorRespPayload, HelloAck, HelloReq, NativeFlags, NativeFrameHeader, NativeOp, OkAckPayload,
    PrepareAck, PrepareReq, WireValue, ZNW1_HEADER_SIZE, ZNW1_MAGIC, ZNW1_MAX_FRAME_BYTES,
    decode_znw1_frame, decode_znw1_header_asm, encode_params, encode_znw1_frame,
};

const CLIENT_VERSION: u16 = 1;
const CLIENT_CAPABILITIES: u32 = 0x0000_0007;

enum BenchIo {
    Plain(TcpStream),
    Tls(TlsStream),
}

impl Read for BenchIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for BenchIo {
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

struct Znw1Conn {
    stream: BenchIo,
    ktls_active: bool,
    use_crc: bool,
    ns_id: u32,
    next_stream_id: u32,
    tx_buf: Box<[u8; ZNW1_MAX_FRAME_BYTES]>,
    rx_buf: Box<[u8; ZNW1_MAX_FRAME_BYTES]>,
    scratch: Vec<u8>,
}

impl Znw1Conn {
    fn connect(
        addr: &str,
        user: &str,
        ns_name: &str,
        password: Option<&str>,
        tls: Option<&TlsEngine>,
        sni: &str,
    ) -> std::io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        let (io, ktls_active, is_tls) = if let Some(engine) = tls {
            let accepted = engine
                .connect_blocking(stream, sni)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            (BenchIo::Tls(accepted.stream), accepted.ktls_active, true)
        } else {
            (BenchIo::Plain(stream), false, false)
        };
        let mut conn = Self {
            stream: io,
            ktls_active,
            use_crc: !is_tls,
            ns_id: 0,
            next_stream_id: 1,
            tx_buf: Box::new([0u8; ZNW1_MAX_FRAME_BYTES]),
            rx_buf: Box::new([0u8; ZNW1_MAX_FRAME_BYTES]),
            scratch: Vec::with_capacity(4096),
        };
        conn.handshake(user, ns_name, password)?;
        Ok(conn)
    }

    fn next_sid(&mut self) -> u32 {
        let id = self.next_stream_id;
        self.next_stream_id = if id == u32::MAX { 1 } else { id + 1 };
        id
    }

    fn send_frame(
        &mut self,
        stream_id: u32,
        op: NativeOp,
        flags: u8,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let hdr = NativeFrameHeader {
            magic: ZNW1_MAGIC,
            stream_id,
            ns_id: self.ns_id,
            op: op as u8,
            flags: if self.use_crc {
                flags | NativeFlags::CRC32C
            } else {
                flags
            },
            bucket_id: 0,
            tx_id: 0,
            payload_len: payload.len() as u32,
            crc32c: 0,
        };
        let n = encode_znw1_frame(&hdr, payload, self.tx_buf.as_mut_slice())
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.stream.write_all(&self.tx_buf[..n])?;
        self.stream.flush()
    }

    fn recv_frame(&mut self) -> std::io::Result<(NativeFrameHeader, usize)> {
        loop {
            self.stream
                .read_exact(&mut self.rx_buf[..ZNW1_HEADER_SIZE])?;
            let hdr_bytes: &[u8; ZNW1_HEADER_SIZE] = (&self.rx_buf[..ZNW1_HEADER_SIZE])
                .try_into()
                .expect("header slice matches ZNW1_HEADER_SIZE");
            let hdr = decode_znw1_header_asm(hdr_bytes)
                .ok_or_else(|| std::io::Error::other("invalid ZNW1 header"))?;
            let frame_len = ZNW1_HEADER_SIZE + hdr.payload_len as usize;
            if hdr.payload_len > 0 {
                self.stream
                    .read_exact(&mut self.rx_buf[ZNW1_HEADER_SIZE..frame_len])?;
            }
            let (valid_hdr, _) = decode_znw1_frame(&self.rx_buf[..frame_len])
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            if valid_hdr.op == NativeOp::TopologyHint as u8 && valid_hdr.stream_id == 0 {
                continue;
            }
            return Ok((valid_hdr, frame_len));
        }
    }

    fn frame_error(payload: &[u8]) -> std::io::Error {
        match ErrorRespPayload::decode(payload) {
            Ok(e) => std::io::Error::other(format!("znw1 error {}: {}", e.code, e.message)),
            Err(e) => std::io::Error::other(e.to_string()),
        }
    }

    fn handshake(
        &mut self,
        user: &str,
        ns_name: &str,
        password: Option<&str>,
    ) -> std::io::Result<()> {
        let hello = HelloReq {
            client_version: CLIENT_VERSION,
            capabilities: CLIENT_CAPABILITIES,
            user: user.to_owned(),
            ns_name: ns_name.to_owned(),
            producer_id: "zenon-bench".to_owned(),
        };
        let mut payload = Vec::with_capacity(64);
        hello
            .encode(&mut payload)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.send_frame(0, NativeOp::Hello, NativeFlags::EOS, &payload)?;

        let (hdr, frame_len) = self.recv_frame()?;
        let body = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(Self::frame_error(body));
        }
        let ack = HelloAck::decode(body).map_err(|e| std::io::Error::other(e.to_string()))?;
        self.ns_id = ack.ns_id;

        match ack.auth_required {
            AUTH_REQUIRED_NONE | AUTH_REQUIRED_CERT_IDENTITY => Ok(()),
            AUTH_REQUIRED_PASSWORD => {
                let pw = password.unwrap_or("");
                self.send_frame(0, NativeOp::AuthPassword, NativeFlags::EOS, pw.as_bytes())?;
                let (ah, alen) = self.recv_frame()?;
                let abody = &self.rx_buf[ZNW1_HEADER_SIZE..alen];
                if ah.op == NativeOp::ErrorResp as u8 {
                    return Err(Self::frame_error(abody));
                }
                if ah.op != NativeOp::OkAck as u8 {
                    return Err(std::io::Error::other(format!(
                        "expected OkAck for password auth, got op {}",
                        ah.op
                    )));
                }
                Ok(())
            }
            AUTH_REQUIRED_SCRAM => {
                let pw = password.unwrap_or("");
                let (mut scram, init_payload) =
                    ScramClient::start(pw).map_err(|e| std::io::Error::other(e.to_string()))?;
                self.send_frame(0, NativeOp::AuthScramStart, NativeFlags::EOS, &init_payload)?;

                let (h1, len1) = self.recv_frame()?;
                let b1 = &self.rx_buf[ZNW1_HEADER_SIZE..len1];
                if h1.op == NativeOp::ErrorResp as u8 {
                    return Err(Self::frame_error(b1));
                }
                let server_first = std::str::from_utf8(b1)
                    .map_err(|_| std::io::Error::other("invalid UTF-8 SCRAM server-first"))?
                    .to_owned();
                let client_final = scram
                    .handle_server_first(&server_first)
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                self.send_frame(
                    0,
                    NativeOp::AuthScramContinue,
                    NativeFlags::EOS,
                    &client_final,
                )?;

                let (h2, len2) = self.recv_frame()?;
                let b2 = &self.rx_buf[ZNW1_HEADER_SIZE..len2];
                if h2.op == NativeOp::ErrorResp as u8 {
                    return Err(Self::frame_error(b2));
                }
                if h2.op == NativeOp::OkAck as u8 {
                    if let Ok(ok_ack) = OkAckPayload::decode(b2)
                        && ok_ack.tag.starts_with("v=")
                    {
                        scram
                            .verify_server_final(&ok_ack.tag)
                            .map_err(|e| std::io::Error::other(e.to_string()))?;
                    }
                    return Ok(());
                }
                if h2.op == NativeOp::AuthScramContinue as u8 {
                    let server_final = std::str::from_utf8(b2)
                        .map_err(|_| std::io::Error::other("invalid UTF-8 SCRAM server-final"))?;
                    scram
                        .verify_server_final(server_final)
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                    if (h2.flags & NativeFlags::EOS) == 0 {
                        let (h3, len3) = self.recv_frame()?;
                        if h3.op == NativeOp::ErrorResp as u8 {
                            return Err(Self::frame_error(&self.rx_buf[ZNW1_HEADER_SIZE..len3]));
                        }
                    }
                    return Ok(());
                }
                Err(std::io::Error::other(format!(
                    "unexpected op {} during SCRAM final",
                    h2.op
                )))
            }
            other => Err(std::io::Error::other(format!(
                "unsupported auth_required {other}"
            ))),
        }
    }

    fn drain_result(&mut self) -> std::io::Result<usize> {
        let mut total_bytes = 0usize;
        loop {
            let (hdr, frame_len) = self.recv_frame()?;
            let body = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
            if hdr.op == NativeOp::ErrorResp as u8 {
                return Err(Self::frame_error(body));
            }
            total_bytes += body.len();
            if hdr.op == NativeOp::OkAck as u8 {
                return Ok(total_bytes);
            }
            if hdr.op == NativeOp::ChunkData as u8 && (hdr.flags & NativeFlags::EOS) != 0 {
                return Ok(total_bytes);
            }
        }
    }

    fn query(&mut self, sql: &str) -> std::io::Result<usize> {
        let sid = self.next_sid();
        self.send_frame(sid, NativeOp::Query, NativeFlags::EOS, sql.as_bytes())?;
        self.drain_result()
    }

    fn prepare(&mut self, sql: &str) -> std::io::Result<u32> {
        let req = PrepareReq {
            sql: sql.to_owned(),
        };
        let mut payload = Vec::with_capacity(sql.len() + 8);
        req.encode(&mut payload)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let sid = self.next_sid();
        self.send_frame(sid, NativeOp::Prepare, NativeFlags::EOS, &payload)?;
        let (hdr, frame_len) = self.recv_frame()?;
        let body = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(Self::frame_error(body));
        }
        let ack = PrepareAck::decode(body).map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(ack.stmt_id)
    }

    fn exec_prepared_i64(&mut self, stmt_id: u32, param: i64) -> std::io::Result<usize> {
        self.scratch.clear();
        self.scratch.extend_from_slice(&stmt_id.to_le_bytes());
        encode_params(&[WireValue::Int64(param)], &mut self.scratch)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let sid = self.next_sid();
        let hdr = NativeFrameHeader {
            magic: ZNW1_MAGIC,
            stream_id: sid,
            ns_id: self.ns_id,
            op: NativeOp::ExecPrepared as u8,
            flags: if self.use_crc {
                NativeFlags::EOS | NativeFlags::CRC32C
            } else {
                NativeFlags::EOS
            },
            bucket_id: 0,
            tx_id: 0,
            payload_len: self.scratch.len() as u32,
            crc32c: 0,
        };
        let n = encode_znw1_frame(&hdr, &self.scratch, self.tx_buf.as_mut_slice())
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.stream.write_all(&self.tx_buf[..n])?;
        self.stream.flush()?;
        self.drain_result()
    }

    fn ping(&mut self) -> std::io::Result<usize> {
        self.send_frame(0, NativeOp::Ping, NativeFlags::EOS, &[])?;
        let (hdr, frame_len) = self.recv_frame()?;
        let body = &self.rx_buf[ZNW1_HEADER_SIZE..frame_len];
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(Self::frame_error(body));
        }
        Ok(body.len())
    }

    fn close(mut self) {
        let _ = self.send_frame(0, NativeOp::Close, NativeFlags::EOS, &[]);
    }
}

struct PgConn {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl PgConn {
    fn connect(
        addr: &str,
        user: &str,
        database: &str,
        password: Option<&str>,
    ) -> std::io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        let mut conn = Self {
            stream,
            buf: Vec::with_capacity(8192),
        };
        conn.startup(user, database, password)?;
        Ok(conn)
    }

    fn startup(
        &mut self,
        user: &str,
        database: &str,
        password: Option<&str>,
    ) -> std::io::Result<()> {
        let mut body = Vec::with_capacity(128);
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(&196_608u32.to_be_bytes());
        body.extend_from_slice(b"user\0");
        body.extend_from_slice(user.as_bytes());
        body.push(0);
        body.extend_from_slice(b"database\0");
        body.extend_from_slice(database.as_bytes());
        body.push(0);
        body.push(0);
        let len = body.len() as u32;
        body[0..4].copy_from_slice(&len.to_be_bytes());
        self.stream.write_all(&body)?;
        self.stream.flush()?;

        loop {
            let (tag, payload) = self.read_msg()?;
            match tag {
                b'R' => {
                    let code = i32::from_be_bytes(payload[0..4].try_into().unwrap_or([0; 4]));
                    if code == 3 {
                        let pw = password.unwrap_or("");
                        let mut p = Vec::with_capacity(pw.len() + 1);
                        p.extend_from_slice(pw.as_bytes());
                        p.push(0);
                        self.write_msg(b'p', &p)?;
                    } else if code != 0 {
                        return Err(std::io::Error::other(format!(
                            "unsupported auth code {code}"
                        )));
                    }
                }
                b'Z' => return Ok(()),
                b'E' => {
                    return Err(std::io::Error::other(format!(
                        "pg startup error: {}",
                        String::from_utf8_lossy(&payload)
                    )));
                }
                _ => {}
            }
        }
    }

    fn write_msg(&mut self, tag: u8, payload: &[u8]) -> std::io::Result<()> {
        let len = (4 + payload.len()) as u32;
        let mut hdr = [tag, 0, 0, 0, 0];
        hdr[1..5].copy_from_slice(&len.to_be_bytes());
        self.stream.write_all(&hdr)?;
        if !payload.is_empty() {
            self.stream.write_all(payload)?;
        }
        self.stream.flush()
    }

    fn read_msg(&mut self) -> std::io::Result<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 5];
        self.stream.read_exact(&mut hdr)?;
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let payload_len = len.saturating_sub(4);
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            self.stream.read_exact(&mut payload)?;
        }
        Ok((hdr[0], payload))
    }

    fn simple_query(&mut self, sql: &str) -> std::io::Result<usize> {
        self.buf.clear();
        let len = (4 + sql.len() + 1) as u32;
        self.buf.push(b'Q');
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(sql.as_bytes());
        self.buf.push(0);
        self.stream.write_all(&self.buf)?;
        self.stream.flush()?;

        let mut rows = 0usize;
        let mut err: Option<String> = None;
        loop {
            let (tag, payload) = self.read_msg()?;
            match tag {
                b'D' => rows += 1,
                b'E' => err = Some(String::from_utf8_lossy(&payload).into_owned()),
                b'Z' => break,
                _ => {}
            }
        }
        if let Some(e) = err {
            return Err(std::io::Error::other(e));
        }
        Ok(rows)
    }

    fn prepare(&mut self, name: &str, sql: &str, param_oids: &[u32]) -> std::io::Result<()> {
        self.buf.clear();
        let mut parse_body = Vec::with_capacity(name.len() + sql.len() + 16);
        parse_body.extend_from_slice(name.as_bytes());
        parse_body.push(0);
        parse_body.extend_from_slice(sql.as_bytes());
        parse_body.push(0);
        parse_body.extend_from_slice(&(param_oids.len() as u16).to_be_bytes());
        for &oid in param_oids {
            parse_body.extend_from_slice(&oid.to_be_bytes());
        }
        push_frame(&mut self.buf, b'P', &parse_body);
        push_frame(&mut self.buf, b'S', &[]);
        self.stream.write_all(&self.buf)?;
        self.stream.flush()?;

        let mut err: Option<String> = None;
        loop {
            let (tag, payload) = self.read_msg()?;
            match tag {
                b'E' => err = Some(String::from_utf8_lossy(&payload).into_owned()),
                b'Z' => break,
                _ => {}
            }
        }
        if let Some(e) = err {
            return Err(std::io::Error::other(e));
        }
        Ok(())
    }

    fn exec_prepared_i64(&mut self, stmt_name: &str, param: i64) -> std::io::Result<usize> {
        self.buf.clear();
        let pstr = param.to_string();
        let mut bind = Vec::with_capacity(stmt_name.len() + pstr.len() + 24);
        bind.push(0);
        bind.extend_from_slice(stmt_name.as_bytes());
        bind.push(0);
        bind.extend_from_slice(&0u16.to_be_bytes());
        bind.extend_from_slice(&1u16.to_be_bytes());
        bind.extend_from_slice(&(pstr.len() as i32).to_be_bytes());
        bind.extend_from_slice(pstr.as_bytes());
        bind.extend_from_slice(&0u16.to_be_bytes());
        push_frame(&mut self.buf, b'B', &bind);

        let mut exec = Vec::with_capacity(8);
        exec.push(0);
        exec.extend_from_slice(&0i32.to_be_bytes());
        push_frame(&mut self.buf, b'E', &exec);
        push_frame(&mut self.buf, b'S', &[]);
        self.stream.write_all(&self.buf)?;
        self.stream.flush()?;

        let mut rows = 0usize;
        let mut err: Option<String> = None;
        loop {
            let (tag, payload) = self.read_msg()?;
            match tag {
                b'D' => rows += 1,
                b'E' => err = Some(String::from_utf8_lossy(&payload).into_owned()),
                b'Z' => break,
                _ => {}
            }
        }
        if let Some(e) = err {
            return Err(std::io::Error::other(e));
        }
        Ok(rows)
    }

    fn close(mut self) {
        let _ = self.write_msg(b'X', &[]);
    }
}

fn push_frame(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    let len = (4 + body.len()) as u32;
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
}

fn percentile_us(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn main() {
    let mut host = "127.0.0.1".to_string();
    let mut port = 5432u16;
    let mut user = "zenon".to_string();
    let mut database = "postgres".to_string();
    let mut namespace = "default".to_string();
    let mut password: Option<String> = None;
    let mut rows = 10_000i64;
    let mut conns = 16usize;
    let mut duration_s = 10u64;
    let mut workload = "point_select".to_string();
    let mut proto = "znw1".to_string();
    let mut tls_ca: Option<PathBuf> = None;
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut tls_sni = "zenon-gw.local".to_string();
    let mut tls_ktls = false;
    let mut gen_pki_dir: Option<PathBuf> = None;

    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => {
                i += 1;
                host = args[i].clone();
            }
            "--port" => {
                i += 1;
                port = args[i].parse().expect("valid port");
            }
            "--user" => {
                i += 1;
                user = args[i].clone();
            }
            "--database" => {
                i += 1;
                database = args[i].clone();
            }
            "--namespace" => {
                i += 1;
                namespace = args[i].clone();
            }
            "--password" => {
                i += 1;
                password = Some(args[i].clone());
            }
            "--rows" => {
                i += 1;
                rows = args[i].parse().expect("valid rows");
            }
            "--conns" => {
                i += 1;
                conns = args[i].parse().expect("valid conns");
            }
            "--duration" => {
                i += 1;
                duration_s = args[i].parse().expect("valid duration");
            }
            "--workload" => {
                i += 1;
                workload = args[i].clone();
            }
            "--proto" | "--wire" => {
                i += 1;
                proto = args[i].to_ascii_lowercase();
            }
            "--tls-ca" => {
                i += 1;
                tls_ca = Some(PathBuf::from(&args[i]));
            }
            "--tls-cert" => {
                i += 1;
                tls_cert = Some(PathBuf::from(&args[i]));
            }
            "--tls-key" => {
                i += 1;
                tls_key = Some(PathBuf::from(&args[i]));
            }
            "--tls-sni" => {
                i += 1;
                tls_sni = args[i].clone();
            }
            "--tls-ktls" => {
                tls_ktls = true;
            }
            "--gen-bench-pki" => {
                i += 1;
                gen_pki_dir = Some(PathBuf::from(&args[i]));
            }
            _ => {}
        }
        i += 1;
    }

    if let Some(dir) = gen_pki_dir {
        std::fs::create_dir_all(&dir).expect("create pki dir");
        let ca = pki_gen::generate_ca("zenon-bench-ca").expect("gen ca");
        let srv = pki_gen::issue_leaf(
            &ca,
            10,
            "zenon-gw.local",
            &["zenon-gw.local", "localhost"],
            &["spiffe://zenon/node/1"],
            false,
        )
        .expect("gen server cert");
        let cli = pki_gen::issue_leaf(
            &ca,
            20,
            "root",
            &["localhost"],
            &["spiffe://zenon/user/root"],
            true,
        )
        .expect("gen client cert");
        std::fs::write(dir.join("ca.pem"), &ca.cert_pem).expect("write ca.pem");
        std::fs::write(dir.join("server.pem"), &srv.cert_pem).expect("write server.pem");
        std::fs::write(dir.join("server.key"), &srv.key_pem).expect("write server.key");
        std::fs::write(dir.join("client.pem"), &cli.cert_pem).expect("write client.pem");
        std::fs::write(dir.join("client.key"), &cli.key_pem).expect("write client.key");
        println!("{{\"pki_generated\":\"{}\"}}", dir.display());
        return;
    }

    let znw1_tls_engine: Option<Arc<TlsEngine>> = if let Some(ref ca_path) = tls_ca {
        let ca_pem = std::fs::read(ca_path).expect("read --tls-ca");
        let cert_pem = std::fs::read(
            tls_cert
                .as_ref()
                .expect("--tls-cert required with --tls-ca"),
        )
        .expect("read --tls-cert");
        let key_pem = std::fs::read(tls_key.as_ref().expect("--tls-key required with --tls-ca"))
            .expect("read --tls-key");
        let bundle = TlsPemBundle {
            cert_pem,
            key_pem,
            client_ca_pem: None,
            peer_ca_pem: Some(ca_pem),
        };
        Some(Arc::new(
            TlsEngine::from_pem(
                &bundle,
                ClientAuthMode::None,
                vec![ALPN_ZENON_NATIVE.to_vec()],
                tls_ktls,
            )
            .expect("build znw1 client tls engine"),
        ))
    } else {
        None
    };

    let use_znw1 = match proto.as_str() {
        "znw1" => true,
        "pgv3" => false,
        other => {
            eprintln!("unsupported --proto '{other}' (expected znw1|pgv3)");
            std::process::exit(2);
        }
    };

    let addr = format!("{host}:{port}");
    if workload == "setup" {
        let t0 = Instant::now();
        if use_znw1 {
            let mut conn = Znw1Conn::connect(
                &addr,
                &user,
                &namespace,
                password.as_deref(),
                znw1_tls_engine.as_deref(),
                &tls_sni,
            )
            .expect("connect znw1");
            let _ = conn.query("DROP TABLE IF EXISTS bench_oltp");
            conn.query(
                "CREATE TABLE bench_oltp (id BIGINT PRIMARY KEY, bucket INT NOT NULL, val BIGINT NOT NULL, note TEXT NOT NULL)",
            )
            .expect("create table");
            let batch = 100i64;
            let mut id = 1i64;
            while id <= rows {
                let end = (id + batch - 1).min(rows);
                let mut sql = String::with_capacity(4096);
                sql.push_str("INSERT INTO bench_oltp (id, bucket, val, note) VALUES ");
                for k in id..=end {
                    if k > id {
                        sql.push(',');
                    }
                    let bucket = (k % 32) as i32;
                    let val = (k * 37) % 1000;
                    sql.push_str(&format!("({k},{bucket},{val},'row_{k}')"));
                }
                conn.query(&sql).expect("insert batch");
                id = end + 1;
            }
            conn.close();
        } else {
            let mut conn =
                PgConn::connect(&addr, &user, &database, password.as_deref()).expect("connect");
            let _ = conn.simple_query("DROP TABLE IF EXISTS bench_oltp");
            conn.simple_query(
                "CREATE TABLE bench_oltp (id BIGINT PRIMARY KEY, bucket INT NOT NULL, val BIGINT NOT NULL, note TEXT NOT NULL)",
            )
            .expect("create table");
            let batch = 100i64;
            let mut id = 1i64;
            while id <= rows {
                let end = (id + batch - 1).min(rows);
                let mut sql = String::with_capacity(4096);
                sql.push_str("INSERT INTO bench_oltp (id, bucket, val, note) VALUES ");
                for k in id..=end {
                    if k > id {
                        sql.push(',');
                    }
                    let bucket = (k % 32) as i32;
                    let val = (k * 37) % 1000;
                    sql.push_str(&format!("({k},{bucket},{val},'row_{k}')"));
                }
                conn.simple_query(&sql).expect("insert batch");
                id = end + 1;
            }
            conn.close();
        }
        println!(
            "{{\"workload\":\"setup\",\"rows\":{rows},\"elapsed_ms\":{:.2}}}",
            t0.elapsed().as_secs_f64() * 1000.0
        );
        return;
    }

    let stop = Arc::new(AtomicBool::new(false));
    let total_ops = Arc::new(AtomicU64::new(0));
    let total_errs = Arc::new(AtomicU64::new(0));
    let ktls_conns = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::with_capacity(conns);

    let start = Instant::now();
    for tid in 0..conns {
        let addr = addr.clone();
        let user = user.clone();
        let database = database.clone();
        let namespace = namespace.clone();
        let password = password.clone();
        let workload = workload.clone();
        let znw1_tls_engine = znw1_tls_engine.clone();
        let tls_sni = tls_sni.clone();
        let stop = Arc::clone(&stop);
        let total_ops = Arc::clone(&total_ops);
        let total_errs = Arc::clone(&total_errs);
        let ktls_conns = Arc::clone(&ktls_conns);

        handles.push(thread::spawn(move || {
            let mut lats = Vec::with_capacity(65_536);
            let mut oltp_lats = Vec::with_capacity(65_536);
            let mut scan_lats = Vec::with_capacity(4_096);

            if use_znw1 {
                let mut conn = match Znw1Conn::connect(
                    &addr,
                    &user,
                    &namespace,
                    password.as_deref(),
                    znw1_tls_engine.as_deref(),
                    &tls_sni,
                ) {
                    Ok(c) => {
                        if c.ktls_active {
                            ktls_conns.fetch_add(1, Ordering::Relaxed);
                        }
                        c
                    }
                    Err(_) => {
                        total_errs.fetch_add(1, Ordering::Relaxed);
                        return (lats, oltp_lats, scan_lats);
                    }
                };

                let stmt_pt = if workload == "point_select" || workload == "mixed" {
                    conn.prepare("SELECT id, val, note FROM bench_oltp WHERE id = $1")
                        .ok()
                } else {
                    None
                };
                let stmt_upd = if workload == "oltp_update" || workload == "mixed" {
                    conn.prepare("UPDATE bench_oltp SET val = val + 1 WHERE id = $1")
                        .ok()
                } else {
                    None
                };

                let mut rng = (tid as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                while !stop.load(Ordering::Relaxed) {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    let id = ((rng % (rows as u64)) + 1) as i64;
                    let t0 = Instant::now();
                    let res = match workload.as_str() {
                        "point_select" => match stmt_pt {
                            Some(sid) => conn.exec_prepared_i64(sid, id),
                            None => conn.query(&format!(
                                "SELECT id, val, note FROM bench_oltp WHERE id = {id}"
                            )),
                        },
                        "oltp_update" => match stmt_upd {
                            Some(sid) => conn.exec_prepared_i64(sid, id),
                            None => conn.query(&format!(
                                "UPDATE bench_oltp SET val = val + 1 WHERE id = {id}"
                            )),
                        },
                        "agg_full" => conn.query(
                            "SELECT COUNT(*), SUM(val), MIN(val), MAX(val) FROM bench_oltp",
                        ),
                        "agg_filtered" => conn.query(
                            "SELECT bucket, COUNT(*), SUM(val) FROM bench_oltp WHERE val > 500 GROUP BY bucket",
                        ),
                        "mixed" => {
                            let pick = rng % 20;
                            if pick < 15 {
                                let r = match stmt_pt {
                                    Some(sid) => conn.exec_prepared_i64(sid, id),
                                    None => conn.query(&format!(
                                        "SELECT id, val, note FROM bench_oltp WHERE id = {id}"
                                    )),
                                };
                                oltp_lats.push(t0.elapsed().as_micros() as u64);
                                r
                            } else if pick < 18 {
                                let r = match stmt_upd {
                                    Some(sid) => conn.exec_prepared_i64(sid, id),
                                    None => conn.query(&format!(
                                        "UPDATE bench_oltp SET val = val + 1 WHERE id = {id}"
                                    )),
                                };
                                oltp_lats.push(t0.elapsed().as_micros() as u64);
                                r
                            } else {
                                let r = conn.query(
                                    "SELECT bucket, COUNT(*), SUM(val) FROM bench_oltp WHERE val > 500 GROUP BY bucket",
                                );
                                scan_lats.push(t0.elapsed().as_micros() as u64);
                                r
                            }
                        }
                        _ => conn.ping(),
                    };
                    let us = t0.elapsed().as_micros() as u64;
                    match res {
                        Ok(_) => {
                            total_ops.fetch_add(1, Ordering::Relaxed);
                            if lats.len() < 250_000 {
                                lats.push(us);
                            }
                        }
                        Err(_) => {
                            total_errs.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                conn.close();
                return (lats, oltp_lats, scan_lats);
            }

            let mut conn = match PgConn::connect(&addr, &user, &database, password.as_deref()) {
                Ok(c) => c,
                Err(_) => {
                    total_errs.fetch_add(1, Ordering::Relaxed);
                    return (lats, oltp_lats, scan_lats);
                }
            };

            if workload == "point_select" || workload == "mixed" {
                let _ = conn.prepare(
                    "s_pt",
                    "SELECT id, val, note FROM bench_oltp WHERE id = $1",
                    &[20],
                );
            }
            if workload == "oltp_update" || workload == "mixed" {
                let _ = conn.prepare(
                    "s_upd",
                    "UPDATE bench_oltp SET val = val + 1 WHERE id = $1",
                    &[20],
                );
            }

            let mut rng = (tid as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            while !stop.load(Ordering::Relaxed) {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let id = ((rng % (rows as u64)) + 1) as i64;
                let t0 = Instant::now();
                let res = match workload.as_str() {
                    "point_select" => conn.exec_prepared_i64("s_pt", id),
                    "oltp_update" => conn.exec_prepared_i64("s_upd", id),
                    "agg_full" => conn.simple_query(
                        "SELECT COUNT(*), SUM(val), MIN(val), MAX(val) FROM bench_oltp",
                    ),
                    "agg_filtered" => conn.simple_query(
                        "SELECT bucket, COUNT(*), SUM(val) FROM bench_oltp WHERE val > 500 GROUP BY bucket",
                    ),
                    "mixed" => {
                        let pick = rng % 20;
                        if pick < 15 {
                            let r = conn.exec_prepared_i64("s_pt", id);
                            oltp_lats.push(t0.elapsed().as_micros() as u64);
                            r
                        } else if pick < 18 {
                            let r = conn.exec_prepared_i64("s_upd", id);
                            oltp_lats.push(t0.elapsed().as_micros() as u64);
                            r
                        } else {
                            let r = conn.simple_query(
                                "SELECT bucket, COUNT(*), SUM(val) FROM bench_oltp WHERE val > 500 GROUP BY bucket",
                            );
                            scan_lats.push(t0.elapsed().as_micros() as u64);
                            r
                        }
                    }
                    _ => conn.simple_query("SELECT 1"),
                };
                let us = t0.elapsed().as_micros() as u64;
                match res {
                    Ok(_) => {
                        total_ops.fetch_add(1, Ordering::Relaxed);
                        if lats.len() < 250_000 {
                            lats.push(us);
                        }
                    }
                    Err(_) => {
                        total_errs.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            conn.close();
            (lats, oltp_lats, scan_lats)
        }));
    }

    thread::sleep(Duration::from_secs(duration_s));
    stop.store(true, Ordering::Relaxed);

    let mut all_lats = Vec::new();
    let mut all_oltp = Vec::new();
    let mut all_scan = Vec::new();
    for h in handles {
        let (l, o, s) = h.join().unwrap_or_default();
        all_lats.extend(l);
        all_oltp.extend(o);
        all_scan.extend(s);
    }
    let elapsed = start.elapsed().as_secs_f64();
    let ops = total_ops.load(Ordering::Relaxed);
    let errs = total_errs.load(Ordering::Relaxed);
    let ktls = ktls_conns.load(Ordering::Relaxed);
    all_lats.sort_unstable();
    all_oltp.sort_unstable();
    all_scan.sort_unstable();

    println!(
        "{{\"workload\":\"{workload}\",\"proto\":\"{proto}\",\"conns\":{conns},\"rows\":{rows},\"ktls_conns\":{ktls},\"elapsed_s\":{elapsed:.3},\"ops\":{ops},\"errors\":{errs},\"qps\":{:.1},\"p50_us\":{},\"p95_us\":{},\"p99_us\":{},\"p999_us\":{},\"oltp_p99_us\":{},\"scan_p99_us\":{}}}",
        (ops as f64) / elapsed,
        percentile_us(&all_lats, 0.50),
        percentile_us(&all_lats, 0.95),
        percentile_us(&all_lats, 0.99),
        percentile_us(&all_lats, 0.999),
        percentile_us(&all_oltp, 0.99),
        percentile_us(&all_scan, 0.99),
    );
}
