use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use zenon_core::{crc32c, crc32c_append};
use zenon_tls::{ALPN_ZENON_L4, ClientAuthMode, TlsEngine, TlsPemBundle, TlsStream, pki_gen};

const L4_REQ_MAGIC: u32 = 0x5A4C_3452;
const L4_REQ_HEADER_SIZE: usize = 24;
const CHUNK_MAGIC: u32 = 0x5A43_484B;
const CHUNK_HEADER_SIZE: usize = 20;
const CHUNK_SLOT_BYTES: usize = 32 * 1024;
const CHUNK_MAX_PAYLOAD: usize = CHUNK_SLOT_BYTES - CHUNK_HEADER_SIZE;
const CHUNK_FLAG_EOS_OK: u16 = 0x02;
const CHUNK_FLAG_EOS_ABORT: u16 = 0x04;

const OP_SQL_QUERY: u8 = 1;
const OP_POINT_LOOKUP_I64: u8 = 2;
const OP_UPDATE_I64: u8 = 3;
const OP_AGG_FULL: u8 = 4;
const OP_AGG_FILTERED_GT_I64: u8 = 5;
const OP_PING: u8 = 7;
const OP_AUTH_PASSWORD: u8 = 8;

const BENCH_TABLE: &[u8] = b"bench_oltp";

enum L4Io {
    Plain(TcpStream),
    Tls(TlsStream),
}

impl Read for L4Io {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for L4Io {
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

struct L4Conn {
    stream: L4Io,
    ktls_active: bool,
    next_req_id: u32,
    req_buf: Vec<u8>,
    resp_buf: Vec<u8>,
}

impl L4Conn {
    fn connect(addr: &str, tls: Option<&TlsEngine>, sni: &str) -> std::io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        let (io, ktls_active) = if let Some(engine) = tls {
            let accepted = engine
                .connect_blocking(stream, sni)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            (L4Io::Tls(accepted.stream), accepted.ktls_active)
        } else {
            (L4Io::Plain(stream), false)
        };
        Ok(Self {
            stream: io,
            ktls_active,
            next_req_id: 1,
            req_buf: vec![0u8; CHUNK_SLOT_BYTES],
            resp_buf: vec![0u8; CHUNK_SLOT_BYTES],
        })
    }

    fn roundtrip(&mut self, op: u8, payload: &[u8]) -> std::io::Result<usize> {
        let frame_len = L4_REQ_HEADER_SIZE + payload.len();
        if frame_len > CHUNK_SLOT_BYTES {
            return Err(std::io::Error::other("l4 request exceeds 32 KiB slot"));
        }
        let req_id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1).max(1);

        let buf = &mut self.req_buf[..frame_len];
        buf[0..4].copy_from_slice(&L4_REQ_MAGIC.to_le_bytes());
        buf[4..8].copy_from_slice(&req_id.to_le_bytes());
        buf[8..10].copy_from_slice(&0u16.to_le_bytes());
        buf[10..12].copy_from_slice(&1u16.to_le_bytes());
        buf[12] = op;
        buf[13] = 0;
        buf[14..16].copy_from_slice(&0u16.to_le_bytes());
        buf[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        let csum = crc32c_append(crc32c(&buf[0..20]), payload);
        buf[20..24].copy_from_slice(&csum.to_le_bytes());
        buf[24..frame_len].copy_from_slice(payload);

        self.stream.write_all(buf)?;

        let mut total_bytes = 0usize;
        loop {
            self.stream
                .read_exact(&mut self.resp_buf[..CHUNK_HEADER_SIZE])?;
            let magic = u32::from_le_bytes(self.resp_buf[0..4].try_into().unwrap());
            if magic != CHUNK_MAGIC {
                return Err(std::io::Error::other(format!(
                    "invalid chunk magic 0x{magic:08X}"
                )));
            }
            let resp_req_id = u32::from_le_bytes(self.resp_buf[4..8].try_into().unwrap());
            if resp_req_id != req_id {
                return Err(std::io::Error::other(format!(
                    "chunk req_id mismatch: expected {req_id}, got {resp_req_id}"
                )));
            }
            let flags = u16::from_le_bytes(self.resp_buf[12..14].try_into().unwrap());
            let plen = u16::from_le_bytes(self.resp_buf[14..16].try_into().unwrap()) as usize;
            let expected_crc = u32::from_le_bytes(self.resp_buf[16..20].try_into().unwrap());
            if plen > CHUNK_MAX_PAYLOAD {
                return Err(std::io::Error::other("chunk payload exceeds max"));
            }
            if plen > 0 {
                self.stream
                    .read_exact(&mut self.resp_buf[CHUNK_HEADER_SIZE..CHUNK_HEADER_SIZE + plen])?;
            }
            let actual_crc = crc32c_append(
                crc32c(&self.resp_buf[0..16]),
                &self.resp_buf[CHUNK_HEADER_SIZE..CHUNK_HEADER_SIZE + plen],
            );
            if actual_crc != expected_crc {
                return Err(std::io::Error::other("chunk crc32c mismatch"));
            }
            total_bytes += plen;
            if (flags & CHUNK_FLAG_EOS_ABORT) != 0 {
                let msg = String::from_utf8_lossy(
                    &self.resp_buf[CHUNK_HEADER_SIZE..CHUNK_HEADER_SIZE + plen],
                );
                return Err(std::io::Error::other(msg.into_owned()));
            }
            if (flags & CHUNK_FLAG_EOS_OK) != 0 {
                return Ok(total_bytes);
            }
        }
    }

    fn point_lookup(&mut self, pk: i64) -> std::io::Result<usize> {
        let mut payload = [0u8; 2 + BENCH_TABLE.len() + 8];
        payload[0..2].copy_from_slice(&(BENCH_TABLE.len() as u16).to_le_bytes());
        payload[2..2 + BENCH_TABLE.len()].copy_from_slice(BENCH_TABLE);
        payload[2 + BENCH_TABLE.len()..].copy_from_slice(&pk.to_le_bytes());
        self.roundtrip(OP_POINT_LOOKUP_I64, &payload)
    }

    fn update_i64(&mut self, pk: i64, delta: i64) -> std::io::Result<usize> {
        let mut payload = [0u8; 2 + BENCH_TABLE.len() + 16];
        payload[0..2].copy_from_slice(&(BENCH_TABLE.len() as u16).to_le_bytes());
        payload[2..2 + BENCH_TABLE.len()].copy_from_slice(BENCH_TABLE);
        let off = 2 + BENCH_TABLE.len();
        payload[off..off + 8].copy_from_slice(&pk.to_le_bytes());
        payload[off + 8..off + 16].copy_from_slice(&delta.to_le_bytes());
        self.roundtrip(OP_UPDATE_I64, &payload)
    }

    fn agg_full(&mut self, col_idx: u16) -> std::io::Result<usize> {
        let mut payload = [0u8; 2 + BENCH_TABLE.len() + 2];
        payload[0..2].copy_from_slice(&(BENCH_TABLE.len() as u16).to_le_bytes());
        payload[2..2 + BENCH_TABLE.len()].copy_from_slice(BENCH_TABLE);
        payload[2 + BENCH_TABLE.len()..].copy_from_slice(&col_idx.to_le_bytes());
        self.roundtrip(OP_AGG_FULL, &payload)
    }

    fn agg_filtered_gt(
        &mut self,
        group_col: u16,
        filter_col: u16,
        threshold: i64,
    ) -> std::io::Result<usize> {
        let mut payload = [0u8; 2 + BENCH_TABLE.len() + 12];
        payload[0..2].copy_from_slice(&(BENCH_TABLE.len() as u16).to_le_bytes());
        payload[2..2 + BENCH_TABLE.len()].copy_from_slice(BENCH_TABLE);
        let off = 2 + BENCH_TABLE.len();
        payload[off..off + 2].copy_from_slice(&group_col.to_le_bytes());
        payload[off + 2..off + 4].copy_from_slice(&filter_col.to_le_bytes());
        payload[off + 4..off + 12].copy_from_slice(&threshold.to_le_bytes());
        self.roundtrip(OP_AGG_FILTERED_GT_I64, &payload)
    }

    fn sql_query(&mut self, sql: &str) -> std::io::Result<usize> {
        self.roundtrip(OP_SQL_QUERY, sql.as_bytes())
    }

    fn ping(&mut self) -> std::io::Result<usize> {
        self.roundtrip(OP_PING, &[])
    }

    fn auth_password(&mut self, user: &str, password: &str) -> std::io::Result<usize> {
        let mut payload = Vec::with_capacity(4 + user.len() + password.len());
        payload.extend_from_slice(&(user.len() as u16).to_le_bytes());
        payload.extend_from_slice(user.as_bytes());
        payload.extend_from_slice(&(password.len() as u16).to_le_bytes());
        payload.extend_from_slice(password.as_bytes());
        self.roundtrip(OP_AUTH_PASSWORD, &payload)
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
    let mut user = "postgres".to_string();
    let mut database = "postgres".to_string();
    let mut password: Option<String> = None;
    let mut rows = 10_000i64;
    let mut conns = 16usize;
    let mut duration_s = 10u64;
    let mut workload = "point_select".to_string();
    let mut proto = "pgv3".to_string();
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
            "--proto" => {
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

    let l4_tls_engine: Option<Arc<TlsEngine>> = if let Some(ref ca_path) = tls_ca {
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
                vec![ALPN_ZENON_L4.to_vec()],
                tls_ktls,
            )
            .expect("build l4 client tls engine"),
        ))
    } else {
        None
    };

    let use_l4 = match proto.as_str() {
        "pgv3" => false,
        "l4" => true,
        other => {
            eprintln!("unsupported --proto '{other}' (expected pgv3|l4)");
            std::process::exit(2);
        }
    };

    let addr = format!("{host}:{port}");
    if workload == "setup" {
        let t0 = Instant::now();
        if use_l4 {
            let mut conn =
                L4Conn::connect(&addr, l4_tls_engine.as_deref(), &tls_sni).expect("connect l4");
            if let Some(ref pw) = password {
                conn.auth_password(&user, pw).expect("l4 auth");
            }
            let _ = conn.sql_query("DROP TABLE IF EXISTS bench_oltp");
            conn.sql_query(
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
                conn.sql_query(&sql).expect("insert batch");
                id = end + 1;
            }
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
        let password = password.clone();
        let workload = workload.clone();
        let l4_tls_engine = l4_tls_engine.clone();
        let tls_sni = tls_sni.clone();
        let stop = Arc::clone(&stop);
        let total_ops = Arc::clone(&total_ops);
        let total_errs = Arc::clone(&total_errs);
        let ktls_conns = Arc::clone(&ktls_conns);

        handles.push(thread::spawn(move || {
            let mut lats = Vec::with_capacity(65_536);
            let mut oltp_lats = Vec::with_capacity(65_536);
            let mut scan_lats = Vec::with_capacity(4_096);

            if use_l4 {
                let mut conn = match L4Conn::connect(&addr, l4_tls_engine.as_deref(), &tls_sni) {
                    Ok(mut c) => {
                        if c.ktls_active {
                            ktls_conns.fetch_add(1, Ordering::Relaxed);
                        }
                        if let Some(ref pw) = password
                            && c.auth_password(&user, pw).is_err()
                        {
                            total_errs.fetch_add(1, Ordering::Relaxed);
                            return (lats, oltp_lats, scan_lats);
                        }
                        c
                    }
                    Err(_) => {
                        total_errs.fetch_add(1, Ordering::Relaxed);
                        return (lats, oltp_lats, scan_lats);
                    }
                };
                let mut rng = (tid as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                while !stop.load(Ordering::Relaxed) {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    let id = ((rng % (rows as u64)) + 1) as i64;
                    let t0 = Instant::now();
                    let res = match workload.as_str() {
                        "point_select" => conn.point_lookup(id),
                        "oltp_update" => conn.update_i64(id, 1),
                        "agg_full" => conn.agg_full(2),
                        "agg_filtered" => conn.agg_filtered_gt(1, 2, 500),
                        "mixed" => {
                            let pick = rng % 20;
                            if pick < 15 {
                                let r = conn.point_lookup(id);
                                oltp_lats.push(t0.elapsed().as_micros() as u64);
                                r
                            } else if pick < 18 {
                                let r = conn.update_i64(id, 1);
                                oltp_lats.push(t0.elapsed().as_micros() as u64);
                                r
                            } else {
                                let r = conn.agg_filtered_gt(1, 2, 500);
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
                    "agg_full" => {
                        conn.simple_query("SELECT COUNT(*), SUM(val), MIN(val), MAX(val) FROM bench_oltp")
                    }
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
        "{{\"workload\":\"{workload}\",\"conns\":{conns},\"rows\":{rows},\"ktls_conns\":{ktls},\"elapsed_s\":{elapsed:.3},\"ops\":{ops},\"errors\":{errs},\"qps\":{:.1},\"p50_us\":{},\"p95_us\":{},\"p99_us\":{},\"p999_us\":{},\"oltp_p99_us\":{},\"scan_p99_us\":{}}}",
        (ops as f64) / elapsed,
        percentile_us(&all_lats, 0.50),
        percentile_us(&all_lats, 0.95),
        percentile_us(&all_lats, 0.99),
        percentile_us(&all_lats, 0.999),
        percentile_us(&all_oltp, 0.99),
        percentile_us(&all_scan, 0.99),
    );
}
