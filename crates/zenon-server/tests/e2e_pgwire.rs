use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ring::digest::{SHA256, digest};
use ring::{hmac, pbkdf2};
use zenon_core::SECTOR_SIZE;
use zenon_server::{AdminStats, AuthMode, ServerConfig, ZenonServer};
use zenon_wal::WalConfig;
use zenon_wire::{
    DEFAULT_SCRAM_ITERATIONS, FormatCode, PROTOCOL_V3_0, SSL_REQUEST_CODE, ScramCredentials,
    TenantLimits,
};

struct PgReply {
    row_desc_formats: Vec<i16>,
    rows: Vec<Vec<Option<Vec<u8>>>>,
    tags: Vec<String>,
    error_sqlstate: Option<String>,
    error_msg: Option<String>,
    ready_status: u8,
    param_oids: Vec<u32>,
    got_parse_complete: bool,
    got_bind_complete: bool,
    got_no_data: bool,
}

impl PgReply {
    fn text_rows(&self) -> Vec<Vec<Option<String>>> {
        self.rows
            .iter()
            .map(|r| {
                r.iter()
                    .map(|c| c.as_ref().map(|b| String::from_utf8_lossy(b).into_owned()))
                    .collect()
            })
            .collect()
    }
}

struct PgTestClient {
    stream: TcpStream,
}

impl PgTestClient {
    fn connect_trust(addr: SocketAddr, user: &str) -> Result<Self, String> {
        let mut client = Self::open(addr);
        client.send_ssl_probe();
        client.send_startup(user, "zenon");
        let (tag, body) = client.read_msg();
        if tag == b'E' {
            return Err(extract_error_code(&body));
        }
        assert_eq!(tag, b'R');
        assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 0);
        client.drain_until_ready();
        Ok(client)
    }

    fn connect_scram(addr: SocketAddr, user: &str, password: &str) -> Result<Self, String> {
        let mut client = Self::open(addr);
        client.send_ssl_probe();
        client.send_startup(user, "zenon");

        let (tag, body) = client.read_msg();
        if tag == b'E' {
            return Err(extract_error_code(&body));
        }
        assert_eq!(tag, b'R');
        assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 10);
        assert!(body[4..].starts_with(b"SCRAM-SHA-256\0"));

        let client_nonce = "zenonClientNonce123456";
        let client_first_bare = format!("n=,r={client_nonce}");
        let client_first = format!("n,,{client_first_bare}");
        let mut init_payload = Vec::new();
        init_payload.extend_from_slice(b"SCRAM-SHA-256\0");
        init_payload.extend_from_slice(&(client_first.len() as i32).to_be_bytes());
        init_payload.extend_from_slice(client_first.as_bytes());
        client.send_frame(b'p', &init_payload);

        let (tag, body) = client.read_msg();
        if tag == b'E' {
            return Err(extract_error_code(&body));
        }
        assert_eq!(tag, b'R');
        assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 11);
        let server_first = std::str::from_utf8(&body[4..]).unwrap().to_owned();

        let mut full_nonce = "";
        let mut salt_b64 = "";
        let mut iterations = 0u32;
        for part in server_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                full_nonce = v;
            } else if let Some(v) = part.strip_prefix("s=") {
                salt_b64 = v;
            } else if let Some(v) = part.strip_prefix("i=") {
                iterations = v.parse().unwrap();
            }
        }
        assert!(full_nonce.starts_with(client_nonce));
        let salt = B64.decode(salt_b64).unwrap();

        let mut salted_password = [0u8; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(iterations).unwrap(),
            &salt,
            password.as_bytes(),
            &mut salted_password,
        );
        let sp_key = hmac::Key::new(hmac::HMAC_SHA256, &salted_password);
        let client_key = hmac::sign(&sp_key, b"Client Key");
        let server_key = hmac::sign(&sp_key, b"Server Key");
        let stored_key = digest(&SHA256, client_key.as_ref());

        let without_proof = format!("c=biws,r={full_nonce}");
        let auth_message = format!("{client_first_bare},{server_first},{without_proof}");
        let sk_hmac = hmac::Key::new(hmac::HMAC_SHA256, stored_key.as_ref());
        let client_sig = hmac::sign(&sk_hmac, auth_message.as_bytes());
        let mut proof = [0u8; 32];
        for (dst, (&ck, &cs)) in proof
            .iter_mut()
            .zip(client_key.as_ref().iter().zip(client_sig.as_ref().iter()))
        {
            *dst = ck ^ cs;
        }
        let srv_hmac = hmac::Key::new(hmac::HMAC_SHA256, server_key.as_ref());
        let expected_srv = hmac::sign(&srv_hmac, auth_message.as_bytes());

        let final_msg = format!("{without_proof},p={}", B64.encode(proof));
        client.send_frame(b'p', final_msg.as_bytes());

        let (tag, body) = client.read_msg();
        if tag == b'E' {
            return Err(extract_error_code(&body));
        }
        assert_eq!(tag, b'R');
        assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 12);
        let srv_final = std::str::from_utf8(&body[4..]).unwrap();
        let sig_b64 = srv_final.strip_prefix("v=").unwrap();
        assert_eq!(B64.decode(sig_b64).unwrap(), expected_srv.as_ref());

        let (tag, body) = client.read_msg();
        assert_eq!(tag, b'R');
        assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 0);
        client.drain_until_ready();
        Ok(client)
    }

    fn open(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        Self { stream }
    }

    fn send_ssl_probe(&mut self) {
        let mut pkt = Vec::with_capacity(8);
        pkt.extend_from_slice(&8i32.to_be_bytes());
        pkt.extend_from_slice(&SSL_REQUEST_CODE.to_be_bytes());
        self.stream.write_all(&pkt).unwrap();
        let mut byte = [0u8; 1];
        self.stream.read_exact(&mut byte).unwrap();
        assert_eq!(byte[0], b'N');
    }

    fn send_startup(&mut self, user: &str, db: &str) {
        let mut body = Vec::new();
        body.extend_from_slice(&PROTOCOL_V3_0.to_be_bytes());
        body.extend_from_slice(b"user\0");
        body.extend_from_slice(user.as_bytes());
        body.push(0);
        body.extend_from_slice(b"database\0");
        body.extend_from_slice(db.as_bytes());
        body.push(0);
        body.push(0);
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&((4 + body.len()) as i32).to_be_bytes());
        frame.extend_from_slice(&body);
        self.stream.write_all(&frame).unwrap();
    }

    fn send_frame(&mut self, tag: u8, payload: &[u8]) {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(tag);
        out.extend_from_slice(&((4 + payload.len()) as i32).to_be_bytes());
        out.extend_from_slice(payload);
        self.stream.write_all(&out).unwrap();
    }

    fn read_msg(&mut self) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 5];
        self.stream.read_exact(&mut hdr).unwrap();
        let tag = hdr[0];
        let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len - 4];
        if !body.is_empty() {
            self.stream.read_exact(&mut body).unwrap();
        }
        (tag, body)
    }

    fn drain_until_ready(&mut self) -> u8 {
        loop {
            let (tag, body) = self.read_msg();
            if tag == b'Z' {
                return body[0];
            }
        }
    }

    fn query(&mut self, sql: &str) -> PgReply {
        let mut payload = Vec::with_capacity(sql.len() + 1);
        payload.extend_from_slice(sql.as_bytes());
        payload.push(0);
        self.send_frame(b'Q', &payload);
        self.read_until_ready()
    }

    #[allow(clippy::too_many_arguments)]
    fn extended_query(
        &mut self,
        stmt_name: &str,
        sql: &str,
        param_oids: &[u32],
        param_formats: &[FormatCode],
        params: &[Option<&[u8]>],
        result_formats: &[FormatCode],
    ) -> PgReply {
        let mut buf = Vec::new();

        let mut parse = Vec::new();
        parse.extend_from_slice(stmt_name.as_bytes());
        parse.push(0);
        parse.extend_from_slice(sql.as_bytes());
        parse.push(0);
        parse.extend_from_slice(&(param_oids.len() as u16).to_be_bytes());
        for &oid in param_oids {
            parse.extend_from_slice(&oid.to_be_bytes());
        }
        push_frame(&mut buf, b'P', &parse);

        let mut desc_s = Vec::new();
        desc_s.push(b'S');
        desc_s.extend_from_slice(stmt_name.as_bytes());
        desc_s.push(0);
        push_frame(&mut buf, b'D', &desc_s);

        let mut bind = Vec::new();
        bind.push(0);
        bind.extend_from_slice(stmt_name.as_bytes());
        bind.push(0);
        bind.extend_from_slice(&(param_formats.len() as u16).to_be_bytes());
        for &f in param_formats {
            bind.extend_from_slice(&(f as i16).to_be_bytes());
        }
        bind.extend_from_slice(&(params.len() as u16).to_be_bytes());
        for p in params {
            match p {
                None => bind.extend_from_slice(&(-1i32).to_be_bytes()),
                Some(b) => {
                    bind.extend_from_slice(&(b.len() as i32).to_be_bytes());
                    bind.extend_from_slice(b);
                }
            }
        }
        bind.extend_from_slice(&(result_formats.len() as u16).to_be_bytes());
        for &f in result_formats {
            bind.extend_from_slice(&(f as i16).to_be_bytes());
        }
        push_frame(&mut buf, b'B', &bind);

        let desc_p = vec![b'P', 0];
        push_frame(&mut buf, b'D', &desc_p);

        let mut exec = Vec::new();
        exec.push(0);
        exec.extend_from_slice(&0i32.to_be_bytes());
        push_frame(&mut buf, b'E', &exec);

        push_frame(&mut buf, b'S', &[]);

        self.stream.write_all(&buf).unwrap();
        self.read_until_ready()
    }

    fn terminate(mut self) {
        self.send_frame(b'X', &[]);
    }

    fn read_until_ready(&mut self) -> PgReply {
        let mut reply = PgReply {
            row_desc_formats: Vec::new(),
            rows: Vec::new(),
            tags: Vec::new(),
            error_sqlstate: None,
            error_msg: None,
            ready_status: 0,
            param_oids: Vec::new(),
            got_parse_complete: false,
            got_bind_complete: false,
            got_no_data: false,
        };
        loop {
            let (tag, body) = self.read_msg();
            match tag {
                b'1' => reply.got_parse_complete = true,
                b'2' => reply.got_bind_complete = true,
                b'n' => reply.got_no_data = true,
                b't' => {
                    let count = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut pos = 2;
                    for _ in 0..count {
                        reply
                            .param_oids
                            .push(u32::from_be_bytes(body[pos..pos + 4].try_into().unwrap()));
                        pos += 4;
                    }
                }
                b'T' => {
                    reply.row_desc_formats.clear();
                    let count = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut pos = 2;
                    for _ in 0..count {
                        while body[pos] != 0 {
                            pos += 1;
                        }
                        pos += 1;
                        pos += 4 + 2 + 4 + 2 + 4;
                        let fmt = i16::from_be_bytes([body[pos], body[pos + 1]]);
                        pos += 2;
                        reply.row_desc_formats.push(fmt);
                    }
                }
                b'D' => {
                    let count = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut pos = 2;
                    let mut cols = Vec::with_capacity(count);
                    for _ in 0..count {
                        let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                        pos += 4;
                        if len < 0 {
                            cols.push(None);
                        } else {
                            let end = pos + len as usize;
                            cols.push(Some(body[pos..end].to_vec()));
                            pos = end;
                        }
                    }
                    reply.rows.push(cols);
                }
                b'C' => {
                    let s = std::str::from_utf8(body.strip_suffix(&[0]).unwrap_or(&body))
                        .unwrap()
                        .to_owned();
                    reply.tags.push(s);
                }
                b'E' => {
                    reply.error_sqlstate = Some(extract_error_code(&body));
                    reply.error_msg = Some(extract_error_field(&body, b'M'));
                }
                b'Z' => {
                    reply.ready_status = body[0];
                    return reply;
                }
                _ => {}
            }
        }
    }
}

fn push_frame(out: &mut Vec<u8>, tag: u8, payload: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&((4 + payload.len()) as i32).to_be_bytes());
    out.extend_from_slice(payload);
}

fn extract_error_code(body: &[u8]) -> String {
    extract_error_field(body, b'C')
}

fn extract_error_field(body: &[u8], code: u8) -> String {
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

fn http_request(addr: SocketAddr, method: &str, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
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

fn test_wal_config() -> WalConfig {
    WalConfig {
        segment_size: (SECTOR_SIZE as u64) * 32,
        batch_buf_size: SECTOR_SIZE * 4,
        gc_live_ratio_threshold: 0.5,
    }
}

#[test]
fn e2e_simple_and_extended_query_and_restart_durability() {
    let data_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test_zenond_e2e/durability");
    let _ = std::fs::remove_dir_all(&data_dir);

    let creds =
        ScramCredentials::from_password_random_salt("zenon-secret", DEFAULT_SCRAM_ITERATIONS)
            .unwrap();
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.clone(),
        cores: 1,
        auth: AuthMode::ScramSha256 {
            user: "zenon".into(),
            creds,
        },
        tls_config: None,
        admin_addr: Some("127.0.0.1:0".parse().unwrap()),
        wal_config: test_wal_config(),
        tenant_limits: TenantLimits::default(),
        max_slab_conns: 64,
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let addr = server.listen_addr();
    let admin_addr = server.admin_addr().unwrap();

    let (status, health) = http_request(admin_addr, "GET", "/health");
    assert_eq!(status, 200);
    assert!(health.contains("\"status\":\"ok\""));

    let (topo_status, topo_body) = http_request(admin_addr, "GET", "/topology");
    assert_eq!(topo_status, 200);
    assert!(topo_body.contains("\"mode\":\"Standalone\""));
    assert!(topo_body.contains("\"raft_role\":\"Leader\""));

    let bad = PgTestClient::connect_scram(addr, "zenon", "wrong-pass");
    assert_eq!(bad.err().as_deref(), Some("28P01"));

    let mut client = PgTestClient::connect_scram(addr, "zenon", "zenon-secret").unwrap();

    let r = client.query("SELECT version()");
    assert!(r.error_sqlstate.is_none());
    assert!(
        r.text_rows()[0][0]
            .as_deref()
            .unwrap()
            .contains("16.0 (Zenon 0.1.0)")
    );

    let r = client.query("SELECT 1");
    assert_eq!(r.text_rows(), vec![vec![Some("1".into())]]);

    assert!(
        client
            .query("SET client_encoding = 'UTF8'; SET extra_float_digits = '3'; SET application_name = 'e2e'")
            .error_sqlstate
            .is_none()
    );
    assert_eq!(
        client.query("SHOW server_version").text_rows(),
        vec![vec![Some("16.0 (Zenon 0.1.0)".into())]]
    );
    assert_eq!(
        client.query("SHOW transaction_isolation").text_rows(),
        vec![vec![Some("repeatable read".into())]]
    );
    assert_eq!(
        client.query("SHOW standard_conforming_strings").text_rows(),
        vec![vec![Some("on".into())]]
    );

    assert!(
        client
            .query(
                "CREATE TABLE accounts (\
                    id BIGINT PRIMARY KEY, \
                    tenant BIGINT NOT NULL, \
                    email TEXT, \
                    balance BIGINT NOT NULL\
                 ) PARTITION BY HASH (id) BUCKETS 4"
            )
            .error_sqlstate
            .is_none()
    );
    assert!(
        client
            .query("CREATE UNIQUE INDEX idx_email_uniq ON accounts (email)")
            .error_sqlstate
            .is_none()
    );
    assert!(
        client
            .query("CREATE LOCAL INDEX idx_tenant_local ON accounts (tenant)")
            .error_sqlstate
            .is_none()
    );
    assert!(
        client
            .query(
                "CREATE TABLE tx_log (\
                    log_id BIGINT PRIMARY KEY, \
                    account_id BIGINT NOT NULL, \
                    delta BIGINT NOT NULL\
                 ) PARTITION BY RANGE (log_id)"
            )
            .error_sqlstate
            .is_none()
    );
    assert!(
        client
            .query(
                "CREATE MATERIALIZED ROLLUP rollup_tenant ON accounts (tenant) AS (SUM(balance))"
            )
            .error_sqlstate
            .is_none()
    );

    let ins = client.query(
        "INSERT INTO accounts VALUES \
            (1, 10, 'alice@zenon.db', 100), \
            (2, 10, 'bob@zenon.db', 250), \
            (3, 20, 'carol@zenon.db', 500) \
         RETURNING id, email",
    );
    assert!(ins.error_sqlstate.is_none(), "{:?}", ins.error_msg);
    assert_eq!(ins.rows.len(), 3);
    assert_eq!(ins.tags, vec!["INSERT 0 3"]);

    let conflict_nothing = client.query(
        "INSERT INTO accounts VALUES (1, 10, 'alice@zenon.db', 999) ON CONFLICT (id) DO NOTHING",
    );
    assert_eq!(conflict_nothing.tags, vec!["INSERT 0 0"]);

    let conflict_upd = client.query(
        "INSERT INTO accounts VALUES (1, 10, 'alice@zenon.db', 150) \
         ON CONFLICT (id) DO UPDATE SET balance = excluded.balance RETURNING id, balance",
    );
    assert_eq!(
        conflict_upd.text_rows(),
        vec![vec![Some("1".into()), Some("150".into())]]
    );

    let dup_uniq = client.query("INSERT INTO accounts VALUES (99, 10, 'alice@zenon.db', 10)");
    assert_eq!(dup_uniq.error_sqlstate.as_deref(), Some("23505"));

    let ext_ins = client.extended_query(
        "s_ins",
        "INSERT INTO accounts VALUES ($1, $2, $3, $4)",
        &[],
        &[FormatCode::Text],
        &[
            Some(b"4"),
            Some(b"20"),
            Some(b"dave@zenon.db"),
            Some(b"300"),
        ],
        &[],
    );
    assert!(ext_ins.error_sqlstate.is_none(), "{:?}", ext_ins.error_msg);
    assert!(ext_ins.got_parse_complete && ext_ins.got_bind_complete && ext_ins.got_no_data);
    assert_eq!(ext_ins.tags, vec!["INSERT 0 1"]);

    let ext_txt = client.extended_query(
        "s_get_txt",
        "SELECT id, email, balance FROM accounts WHERE id = $1 AND tenant = $2",
        &[],
        &[FormatCode::Text],
        &[Some(b"4"), Some(b"20")],
        &[FormatCode::Text],
    );
    assert!(ext_txt.error_sqlstate.is_none(), "{:?}", ext_txt.error_msg);
    assert_eq!(ext_txt.param_oids, vec![20, 20]);
    assert_eq!(
        ext_txt.text_rows(),
        vec![vec![
            Some("4".into()),
            Some("dave@zenon.db".into()),
            Some("300".into()),
        ]]
    );

    let id2_be = 2i64.to_be_bytes();
    let ext_bin = client.extended_query(
        "s_get_bin",
        "SELECT id, balance, email FROM accounts WHERE id = $1",
        &[20],
        &[FormatCode::Binary],
        &[Some(&id2_be)],
        &[FormatCode::Binary],
    );
    assert!(ext_bin.error_sqlstate.is_none(), "{:?}", ext_bin.error_msg);
    assert_eq!(ext_bin.row_desc_formats, vec![1, 1, 1]);
    assert_eq!(ext_bin.rows.len(), 1);
    assert_eq!(
        i64::from_be_bytes(
            ext_bin.rows[0][0]
                .as_ref()
                .unwrap()
                .as_slice()
                .try_into()
                .unwrap()
        ),
        2
    );
    assert_eq!(
        i64::from_be_bytes(
            ext_bin.rows[0][1]
                .as_ref()
                .unwrap()
                .as_slice()
                .try_into()
                .unwrap()
        ),
        250
    );
    assert_eq!(
        ext_bin.rows[0][2].as_ref().unwrap().as_slice(),
        b"bob@zenon.db"
    );

    let upd = client
        .query("UPDATE accounts SET balance = balance + 50 WHERE id = 2 RETURNING id, balance");
    assert_eq!(
        upd.text_rows(),
        vec![vec![Some("2".into()), Some("300".into())]]
    );

    let del = client.query("DELETE FROM accounts WHERE id = 4 RETURNING id");
    assert_eq!(del.text_rows(), vec![vec![Some("4".into())]]);

    assert!(
        client
            .query("INSERT INTO tx_log VALUES (1, 1, 50), (2, 2, 50), (3, 3, -100)")
            .error_sqlstate
            .is_none()
    );

    let joined = client.query(
        "SELECT a.email, l.delta FROM accounts a INNER JOIN tx_log l ON a.id = l.account_id ORDER BY a.id",
    );
    assert!(joined.error_sqlstate.is_none(), "{:?}", joined.error_msg);
    assert_eq!(
        joined.text_rows(),
        vec![
            vec![Some("alice@zenon.db".into()), Some("50".into())],
            vec![Some("bob@zenon.db".into()), Some("50".into())],
            vec![Some("carol@zenon.db".into()), Some("-100".into())],
        ]
    );

    let grouped = client.query(
        "SELECT tenant, COUNT(*), SUM(balance) FROM accounts GROUP BY tenant HAVING SUM(balance) >= 450 ORDER BY tenant",
    );
    assert_eq!(
        grouped.text_rows(),
        vec![
            vec![Some("10".into()), Some("2".into()), Some("450".into())],
            vec![Some("20".into()), Some("1".into()), Some("500".into())],
        ]
    );

    let cte = client.query(
        "WITH rich AS (SELECT id, balance FROM accounts WHERE balance >= 300) \
         SELECT COUNT(*), SUM(balance) FROM rich",
    );
    assert_eq!(
        cte.text_rows(),
        vec![vec![Some("2".into()), Some("800".into())]]
    );

    let explain = client
        .query("EXPLAIN SELECT COUNT(*), SUM(balance), MIN(balance), MAX(balance) FROM accounts");
    let explain_rows = explain.text_rows();
    let explain_text = explain_rows[0][0].as_deref().unwrap();
    assert!(
        explain_text.contains("PreAggregateShortcut"),
        "{explain_text}"
    );

    let (seal_status, seal_body) = http_request(admin_addr, "POST", "/seal");
    assert_eq!(seal_status, 200);
    assert!(seal_body.contains("sealed_tablets"));

    let preagg =
        client.query("SELECT COUNT(*), SUM(balance), MIN(balance), MAX(balance) FROM accounts");
    assert_eq!(
        preagg.text_rows(),
        vec![vec![
            Some("3".into()),
            Some("950".into()),
            Some("150".into()),
            Some("500".into()),
        ]]
    );

    let (m_status, m_body) = http_request(admin_addr, "GET", "/metrics");
    assert_eq!(m_status, 200);
    assert!(m_body.contains("\"worker_guard_pages\":true"), "{m_body}");
    assert!(m_body.contains("\"pool_stats\":"), "{m_body}");
    let stats: AdminStats = serde_json::from_str(&m_body).unwrap();
    assert!(stats.engine.pre_agg_hits >= 4);
    assert!(stats.worker_guard_pages);
    assert_eq!(stats.pool_stats.poisoned_drops, 0);

    assert!(
        client
            .query("CREATE SNAPSHOT snap_v1")
            .error_sqlstate
            .is_none()
    );
    let (snap_status, snap_body) = http_request(admin_addr, "POST", "/snapshot");
    assert_eq!(snap_status, 200);
    assert!(snap_body.contains("\"tables\":2"));

    client.terminate();
    server.shutdown();

    let cfg2 = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.clone(),
        cores: 1,
        auth: AuthMode::Trust,
        tls_config: None,
        admin_addr: None,
        wal_config: test_wal_config(),
        tenant_limits: TenantLimits::default(),
        max_slab_conns: 64,
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };
    let server2 = ZenonServer::start(cfg2).unwrap();
    let mut client2 = PgTestClient::connect_trust(server2.listen_addr(), "zenon").unwrap();

    let rec_accts = client2.query("SELECT id, tenant, email, balance FROM accounts ORDER BY id");
    assert_eq!(
        rec_accts.text_rows(),
        vec![
            vec![
                Some("1".into()),
                Some("10".into()),
                Some("alice@zenon.db".into()),
                Some("150".into()),
            ],
            vec![
                Some("2".into()),
                Some("10".into()),
                Some("bob@zenon.db".into()),
                Some("300".into()),
            ],
            vec![
                Some("3".into()),
                Some("20".into()),
                Some("carol@zenon.db".into()),
                Some("500".into()),
            ],
        ]
    );

    let by_global = client2.query("SELECT id, balance FROM accounts WHERE email = 'bob@zenon.db'");
    assert_eq!(
        by_global.text_rows(),
        vec![vec![Some("2".into()), Some("300".into())]]
    );

    let by_local = client2.query("SELECT id FROM accounts WHERE tenant = 10 ORDER BY id");
    assert_eq!(
        by_local.text_rows(),
        vec![vec![Some("1".into())], vec![Some("2".into())]]
    );

    let dup_after_restart =
        client2.query("INSERT INTO accounts VALUES (50, 10, 'alice@zenon.db', 10)");
    assert_eq!(dup_after_restart.error_sqlstate.as_deref(), Some("23505"));

    let rollup_rec = client2.query("SELECT * FROM rollup_tenant");
    assert_eq!(rollup_rec.rows.len(), 2);

    let logs = client2.query("SELECT log_id, delta FROM tx_log ORDER BY log_id");
    assert_eq!(logs.rows.len(), 3);

    client2.terminate();
    server2.shutdown();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn e2e_concurrent_tx_and_admission_control() {
    let data_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test_zenond_e2e/concurrent");
    let _ = std::fs::remove_dir_all(&data_dir);

    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.clone(),
        cores: 1,
        auth: AuthMode::Trust,
        tls_config: None,
        admin_addr: None,
        wal_config: test_wal_config(),
        tenant_limits: TenantLimits {
            max_connections: 2,
            max_inflight_queries: 16,
            max_memory_bytes: 64 * 1024 * 1024,
        },
        max_slab_conns: 16,
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };
    let server = ZenonServer::start(cfg).unwrap();
    let addr = server.listen_addr();

    let mut c1 = PgTestClient::connect_trust(addr, "zenon").unwrap();
    let mut c2 = PgTestClient::connect_trust(addr, "zenon").unwrap();

    let c3 = PgTestClient::connect_trust(addr, "zenon");
    assert_eq!(c3.err().as_deref(), Some("53300"));

    assert!(
        c1.query("CREATE TABLE kv (k BIGINT PRIMARY KEY, v BIGINT NOT NULL)")
            .error_sqlstate
            .is_none()
    );
    assert!(
        c1.query("INSERT INTO kv VALUES (1, 100)")
            .error_sqlstate
            .is_none()
    );

    assert_eq!(c1.query("BEGIN").ready_status, b'T');
    assert_eq!(c2.query("BEGIN").ready_status, b'T');

    assert_eq!(
        c1.query("SELECT v FROM kv WHERE k = 1").text_rows(),
        vec![vec![Some("100".into())]]
    );
    assert_eq!(
        c2.query("SELECT v FROM kv WHERE k = 1").text_rows(),
        vec![vec![Some("100".into())]]
    );

    assert!(
        c1.query("UPDATE kv SET v = 110 WHERE k = 1")
            .error_sqlstate
            .is_none()
    );
    assert_eq!(
        c2.query("SELECT v FROM kv WHERE k = 1").text_rows(),
        vec![vec![Some("100".into())]]
    );

    assert!(
        c2.query("UPDATE kv SET v = 120 WHERE k = 1")
            .error_sqlstate
            .is_none()
    );

    let commit1 = c1.query("COMMIT");
    assert!(commit1.error_sqlstate.is_none());
    assert_eq!(commit1.ready_status, b'I');

    let commit2 = c2.query("COMMIT");
    assert_eq!(commit2.error_sqlstate.as_deref(), Some("40001"));
    assert_eq!(commit2.ready_status, b'I');

    assert_eq!(
        c1.query("SELECT v FROM kv WHERE k = 1").text_rows(),
        vec![vec![Some("110".into())]]
    );

    c1.terminate();
    c2.terminate();
    std::thread::sleep(Duration::from_millis(50));

    let mut c3_retry = PgTestClient::connect_trust(addr, "zenon").unwrap();
    assert_eq!(
        c3_retry.query("SELECT v FROM kv WHERE k = 1").text_rows(),
        vec![vec![Some("110".into())]]
    );
    c3_retry.terminate();

    server.shutdown();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn e2e_multicore_group_commit_and_zero_copy_pax() {
    let data_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test_zenond_e2e/multicore");
    let _ = std::fs::remove_dir_all(&data_dir);

    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.clone(),
        cores: 4,
        auth: AuthMode::Trust,
        tls_config: None,
        admin_addr: Some("127.0.0.1:0".parse().unwrap()),
        wal_config: WalConfig {
            segment_size: (SECTOR_SIZE as u64) * 256,
            batch_buf_size: SECTOR_SIZE * 16,
            gc_live_ratio_threshold: 0.5,
        },
        tenant_limits: TenantLimits::default(),
        max_slab_conns: 128,
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg.clone()).unwrap();
    let addr = server.listen_addr();

    let total_rows: i64 = 2400;
    let mut setup = PgTestClient::connect_trust(addr, "zenon").unwrap();
    assert!(
        setup
            .query(
                "CREATE TABLE bench_oltp (\
                    id BIGINT PRIMARY KEY, \
                    bucket INT NOT NULL, \
                    val BIGINT NOT NULL, \
                    note TEXT NOT NULL\
                 ) PARTITION BY HASH (id) BUCKETS 4"
            )
            .error_sqlstate
            .is_none()
    );

    let mut id = 1i64;
    while id <= total_rows {
        let end = (id + 99).min(total_rows);
        let mut sql = String::with_capacity(4096);
        sql.push_str("INSERT INTO bench_oltp (id, bucket, val, note) VALUES ");
        for k in id..=end {
            if k > id {
                sql.push(',');
            }
            let bucket = (k % 16) as i32;
            let val = (k * 37) % 1000;
            sql.push_str(&format!("({k},{bucket},{val},'row_{k}')"));
        }
        let r = setup.query(&sql);
        assert!(r.error_sqlstate.is_none(), "{:?}", r.error_msg);
        id = end + 1;
    }

    assert!(server.seal_all().unwrap() >= 4);

    let mut expected_total_sum = 0i64;
    let mut expected_filtered_cnt = 0i64;
    let mut expected_filtered_sum = 0i64;
    for k in 1..=total_rows {
        let val = (k * 37) % 1000;
        expected_total_sum += val;
        if val > 500 {
            expected_filtered_cnt += 1;
            expected_filtered_sum += val;
        }
    }

    let preagg = setup.query("SELECT COUNT(*), SUM(val), MIN(val), MAX(val) FROM bench_oltp");
    assert!(preagg.error_sqlstate.is_none(), "{:?}", preagg.error_msg);
    assert_eq!(
        preagg.text_rows()[0][0].as_deref(),
        Some(total_rows.to_string().as_str())
    );
    assert_eq!(
        preagg.text_rows()[0][1].as_deref(),
        Some(expected_total_sum.to_string().as_str())
    );

    let mut reader_handles = Vec::new();
    for tid in 0..8usize {
        reader_handles.push(std::thread::spawn(move || {
            let mut c = PgTestClient::connect_trust(addr, "zenon").unwrap();
            for iter in 0..25i64 {
                let target_id = ((tid as i64 * 97 + iter * 13) % total_rows) + 1;
                let id_str = target_id.to_string();
                let pt = c.extended_query(
                    "s_pt",
                    "SELECT id, val, note FROM bench_oltp WHERE id = $1",
                    &[20],
                    &[FormatCode::Text],
                    &[Some(id_str.as_bytes())],
                    &[FormatCode::Text],
                );
                assert!(pt.error_sqlstate.is_none(), "{:?}", pt.error_msg);
                let expected_val = ((target_id * 37) % 1000).to_string();
                assert_eq!(
                    pt.text_rows(),
                    vec![vec![
                        Some(id_str),
                        Some(expected_val),
                        Some(format!("row_{target_id}")),
                    ]]
                );
            }
            let agg = c.query(
                "SELECT bucket, COUNT(*), SUM(val) FROM bench_oltp WHERE val > 500 GROUP BY bucket",
            );
            assert!(agg.error_sqlstate.is_none(), "{:?}", agg.error_msg);
            let mut cnt = 0i64;
            let mut sum = 0i64;
            for row in agg.text_rows() {
                cnt += row[1].as_deref().unwrap().parse::<i64>().unwrap();
                sum += row[2].as_deref().unwrap().parse::<i64>().unwrap();
            }
            assert_eq!(cnt, expected_filtered_cnt);
            assert_eq!(sum, expected_filtered_sum);

            let pruned = c.query("SELECT COUNT(*) FROM bench_oltp WHERE val > 100000");
            assert!(pruned.error_sqlstate.is_none(), "{:?}", pruned.error_msg);
            assert_eq!(pruned.text_rows(), vec![vec![Some("0".into())]]);
            c.terminate();
        }));
    }
    for h in reader_handles {
        h.join().unwrap();
    }

    let writer_count = 8usize;
    let updates_per_writer = 40i64;
    let mut mixed_handles = Vec::new();
    for wid in 0..writer_count {
        mixed_handles.push(std::thread::spawn(move || {
            let mut c = PgTestClient::connect_trust(addr, "zenon").unwrap();
            let base = (wid as i64) * updates_per_writer + 1;
            for off in 0..updates_per_writer {
                let target_id = base + off;
                let id_str = target_id.to_string();
                let upd = c.extended_query(
                    "s_upd",
                    "UPDATE bench_oltp SET val = val + 100 WHERE id = $1",
                    &[20],
                    &[FormatCode::Text],
                    &[Some(id_str.as_bytes())],
                    &[FormatCode::Text],
                );
                assert!(upd.error_sqlstate.is_none(), "{:?}", upd.error_msg);
                assert_eq!(upd.tags, vec!["UPDATE 1"]);

                let chk = c.query(&format!(
                    "SELECT val FROM bench_oltp WHERE id = {target_id}"
                ));
                assert!(chk.error_sqlstate.is_none(), "{:?}", chk.error_msg);
                let expected_val = ((target_id * 37) % 1000 + 100).to_string();
                assert_eq!(chk.text_rows(), vec![vec![Some(expected_val)]]);
            }
            c.terminate();
        }));
    }
    for _ in 0..4usize {
        mixed_handles.push(std::thread::spawn(move || {
            let mut c = PgTestClient::connect_trust(addr, "zenon").unwrap();
            for _ in 0..20 {
                let agg = c.query(
                    "SELECT bucket, COUNT(*), SUM(val) FROM bench_oltp WHERE val > 500 GROUP BY bucket",
                );
                assert!(agg.error_sqlstate.is_none(), "{:?}", agg.error_msg);
                assert!(!agg.rows.is_empty());
            }
            c.terminate();
        }));
    }
    for h in mixed_handles {
        h.join().unwrap();
    }

    let updated_max_id = (writer_count as i64) * updates_per_writer;
    let mut post_filtered_cnt = 0i64;
    let mut post_filtered_sum = 0i64;
    for k in 1..=total_rows {
        let mut val = (k * 37) % 1000;
        if k <= updated_max_id {
            val += 100;
        }
        if val > 500 {
            post_filtered_cnt += 1;
            post_filtered_sum += val;
        }
    }

    let agg_fast = setup
        .query("SELECT bucket, COUNT(*), SUM(val) FROM bench_oltp WHERE val > 500 GROUP BY bucket");
    assert!(
        agg_fast.error_sqlstate.is_none(),
        "{:?}",
        agg_fast.error_msg
    );
    let mut fast_cnt = 0i64;
    let mut fast_sum = 0i64;
    for row in agg_fast.text_rows() {
        fast_cnt += row[1].as_deref().unwrap().parse::<i64>().unwrap();
        fast_sum += row[2].as_deref().unwrap().parse::<i64>().unwrap();
    }
    assert_eq!(fast_cnt, post_filtered_cnt);
    assert_eq!(fast_sum, post_filtered_sum);

    let agg_ordered = setup.query(
        "SELECT bucket, COUNT(*), SUM(val) FROM bench_oltp WHERE val > 500 GROUP BY bucket ORDER BY bucket",
    );
    assert!(
        agg_ordered.error_sqlstate.is_none(),
        "{:?}",
        agg_ordered.error_msg
    );
    let mut ord_cnt = 0i64;
    let mut ord_sum = 0i64;
    for row in agg_ordered.text_rows() {
        ord_cnt += row[1].as_deref().unwrap().parse::<i64>().unwrap();
        ord_sum += row[2].as_deref().unwrap().parse::<i64>().unwrap();
    }
    assert_eq!(ord_cnt, post_filtered_cnt);
    assert_eq!(ord_sum, post_filtered_sum);

    let st = server.stats().unwrap();
    assert!(st.engine.pre_agg_hits >= 4);
    assert!(st.engine.pages_pruned > 0);
    assert!(st.engine.queries_executed > 0);
    assert!(st.worker_guard_pages);

    setup.terminate();
    server.shutdown();

    let cfg_restart = ServerConfig {
        admin_addr: None,
        ..cfg
    };
    let server2 = ZenonServer::start(cfg_restart).unwrap();
    let mut verify = PgTestClient::connect_trust(server2.listen_addr(), "zenon").unwrap();

    for check_id in [1i64, 41, 120, updated_max_id] {
        let r = verify.query(&format!("SELECT val FROM bench_oltp WHERE id = {check_id}"));
        assert!(r.error_sqlstate.is_none(), "{:?}", r.error_msg);
        let expected_val = ((check_id * 37) % 1000 + 100).to_string();
        assert_eq!(r.text_rows(), vec![vec![Some(expected_val)]]);
    }
    let agg_after = verify
        .query("SELECT bucket, COUNT(*), SUM(val) FROM bench_oltp WHERE val > 500 GROUP BY bucket");
    assert!(
        agg_after.error_sqlstate.is_none(),
        "{:?}",
        agg_after.error_msg
    );
    let mut rec_cnt = 0i64;
    let mut rec_sum = 0i64;
    for row in agg_after.text_rows() {
        rec_cnt += row[1].as_deref().unwrap().parse::<i64>().unwrap();
        rec_sum += row[2].as_deref().unwrap().parse::<i64>().unwrap();
    }
    assert_eq!(rec_cnt, post_filtered_cnt);
    assert_eq!(rec_sum, post_filtered_sum);

    verify.terminate();
    server2.shutdown();
    let _ = std::fs::remove_dir_all(&data_dir);
}
