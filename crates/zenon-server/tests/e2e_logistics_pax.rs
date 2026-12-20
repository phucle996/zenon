use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use zenon_core::{CoreClock, Lsn, SECTOR_SIZE, TableId, TabletId};
use zenon_server::{AdminStats, AuthMode, ServerConfig, ZenonServer};
use zenon_storage::{PaxManifest, PaxManifestEntry, encode_manifest};
use zenon_tls::{ALPN_POSTGRESQL, ClientAuthMode, TlsEngine, TlsFilePaths, pki_gen};
use zenon_wal::WalConfig;
use zenon_wire::{PROTOCOL_V3_0, SSL_REQUEST_CODE, TenantLimits};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "zenon_e2e_p8_{label}_{}_{}_{seq}",
            std::process::id(),
            CoreClock::wall_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct PgClient {
    stream: TcpStream,
}

impl PgClient {
    fn connect_trust(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let _ = stream.set_nodelay(true);
        let mut cli = Self { stream };

        let mut probe = Vec::with_capacity(8);
        probe.extend_from_slice(&8i32.to_be_bytes());
        probe.extend_from_slice(&SSL_REQUEST_CODE.to_be_bytes());
        cli.stream.write_all(&probe).unwrap();
        let mut resp = [0u8; 1];
        cli.stream.read_exact(&mut resp).unwrap();
        assert_eq!(resp[0], b'N');

        let mut body = Vec::new();
        body.extend_from_slice(&PROTOCOL_V3_0.to_be_bytes());
        body.extend_from_slice(b"user\0zenon\0database\0zenon\0\0");
        let mut pkt = Vec::with_capacity(4 + body.len());
        pkt.extend_from_slice(&((4 + body.len()) as i32).to_be_bytes());
        pkt.extend_from_slice(&body);
        cli.stream.write_all(&pkt).unwrap();

        loop {
            let (tag, msg) = cli.read_msg();
            match tag {
                b'R' => assert_eq!(u32::from_be_bytes(msg[0..4].try_into().unwrap()), 0),
                b'E' => panic!("startup error: {}", String::from_utf8_lossy(&msg)),
                b'Z' => break,
                _ => {}
            }
        }
        cli
    }

    fn query(&mut self, sql: &str) -> Vec<Vec<Option<String>>> {
        let mut payload = Vec::with_capacity(sql.len() + 1);
        payload.extend_from_slice(sql.as_bytes());
        payload.push(0);
        let mut frame = Vec::with_capacity(5 + payload.len());
        frame.push(b'Q');
        frame.extend_from_slice(&((4 + payload.len()) as i32).to_be_bytes());
        frame.extend_from_slice(&payload);
        self.stream.write_all(&frame).unwrap();

        let mut rows = Vec::new();
        let mut err: Option<String> = None;
        loop {
            let (tag, body) = self.read_msg();
            match tag {
                b'D' => {
                    let count = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut pos = 2usize;
                    let mut row = Vec::with_capacity(count);
                    for _ in 0..count {
                        let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                        pos += 4;
                        if len < 0 {
                            row.push(None);
                        } else {
                            let end = pos + len as usize;
                            row.push(Some(String::from_utf8_lossy(&body[pos..end]).into_owned()));
                            pos = end;
                        }
                    }
                    rows.push(row);
                }
                b'E' => err = Some(String::from_utf8_lossy(&body).into_owned()),
                b'Z' => break,
                _ => {}
            }
        }
        if let Some(msg) = err {
            panic!("query failed `{sql}`: {msg}");
        }
        rows
    }

    fn read_msg(&mut self) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 5];
        self.stream.read_exact(&mut hdr).unwrap();
        let len = i32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
        let mut body = vec![0u8; len - 4];
        if !body.is_empty() {
            self.stream.read_exact(&mut body).unwrap();
        }
        (hdr[0], body)
    }
}

fn http_request(addr: SocketAddr, method: &str, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body.to_owned())
}

fn fetch_metrics(admin_addr: SocketAddr) -> AdminStats {
    let (status, body) = http_request(admin_addr, "GET", "/metrics");
    assert_eq!(status, 200, "GET /metrics failed: {body}");
    serde_json::from_str(&body).unwrap()
}

fn server_cfg(data_dir: PathBuf, cores: usize, wal_segment_size: u64) -> ServerConfig {
    ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir,
        cores,
        auth: AuthMode::Trust,
        admin_addr: Some("127.0.0.1:0".parse().unwrap()),
        wal_config: WalConfig {
            segment_size: wal_segment_size,
            batch_buf_size: SECTOR_SIZE * 16,
            gc_live_ratio_threshold: 0.5,
        },
        tenant_limits: TenantLimits::default(),
        max_slab_conns: 64,
        seal_threshold: 1_000_000,
        shadow_interval: Duration::from_secs(60),
        ..ServerConfig::default()
    }
}

fn count_pax_files(pax_dir: &std::path::Path) -> usize {
    std::fs::read_dir(pax_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("pax_") && n.ends_with(".pax"))
        })
        .count()
}

#[test]
fn e2e_pax_on_disk_checkpoint_and_instant_boot_20k() {
    let dir = TempDirGuard::new("instant_boot_20k");
    let wal_seg = (SECTOR_SIZE as u64) * 512;

    let server = ZenonServer::start(server_cfg(dir.0.clone(), 1, wal_seg)).unwrap();
    let admin = server.admin_addr().unwrap();
    let mut cli = PgClient::connect_trust(server.listen_addr());

    cli.query("CREATE TABLE metrics_20k (id BIGINT PRIMARY KEY, val BIGINT NOT NULL)");

    const TOTAL_ROWS: i64 = 20_000;
    const BATCH: i64 = 500;
    let mut expected_sum: i64 = 0;
    let mut sql = String::with_capacity(16 * 1024);
    for start in (1..=TOTAL_ROWS).step_by(BATCH as usize) {
        sql.clear();
        sql.push_str("INSERT INTO metrics_20k (id, val) VALUES ");
        let end = (start + BATCH - 1).min(TOTAL_ROWS);
        for id in start..=end {
            let v = id * 3;
            expected_sum += v;
            if id > start {
                sql.push(',');
            }
            use std::fmt::Write as _;
            write!(&mut sql, "({id},{v})").unwrap();
        }
        cli.query(&sql);
    }

    let (seal_status, seal_body) = http_request(admin, "POST", "/seal");
    assert_eq!(seal_status, 200, "POST /seal failed: {seal_body}");

    let pax_dir = dir.0.join("pax");
    assert!(pax_dir.join("manifest_b.bin").exists());
    assert!(count_pax_files(&pax_dir) >= 1);

    let m1 = fetch_metrics(admin);
    assert_eq!(m1.pax_manifest_gen, 1);
    assert!(m1.pax_checkpoint_lsn > 0);
    let ckpt_lsn = m1.pax_checkpoint_lsn;

    drop(cli);
    server.shutdown();

    let server2 = ZenonServer::start(server_cfg(dir.0.clone(), 1, wal_seg)).unwrap();
    let admin2 = server2.admin_addr().unwrap();
    let m2_boot = fetch_metrics(admin2);
    assert_eq!(m2_boot.pax_manifest_gen, 1);
    assert_eq!(m2_boot.pax_checkpoint_lsn, ckpt_lsn);
    assert!(
        m2_boot.boot_recovery_ms < 500,
        "expected instant boot < 500 ms, got {} ms",
        m2_boot.boot_recovery_ms
    );

    let mut cli2 = PgClient::connect_trust(server2.listen_addr());
    let agg_clean = cli2.query("SELECT COUNT(*), SUM(val) FROM metrics_20k");
    assert_eq!(agg_clean[0][0].as_deref(), Some("20000"));
    assert_eq!(
        agg_clean[0][1].as_deref(),
        Some(expected_sum.to_string().as_str())
    );
    let m2_after_agg = fetch_metrics(admin2);
    assert!(
        m2_after_agg.engine.pre_agg_hits >= 1,
        "expected Cold-PAX pre_agg_hits >= 1 immediately after boot without re-seal, got {:?}",
        m2_after_agg.engine
    );

    for id in 1..=25i64 {
        let old_val = id * 3;
        let new_val = id * 30 + 7;
        expected_sum += new_val - old_val;
        cli2.query(&format!(
            "UPDATE metrics_20k SET val = {new_val} WHERE id = {id}"
        ));
    }
    for id in (TOTAL_ROWS + 1)..=(TOTAL_ROWS + 25) {
        let v = id * 5;
        expected_sum += v;
        cli2.query(&format!(
            "INSERT INTO metrics_20k (id, val) VALUES ({id}, {v})"
        ));
    }

    drop(cli2);
    server2.shutdown();

    let server3 = ZenonServer::start(server_cfg(dir.0.clone(), 1, wal_seg)).unwrap();
    let admin3 = server3.admin_addr().unwrap();
    let m3 = fetch_metrics(admin3);
    assert!(
        m3.boot_recovery_ms < 500,
        "expected instant boot with WAL tail < 500 ms, got {} ms",
        m3.boot_recovery_ms
    );
    assert_eq!(m3.pax_manifest_gen, 1);
    assert_eq!(m3.pax_checkpoint_lsn, ckpt_lsn);

    let mut cli3 = PgClient::connect_trust(server3.listen_addr());
    let agg_tail = cli3.query("SELECT COUNT(*), SUM(val) FROM metrics_20k");
    assert_eq!(agg_tail[0][0].as_deref(), Some("20025"));
    assert_eq!(
        agg_tail[0][1].as_deref(),
        Some(expected_sum.to_string().as_str())
    );

    for id in 1..=25i64 {
        let want = (id * 30 + 7).to_string();
        let row = cli3.query(&format!("SELECT val FROM metrics_20k WHERE id = {id}"));
        assert_eq!(row[0][0].as_deref(), Some(want.as_str()));
    }
    for id in (TOTAL_ROWS + 1)..=(TOTAL_ROWS + 25) {
        let want = (id * 5).to_string();
        let row = cli3.query(&format!("SELECT val FROM metrics_20k WHERE id = {id}"));
        assert_eq!(row[0][0].as_deref(), Some(want.as_str()));
    }

    drop(cli3);
    server3.shutdown();
}

#[test]
fn e2e_torn_manifest_fallback_and_wal_tail_zero_loss() {
    let dir = TempDirGuard::new("torn_manifest");
    let wal_seg = (SECTOR_SIZE as u64) * 256;

    let server = ZenonServer::start(server_cfg(dir.0.clone(), 1, wal_seg)).unwrap();
    let admin = server.admin_addr().unwrap();
    let mut cli = PgClient::connect_trust(server.listen_addr());

    cli.query("CREATE TABLE ledger (id BIGINT PRIMARY KEY, val BIGINT NOT NULL)");
    let mut expected_sum: i64 = 0;
    let mut sql = String::from("INSERT INTO ledger (id, val) VALUES ");
    for id in 1..=500i64 {
        let v = id * 10;
        expected_sum += v;
        if id > 1 {
            sql.push(',');
        }
        use std::fmt::Write as _;
        write!(&mut sql, "({id},{v})").unwrap();
    }
    cli.query(&sql);

    let (s1, _) = http_request(admin, "POST", "/seal");
    assert_eq!(s1, 200);
    let m1 = fetch_metrics(admin);
    assert_eq!(m1.pax_manifest_gen, 1);
    assert!(m1.pax_checkpoint_lsn > 0);
    let lsn1 = m1.pax_checkpoint_lsn;
    let pax_dir = dir.0.join("pax");
    assert!(pax_dir.join("manifest_b.bin").exists());

    for id in 1..=40i64 {
        let old_v = id * 10;
        let new_v = id * 100 + 3;
        expected_sum += new_v - old_v;
        cli.query(&format!("UPDATE ledger SET val = {new_v} WHERE id = {id}"));
    }
    for id in 501..=510i64 {
        let v = id * 10;
        expected_sum += v;
        cli.query(&format!("INSERT INTO ledger (id, val) VALUES ({id}, {v})"));
    }

    drop(cli);
    server.shutdown();

    let fake_gen2 = PaxManifest {
        manifest_gen: 2,
        checkpoint_lsn: Lsn(lsn1 + 999),
        entries: vec![PaxManifestEntry {
            table_id: TableId(1),
            tablet_id: TabletId(1),
            pax_file_id: 0xFE,
            file_bytes: 4096,
            row_count: 510,
            file_crc32c: 0xDEAD_BEEF,
        }],
    };
    let encoded_gen2 = encode_manifest(&fake_gen2);
    let orphan_pax = pax_dir.join("pax_00000000000000fe.pax");
    std::fs::write(&orphan_pax, b"torn-pax-bytes").unwrap();
    std::fs::write(
        pax_dir.join("manifest_a.bin"),
        &encoded_gen2[..encoded_gen2.len() / 2],
    )
    .unwrap();

    let server2 = ZenonServer::start(server_cfg(dir.0.clone(), 1, wal_seg)).unwrap();
    let admin2 = server2.admin_addr().unwrap();
    assert!(!orphan_pax.exists());
    let m2 = fetch_metrics(admin2);
    assert_eq!(m2.pax_manifest_gen, 1);
    assert_eq!(m2.pax_checkpoint_lsn, lsn1);

    let mut cli2 = PgClient::connect_trust(server2.listen_addr());
    let agg2 = cli2.query("SELECT COUNT(*), SUM(val) FROM ledger");
    assert_eq!(agg2[0][0].as_deref(), Some("510"));
    assert_eq!(
        agg2[0][1].as_deref(),
        Some(expected_sum.to_string().as_str())
    );
    for id in 1..=40i64 {
        let want = (id * 100 + 3).to_string();
        let row = cli2.query(&format!("SELECT val FROM ledger WHERE id = {id}"));
        assert_eq!(row[0][0].as_deref(), Some(want.as_str()));
    }

    let (s2, _) = http_request(admin2, "POST", "/seal");
    assert_eq!(s2, 200);
    let m2_sealed = fetch_metrics(admin2);
    assert_eq!(m2_sealed.pax_manifest_gen, 2);
    assert!(m2_sealed.pax_checkpoint_lsn > lsn1);
    assert!(pax_dir.join("manifest_a.bin").exists());

    for id in 41..=60i64 {
        let old_v = id * 10;
        let new_v = id * 200 + 9;
        expected_sum += new_v - old_v;
        cli2.query(&format!("UPDATE ledger SET val = {new_v} WHERE id = {id}"));
    }

    drop(cli2);
    server2.shutdown();

    let mut corrupt_b = std::fs::read(pax_dir.join("manifest_b.bin")).unwrap();
    corrupt_b.truncate(corrupt_b.len() / 2);
    std::fs::write(pax_dir.join("manifest_b.bin"), &corrupt_b).unwrap();

    let server3 = ZenonServer::start(server_cfg(dir.0.clone(), 1, wal_seg)).unwrap();
    let admin3 = server3.admin_addr().unwrap();
    let m3 = fetch_metrics(admin3);
    assert_eq!(m3.pax_manifest_gen, 2);
    assert_eq!(m3.pax_checkpoint_lsn, m2_sealed.pax_checkpoint_lsn);

    let mut cli3 = PgClient::connect_trust(server3.listen_addr());
    let agg3 = cli3.query("SELECT COUNT(*), SUM(val) FROM ledger");
    assert_eq!(agg3[0][0].as_deref(), Some("510"));
    assert_eq!(
        agg3[0][1].as_deref(),
        Some(expected_sum.to_string().as_str())
    );
    for id in 41..=60i64 {
        let want = (id * 200 + 9).to_string();
        let row = cli3.query(&format!("SELECT val FROM ledger WHERE id = {id}"));
        assert_eq!(row[0][0].as_deref(), Some(want.as_str()));
    }

    drop(cli3);
    server3.shutdown();
}

#[test]
fn e2e_per_core_logistics_lane_preconvert_and_sighup() {
    let dir = TempDirGuard::new("logistics_preconvert_sighup");
    let cert_dir = dir.0.join("certs");
    std::fs::create_dir_all(&cert_dir).unwrap();

    let ca = pki_gen::generate_ca("zenon-p8-ca").unwrap();
    let srv1 = pki_gen::issue_leaf(&ca, 101, "zenon-srv-1", &["localhost"], &[], false).unwrap();
    let srv2 = pki_gen::issue_leaf(&ca, 102, "zenon-srv-2", &["localhost"], &[], false).unwrap();

    let cert_path = cert_dir.join("server.crt");
    let key_path = cert_dir.join("server.key");
    std::fs::write(&cert_path, &srv1.cert_pem).unwrap();
    std::fs::write(&key_path, &srv1.key_pem).unwrap();

    let l4_tls = Arc::new(
        TlsEngine::from_files(
            TlsFilePaths {
                cert_path: cert_path.clone(),
                key_path: key_path.clone(),
                client_ca_path: None,
                peer_ca_path: None,
            },
            ClientAuthMode::None,
            vec![ALPN_POSTGRESQL.to_vec()],
            false,
        )
        .unwrap(),
    );

    let wal_seg = (SECTOR_SIZE as u64) * 32;
    let mut cfg = server_cfg(dir.0.clone(), 2, wal_seg);
    cfg.l4_tls = Some(Arc::clone(&l4_tls));
    cfg.shadow_interval = Duration::from_millis(100);

    let server = ZenonServer::start(cfg).unwrap();
    let admin = server.admin_addr().unwrap();
    let mut cli = PgClient::connect_trust(server.listen_addr());

    cli.query("CREATE TABLE blobs (id BIGINT PRIMARY KEY, payload TEXT NOT NULL)");
    let pad = "A".repeat(400);
    let mut inserted = 0i64;
    let mut preconverted_seen = false;

    for id in 1..=600i64 {
        cli.query(&format!(
            "INSERT INTO blobs (id, payload) VALUES ({id}, '{pad}')"
        ));
        inserted = id;
        if id % 25 == 0 {
            let st = fetch_metrics(admin);
            if st.wal_preconverted_slots >= 1 {
                preconverted_seen = true;
                if id >= 350 {
                    break;
                }
            }
        }
    }

    if !preconverted_seen {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if fetch_metrics(admin).wal_preconverted_slots >= 1 {
                preconverted_seen = true;
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    assert!(
        preconverted_seen,
        "expected LogisticsLane[0] to pre-convert at least one WAL slot asynchronously"
    );

    let wal_dir = dir.0.join("wal");
    let seg_count = std::fs::read_dir(&wal_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("wal-") && n.ends_with(".seg"))
                && e.metadata().is_ok_and(|m| m.len() >= wal_seg)
        })
        .count();
    assert!(
        seg_count >= 2,
        "expected >=2 full-size WAL segments on disk"
    );

    let count_rows = cli.query("SELECT COUNT(*) FROM blobs");
    assert_eq!(
        count_rows[0][0].as_deref(),
        Some(inserted.to_string().as_str())
    );

    let ep_before = l4_tls.epoch();
    std::fs::write(&cert_path, &srv2.cert_pem).unwrap();
    std::fs::write(&key_path, &srv2.key_pem).unwrap();
    // SAFETY: sending SIGHUP to self triggers the installed Zenon SIGHUP flag for FrontlineLane[0] -> LogisticsLane[0].
    unsafe {
        libc::raise(libc::SIGHUP);
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && l4_tls.epoch() == ep_before {
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        l4_tls.epoch() > ep_before,
        "expected SIGHUP to dispatch ReloadTlsFromFiles via LogisticsLane[0] (epoch stayed {ep_before})"
    );

    drop(cli);
    server.shutdown();
}
