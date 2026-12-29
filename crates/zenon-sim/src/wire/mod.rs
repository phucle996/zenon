mod lock;
mod znw1;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value as JsonValue;
use zenon_core::{SECTOR_SIZE, bootstrap_probe};
use zenon_transport::{
    NativeFlags, NativeFrameHeader, NativeOp, ZNW1_HEADER_SIZE, ZNW1_MAGIC, decode_znw1_frame,
    encode_znw1_frame,
};
use zenon_wal::WalConfig;

pub use lock::LockWireClient;
pub use znw1::{Znw1Client, Znw1Reply};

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

pub fn pick_free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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

pub fn build_znw1_frame(
    stream_id: u32,
    ns_id: u32,
    tx_id: u64,
    op: NativeOp,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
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
    let mut out = vec![0u8; ZNW1_HEADER_SIZE + payload.len()];
    let n = encode_znw1_frame(&hdr, payload, &mut out).unwrap();
    out.truncate(n);
    out
}

pub fn read_raw_znw1_frame(sock: &mut TcpStream) -> Option<(NativeFrameHeader, Vec<u8>)> {
    let mut hdr_buf = [0u8; ZNW1_HEADER_SIZE];
    let mut got = 0usize;
    while got < ZNW1_HEADER_SIZE {
        match sock.read(&mut hdr_buf[got..]) {
            Ok(0) => return None,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    let pay_len = u32::from_le_bytes(hdr_buf[24..28].try_into().unwrap()) as usize;
    let mut full = vec![0u8; ZNW1_HEADER_SIZE + pay_len];
    full[..ZNW1_HEADER_SIZE].copy_from_slice(&hdr_buf);
    let mut body_got = 0usize;
    while body_got < pay_len {
        match sock.read(&mut full[ZNW1_HEADER_SIZE + body_got..]) {
            Ok(0) => return None,
            Ok(n) => body_got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    decode_znw1_frame(&full).ok().map(|(h, p)| (h, p.to_vec()))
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
