use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zenon_core::BootstrapHardwareProfile;
use zenon_server::{ServerConfig, ZenonServer};
use zenon_transport::{ChunkTransport, L4ReqOp, SockChunkLink, encode_l4_req};
use zenon_worker::{
    CHUNK_FLAG_EOS_ABORT, CHUNK_FLAG_EOS_OK, CHUNK_FLAG_PRIORITY_OLTP, CHUNK_HEADER_SIZE,
    CHUNK_SLOT_BYTES, ChunkHeader,
};

fn temp_data_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("zenon_{tag}_{}_{}", std::process::id(), nanos));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn admin_http(addr: SocketAddr, method: &str, path: &str) -> (String, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    let (head, body) = resp.split_once("\r\n\r\n").unwrap();
    let status = head.lines().next().unwrap().to_owned();
    (status, body.to_owned())
}

fn l4_roundtrip(
    link: &mut SockChunkLink,
    req_id: u32,
    op: L4ReqOp,
    payload: &[u8],
) -> (ChunkHeader, Vec<u8>) {
    let mut req_buf = vec![0u8; CHUNK_SLOT_BYTES];
    let n = encode_l4_req(req_id, 0, 1, op, payload, &mut req_buf).unwrap();
    link.send_l4_req(&req_buf[..n]).unwrap();

    let mut resp_slot = vec![0u8; CHUNK_SLOT_BYTES];
    let (hdr, frame_len) = link.recv_chunk_frame(&mut resp_slot).unwrap();
    assert_eq!(hdr.req_id, req_id);
    (hdr, resp_slot[CHUNK_HEADER_SIZE..frame_len].to_vec())
}

fn decode_point_lookup_bench_row(payload: &[u8]) -> Option<(i64, i32, i64, String)> {
    assert!(payload.len() >= 3);
    if payload[0] == 0 {
        return None;
    }
    assert_eq!(payload[0], 1);
    let col_count = u16::from_le_bytes([payload[1], payload[2]]);
    assert_eq!(col_count, 4);
    let mut pos = 3usize;

    assert_eq!(payload[pos], 3);
    let id = i64::from_le_bytes(payload[pos + 1..pos + 9].try_into().unwrap());
    pos += 9;

    assert_eq!(payload[pos], 2);
    let bucket = i32::from_le_bytes(payload[pos + 1..pos + 5].try_into().unwrap());
    pos += 5;

    assert_eq!(payload[pos], 3);
    let val = i64::from_le_bytes(payload[pos + 1..pos + 9].try_into().unwrap());
    pos += 9;

    assert_eq!(payload[pos], 5);
    let slen = u32::from_le_bytes(payload[pos + 1..pos + 5].try_into().unwrap()) as usize;
    pos += 5;
    let note = std::str::from_utf8(&payload[pos..pos + slen])
        .unwrap()
        .to_owned();

    Some((id, bucket, val, note))
}

#[test]
fn l4_binary_chunk_e2e() {
    let data_dir = temp_data_dir("l4_e2e");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        l4_listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        admin_addr: Some("127.0.0.1:0".parse().unwrap()),
        data_dir: data_dir.clone(),
        cores: 4,
        ..ServerConfig::default()
    };

    let server = ZenonServer::start(cfg).unwrap();
    let l4_addr = server.l4_listen_addr().expect("l4 listener bound");
    let admin_addr = server.admin_addr().expect("admin listener bound");

    let (status, hw_json) = admin_http(admin_addr, "GET", "/hardware");
    assert!(status.contains("200 OK"), "status={status}");
    let hw: BootstrapHardwareProfile = serde_json::from_str(&hw_json).unwrap();
    assert!(hw.kernel.single_issuer);
    assert!(hw.cpu.physical_cores >= 1);
    assert!(hw.isa.sse42_crc32c);

    let mut link = SockChunkLink::connect(l4_addr, 1_000).unwrap();

    let (hdr, body) = l4_roundtrip(&mut link, 1, L4ReqOp::Ping, &[]);
    assert_eq!(hdr.flags, CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP);
    assert!(body.is_empty());

    let ddl = "CREATE TABLE bench_oltp (id BIGINT PRIMARY KEY, bucket INT NOT NULL, val BIGINT NOT NULL, note TEXT NOT NULL)";
    let (hdr, _) = l4_roundtrip(&mut link, 2, L4ReqOp::SqlQuery, ddl.as_bytes());
    assert_eq!(hdr.flags, CHUNK_FLAG_EOS_OK);

    let total_rows = 200i64;
    let mut expected_sum = 0i128;
    let mut expected_min = i64::MAX;
    let mut expected_max = i64::MIN;
    let mut expected_gt500_count = 0u64;
    let mut expected_gt500_sum = 0i128;

    let mut sql = String::from("INSERT INTO bench_oltp (id, bucket, val, note) VALUES ");
    for id in 1..=total_rows {
        if id > 1 {
            sql.push(',');
        }
        let bucket = (id % 8) as i32;
        let val = (id * 37) % 1000;
        expected_sum += val as i128;
        expected_min = expected_min.min(val);
        expected_max = expected_max.max(val);
        if val > 500 {
            expected_gt500_count += 1;
            expected_gt500_sum += val as i128;
        }
        sql.push_str(&format!("({id},{bucket},{val},'row_{id}')"));
    }
    let (hdr, _) = l4_roundtrip(&mut link, 3, L4ReqOp::SqlQuery, sql.as_bytes());
    assert_eq!(hdr.flags, CHUNK_FLAG_EOS_OK);

    let (seal_status, seal_body) = admin_http(admin_addr, "POST", "/seal");
    assert!(seal_status.contains("200 OK"), "status={seal_status}");
    assert!(seal_body.contains("sealed_tablets"));

    let table = b"bench_oltp";
    let mut pt_req = Vec::new();
    pt_req.extend_from_slice(&(table.len() as u16).to_le_bytes());
    pt_req.extend_from_slice(table);
    pt_req.extend_from_slice(&42i64.to_le_bytes());
    let (hdr, pt_body) = l4_roundtrip(&mut link, 4, L4ReqOp::PointLookupI64, &pt_req);
    assert_eq!(hdr.flags, CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP);
    let expected_val_42 = (42 * 37) % 1000;
    assert_eq!(
        decode_point_lookup_bench_row(&pt_body),
        Some((42, 42 % 8, expected_val_42, "row_42".to_string()))
    );

    let mut miss_req = Vec::new();
    miss_req.extend_from_slice(&(table.len() as u16).to_le_bytes());
    miss_req.extend_from_slice(table);
    miss_req.extend_from_slice(&999_999i64.to_le_bytes());
    let (hdr, miss_body) = l4_roundtrip(&mut link, 5, L4ReqOp::PointLookupI64, &miss_req);
    assert_eq!(hdr.flags, CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP);
    assert_eq!(decode_point_lookup_bench_row(&miss_body), None);

    let mut agg_req = Vec::new();
    agg_req.extend_from_slice(&(table.len() as u16).to_le_bytes());
    agg_req.extend_from_slice(table);
    agg_req.extend_from_slice(&2u16.to_le_bytes());
    let (hdr, agg_body) = l4_roundtrip(&mut link, 6, L4ReqOp::AggFull, &agg_req);
    assert_eq!(hdr.flags, CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP);
    assert_eq!(agg_body.len(), 40);
    let row_count = u64::from_le_bytes(agg_body[0..8].try_into().unwrap());
    let sum_i128 = i128::from_le_bytes(agg_body[8..24].try_into().unwrap());
    let min_i64 = i64::from_le_bytes(agg_body[24..32].try_into().unwrap());
    let max_i64 = i64::from_le_bytes(agg_body[32..40].try_into().unwrap());
    assert_eq!(row_count, total_rows as u64);
    assert_eq!(sum_i128, expected_sum);
    assert_eq!(min_i64, expected_min);
    assert_eq!(max_i64, expected_max);

    let mut filt_req = Vec::new();
    filt_req.extend_from_slice(&(table.len() as u16).to_le_bytes());
    filt_req.extend_from_slice(table);
    filt_req.extend_from_slice(&1u16.to_le_bytes());
    filt_req.extend_from_slice(&2u16.to_le_bytes());
    filt_req.extend_from_slice(&500i64.to_le_bytes());
    let (hdr, filt_body) = l4_roundtrip(&mut link, 7, L4ReqOp::AggFilteredGtI64, &filt_req);
    assert_eq!(hdr.flags, CHUNK_FLAG_EOS_OK);
    let group_count = u32::from_le_bytes(filt_body[0..4].try_into().unwrap()) as usize;
    assert_eq!(group_count, 8);
    assert_eq!(filt_body.len(), 4 + group_count * 32);
    let mut got_count = 0u64;
    let mut got_sum = 0i128;
    for i in 0..group_count {
        let off = 4 + i * 32;
        let _gkey = i64::from_le_bytes(filt_body[off..off + 8].try_into().unwrap());
        got_count += u64::from_le_bytes(filt_body[off + 8..off + 16].try_into().unwrap());
        got_sum += i128::from_le_bytes(filt_body[off + 16..off + 32].try_into().unwrap());
    }
    assert_eq!(got_count, expected_gt500_count);
    assert_eq!(got_sum, expected_gt500_sum);

    let mut upd_req = Vec::new();
    upd_req.extend_from_slice(&(table.len() as u16).to_le_bytes());
    upd_req.extend_from_slice(table);
    upd_req.extend_from_slice(&42i64.to_le_bytes());
    upd_req.extend_from_slice(&100i64.to_le_bytes());
    let (hdr, upd_body) = l4_roundtrip(&mut link, 8, L4ReqOp::UpdateI64, &upd_req);
    assert_eq!(hdr.flags, CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP);
    assert_eq!(upd_body.len(), 8);
    assert_eq!(u64::from_le_bytes(upd_body[0..8].try_into().unwrap()), 1);

    let (hdr, pt_after) = l4_roundtrip(&mut link, 9, L4ReqOp::PointLookupI64, &pt_req);
    assert_eq!(hdr.flags, CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP);
    assert_eq!(
        decode_point_lookup_bench_row(&pt_after),
        Some((42, 42 % 8, expected_val_42 + 100, "row_42".to_string()))
    );

    let (hdr, err_body) = l4_roundtrip(&mut link, 10, L4ReqOp::SqlQuery, b"SELECT * FROM nope");
    assert_eq!(hdr.flags & CHUNK_FLAG_EOS_ABORT, CHUNK_FLAG_EOS_ABORT);
    assert!(!err_body.is_empty());

    server.shutdown();
    let _ = std::fs::remove_dir_all(&data_dir);
}
