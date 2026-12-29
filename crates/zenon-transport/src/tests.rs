use std::thread;

use zenon_core::{ColType, RowLockMode, RowLockPolicy, Value, ZenonError};

use super::*;

#[test]
fn auth_payload_roundtrip() {
    let mut payload = Vec::new();
    encode_l4_auth_payload("alice", "s3cr3t!pw", &mut payload);
    assert_eq!(decode_l4_auth_payload(&payload).unwrap(), ("alice", "s3cr3t!pw"));
    assert!(decode_l4_auth_payload(&[1]).is_err());
    assert!(decode_l4_auth_payload(&payload[..payload.len() - 1]).is_err());
}

#[test]
fn uds_ctl_frame_roundtrip_and_crc() {
    assert_eq!(CtlOp::from_u16(1), Some(CtlOp::Ping));
    assert_eq!(CtlOp::from_u16(13), Some(CtlOp::Shutdown));
    assert_eq!(CtlOp::from_u16(14), Some(CtlOp::Namespaces));
    assert_eq!(CtlOp::from_u16(15), Some(CtlOp::Backup));
    assert_eq!(CtlOp::from_u16(16), Some(CtlOp::BackupVerify));
    assert_eq!(CtlOp::from_u16(17), Some(CtlOp::NamespaceSnapshot));
    assert_eq!(CtlOp::from_u16(18), Some(CtlOp::RestoreNamespace));
    assert_eq!(CtlOp::from_u16(19), Some(CtlOp::SlowLog));
    assert_eq!(CtlOp::from_u16(20), None);
    assert_eq!(CtlOp::from_u16(0), None);
    assert_eq!(CtlOp::TransferLeader.as_str(), "transfer-leader");
    assert_eq!(CtlOp::Namespaces.as_str(), "namespaces");
    assert_eq!(CtlOp::Backup.as_str(), "backup");
    assert_eq!(CtlOp::BackupVerify.as_str(), "backup-verify");
    assert_eq!(CtlOp::NamespaceSnapshot.as_str(), "namespace-snapshot");
    assert_eq!(CtlOp::RestoreNamespace.as_str(), "restore-namespace");
    assert_eq!(CtlOp::SlowLog.as_str(), "slowlog");
    assert_eq!(CtlStatus::from_u16(0), Some(CtlStatus::Ok));
    assert_eq!(CtlStatus::from_u16(5), Some(CtlStatus::Unsupported));
    assert_eq!(CtlStatus::from_u16(6), None);

    let mut frame = Vec::new();
    encode_ctl_frame(CtlOp::Status, CtlStatus::Ok, b"{\"ok\":true}", &mut frame).unwrap();
    assert_eq!(frame.len(), UDS_CTL_HEADER_SIZE + 11);

    let (hdr, body) = decode_ctl_frame(&frame).unwrap();
    assert_eq!(hdr.op, CtlOp::Status);
    assert_eq!(hdr.status, CtlStatus::Ok);
    assert_eq!(hdr.payload_len, 11);
    assert_eq!(body, b"{\"ok\":true}");

    frame[UDS_CTL_HEADER_SIZE] ^= 0x01;
    assert!(matches!(
        decode_ctl_frame(&frame),
        Err(ZenonError::Corruption(_))
    ));
}

#[test]
fn uds_listener_client_peercred_and_drop() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("zenon-uds-{}", std::process::id()));
    let sock_path = dir.join("ctl.sock");
    let regular_path = dir.join("not-a-sock");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&regular_path, b"keep").unwrap();
    assert!(matches!(
        UdsListener::bind(&regular_path),
        Err(ZenonError::InvalidArg(_))
    ));

    let listener = UdsListener::bind(&sock_path).unwrap();
    assert_eq!(listener.path(), sock_path.as_path());
    assert!(listener.as_raw_fd() >= 0);

    let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(listener.accept_verified().unwrap().is_none());

    // SAFETY: geteuid is always safe to call and has no preconditions.
    let expected_uid = unsafe { libc::geteuid() };
    let expected_pid = std::process::id() as i32;
    assert_eq!(listener.allowed_uid(), expected_uid);

    let server = thread::spawn(move || {
        let (mut stream, cred) = loop {
            if let Some(pair) = listener.accept_verified().unwrap() {
                break pair;
            }
            thread::yield_now();
        };
        assert_eq!(cred.pid, expected_pid);
        assert_eq!(cred.uid, expected_uid);

        let mut req_payload = Vec::new();
        let req_hdr = read_ctl_frame(&mut stream, &mut req_payload).unwrap();
        assert_eq!(req_hdr.op, CtlOp::Ping);
        assert_eq!(req_payload, b"hello");

        let mut scratch = Vec::new();
        write_ctl_frame(
            &mut stream,
            CtlOp::Ping,
            CtlStatus::Ok,
            b"pong",
            &mut scratch,
        )
        .unwrap();
    });

    let mut client = UdsClient::connect(&sock_path).unwrap();
    let (status, resp) = client.request(CtlOp::Ping, b"hello").unwrap();
    assert_eq!(status, CtlStatus::Ok);
    assert_eq!(resp, b"pong");

    server.join().unwrap();
    assert!(!sock_path.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn znw1_header_roundtrip_crc_and_ktls_skip() {
    assert_eq!(std::mem::size_of::<NativeFrameHeader>(), ZNW1_HEADER_SIZE);
    for op_id in 1..=37u8 {
        assert!(NativeOp::from_u8(op_id).is_some());
    }
    assert_eq!(NativeOp::from_u8(0), None);
    assert_eq!(NativeOp::from_u8(38), None);

    let freq = FetchMetadataReq {
        ns_id: 2,
        known_epoch: 9,
        producer_id: "prod-1".into(),
    };
    let mut fbuf = Vec::new();
    freq.encode(&mut fbuf).unwrap();
    assert_eq!(FetchMetadataReq::decode(&fbuf).unwrap(), freq);

    let mresp = MetadataRespPayload {
        topology_epoch: 10,
        ns_id: 2,
        shards_count: 4,
        replicas: 3,
        nodes: vec![MetaNodeInfo {
            node_id: 1,
            alive: true,
            client_addr: "10.0.0.1:5432".into(),
        }],
        shards: vec![MetaShardInfo {
            shard_idx: 0,
            leader_node: 1,
            writer_lane: 0,
            replicas: vec![1, 2, 3],
        }],
        tables: vec![MetaTableRoute {
            table_id: 11,
            name: "orders".into(),
            part_cols: vec![0],
            part_key_is_single_i64: true,
            seq_owner_shard: 2,
        }],
        boxes: vec![MetaBoxRoute {
            box_id: 3,
            name: "outbox".into(),
            home_shard: 1,
        }],
    };
    let mut mbuf = Vec::new();
    mresp.encode(&mut mbuf).unwrap();
    assert_eq!(MetadataRespPayload::decode(&mbuf).unwrap(), mresp);

    let payload = b"SELECT id, amount FROM ledger WHERE id = $1";
    let hdr_crc = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id: 7,
        ns_id: 12_345,
        op: NativeOp::Query as u8,
        flags: NativeFlags::EOS | NativeFlags::CRC32C | NativeFlags::READ_ONLY,
        bucket_id: 19,
        tx_id: 0x0102_0304_0506_0708,
        payload_len: payload.len() as u32,
        crc32c: 0,
    };

    let mut frame = vec![0u8; ZNW1_MAX_FRAME_BYTES];
    let n = encode_znw1_frame(&hdr_crc, payload, &mut frame).unwrap();
    assert_eq!(n, ZNW1_HEADER_SIZE + payload.len());
    let (dec_hdr, dec_body) = decode_znw1_frame(&frame[..n]).unwrap();
    assert_eq!(dec_hdr.magic, ZNW1_MAGIC);
    assert_eq!(dec_hdr.stream_id, 7);
    assert_eq!(dec_hdr.ns_id, 12_345);
    assert_eq!(dec_hdr.op, NativeOp::Query as u8);
    assert_eq!(dec_hdr.flags, hdr_crc.flags);
    assert_eq!(dec_hdr.bucket_id, 19);
    assert_eq!(dec_hdr.tx_id, 0x0102_0304_0506_0708);
    assert_eq!(dec_hdr.payload_len, payload.len() as u32);
    assert_ne!(dec_hdr.crc32c, 0);
    assert_eq!(dec_body, payload);

    frame[ZNW1_HEADER_SIZE + 3] ^= 0x01;
    assert!(matches!(
        decode_znw1_frame(&frame[..n]),
        Err(ZenonError::Corruption(_))
    ));

    let hdr_ktls = NativeFrameHeader {
        flags: NativeFlags::EOS | NativeFlags::COLUMNAR,
        ..hdr_crc
    };
    let n2 = encode_znw1_frame(&hdr_ktls, payload, &mut frame).unwrap();
    let (dec_ktls, dec_body2) = decode_znw1_frame(&frame[..n2]).unwrap();
    assert_eq!(dec_ktls.crc32c, 0);
    assert_eq!(dec_body2, payload);

    let mut bad_hdr = [0u8; ZNW1_HEADER_SIZE];
    encode_znw1_header_asm(&hdr_ktls, payload, &mut bad_hdr);
    assert!(decode_znw1_header_asm(&bad_hdr).is_some());
    bad_hdr[24..28].copy_from_slice(&((ZNW1_MAX_PAYLOAD as u32) + 1).to_le_bytes());
    assert!(decode_znw1_header_asm(&bad_hdr).is_none());

    let oversized = vec![0u8; ZNW1_MAX_PAYLOAD + 1];
    assert!(matches!(
        encode_znw1_frame(&hdr_ktls, &oversized, &mut frame),
        Err(ZenonError::InvalidArg(_))
    ));
}

#[test]
fn znw1_row_and_columnar_chunk_equivalence() {
    let cols = vec![
        WireColDesc {
            name: "id".into(),
            col_type: WireColType::Int64,
        },
        WireColDesc {
            name: "score".into(),
            col_type: WireColType::Float64,
        },
        WireColDesc {
            name: "active".into(),
            col_type: WireColType::Bool,
        },
        WireColDesc {
            name: "label".into(),
            col_type: WireColType::Text,
        },
        WireColDesc {
            name: "raw".into(),
            col_type: WireColType::Bytes,
        },
        WireColDesc {
            name: "ts".into(),
            col_type: WireColType::Timestamp,
        },
        WireColDesc {
            name: "empty".into(),
            col_type: WireColType::Null,
        },
    ];
    let rows = vec![
        vec![
            WireValue::Int64(10),
            WireValue::Float64(1.25),
            WireValue::Bool(true),
            WireValue::Text("alpha".into()),
            WireValue::Bytes(vec![1, 2, 3]),
            WireValue::Timestamp(1_700_000_000_000),
            WireValue::Null,
        ],
        vec![
            WireValue::Null,
            WireValue::Null,
            WireValue::Bool(false),
            WireValue::Null,
            WireValue::Null,
            WireValue::Null,
            WireValue::Null,
        ],
        vec![
            WireValue::Int64(-42),
            WireValue::Float64(-99.5),
            WireValue::Null,
            WireValue::Text("omega".into()),
            WireValue::Bytes(vec![0xDE, 0xAD]),
            WireValue::Timestamp(1_700_000_009_999),
            WireValue::Null,
        ],
    ];

    let mut row_buf = Vec::new();
    encode_row_chunk(&cols, &rows, true, &mut row_buf).unwrap();
    assert_eq!(decode_znw1_chunk_meta_asm(&row_buf), Some((7, 3, true)));
    let (r_cols, r_rows) = decode_row_chunk(&row_buf, None).unwrap();
    assert_eq!(r_cols, cols);
    assert_eq!(r_rows, rows);

    let mut col_buf = Vec::new();
    encode_columnar_chunk(&cols, &rows, true, &mut col_buf).unwrap();
    assert_eq!(decode_znw1_chunk_meta_asm(&col_buf), Some((7, 3, true)));
    assert_eq!(decode_znw1_i64_col_sum_asm(&col_buf), Some(-32));
    let (c_cols, c_rows) = decode_columnar_chunk(&col_buf, None).unwrap();
    assert_eq!(c_cols, cols);
    assert_eq!(c_rows, rows);
    assert_eq!(r_rows, c_rows);

    let mut no_schema_row = Vec::new();
    encode_row_chunk(&cols, &rows, false, &mut no_schema_row).unwrap();
    let (_, ns_r_rows) = decode_row_chunk(&no_schema_row, Some(&cols)).unwrap();
    assert_eq!(ns_r_rows, rows);

    let mut no_schema_col = Vec::new();
    encode_columnar_chunk(&cols, &rows, false, &mut no_schema_col).unwrap();
    let (_, ns_c_rows) = decode_columnar_chunk(&no_schema_col, Some(&cols)).unwrap();
    assert_eq!(ns_c_rows, rows);

    let vals = [100i64, 200, -50, 75];
    let mut fast_col = Vec::new();
    encode_columnar_i64_slice("v", &vals, None, true, &mut fast_col).unwrap();
    assert_eq!(decode_znw1_i64_col_sum_asm(&fast_col), Some(325));
    let (fc_cols, fc_rows) = decode_columnar_chunk(&fast_col, None).unwrap();
    assert_eq!(fc_cols.len(), 1);
    assert_eq!(fc_rows[0], vec![WireValue::Int64(100)]);
    assert_eq!(fc_rows[3], vec![WireValue::Int64(75)]);
}

#[test]
fn znw1_control_payload_roundtrips() {
    let hello_req = HelloReq {
        client_version: 1,
        capabilities: 0x0000_0007,
        user: "alice".into(),
        ns_name: "prod_billing".into(),
        producer_id: "node-a".into(),
    };
    let mut buf = Vec::new();
    hello_req.encode(&mut buf).unwrap();
    assert_eq!(HelloReq::decode(&buf).unwrap(), hello_req);

    let hello_ack = HelloAck {
        server_version: 1,
        session_id: 999_001,
        ns_id: 42,
        max_streams: 64,
        topology_epoch: 12,
        identity_epoch: 7,
        auth_required: AUTH_REQUIRED_SCRAM,
    };
    buf.clear();
    hello_ack.encode(&mut buf).unwrap();
    assert_eq!(HelloAck::decode(&buf).unwrap(), hello_ack);

    let prep_req = PrepareReq {
        sql: "SELECT id, name FROM users WHERE id = $1".into(),
    };
    buf.clear();
    prep_req.encode(&mut buf).unwrap();
    assert_eq!(PrepareReq::decode(&buf).unwrap(), prep_req);

    let prep_ack = PrepareAck {
        stmt_id: 17,
        param_count: 1,
        columns: vec![
            WireColDesc {
                name: "id".into(),
                col_type: WireColType::Int64,
            },
            WireColDesc {
                name: "name".into(),
                col_type: WireColType::Text,
            },
        ],
    };
    buf.clear();
    prep_ack.encode(&mut buf).unwrap();
    assert_eq!(PrepareAck::decode(&buf).unwrap(), prep_ack);

    let exec_req = ExecPreparedReq {
        stmt_id: 17,
        params: vec![
            WireValue::Int64(42),
            WireValue::Text("alice".into()),
            WireValue::Bool(true),
            WireValue::Float64(3.5),
            WireValue::Bytes(vec![9, 8]),
            WireValue::Timestamp(1_700_000_000),
            WireValue::Null,
        ],
    };
    buf.clear();
    exec_req.encode(&mut buf).unwrap();
    assert_eq!(ExecPreparedReq::decode(&buf).unwrap(), exec_req);

    let topo = TopologyHintPayload {
        topology_epoch: 21,
        identity_epoch: 9,
        leader_node_id: 3,
        leader_native_addr: "10.0.0.3:5434".into(),
    };
    buf.clear();
    topo.encode(&mut buf).unwrap();
    assert_eq!(TopologyHintPayload::decode(&buf).unwrap(), topo);

    let err = ErrorRespPayload {
        sqlstate: *b"28P01",
        code: 401,
        message: "namespace access denied".into(),
    };
    buf.clear();
    err.encode(&mut buf).unwrap();
    assert_eq!(ErrorRespPayload::decode(&buf).unwrap(), err);

    let mut err_borrowed = Vec::new();
    ErrorRespPayload::encode_borrowed(err.sqlstate, err.code, &err.message, &mut err_borrowed)
        .unwrap();
    assert_eq!(err_borrowed, buf);

    let ok = OkAckPayload {
        rows_affected: 3,
        tx_id: 888,
        tag: "UPDATE 3".into(),
    };
    buf.clear();
    ok.encode(&mut buf).unwrap();
    assert_eq!(OkAckPayload::decode(&buf).unwrap(), ok);

    let mut ok_borrowed = Vec::new();
    OkAckPayload::encode_borrowed(ok.rows_affected, ok.tx_id, &ok.tag, &mut ok_borrowed).unwrap();
    assert_eq!(ok_borrowed, buf);

    let lock_acq = LockAcquireReq {
        key: -999_123,
        mode: RowLockMode::Exclusive,
        policy: RowLockPolicy::NoWait,
        timeout_ms: 5_000,
        lease_ms: 30_000,
    };
    buf.clear();
    lock_acq.encode(&mut buf);
    assert_eq!(LockAcquireReq::decode(&buf).unwrap(), lock_acq);

    let lock_rel = LockReleaseReq {
        key: 42,
        mode: Some(RowLockMode::Shared),
        release_all: false,
    };
    buf.clear();
    lock_rel.encode(&mut buf);
    assert_eq!(LockReleaseReq::decode(&buf).unwrap(), lock_rel);

    let lock_cancel = LockCancelReq { waiter_id: 77 };
    buf.clear();
    lock_cancel.encode(&mut buf);
    assert_eq!(LockCancelReq::decode(&buf).unwrap(), lock_cancel);

    let lock_evt = LockEventPayload {
        status: LockEventStatus::Granted,
        key: 42,
        fence_token: 9,
        waiter_id: 0,
        lease_ms: 30_000,
    };
    buf.clear();
    lock_evt.encode(&mut buf);
    assert_eq!(LockEventPayload::decode(&buf).unwrap(), lock_evt);

    let bp = BoxPushReq {
        box_name: "orders_box".into(),
        key: b"k1".to_vec(),
        payload: vec![0, 1, 2, 255],
    };
    buf.clear();
    bp.encode(&mut buf).unwrap();
    assert_eq!(BoxPushReq::decode(&buf).unwrap(), bp);

    let bw = BoxWatchOpenReq {
        box_name: "orders_box".into(),
        max_inflight: 16,
        lease_ms: 30_000,
    };
    buf.clear();
    bw.encode(&mut buf).unwrap();
    assert_eq!(BoxWatchOpenReq::decode(&buf).unwrap(), bw);

    let be = BoxEventPayload {
        box_id: 7,
        seq: 99,
        created_ms: 1_700_000_000,
        source_table: 3,
        op_flags: 1,
        key: b"k1".to_vec(),
        payload: vec![9, 8, 7],
    };
    buf.clear();
    be.encode(&mut buf);
    assert_eq!(BoxEventPayload::decode(&buf).unwrap(), be);

    let ba = BoxAckReq {
        box_id: 7,
        nack: false,
        seqs: vec![99, 100],
    };
    buf.clear();
    ba.encode(&mut buf).unwrap();
    assert_eq!(BoxAckReq::decode(&buf).unwrap(), ba);

    let bc = BoxWatchCloseReq { box_id: 7 };
    buf.clear();
    bc.encode(&mut buf);
    assert_eq!(BoxWatchCloseReq::decode(&buf).unwrap(), bc);
}

#[test]
fn encode_value_chunks() {
    let cols = [
        ("b", ColType::Bool),
        ("i", ColType::Int64),
        ("f", ColType::Float64),
        ("t", ColType::Text),
        ("j", ColType::Jsonb),
        ("ts", ColType::Timestamp),
        ("u", ColType::Uuid),
        ("l", ColType::Ulid),
        ("d64", ColType::Decimal64(2)),
        ("d128", ColType::Decimal128(4)),
    ];
    let rows = vec![
        vec![
            Value::Bool(true),
            Value::Int64(42),
            Value::Float64(3.25),
            Value::Text("zenon".into()),
            Value::Jsonb(b"{\"k\":1}".to_vec()),
            Value::Timestamp(1_700_000_000),
            Value::Uuid([7u8; 16]),
            Value::Ulid([9u8; 16]),
            Value::Decimal64 { val: 1234, scale: 2 },
            Value::Decimal128 {
                raw: 999_999i128.to_le_bytes(),
                scale: 4,
            },
        ],
        vec![
            Value::Null,
            Value::Int32(-5),
            Value::Int32(2),
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Decimal64 { val: 50, scale: 4 },
        ],
    ];

    let mut row_buf = Vec::new();
    encode_row_chunk_values(&cols, |&c| c, &rows, true, &mut row_buf).unwrap();
    let (rc, rr) = decode_row_chunk(&row_buf, None).unwrap();
    assert_eq!(rc.len(), cols.len());
    assert_eq!(rr[0][3], WireValue::Text("zenon".into()));
    assert_eq!(rr[0][4], WireValue::Bytes(b"{\"k\":1}".to_vec()));
    assert_eq!(rr[1][1], WireValue::Int64(-5));
    assert_eq!(rr[1][2], WireValue::Float64(2.0));
    assert_eq!(
        rr[1][9],
        WireValue::Decimal128 {
            raw: 50i128.to_le_bytes(),
            scale: 4,
        }
    );

    let mut col_buf = Vec::new();
    encode_columnar_chunk_values(&cols, |&c| c, &rows, true, &mut col_buf).unwrap();
    let (cc, cr) = decode_columnar_chunk(&col_buf, None).unwrap();
    assert_eq!(cc, rc);
    assert_eq!(cr, rr);

    let mut desc_buf = Vec::new();
    encode_col_descs_from_types(cols, &mut desc_buf).unwrap();
    assert_eq!(&row_buf[7..7 + desc_buf.len()], desc_buf.as_slice());

    let mut no_schema_row = Vec::new();
    encode_row_chunk_values(&cols, |&c| c, &rows, false, &mut no_schema_row).unwrap();
    let (_, nsr) = decode_row_chunk(&no_schema_row, Some(&rc)).unwrap();
    assert_eq!(nsr, rr);

    let mut no_schema_col = Vec::new();
    encode_columnar_chunk_values(&cols, |&c| c, &rows, false, &mut no_schema_col).unwrap();
    let (_, nsc) = decode_columnar_chunk(&no_schema_col, Some(&rc)).unwrap();
    assert_eq!(nsc, rr);
}

#[test]
fn decode_prepared_params() {
    let u = [0xABu8; 16];
    let req = ExecPreparedReq {
        stmt_id: 9,
        params: vec![
            WireValue::Int64(123),
            WireValue::Text("550e8400-e29b-41d4-a716-446655440000".into()),
            WireValue::Bytes(u.to_vec()),
            WireValue::Null,
        ],
    };
    let mut payload = Vec::new();
    req.encode(&mut payload).unwrap();

    let (stmt_id, count) = decode_exec_prepared_header(&payload).unwrap();
    assert_eq!((stmt_id, count), (9, 4));

    let param_oids = [ColType::Int32.pg_oid(), ColType::Uuid.pg_oid(), 0, 0];
    let param_types = [
        Some(ColType::Int32),
        Some(ColType::Uuid),
        Some(ColType::Ulid),
        None,
    ];
    let mut out = Vec::new();
    decode_exec_prepared_params_into(&payload, count, &param_oids, &param_types, &mut out)
        .unwrap();
    assert_eq!(
        out,
        vec![
            Value::Int32(123),
            Value::Uuid(
                zenon_core::parse_uuid_str("550e8400-e29b-41d4-a716-446655440000").unwrap()
            ),
            Value::Ulid(u),
            Value::Null,
        ]
    );
}
