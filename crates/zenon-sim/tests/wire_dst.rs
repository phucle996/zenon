use zenon_core::ZenonError;
use zenon_sim::SimRng;
use zenon_transport::{
    AUTH_REQUIRED_CERT_IDENTITY, AUTH_REQUIRED_SCRAM, ErrorRespPayload, ExecPreparedReq, HelloAck,
    HelloReq, NativeFlags, NativeFrameHeader, NativeOp, OkAckPayload, PrepareAck, PrepareReq,
    TopologyHintPayload, WireColDesc, WireColType, WireValue, ZNW1_HEADER_SIZE, ZNW1_MAGIC,
    ZNW1_MAX_FRAME_BYTES, ZNW1_MAX_PAYLOAD, decode_columnar_chunk, decode_row_chunk,
    decode_znw1_chunk_meta_asm, decode_znw1_frame, decode_znw1_i64_col_sum_asm,
    encode_columnar_chunk, encode_columnar_i64_slice, encode_row_chunk, encode_znw1_frame,
};

fn assert_wire_values_bit_eq(actual: &[Vec<WireValue>], expected: &[Vec<WireValue>]) {
    assert_eq!(actual.len(), expected.len());
    for (r_idx, (row_a, row_e)) in actual.iter().zip(expected.iter()).enumerate() {
        assert_eq!(row_a.len(), row_e.len(), "row {r_idx} width mismatch");
        for (c_idx, (va, ve)) in row_a.iter().zip(row_e.iter()).enumerate() {
            match (va, ve) {
                (WireValue::Float64(fa), WireValue::Float64(fe)) => {
                    assert_eq!(
                        fa.to_bits(),
                        fe.to_bits(),
                        "f64 bit mismatch at ({r_idx}, {c_idx})"
                    );
                }
                _ => assert_eq!(va, ve, "value mismatch at ({r_idx}, {c_idx})"),
            }
        }
    }
}

#[test]
fn znw1_codec_fuzz_300() {
    let mut rng = SimRng::new(0x5A4E_5731_0000_0012);

    let mut frame_buf = vec![0u8; ZNW1_MAX_FRAME_BYTES];
    for raw_op in 1u8..=18 {
        let op = NativeOp::from_u8(raw_op).unwrap();
        let payload = format!("op_{raw_op}_payload").into_bytes();
        let hdr = NativeFrameHeader {
            magic: ZNW1_MAGIC,
            stream_id: u32::from(raw_op) * 3,
            ns_id: 100 + u32::from(raw_op),
            op: op as u8,
            flags: NativeFlags::EOS | NativeFlags::CRC32C,
            bucket_id: u16::from(raw_op),
            tx_id: 0xDEAD_BEEF_0000_0000 | u64::from(raw_op),
            payload_len: 0,
            crc32c: 0,
        };
        let n = encode_znw1_frame(&hdr, &payload, &mut frame_buf).unwrap();
        let (dec_hdr, dec_payload) = decode_znw1_frame(&frame_buf[..n]).unwrap();
        assert_eq!(dec_hdr.magic, ZNW1_MAGIC);
        assert_eq!(dec_hdr.stream_id, hdr.stream_id);
        assert_eq!(dec_hdr.ns_id, hdr.ns_id);
        assert_eq!(dec_hdr.op, raw_op);
        assert_eq!(dec_hdr.flags, hdr.flags);
        assert_eq!(dec_hdr.bucket_id, hdr.bucket_id);
        assert_eq!(dec_hdr.tx_id, hdr.tx_id);
        assert_eq!(dec_hdr.payload_len as usize, payload.len());
        assert_ne!(dec_hdr.crc32c, 0);
        assert_eq!(dec_payload, payload.as_slice());

        let ktls_hdr = NativeFrameHeader {
            flags: NativeFlags::EOS | NativeFlags::COLUMNAR,
            ..hdr
        };
        let kn = encode_znw1_frame(&ktls_hdr, &payload, &mut frame_buf).unwrap();
        let (kdec_hdr, kdec_payload) = decode_znw1_frame(&frame_buf[..kn]).unwrap();
        assert_eq!(kdec_hdr.crc32c, 0);
        assert_eq!(kdec_hdr.flags & NativeFlags::CRC32C, 0);
        assert_eq!(kdec_payload, payload.as_slice());
    }

    let oversized = vec![0xAAu8; ZNW1_MAX_PAYLOAD + 1];
    let mut big_out = vec![0u8; ZNW1_MAX_FRAME_BYTES + 64];
    let over_hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id: 1,
        ns_id: 1,
        op: NativeOp::ChunkData as u8,
        flags: NativeFlags::CRC32C,
        bucket_id: 0,
        tx_id: 0,
        payload_len: 0,
        crc32c: 0,
    };
    assert!(matches!(
        encode_znw1_frame(&over_hdr, &oversized, &mut big_out),
        Err(ZenonError::InvalidArg(_))
    ));

    let hello_req = HelloReq {
        client_version: 1,
        capabilities: 0x0F,
        user: "alice".into(),
        ns_name: "tenant_alpha".into(),
        producer_id: "dst-node-1".into(),
    };
    let mut hello_req_bytes = Vec::new();
    hello_req.encode(&mut hello_req_bytes).unwrap();
    assert_eq!(HelloReq::decode(&hello_req_bytes).unwrap(), hello_req);

    let hello_ack = HelloAck {
        server_version: 1,
        session_id: 99,
        ns_id: 7,
        max_streams: 64,
        topology_epoch: 12,
        identity_epoch: 34,
        auth_required: AUTH_REQUIRED_SCRAM,
    };
    let mut hello_ack_bytes = Vec::new();
    hello_ack.encode(&mut hello_ack_bytes).unwrap();
    assert_eq!(HelloAck::decode(&hello_ack_bytes).unwrap(), hello_ack);

    let prep_req = PrepareReq {
        sql: "SELECT id, name FROM users WHERE id = $1".into(),
    };
    let mut prep_req_bytes = Vec::new();
    prep_req.encode(&mut prep_req_bytes).unwrap();
    assert_eq!(PrepareReq::decode(&prep_req_bytes).unwrap(), prep_req);

    let prep_ack = PrepareAck {
        stmt_id: 42,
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
    let mut prep_ack_bytes = Vec::new();
    prep_ack.encode(&mut prep_ack_bytes).unwrap();
    assert_eq!(PrepareAck::decode(&prep_ack_bytes).unwrap(), prep_ack);

    let exec_req = ExecPreparedReq {
        stmt_id: 42,
        params: vec![
            WireValue::Int64(77),
            WireValue::Text("bob".into()),
            WireValue::Bytes(vec![1, 2, 3]),
            WireValue::Bool(true),
            WireValue::Float64(3.25),
            WireValue::Timestamp(1_700_000_000_000),
            WireValue::Null,
        ],
    };
    let mut exec_req_bytes = Vec::new();
    exec_req.encode(&mut exec_req_bytes).unwrap();
    assert_eq!(ExecPreparedReq::decode(&exec_req_bytes).unwrap(), exec_req);

    let topo_hint = TopologyHintPayload {
        topology_epoch: 88,
        identity_epoch: 99,
        leader_node_id: 3,
        leader_native_addr: "10.0.0.3:5433".into(),
    };
    let mut topo_hint_bytes = Vec::new();
    topo_hint.encode(&mut topo_hint_bytes).unwrap();
    assert_eq!(
        TopologyHintPayload::decode(&topo_hint_bytes).unwrap(),
        topo_hint
    );

    let err_resp = ErrorRespPayload {
        sqlstate: *b"28P01",
        code: 401,
        message: "authentication failed".into(),
    };
    let mut err_resp_bytes = Vec::new();
    err_resp.encode(&mut err_resp_bytes).unwrap();
    assert_eq!(ErrorRespPayload::decode(&err_resp_bytes).unwrap(), err_resp);

    let ok_ack = OkAckPayload {
        rows_affected: 5,
        tx_id: 1024,
        tag: "INSERT 0 5".into(),
    };
    let mut ok_ack_bytes = Vec::new();
    ok_ack.encode(&mut ok_ack_bytes).unwrap();
    assert_eq!(OkAckPayload::decode(&ok_ack_bytes).unwrap(), ok_ack);

    let sample_cols = vec![
        WireColDesc {
            name: "k".into(),
            col_type: WireColType::Int64,
        },
        WireColDesc {
            name: "flag".into(),
            col_type: WireColType::Bool,
        },
        WireColDesc {
            name: "txt".into(),
            col_type: WireColType::Text,
        },
    ];
    let sample_rows = vec![
        vec![
            WireValue::Int64(10),
            WireValue::Bool(true),
            WireValue::Text("hello".into()),
        ],
        vec![WireValue::Null, WireValue::Bool(false), WireValue::Null],
    ];
    let mut valid_row_chunk = Vec::new();
    encode_row_chunk(&sample_cols, &sample_rows, true, &mut valid_row_chunk).unwrap();
    let mut valid_col_chunk = Vec::new();
    encode_columnar_chunk(&sample_cols, &sample_rows, true, &mut valid_col_chunk).unwrap();

    let base_hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id: 7,
        ns_id: 3,
        op: NativeOp::ChunkData as u8,
        flags: NativeFlags::EOS | NativeFlags::CRC32C,
        bucket_id: 11,
        tx_id: 555,
        payload_len: 0,
        crc32c: 0,
    };
    let valid_frame_len = encode_znw1_frame(&base_hdr, &valid_row_chunk, &mut frame_buf).unwrap();
    let valid_frame = frame_buf[..valid_frame_len].to_vec();

    const FUZZ_CASES: usize = 300;
    for case in 0..FUZZ_CASES {
        match case % 12 {
            0 => {
                let mut f = valid_frame.clone();
                let pos = (rng.next_u64() as usize) % f.len();
                f[pos] ^= 1u8 << ((rng.next_u64() % 8) as u8);
                assert!(
                    matches!(decode_znw1_frame(&f), Err(ZenonError::Corruption(_))),
                    "1-bit flipped ZNW1 frame accepted in case {case}"
                );
            }
            1 => {
                let cut = (rng.next_u64() as usize) % valid_frame.len();
                assert!(
                    matches!(
                        decode_znw1_frame(&valid_frame[..cut]),
                        Err(ZenonError::Corruption(_))
                    ),
                    "truncated ZNW1 frame accepted in case {case}"
                );
            }
            2 => {
                let mut f = valid_frame.clone();
                let bad_op = if case % 24 == 2 {
                    0u8
                } else {
                    19u8 + ((rng.next_u64() % 230) as u8)
                };
                f[12] = bad_op;
                f[13] &= !NativeFlags::CRC32C;
                assert!(
                    matches!(decode_znw1_frame(&f), Err(ZenonError::Corruption(_))),
                    "invalid opcode {bad_op} accepted in case {case}"
                );
            }
            3 => {
                let mut f = valid_frame.clone();
                let too_big = (ZNW1_MAX_PAYLOAD as u32) + 1 + ((rng.next_u64() % 4096) as u32);
                f[24..28].copy_from_slice(&too_big.to_le_bytes());
                f[13] &= !NativeFlags::CRC32C;
                assert!(
                    matches!(decode_znw1_frame(&f), Err(ZenonError::Corruption(_))),
                    "oversized payload_len {too_big} accepted in case {case}"
                );
            }
            4 => {
                let mut b = valid_row_chunk.clone();
                if case % 24 == 4 {
                    let cut = (rng.next_u64() as usize) % b.len();
                    b.truncate(cut);
                } else {
                    b.push(0xFF);
                }
                assert!(
                    matches!(decode_row_chunk(&b, None), Err(ZenonError::Corruption(_))),
                    "corrupted row chunk accepted in case {case}"
                );
            }
            5 => {
                let mut b = valid_col_chunk.clone();
                if case % 24 == 5 {
                    let cut = (rng.next_u64() as usize) % b.len();
                    b.truncate(cut);
                } else {
                    b.push(0xAA);
                }
                assert!(
                    matches!(
                        decode_columnar_chunk(&b, None),
                        Err(ZenonError::Corruption(_))
                    ),
                    "corrupted columnar chunk accepted in case {case}"
                );
            }
            6 => {
                let mut b = hello_req_bytes.clone();
                if case % 24 == 6 {
                    b.truncate((rng.next_u64() as usize) % b.len());
                } else {
                    b.push(0x00);
                }
                assert!(matches!(
                    HelloReq::decode(&b),
                    Err(ZenonError::Corruption(_))
                ));
            }
            7 => {
                let mut b = hello_ack_bytes.clone();
                if case % 24 == 7 {
                    b.truncate((rng.next_u64() as usize) % b.len());
                } else {
                    b[32] = AUTH_REQUIRED_CERT_IDENTITY + 1 + ((rng.next_u64() % 200) as u8);
                }
                assert!(matches!(
                    HelloAck::decode(&b),
                    Err(ZenonError::Corruption(_))
                ));
            }
            8 => {
                let mut b = prep_req_bytes.clone();
                if case % 24 == 8 {
                    b.truncate((rng.next_u64() as usize) % b.len());
                } else {
                    b.push(0xFF);
                }
                assert!(matches!(
                    PrepareReq::decode(&b),
                    Err(ZenonError::Corruption(_))
                ));
            }
            9 => {
                let mut b = prep_ack_bytes.clone();
                if case % 24 == 9 {
                    b.truncate((rng.next_u64() as usize) % b.len());
                } else {
                    b.push(0x7F);
                }
                assert!(matches!(
                    PrepareAck::decode(&b),
                    Err(ZenonError::Corruption(_))
                ));
            }
            10 => {
                let mut b = exec_req_bytes.clone();
                if case % 24 == 10 {
                    b.truncate((rng.next_u64() as usize) % b.len());
                } else {
                    b[6] = 99;
                }
                assert!(matches!(
                    ExecPreparedReq::decode(&b),
                    Err(ZenonError::Corruption(_))
                ));
            }
            _ => {
                let mut t = topo_hint_bytes.clone();
                t.truncate((rng.next_u64() as usize) % t.len());
                assert!(matches!(
                    TopologyHintPayload::decode(&t),
                    Err(ZenonError::Corruption(_))
                ));

                let mut e = err_resp_bytes.clone();
                e.truncate((rng.next_u64() as usize) % e.len());
                assert!(matches!(
                    ErrorRespPayload::decode(&e),
                    Err(ZenonError::Corruption(_))
                ));

                let mut o = ok_ack_bytes.clone();
                o.truncate((rng.next_u64() as usize) % o.len());
                assert!(matches!(
                    OkAckPayload::decode(&o),
                    Err(ZenonError::Corruption(_))
                ));
            }
        }
    }

    assert_eq!(std::mem::size_of::<NativeFrameHeader>(), ZNW1_HEADER_SIZE);
    println!(
        "[phase12_znw1_fuzz] fuzz_cases={FUZZ_CASES} ops_verified=18 header_bytes={ZNW1_HEADER_SIZE}"
    );
}

#[test]
fn row_vs_columnar_200() {
    const SEEDS: u64 = 200;

    let col_types = [
        WireColType::Bool,
        WireColType::Int64,
        WireColType::Float64,
        WireColType::Text,
        WireColType::Bytes,
        WireColType::Timestamp,
    ];

    let mut total_rows_verified = 0u64;
    let mut total_cells_verified = 0u64;

    for seed in 0..SEEDS {
        let mut rng = SimRng::new(0x5A4E_5700_0000_0000 ^ seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let col_count = 1 + ((rng.next_u64() as usize) % 7);
        let row_count = (rng.next_u64() as usize) % 65;

        let mut cols = Vec::with_capacity(col_count);
        cols.push(WireColDesc {
            name: "c0_i64".into(),
            col_type: WireColType::Int64,
        });
        for c in 1..col_count {
            let ct = col_types[(rng.next_u64() as usize) % col_types.len()];
            cols.push(WireColDesc {
                name: format!("c{c}_{:?}", ct),
                col_type: ct,
            });
        }

        let null_mode = seed % 4;
        let mut rows = Vec::with_capacity(row_count);
        let mut oracle_col0_sum = 0i64;
        let mut col0_vals = Vec::with_capacity(row_count);
        let mut col0_bitmap = vec![0u8; row_count.div_ceil(8)];

        for r in 0..row_count {
            let mut row = Vec::with_capacity(col_count);
            for (c, col) in cols.iter().enumerate() {
                let is_null = match null_mode {
                    0 => false,
                    1 => true,
                    _ => rng.next_u64().is_multiple_of(4),
                };
                if is_null {
                    row.push(WireValue::Null);
                    if c == 0 {
                        col0_vals.push(0i64);
                        col0_bitmap[r >> 3] |= 1u8 << (r & 7);
                    }
                    continue;
                }
                let val = match col.col_type {
                    WireColType::Null => WireValue::Null,
                    WireColType::Bool => WireValue::Bool((rng.next_u64() & 1) == 1),
                    WireColType::Int64 => {
                        let v = (rng.next_u64() as i64) >> 16;
                        if c == 0 {
                            oracle_col0_sum = oracle_col0_sum.wrapping_add(v);
                            col0_vals.push(v);
                        }
                        WireValue::Int64(v)
                    }
                    WireColType::Float64 => {
                        let raw = ((rng.next_u64() as i64) >> 32) as f64;
                        let v = if (rng.next_u64() & 7) == 0 {
                            -0.0f64
                        } else {
                            raw * 0.125
                        };
                        WireValue::Float64(v)
                    }
                    WireColType::Text => {
                        let len = (rng.next_u64() as usize) % 24;
                        let mut s = String::with_capacity(len);
                        for _ in 0..len {
                            let ch = (b'a' + (rng.next_u64() % 26) as u8) as char;
                            s.push(ch);
                        }
                        WireValue::Text(s)
                    }
                    WireColType::Bytes => {
                        let len = (rng.next_u64() as usize) % 24;
                        let mut b = Vec::with_capacity(len);
                        for _ in 0..len {
                            b.push((rng.next_u64() & 0xFF) as u8);
                        }
                        WireValue::Bytes(b)
                    }
                    WireColType::Timestamp => WireValue::Timestamp(rng.next_u64() as i64),
                    WireColType::Uuid => {
                        let mut b = [0u8; 16];
                        b[..8].copy_from_slice(&rng.next_u64().to_le_bytes());
                        b[8..].copy_from_slice(&rng.next_u64().to_le_bytes());
                        WireValue::Uuid(b)
                    }
                    WireColType::Ulid => {
                        let mut b = [0u8; 16];
                        b[..8].copy_from_slice(&rng.next_u64().to_le_bytes());
                        b[8..].copy_from_slice(&rng.next_u64().to_le_bytes());
                        WireValue::Ulid(b)
                    }
                    WireColType::Decimal64 => WireValue::Decimal64 {
                        val: rng.next_u64() as i64,
                        scale: 2,
                    },
                    WireColType::Decimal128 => {
                        let mut b = [0u8; 16];
                        b[..8].copy_from_slice(&rng.next_u64().to_le_bytes());
                        b[8..].copy_from_slice(&rng.next_u64().to_le_bytes());
                        WireValue::Decimal128 { raw: b, scale: 6 }
                    }
                };
                row.push(val);
            }
            rows.push(row);
        }

        for include_schema in [true, false] {
            let hint = if include_schema {
                None
            } else {
                Some(cols.as_slice())
            };

            let mut row_bytes = Vec::new();
            encode_row_chunk(&cols, &rows, include_schema, &mut row_bytes).unwrap();
            assert_eq!(
                decode_znw1_chunk_meta_asm(&row_bytes),
                Some((cols.len() as u16, rows.len() as u32, include_schema))
            );
            let (dec_row_cols, dec_row_vals) = decode_row_chunk(&row_bytes, hint).unwrap();
            assert_eq!(dec_row_cols, cols);
            assert_wire_values_bit_eq(&dec_row_vals, &rows);

            let mut col_bytes = Vec::new();
            encode_columnar_chunk(&cols, &rows, include_schema, &mut col_bytes).unwrap();
            assert_eq!(
                decode_znw1_chunk_meta_asm(&col_bytes),
                Some((cols.len() as u16, rows.len() as u32, include_schema))
            );
            let (dec_col_cols, dec_col_vals) = decode_columnar_chunk(&col_bytes, hint).unwrap();
            assert_eq!(dec_col_cols, cols);
            assert_wire_values_bit_eq(&dec_col_vals, &rows);
            assert_wire_values_bit_eq(&dec_row_vals, &dec_col_vals);

            assert_eq!(
                decode_znw1_i64_col_sum_asm(&col_bytes),
                Some(oracle_col0_sum)
            );
        }

        let bm_opt = if null_mode == 0 {
            None
        } else {
            Some(col0_bitmap.as_slice())
        };
        let mut slice_chunk = Vec::new();
        encode_columnar_i64_slice("c0_i64", &col0_vals, bm_opt, true, &mut slice_chunk).unwrap();
        assert_eq!(
            decode_znw1_i64_col_sum_asm(&slice_chunk),
            Some(oracle_col0_sum)
        );
        let (s_cols, s_rows) = decode_columnar_chunk(&slice_chunk, None).unwrap();
        assert_eq!(s_cols.len(), 1);
        assert_eq!(s_rows.len(), row_count);
        for (r, row) in s_rows.iter().enumerate() {
            assert_eq!(row[0], rows[r][0]);
        }

        total_rows_verified += row_count as u64;
        total_cells_verified += (row_count * col_count) as u64;
    }

    println!(
        "[phase12_row_vs_col_dst] seeds={SEEDS} rows_verified={total_rows_verified} cells_verified={total_cells_verified}"
    );
}
