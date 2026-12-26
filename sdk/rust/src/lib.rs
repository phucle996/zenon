pub mod config;
pub mod conn;
pub mod pool;
pub mod result;
pub mod router;
pub mod stream;

pub use config::ClientConfig;
pub use conn::{BoxWatchHandle, NativeStream, PreparedStmtInfo, ZenonConn};
pub use pool::{PreparedStmt, ZenonPool, ZenonTx};
pub use result::{QueryResult, RawChunk, decode_raw_chunk, decode_raw_chunks};
pub use router::{ClusterRouter, NodeRouteSlot, ShardRouteSlot, backoff_with_full_jitter_ms};
pub use stream::{
    ListenStream, NotifyFrame, WatchFrame, WatchOpenOptions, WatchOpenOutcome, WatchStream,
};
pub use zenon_core::{Result, ZenonError};
pub use zenon_stream::{CommitOpKind, WireNotifyPush, WireWatchEvent, WireWatchGap};
pub use zenon_transport::{
    BoxEventPayload, MetaBoxRoute, MetaNodeInfo, MetaShardInfo, MetaTableRoute,
    MetadataRespPayload, WireColDesc, WireColType, WireValue,
};

pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::thread;

    use zenon_identity::{ScramCredentials, ScramServer};
    use zenon_transport::{
        AUTH_REQUIRED_NONE, AUTH_REQUIRED_SCRAM, ExecPreparedReq, HelloAck, HelloReq, NativeFlags,
        NativeFrameHeader, NativeOp, OkAckPayload, PrepareAck, PrepareReq, TopologyHintPayload,
        ZNW1_HEADER_SIZE, ZNW1_MAGIC, ZNW1_MAX_FRAME_BYTES, decode_znw1_frame,
        decode_znw1_header_asm, encode_columnar_chunk, encode_row_chunk, encode_znw1_frame,
    };

    use super::*;

    fn read_frame(stream: &mut TcpStream) -> Option<(NativeFrameHeader, Vec<u8>)> {
        let mut hdr_buf = [0u8; ZNW1_HEADER_SIZE];
        if stream.read_exact(&mut hdr_buf).is_err() {
            return None;
        }
        let hdr = decode_znw1_header_asm(&hdr_buf)?;
        let mut full = vec![0u8; ZNW1_HEADER_SIZE + hdr.payload_len as usize];
        full[..ZNW1_HEADER_SIZE].copy_from_slice(&hdr_buf);
        if hdr.payload_len > 0 && stream.read_exact(&mut full[ZNW1_HEADER_SIZE..]).is_err() {
            return None;
        }
        let (dec, payload) = decode_znw1_frame(&full).ok()?;
        Some((dec, payload.to_vec()))
    }

    fn write_frame(
        stream: &mut TcpStream,
        stream_id: u32,
        ns_id: u32,
        op: NativeOp,
        flags: u8,
        tx_id: u64,
        payload: &[u8],
    ) {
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
        let mut out = vec![0u8; ZNW1_MAX_FRAME_BYTES];
        let n = encode_znw1_frame(&hdr, payload, &mut out).unwrap();
        stream.write_all(&out[..n]).unwrap();
        stream.flush().unwrap();
    }

    #[test]
    fn znw1_client_roundtrip_tx_drop_and_topology_hint() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let rolled_back = Arc::new(AtomicBool::new(false));
        let rollback_flag = Arc::clone(&rolled_back);
        let leader2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let leader2_addr = leader2.local_addr().unwrap().to_string();
        let leader2_hits = Arc::new(AtomicU32::new(0));
        let leader2_hits_srv = Arc::clone(&leader2_hits);
        let leader2_addr_for_hint = leader2_addr.clone();

        let h2 = thread::spawn(move || {
            let (mut s, _) = leader2.accept().unwrap();
            let (hdr, body) = read_frame(&mut s).unwrap();
            assert_eq!(hdr.op, NativeOp::Hello as u8);
            let _ = HelloReq::decode(&body).unwrap();
            let mut buf = Vec::new();
            HelloAck {
                server_version: 1,
                session_id: 202,
                ns_id: 7,
                max_streams: 64,
                topology_epoch: 5,
                identity_epoch: 2,
                auth_required: AUTH_REQUIRED_NONE,
            }
            .encode(&mut buf)
            .unwrap();
            write_frame(&mut s, 0, 7, NativeOp::Hello, NativeFlags::EOS, 0, &buf);

            while let Some((req_hdr, _)) = read_frame(&mut s) {
                if req_hdr.op == NativeOp::Ping as u8 {
                    leader2_hits_srv.fetch_add(1, Ordering::AcqRel);
                    write_frame(&mut s, 0, 7, NativeOp::OkAck, NativeFlags::EOS, 0, &[]);
                } else if req_hdr.op == NativeOp::Close as u8 {
                    break;
                }
            }
        });

        let h1 = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let (hdr, body) = read_frame(&mut s).unwrap();
            assert_eq!(hdr.op, NativeOp::Hello as u8);
            let hello = HelloReq::decode(&body).unwrap();
            assert_eq!(hello.user, "alice");
            assert_eq!(hello.ns_name, "billing");

            let creds = ScramCredentials::from_password_random_salt("pw123", 4096).unwrap();
            let mut scram_srv = ScramServer::new(creds);

            let mut ack_buf = Vec::new();
            HelloAck {
                server_version: 1,
                session_id: 101,
                ns_id: 7,
                max_streams: 64,
                topology_epoch: 1,
                identity_epoch: 1,
                auth_required: AUTH_REQUIRED_SCRAM,
            }
            .encode(&mut ack_buf)
            .unwrap();
            write_frame(&mut s, 0, 7, NativeOp::Hello, NativeFlags::EOS, 0, &ack_buf);

            let (a1_hdr, a1_body) = read_frame(&mut s).unwrap();
            assert_eq!(a1_hdr.op, NativeOp::AuthScramStart as u8);
            let server_first = scram_srv.handle_client_first(&a1_body).unwrap();
            write_frame(
                &mut s,
                0,
                7,
                NativeOp::AuthScramContinue,
                NativeFlags::EOS,
                0,
                server_first.as_bytes(),
            );

            let (a2_hdr, a2_body) = read_frame(&mut s).unwrap();
            assert_eq!(a2_hdr.op, NativeOp::AuthScramContinue as u8);
            let server_final = scram_srv.handle_client_final(&a2_body).unwrap();
            write_frame(
                &mut s,
                0,
                7,
                NativeOp::AuthScramContinue,
                NativeFlags::EOS,
                0,
                server_final.as_bytes(),
            );

            let cols = vec![
                WireColDesc {
                    name: "id".into(),
                    col_type: WireColType::Int64,
                },
                WireColDesc {
                    name: "name".into(),
                    col_type: WireColType::Text,
                },
            ];

            while let Some((req_hdr, req_body)) = read_frame(&mut s) {
                match NativeOp::from_u8(req_hdr.op).unwrap() {
                    NativeOp::Ping => {
                        write_frame(&mut s, 0, 7, NativeOp::OkAck, NativeFlags::EOS, 0, &[]);
                    }
                    NativeOp::Query => {
                        let sql = std::str::from_utf8(&req_body).unwrap();
                        if sql == "SELECT ROW" {
                            let mut chunk = Vec::new();
                            encode_row_chunk(
                                &cols,
                                &[vec![WireValue::Int64(1), WireValue::Text("a".into())]],
                                true,
                                &mut chunk,
                            )
                            .unwrap();
                            write_frame(
                                &mut s,
                                req_hdr.stream_id,
                                7,
                                NativeOp::ChunkData,
                                NativeFlags::EOS,
                                req_hdr.tx_id,
                                &chunk,
                            );
                        } else if sql == "SELECT COL" {
                            let mut chunk = Vec::new();
                            encode_columnar_chunk(
                                &cols,
                                &[
                                    vec![WireValue::Int64(2), WireValue::Text("b".into())],
                                    vec![WireValue::Null, WireValue::Text("c".into())],
                                ],
                                true,
                                &mut chunk,
                            )
                            .unwrap();
                            write_frame(
                                &mut s,
                                req_hdr.stream_id,
                                7,
                                NativeOp::ChunkData,
                                NativeFlags::EOS | NativeFlags::COLUMNAR,
                                req_hdr.tx_id,
                                &chunk,
                            );
                        } else if sql == "TRIGGER HINT" {
                            let mut hint = Vec::new();
                            TopologyHintPayload {
                                topology_epoch: 5,
                                identity_epoch: 2,
                                leader_node_id: 2,
                                leader_native_addr: leader2_addr_for_hint.clone(),
                            }
                            .encode(&mut hint)
                            .unwrap();
                            write_frame(
                                &mut s,
                                0,
                                7,
                                NativeOp::TopologyHint,
                                NativeFlags::EOS,
                                0,
                                &hint,
                            );
                            let mut ok = Vec::new();
                            OkAckPayload {
                                rows_affected: 1,
                                tx_id: 0,
                                tag: "UPDATE 1".into(),
                            }
                            .encode(&mut ok)
                            .unwrap();
                            write_frame(
                                &mut s,
                                req_hdr.stream_id,
                                7,
                                NativeOp::OkAck,
                                NativeFlags::EOS,
                                0,
                                &ok,
                            );
                        }
                    }
                    NativeOp::Prepare => {
                        let req = PrepareReq::decode(&req_body).unwrap();
                        assert_eq!(req.sql, "SELECT id, name FROM t WHERE id = $1");
                        let mut ack = Vec::new();
                        PrepareAck {
                            stmt_id: 99,
                            param_count: 1,
                            columns: cols.clone(),
                        }
                        .encode(&mut ack)
                        .unwrap();
                        write_frame(
                            &mut s,
                            req_hdr.stream_id,
                            7,
                            NativeOp::Prepare,
                            NativeFlags::EOS,
                            0,
                            &ack,
                        );
                    }
                    NativeOp::ExecPrepared => {
                        let req = ExecPreparedReq::decode(&req_body).unwrap();
                        assert_eq!(req.stmt_id, 99);
                        let id_val = match req.params[0] {
                            WireValue::Int64(v) => v,
                            _ => panic!("expected i64 param"),
                        };
                        let mut chunk = Vec::new();
                        encode_row_chunk(
                            &cols,
                            &[vec![
                                WireValue::Int64(id_val),
                                WireValue::Text("hit".into()),
                            ]],
                            true,
                            &mut chunk,
                        )
                        .unwrap();
                        write_frame(
                            &mut s,
                            req_hdr.stream_id,
                            7,
                            NativeOp::ChunkData,
                            NativeFlags::EOS,
                            req_hdr.tx_id,
                            &chunk,
                        );
                    }
                    NativeOp::BeginTx => {
                        let mut ok = Vec::new();
                        OkAckPayload {
                            rows_affected: 0,
                            tx_id: 777,
                            tag: "BEGIN".into(),
                        }
                        .encode(&mut ok)
                        .unwrap();
                        write_frame(
                            &mut s,
                            req_hdr.stream_id,
                            7,
                            NativeOp::OkAck,
                            NativeFlags::EOS,
                            777,
                            &ok,
                        );
                    }
                    NativeOp::RollbackTx => {
                        assert_eq!(req_hdr.tx_id, 777);
                        rollback_flag.store(true, Ordering::Release);
                        write_frame(
                            &mut s,
                            req_hdr.stream_id,
                            7,
                            NativeOp::OkAck,
                            NativeFlags::EOS,
                            0,
                            &[],
                        );
                    }
                    NativeOp::FetchMetadata => {
                        let req = zenon_transport::FetchMetadataReq::decode(&req_body).unwrap();
                        assert!(!req.producer_id.is_empty());
                        let mut resp_bytes = Vec::new();
                        MetadataRespPayload {
                            topology_epoch: 1,
                            ns_id: 7,
                            shards_count: 4,
                            replicas: 3,
                            nodes: vec![MetaNodeInfo {
                                node_id: 1,
                                alive: true,
                                client_addr: addr.to_string(),
                            }],
                            shards: (0..4)
                                .map(|s| MetaShardInfo {
                                    shard_idx: s,
                                    leader_node: 1,
                                    writer_lane: (s & 1) as u8,
                                    replicas: vec![1],
                                })
                                .collect(),
                            tables: Vec::new(),
                            boxes: Vec::new(),
                        }
                        .encode(&mut resp_bytes)
                        .unwrap();
                        write_frame(
                            &mut s,
                            req_hdr.stream_id,
                            7,
                            NativeOp::MetadataResp,
                            NativeFlags::EOS,
                            0,
                            &resp_bytes,
                        );
                    }
                    NativeOp::Close => break,
                    other => panic!("unexpected op {other:?}"),
                }
            }
        });

        let missing_pid = ClientConfig {
            addr: addr.to_string(),
            ns_name: "billing".into(),
            user: "alice".into(),
            password: Some("pw123".into()),
            ..ClientConfig::default()
        };
        assert!(matches!(
            ZenonConn::connect(&missing_pid),
            Err(ZenonError::InvalidArg(_))
        ));
        assert!(matches!(
            ZenonPool::connect(missing_pid),
            Err(ZenonError::InvalidArg(_))
        ));

        let cfg = ClientConfig {
            addr: addr.to_string(),
            ns_name: "billing".into(),
            user: "alice".into(),
            password: Some("pw123".into()),
            producer_id: "rust-sdk-test".into(),
            ..ClientConfig::default()
        };
        let pool = ZenonPool::connect(cfg).unwrap();
        assert_eq!(pool.producer_id(), "rust-sdk-test");
        pool.ping().unwrap();

        let r1 = pool.query("SELECT ROW").unwrap();
        assert_eq!(r1.get_i64(0, 0).unwrap(), Some(1));
        assert_eq!(r1.get_str(0, 1).unwrap().as_deref(), Some("a"));
        assert_eq!(r1.raw_chunks.len(), 1);
        assert!(!r1.raw_chunks[0].is_columnar);

        let r2 = pool.query("SELECT COL").unwrap();
        assert_eq!(r2.get_i64(0, 0).unwrap(), Some(2));
        assert!(r2.is_null(1, 0).unwrap());
        assert_eq!(r2.get_str(1, 1).unwrap().as_deref(), Some("c"));
        assert!(r2.raw_chunks[0].is_columnar);

        let stmt = pool
            .prepare("SELECT id, name FROM t WHERE id = $1")
            .unwrap();
        assert_eq!(stmt.stmt_id, 99);
        let r3 = pool.exec_prepared(&stmt, &[WireValue::Int64(42)]).unwrap();
        assert_eq!(r3.get_i64(0, 0).unwrap(), Some(42));
        assert_eq!(r3.get_str(0, 1).unwrap().as_deref(), Some("hit"));

        {
            let mut tx = pool.begin_tx().unwrap();
            assert_eq!(tx.tx_id, 777);
            let _ = tx.query("SELECT ROW").unwrap();
        }
        assert!(rolled_back.load(Ordering::Acquire));

        let r_hint = pool.query("TRIGGER HINT").unwrap();
        assert_eq!(r_hint.rows_affected, 1);
        assert_eq!(r_hint.tag, "UPDATE 1");
        assert_eq!(pool.topology_epoch(), 5);
        assert_eq!(pool.identity_epoch(), 2);
        assert_eq!(pool.active_addr(), leader2_addr);

        pool.ping().unwrap();
        assert_eq!(leader2_hits.load(Ordering::Acquire), 1);

        pool.close();
        h1.join().unwrap();
        h2.join().unwrap();
    }

    #[test]
    fn uuid_ulid_result_accessors() {
        let u = zenon_core::Uuid7Gen::next_id();
        let l = zenon_core::UlidGen::next_id();
        let cols = vec![
            WireColDesc {
                name: "u".into(),
                col_type: WireColType::Uuid,
            },
            WireColDesc {
                name: "l".into(),
                col_type: WireColType::Ulid,
            },
        ];
        let rows = vec![
            vec![WireValue::Uuid(u), WireValue::Ulid(l)],
            vec![WireValue::Null, WireValue::Null],
        ];
        let mut raw = Vec::new();
        encode_columnar_chunk(&cols, &rows, true, &mut raw).unwrap();
        let (dec_cols, dec_rows) = decode_raw_chunk(
            &RawChunk {
                bytes: raw,
                is_columnar: true,
            },
            None,
        )
        .unwrap();
        let res = QueryResult {
            columns: dec_cols,
            rows: dec_rows,
            rows_affected: 2,
            tag: "SELECT 2".into(),
            raw_chunks: Vec::new(),
        };
        assert_eq!(res.get_uuid(0, 0).unwrap(), Some(u));
        assert_eq!(res.get_ulid(0, 1).unwrap(), Some(l));
        assert_eq!(res.get_bytes(0, 0).unwrap(), Some(&u[..]));
        assert_eq!(res.get_bytes(0, 1).unwrap(), Some(&l[..]));
        assert_eq!(
            res.get_str(0, 0).unwrap().as_deref(),
            Some(zenon_core::format_uuid_string(&u).as_str())
        );
        assert_eq!(
            res.get_str(0, 1).unwrap().as_deref(),
            Some(zenon_core::format_ulid_string(&l).as_str())
        );
        assert_eq!(res.get_uuid(1, 0).unwrap(), None);
        assert_eq!(res.get_ulid(1, 1).unwrap(), None);
        assert!(res.get_uuid(0, 1).is_err());
        assert!(res.get_ulid(0, 0).is_err());
    }
}
