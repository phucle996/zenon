pub mod native;
pub mod proto;
pub mod rdma;
pub mod sock;
pub mod uds;
pub mod xdp;

pub use native::*;
pub use proto::{
    ChunkTransport, L4_REQ_HEADER_SIZE, L4_REQ_MAGIC, L4_REQ_MAX_PAYLOAD, L4ReqHeader, L4ReqOp,
    decode_l4_auth_payload, decode_l4_req, encode_l4_auth_payload, encode_l4_req,
};
pub use rdma::{
    QpState, RdmaCompletion, RdmaMemoryRegion, RdmaQueuePair, RdmaWorkReq, open_hardware_device,
};
pub use sock::{SockChunkLink, SockListener, SockZcEngine, tune_accepted_socket};
pub use uds::{
    CtlFrameHeader, CtlOp, CtlStatus, UDS_CTL_HEADER_SIZE, UDS_CTL_MAGIC, UDS_CTL_MAX_PAYLOAD,
    UdsClient, UdsListener, UdsPeerCred, decode_ctl_frame, encode_ctl_frame, peer_cred,
    read_ctl_frame, write_ctl_frame,
};
pub use xdp::{
    SteerAction, XDP_FRAME_SIZE, XDP_FRAMES_PER_CHUNK, XdpBucketSteerer, XdpDesc, XdpUmemArena,
    open_af_xdp_socket,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::thread;

    use zenon_core::{
        CoreId, RowLockMode, RowLockPolicy, SelectedSockIoPath, ZenonError, bootstrap_probe,
    };
    use zenon_pool::{
        PoolConfig, PoolMode, PoolableResource, TargetRole, ZenonPoolKey, ZenonPoolManager,
    };
    use zenon_worker::{
        CHUNK_FLAG_EOS_OK, CHUNK_FLAG_PRIORITY_OLTP, CHUNK_HEADER_SIZE, CHUNK_SLOT_BYTES,
        IsolatedWorkerArena, encode_chunk_frame,
    };

    use super::*;

    fn accept_loop(listener: &SockListener) -> SockChunkLink {
        loop {
            if let Some((fd, peer)) = listener.accept_nonblocking().unwrap() {
                return SockChunkLink::from_accepted(fd, peer, 1_000);
            }
            thread::yield_now();
        }
    }

    #[test]
    fn l4_req_and_sock_chunk_roundtrip() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let listener = SockListener::bind_reuseport(bind_addr, 128).unwrap();
        let server_addr = listener.local_addr();

        let server = thread::spawn(move || {
            let mut link = accept_loop(&listener);
            let mut engine = SockZcEngine::new();
            assert_eq!(engine.io_path(), SelectedSockIoPath::IoUringSendZc);
            let mut req_slot = vec![0u8; CHUNK_SLOT_BYTES];
            let (hdr, req_len) = link.recv_l4_req(&mut req_slot).unwrap();
            assert_eq!(hdr.req_id, 42);
            assert_eq!(hdr.bucket_id, 13);
            assert_eq!(hdr.tenant_id, 5);
            assert_eq!(hdr.op, L4ReqOp::SqlQuery as u8);
            assert_eq!(&req_slot[L4_REQ_HEADER_SIZE..req_len], b"SELECT 1");

            let payload = vec![0xABu8; 4096];
            let mut chunk_slot = vec![0u8; CHUNK_SLOT_BYTES];
            let chunk_len = encode_chunk_frame(
                hdr.req_id,
                0,
                CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP,
                &payload,
                &mut chunk_slot,
            )
            .unwrap();
            link.send_chunk_zc(&mut engine, &chunk_slot[..chunk_len])
                .unwrap();

            let mut fallback = SockZcEngine::new_posix_fallback();
            assert_eq!(fallback.io_path(), SelectedSockIoPath::PosixSend);
            let chunk_len2 = encode_chunk_frame(
                hdr.req_id,
                1,
                CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP,
                &payload,
                &mut chunk_slot,
            )
            .unwrap();
            link.send_chunk_zc(&mut fallback, &chunk_slot[..chunk_len2])
                .unwrap();
        });

        let mut client = SockChunkLink::connect(server_addr, 1_000).unwrap();
        let mut req_buf = vec![0u8; CHUNK_SLOT_BYTES];
        let req_len =
            encode_l4_req(42, 13, 5, L4ReqOp::SqlQuery, b"SELECT 1", &mut req_buf).unwrap();
        let (decoded_hdr, decoded_payload) = decode_l4_req(&req_buf[..req_len]).unwrap();
        assert_eq!(decoded_hdr.req_id, 42);
        assert_eq!(decoded_payload, b"SELECT 1");
        client.send_l4_req(&req_buf[..req_len]).unwrap();

        let mut resp_slot = vec![0u8; CHUNK_SLOT_BYTES];
        let (chunk_hdr, frame_len) = client.recv_chunk_frame(&mut resp_slot).unwrap();
        assert_eq!(chunk_hdr.req_id, 42);
        assert_eq!(chunk_hdr.chunk_seq, 0);
        assert_eq!(
            chunk_hdr.flags,
            CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP
        );
        assert_eq!(chunk_hdr.payload_len, 4096);
        assert_eq!(frame_len, CHUNK_HEADER_SIZE + 4096);
        assert!(
            resp_slot[CHUNK_HEADER_SIZE..frame_len]
                .iter()
                .all(|&b| b == 0xAB)
        );

        let (chunk_hdr2, frame_len2) = client.recv_chunk_frame(&mut resp_slot).unwrap();
        assert_eq!(chunk_hdr2.req_id, 42);
        assert_eq!(chunk_hdr2.chunk_seq, 1);
        assert_eq!(frame_len2, CHUNK_HEADER_SIZE + 4096);
        assert!(
            resp_slot[CHUNK_HEADER_SIZE..frame_len2]
                .iter()
                .all(|&b| b == 0xAB)
        );

        server.join().unwrap();
    }

    #[test]
    fn sock_chunk_link_in_zenon_pool() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let listener = SockListener::bind_reuseport(bind_addr, 128).unwrap();
        let server_addr = listener.local_addr();

        let server = thread::spawn(move || {
            let _c1 = accept_loop(&listener);
            let _c2 = accept_loop(&listener);
            thread::sleep(std::time::Duration::from_millis(50));
        });

        let mgr = ZenonPoolManager::<SockChunkLink>::new(2, PoolConfig::default());
        let key = ZenonPoolKey::new(1, 0, TargetRole::Leader, PoolMode::Transaction, 3, 1, 1);

        let link1 = SockChunkLink::connect(server_addr, 1_000).unwrap();
        let link2 = SockChunkLink::connect(server_addr, 1_000).unwrap();
        assert!(link1.is_healthy() && link1.is_tx_clean());

        assert!(mgr.prewarm_to_lane(0, key, link1));
        {
            let lease = mgr.acquire_tx(0, &key, 1_100).unwrap().unwrap();
            assert_eq!(lease.peer_addr(), server_addr);
            assert!(lease.is_healthy());
        }
        assert_eq!(mgr.stats().idle_conns, 1);

        mgr.register_peer_conn(0, key, link2, 1_000).unwrap();
        {
            let stream_lease = mgr.acquire_peer_stream(0, &key).unwrap().unwrap();
            assert_eq!(stream_lease.active_streams(), 1);
        }
        assert_eq!(mgr.stats().mux_conns, 1);

        server.join().unwrap();
    }

    #[test]
    fn rdma_mr_slot_math_and_qp_state_machine() {
        let arena = IsolatedWorkerArena::new(4, 4096).unwrap();
        let mr = RdmaMemoryRegion::from_worker_arena(&arena, 0x1111, 0x2222).unwrap();
        assert_eq!(mr.base_addr, arena.base_ptr() as u64);
        assert_eq!(mr.len, arena.usable_bytes());
        assert_eq!(mr.slot_count, 4);
        assert_eq!(mr.slot_raddr(0).unwrap(), mr.base_addr);
        assert_eq!(mr.slot_raddr(3).unwrap(), mr.base_addr + 3 * 32_768);
        assert!(matches!(mr.slot_raddr(4), Err(ZenonError::InvalidArg(_))));

        let mut qp = RdmaQueuePair::new(101, mr, 4, 1_000);
        assert_eq!(qp.state(), QpState::Reset);
        assert!(!qp.is_healthy());
        assert!(matches!(
            qp.transition_to_rtr(202),
            Err(ZenonError::InvalidArg(_))
        ));

        qp.transition_to_init(1).unwrap();
        assert_eq!(qp.state(), QpState::Init);
        qp.transition_to_rtr(202).unwrap();
        assert_eq!(qp.state(), QpState::Rtr);
        qp.transition_to_rts().unwrap();
        assert_eq!(qp.state(), QpState::Rts);
        assert!(qp.is_healthy() && qp.is_tx_clean());

        let raddr = mr.slot_raddr(1).unwrap();
        let wr_id = qp
            .post_work_req(RdmaWorkReq::WriteImm {
                local_slot: 0,
                len: 4096,
                remote_addr: raddr,
                rkey: mr.rkey,
                imm_data: 0xDEAD_BEEF,
            })
            .unwrap();
        assert!(!qp.is_tx_clean());
        let cqe = qp.poll_completion().unwrap();
        assert_eq!(cqe.wr_id, wr_id);
        assert_eq!(cqe.local_slot, 0);
        assert_eq!(cqe.bytes_transferred, 4096);
        assert_eq!(cqe.imm_data, Some(0xDEAD_BEEF));
        assert!(qp.is_tx_clean());

        qp.close();
        assert_eq!(qp.state(), QpState::Error);
        assert!(!qp.is_healthy());

        let profile = bootstrap_probe().unwrap();
        if profile.net.rdma_devices.is_empty() {
            assert!(matches!(
                open_hardware_device(),
                Err(ZenonError::KernelUnsupported(_))
            ));
        } else {
            assert!(open_hardware_device().is_ok());
        }
    }

    #[test]
    fn xdp_umem_8x4k_and_bucket_steerer() {
        let mut umem = XdpUmemArena::new(2).unwrap();
        assert_eq!(umem.chunk_slot_count(), 2);
        assert_eq!(umem.frame_count(), 16);
        assert_eq!(umem.populate_fill_ring(), 16);
        assert_eq!(umem.fill_ring().len(), 16);

        let f0 = umem.frame_addr(0, 0).unwrap();
        let f7 = umem.frame_addr(0, 7).unwrap();
        let s1_f0 = umem.frame_addr(1, 0).unwrap();
        assert_eq!(f0, 0);
        assert_eq!(f7, 7 * 4096);
        assert_eq!(s1_f0, 32_768);

        let slot0 = umem.chunk_slot_mut(0).unwrap();
        slot0[0..4].copy_from_slice(&[1, 2, 3, 4]);
        let desc = umem.fill_ring().try_pop().unwrap();
        assert_eq!(desc.addr, 0);
        assert_eq!(&umem.frame_slice(desc).unwrap()[0..4], &[1, 2, 3, 4]);

        assert!(umem.tx_ring().try_push(desc).is_ok());
        assert_eq!(umem.tx_ring().try_pop(), Some(desc));
        assert!(umem.comp_ring().try_push(desc).is_ok());
        assert_eq!(umem.comp_ring().try_pop(), Some(desc));
        assert!(umem.rx_ring().try_push(desc).is_ok());
        assert_eq!(umem.rx_ring().try_pop(), Some(desc));

        let profile = bootstrap_probe().unwrap();
        if !profile.net.af_xdp_capable {
            assert!(matches!(
                open_af_xdp_socket("lo", 0),
                Err(ZenonError::KernelUnsupported(_))
            ));
        }

        let mut steerer = XdpBucketSteerer::new(4).unwrap();
        steerer.set_bucket_core(19, CoreId(3));
        steerer.set_tenant_dropped(7, true);

        let mut pkt = [0u8; 64];
        let n = encode_l4_req(10, 19, 2, L4ReqOp::PointLookupI64, b"k", &mut pkt).unwrap();
        assert_eq!(
            steerer.classify_packet(&pkt[..n]),
            SteerAction::ForwardToCore(CoreId(3))
        );

        let n_drop = encode_l4_req(11, 19, 7, L4ReqOp::PointLookupI64, b"k", &mut pkt).unwrap();
        assert_eq!(
            steerer.classify_packet(&pkt[..n_drop]),
            SteerAction::DropQuotaExceeded
        );

        let mut chunk_pkt = [0u8; 64];
        let cn = encode_chunk_frame(19, 0, CHUNK_FLAG_EOS_OK, b"ok", &mut chunk_pkt).unwrap();
        assert_eq!(
            steerer.classify_packet(&chunk_pkt[..cn]),
            SteerAction::ForwardToCore(CoreId(3))
        );

        assert_eq!(
            steerer.classify_packet(&[0xDE, 0xAD, 0xBE, 0xEF, 0, 0]),
            SteerAction::DropInvalidMagic
        );
        assert_eq!(steerer.classify_packet(&[1, 2]), SteerAction::PassToKernel);
    }

    #[test]
    fn l4_auth_payload_roundtrip() {
        assert_eq!(L4ReqOp::from_u8(8), Some(L4ReqOp::AuthPassword));

        let mut payload = Vec::new();
        encode_l4_auth_payload("alice", "s3cr3t!pw", &mut payload);
        assert_eq!(
            decode_l4_auth_payload(&payload).unwrap(),
            ("alice", "s3cr3t!pw")
        );

        let mut frame = [0u8; 128];
        let n = encode_l4_req(7, 0, 3, L4ReqOp::AuthPassword, &payload, &mut frame).unwrap();
        let (hdr, body) = decode_l4_req(&frame[..n]).unwrap();
        assert_eq!(hdr.op, L4ReqOp::AuthPassword as u8);
        assert_eq!(
            decode_l4_auth_payload(body).unwrap(),
            ("alice", "s3cr3t!pw")
        );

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
        for op_id in 1..=35u8 {
            assert!(NativeOp::from_u8(op_id).is_some());
        }
        assert_eq!(NativeOp::from_u8(0), None);
        assert_eq!(NativeOp::from_u8(36), None);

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

        let ok = OkAckPayload {
            rows_affected: 3,
            tx_id: 888,
            tag: "UPDATE 3".into(),
        };
        buf.clear();
        ok.encode(&mut buf).unwrap();
        assert_eq!(OkAckPayload::decode(&buf).unwrap(), ok);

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
}
