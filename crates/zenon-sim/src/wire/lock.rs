use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use zenon_core::{RowLockMode, RowLockPolicy};
use zenon_transport::{
    AUTH_REQUIRED_NONE, ErrorRespPayload, HelloAck, HelloReq, LockAcquireReq, LockEventPayload,
    LockReleaseReq, NativeFlags, NativeOp,
};

use super::{build_znw1_frame, read_raw_znw1_frame};

pub struct LockWireClient {
    sock: TcpStream,
    ns_id: u32,
    next_stream_id: u32,
}

impl LockWireClient {
    pub fn connect(addr: SocketAddr, ns_name: &str, producer_id: &str) -> Self {
        let mut sock = TcpStream::connect(addr).expect("tcp connect");
        sock.set_nodelay(true).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        let hello = HelloReq {
            client_version: 1,
            capabilities: 0x07,
            user: "zenon".into(),
            ns_name: ns_name.to_owned(),
            producer_id: producer_id.to_owned(),
        };
        let mut hp = Vec::new();
        hello.encode(&mut hp).unwrap();
        sock.write_all(&build_znw1_frame(
            0,
            0,
            0,
            NativeOp::Hello,
            NativeFlags::EOS,
            &hp,
        ))
        .unwrap();
        let (hdr, body) = read_raw_znw1_frame(&mut sock).expect("HelloAck");
        assert_eq!(hdr.op, NativeOp::Hello as u8);
        let ack = HelloAck::decode(&body).unwrap();
        assert_eq!(ack.auth_required, AUTH_REQUIRED_NONE);
        Self {
            sock,
            ns_id: ack.ns_id,
            next_stream_id: 1,
        }
    }

    fn alloc_stream(&mut self) -> u32 {
        let s = self.next_stream_id;
        self.next_stream_id += 1;
        s
    }

    pub fn acquire(
        &mut self,
        key: i64,
        mode: RowLockMode,
        policy: RowLockPolicy,
        timeout_ms: u64,
        lease_ms: u64,
    ) -> LockEventPayload {
        let sid = self.alloc_stream();
        let req = LockAcquireReq {
            key,
            mode,
            policy,
            timeout_ms,
            lease_ms,
        };
        let mut p = Vec::new();
        req.encode(&mut p);
        self.sock
            .write_all(&build_znw1_frame(
                sid,
                self.ns_id,
                0,
                NativeOp::LockAcquire,
                NativeFlags::EOS,
                &p,
            ))
            .unwrap();
        let (h, b) = read_raw_znw1_frame(&mut self.sock).expect("LockEvent");
        assert_eq!(h.op, NativeOp::LockEvent as u8);
        LockEventPayload::decode(&b).unwrap()
    }

    pub fn acquire_exclusive_nowait(&mut self, key: i64, lease_ms: u64) -> LockEventPayload {
        self.acquire(
            key,
            RowLockMode::Exclusive,
            RowLockPolicy::NoWait,
            0,
            lease_ms,
        )
    }

    pub fn release(&mut self, key: i64, mode: Option<RowLockMode>) -> Result<(), ErrorRespPayload> {
        let sid = self.alloc_stream();
        let req = LockReleaseReq {
            key,
            mode,
            release_all: false,
        };
        let mut p = Vec::new();
        req.encode(&mut p);
        self.sock
            .write_all(&build_znw1_frame(
                sid,
                self.ns_id,
                0,
                NativeOp::LockRelease,
                NativeFlags::EOS,
                &p,
            ))
            .unwrap();
        let (h, b) = read_raw_znw1_frame(&mut self.sock).expect("release resp");
        if h.op == NativeOp::ErrorResp as u8 {
            Err(ErrorRespPayload::decode(&b).unwrap())
        } else {
            Ok(())
        }
    }
}
