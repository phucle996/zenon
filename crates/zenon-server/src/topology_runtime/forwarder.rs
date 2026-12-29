use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use zenon_core::{ColType, CoreClock, ProducerId, Result, Value, ZenonError};
use zenon_identity::ScramClient;
use zenon_planner::OutputCol;
use zenon_pool::{
    PoolMode, PoolableResource, TargetRole, ZenonPoolKey, ZenonPoolManager, set_current_thread_lane,
};
use zenon_topology::{NodeId, TopologyMode, TopologyWatch};
use zenon_transport::{
    AUTH_REQUIRED_CERT_IDENTITY, AUTH_REQUIRED_NONE, AUTH_REQUIRED_PASSWORD, AUTH_REQUIRED_SCRAM,
    ErrorRespPayload, HelloAck, HelloReq, NativeFlags, NativeFrameHeader, NativeOp, OkAckPayload,
    PrepareAck, PrepareReq, WireColDesc, WireColType, WireValue, ZNW1_HEADER_SIZE,
    ZNW1_IDEMPOTENT_SEQ_BIT, ZNW1_MAGIC, ZNW1_MAX_FRAME_BYTES, decode_columnar_chunk,
    decode_row_chunk, decode_znw1_frame, decode_znw1_header_asm, encode_params, encode_znw1_frame,
};
use zenon_worker::ExecResult;

use crate::config::AuthMode;
use crate::ingress::ConnHandle;
use crate::runtime::writer::{ReplyMeta, WriteReply, WriterWake};

use super::{DATA_TABLET_ID, LocalRaftView};

const FORWARD_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const FORWARD_IO_TIMEOUT: Duration = Duration::from_secs(5);
const FORWARD_LEADER_WAIT_MS: u64 = 1500;
const FORWARD_APPLY_WAIT_MS: u64 = 180;
const FORWARD_POOL_LANE: usize = 0;
const FORWARD_POOL_TENANT_ID: u32 = 1;

pub(crate) struct ForwardReq {
    pub(crate) worker_id: usize,
    pub(crate) handle: ConnHandle,
    pub(crate) producer: ProducerId,
    pub(crate) sql: Arc<str>,
    pub(crate) params: Vec<Value>,
    pub(crate) meta: ReplyMeta,
    pub(crate) preferred_leader: Option<(NodeId, SocketAddr)>,
}

pub(crate) struct ForwardedReply {
    pub(crate) worker_id: usize,
    pub(crate) reply: WriteReply,
}

#[derive(Debug)]
pub(crate) struct NativeForwardConn {
    addr: SocketAddr,
    stream: TcpStream,
    next_stream_id: u32,
    healthy: bool,
    tx_clean: bool,
    created_ms: u64,
    last_used_ms: u64,
}

impl PoolableResource for NativeForwardConn {
    #[inline]
    fn is_healthy(&self) -> bool {
        self.healthy
    }

    #[inline]
    fn is_tx_clean(&self) -> bool {
        self.tx_clean
    }

    #[inline]
    fn reset_session(&mut self) -> bool {
        self.healthy && self.tx_clean
    }

    fn close(&mut self) {
        self.healthy = false;
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }

    #[inline]
    fn created_at_ms(&self) -> u64 {
        self.created_ms
    }

    #[inline]
    fn last_used_at_ms(&self) -> u64 {
        self.last_used_ms
    }

    #[inline]
    fn touch_at_ms(&mut self, now_ms: u64) {
        self.last_used_ms = now_ms;
    }
}

#[derive(Default)]
struct LeaderKeyTracker {
    last_leader: Option<NodeId>,
    key_epoch: u64,
}

impl LeaderKeyTracker {
    fn key_for(
        &mut self,
        pool: &ZenonPoolManager<NativeForwardConn>,
        leader: NodeId,
        snap_epoch: u64,
    ) -> ZenonPoolKey {
        if self.last_leader != Some(leader) {
            self.last_leader = Some(leader);
            self.key_epoch = snap_epoch.max(self.key_epoch.saturating_add(1));
        }
        let mut key = ZenonPoolKey::new(
            leader.0,
            0,
            TargetRole::Leader,
            PoolMode::Transaction,
            FORWARD_POOL_TENANT_ID,
            0,
            self.key_epoch,
        );
        if pool.core().is_bucket_draining(FORWARD_POOL_LANE, &key) {
            self.key_epoch = snap_epoch.max(self.key_epoch.saturating_add(1));
            key = key.with_epoch(self.key_epoch);
        }
        key
    }
}

pub(crate) struct ForwarderArgs {
    pub(crate) local_node: NodeId,
    pub(crate) mode: TopologyMode,
    pub(crate) auth: AuthMode,
    pub(crate) shutdown: Arc<AtomicBool>,
    pub(crate) watch: TopologyWatch,
    pub(crate) view: Arc<LocalRaftView>,
    pub(crate) pool: Arc<ZenonPoolManager<NativeForwardConn>>,
    pub(crate) req_rx: mpsc::Receiver<ForwardReq>,
    pub(crate) reply_tx: mpsc::Sender<ForwardedReply>,
    pub(crate) writer_wake: Arc<WriterWake>,
}

pub(crate) fn run_forwarder_thread(args: ForwarderArgs) {
    let ForwarderArgs {
        local_node,
        mode,
        auth,
        shutdown,
        watch,
        view,
        pool,
        req_rx,
        reply_tx,
        writer_wake,
    } = args;
    set_current_thread_lane(FORWARD_POOL_LANE);
    let _ = pool.sync_topology(&watch);
    let mut key_tracker = LeaderKeyTracker::default();

    while !shutdown.load(Ordering::Acquire) {
        let req = match req_rx.recv_timeout(Duration::from_millis(25)) {
            Ok(r) => r,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = pool.sync_topology(&watch);
                let _ = pool.sweep_lane(FORWARD_POOL_LANE, CoreClock::wall_ms());
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };

        let _ = pool.sync_topology(&watch);
        let applied_before = view.applied_index().0;
        let mut fwd_ctx = ForwarderCtx {
            local_node,
            auth: &auth,
            watch: &watch,
            view: &view,
            pool: &pool,
            key_tracker: &mut key_tracker,
        };
        let res = forward_with_retries(
            &mut fwd_ctx,
            req.preferred_leader,
            req.producer,
            req.meta.req_tx_id,
            &req.sql,
            &req.params,
        );

        if res.is_ok() && mode == TopologyMode::Quorum {
            let deadline_ns =
                CoreClock::coarse_ns().saturating_add(FORWARD_APPLY_WAIT_MS * 1_000_000);
            while view.applied_index().0 <= applied_before
                && CoreClock::coarse_ns() < deadline_ns
                && !shutdown.load(Ordering::Acquire)
            {
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        let _ = reply_tx.send(ForwardedReply {
            worker_id: req.worker_id,
            reply: WriteReply {
                handle: req.handle,
                meta: req.meta,
                conn_tx: None,
                tx_still_pending: false,
                result: res,
            },
        });
        writer_wake.notify_always();
    }
}

struct ForwarderCtx<'a> {
    local_node: NodeId,
    auth: &'a AuthMode,
    watch: &'a TopologyWatch,
    view: &'a LocalRaftView,
    pool: &'a ZenonPoolManager<NativeForwardConn>,
    key_tracker: &'a mut LeaderKeyTracker,
}

fn forward_with_retries(
    ctx: &mut ForwarderCtx<'_>,
    preferred_leader: Option<(NodeId, SocketAddr)>,
    producer: ProducerId,
    req_tx_id: u64,
    sql: &str,
    params: &[Value],
) -> Result<ExecResult> {
    let ForwarderCtx {
        local_node,
        auth,
        watch,
        view,
        pool,
        key_tracker,
    } = ctx;
    let local_node = *local_node;
    let auth = *auth;
    let watch = *watch;
    let view = *view;
    let pool = *pool;
    let is_idempotent = (req_tx_id & ZNW1_IDEMPOTENT_SEQ_BIT) != 0;
    let deadline_ns = CoreClock::coarse_ns().saturating_add(FORWARD_LEADER_WAIT_MS * 1_000_000);
    let mut last_err = ZenonError::TxConflict("no raft leader available for forwarding".into());

    for attempt in 0..4usize {
        let _ = pool.sync_topology(watch);
        let target = if attempt == 0 {
            preferred_leader
                .filter(|(id, _)| *id != local_node)
                .or_else(|| resolve_leader_target(local_node, watch, view))
        } else {
            resolve_leader_target(local_node, watch, view)
        };

        let Some((leader_id, addr)) = target else {
            if CoreClock::coarse_ns() >= deadline_ns {
                return Err(last_err);
            }
            std::thread::sleep(Duration::from_millis(25));
            continue;
        };

        if is_idempotent {
            let pid_str = if producer.as_str().is_empty() {
                "zenon-fwd"
            } else {
                producer.as_str()
            };
            let mut stream = match connect_native_leader(addr, auth, pid_str) {
                Ok(s) => s,
                Err(e) => {
                    last_err = e;
                    if CoreClock::coarse_ns() >= deadline_ns {
                        return Err(last_err);
                    }
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }
            };
            match execute_forwarded_native(&mut stream, 1, req_tx_id, sql, params) {
                Ok(exec) => return Ok(exec),
                Err(e @ (ZenonError::Io(_) | ZenonError::WireProtocol(_))) => {
                    last_err = e;
                    if CoreClock::coarse_ns() >= deadline_ns {
                        return Err(last_err);
                    }
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }
                Err(e) => return Err(e),
            }
        }

        let snap_epoch = watch.current().epoch.0;
        let key = key_tracker.key_for(pool, leader_id, snap_epoch);
        let now_ms = CoreClock::wall_ms();

        let acquired = match pool.acquire_tx(FORWARD_POOL_LANE, &key, now_ms)? {
            Some(lease) if lease.addr == addr => Some(lease),
            Some(mut stale) => {
                stale.healthy = false;
                stale.mark_poisoned();
                drop(stale);
                None
            }
            None => None,
        };

        let mut lease = match acquired {
            Some(l) => l,
            None => match connect_native_leader(addr, auth, "zenon-fwd") {
                Ok(stream) => {
                    let conn = NativeForwardConn {
                        addr,
                        stream,
                        next_stream_id: 1,
                        healthy: true,
                        tx_clean: true,
                        created_ms: now_ms,
                        last_used_ms: now_ms,
                    };
                    pool.wrap_tx(FORWARD_POOL_LANE, key, conn, now_ms)?
                }
                Err(e) => {
                    last_err = e;
                    if CoreClock::coarse_ns() >= deadline_ns {
                        return Err(last_err);
                    }
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }
            },
        };

        lease.mark_in_tx();
        let sid = lease.next_stream_id;
        lease.next_stream_id = if sid == u32::MAX { 1 } else { sid + 1 };
        match execute_forwarded_native(&mut lease.stream, sid, req_tx_id, sql, params) {
            Ok(exec) => {
                lease.mark_tx_clean();
                lease.set_release_time_ms(CoreClock::wall_ms());
                return Ok(exec);
            }
            Err(e @ (ZenonError::Io(_) | ZenonError::WireProtocol(_))) => {
                lease.healthy = false;
                lease.mark_poisoned();
                drop(lease);
                last_err = e;
                if CoreClock::coarse_ns() >= deadline_ns {
                    return Err(last_err);
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                lease.mark_tx_clean();
                lease.set_release_time_ms(CoreClock::wall_ms());
                return Err(e);
            }
        }
    }

    Err(last_err)
}

fn resolve_leader_target(
    local_node: NodeId,
    watch: &TopologyWatch,
    view: &LocalRaftView,
) -> Option<(NodeId, SocketAddr)> {
    let snap = watch.current();
    let leader = view
        .leader_id()
        .or_else(|| snap.tablet(DATA_TABLET_ID).and_then(|t| t.leader))?;
    if leader == local_node {
        return None;
    }
    let addr = snap
        .node(leader)
        .and_then(|n| n.client_addr.parse::<SocketAddr>().ok())?;
    Some((leader, addr))
}

fn write_znw1_fwd_tx(
    stream: &mut TcpStream,
    stream_id: u32,
    op: NativeOp,
    tx_id: u64,
    payload: &[u8],
) -> Result<()> {
    let hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id,
        ns_id: FORWARD_POOL_TENANT_ID,
        op: op as u8,
        flags: NativeFlags::EOS | NativeFlags::CRC32C,
        bucket_id: 0,
        tx_id,
        payload_len: payload.len() as u32,
        crc32c: 0,
    };
    let mut frame = vec![0u8; ZNW1_HEADER_SIZE + payload.len()];
    let n = encode_znw1_frame(&hdr, payload, &mut frame)?;
    stream.write_all(&frame[..n])?;
    stream.flush()?;
    Ok(())
}

fn write_znw1_fwd(
    stream: &mut TcpStream,
    stream_id: u32,
    op: NativeOp,
    payload: &[u8],
) -> Result<()> {
    write_znw1_fwd_tx(stream, stream_id, op, 0, payload)
}

fn read_znw1_fwd(stream: &mut TcpStream) -> Result<(NativeFrameHeader, Vec<u8>)> {
    loop {
        let mut hdr_buf = [0u8; ZNW1_HEADER_SIZE];
        stream.read_exact(&mut hdr_buf)?;
        let hdr = decode_znw1_header_asm(&hdr_buf)
            .ok_or_else(|| ZenonError::WireProtocol("invalid ZNW1 forward header".into()))?;
        let frame_len = ZNW1_HEADER_SIZE + (hdr.payload_len as usize);
        if frame_len > ZNW1_MAX_FRAME_BYTES {
            return Err(ZenonError::WireProtocol(
                "ZNW1 forward frame exceeds limit".into(),
            ));
        }
        let mut frame = vec![0u8; frame_len];
        frame[..ZNW1_HEADER_SIZE].copy_from_slice(&hdr_buf);
        if hdr.payload_len > 0 {
            stream.read_exact(&mut frame[ZNW1_HEADER_SIZE..])?;
        }
        let (validated, payload) = decode_znw1_frame(&frame)?;
        if validated.op == NativeOp::TopologyHint as u8 && validated.stream_id == 0 {
            continue;
        }
        return Ok((validated, payload.to_vec()));
    }
}

fn map_fwd_error(payload: &[u8]) -> ZenonError {
    match ErrorRespPayload::decode(payload) {
        Ok(err) => {
            let code = std::str::from_utf8(&err.sqlstate).unwrap_or("XX000");
            error_from_sqlstate(code, err.message)
        }
        Err(e) => e,
    }
}

fn connect_native_leader(
    addr: SocketAddr,
    auth: &AuthMode,
    producer_id: &str,
) -> Result<TcpStream> {
    let mut stream = TcpStream::connect_timeout(&addr, FORWARD_CONNECT_TIMEOUT)?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(FORWARD_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(FORWARD_IO_TIMEOUT))?;

    let (user, cleartext_pw, scram_pw) = match auth {
        AuthMode::Trust => ("zenon", None, None),
        AuthMode::Cleartext { user, password } => (user.as_str(), Some(password.as_str()), None),
        AuthMode::ScramSha256 { user, .. } => (user.as_str(), None, None),
        AuthMode::Identity { root_password } => ("root", None, Some(root_password.as_str())),
    };

    let hello = HelloReq {
        client_version: 1,
        capabilities: 0x0000_0007,
        user: user.to_owned(),
        ns_name: String::new(),
        producer_id: producer_id.to_owned(),
    };
    let mut hello_buf = Vec::with_capacity(64);
    hello.encode(&mut hello_buf)?;
    write_znw1_fwd(&mut stream, 0, NativeOp::Hello, &hello_buf)?;

    let (hdr, payload) = read_znw1_fwd(&mut stream)?;
    if hdr.op == NativeOp::ErrorResp as u8 {
        return Err(map_fwd_error(&payload));
    }
    let ack = HelloAck::decode(&payload)?;

    match ack.auth_required {
        AUTH_REQUIRED_NONE | AUTH_REQUIRED_CERT_IDENTITY => Ok(stream),
        AUTH_REQUIRED_PASSWORD => {
            let pw = cleartext_pw.unwrap_or("");
            write_znw1_fwd(&mut stream, 0, NativeOp::AuthPassword, pw.as_bytes())?;
            let (ahdr, apayload) = read_znw1_fwd(&mut stream)?;
            if ahdr.op == NativeOp::ErrorResp as u8 {
                return Err(map_fwd_error(&apayload));
            }
            Ok(stream)
        }
        AUTH_REQUIRED_SCRAM => {
            let pw = scram_pw.ok_or_else(|| {
                ZenonError::AuthFailed(
                    "missing SCRAM password for internal leader forwarding".into(),
                )
            })?;
            let (mut scram, init_payload) = ScramClient::start(pw)?;
            write_znw1_fwd(&mut stream, 0, NativeOp::AuthScramStart, &init_payload)?;

            let (h1, p1) = read_znw1_fwd(&mut stream)?;
            if h1.op == NativeOp::ErrorResp as u8 {
                return Err(map_fwd_error(&p1));
            }
            let srv_first = std::str::from_utf8(&p1).map_err(|_| {
                ZenonError::AuthFailed("invalid UTF-8 in SCRAM server-first".into())
            })?;
            let client_final = scram.handle_server_first(srv_first)?;
            write_znw1_fwd(&mut stream, 0, NativeOp::AuthScramContinue, &client_final)?;

            let (h2, p2) = read_znw1_fwd(&mut stream)?;
            if h2.op == NativeOp::ErrorResp as u8 {
                return Err(map_fwd_error(&p2));
            }
            if h2.op == NativeOp::OkAck as u8
                && let Ok(ok_ack) = OkAckPayload::decode(&p2)
                && ok_ack.tag.starts_with("v=")
            {
                scram.verify_server_final(&ok_ack.tag)?;
            }
            Ok(stream)
        }
        _ => Err(ZenonError::AuthFailed(
            "unsupported auth mode for internal leader forwarding".into(),
        )),
    }
}

fn value_to_wire(val: &Value) -> WireValue {
    match val {
        Value::Null => WireValue::Null,
        Value::Bool(b) => WireValue::Bool(*b),
        Value::Int32(v) => WireValue::Int64(i64::from(*v)),
        Value::Int64(v) => WireValue::Int64(*v),
        Value::Float64(v) => WireValue::Float64(*v),
        Value::Text(s) => WireValue::Text(s.clone()),
        Value::Bytes(b) => WireValue::Bytes(b.clone()),
        Value::Timestamp(t) => WireValue::Timestamp(*t),
        Value::Uuid(u) => WireValue::Uuid(*u),
        Value::Ulid(u) => WireValue::Ulid(*u),
        Value::Jsonb(j) => WireValue::Bytes(j.clone()),
        Value::Decimal64 { val, scale } => WireValue::Decimal64 {
            val: *val,
            scale: *scale,
        },
        Value::Decimal128 { raw, scale } => WireValue::Decimal128 {
            raw: *raw,
            scale: *scale,
        },
    }
}

fn wire_to_value(val: WireValue) -> Value {
    match val {
        WireValue::Null => Value::Null,
        WireValue::Bool(b) => Value::Bool(b),
        WireValue::Int64(v) => Value::Int64(v),
        WireValue::Float64(v) => Value::Float64(v),
        WireValue::Text(s) => Value::Text(s),
        WireValue::Bytes(b) => Value::Bytes(b),
        WireValue::Timestamp(t) => Value::Timestamp(t),
        WireValue::Uuid(u) => Value::Uuid(u),
        WireValue::Ulid(u) => Value::Ulid(u),
        WireValue::Decimal64 { val, scale } => Value::Decimal64 { val, scale },
        WireValue::Decimal128 { raw, scale } => Value::Decimal128 { raw, scale },
    }
}

fn wire_col_type_to_core(t: WireColType) -> ColType {
    match t {
        WireColType::Bool => ColType::Bool,
        WireColType::Int64 => ColType::Int64,
        WireColType::Float64 => ColType::Float64,
        WireColType::Text | WireColType::Null => ColType::Text,
        WireColType::Bytes => ColType::Bytes,
        WireColType::Timestamp => ColType::Timestamp,
        WireColType::Uuid => ColType::Uuid,
        WireColType::Ulid => ColType::Ulid,
        WireColType::Decimal64 => ColType::Decimal64(2),
        WireColType::Decimal128 => ColType::Decimal128(6),
    }
}

fn execute_forwarded_native(
    stream: &mut TcpStream,
    stream_id: u32,
    req_tx_id: u64,
    sql: &str,
    params: &[Value],
) -> Result<ExecResult> {
    if params.is_empty() {
        write_znw1_fwd_tx(stream, stream_id, NativeOp::Query, req_tx_id, sql.as_bytes())?;
    } else {
        let req = PrepareReq {
            sql: sql.to_owned(),
        };
        let mut pbuf = Vec::with_capacity(sql.len() + 8);
        req.encode(&mut pbuf)?;
        write_znw1_fwd(stream, stream_id, NativeOp::Prepare, &pbuf)?;
        let (phdr, ppayload) = read_znw1_fwd(stream)?;
        if phdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_fwd_error(&ppayload));
        }
        let prep_ack = PrepareAck::decode(&ppayload)?;

        let wire_params: Vec<WireValue> = params.iter().map(value_to_wire).collect();
        let mut ebuf = Vec::with_capacity(64);
        ebuf.extend_from_slice(&prep_ack.stmt_id.to_le_bytes());
        encode_params(&wire_params, &mut ebuf)?;
        write_znw1_fwd_tx(stream, stream_id, NativeOp::ExecPrepared, req_tx_id, &ebuf)?;
    }

    let mut wire_cols: Vec<WireColDesc> = Vec::new();
    let mut rows: Vec<Vec<Value>> = Vec::new();
    let mut rows_affected = 0u64;
    let mut command_tag = String::new();

    loop {
        let (hdr, payload) = read_znw1_fwd(stream)?;
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_fwd_error(&payload));
        }
        if hdr.op == NativeOp::OkAck as u8 {
            if !payload.is_empty() {
                let ack = OkAckPayload::decode(&payload)?;
                rows_affected = ack.rows_affected;
                command_tag = ack.tag;
            }
            break;
        }
        if hdr.op == NativeOp::ChunkData as u8 {
            let hint = if wire_cols.is_empty() {
                None
            } else {
                Some(wire_cols.as_slice())
            };
            let (cols, chunk_rows) = if (hdr.flags & NativeFlags::COLUMNAR) != 0 {
                decode_columnar_chunk(&payload, hint)?
            } else {
                decode_row_chunk(&payload, hint)?
            };
            if wire_cols.is_empty() && !cols.is_empty() {
                wire_cols = cols;
            }
            for r in chunk_rows {
                rows.push(r.into_iter().map(wire_to_value).collect());
            }
            if (hdr.flags & NativeFlags::EOS) != 0 {
                rows_affected = rows.len() as u64;
                command_tag = format!("SELECT {rows_affected}");
                break;
            }
            continue;
        }
        return Err(ZenonError::WireProtocol(format!(
            "unexpected op {} in forwarded ZNW1 reply",
            hdr.op
        )));
    }

    let columns: Vec<OutputCol> = wire_cols
        .into_iter()
        .map(|c| OutputCol {
            name: c.name,
            col_type: wire_col_type_to_core(c.col_type),
        })
        .collect();

    Ok(ExecResult {
        columns,
        rows,
        rows_affected,
        command_tag,
        batches_yielded: 0,
    })
}

fn error_from_sqlstate(code: &str, msg: String) -> ZenonError {
    match code {
        "23505" => ZenonError::DuplicateKey(msg),
        "40001" => ZenonError::TxConflict(msg),
        "42P01" => ZenonError::NotFound(msg),
        "28P01" | "42501" => ZenonError::AuthFailed(msg),
        "57014" => ZenonError::QueryCanceled(msg),
        "53200" => ZenonError::OutOfMemory(msg),
        "55P03" => ZenonError::LockNotAvailable(msg),
        "40P01" => ZenonError::DeadlockDetected(msg),
        "22003" => ZenonError::NumericOverflow(msg),
        "22012" => ZenonError::DivisionByZero(msg),
        "23514" => ZenonError::CheckViolation(msg),
        _ => ZenonError::InvalidSql(msg),
    }
}
