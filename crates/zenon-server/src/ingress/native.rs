use std::collections::VecDeque;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::sync::Mutex;

use hashbrown::HashMap;
use zenon_core::{
    ColType, CoreClock, NamespaceId, Result, SpscRing, TxId, Value, ZenonError, parse_ulid_str,
    parse_uuid_str,
};
use zenon_identity::{
    PermMask, SCRAM_MECHANISM, ScramCredentials, ScramServer, SessionIdentityCache, UserId,
    check_base_perm_fast, check_perm_fast, verify_password_direct,
};
use zenon_planner::{Statement, parse_sql, required_permissions};
use zenon_tls::{
    ClientAuthMode, KtlsUpgrade, TlsHandshakeLimiter, TlsSessionMeta, TlsStream,
    parse_peer_cert_der, try_upgrade_server_to_ktls,
};
use zenon_topology::NodeId;
use zenon_transport::{
    AUTH_REQUIRED_CERT_IDENTITY, AUTH_REQUIRED_NONE, AUTH_REQUIRED_PASSWORD, AUTH_REQUIRED_SCRAM,
    ErrorRespPayload, ExecPreparedReq, HelloAck, HelloReq, NativeFlags, NativeFrameHeader,
    NativeOp, OkAckPayload, PrepareAck, PrepareReq, SockListener, TopologyHintPayload, WireColDesc,
    WireColType, WireValue, ZNW1_HEADER_SIZE, ZNW1_MAGIC, ZNW1_MAX_FRAME_BYTES, ZNW1_MAX_PAYLOAD,
    decode_l4_auth_payload, decode_znw1_frame, encode_columnar_chunk, encode_row_chunk,
    encode_znw1_frame,
};
use zenon_worker::{CHUNK_SLOT_BYTES, ExecResult, IsolatedWorkerArena};

use crate::config::{AuthMode, ServerConfig};
use crate::engine::wal_writer::{ReplyMeta, WriteReply, WriteReq};
use crate::engine::{
    LocalTryResult, ReadSnapshot, prepare_statement_on_snapshot, try_execute_local,
};
use crate::ingress::{ConnHandle, WorkerCtx, push_to_writer_ring, write_fd_nonblocking};
use crate::server::DEFAULT_TENANT_ID;
use crate::sql::ddl_namespace::exec_show_namespaces_for_user;
use crate::sql::ddl_rbac::{exec_show_roles, exec_show_users};
use crate::sql::system_views::{exec_system_view_for_user, match_system_view_query};
use crate::topology_runtime::DATA_TABLET_ID;

const ZNW1_SERVER_VERSION: u16 = 1;
const ZNW1_MAX_STREAMS: u16 = 64;
const ZNW1_INITIAL_CREDITS: u32 = 256;
const ZNW1_COLUMNAR_MIN_ROWS: usize = 4;

pub(super) enum NativeConnIo {
    Plain(TcpStream),
    TlsHandshaking {
        sock: TcpStream,
        conn: Box<rustls::ServerConnection>,
        epoch: u64,
    },
    Tls(TlsStream),
}

impl NativeConnIo {
    #[inline(always)]
    pub(super) fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Plain(s) => s.as_raw_fd(),
            Self::TlsHandshaking { sock, .. } => sock.as_raw_fd(),
            Self::Tls(s) => s.as_raw_fd(),
        }
    }

    #[inline(always)]
    fn wants_tls_write(&self) -> bool {
        match self {
            Self::Plain(_) | Self::Tls(TlsStream::Ktls(_)) => false,
            Self::TlsHandshaking { conn, .. } => conn.wants_write(),
            Self::Tls(TlsStream::UserspaceServer(s)) => s.conn.wants_write(),
            Self::Tls(TlsStream::UserspaceClient(s)) => s.conn.wants_write(),
        }
    }

    #[inline(always)]
    fn is_tls(&self) -> bool {
        !matches!(self, Self::Plain(_))
    }
}

struct PreparedNativeStmt {
    sql: String,
    param_oids: Vec<u32>,
    param_types: Vec<Option<ColType>>,
}

struct ActiveNativeTx {
    engine_tx_id: TxId,
    ns_id: NamespaceId,
}

pub(super) struct NativeConn {
    pub(super) io: NativeConnIo,
    tls_meta: TlsSessionMeta,
    tls_cert_user: Option<String>,
    generation: u32,
    session_id: u64,
    peer_ip: IpAddr,
    ns_id: NamespaceId,
    hello_user: String,
    requested_ns: Option<String>,
    authenticated: bool,
    hello_done: bool,
    use_crc: bool,
    identity: SessionIdentityCache,
    scram: Option<ScramServer>,
    pending_scram_user: Option<(UserId, String)>,
    next_stmt_id: u32,
    prepared_stmts: HashMap<u32, PreparedNativeStmt>,
    next_tx_id: u64,
    active_txs: HashMap<u64, ActiveNativeTx>,
    session_vars: HashMap<String, String>,
    stream_credits: u32,
    last_topology_epoch: u64,
    last_identity_epoch: u64,
    pending_batch: VecDeque<Vec<u8>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    pub(super) awaiting_writer: bool,
    pub(super) closing: bool,
}

impl NativeConn {
    #[inline(always)]
    fn unread(&self) -> &[u8] {
        &self.read_buf[self.read_pos..]
    }

    #[inline(always)]
    fn consume_read(&mut self, n: usize) {
        self.read_pos += n;
        if self.read_pos >= self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= 4096 {
            self.read_buf.drain(..self.read_pos);
            self.read_pos = 0;
        }
    }

    #[inline(always)]
    pub(super) fn has_pending_write(&self) -> bool {
        self.write_pos < self.write_buf.len() || self.io.wants_tls_write()
    }

    #[inline(always)]
    fn crc_flag(&self) -> u8 {
        if self.use_crc { NativeFlags::CRC32C } else { 0 }
    }
}

pub(super) struct NativeConnSlab {
    slots: Vec<Option<NativeConn>>,
    free_list: Vec<u32>,
    next_gen: u32,
    next_session_id: u64,
    active: usize,
    max_conns: usize,
}

impl NativeConnSlab {
    pub(super) fn new(worker_id: usize, max_conns: usize) -> Self {
        Self {
            slots: Vec::with_capacity(max_conns.min(64)),
            free_list: Vec::new(),
            next_gen: 1,
            next_session_id: ((worker_id as u64 + 1) << 32) | 1,
            active: 0,
            max_conns,
        }
    }

    #[inline(always)]
    pub(super) fn active_count(&self) -> usize {
        self.active
    }

    fn allocate(
        &mut self,
        io: NativeConnIo,
        peer_ip: IpAddr,
        init_topo_epoch: u64,
        init_id_epoch: u64,
    ) -> Option<ConnHandle> {
        if self.active >= self.max_conns {
            return None;
        }
        let generation = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        let session_id = self.next_session_id;
        self.next_session_id = self.next_session_id.wrapping_add(1).max(1);
        let use_crc = !io.is_tls();
        let conn = NativeConn {
            io,
            tls_meta: TlsSessionMeta::default(),
            tls_cert_user: None,
            generation,
            session_id,
            peer_ip,
            ns_id: NamespaceId(DEFAULT_TENANT_ID),
            hello_user: String::new(),
            requested_ns: None,
            authenticated: false,
            hello_done: false,
            use_crc,
            identity: SessionIdentityCache::root(init_id_epoch),
            scram: None,
            pending_scram_user: None,
            next_stmt_id: 1,
            prepared_stmts: HashMap::new(),
            next_tx_id: 1,
            active_txs: HashMap::new(),
            session_vars: HashMap::new(),
            stream_credits: ZNW1_INITIAL_CREDITS,
            last_topology_epoch: init_topo_epoch,
            last_identity_epoch: init_id_epoch,
            pending_batch: VecDeque::new(),
            read_buf: Vec::with_capacity(CHUNK_SLOT_BYTES),
            read_pos: 0,
            write_buf: Vec::with_capacity(CHUNK_SLOT_BYTES),
            write_pos: 0,
            awaiting_writer: false,
            closing: false,
        };
        let index = if let Some(idx) = self.free_list.pop() {
            self.slots[idx as usize] = Some(conn);
            idx
        } else {
            let idx = self.slots.len() as u32;
            self.slots.push(Some(conn));
            idx
        };
        self.active += 1;
        Some(ConnHandle { index, generation })
    }

    #[inline(always)]
    pub(super) fn get(&self, h: ConnHandle) -> Option<&NativeConn> {
        self.slots
            .get(h.index as usize)?
            .as_ref()
            .filter(|c| c.generation == h.generation)
    }

    #[inline(always)]
    fn get_mut(&mut self, h: ConnHandle) -> Option<&mut NativeConn> {
        self.slots
            .get_mut(h.index as usize)?
            .as_mut()
            .filter(|c| c.generation == h.generation)
    }

    fn take_for_upgrade(&mut self, h: ConnHandle) -> Option<NativeConn> {
        let slot = self.slots.get_mut(h.index as usize)?;
        if slot.as_ref().is_some_and(|c| c.generation == h.generation) {
            return slot.take();
        }
        None
    }

    fn restore_taken(&mut self, h: ConnHandle, conn: NativeConn) {
        if let Some(slot) = self.slots.get_mut(h.index as usize) {
            *slot = Some(conn);
        }
    }

    fn finish_release_taken(&mut self, h: ConnHandle) {
        self.active = self.active.saturating_sub(1);
        self.free_list.push(h.index);
    }

    fn take_release(&mut self, h: ConnHandle) -> Option<NativeConn> {
        let slot = self.slots.get_mut(h.index as usize)?;
        if slot.as_ref().is_some_and(|c| c.generation == h.generation) {
            let conn = slot.take();
            self.active = self.active.saturating_sub(1);
            self.free_list.push(h.index);
            return conn;
        }
        None
    }
}

pub(super) fn accept_pending_native(
    listener: &SockListener,
    native_slab: &mut NativeConnSlab,
    native_active_handles: &mut Vec<ConnHandle>,
    cfg: &ServerConfig,
    tls_limiter: &Mutex<TlsHandshakeLimiter>,
    init_topo_epoch: u64,
    init_id_epoch: u64,
) {
    while let Ok(Some((owned_fd, peer))) = listener.accept_nonblocking() {
        let raw_fd = owned_fd.into_raw_fd();
        // SAFETY: raw_fd is a newly accepted non-blocking TCP socket exclusively owned here.
        let sock = unsafe { TcpStream::from_raw_fd(raw_fd) };
        let io = if let Some(client_tls) = &cfg.client_tls {
            let rate_ok = tls_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_and_record_attempt(peer.ip(), CoreClock::wall_ms());
            if rate_ok.is_err() {
                continue;
            }
            let Ok((tls_conn, epoch)) = client_tls.new_nonblocking_server_conn() else {
                continue;
            };
            NativeConnIo::TlsHandshaking {
                sock,
                conn: Box::new(tls_conn),
                epoch,
            }
        } else {
            NativeConnIo::Plain(sock)
        };
        if let Some(handle) = native_slab.allocate(io, peer.ip(), init_topo_epoch, init_id_epoch) {
            native_active_handles.push(handle);
        }
    }
}

pub(super) fn close_native_connection(
    handle: ConnHandle,
    native_slab: &mut NativeConnSlab,
    to_writer: &SpscRing<WriteReq>,
) -> bool {
    let Some(mut conn) = native_slab.take_release(handle) else {
        return false;
    };
    let mut sent_abort = false;
    for (_, active_tx) in conn.active_txs.drain() {
        push_to_writer_ring(
            to_writer,
            WriteReq::AbortTx {
                tx_id: active_tx.engine_tx_id,
            },
        );
        sent_abort = true;
    }
    sent_abort
}

pub(super) fn push_topology_hints_all(
    native_slab: &mut NativeConnSlab,
    native_active_handles: &[ConnHandle],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> Vec<ConnHandle> {
    let topo_snap = ctx.topology_watch.current();
    let topo_epoch = topo_snap.epoch.0;
    let id_epoch = ctx.identity.epoch();
    let mut closed = Vec::new();
    for &h in native_active_handles {
        let Some(conn) = native_slab.get_mut(h) else {
            continue;
        };
        if !conn.authenticated || conn.closing {
            continue;
        }
        if conn.last_topology_epoch == topo_epoch && conn.last_identity_epoch == id_epoch {
            continue;
        }
        if send_topology_hint(conn, &topo_snap, id_epoch, frame_slot, payload_scratch, ctx)
            || flush_native_conn(conn).is_err()
        {
            conn.closing = true;
            closed.push(h);
        }
    }
    closed
}

fn send_topology_hint(
    conn: &mut NativeConn,
    topo_snap: &zenon_topology::TopologySnapshot,
    id_epoch: u64,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> bool {
    let leader_node = topo_snap
        .tablet(DATA_TABLET_ID)
        .and_then(|t| t.leader)
        .unwrap_or(topo_snap.local_node);
    let leader_native_addr = if leader_node == topo_snap.local_node {
        ctx.bound_addr.to_string()
    } else {
        topo_snap
            .node(NodeId(leader_node.0))
            .map(|n| n.client_addr.clone())
            .unwrap_or_default()
    };
    let hint = TopologyHintPayload {
        topology_epoch: topo_snap.epoch.0,
        identity_epoch: id_epoch,
        leader_node_id: leader_node.0,
        leader_native_addr,
    };
    payload_scratch.clear();
    if hint.encode(payload_scratch).is_err() {
        return true;
    }
    conn.last_topology_epoch = topo_snap.epoch.0;
    conn.last_identity_epoch = id_epoch;
    let hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id: 0,
        ns_id: conn.ns_id.0,
        op: NativeOp::TopologyHint as u8,
        flags: NativeFlags::EOS | conn.crc_flag(),
        bucket_id: 0,
        tx_id: 0,
        payload_len: payload_scratch.len() as u32,
        crc32c: 0,
    };
    send_znw1_frame(conn, &hdr, payload_scratch, frame_slot)
}

pub(super) fn drive_native_connection(
    handle: ConnHandle,
    revents: i16,
    native_slab: &mut NativeConnSlab,
    worker_arena: &mut IsolatedWorkerArena,
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    if (revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
        return true;
    }

    let is_handshaking = matches!(
        native_slab.get(handle).map(|c| &c.io),
        Some(NativeConnIo::TlsHandshaking { .. })
    );
    if is_handshaking {
        let mut hs_done = false;
        let mut hs_failed = false;
        let peer_ip;
        {
            let Some(conn) = native_slab.get_mut(handle) else {
                return true;
            };
            peer_ip = conn.peer_ip;
            if let NativeConnIo::TlsHandshaking {
                sock,
                conn: tls_conn,
                ..
            } = &mut conn.io
            {
                loop {
                    while tls_conn.wants_write() {
                        match tls_conn.write_tls(sock) {
                            Ok(0) => {
                                hs_failed = true;
                                break;
                            }
                            Ok(_) => {}
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => {
                                hs_failed = true;
                                break;
                            }
                        }
                    }
                    if hs_failed {
                        break;
                    }
                    if !tls_conn.is_handshaking() && !tls_conn.wants_write() {
                        hs_done = true;
                        break;
                    }
                    if !tls_conn.wants_read() {
                        break;
                    }
                    match tls_conn.read_tls(sock) {
                        Ok(0) => {
                            hs_failed = true;
                            break;
                        }
                        Ok(_) => {
                            if tls_conn.process_new_packets().is_err() {
                                let _ = tls_conn.write_tls(sock);
                                hs_failed = true;
                                break;
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => {
                            hs_failed = true;
                            break;
                        }
                    }
                }
            }
        }
        if hs_failed {
            ctx.tls_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_failure(peer_ip, CoreClock::wall_ms());
            return true;
        }
        if !hs_done {
            return false;
        }
        let Some(client_tls) = &ctx.cfg.client_tls else {
            return true;
        };
        let Some(mut owned) = native_slab.take_for_upgrade(handle) else {
            return true;
        };
        let NativeConnIo::TlsHandshaking {
            sock,
            conn: tls_conn,
            epoch,
        } = owned.io
        else {
            native_slab.restore_taken(handle, owned);
            return true;
        };

        let peer_cert = match tls_conn.peer_certificates().and_then(|c| c.first()) {
            Some(leaf) => match parse_peer_cert_der(leaf.as_ref()) {
                Ok(parsed) => Some(parsed),
                Err(_) => {
                    ctx.tls_limiter
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_failure(peer_ip, CoreClock::wall_ms());
                    native_slab.finish_release_taken(handle);
                    return true;
                }
            },
            None => None,
        };
        if let Some(ref pc) = peer_cert
            && client_tls.is_serial_revoked(&pc.serial)
        {
            ctx.tls_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_failure(peer_ip, CoreClock::wall_ms());
            native_slab.finish_release_taken(handle);
            return true;
        }

        match client_tls.client_auth_mode() {
            ClientAuthMode::MtlsCertIdentity | ClientAuthMode::MtlsWithScram => {
                if peer_cert.is_none() {
                    ctx.tls_limiter
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_failure(peer_ip, CoreClock::wall_ms());
                    native_slab.finish_release_taken(handle);
                    return true;
                }
            }
            ClientAuthMode::None => {}
        }

        let upgraded = if client_tls.ktls_enabled() {
            match try_upgrade_server_to_ktls(sock, *tls_conn) {
                Ok(KtlsUpgrade::Offloaded(tcp)) => Ok(TlsStream::Ktls(tcp)),
                Ok(KtlsUpgrade::Fallback(tcp, c)) => Ok(TlsStream::UserspaceServer(Box::new(
                    rustls::StreamOwned::new(c, tcp),
                ))),
                Err(e) => Err(e),
            }
        } else {
            Ok(TlsStream::UserspaceServer(Box::new(
                rustls::StreamOwned::new(*tls_conn, sock),
            )))
        };
        let Ok(tls_stream) = upgraded else {
            ctx.tls_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_failure(peer_ip, CoreClock::wall_ms());
            native_slab.finish_release_taken(handle);
            return true;
        };

        ctx.tls_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_success(peer_ip);
        owned.tls_cert_user = peer_cert
            .as_ref()
            .and_then(|c| c.extract_identity_username())
            .map(str::to_owned);
        owned.tls_meta = TlsSessionMeta::new(epoch, peer_cert.as_ref());
        owned.io = NativeConnIo::Tls(tls_stream);
        native_slab.restore_taken(handle, owned);
    }

    let Some(conn) = native_slab.get_mut(handle) else {
        return true;
    };

    let mut peer_eof = false;
    if is_handshaking || (revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
        let recv_slot = worker_arena.slot_mut(1).expect("native recv slot 1");
        match read_native_io(&mut conn.io, recv_slot, &mut conn.read_buf) {
            Ok(eof) => peer_eof = eof,
            Err(()) => return true,
        }
    }

    if !conn.closing && !conn.awaiting_writer {
        let frame_slot = worker_arena.slot_mut(0).expect("native frame slot 0");
        if process_native_frames(handle, conn, frame_slot, payload_scratch, ctx) {
            return true;
        }
    }

    if flush_native_conn(conn).is_err() {
        return true;
    }

    if conn.closing && !conn.awaiting_writer && !conn.has_pending_write() {
        return true;
    }

    peer_eof
        && !conn.awaiting_writer
        && conn.pending_batch.is_empty()
        && conn.unread().is_empty()
        && !conn.has_pending_write()
}

pub(super) fn handle_native_writer_reply(
    reply: WriteReply,
    native_slab: &mut NativeConnSlab,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    let ReplyMeta {
        stream_id,
        ns_id,
        req_tx_id,
        op,
        req_flags,
        use_crc,
    } = reply.meta;
    let Some(conn) = native_slab.get_mut(reply.handle) else {
        if let Some(tx_id) = reply.conn_tx {
            push_to_writer_ring(ctx.to_writer, WriteReq::AbortTx { tx_id });
            ctx.pushed_to_writer = true;
        }
        return false;
    };
    conn.awaiting_writer = false;

    let mut close_now = false;
    let topo_snap = ctx.topology_watch.current();
    let id_epoch = ctx.identity.epoch();
    if conn.authenticated
        && (conn.last_topology_epoch != topo_snap.epoch.0 || conn.last_identity_epoch != id_epoch)
    {
        close_now =
            send_topology_hint(conn, &topo_snap, id_epoch, frame_slot, payload_scratch, ctx);
    }

    if !close_now {
        let crc_flag = if use_crc { NativeFlags::CRC32C } else { 0 };
        match NativeOp::from_u8(op) {
            Some(NativeOp::BeginTx) => match reply.result {
                Ok(_) => {
                    if let Some(engine_tx_id) = reply.conn_tx {
                        let wire_tx_id = conn.next_tx_id;
                        conn.next_tx_id = conn.next_tx_id.wrapping_add(1).max(1);
                        let tx_ns = if ns_id != 0 {
                            NamespaceId(ns_id)
                        } else {
                            conn.ns_id
                        };
                        conn.active_txs.insert(
                            wire_tx_id,
                            ActiveNativeTx {
                                engine_tx_id,
                                ns_id: tx_ns,
                            },
                        );
                        close_now = send_ok_ack(
                            conn,
                            stream_id,
                            ns_id,
                            wire_tx_id,
                            0,
                            "BEGIN",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                    } else {
                        close_now = send_error_resp(
                            conn,
                            stream_id,
                            ns_id,
                            0,
                            *b"XX000",
                            500,
                            "failed to allocate transaction handle",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                    }
                }
                Err(e) => {
                    close_now = send_zenon_error(
                        conn,
                        stream_id,
                        ns_id,
                        0,
                        &e,
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    );
                }
            },
            Some(NativeOp::CommitTx) => {
                conn.active_txs.remove(&req_tx_id);
                match reply.result {
                    Ok(_) => {
                        close_now = send_ok_ack(
                            conn,
                            stream_id,
                            ns_id,
                            req_tx_id,
                            0,
                            "COMMIT",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                    }
                    Err(e) => {
                        close_now = send_zenon_error(
                            conn,
                            stream_id,
                            ns_id,
                            req_tx_id,
                            &e,
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                    }
                }
            }
            Some(NativeOp::RollbackTx) => {
                conn.active_txs.remove(&req_tx_id);
                match reply.result {
                    Ok(_) => {
                        close_now = send_ok_ack(
                            conn,
                            stream_id,
                            ns_id,
                            req_tx_id,
                            0,
                            "ROLLBACK",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                    }
                    Err(e) => {
                        close_now = send_zenon_error(
                            conn,
                            stream_id,
                            ns_id,
                            req_tx_id,
                            &e,
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                    }
                }
            }
            _ => match reply.result {
                Ok(exec) => {
                    if req_tx_id != 0 && reply.conn_tx.is_none() {
                        conn.active_txs.remove(&req_tx_id);
                    }
                    close_now = send_exec_result(
                        conn,
                        stream_id,
                        ns_id,
                        req_tx_id,
                        req_flags,
                        crc_flag,
                        &exec,
                        frame_slot,
                        payload_scratch,
                    );
                }
                Err(e) => {
                    if req_tx_id != 0 && (!reply.tx_still_pending || reply.conn_tx.is_none()) {
                        conn.active_txs.remove(&req_tx_id);
                    }
                    close_now = send_zenon_error(
                        conn,
                        stream_id,
                        ns_id,
                        req_tx_id,
                        &e,
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    );
                }
            },
        }
    }

    if close_now {
        conn.closing = true;
        return true;
    }

    if !conn.closing
        && !conn.awaiting_writer
        && process_native_frames(reply.handle, conn, frame_slot, payload_scratch, ctx)
    {
        conn.closing = true;
        return true;
    }

    if flush_native_conn(conn).is_err() {
        conn.closing = true;
        return true;
    }
    false
}

fn process_native_frames(
    handle: ConnHandle,
    conn: &mut NativeConn,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    loop {
        if conn.closing || conn.awaiting_writer {
            return false;
        }

        if let Some(sub_frame) = conn.pending_batch.pop_front() {
            let (hdr, payload) = match decode_znw1_frame(&sub_frame) {
                Ok(pair) => pair,
                Err(e) => {
                    let crc_flag = conn.crc_flag();
                    let _ = send_error_resp(
                        conn,
                        0,
                        conn.ns_id.0,
                        0,
                        *b"08P01",
                        400,
                        &e.to_string(),
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    );
                    conn.closing = true;
                    return false;
                }
            };
            let (close_now, dispatched) = handle_single_frame(
                handle,
                conn,
                hdr,
                payload,
                true,
                frame_slot,
                payload_scratch,
                ctx,
            );
            if close_now {
                return true;
            }
            if dispatched {
                conn.awaiting_writer = true;
                return false;
            }
            continue;
        }

        let unread = conn.unread();
        if unread.len() < ZNW1_HEADER_SIZE {
            return false;
        }
        let magic = u32::from_le_bytes([unread[0], unread[1], unread[2], unread[3]]);
        if magic != ZNW1_MAGIC {
            let crc_flag = conn.crc_flag();
            let _ = send_error_resp(
                conn,
                0,
                conn.ns_id.0,
                0,
                *b"08P01",
                400,
                &format!("invalid znw1 magic: 0x{magic:08X}"),
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            conn.closing = true;
            return false;
        }
        let payload_len =
            u32::from_le_bytes([unread[24], unread[25], unread[26], unread[27]]) as usize;
        if payload_len > ZNW1_MAX_PAYLOAD {
            let crc_flag = conn.crc_flag();
            let _ = send_error_resp(
                conn,
                0,
                conn.ns_id.0,
                0,
                *b"08P01",
                400,
                "znw1 payload exceeds max 32 KiB frame limit",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            conn.closing = true;
            return false;
        }
        let frame_len = ZNW1_HEADER_SIZE + payload_len;
        if unread.len() < frame_len {
            return false;
        }

        let raw_copy = unread[..frame_len].to_vec();
        conn.consume_read(frame_len);
        let (hdr, payload) = match decode_znw1_frame(&raw_copy) {
            Ok(pair) => pair,
            Err(e) => {
                let crc_flag = conn.crc_flag();
                let _ = send_error_resp(
                    conn,
                    0,
                    conn.ns_id.0,
                    0,
                    *b"08P01",
                    400,
                    &e.to_string(),
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
                conn.closing = true;
                return false;
            }
        };

        let (close_now, dispatched) = handle_single_frame(
            handle,
            conn,
            hdr,
            payload,
            false,
            frame_slot,
            payload_scratch,
            ctx,
        );
        if close_now {
            return true;
        }
        if dispatched {
            conn.awaiting_writer = true;
            return false;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_single_frame(
    handle: ConnHandle,
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    in_batch: bool,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> (bool, bool) {
    let Some(op) = NativeOp::from_u8(hdr.op) else {
        let crc_flag = conn.crc_flag();
        let close = send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"08P01",
            400,
            "unknown znw1 opcode",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
        return (close, false);
    };

    if let Some(client_tls) = &ctx.cfg.client_tls
        && client_tls.check_tls_session(&mut conn.tls_meta).is_err()
    {
        ctx.forward_pool
            .on_identity_epoch_change(ctx.identity.epoch(), Some(conn.identity.tenant_id));
        let crc_flag = conn.crc_flag();
        let close = send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"28P01",
            401,
            "certificate revoked",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
        conn.closing = true;
        return (close, false);
    }

    match op {
        NativeOp::Hello => {
            let close = handle_hello(conn, hdr, payload, frame_slot, payload_scratch, ctx);
            (close, false)
        }
        NativeOp::AuthPassword => {
            let close = handle_auth_password(conn, hdr, payload, frame_slot, payload_scratch, ctx);
            (close, false)
        }
        NativeOp::AuthScramStart => {
            let close =
                handle_auth_scram_start(conn, hdr, payload, frame_slot, payload_scratch, ctx);
            (close, false)
        }
        NativeOp::AuthScramContinue => {
            let close =
                handle_auth_scram_continue(conn, hdr, payload, frame_slot, payload_scratch, ctx);
            (close, false)
        }
        NativeOp::Ping => {
            let crc_flag = conn.crc_flag();
            let close = send_ok_ack(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                0,
                "PONG",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            (close, false)
        }
        NativeOp::CreditAck => {
            let delta = if payload.len() >= 4 {
                u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
            } else {
                64
            };
            conn.stream_credits = conn.stream_credits.saturating_add(delta);
            (false, false)
        }
        NativeOp::Close => {
            conn.closing = true;
            (false, false)
        }
        NativeOp::BatchExec => {
            if in_batch {
                let crc_flag = conn.crc_flag();
                let close = send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    hdr.tx_id,
                    *b"08P01",
                    400,
                    "nested BatchExec is not permitted",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
                return (close, false);
            }
            let close = handle_batch_exec(conn, hdr, payload, frame_slot, payload_scratch);
            (close, false)
        }
        NativeOp::Query
        | NativeOp::Prepare
        | NativeOp::ExecPrepared
        | NativeOp::BeginTx
        | NativeOp::CommitTx
        | NativeOp::RollbackTx => {
            let (target_ns, req_identity) =
                match validate_authed_request(conn, hdr, frame_slot, payload_scratch, ctx) {
                    Ok(pair) => pair,
                    Err(close) => return (close, false),
                };
            match op {
                NativeOp::Query => {
                    let Ok(sql) = std::str::from_utf8(payload) else {
                        let crc_flag = conn.crc_flag();
                        let close = send_error_resp(
                            conn,
                            hdr.stream_id,
                            hdr.ns_id,
                            hdr.tx_id,
                            *b"22021",
                            400,
                            "invalid UTF-8 SQL payload",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                        return (close, false);
                    };
                    dispatch_native_sql(
                        handle,
                        conn,
                        hdr,
                        target_ns,
                        req_identity,
                        sql,
                        Vec::new(),
                        frame_slot,
                        payload_scratch,
                        ctx,
                    )
                }
                NativeOp::Prepare => {
                    let close = handle_prepare(
                        conn,
                        hdr,
                        target_ns,
                        req_identity,
                        payload,
                        frame_slot,
                        payload_scratch,
                        ctx,
                    );
                    (close, false)
                }
                NativeOp::ExecPrepared => {
                    let req = match ExecPreparedReq::decode(payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let crc_flag = conn.crc_flag();
                            let close = send_error_resp(
                                conn,
                                hdr.stream_id,
                                hdr.ns_id,
                                hdr.tx_id,
                                *b"08P01",
                                400,
                                &e.to_string(),
                                crc_flag,
                                frame_slot,
                                payload_scratch,
                            );
                            return (close, false);
                        }
                    };
                    let Some(stmt) = conn.prepared_stmts.get(&req.stmt_id) else {
                        let crc_flag = conn.crc_flag();
                        let close = send_error_resp(
                            conn,
                            hdr.stream_id,
                            hdr.ns_id,
                            hdr.tx_id,
                            *b"26000",
                            404,
                            &format!("prepared statement {} does not exist", req.stmt_id),
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                        return (close, false);
                    };
                    if req.params.len() != stmt.param_oids.len() {
                        let crc_flag = conn.crc_flag();
                        let close = send_error_resp(
                            conn,
                            hdr.stream_id,
                            hdr.ns_id,
                            hdr.tx_id,
                            *b"08P01",
                            400,
                            &format!(
                                "expected {} parameters, got {}",
                                stmt.param_oids.len(),
                                req.params.len()
                            ),
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                        return (close, false);
                    }
                    let sql = stmt.sql.clone();
                    let params =
                        match convert_wire_params(&req.params, &stmt.param_oids, &stmt.param_types)
                        {
                            Ok(p) => p,
                            Err(e) => {
                                let crc_flag = conn.crc_flag();
                                let close = send_zenon_error(
                                    conn,
                                    hdr.stream_id,
                                    hdr.ns_id,
                                    hdr.tx_id,
                                    &e,
                                    crc_flag,
                                    frame_slot,
                                    payload_scratch,
                                );
                                return (close, false);
                            }
                        };
                    dispatch_native_sql(
                        handle,
                        conn,
                        hdr,
                        target_ns,
                        req_identity,
                        &sql,
                        params,
                        frame_slot,
                        payload_scratch,
                        ctx,
                    )
                }
                NativeOp::BeginTx => {
                    push_to_writer_ring(
                        ctx.to_writer,
                        WriteReq::Exec {
                            worker_id: ctx.worker_id,
                            handle,
                            ns_id: target_ns,
                            conn_tx: None,
                            sql: String::from("BEGIN"),
                            params: Vec::new(),
                            meta: ReplyMeta {
                                stream_id: hdr.stream_id,
                                ns_id: hdr.ns_id,
                                req_tx_id: 0,
                                op: NativeOp::BeginTx as u8,
                                req_flags: hdr.flags,
                                use_crc: conn.use_crc,
                            },
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, true)
                }
                NativeOp::CommitTx => {
                    let Some(active) = conn.active_txs.get(&hdr.tx_id) else {
                        let crc_flag = conn.crc_flag();
                        let close = send_error_resp(
                            conn,
                            hdr.stream_id,
                            hdr.ns_id,
                            hdr.tx_id,
                            *b"25P01",
                            400,
                            "no active transaction for tx_id",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                        return (close, false);
                    };
                    push_to_writer_ring(
                        ctx.to_writer,
                        WriteReq::Exec {
                            worker_id: ctx.worker_id,
                            handle,
                            ns_id: active.ns_id,
                            conn_tx: Some(active.engine_tx_id),
                            sql: String::from("COMMIT"),
                            params: Vec::new(),
                            meta: ReplyMeta {
                                stream_id: hdr.stream_id,
                                ns_id: hdr.ns_id,
                                req_tx_id: hdr.tx_id,
                                op: NativeOp::CommitTx as u8,
                                req_flags: hdr.flags,
                                use_crc: conn.use_crc,
                            },
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, true)
                }
                NativeOp::RollbackTx => {
                    let Some(active) = conn.active_txs.get(&hdr.tx_id) else {
                        let crc_flag = conn.crc_flag();
                        let close = send_error_resp(
                            conn,
                            hdr.stream_id,
                            hdr.ns_id,
                            hdr.tx_id,
                            *b"25P01",
                            400,
                            "no active transaction for tx_id",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                        return (close, false);
                    };
                    push_to_writer_ring(
                        ctx.to_writer,
                        WriteReq::Exec {
                            worker_id: ctx.worker_id,
                            handle,
                            ns_id: active.ns_id,
                            conn_tx: Some(active.engine_tx_id),
                            sql: String::from("ROLLBACK"),
                            params: Vec::new(),
                            meta: ReplyMeta {
                                stream_id: hdr.stream_id,
                                ns_id: hdr.ns_id,
                                req_tx_id: hdr.tx_id,
                                op: NativeOp::RollbackTx as u8,
                                req_flags: hdr.flags,
                                use_crc: conn.use_crc,
                            },
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, true)
                }
                _ => (false, false),
            }
        }
        NativeOp::ChunkData | NativeOp::TopologyHint | NativeOp::OkAck | NativeOp::ErrorResp => {
            let crc_flag = conn.crc_flag();
            let close = send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"08P01",
                400,
                "unexpected server-only znw1 opcode from client",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            (close, false)
        }
    }
}

fn handle_hello(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> bool {
    conn.use_crc = !(conn.io.is_tls() && (hdr.flags & NativeFlags::CRC32C) == 0);
    let crc_flag = conn.crc_flag();
    let req = match HelloReq::decode(payload) {
        Ok(r) => r,
        Err(e) => {
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                0,
                *b"08P01",
                400,
                &e.to_string(),
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
    };

    conn.hello_user = req.user;
    conn.requested_ns = if req.ns_name.trim().is_empty() {
        None
    } else {
        Some(req.ns_name.trim().to_owned())
    };
    conn.hello_done = true;

    let rsnap = ctx.read_snapshot.load();
    let topo_epoch = ctx.topology_watch.current().epoch.0;
    let id_epoch = ctx.identity.epoch();

    let client_auth_mode = ctx
        .cfg
        .client_tls
        .as_ref()
        .map_or(ClientAuthMode::None, |t| t.client_auth_mode());
    let is_mtls_cert = client_auth_mode == ClientAuthMode::MtlsCertIdentity;

    if client_auth_mode == ClientAuthMode::MtlsWithScram {
        let Some(cert_user) = conn.tls_cert_user.clone() else {
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                0,
                0,
                *b"28P01",
                401,
                "missing identity in client certificate",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        };
        if !conn.hello_user.is_empty() && conn.hello_user != cert_user {
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                0,
                0,
                *b"28000",
                401,
                "certificate identity mismatch",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
        if conn.hello_user.is_empty() {
            conn.hello_user = cert_user;
        }
    }

    if is_mtls_cert {
        let Some(cert_user) = conn.tls_cert_user.clone() else {
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                0,
                0,
                *b"28P01",
                401,
                "missing identity in client certificate",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        };
        if !conn.hello_user.is_empty() && conn.hello_user != cert_user {
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                0,
                0,
                *b"28000",
                401,
                "certificate identity mismatch",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
        if conn.hello_user.is_empty() {
            conn.hello_user = cert_user.clone();
        }
        if ctx.cfg.auth.is_identity() {
            let id_snap = ctx.identity.snapshot_guard();
            let resolved = match id_snap.authenticate_user_lookup(&cert_user) {
                Some((uid, _, _, _, _, _)) => {
                    resolve_login_session(&id_snap, &rsnap, uid, conn.requested_ns.as_deref())
                }
                None => Err(ZenonError::AuthFailed("authentication failed".into())),
            };
            match resolved {
                Ok((resolved_ns, cache)) => {
                    conn.ns_id = resolved_ns;
                    conn.identity = cache;
                    conn.authenticated = true;
                }
                Err(ZenonError::NotFound(msg)) => {
                    conn.closing = true;
                    return send_error_resp(
                        conn,
                        hdr.stream_id,
                        0,
                        0,
                        *b"42P01",
                        404,
                        &msg,
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    );
                }
                Err(e) => {
                    conn.closing = true;
                    return send_error_resp(
                        conn,
                        hdr.stream_id,
                        0,
                        0,
                        *b"28P01",
                        401,
                        &e.to_string(),
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    );
                }
            }
        } else {
            let resolved_ns = match conn.requested_ns.as_deref() {
                Some(ns_name) => match resolve_ns_id_from_str(&rsnap, ns_name) {
                    Some(id) => NamespaceId(id),
                    None => {
                        conn.closing = true;
                        return send_error_resp(
                            conn,
                            hdr.stream_id,
                            0,
                            0,
                            *b"42P01",
                            404,
                            "namespace not found",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                    }
                },
                None => NamespaceId(DEFAULT_TENANT_ID),
            };
            conn.ns_id = resolved_ns;
            conn.identity = SessionIdentityCache::root(id_epoch);
            conn.authenticated = true;
        }
        conn.last_topology_epoch = topo_epoch;
        conn.last_identity_epoch = id_epoch;
        let ack = HelloAck {
            server_version: ZNW1_SERVER_VERSION,
            session_id: conn.session_id,
            ns_id: conn.ns_id.0,
            max_streams: ZNW1_MAX_STREAMS,
            topology_epoch: topo_epoch,
            identity_epoch: id_epoch,
            auth_required: AUTH_REQUIRED_CERT_IDENTITY,
        };
        return send_hello_ack(
            conn,
            hdr.stream_id,
            &ack,
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    }

    let resolved_ns = match conn.requested_ns.as_deref() {
        Some(ns_name) => match resolve_ns_id_from_str(&rsnap, ns_name) {
            Some(id) => NamespaceId(id),
            None => {
                if !ctx.cfg.auth.is_identity() {
                    conn.closing = true;
                    return send_error_resp(
                        conn,
                        hdr.stream_id,
                        0,
                        0,
                        *b"42P01",
                        404,
                        "namespace not found",
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    );
                }
                NamespaceId(DEFAULT_TENANT_ID)
            }
        },
        None => NamespaceId(DEFAULT_TENANT_ID),
    };
    conn.ns_id = resolved_ns;

    let auth_required = match &ctx.cfg.auth {
        AuthMode::Trust => {
            conn.authenticated = true;
            conn.identity = SessionIdentityCache::root(id_epoch);
            AUTH_REQUIRED_NONE
        }
        AuthMode::Cleartext { .. } => {
            conn.authenticated = false;
            AUTH_REQUIRED_PASSWORD
        }
        AuthMode::ScramSha256 { .. } | AuthMode::Identity { .. } => {
            conn.authenticated = false;
            AUTH_REQUIRED_SCRAM
        }
    };

    conn.last_topology_epoch = topo_epoch;
    conn.last_identity_epoch = id_epoch;
    let ack = HelloAck {
        server_version: ZNW1_SERVER_VERSION,
        session_id: conn.session_id,
        ns_id: conn.ns_id.0,
        max_streams: ZNW1_MAX_STREAMS,
        topology_epoch: topo_epoch,
        identity_epoch: id_epoch,
        auth_required,
    };
    send_hello_ack(
        conn,
        hdr.stream_id,
        &ack,
        crc_flag,
        frame_slot,
        payload_scratch,
    )
}

fn handle_auth_password(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> bool {
    let crc_flag = conn.crc_flag();
    let (username, password) = if let Ok((u, p)) = decode_l4_auth_payload(payload) {
        let user = if u.is_empty() {
            conn.hello_user.clone()
        } else {
            u.to_owned()
        };
        (user, p.to_owned())
    } else if let Ok(pass_str) = std::str::from_utf8(payload) {
        (conn.hello_user.clone(), pass_str.to_owned())
    } else {
        conn.closing = true;
        return send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            0,
            *b"08P01",
            400,
            "invalid AuthPassword payload",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    };

    match &ctx.cfg.auth {
        AuthMode::Trust => {
            conn.authenticated = true;
            conn.identity = SessionIdentityCache::root(ctx.identity.epoch());
            send_ok_ack(
                conn,
                hdr.stream_id,
                conn.ns_id.0,
                0,
                0,
                "AUTH OK",
                crc_flag,
                frame_slot,
                payload_scratch,
            )
        }
        AuthMode::Cleartext {
            user: exp_user,
            password: exp_pass,
        } => {
            let user_ok = exp_user.is_empty() || username == *exp_user;
            if user_ok && password == *exp_pass {
                conn.authenticated = true;
                conn.identity = SessionIdentityCache::root(ctx.identity.epoch());
                send_ok_ack(
                    conn,
                    hdr.stream_id,
                    conn.ns_id.0,
                    0,
                    0,
                    "AUTH OK",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                )
            } else {
                conn.closing = true;
                send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    401,
                    "authentication failed",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                )
            }
        }
        AuthMode::ScramSha256 { .. } => {
            conn.closing = true;
            send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                0,
                *b"28P01",
                401,
                "SCRAM-SHA-256 authentication required",
                crc_flag,
                frame_slot,
                payload_scratch,
            )
        }
        AuthMode::Identity { .. } => {
            let now_ms = CoreClock::wall_ms();
            if let Err(e) = ctx
                .rate_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_allowed(&username, conn.peer_ip, now_ms)
            {
                conn.closing = true;
                return send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    429,
                    &e.to_string(),
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
            }
            let id_snap = ctx.identity.snapshot_guard();
            let rsnap = ctx.read_snapshot.load();
            let Some((uid, _, _, _, _, scram)) = id_snap.authenticate_user_lookup(&username) else {
                ctx.rate_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure(&username, conn.peer_ip, now_ms);
                conn.closing = true;
                return send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    401,
                    "authentication failed",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
            };
            if !verify_password_direct(&password, scram) {
                ctx.rate_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure(&username, conn.peer_ip, now_ms);
                conn.closing = true;
                return send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    401,
                    "authentication failed",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
            }
            let resolved = resolve_native_identity_login(&id_snap, &rsnap, uid, conn, hdr.ns_id);
            match resolved {
                Ok((resolved_ns, cache)) => {
                    ctx.rate_limiter
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_success(&username, conn.peer_ip);
                    conn.ns_id = resolved_ns;
                    conn.identity = cache;
                    conn.authenticated = true;
                    conn.last_identity_epoch = id_snap.epoch;
                    send_ok_ack(
                        conn,
                        hdr.stream_id,
                        resolved_ns.0,
                        0,
                        0,
                        "AUTH OK",
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    )
                }
                Err(ZenonError::NotFound(msg)) => {
                    conn.closing = true;
                    send_error_resp(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        0,
                        *b"42P01",
                        404,
                        &msg,
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    )
                }
                Err(e) => {
                    conn.closing = true;
                    send_error_resp(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        0,
                        *b"28P01",
                        401,
                        &e.to_string(),
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    )
                }
            }
        }
    }
}

fn handle_auth_scram_start(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> bool {
    let crc_flag = conn.crc_flag();
    let sasl_payload = if payload.starts_with(b"SCRAM-SHA-256\0") {
        payload.to_vec()
    } else {
        let mut wrapped = Vec::with_capacity(SCRAM_MECHANISM.len() + 5 + payload.len());
        wrapped.extend_from_slice(SCRAM_MECHANISM.as_bytes());
        wrapped.push(0);
        wrapped.extend_from_slice(&(payload.len() as i32).to_be_bytes());
        wrapped.extend_from_slice(payload);
        wrapped
    };

    let username = if !conn.hello_user.is_empty() {
        conn.hello_user.clone()
    } else {
        extract_scram_user(&sasl_payload).unwrap_or_default()
    };

    let (mut server, pending_user) = match &ctx.cfg.auth {
        AuthMode::ScramSha256 { user, creds } => {
            if !user.is_empty() && username != *user {
                conn.closing = true;
                return send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    401,
                    "authentication failed",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
            }
            (ScramServer::new(creds.clone()), None)
        }
        AuthMode::Identity { .. } => {
            let now_ms = CoreClock::wall_ms();
            if let Err(e) = ctx
                .rate_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_allowed(&username, conn.peer_ip, now_ms)
            {
                conn.closing = true;
                return send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    429,
                    &e.to_string(),
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
            }
            let id_snap = ctx.identity.snapshot_guard();
            let Some((uid, _, _, _, _, scram)) = id_snap.authenticate_user_lookup(&username) else {
                ctx.rate_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure(&username, conn.peer_ip, now_ms);
                conn.closing = true;
                return send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    401,
                    "authentication failed",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
            };
            (
                ScramServer::new(ScramCredentials::from_identity_record(scram)),
                Some((uid, username)),
            )
        }
        AuthMode::Trust | AuthMode::Cleartext { .. } => {
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                0,
                *b"28P01",
                401,
                "SCRAM authentication not enabled",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
    };

    let server_first = match server.handle_client_first(&sasl_payload) {
        Ok(s) => s,
        Err(e) => {
            if let Some((_, uname)) = pending_user {
                ctx.rate_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure(&uname, conn.peer_ip, CoreClock::wall_ms());
            }
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                0,
                *b"28P01",
                401,
                &e.to_string(),
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
    };
    conn.scram = Some(server);
    conn.pending_scram_user = pending_user;

    let resp_hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id: hdr.stream_id,
        ns_id: conn.ns_id.0,
        op: NativeOp::AuthScramContinue as u8,
        flags: NativeFlags::EOS | crc_flag,
        bucket_id: 0,
        tx_id: 0,
        payload_len: server_first.len() as u32,
        crc32c: 0,
    };
    send_znw1_frame(conn, &resp_hdr, server_first.as_bytes(), frame_slot)
}

fn handle_auth_scram_continue(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> bool {
    let crc_flag = conn.crc_flag();
    let Some(mut server) = conn.scram.take() else {
        conn.closing = true;
        return send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            0,
            *b"08P01",
            400,
            "SCRAM handshake not initialized",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    };

    let server_final = match server.handle_client_final(payload) {
        Ok(v) => v,
        Err(_) => {
            if let Some((_, uname)) = conn.pending_scram_user.take() {
                ctx.rate_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure(&uname, conn.peer_ip, CoreClock::wall_ms());
            }
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                0,
                *b"28P01",
                401,
                "authentication failed",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
    };

    if let Some((uid, uname)) = conn.pending_scram_user.take() {
        ctx.rate_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_success(&uname, conn.peer_ip);
        let id_snap = ctx.identity.snapshot_guard();
        let rsnap = ctx.read_snapshot.load();
        match resolve_native_identity_login(&id_snap, &rsnap, uid, conn, hdr.ns_id) {
            Ok((resolved_ns, cache)) => {
                conn.ns_id = resolved_ns;
                conn.identity = cache;
                conn.authenticated = true;
                conn.last_identity_epoch = id_snap.epoch;
                send_ok_ack(
                    conn,
                    hdr.stream_id,
                    resolved_ns.0,
                    0,
                    0,
                    &server_final,
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                )
            }
            Err(ZenonError::NotFound(msg)) => {
                conn.closing = true;
                send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"42P01",
                    404,
                    &msg,
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                )
            }
            Err(e) => {
                conn.closing = true;
                send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    401,
                    &e.to_string(),
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                )
            }
        }
    } else {
        conn.authenticated = true;
        conn.identity = SessionIdentityCache::root(ctx.identity.epoch());
        send_ok_ack(
            conn,
            hdr.stream_id,
            conn.ns_id.0,
            0,
            0,
            &server_final,
            crc_flag,
            frame_slot,
            payload_scratch,
        )
    }
}

fn resolve_ns_id_from_str(rsnap: &ReadSnapshot, raw: &str) -> Option<u32> {
    if let Some(id) = rsnap.ns_id_by_name(raw) {
        return Some(id);
    }
    if let Ok(id) = raw.parse::<u32>()
        && rsnap.namespaces.iter().any(|n| n.ns_id == id)
    {
        return Some(id);
    }
    None
}

fn resolve_login_session(
    id_snap: &zenon_identity::IdentitySnapshot,
    rsnap: &ReadSnapshot,
    user_id: UserId,
    requested_ns: Option<&str>,
) -> Result<(NamespaceId, SessionIdentityCache)> {
    if let Some(req) = requested_ns {
        let target_ns = resolve_ns_id_from_str(rsnap, req)
            .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
        let cache = id_snap.resolve_session_for_namespace(user_id, target_ns)?;
        return Ok((NamespaceId(target_ns), cache));
    }
    if let Ok(cache) = id_snap.resolve_session_for_namespace(user_id, DEFAULT_TENANT_ID) {
        return Ok((NamespaceId(DEFAULT_TENANT_ID), cache));
    }
    if let Some(user) = id_snap.user_slot(user_id)
        && let Ok(cache) = id_snap.resolve_session_for_namespace(user_id, user.tenant_id)
    {
        return Ok((NamespaceId(user.tenant_id), cache));
    }
    for (ns_id, _) in id_snap.list_user_namespaces(user_id) {
        if let Ok(cache) = id_snap.resolve_session_for_namespace(user_id, ns_id) {
            return Ok((NamespaceId(ns_id), cache));
        }
    }
    Err(ZenonError::AuthFailed("no namespace binding".into()))
}

fn resolve_native_identity_login(
    id_snap: &zenon_identity::IdentitySnapshot,
    rsnap: &ReadSnapshot,
    user_id: UserId,
    conn: &NativeConn,
    hdr_ns_id: u32,
) -> Result<(NamespaceId, SessionIdentityCache)> {
    if conn.requested_ns.is_some() {
        return resolve_login_session(id_snap, rsnap, user_id, conn.requested_ns.as_deref());
    }
    if hdr_ns_id != 0 {
        if !rsnap.namespaces.iter().any(|n| n.ns_id == hdr_ns_id) {
            return Err(ZenonError::NotFound("namespace not found".into()));
        }
        let cache = id_snap.resolve_session_for_namespace(user_id, hdr_ns_id)?;
        return Ok((NamespaceId(hdr_ns_id), cache));
    }
    resolve_login_session(id_snap, rsnap, user_id, None)
}

fn extract_scram_user(sasl_payload: &[u8]) -> Option<String> {
    let mech_end = sasl_payload.iter().position(|&b| b == 0)?;
    if mech_end + 5 > sasl_payload.len() {
        return None;
    }
    let body = std::str::from_utf8(&sasl_payload[mech_end + 5..]).ok()?;
    for part in body.split(',') {
        if let Some(u) = part.strip_prefix("n=")
            && !u.is_empty()
        {
            return Some(u.to_owned());
        }
    }
    None
}

fn handle_batch_exec(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
) -> bool {
    let crc_flag = conn.crc_flag();
    if payload.is_empty() {
        return send_ok_ack(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            0,
            "BATCH 0",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    }
    let mut cursor = 0usize;
    let mut frames: Vec<Vec<u8>> = Vec::new();
    while cursor < payload.len() {
        if cursor + 4 > payload.len() {
            return send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"08P01",
                400,
                "truncated BatchExec sub-frame length",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
        let sub_len = u32::from_le_bytes(payload[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        if !(ZNW1_HEADER_SIZE..=ZNW1_MAX_FRAME_BYTES).contains(&sub_len)
            || cursor + sub_len > payload.len()
        {
            return send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"08P01",
                400,
                "invalid BatchExec sub-frame bounds",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
        frames.push(payload[cursor..cursor + sub_len].to_vec());
        cursor += sub_len;
    }
    for f in frames.into_iter().rev() {
        conn.pending_batch.push_front(f);
    }
    false
}

fn validate_authed_request(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> std::result::Result<(NamespaceId, SessionIdentityCache), bool> {
    let crc_flag = conn.crc_flag();
    if !conn.authenticated {
        let close = send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"28P01",
            401,
            "authentication required",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
        return Err(close);
    }

    let topo_snap = ctx.topology_watch.current();
    let id_epoch = ctx.identity.epoch();
    if (conn.last_topology_epoch != topo_snap.epoch.0 || conn.last_identity_epoch != id_epoch)
        && send_topology_hint(conn, &topo_snap, id_epoch, frame_slot, payload_scratch, ctx)
    {
        return Err(true);
    }

    let enforce = ctx.cfg.auth.is_identity();
    if hdr.ns_id == 0 || hdr.ns_id == conn.ns_id.0 {
        if enforce {
            let id_snap = ctx.identity.snapshot_guard();
            if conn.identity.cached_epoch != id_snap.epoch {
                match id_snap.refresh_session_for_namespace(conn.identity.user_id, conn.ns_id.0) {
                    Ok(refreshed) => conn.identity = refreshed,
                    Err(_) => {
                        ctx.forward_pool
                            .on_identity_epoch_change(id_snap.epoch, Some(conn.ns_id.0));
                        conn.closing = true;
                        let close = send_error_resp(
                            conn,
                            hdr.stream_id,
                            hdr.ns_id,
                            hdr.tx_id,
                            *b"28P01",
                            401,
                            "session revoked",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                        return Err(close);
                    }
                }
            }
        }
        return Ok((conn.ns_id, conn.identity));
    }

    let rsnap = ctx.read_snapshot.load();
    if !rsnap.namespaces.iter().any(|n| n.ns_id == hdr.ns_id) {
        let close = send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"42P01",
            404,
            "namespace not found",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
        return Err(close);
    }
    if enforce {
        let id_snap = ctx.identity.snapshot_guard();
        match id_snap.resolve_session_for_namespace(conn.identity.user_id, hdr.ns_id) {
            Ok(ns_cache) => Ok((NamespaceId(hdr.ns_id), ns_cache)),
            Err(_) => {
                let close = send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    hdr.tx_id,
                    *b"28P01",
                    401,
                    "namespace access denied",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
                Err(close)
            }
        }
    } else {
        Ok((NamespaceId(hdr.ns_id), conn.identity))
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_prepare(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    target_ns: NamespaceId,
    req_identity: SessionIdentityCache,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    let crc_flag = conn.crc_flag();
    let req = match PrepareReq::decode(payload) {
        Ok(r) => r,
        Err(e) => {
            return send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"08P01",
                400,
                &e.to_string(),
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
    };

    let trimmed = req.sql.trim().trim_end_matches(';').trim();
    if let Ok(stmt) = parse_sql(trimmed)
        && !check_native_stmt_perm(&stmt, target_ns, &req_identity, ctx)
    {
        return send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"42501",
            403,
            "permission denied",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    }

    let rsnap = ctx.read_snapshot.load();
    let info = match prepare_statement_on_snapshot(&rsnap, target_ns, ctx.plan_cache, &req.sql, &[])
    {
        Ok(i) => i,
        Err(e) => {
            return send_zenon_error(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                &e,
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
    };

    let stmt_id = conn.next_stmt_id;
    conn.next_stmt_id = conn.next_stmt_id.wrapping_add(1).max(1);
    let columns: Vec<WireColDesc> = info
        .output_cols
        .iter()
        .map(|c| WireColDesc {
            name: c.name.clone(),
            col_type: col_type_to_wire(c.col_type),
        })
        .collect();
    let param_count = info.param_oids.len() as u16;
    conn.prepared_stmts.insert(
        stmt_id,
        PreparedNativeStmt {
            sql: req.sql,
            param_oids: info.param_oids,
            param_types: info.param_types,
        },
    );

    let ack = PrepareAck {
        stmt_id,
        param_count,
        columns,
    };
    payload_scratch.clear();
    if ack.encode(payload_scratch).is_err() {
        return true;
    }
    let resp_hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id: hdr.stream_id,
        ns_id: hdr.ns_id,
        op: NativeOp::Prepare as u8,
        flags: NativeFlags::EOS | crc_flag,
        bucket_id: 0,
        tx_id: hdr.tx_id,
        payload_len: payload_scratch.len() as u32,
        crc32c: 0,
    };
    send_znw1_frame(conn, &resp_hdr, payload_scratch, frame_slot)
}

#[allow(clippy::too_many_arguments)]
fn dispatch_native_sql(
    handle: ConnHandle,
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    target_ns: NamespaceId,
    req_identity: SessionIdentityCache,
    sql: &str,
    params: Vec<Value>,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> (bool, bool) {
    let crc_flag = conn.crc_flag();
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let parsed = parse_sql(trimmed).ok();

    if let Some(ref stmt) = parsed {
        if let Some((view_name, query)) = match_system_view_query(target_ns, stmt) {
            let res = exec_system_view_for_user(&view_name, &query, req_identity.user_id, ctx);
            let close = match res {
                Ok(exec) => send_exec_result(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    hdr.tx_id,
                    hdr.flags,
                    crc_flag,
                    &exec,
                    frame_slot,
                    payload_scratch,
                ),
                Err(e) => send_zenon_error(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    hdr.tx_id,
                    &e,
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                ),
            };
            return (close, false);
        }

        if !check_native_stmt_perm(stmt, target_ns, &req_identity, ctx) {
            let close = send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"42501",
                403,
                "permission denied",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            return (close, false);
        }

        match stmt {
            Statement::ShowRoles => {
                let res = exec_show_roles(ctx.identity, &req_identity.to_actor());
                let close = match res {
                    Ok(exec) => send_exec_result(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        hdr.tx_id,
                        hdr.flags,
                        crc_flag,
                        &exec,
                        frame_slot,
                        payload_scratch,
                    ),
                    Err(e) => send_zenon_error(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        hdr.tx_id,
                        &e,
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    ),
                };
                return (close, false);
            }
            Statement::ShowUsers => {
                let res = exec_show_users(ctx.identity, &req_identity.to_actor());
                let close = match res {
                    Ok(exec) => send_exec_result(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        hdr.tx_id,
                        hdr.flags,
                        crc_flag,
                        &exec,
                        frame_slot,
                        payload_scratch,
                    ),
                    Err(e) => send_zenon_error(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        hdr.tx_id,
                        &e,
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    ),
                };
                return (close, false);
            }
            Statement::ShowNamespaces => {
                let res = exec_show_namespaces_for_user(req_identity.user_id, ctx);
                let close = match res {
                    Ok(exec) => send_exec_result(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        hdr.tx_id,
                        hdr.flags,
                        crc_flag,
                        &exec,
                        frame_slot,
                        payload_scratch,
                    ),
                    Err(e) => send_zenon_error(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        hdr.tx_id,
                        &e,
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    ),
                };
                return (close, false);
            }
            Statement::UseNamespace { name } => {
                let close = handle_use_namespace(
                    conn,
                    hdr,
                    name,
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                    ctx,
                );
                return (close, false);
            }
            Statement::CreateNamespace(_)
            | Statement::DropNamespace { .. }
            | Statement::SnapshotNamespace { .. }
            | Statement::ShowSnapshots { .. }
            | Statement::RollbackSnapshot { .. }
            | Statement::CloneNamespace { .. }
            | Statement::DropSnapshot { .. }
            | Statement::CreateBackupProfile { .. }
            | Statement::DropBackupProfile { .. } => {
                push_to_writer_ring(
                    ctx.to_writer,
                    WriteReq::NamespaceDdl {
                        worker_id: ctx.worker_id,
                        handle,
                        ns_id: target_ns,
                        actor: req_identity.to_actor(),
                        stmt: Box::new(stmt.clone()),
                        meta: ReplyMeta {
                            stream_id: hdr.stream_id,
                            ns_id: hdr.ns_id,
                            req_tx_id: hdr.tx_id,
                            op: hdr.op,
                            req_flags: hdr.flags,
                            use_crc: conn.use_crc,
                        },
                    },
                );
                ctx.pushed_to_writer = true;
                return (false, true);
            }
            Statement::CreateRole(_)
            | Statement::DropRole(_)
            | Statement::CreateUser(_)
            | Statement::DropUser { .. }
            | Statement::Grant(_)
            | Statement::Revoke(_)
            | Statement::ResetPassword { .. }
            | Statement::BindUserNamespace { .. }
            | Statement::UnbindUserNamespace { .. } => {
                push_to_writer_ring(
                    ctx.to_writer,
                    WriteReq::RbacDdl {
                        worker_id: ctx.worker_id,
                        handle,
                        actor: req_identity.to_actor(),
                        stmt: Box::new(stmt.clone()),
                        meta: ReplyMeta {
                            stream_id: hdr.stream_id,
                            ns_id: hdr.ns_id,
                            req_tx_id: hdr.tx_id,
                            op: hdr.op,
                            req_flags: hdr.flags,
                            use_crc: conn.use_crc,
                        },
                    },
                );
                ctx.pushed_to_writer = true;
                return (false, true);
            }
            _ => {}
        }
    }

    let conn_tx = if hdr.tx_id != 0 {
        let Some(active) = conn.active_txs.get(&hdr.tx_id) else {
            let close = send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"25P01",
                400,
                "no active transaction for tx_id",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            return (close, false);
        };
        if active.ns_id != target_ns {
            let close = send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"0A000",
                400,
                "cannot span namespaces within a single transaction",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            return (close, false);
        }
        Some(active.engine_tx_id)
    } else {
        None
    };

    if conn_tx.is_none() {
        let snap = ctx.read_snapshot.load();
        let gate = ctx.read_gate();
        match try_execute_local(
            &snap,
            target_ns,
            ctx.plan_cache,
            &mut conn.session_vars,
            ctx.metrics,
            gate,
            sql,
            &params,
        ) {
            LocalTryResult::Handled(Ok(exec)) => {
                let close = send_exec_result(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    hdr.tx_id,
                    hdr.flags,
                    crc_flag,
                    &exec,
                    frame_slot,
                    payload_scratch,
                );
                return (close, false);
            }
            LocalTryResult::Handled(Err(e)) => {
                let close = send_zenon_error(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    hdr.tx_id,
                    &e,
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
                return (close, false);
            }
            LocalTryResult::NeedsWriter => {}
        }
    }

    push_to_writer_ring(
        ctx.to_writer,
        WriteReq::Exec {
            worker_id: ctx.worker_id,
            handle,
            ns_id: target_ns,
            conn_tx,
            sql: sql.to_owned(),
            params,
            meta: ReplyMeta {
                stream_id: hdr.stream_id,
                ns_id: hdr.ns_id,
                req_tx_id: hdr.tx_id,
                op: hdr.op,
                req_flags: hdr.flags,
                use_crc: conn.use_crc,
            },
        },
    );
    ctx.pushed_to_writer = true;
    (false, true)
}

fn handle_use_namespace(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    name: &str,
    crc_flag: u8,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> bool {
    if !conn.active_txs.is_empty() {
        return send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"25001",
            400,
            "cannot switch namespace with open transactions",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    }
    let rsnap = ctx.read_snapshot.load();
    let Some(target_ns_id) = resolve_ns_id_from_str(&rsnap, name) else {
        return send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"42P01",
            404,
            "namespace not found",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    };
    if ctx.cfg.auth.is_identity() {
        let id_snap = ctx.identity.snapshot_guard();
        match id_snap.resolve_session_for_namespace(conn.identity.user_id, target_ns_id) {
            Ok(new_cache) => conn.identity = new_cache,
            Err(_) => {
                return send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    hdr.tx_id,
                    *b"42P01",
                    404,
                    "namespace not found",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
            }
        }
    }
    conn.ns_id = NamespaceId(target_ns_id);
    conn.prepared_stmts.clear();
    send_ok_ack(
        conn,
        hdr.stream_id,
        target_ns_id,
        hdr.tx_id,
        0,
        "USE NAMESPACE",
        crc_flag,
        frame_slot,
        payload_scratch,
    )
}

fn check_native_stmt_perm(
    stmt: &Statement,
    target_ns: NamespaceId,
    identity: &SessionIdentityCache,
    ctx: &WorkerCtx<'_>,
) -> bool {
    if !ctx.cfg.auth.is_identity() {
        return true;
    }
    let perms = required_permissions(stmt);
    if perms.is_empty() {
        return true;
    }
    let id_snap = ctx.identity.snapshot_guard();
    let is_ns_bind = matches!(
        stmt,
        Statement::BindUserNamespace { .. } | Statement::UnbindUserNamespace { .. }
    );
    let is_backup_profile = matches!(
        stmt,
        Statement::CreateBackupProfile { .. } | Statement::DropBackupProfile { .. }
    );
    let is_snap_ddl = matches!(
        stmt,
        Statement::SnapshotNamespace { .. }
            | Statement::RollbackSnapshot { .. }
            | Statement::CloneNamespace { .. }
            | Statement::DropSnapshot { .. }
    );
    if is_backup_profile {
        return target_ns.is_system()
            && (check_base_perm_fast(identity, id_snap.epoch, PermMask::BACKUP_ADMIN)
                || check_base_perm_fast(identity, id_snap.epoch, PermMask::SYSTEM_ADMIN));
    }
    if is_snap_ddl {
        return check_base_perm_fast(identity, id_snap.epoch, PermMask::CREATE_TABLE)
            || check_base_perm_fast(identity, id_snap.epoch, PermMask::SYSTEM_ADMIN);
    }
    if is_ns_bind {
        return check_base_perm_fast(identity, id_snap.epoch, PermMask::USER_ADMIN)
            || check_base_perm_fast(identity, id_snap.epoch, PermMask::SYSTEM_ADMIN);
    }
    let rsnap = ctx.read_snapshot.load();
    for (req_mask, table_name) in perms {
        if req_mask == PermMask::NONE || check_base_perm_fast(identity, id_snap.epoch, req_mask) {
            continue;
        }
        let table_id =
            table_name.and_then(|t| rsnap.table_id_by_name_in_ns(target_ns, t).map(|id| id.0));
        if check_perm_fast(identity, &id_snap, req_mask, table_id).is_err() {
            return false;
        }
    }
    true
}

#[inline(always)]
fn col_type_to_wire(ty: ColType) -> WireColType {
    match ty {
        ColType::Bool => WireColType::Bool,
        ColType::Int32 | ColType::Int64 => WireColType::Int64,
        ColType::Float64 => WireColType::Float64,
        ColType::Text => WireColType::Text,
        ColType::Bytes | ColType::Jsonb => WireColType::Bytes,
        ColType::Timestamp => WireColType::Timestamp,
        ColType::Uuid => WireColType::Uuid,
        ColType::Ulid => WireColType::Ulid,
    }
}

fn value_to_wire(col_type: WireColType, val: &Value) -> WireValue {
    match val {
        Value::Null => WireValue::Null,
        Value::Bool(b) => WireValue::Bool(*b),
        Value::Int32(v) => match col_type {
            WireColType::Float64 => WireValue::Float64(f64::from(*v)),
            WireColType::Timestamp => WireValue::Timestamp(i64::from(*v)),
            WireColType::Text => WireValue::Text(v.to_string()),
            _ => WireValue::Int64(i64::from(*v)),
        },
        Value::Int64(v) => match col_type {
            WireColType::Float64 => WireValue::Float64(*v as f64),
            WireColType::Timestamp => WireValue::Timestamp(*v),
            WireColType::Text => WireValue::Text(v.to_string()),
            _ => WireValue::Int64(*v),
        },
        Value::Float64(v) => match col_type {
            WireColType::Text => WireValue::Text(v.to_string()),
            _ => WireValue::Float64(*v),
        },
        Value::Text(s) => match col_type {
            WireColType::Bytes => WireValue::Bytes(s.as_bytes().to_vec()),
            _ => WireValue::Text(s.clone()),
        },
        Value::Bytes(b) => match col_type {
            WireColType::Text => WireValue::Text(String::from_utf8_lossy(b).into_owned()),
            _ => WireValue::Bytes(b.clone()),
        },
        Value::Timestamp(t) => match col_type {
            WireColType::Int64 => WireValue::Int64(*t),
            WireColType::Text => WireValue::Text(t.to_string()),
            _ => WireValue::Timestamp(*t),
        },
        Value::Uuid(u) => match col_type {
            WireColType::Text => WireValue::Text(val.to_pg_text().unwrap_or_default()),
            WireColType::Bytes => WireValue::Bytes(u.to_vec()),
            _ => WireValue::Uuid(*u),
        },
        Value::Ulid(u) => match col_type {
            WireColType::Text => WireValue::Text(val.to_pg_text().unwrap_or_default()),
            WireColType::Bytes => WireValue::Bytes(u.to_vec()),
            _ => WireValue::Ulid(*u),
        },
        Value::Jsonb(j) => match col_type {
            WireColType::Text => WireValue::Text(String::from_utf8_lossy(j).into_owned()),
            _ => WireValue::Bytes(j.clone()),
        },
    }
}

fn convert_wire_params(
    wire_params: &[WireValue],
    param_oids: &[u32],
    param_types: &[Option<ColType>],
) -> Result<Vec<Value>> {
    let mut out = Vec::with_capacity(wire_params.len());
    for (i, wv) in wire_params.iter().enumerate() {
        let expected_oid = param_oids.get(i).copied().unwrap_or(0);
        let expected_ty = param_types.get(i).copied().flatten();
        let v = match wv {
            WireValue::Null => Value::Null,
            WireValue::Bool(b) => Value::Bool(*b),
            WireValue::Int64(n) => {
                if (expected_ty == Some(ColType::Int32) || expected_oid == ColType::Int32.pg_oid())
                    && let Ok(n32) = i32::try_from(*n)
                {
                    Value::Int32(n32)
                } else {
                    Value::Int64(*n)
                }
            }
            WireValue::Float64(f) => Value::Float64(*f),
            WireValue::Text(s) => {
                if expected_ty == Some(ColType::Uuid) || expected_oid == ColType::Uuid.pg_oid() {
                    let b = parse_uuid_str(s).ok_or_else(|| {
                        ZenonError::InvalidArg(format!("invalid UUID literal '{s}'"))
                    })?;
                    Value::Uuid(b)
                } else if expected_ty == Some(ColType::Ulid) {
                    let b = parse_ulid_str(s).ok_or_else(|| {
                        ZenonError::InvalidArg(format!("invalid ULID literal '{s}'"))
                    })?;
                    Value::Ulid(b)
                } else {
                    Value::Text(s.clone())
                }
            }
            WireValue::Bytes(b) => {
                if (expected_ty == Some(ColType::Uuid) || expected_oid == ColType::Uuid.pg_oid())
                    && b.len() == 16
                {
                    Value::Uuid(b.as_slice().try_into().unwrap())
                } else if expected_ty == Some(ColType::Ulid) && b.len() == 16 {
                    Value::Ulid(b.as_slice().try_into().unwrap())
                } else {
                    Value::Bytes(b.clone())
                }
            }
            WireValue::Timestamp(t) => Value::Timestamp(*t),
            WireValue::Uuid(u) => Value::Uuid(*u),
            WireValue::Ulid(u) => Value::Ulid(*u),
        };
        out.push(v);
    }
    Ok(out)
}

fn schema_encoded_bytes(cols: &[WireColDesc]) -> usize {
    cols.iter().map(|c| 3 + c.name.len()).sum()
}

fn row_encoded_bytes(cols: &[WireColDesc], row: &[WireValue]) -> usize {
    let mut bytes = cols.len().div_ceil(8);
    for (col, val) in cols.iter().zip(row.iter()) {
        if matches!(val, WireValue::Null) {
            continue;
        }
        bytes += match (col.col_type, val) {
            (WireColType::Null, _) => 0,
            (WireColType::Bool, _) => 1,
            (WireColType::Int64 | WireColType::Float64 | WireColType::Timestamp, _) => 8,
            (WireColType::Uuid | WireColType::Ulid, _) => 16,
            (WireColType::Text, WireValue::Text(s)) => 4 + s.len(),
            (WireColType::Bytes, WireValue::Bytes(b)) => 4 + b.len(),
            _ => 8,
        };
    }
    bytes
}

fn columnar_fixed_bytes_per_row(cols: &[WireColDesc]) -> usize {
    cols.iter()
        .map(|c| match c.col_type {
            WireColType::Null => 0,
            WireColType::Bool => 1,
            WireColType::Int64 | WireColType::Float64 | WireColType::Timestamp => 8,
            WireColType::Uuid | WireColType::Ulid => 16,
            WireColType::Text | WireColType::Bytes => 0,
        })
        .sum()
}

fn columnar_row_var_bytes(row: &[WireValue]) -> usize {
    let mut bytes = 0usize;
    for val in row {
        match val {
            WireValue::Text(s) => bytes += 4 + s.len(),
            WireValue::Bytes(b) => bytes += 4 + b.len(),
            _ => {}
        }
    }
    bytes
}

#[allow(clippy::too_many_arguments)]
fn send_exec_result(
    conn: &mut NativeConn,
    stream_id: u32,
    ns_id: u32,
    tx_id: u64,
    req_flags: u8,
    crc_flag: u8,
    exec: &ExecResult,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
) -> bool {
    if exec.columns.is_empty() {
        return send_ok_ack(
            conn,
            stream_id,
            ns_id,
            tx_id,
            exec.rows_affected,
            &exec.command_tag,
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    }

    let wire_cols: Vec<WireColDesc> = exec
        .columns
        .iter()
        .map(|c| WireColDesc {
            name: c.name.clone(),
            col_type: col_type_to_wire(c.col_type),
        })
        .collect();
    let wire_rows: Vec<Vec<WireValue>> = exec
        .rows
        .iter()
        .map(|r| {
            wire_cols
                .iter()
                .zip(r.iter())
                .map(|(col, val)| value_to_wire(col.col_type, val))
                .collect()
        })
        .collect();

    let use_columnar =
        wire_rows.len() >= ZNW1_COLUMNAR_MIN_ROWS || (req_flags & NativeFlags::COLUMNAR) != 0;
    let col_flag = if use_columnar {
        NativeFlags::COLUMNAR
    } else {
        0
    };

    if wire_rows.is_empty() {
        payload_scratch.clear();
        let enc_res = if use_columnar {
            encode_columnar_chunk(&wire_cols, &[], true, payload_scratch)
        } else {
            encode_row_chunk(&wire_cols, &[], true, payload_scratch)
        };
        if enc_res.is_err() || payload_scratch.len() > ZNW1_MAX_PAYLOAD {
            return send_error_resp(
                conn,
                stream_id,
                ns_id,
                tx_id,
                *b"54000",
                500,
                "result schema exceeds ZNW1 max chunk size",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
        let hdr = NativeFrameHeader {
            magic: ZNW1_MAGIC,
            stream_id,
            ns_id,
            op: NativeOp::ChunkData as u8,
            flags: NativeFlags::EOS | col_flag | crc_flag,
            bucket_id: 0,
            tx_id,
            payload_len: payload_scratch.len() as u32,
            crc32c: 0,
        };
        conn.stream_credits = conn.stream_credits.saturating_sub(1);
        return send_znw1_frame(conn, &hdr, payload_scratch, frame_slot);
    }

    let schema_bytes = schema_encoded_bytes(&wire_cols);
    let fixed_per_row = columnar_fixed_bytes_per_row(&wire_cols);
    let mut start = 0usize;

    while start < wire_rows.len() {
        let include_schema = start == 0;
        let base_overhead = 7 + if include_schema { schema_bytes } else { 0 };
        let mut end = start;

        if use_columnar {
            let mut var_bytes = 0usize;
            while end < wire_rows.len() {
                let next_n = end - start + 1;
                let next_var = var_bytes + columnar_row_var_bytes(&wire_rows[end]);
                let est = base_overhead
                    + wire_cols.len() * next_n.div_ceil(8)
                    + fixed_per_row * next_n
                    + next_var;
                if est > ZNW1_MAX_PAYLOAD {
                    break;
                }
                var_bytes = next_var;
                end += 1;
            }
        } else {
            let mut used = base_overhead;
            while end < wire_rows.len() {
                let rb = row_encoded_bytes(&wire_cols, &wire_rows[end]);
                if used + rb > ZNW1_MAX_PAYLOAD {
                    break;
                }
                used += rb;
                end += 1;
            }
        }

        if end == start {
            return send_error_resp(
                conn,
                stream_id,
                ns_id,
                tx_id,
                *b"54000",
                500,
                "single row exceeds ZNW1 32 KiB max chunk payload",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }

        payload_scratch.clear();
        let enc_res = if use_columnar {
            encode_columnar_chunk(
                &wire_cols,
                &wire_rows[start..end],
                include_schema,
                payload_scratch,
            )
        } else {
            encode_row_chunk(
                &wire_cols,
                &wire_rows[start..end],
                include_schema,
                payload_scratch,
            )
        };
        if enc_res.is_err() || payload_scratch.len() > ZNW1_MAX_PAYLOAD {
            return send_error_resp(
                conn,
                stream_id,
                ns_id,
                tx_id,
                *b"XX000",
                500,
                "failed to encode ZNW1 result chunk",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }

        let eos_flag = if end == wire_rows.len() {
            NativeFlags::EOS
        } else {
            0
        };
        let hdr = NativeFrameHeader {
            magic: ZNW1_MAGIC,
            stream_id,
            ns_id,
            op: NativeOp::ChunkData as u8,
            flags: eos_flag | col_flag | crc_flag,
            bucket_id: 0,
            tx_id,
            payload_len: payload_scratch.len() as u32,
            crc32c: 0,
        };
        conn.stream_credits = conn.stream_credits.saturating_sub(1);
        if send_znw1_frame(conn, &hdr, payload_scratch, frame_slot) {
            return true;
        }
        start = end;
    }

    false
}

fn send_hello_ack(
    conn: &mut NativeConn,
    stream_id: u32,
    ack: &HelloAck,
    crc_flag: u8,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
) -> bool {
    payload_scratch.clear();
    if ack.encode(payload_scratch).is_err() {
        return true;
    }
    let hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id,
        ns_id: ack.ns_id,
        op: NativeOp::Hello as u8,
        flags: NativeFlags::EOS | crc_flag,
        bucket_id: 0,
        tx_id: 0,
        payload_len: payload_scratch.len() as u32,
        crc32c: 0,
    };
    send_znw1_frame(conn, &hdr, payload_scratch, frame_slot)
}

#[allow(clippy::too_many_arguments)]
fn send_ok_ack(
    conn: &mut NativeConn,
    stream_id: u32,
    ns_id: u32,
    tx_id: u64,
    rows_affected: u64,
    tag: &str,
    crc_flag: u8,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
) -> bool {
    let ok = OkAckPayload {
        rows_affected,
        tx_id,
        tag: tag.to_owned(),
    };
    payload_scratch.clear();
    if ok.encode(payload_scratch).is_err() {
        return true;
    }
    let hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id,
        ns_id,
        op: NativeOp::OkAck as u8,
        flags: NativeFlags::EOS | crc_flag,
        bucket_id: 0,
        tx_id,
        payload_len: payload_scratch.len() as u32,
        crc32c: 0,
    };
    send_znw1_frame(conn, &hdr, payload_scratch, frame_slot)
}

#[inline]
fn sqlstate_and_code_for_error(err: &ZenonError) -> ([u8; 5], u16) {
    match err {
        ZenonError::AuthFailed(_) => (*b"42501", 403),
        ZenonError::DuplicateKey(_) => (*b"23505", 409),
        ZenonError::TxConflict(_) => (*b"40001", 409),
        ZenonError::TxAborted(_) => (*b"25P02", 400),
        ZenonError::InvalidSql(_) => (*b"42601", 400),
        ZenonError::NotFound(_) => (*b"42P01", 404),
        ZenonError::QuotaExceeded(_) | ZenonError::Full(_) => (*b"53300", 429),
        ZenonError::WireProtocol(_) => (*b"08P01", 400),
        ZenonError::Timeout(_) => (*b"57014", 408),
        ZenonError::InvalidArg(_) => (*b"22000", 400),
        ZenonError::Io(_) | ZenonError::KernelUnsupported(_) | ZenonError::Corruption(_) => {
            (*b"XX000", 500)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn send_zenon_error(
    conn: &mut NativeConn,
    stream_id: u32,
    ns_id: u32,
    tx_id: u64,
    err: &ZenonError,
    crc_flag: u8,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
) -> bool {
    let (sqlstate, code) = sqlstate_and_code_for_error(err);
    send_error_resp(
        conn,
        stream_id,
        ns_id,
        tx_id,
        sqlstate,
        code,
        &err.to_string(),
        crc_flag,
        frame_slot,
        payload_scratch,
    )
}

#[allow(clippy::too_many_arguments)]
fn send_error_resp(
    conn: &mut NativeConn,
    stream_id: u32,
    ns_id: u32,
    tx_id: u64,
    sqlstate: [u8; 5],
    code: u16,
    message: &str,
    crc_flag: u8,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
) -> bool {
    let max_msg = ZNW1_MAX_PAYLOAD.saturating_sub(16);
    let truncated = if message.len() > max_msg {
        &message[..message.floor_char_boundary(max_msg)]
    } else {
        message
    };
    let err = ErrorRespPayload {
        sqlstate,
        code,
        message: truncated.to_owned(),
    };
    payload_scratch.clear();
    if err.encode(payload_scratch).is_err() {
        return true;
    }
    let hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id,
        ns_id,
        op: NativeOp::ErrorResp as u8,
        flags: NativeFlags::EOS | NativeFlags::ERROR | crc_flag,
        bucket_id: 0,
        tx_id,
        payload_len: payload_scratch.len() as u32,
        crc32c: 0,
    };
    send_znw1_frame(conn, &hdr, payload_scratch, frame_slot)
}

fn send_znw1_frame(
    conn: &mut NativeConn,
    hdr: &NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
) -> bool {
    let Ok(frame_len) = encode_znw1_frame(hdr, payload, frame_slot) else {
        return true;
    };
    write_native_frame(conn, &frame_slot[..frame_len])
}

fn read_native_io(
    io: &mut NativeConnIo,
    recv_slot: &mut [u8],
    out: &mut Vec<u8>,
) -> std::result::Result<bool, ()> {
    match io {
        NativeConnIo::Plain(tcp) | NativeConnIo::Tls(TlsStream::Ktls(tcp)) => {
            let fd = tcp.as_raw_fd();
            loop {
                // SAFETY: fd is a valid non-blocking socket and recv_slot is writable.
                let n = unsafe {
                    libc::recv(
                        fd,
                        recv_slot.as_mut_ptr().cast::<libc::c_void>(),
                        recv_slot.len(),
                        0,
                    )
                };
                if n == 0 {
                    return Ok(true);
                }
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == ErrorKind::WouldBlock {
                        return Ok(false);
                    }
                    if err.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(());
                }
                out.extend_from_slice(&recv_slot[..n as usize]);
            }
        }
        NativeConnIo::Tls(TlsStream::UserspaceServer(s)) => {
            loop {
                match s.conn.reader().read(recv_slot) {
                    Ok(0) => return Ok(true),
                    Ok(m) => out.extend_from_slice(&recv_slot[..m]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => return Err(()),
                }
            }
            loop {
                match s.conn.read_tls(&mut s.sock) {
                    Ok(0) => return Ok(true),
                    Ok(_) => {
                        if s.conn.process_new_packets().is_err() {
                            return Err(());
                        }
                        loop {
                            match s.conn.reader().read(recv_slot) {
                                Ok(0) => return Ok(true),
                                Ok(m) => out.extend_from_slice(&recv_slot[..m]),
                                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                                Err(_) => return Err(()),
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return Err(()),
                }
            }
        }
        NativeConnIo::Tls(TlsStream::UserspaceClient(_)) | NativeConnIo::TlsHandshaking { .. } => {
            Ok(false)
        }
    }
}

fn write_native_frame(conn: &mut NativeConn, frame: &[u8]) -> bool {
    match &conn.io {
        NativeConnIo::Plain(tcp) | NativeConnIo::Tls(TlsStream::Ktls(tcp)) => {
            if !conn.has_pending_write() {
                match write_fd_nonblocking(tcp.as_raw_fd(), frame) {
                    Ok(written) => {
                        if written == frame.len() {
                            return false;
                        }
                        conn.write_buf.clear();
                        conn.write_pos = 0;
                        conn.write_buf.extend_from_slice(&frame[written..]);
                        return false;
                    }
                    Err(_) => return true,
                }
            }
            conn.write_buf.extend_from_slice(frame);
            false
        }
        NativeConnIo::Tls(TlsStream::UserspaceServer(_)) => {
            conn.write_buf.extend_from_slice(frame);
            flush_native_conn(conn).is_err()
        }
        NativeConnIo::Tls(TlsStream::UserspaceClient(_)) | NativeConnIo::TlsHandshaking { .. } => {
            true
        }
    }
}

pub(super) fn flush_native_conn(conn: &mut NativeConn) -> Result<()> {
    match &mut conn.io {
        NativeConnIo::Plain(tcp) | NativeConnIo::Tls(TlsStream::Ktls(tcp)) => {
            let fd = tcp.as_raw_fd();
            while conn.write_pos < conn.write_buf.len() {
                let written = write_fd_nonblocking(fd, &conn.write_buf[conn.write_pos..])?;
                if written == 0 {
                    break;
                }
                conn.write_pos += written;
            }
        }
        NativeConnIo::Tls(TlsStream::UserspaceServer(s)) => loop {
            while s.conn.wants_write() {
                match s.conn.write_tls(&mut s.sock) {
                    Ok(0) => {
                        return Err(ZenonError::Io(std::io::Error::new(
                            ErrorKind::WriteZero,
                            "native tls socket closed during write",
                        )));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(ZenonError::Io(e)),
                }
            }
            if s.conn.wants_write() || conn.write_pos >= conn.write_buf.len() {
                break;
            }
            let n = s.conn.writer().write(&conn.write_buf[conn.write_pos..])?;
            if n == 0 {
                break;
            }
            conn.write_pos += n;
        },
        NativeConnIo::Tls(TlsStream::UserspaceClient(_)) | NativeConnIo::TlsHandshaking { .. } => {}
    }
    if conn.write_pos >= conn.write_buf.len() {
        conn.write_buf.clear();
        conn.write_pos = 0;
    }
    Ok(())
}
