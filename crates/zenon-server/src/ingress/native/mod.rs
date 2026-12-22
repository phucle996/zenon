mod auth;
mod dispatch;
mod session;
mod wire;

use std::collections::VecDeque;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::sync::Mutex;

use hashbrown::HashMap;
use zenon_core::{ColType, CoreClock, NamespaceId, Result, TxId, ZenonError};
use zenon_identity::{ScramServer, SessionIdentityCache, UserId};
use zenon_stream::ClientNodeId;
use zenon_tls::{
    ClientAuthMode, KtlsUpgrade, TlsHandshakeLimiter, TlsSessionMeta, TlsStream,
    parse_peer_cert_der, try_upgrade_server_to_ktls,
};
use zenon_topology::NodeId;
use zenon_transport::{
    NativeFlags, NativeFrameHeader, NativeOp, SockListener, TopologyHintPayload, ZNW1_MAGIC,
};
use zenon_worker::CHUNK_SLOT_BYTES;

use crate::config::ServerConfig;
use crate::ingress::{ConnHandle, WorkerCtx, write_fd_nonblocking};
use crate::server::DEFAULT_TENANT_ID;
use crate::stream_hub::fallback_producer_id;
use crate::topology_runtime::DATA_TABLET_ID;

pub(in crate::ingress) use session::{
    close_native_connection, deliver_stream_push, drive_native_connection,
    handle_native_writer_reply,
};

const ZNW1_SERVER_VERSION: u16 = 1;
const ZNW1_MAX_STREAMS: u16 = 64;
const ZNW1_INITIAL_CREDITS: u32 = 256;
const ZNW1_COLUMNAR_MIN_ROWS: usize = 4;

pub(in crate::ingress) enum NativeConnIo {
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
    pub(in crate::ingress) fn as_raw_fd(&self) -> RawFd {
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

pub(in crate::ingress) struct NativeConn {
    pub(in crate::ingress) io: NativeConnIo,
    tls_meta: TlsSessionMeta,
    tls_cert_user: Option<String>,
    generation: u32,
    pub(in crate::ingress) session_id: u64,
    pub(in crate::ingress) producer_id: ClientNodeId,
    peer_ip: IpAddr,
    ns_id: NamespaceId,
    hello_user: String,
    requested_ns: Option<String>,
    authenticated: bool,
    hello_done: bool,
    use_crc: bool,
    identity: SessionIdentityCache,
    scram: Option<ScramServer>,
    pending_scram_user: Option<(UserId, u32, String)>,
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
    pub(in crate::ingress) awaiting_writer: bool,
    pub(in crate::ingress) closing: bool,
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
    pub(in crate::ingress) fn has_pending_write(&self) -> bool {
        self.write_pos < self.write_buf.len() || self.io.wants_tls_write()
    }

    #[inline(always)]
    fn crc_flag(&self) -> u8 {
        if self.use_crc { NativeFlags::CRC32C } else { 0 }
    }
}

pub(in crate::ingress) struct NativeConnSlab {
    slots: Vec<Option<NativeConn>>,
    free_list: Vec<u32>,
    next_gen: u32,
    next_session_id: u64,
    active: usize,
    max_conns: usize,
}

impl NativeConnSlab {
    pub(in crate::ingress) fn new(worker_id: usize, max_conns: usize) -> Self {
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
    pub(in crate::ingress) fn active_count(&self) -> usize {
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
            producer_id: fallback_producer_id(session_id),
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
    pub(in crate::ingress) fn get(&self, h: ConnHandle) -> Option<&NativeConn> {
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

pub(in crate::ingress) fn accept_pending_native(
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

enum TlsHandshakeStep {
    Pending,
    Ready,
    Close,
}

#[cold]
fn advance_tls_handshake(
    handle: ConnHandle,
    native_slab: &mut NativeConnSlab,
    ctx: &WorkerCtx<'_>,
) -> TlsHandshakeStep {
    let mut hs_done = false;
    let mut hs_failed = false;
    let peer_ip;
    {
        let Some(conn) = native_slab.get_mut(handle) else {
            return TlsHandshakeStep::Close;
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
        return TlsHandshakeStep::Close;
    }
    if !hs_done {
        return TlsHandshakeStep::Pending;
    }
    let Some(client_tls) = &ctx.cfg.client_tls else {
        return TlsHandshakeStep::Close;
    };
    let Some(mut owned) = native_slab.take_for_upgrade(handle) else {
        return TlsHandshakeStep::Close;
    };
    let NativeConnIo::TlsHandshaking {
        sock,
        conn: tls_conn,
        epoch,
    } = owned.io
    else {
        native_slab.restore_taken(handle, owned);
        return TlsHandshakeStep::Close;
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
                return TlsHandshakeStep::Close;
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
        return TlsHandshakeStep::Close;
    }

    match client_tls.client_auth_mode() {
        ClientAuthMode::MtlsCertIdentity | ClientAuthMode::MtlsWithScram => {
            if peer_cert.is_none() {
                ctx.tls_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure(peer_ip, CoreClock::wall_ms());
                native_slab.finish_release_taken(handle);
                return TlsHandshakeStep::Close;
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
        return TlsHandshakeStep::Close;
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
    TlsHandshakeStep::Ready
}

pub(in crate::ingress) fn push_topology_hints_all(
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
    wire::send_znw1_frame(conn, &hdr, payload_scratch, frame_slot)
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

fn flush_native_conn(conn: &mut NativeConn) -> Result<()> {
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
