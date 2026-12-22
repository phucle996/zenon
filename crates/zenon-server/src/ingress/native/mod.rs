mod auth;
mod dispatch;
mod session;
mod wire;

use std::collections::VecDeque;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::rc::Rc;

use hashbrown::HashMap;
use zenon_core::{ColType, CoreClock, NamespaceId, Result, TxId, ZenonError, prefetch_read_l1};
use zenon_identity::{ScramServer, SessionIdentityCache, UserId};
use zenon_planner::Statement;
use zenon_stream::ProducerId;
use zenon_tls::{
    ClientAuthMode, KtlsUpgrade, TlsSessionMeta, TlsStream, parse_peer_cert_der,
    try_upgrade_server_to_ktls,
};
use zenon_topology::NodeId;
use zenon_transport::{
    NativeFlags, NativeFrameHeader, NativeOp, SockListener, TopologyHintPayload, ZNW1_MAGIC,
};
use zenon_worker::CHUNK_SLOT_BYTES;

use crate::ingress::epoll::{EPOLL_BASE_EVENTS, EPOLL_RW_EVENTS, WorkerEpoll, encode_conn_tag};
use crate::ingress::{ConnHandle, WorkerCtx, write_fd_nonblocking};
use crate::runtime::server::DEFAULT_TENANT_ID;
use crate::runtime::stream_hub::fallback_producer_id;
use crate::topology_runtime::DATA_TABLET_ID;

pub(in crate::ingress) use session::{
    close_native_connection, deliver_stream_push, drive_native_connection,
    handle_native_writer_reply, process_native_frames,
};

const ZNW1_SERVER_VERSION: u16 = 1;
const ZNW1_MAX_STREAMS: u16 = 64;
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum PreparedStmtKind {
    FastLocal,
    General,
}

struct PreparedNativeStmt {
    sql: Rc<str>,
    parsed: Option<Rc<Statement>>,
    param_oids: Vec<u32>,
    param_types: Vec<Option<ColType>>,
    kind: PreparedStmtKind,
    checked_ns: NamespaceId,
    checked_id_epoch: u64,
}

struct ActiveNativeTx {
    engine_tx_id: TxId,
    ns_id: NamespaceId,
}

const CONN_FLAG_AUTHENTICATED: u8 = 1 << 0;
const CONN_FLAG_USE_CRC: u8 = 1 << 1;
const CONN_FLAG_AWAITING_WRITER: u8 = 1 << 2;
const CONN_FLAG_CLOSING: u8 = 1 << 3;
const CONN_FLAG_HAS_BATCH: u8 = 1 << 4;
const CONN_FLAG_URING_RECV: u8 = 1 << 5;
const CONN_FLAG_URING_SEND: u8 = 1 << 6;
const CONN_FLAG_URING_MODE: u8 = 1 << 7;

const POLL_META_PENDING_WRITE: u8 = 1 << 0;
const POLL_META_AWAITING_WRITER: u8 = 1 << 1;
const POLL_META_CLOSING: u8 = 1 << 2;

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct PollMeta {
    fd: RawFd,
    generation: u32,
    epoll_events: u32,
    flags: u8,
    _pad: [u8; 3],
}

const _: () = assert!(std::mem::size_of::<PollMeta>() == 16);

impl PollMeta {
    const EMPTY: Self = Self {
        fd: -1,
        generation: 0,
        epoll_events: 0,
        flags: 0,
        _pad: [0; 3],
    };

    #[inline(always)]
    fn from_conn(conn: &NativeConn, epoll_events: u32) -> Self {
        let mut flags = 0u8;
        if conn.has_pending_write() {
            flags |= POLL_META_PENDING_WRITE;
        }
        if conn.is_awaiting_writer() {
            flags |= POLL_META_AWAITING_WRITER;
        }
        if conn.is_closing() {
            flags |= POLL_META_CLOSING;
        }
        Self {
            fd: conn.io.as_raw_fd(),
            generation: conn.generation,
            epoll_events,
            flags,
            _pad: [0; 3],
        }
    }
}

pub(super) struct NativeConnCold {
    tls_meta: TlsSessionMeta,
    tls_cert_user: Option<String>,
    pub(super) producer_id: ProducerId,
    peer_ip: IpAddr,
    hello_user: String,
    requested_ns: Option<String>,
    scram: Option<Box<ScramServer>>,
    pending_scram_user: Option<(UserId, u32, String)>,
    next_tx_id: u64,
    active_txs: HashMap<u64, ActiveNativeTx>,
    session_vars: HashMap<String, String>,
    pending_batch: VecDeque<Vec<u8>>,
    pub(in crate::ingress) pending_write_tail: Vec<u8>,
    pub(in crate::ingress) uring_poll_armed: bool,
}

#[repr(C, align(64))]
pub(in crate::ingress) struct NativeConn {
    pub(in crate::ingress) io: NativeConnIo,
    read_buf: Vec<u8>,
    read_pos: u32,
    write_pos: u32,
    generation: u32,
    ns_id: NamespaceId,
    write_buf: Vec<u8>,
    last_topology_epoch: u64,
    last_identity_epoch: u64,
    pub(in crate::ingress) session_id: u64,
    cold: Box<NativeConnCold>,
    flags: u8,
    identity: SessionIdentityCache,
    prepared_stmts: Vec<PreparedNativeStmt>,
}

const _: () = assert!(std::mem::size_of::<NativeConn>() == 192);
const _: () = assert!(std::mem::size_of::<Option<NativeConn>>() == 192);

impl NativeConn {
    #[inline(always)]
    fn is_authenticated(&self) -> bool {
        (self.flags & CONN_FLAG_AUTHENTICATED) != 0
    }

    #[inline(always)]
    fn set_authenticated(&mut self, v: bool) {
        if v {
            self.flags |= CONN_FLAG_AUTHENTICATED;
        } else {
            self.flags &= !CONN_FLAG_AUTHENTICATED;
        }
    }

    #[inline(always)]
    fn use_crc(&self) -> bool {
        (self.flags & CONN_FLAG_USE_CRC) != 0
    }

    #[inline(always)]
    fn set_use_crc(&mut self, v: bool) {
        if v {
            self.flags |= CONN_FLAG_USE_CRC;
        } else {
            self.flags &= !CONN_FLAG_USE_CRC;
        }
    }

    #[inline(always)]
    pub(in crate::ingress) fn is_awaiting_writer(&self) -> bool {
        (self.flags & CONN_FLAG_AWAITING_WRITER) != 0
    }

    #[inline(always)]
    fn set_awaiting_writer(&mut self, v: bool) {
        if v {
            self.flags |= CONN_FLAG_AWAITING_WRITER;
        } else {
            self.flags &= !CONN_FLAG_AWAITING_WRITER;
        }
    }

    #[inline(always)]
    pub(in crate::ingress) fn is_closing(&self) -> bool {
        (self.flags & CONN_FLAG_CLOSING) != 0
    }

    #[inline(always)]
    pub(in crate::ingress) fn set_closing(&mut self, v: bool) {
        if v {
            self.flags |= CONN_FLAG_CLOSING;
        } else {
            self.flags &= !CONN_FLAG_CLOSING;
        }
    }

    #[inline(always)]
    pub(in crate::ingress) fn has_pending_batch(&self) -> bool {
        (self.flags & CONN_FLAG_HAS_BATCH) != 0
    }

    #[inline(always)]
    fn set_has_pending_batch(&mut self, v: bool) {
        if v {
            self.flags |= CONN_FLAG_HAS_BATCH;
        } else {
            self.flags &= !CONN_FLAG_HAS_BATCH;
        }
    }

    #[inline(always)]
    pub(in crate::ingress) fn uring_recv_armed(&self) -> bool {
        (self.flags & CONN_FLAG_URING_RECV) != 0
    }

    #[inline(always)]
    pub(in crate::ingress) fn set_uring_recv_armed(&mut self, v: bool) {
        if v {
            self.flags |= CONN_FLAG_URING_RECV;
        } else {
            self.flags &= !CONN_FLAG_URING_RECV;
        }
    }

    #[inline(always)]
    pub(in crate::ingress) fn uring_send_armed(&self) -> bool {
        (self.flags & CONN_FLAG_URING_SEND) != 0
    }

    #[inline(always)]
    pub(in crate::ingress) fn set_uring_send_armed(&mut self, v: bool) {
        if v {
            self.flags |= CONN_FLAG_URING_SEND;
        } else {
            self.flags &= !CONN_FLAG_URING_SEND;
        }
    }

    #[inline(always)]
    pub(in crate::ingress) fn is_uring_mode(&self) -> bool {
        (self.flags & CONN_FLAG_URING_MODE) != 0
    }

    #[inline(always)]
    pub(in crate::ingress) fn set_uring_mode(&mut self, v: bool) {
        if v {
            self.flags |= CONN_FLAG_URING_MODE;
        } else {
            self.flags &= !CONN_FLAG_URING_MODE;
        }
    }

    #[inline(always)]
    pub(in crate::ingress) fn uring_poll_armed(&self) -> bool {
        self.cold.uring_poll_armed
    }

    #[inline(always)]
    pub(in crate::ingress) fn set_uring_poll_armed(&mut self, v: bool) {
        self.cold.uring_poll_armed = v;
    }

    #[inline(always)]
    pub(in crate::ingress) fn uring_any_inflight(&self) -> bool {
        self.uring_recv_armed() || self.uring_send_armed() || self.cold.uring_poll_armed
    }

    #[inline(always)]
    pub(in crate::ingress) fn can_use_uring_rw(&self) -> bool {
        matches!(
            self.io,
            NativeConnIo::Plain(_) | NativeConnIo::Tls(TlsStream::Ktls(_))
        )
    }

    #[inline(always)]
    pub(in crate::ingress) fn prepare_uring_recv_buf(&mut self) -> (*mut u8, u32) {
        if (self.read_pos as usize) >= self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        }
        if self.read_buf.capacity() - self.read_buf.len() < 4096 {
            self.read_buf.reserve(CHUNK_SLOT_BYTES);
        }
        let old_len = self.read_buf.len();
        let spare = (self.read_buf.capacity() - old_len).min(u32::MAX as usize);
        // SAFETY: old_len <= capacity, pointer lies within allocated read_buf spare region.
        let ptr = unsafe { self.read_buf.as_mut_ptr().add(old_len) };
        (ptr, spare as u32)
    }

    #[inline(always)]
    pub(in crate::ingress) fn commit_uring_recv(&mut self, got: usize) {
        let new_len = self.read_buf.len() + got;
        debug_assert!(new_len <= self.read_buf.capacity());
        // SAFETY: io_uring RECV initialized `got` bytes starting at `self.read_buf.len()`.
        unsafe {
            self.read_buf.set_len(new_len);
        }
    }

    #[inline(always)]
    pub(in crate::ingress) fn pending_uring_send_slice(&self) -> Option<(*const u8, u32)> {
        let pos = self.write_pos as usize;
        if pos >= self.write_buf.len() {
            return None;
        }
        let len = (self.write_buf.len() - pos).min(u32::MAX as usize);
        // SAFETY: pos < write_buf.len(), pointer lies within initialized write_buf slice.
        let ptr = unsafe { self.write_buf.as_ptr().add(pos) };
        Some((ptr, len as u32))
    }

    #[inline(always)]
    pub(in crate::ingress) fn commit_uring_send(&mut self, sent: usize) {
        self.write_pos = self.write_pos.saturating_add(sent as u32);
        if (self.write_pos as usize) >= self.write_buf.len() {
            self.write_buf.clear();
            self.write_pos = 0;
            if !self.cold.pending_write_tail.is_empty() {
                std::mem::swap(&mut self.write_buf, &mut self.cold.pending_write_tail);
                self.cold.pending_write_tail.clear();
            }
        }
    }

    #[inline(always)]
    pub(in crate::ingress) fn clear_pending_writes(&mut self) {
        self.write_buf.clear();
        self.write_pos = 0;
        self.cold.pending_write_tail.clear();
    }

    #[inline(always)]
    pub(in crate::ingress) fn unread(&self) -> &[u8] {
        &self.read_buf[self.read_pos as usize..]
    }

    #[inline(always)]
    fn consume_read(&mut self, n: usize) {
        self.read_pos = self.read_pos.saturating_add(n as u32);
        let pos = self.read_pos as usize;
        if pos >= self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        } else if pos >= 4096 {
            self.read_buf.drain(..pos);
            self.read_pos = 0;
        }
    }

    #[inline(always)]
    pub(in crate::ingress) fn has_pending_write(&self) -> bool {
        (self.write_pos as usize) < self.write_buf.len()
            || (self.uring_send_armed() && !self.cold.pending_write_tail.is_empty())
            || self.io.wants_tls_write()
    }

    #[inline(always)]
    fn crc_flag(&self) -> u8 {
        if self.use_crc() {
            NativeFlags::CRC32C
        } else {
            0
        }
    }
}

pub(in crate::ingress) struct NativeConnSlab {
    poll_meta: Vec<PollMeta>,
    slots: Vec<Option<NativeConn>>,
    free_list: Vec<u32>,
    next_gen: u32,
    next_session_id: u64,
    active: usize,
    max_conns: usize,
}

impl NativeConnSlab {
    pub(in crate::ingress) fn new(worker_id: usize, max_conns: usize) -> Self {
        let init_cap = max_conns.min(64);
        Self {
            poll_meta: Vec::with_capacity(init_cap),
            slots: Vec::with_capacity(init_cap),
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

    #[inline(always)]
    pub(in crate::ingress) fn sync_epoll(&mut self, h: ConnHandle, epoll: Option<&WorkerEpoll>) {
        let Some(epoll) = epoll else {
            return;
        };
        let idx = h.index as usize;
        if let Some(Some(conn)) = self.slots.get(idx)
            && conn.generation == h.generation
        {
            let prev_events = self.poll_meta[idx].epoll_events;
            let desired = if conn.has_pending_write() {
                EPOLL_RW_EVENTS
            } else {
                EPOLL_BASE_EVENTS
            };
            let fd = conn.io.as_raw_fd();
            if prev_events != desired {
                let _ = epoll.modify(fd, desired, encode_conn_tag(h));
            }
            self.poll_meta[idx] = PollMeta::from_conn(conn, desired);
        }
    }

    #[inline(always)]
    pub(in crate::ingress) fn prefetch_conn_l1(&self, h: ConnHandle) {
        let idx = h.index as usize;
        if idx >= self.slots.len() {
            return;
        }
        // SAFETY: `idx < self.slots.len()` and `size_of::<Option<NativeConn>>() == 192` (3 cache lines).
        let base = unsafe { self.slots.as_ptr().add(idx) }.cast::<u8>();
        prefetch_read_l1(base);
        // SAFETY: offset 64 is within the 192-byte slot.
        prefetch_read_l1(unsafe { base.add(64) });
        // SAFETY: offset 128 is within the 192-byte slot.
        prefetch_read_l1(unsafe { base.add(128) });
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
        self.next_gen = (self.next_gen.wrapping_add(1) & 0x0FFF_FFFF).max(1);
        let session_id = self.next_session_id;
        self.next_session_id = self.next_session_id.wrapping_add(1).max(1);
        let flags = if !io.is_tls() { CONN_FLAG_USE_CRC } else { 0 };
        let conn = NativeConn {
            io,
            read_buf: Vec::with_capacity(CHUNK_SLOT_BYTES),
            read_pos: 0,
            write_pos: 0,
            generation,
            ns_id: NamespaceId(DEFAULT_TENANT_ID),
            write_buf: Vec::with_capacity(CHUNK_SLOT_BYTES),
            last_topology_epoch: init_topo_epoch,
            last_identity_epoch: init_id_epoch,
            session_id,
            cold: Box::new(NativeConnCold {
                tls_meta: TlsSessionMeta::default(),
                tls_cert_user: None,
                producer_id: fallback_producer_id(session_id),
                peer_ip,
                hello_user: String::new(),
                requested_ns: None,
                scram: None,
                pending_scram_user: None,
                next_tx_id: 1,
                active_txs: HashMap::new(),
                session_vars: HashMap::new(),
                pending_batch: VecDeque::new(),
                pending_write_tail: Vec::new(),
                uring_poll_armed: false,
            }),
            flags,
            identity: SessionIdentityCache::root(init_id_epoch),
            prepared_stmts: Vec::new(),
        };
        let meta = PollMeta::from_conn(&conn, EPOLL_BASE_EVENTS);
        let index = if let Some(idx) = self.free_list.pop() {
            self.slots[idx as usize] = Some(conn);
            self.poll_meta[idx as usize] = meta;
            idx
        } else {
            let idx = self.slots.len() as u32;
            self.slots.push(Some(conn));
            self.poll_meta.push(meta);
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
    pub(in crate::ingress) fn get_mut(&mut self, h: ConnHandle) -> Option<&mut NativeConn> {
        self.slots
            .get_mut(h.index as usize)?
            .as_mut()
            .filter(|c| c.generation == h.generation)
    }

    fn take_for_upgrade(&mut self, h: ConnHandle) -> Option<(NativeConn, u32)> {
        let idx = h.index as usize;
        let slot = self.slots.get_mut(idx)?;
        if slot.as_ref().is_some_and(|c| c.generation == h.generation) {
            let prev_events = self.poll_meta[idx].epoll_events;
            self.poll_meta[idx] = PollMeta::EMPTY;
            return slot.take().map(|c| (c, prev_events));
        }
        None
    }

    fn restore_taken(&mut self, h: ConnHandle, conn: NativeConn, epoll_events: u32) {
        let idx = h.index as usize;
        if let Some(slot) = self.slots.get_mut(idx) {
            self.poll_meta[idx] = PollMeta::from_conn(&conn, epoll_events);
            *slot = Some(conn);
        }
    }

    fn finish_release_taken(&mut self, h: ConnHandle) {
        let idx = h.index as usize;
        if let Some(meta) = self.poll_meta.get_mut(idx) {
            *meta = PollMeta::EMPTY;
        }
        self.active = self.active.saturating_sub(1);
        self.free_list.push(h.index);
    }

    fn take_release(&mut self, h: ConnHandle) -> Option<NativeConn> {
        let idx = h.index as usize;
        let slot = self.slots.get_mut(idx)?;
        if slot.as_ref().is_some_and(|c| c.generation == h.generation) {
            let conn = slot.take();
            self.poll_meta[idx] = PollMeta::EMPTY;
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
    ctx: &WorkerCtx<'_>,
) -> Vec<ConnHandle> {
    let init_topo_epoch = ctx.topology_watch.current().epoch.0;
    let init_id_epoch = ctx.identity.epoch();
    let mut accepted = Vec::new();
    while let Ok(Some((owned_fd, peer))) = listener.accept_nonblocking() {
        let raw_fd = owned_fd.into_raw_fd();
        // SAFETY: raw_fd is a newly accepted non-blocking TCP socket exclusively owned here.
        let sock = unsafe { TcpStream::from_raw_fd(raw_fd) };
        let io = if let Some(client_tls) = &ctx.cfg.client_tls {
            let rate_ok = ctx
                .tls_limiter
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
            if let Some(epoll) = ctx.epoll
                && epoll
                    .add(raw_fd, EPOLL_BASE_EVENTS, encode_conn_tag(handle))
                    .is_err()
            {
                let _ = native_slab.take_release(handle);
                continue;
            }
            native_active_handles.push(handle);
            accepted.push(handle);
        }
    }
    accepted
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
        peer_ip = conn.cold.peer_ip;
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
    let Some((mut owned, prev_epoll_events)) = native_slab.take_for_upgrade(handle) else {
        return TlsHandshakeStep::Close;
    };
    let NativeConnIo::TlsHandshaking {
        sock,
        conn: tls_conn,
        epoch,
    } = owned.io
    else {
        native_slab.restore_taken(handle, owned, prev_epoll_events);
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
    owned.cold.tls_cert_user = peer_cert
        .as_ref()
        .and_then(|c| c.extract_identity_username())
        .map(str::to_owned);
    owned.cold.tls_meta = TlsSessionMeta::new(epoch, peer_cert.as_ref());
    owned.io = NativeConnIo::Tls(tls_stream);
    native_slab.restore_taken(handle, owned, prev_epoll_events);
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
        if !conn.is_authenticated() || conn.is_closing() {
            continue;
        }
        if conn.last_topology_epoch == topo_epoch && conn.last_identity_epoch == id_epoch {
            continue;
        }
        if send_topology_hint(conn, &topo_snap, id_epoch, frame_slot, payload_scratch, ctx)
            || (!conn.is_uring_mode() && flush_native_conn(conn).is_err())
        {
            conn.set_closing(true);
            closed.push(h);
        }
        native_slab.sync_epoll(h, ctx.epoll);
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
                if out.capacity() - out.len() < 4096 {
                    out.reserve(CHUNK_SLOT_BYTES);
                }
                let old_len = out.len();
                let spare_len = out.capacity() - old_len;
                // SAFETY: fd is a valid non-blocking socket and spare capacity [old_len..capacity] is writable.
                let n = unsafe {
                    libc::recv(
                        fd,
                        out.as_mut_ptr().add(old_len).cast::<libc::c_void>(),
                        spare_len,
                        libc::MSG_DONTWAIT,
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
                let got = n as usize;
                // SAFETY: recv initialized `got <= spare_len` bytes starting at `old_len`.
                unsafe {
                    out.set_len(old_len + got);
                }
                if got < spare_len {
                    return Ok(false);
                }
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
            if conn.is_uring_mode() {
                if conn.uring_send_armed() {
                    conn.cold.pending_write_tail.extend_from_slice(frame);
                } else {
                    conn.write_buf.extend_from_slice(frame);
                }
                return false;
            }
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
            while (conn.write_pos as usize) < conn.write_buf.len() {
                let written = write_fd_nonblocking(fd, &conn.write_buf[conn.write_pos as usize..])?;
                if written == 0 {
                    break;
                }
                conn.write_pos = conn.write_pos.saturating_add(written as u32);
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
            if s.conn.wants_write() || (conn.write_pos as usize) >= conn.write_buf.len() {
                break;
            }
            let n = s
                .conn
                .writer()
                .write(&conn.write_buf[conn.write_pos as usize..])?;
            if n == 0 {
                break;
            }
            conn.write_pos = conn.write_pos.saturating_add(n as u32);
        },
        NativeConnIo::Tls(TlsStream::UserspaceClient(_)) | NativeConnIo::TlsHandshaking { .. } => {}
    }
    if (conn.write_pos as usize) >= conn.write_buf.len() {
        conn.write_buf.clear();
        conn.write_pos = 0;
    }
    Ok(())
}
