use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::sync::Mutex;

use hashbrown::HashMap;
use zenon_core::{CoreClock, NamespaceId, Result, ZenonError};
use zenon_identity::{
    PermMask, SessionIdentityCache, check_base_perm_fast, check_perm_fast, verify_password_direct,
};
use zenon_planner::{Statement, parse_sql, required_permission};
use zenon_tls::{
    ClientAuthMode, KtlsUpgrade, TlsHandshakeLimiter, TlsSessionMeta, TlsStream,
    parse_peer_cert_der, try_upgrade_server_to_ktls,
};
use zenon_transport::{
    L4_REQ_HEADER_SIZE, L4_REQ_MAGIC, L4_REQ_MAX_PAYLOAD, L4ReqOp, SockListener,
    decode_l4_auth_payload, decode_l4_req,
};
use zenon_wire::ConnHandle;
use zenon_worker::{
    CHUNK_FLAG_EOS_ABORT, CHUNK_FLAG_EOS_OK, CHUNK_FLAG_MORE, CHUNK_FLAG_PRIORITY_OLTP,
    CHUNK_MAX_PAYLOAD, CHUNK_SLOT_BYTES, IsolatedWorkerArena, encode_chunk_frame,
};

use crate::config::ServerConfig;
use crate::engine::wal_writer::{ReplyMeta, WriteReply, WriteReq};
use crate::engine::{
    LocalTryResult, ReadSnapshot, encode_l4_exec_result, l4_agg_filtered_gt_i64, l4_agg_full,
    l4_point_lookup_i64, try_execute_local,
};
use crate::ingress::pgwire::resolve_login_session;
use crate::ingress::{WorkerCtx, push_to_writer_ring, write_fd_nonblocking};
use crate::server::DEFAULT_TENANT_ID;
use crate::sql::ddl_rbac::{exec_show_roles, exec_show_users};

pub(super) enum L4ConnIo {
    Plain(TcpStream),
    TlsHandshaking {
        sock: TcpStream,
        conn: Box<rustls::ServerConnection>,
        epoch: u64,
    },
    Tls(TlsStream),
}

impl L4ConnIo {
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
}

pub(super) struct L4Conn {
    pub(super) io: L4ConnIo,
    tls_meta: TlsSessionMeta,
    generation: u32,
    peer_ip: IpAddr,
    l4_identity: SessionIdentityCache,
    l4_authenticated: bool,
    read_buf: Vec<u8>,
    read_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    pub(super) awaiting_writer: bool,
    pub(super) closing: bool,
}

impl L4Conn {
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
}

pub(super) struct L4ConnSlab {
    slots: Vec<Option<L4Conn>>,
    free_list: Vec<u32>,
    next_gen: u32,
    active: usize,
    max_conns: usize,
}

impl L4ConnSlab {
    pub(super) fn new(max_conns: usize) -> Self {
        Self {
            slots: Vec::with_capacity(max_conns.min(64)),
            free_list: Vec::new(),
            next_gen: 1,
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
        io: L4ConnIo,
        peer_ip: IpAddr,
        require_auth: bool,
        init_epoch: u64,
    ) -> Option<ConnHandle> {
        if self.active >= self.max_conns {
            return None;
        }
        let generation = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        let conn = L4Conn {
            io,
            tls_meta: TlsSessionMeta::default(),
            generation,
            peer_ip,
            l4_identity: SessionIdentityCache::root(init_epoch),
            l4_authenticated: !require_auth,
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
    pub(super) fn get(&self, h: ConnHandle) -> Option<&L4Conn> {
        self.slots
            .get(h.index as usize)?
            .as_ref()
            .filter(|c| c.generation == h.generation)
    }

    #[inline(always)]
    fn get_mut(&mut self, h: ConnHandle) -> Option<&mut L4Conn> {
        self.slots
            .get_mut(h.index as usize)?
            .as_mut()
            .filter(|c| c.generation == h.generation)
    }

    pub(super) fn release(&mut self, h: ConnHandle) -> bool {
        let Some(slot) = self.slots.get_mut(h.index as usize) else {
            return false;
        };
        if slot.as_ref().is_some_and(|c| c.generation == h.generation) {
            let _ = slot.take();
            self.active = self.active.saturating_sub(1);
            self.free_list.push(h.index);
            return true;
        }
        false
    }

    fn take_for_upgrade(&mut self, h: ConnHandle) -> Option<L4Conn> {
        let slot = self.slots.get_mut(h.index as usize)?;
        if slot.as_ref().is_some_and(|c| c.generation == h.generation) {
            return slot.take();
        }
        None
    }

    fn restore_taken(&mut self, h: ConnHandle, conn: L4Conn) {
        if let Some(slot) = self.slots.get_mut(h.index as usize) {
            *slot = Some(conn);
        }
    }

    fn finish_release_taken(&mut self, h: ConnHandle) {
        self.active = self.active.saturating_sub(1);
        self.free_list.push(h.index);
    }
}

pub(super) fn accept_pending_l4(
    listener: &SockListener,
    l4_slab: &mut L4ConnSlab,
    l4_active_handles: &mut Vec<ConnHandle>,
    cfg: &ServerConfig,
    tls_limiter: &Mutex<TlsHandshakeLimiter>,
    init_epoch: u64,
) {
    while let Ok(Some((owned_fd, peer))) = listener.accept_nonblocking() {
        let raw_fd = owned_fd.into_raw_fd();
        // SAFETY: raw_fd is a newly accepted non-blocking TCP socket exclusively owned here.
        let sock = unsafe { TcpStream::from_raw_fd(raw_fd) };
        let (io, require_auth) = if let Some(l4_tls) = &cfg.l4_tls {
            let rate_ok = tls_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_and_record_attempt(peer.ip(), CoreClock::wall_ms());
            if rate_ok.is_err() {
                continue;
            }
            let Ok((tls_conn, epoch)) = l4_tls.new_nonblocking_server_conn() else {
                continue;
            };
            (
                L4ConnIo::TlsHandshaking {
                    sock,
                    conn: Box::new(tls_conn),
                    epoch,
                },
                true,
            )
        } else {
            (L4ConnIo::Plain(sock), cfg.auth.is_identity())
        };
        if let Some(handle) = l4_slab.allocate(io, peer.ip(), require_auth, init_epoch) {
            l4_active_handles.push(handle);
        }
    }
}

fn l4_check_perm(
    conn: &L4Conn,
    ctx: &WorkerCtx<'_>,
    snap: &ReadSnapshot,
    ns_id: NamespaceId,
    required: PermMask,
    table_name: Option<&str>,
) -> bool {
    if !ctx.cfg.auth.is_identity() || required == PermMask::NONE {
        return true;
    }
    let id_snap = ctx.identity.snapshot_guard();
    if check_base_perm_fast(&conn.l4_identity, id_snap.epoch, required) {
        return true;
    }
    let table_id = table_name.and_then(|t| snap.table_by_name_in_ns(ns_id, t).map(|s| s.id.0));
    check_perm_fast(&conn.l4_identity, &id_snap, required, table_id).is_ok()
}

pub(super) fn drive_l4_connection(
    handle: ConnHandle,
    revents: i16,
    l4_slab: &mut L4ConnSlab,
    worker_arena: &mut IsolatedWorkerArena,
    payload_scratch: &mut Vec<u8>,
    session_vars: &mut HashMap<String, String>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    if (revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
        return true;
    }

    let is_handshaking = matches!(
        l4_slab.get(handle).map(|c| &c.io),
        Some(L4ConnIo::TlsHandshaking { .. })
    );
    if is_handshaking {
        let mut hs_done = false;
        let mut hs_failed = false;
        let peer_ip;
        {
            let Some(conn) = l4_slab.get_mut(handle) else {
                return true;
            };
            peer_ip = conn.peer_ip;
            if let L4ConnIo::TlsHandshaking {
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
        let Some(l4_tls) = &ctx.cfg.l4_tls else {
            return true;
        };
        let Some(mut owned) = l4_slab.take_for_upgrade(handle) else {
            return true;
        };
        let L4ConnIo::TlsHandshaking {
            sock,
            conn: tls_conn,
            epoch,
        } = owned.io
        else {
            l4_slab.restore_taken(handle, owned);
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
                    l4_slab.finish_release_taken(handle);
                    return true;
                }
            },
            None => None,
        };
        if let Some(ref pc) = peer_cert
            && l4_tls.is_serial_revoked(&pc.serial)
        {
            ctx.tls_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_failure(peer_ip, CoreClock::wall_ms());
            l4_slab.finish_release_taken(handle);
            return true;
        }

        match l4_tls.client_auth_mode() {
            ClientAuthMode::MtlsCertIdentity => {
                let username = peer_cert
                    .as_ref()
                    .and_then(|c| c.extract_identity_username());
                let resolved = username.and_then(|u| {
                    let id_snap = ctx.identity.snapshot_guard();
                    let rsnap = ctx.read_snapshot.load();
                    id_snap
                        .authenticate_user_lookup(u)
                        .and_then(|(uid, _, _, _, _, _)| {
                            resolve_login_session(&id_snap, &rsnap, uid, None)
                                .ok()
                                .map(|(_, c)| c)
                        })
                });
                let Some(cache) = resolved else {
                    ctx.tls_limiter
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_failure(peer_ip, CoreClock::wall_ms());
                    l4_slab.finish_release_taken(handle);
                    return true;
                };
                owned.l4_identity = cache;
                owned.l4_authenticated = true;
            }
            ClientAuthMode::MtlsWithScram => {
                if peer_cert.is_none() {
                    ctx.tls_limiter
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_failure(peer_ip, CoreClock::wall_ms());
                    l4_slab.finish_release_taken(handle);
                    return true;
                }
                owned.l4_authenticated = false;
            }
            ClientAuthMode::None => {
                owned.l4_authenticated = !ctx.cfg.auth.is_identity();
            }
        }

        let upgraded = if l4_tls.ktls_enabled() {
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
            l4_slab.finish_release_taken(handle);
            return true;
        };

        ctx.tls_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_success(peer_ip);
        owned.tls_meta = TlsSessionMeta::new(epoch, peer_cert.as_ref());
        owned.io = L4ConnIo::Tls(tls_stream);
        l4_slab.restore_taken(handle, owned);
    }

    let Some(conn) = l4_slab.get_mut(handle) else {
        return true;
    };

    let mut peer_eof = false;
    if is_handshaking || (revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
        let recv_slot = worker_arena.slot_mut(1).expect("l4 recv slot 1");
        match read_l4_io(&mut conn.io, recv_slot, &mut conn.read_buf) {
            Ok(eof) => peer_eof = eof,
            Err(()) => return true,
        }
    }

    if !conn.closing && !conn.awaiting_writer {
        let chunk_slot = worker_arena.slot_mut(0).expect("l4 chunk slot 0");
        if process_l4_frames(handle, conn, chunk_slot, payload_scratch, session_vars, ctx) {
            return true;
        }
    }

    if flush_l4_conn(conn).is_err() {
        return true;
    }

    if conn.closing && !conn.awaiting_writer && !conn.has_pending_write() {
        return true;
    }

    peer_eof && !conn.awaiting_writer && conn.unread().is_empty() && !conn.has_pending_write()
}

fn read_l4_io(
    io: &mut L4ConnIo,
    recv_slot: &mut [u8],
    out: &mut Vec<u8>,
) -> std::result::Result<bool, ()> {
    match io {
        L4ConnIo::Plain(tcp) | L4ConnIo::Tls(TlsStream::Ktls(tcp)) => {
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
        L4ConnIo::Tls(TlsStream::UserspaceServer(s)) => {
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
        L4ConnIo::Tls(TlsStream::UserspaceClient(_)) | L4ConnIo::TlsHandshaking { .. } => Ok(false),
    }
}

pub(super) fn handle_l4_writer_reply(
    reply: WriteReply,
    l4_slab: &mut L4ConnSlab,
    chunk_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    session_vars: &mut HashMap<String, String>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    let ReplyMeta::L4 { req_id, op } = reply.meta else {
        return false;
    };
    let Some(conn) = l4_slab.get_mut(reply.handle) else {
        return false;
    };
    conn.awaiting_writer = false;

    let close_now = match op {
        L4ReqOp::UpdateI64 => match reply.result {
            Ok(exec) => {
                let payload = exec.rows_affected.to_le_bytes();
                send_l4_chunk_payload(
                    conn,
                    req_id,
                    CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP,
                    &payload,
                    chunk_slot,
                )
            }
            Err(e) => send_l4_error_chunk(
                conn,
                req_id,
                CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                &e.to_string(),
                chunk_slot,
            ),
        },
        _ => match reply.result {
            Ok(exec) => {
                encode_l4_exec_result(&exec, payload_scratch);
                send_l4_chunk_payload(conn, req_id, CHUNK_FLAG_EOS_OK, payload_scratch, chunk_slot)
            }
            Err(e) => send_l4_error_chunk(
                conn,
                req_id,
                CHUNK_FLAG_EOS_ABORT,
                &e.to_string(),
                chunk_slot,
            ),
        },
    };
    if close_now {
        conn.closing = true;
        return true;
    }

    if !conn.closing
        && !conn.awaiting_writer
        && process_l4_frames(
            reply.handle,
            conn,
            chunk_slot,
            payload_scratch,
            session_vars,
            ctx,
        )
    {
        conn.closing = true;
        return true;
    }

    if flush_l4_conn(conn).is_err() {
        conn.closing = true;
        return true;
    }
    false
}

fn process_l4_frames(
    handle: ConnHandle,
    conn: &mut L4Conn,
    chunk_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    session_vars: &mut HashMap<String, String>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    loop {
        if conn.closing || conn.awaiting_writer {
            return false;
        }
        let unread = conn.unread();
        if unread.len() < L4_REQ_HEADER_SIZE {
            return false;
        }
        let magic = u32::from_le_bytes([unread[0], unread[1], unread[2], unread[3]]);
        if magic != L4_REQ_MAGIC {
            let _ = send_l4_error_chunk(
                conn,
                0,
                CHUNK_FLAG_EOS_ABORT,
                &format!("invalid l4 magic: 0x{magic:08X}"),
                chunk_slot,
            );
            conn.closing = true;
            return false;
        }
        let payload_len =
            u32::from_le_bytes([unread[16], unread[17], unread[18], unread[19]]) as usize;
        if payload_len > L4_REQ_MAX_PAYLOAD {
            let _ = send_l4_error_chunk(
                conn,
                0,
                CHUNK_FLAG_EOS_ABORT,
                "l4 payload exceeds max",
                chunk_slot,
            );
            conn.closing = true;
            return false;
        }
        let frame_len = L4_REQ_HEADER_SIZE + payload_len;
        if unread.len() < frame_len {
            return false;
        }

        let (req_id, hdr_ns_id, op) = {
            let unread = &conn.read_buf[conn.read_pos..];
            match decode_l4_req(&unread[..frame_len]) {
                Ok((hdr, _)) => (
                    hdr.req_id,
                    u32::from(hdr.tenant_id),
                    L4ReqOp::from_u8(hdr.op).expect("validated by decode_l4_req"),
                ),
                Err(e) => {
                    let _ = send_l4_error_chunk(
                        conn,
                        0,
                        CHUNK_FLAG_EOS_ABORT,
                        &e.to_string(),
                        chunk_slot,
                    );
                    conn.closing = true;
                    return false;
                }
            }
        };

        let mut close_now = false;
        let mut dispatched_writer = false;

        if let Some(l4_tls) = &ctx.cfg.l4_tls
            && l4_tls.check_tls_session(&mut conn.tls_meta).is_err()
        {
            ctx.forward_pool
                .on_identity_epoch_change(ctx.identity.epoch(), Some(conn.l4_identity.tenant_id));
            close_now = send_l4_error_chunk(
                conn,
                req_id,
                CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                "certificate revoked",
                chunk_slot,
            );
            conn.closing = true;
            conn.consume_read(frame_len);
            return close_now;
        }

        let enforce_identity = ctx.cfg.auth.is_identity();
        if enforce_identity
            && !matches!(
                op,
                L4ReqOp::Ping | L4ReqOp::CreditAck | L4ReqOp::AuthPassword
            )
        {
            if !conn.l4_authenticated {
                close_now = send_l4_error_chunk(
                    conn,
                    req_id,
                    CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                    "authentication required",
                    chunk_slot,
                );
                conn.consume_read(frame_len);
                if close_now {
                    return true;
                }
                continue;
            }
            let id_snap = ctx.identity.snapshot_guard();
            if conn.l4_identity.cached_epoch != id_snap.epoch {
                match id_snap.refresh_session_for_namespace(
                    conn.l4_identity.user_id,
                    conn.l4_identity.tenant_id,
                ) {
                    Ok(refreshed) => {
                        conn.l4_identity = refreshed;
                    }
                    Err(_) => {
                        ctx.forward_pool.on_identity_epoch_change(
                            id_snap.epoch,
                            Some(conn.l4_identity.tenant_id),
                        );
                        close_now = send_l4_error_chunk(
                            conn,
                            req_id,
                            CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                            "session revoked",
                            chunk_slot,
                        );
                        conn.closing = true;
                        conn.consume_read(frame_len);
                        return close_now;
                    }
                }
            }
        }

        let payload_start = conn.read_pos + L4_REQ_HEADER_SIZE;
        let payload_end = conn.read_pos + frame_len;

        match op {
            L4ReqOp::Ping => {
                close_now = send_l4_chunk_payload(
                    conn,
                    req_id,
                    CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP,
                    &[],
                    chunk_slot,
                );
            }
            L4ReqOp::CreditAck => {}
            L4ReqOp::AuthPassword => {
                let auth_parsed =
                    decode_l4_auth_payload(&conn.read_buf[payload_start..payload_end])
                        .map(|(u, p)| (u.to_owned(), p.to_owned()));
                match auth_parsed {
                    Ok((username, password)) => {
                        if !enforce_identity {
                            conn.l4_authenticated = true;
                            conn.l4_identity = SessionIdentityCache::root(ctx.identity.epoch());
                            close_now = send_l4_chunk_payload(
                                conn,
                                req_id,
                                CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP,
                                b"OK",
                                chunk_slot,
                            );
                        } else {
                            let now_ms = CoreClock::wall_ms();
                            let rate_res = ctx
                                .rate_limiter
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .check_allowed(&username, conn.peer_ip, now_ms);
                            if let Err(e) = rate_res {
                                close_now = send_l4_error_chunk(
                                    conn,
                                    req_id,
                                    CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                                    &e.to_string(),
                                    chunk_slot,
                                );
                            } else {
                                let id_snap = ctx.identity.snapshot_guard();
                                let auth_ok = id_snap
                                    .authenticate_user_lookup(&username)
                                    .filter(|(_, _, _, _, _, scram)| {
                                        verify_password_direct(&password, scram)
                                    })
                                    .and_then(|(uid, _, _, _, _, _)| {
                                        if hdr_ns_id != 0 {
                                            id_snap
                                                .resolve_session_for_namespace(uid, hdr_ns_id)
                                                .ok()
                                        } else {
                                            let rsnap = ctx.read_snapshot.load();
                                            resolve_login_session(&id_snap, &rsnap, uid, None)
                                                .ok()
                                                .map(|(_, c)| c)
                                        }
                                    });
                                if let Some(cache) = auth_ok {
                                    ctx.rate_limiter
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .record_success(&username, conn.peer_ip);
                                    conn.l4_identity = cache;
                                    conn.l4_authenticated = true;
                                    close_now = send_l4_chunk_payload(
                                        conn,
                                        req_id,
                                        CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP,
                                        b"OK",
                                        chunk_slot,
                                    );
                                } else {
                                    ctx.rate_limiter
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .record_failure(&username, conn.peer_ip, now_ms);
                                    close_now = send_l4_error_chunk(
                                        conn,
                                        req_id,
                                        CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                                        "authentication failed",
                                        chunk_slot,
                                    );
                                }
                            }
                        }
                    }
                    Err(e) => {
                        close_now = send_l4_error_chunk(
                            conn,
                            req_id,
                            CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                            &e.to_string(),
                            chunk_slot,
                        );
                    }
                }
            }
            L4ReqOp::PointLookupI64 => {
                let l4_ns = NamespaceId(if enforce_identity {
                    conn.l4_identity.tenant_id
                } else if hdr_ns_id != 0 {
                    hdr_ns_id
                } else {
                    DEFAULT_TENANT_ID
                });
                let snap = ctx.read_snapshot.load();
                let gate = ctx.read_gate();
                let res = match parse_l4_point_lookup(&conn.read_buf[payload_start..payload_end]) {
                    Ok((table_name, pk)) => {
                        if !l4_check_perm(
                            conn,
                            ctx,
                            &snap,
                            l4_ns,
                            PermMask::SELECT,
                            Some(table_name),
                        ) {
                            Err(String::from("permission denied"))
                        } else {
                            l4_point_lookup_i64(
                                &snap,
                                l4_ns,
                                ctx.metrics,
                                gate,
                                table_name,
                                pk,
                                payload_scratch,
                            )
                            .map_err(|e| e.to_string())
                        }
                    }
                    Err(msg) => Err(msg.to_owned()),
                };
                close_now = match res {
                    Ok(()) => send_l4_chunk_payload(
                        conn,
                        req_id,
                        CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP,
                        payload_scratch,
                        chunk_slot,
                    ),
                    Err(msg) => send_l4_error_chunk(
                        conn,
                        req_id,
                        CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                        &msg,
                        chunk_slot,
                    ),
                };
            }
            L4ReqOp::AggFull => {
                let l4_ns = NamespaceId(if enforce_identity {
                    conn.l4_identity.tenant_id
                } else if hdr_ns_id != 0 {
                    hdr_ns_id
                } else {
                    DEFAULT_TENANT_ID
                });
                let snap = ctx.read_snapshot.load();
                let gate = ctx.read_gate();
                let res = match parse_l4_agg_full(&conn.read_buf[payload_start..payload_end]) {
                    Ok((table_name, col_idx)) => {
                        if !l4_check_perm(
                            conn,
                            ctx,
                            &snap,
                            l4_ns,
                            PermMask::SELECT,
                            Some(table_name),
                        ) {
                            Err(String::from("permission denied"))
                        } else {
                            l4_agg_full(
                                &snap,
                                l4_ns,
                                ctx.metrics,
                                gate,
                                table_name,
                                col_idx,
                                payload_scratch,
                            )
                            .map_err(|e| e.to_string())
                        }
                    }
                    Err(msg) => Err(msg.to_owned()),
                };
                close_now = match res {
                    Ok(()) => send_l4_chunk_payload(
                        conn,
                        req_id,
                        CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP,
                        payload_scratch,
                        chunk_slot,
                    ),
                    Err(msg) => send_l4_error_chunk(
                        conn,
                        req_id,
                        CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                        &msg,
                        chunk_slot,
                    ),
                };
            }
            L4ReqOp::AggFilteredGtI64 => {
                let l4_ns = NamespaceId(if enforce_identity {
                    conn.l4_identity.tenant_id
                } else if hdr_ns_id != 0 {
                    hdr_ns_id
                } else {
                    DEFAULT_TENANT_ID
                });
                let snap = ctx.read_snapshot.load();
                let gate = ctx.read_gate();
                let res = match parse_l4_agg_filtered_gt(&conn.read_buf[payload_start..payload_end])
                {
                    Ok((table_name, group_col, filter_col, threshold)) => {
                        if !l4_check_perm(
                            conn,
                            ctx,
                            &snap,
                            l4_ns,
                            PermMask::SELECT,
                            Some(table_name),
                        ) {
                            Err(String::from("permission denied"))
                        } else {
                            l4_agg_filtered_gt_i64(
                                &snap,
                                l4_ns,
                                ctx.metrics,
                                gate,
                                table_name,
                                group_col,
                                filter_col,
                                threshold,
                                payload_scratch,
                            )
                            .map_err(|e| e.to_string())
                        }
                    }
                    Err(msg) => Err(msg.to_owned()),
                };
                close_now = match res {
                    Ok(()) => send_l4_chunk_payload(
                        conn,
                        req_id,
                        CHUNK_FLAG_EOS_OK,
                        payload_scratch,
                        chunk_slot,
                    ),
                    Err(msg) => {
                        send_l4_error_chunk(conn, req_id, CHUNK_FLAG_EOS_ABORT, &msg, chunk_slot)
                    }
                };
            }
            L4ReqOp::UpdateI64 => {
                let l4_ns = NamespaceId(if enforce_identity {
                    conn.l4_identity.tenant_id
                } else if hdr_ns_id != 0 {
                    hdr_ns_id
                } else {
                    DEFAULT_TENANT_ID
                });
                enum L4UpdAction {
                    Bin {
                        table_name: String,
                        pk: i64,
                        delta: i64,
                        col_idx: Option<u16>,
                    },
                    Sql(String),
                    Err(&'static str),
                }
                let action = {
                    let payload = &conn.read_buf[payload_start..payload_end];
                    let snap = ctx.read_snapshot.load();
                    if let Some((table_name, pk, delta, col_idx)) = parse_l4_update_i64(payload) {
                        if !l4_check_perm(
                            conn,
                            ctx,
                            &snap,
                            l4_ns,
                            PermMask::UPDATE,
                            Some(table_name),
                        ) {
                            L4UpdAction::Err("permission denied")
                        } else {
                            L4UpdAction::Bin {
                                table_name: table_name.to_owned(),
                                pk,
                                delta,
                                col_idx,
                            }
                        }
                    } else if let Ok(sql) = std::str::from_utf8(payload) {
                        let allowed = if enforce_identity {
                            let trimmed = sql.trim().trim_end_matches(';').trim();
                            parse_sql(trimmed).map_or(true, |stmt| {
                                let (mask, tbl) = required_permission(&stmt);
                                l4_check_perm(conn, ctx, &snap, l4_ns, mask, tbl)
                            })
                        } else {
                            true
                        };
                        if !allowed {
                            L4UpdAction::Err("permission denied")
                        } else {
                            L4UpdAction::Sql(sql.to_owned())
                        }
                    } else {
                        L4UpdAction::Err("invalid UpdateI64 payload")
                    }
                };
                match action {
                    L4UpdAction::Bin {
                        table_name,
                        pk,
                        delta,
                        col_idx,
                    } => {
                        push_to_writer_ring(
                            ctx.to_writer,
                            WriteReq::UpdateI64 {
                                worker_id: ctx.worker_id,
                                handle,
                                ns_id: l4_ns,
                                req_id,
                                table_name,
                                pk,
                                delta,
                                col_idx,
                            },
                        );
                        ctx.pushed_to_writer = true;
                        dispatched_writer = true;
                    }
                    L4UpdAction::Sql(sql_owned) => {
                        push_to_writer_ring(
                            ctx.to_writer,
                            WriteReq::Exec {
                                worker_id: ctx.worker_id,
                                handle,
                                ns_id: l4_ns,
                                conn_tx: None,
                                sql: sql_owned,
                                params: Vec::new(),
                                meta: ReplyMeta::L4 {
                                    req_id,
                                    op: L4ReqOp::UpdateI64,
                                },
                            },
                        );
                        ctx.pushed_to_writer = true;
                        dispatched_writer = true;
                    }
                    L4UpdAction::Err(msg) => {
                        close_now = send_l4_error_chunk(
                            conn,
                            req_id,
                            CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_PRIORITY_OLTP,
                            msg,
                            chunk_slot,
                        );
                    }
                }
            }
            L4ReqOp::SqlQuery => {
                let l4_ns = NamespaceId(if enforce_identity {
                    conn.l4_identity.tenant_id
                } else if hdr_ns_id != 0 {
                    hdr_ns_id
                } else {
                    DEFAULT_TENANT_ID
                });
                enum L4SqlOutcome {
                    Encoded,
                    Err(String),
                    WriterExec(String),
                    WriterRbac(Box<Statement>),
                }
                let outcome = {
                    let payload = &conn.read_buf[payload_start..payload_end];
                    match std::str::from_utf8(payload) {
                        Ok(sql) => {
                            let snap = ctx.read_snapshot.load();
                            let trimmed = sql.trim().trim_end_matches(';').trim();
                            let parsed = parse_sql(trimmed).ok();
                            let perm_denied = enforce_identity
                                && parsed.as_ref().is_some_and(|stmt| {
                                    let (mask, tbl) = required_permission(stmt);
                                    !l4_check_perm(conn, ctx, &snap, l4_ns, mask, tbl)
                                });
                            if perm_denied {
                                L4SqlOutcome::Err("permission denied".into())
                            } else if let Some(Statement::ShowRoles) = parsed {
                                match exec_show_roles(ctx.identity, &conn.l4_identity.to_actor()) {
                                    Ok(exec) => {
                                        encode_l4_exec_result(&exec, payload_scratch);
                                        L4SqlOutcome::Encoded
                                    }
                                    Err(e) => L4SqlOutcome::Err(e.to_string()),
                                }
                            } else if let Some(Statement::ShowUsers) = parsed {
                                match exec_show_users(ctx.identity, &conn.l4_identity.to_actor()) {
                                    Ok(exec) => {
                                        encode_l4_exec_result(&exec, payload_scratch);
                                        L4SqlOutcome::Encoded
                                    }
                                    Err(e) => L4SqlOutcome::Err(e.to_string()),
                                }
                            } else if let Some(
                                stmt @ (Statement::CreateRole(_)
                                | Statement::DropRole(_)
                                | Statement::CreateUser(_)
                                | Statement::DropUser { .. }
                                | Statement::Grant(_)
                                | Statement::Revoke(_)
                                | Statement::ResetPassword { .. }
                                | Statement::BindUserNamespace { .. }
                                | Statement::UnbindUserNamespace { .. }),
                            ) = parsed
                            {
                                L4SqlOutcome::WriterRbac(Box::new(stmt))
                            } else {
                                let gate = ctx.read_gate();
                                match try_execute_local(
                                    &snap,
                                    l4_ns,
                                    ctx.plan_cache,
                                    session_vars,
                                    ctx.metrics,
                                    gate,
                                    sql,
                                    &[],
                                ) {
                                    LocalTryResult::Handled(Ok(exec)) => {
                                        encode_l4_exec_result(&exec, payload_scratch);
                                        L4SqlOutcome::Encoded
                                    }
                                    LocalTryResult::Handled(Err(e)) => {
                                        L4SqlOutcome::Err(e.to_string())
                                    }
                                    LocalTryResult::NeedsWriter => {
                                        L4SqlOutcome::WriterExec(sql.to_owned())
                                    }
                                }
                            }
                        }
                        Err(_) => L4SqlOutcome::Err("invalid utf-8 sql payload".into()),
                    }
                };
                match outcome {
                    L4SqlOutcome::Encoded => {
                        close_now = send_l4_chunk_payload(
                            conn,
                            req_id,
                            CHUNK_FLAG_EOS_OK,
                            payload_scratch,
                            chunk_slot,
                        );
                    }
                    L4SqlOutcome::Err(msg) => {
                        close_now = send_l4_error_chunk(
                            conn,
                            req_id,
                            CHUNK_FLAG_EOS_ABORT,
                            &msg,
                            chunk_slot,
                        );
                    }
                    L4SqlOutcome::WriterExec(sql_owned) => {
                        push_to_writer_ring(
                            ctx.to_writer,
                            WriteReq::Exec {
                                worker_id: ctx.worker_id,
                                handle,
                                ns_id: l4_ns,
                                conn_tx: None,
                                sql: sql_owned,
                                params: Vec::new(),
                                meta: ReplyMeta::L4 {
                                    req_id,
                                    op: L4ReqOp::SqlQuery,
                                },
                            },
                        );
                        ctx.pushed_to_writer = true;
                        dispatched_writer = true;
                    }
                    L4SqlOutcome::WriterRbac(stmt) => {
                        push_to_writer_ring(
                            ctx.to_writer,
                            WriteReq::RbacDdl {
                                worker_id: ctx.worker_id,
                                handle,
                                actor: conn.l4_identity.to_actor(),
                                stmt,
                                meta: ReplyMeta::L4 {
                                    req_id,
                                    op: L4ReqOp::SqlQuery,
                                },
                            },
                        );
                        ctx.pushed_to_writer = true;
                        dispatched_writer = true;
                    }
                }
            }
        }

        conn.consume_read(frame_len);
        if close_now {
            return true;
        }
        if dispatched_writer {
            conn.awaiting_writer = true;
            return false;
        }
    }
}

fn parse_l4_point_lookup(payload: &[u8]) -> std::result::Result<(&str, i64), &'static str> {
    if payload.len() < 10 {
        return Err("truncated PointLookupI64 payload");
    }
    let table_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    if payload.len() != 2 + table_len + 8 {
        return Err("invalid PointLookupI64 payload length");
    }
    let table =
        std::str::from_utf8(&payload[2..2 + table_len]).map_err(|_| "invalid table utf8")?;
    let off = 2 + table_len;
    let pk = i64::from_le_bytes(payload[off..off + 8].try_into().unwrap());
    Ok((table, pk))
}

fn parse_l4_agg_full(payload: &[u8]) -> std::result::Result<(&str, u16), &'static str> {
    if payload.len() < 4 {
        return Err("truncated AggFull payload");
    }
    let table_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    if payload.len() != 2 + table_len + 2 {
        return Err("invalid AggFull payload length");
    }
    let table =
        std::str::from_utf8(&payload[2..2 + table_len]).map_err(|_| "invalid table utf8")?;
    let off = 2 + table_len;
    let col_idx = u16::from_le_bytes([payload[off], payload[off + 1]]);
    Ok((table, col_idx))
}

fn parse_l4_agg_filtered_gt(
    payload: &[u8],
) -> std::result::Result<(&str, u16, u16, i64), &'static str> {
    if payload.len() < 14 {
        return Err("truncated AggFilteredGtI64 payload");
    }
    let table_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    if payload.len() != 2 + table_len + 12 {
        return Err("invalid AggFilteredGtI64 payload length");
    }
    let table =
        std::str::from_utf8(&payload[2..2 + table_len]).map_err(|_| "invalid table utf8")?;
    let off = 2 + table_len;
    let group_col = u16::from_le_bytes([payload[off], payload[off + 1]]);
    let filter_col = u16::from_le_bytes([payload[off + 2], payload[off + 3]]);
    let threshold = i64::from_le_bytes(payload[off + 4..off + 12].try_into().unwrap());
    Ok((table, group_col, filter_col, threshold))
}

fn parse_l4_update_i64(payload: &[u8]) -> Option<(&str, i64, i64, Option<u16>)> {
    if payload.len() < 18 {
        return None;
    }
    let table_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let base_len = 2 + table_len + 16;
    if payload.len() != base_len && payload.len() != base_len + 2 {
        return None;
    }
    let table = std::str::from_utf8(&payload[2..2 + table_len]).ok()?;
    let off = 2 + table_len;
    let pk = i64::from_le_bytes(payload[off..off + 8].try_into().ok()?);
    let delta = i64::from_le_bytes(payload[off + 8..off + 16].try_into().ok()?);
    let col_idx = if payload.len() == base_len + 2 {
        Some(u16::from_le_bytes([payload[off + 16], payload[off + 17]]))
    } else {
        None
    };
    Some((table, pk, delta, col_idx))
}

fn send_l4_error_chunk(
    conn: &mut L4Conn,
    req_id: u32,
    flags: u16,
    msg: &str,
    chunk_slot: &mut [u8],
) -> bool {
    let bytes = msg.as_bytes();
    let trimmed = &bytes[..bytes.len().min(CHUNK_MAX_PAYLOAD)];
    send_l4_chunk_payload(conn, req_id, flags, trimmed, chunk_slot)
}

fn send_l4_chunk_payload(
    conn: &mut L4Conn,
    req_id: u32,
    base_flags: u16,
    payload: &[u8],
    chunk_slot: &mut [u8],
) -> bool {
    if payload.len() <= CHUNK_MAX_PAYLOAD {
        let Ok(frame_len) = encode_chunk_frame(req_id, 0, base_flags, payload, chunk_slot) else {
            return true;
        };
        return write_l4_frame(conn, &chunk_slot[..frame_len]);
    }
    let mut offset = 0usize;
    let mut seq = 0u32;
    let non_eos_flags = (base_flags & !CHUNK_FLAG_EOS_OK) | CHUNK_FLAG_MORE;
    while offset < payload.len() {
        let end = (offset + CHUNK_MAX_PAYLOAD).min(payload.len());
        let flags = if end < payload.len() {
            non_eos_flags
        } else {
            base_flags
        };
        let Ok(frame_len) =
            encode_chunk_frame(req_id, seq, flags, &payload[offset..end], chunk_slot)
        else {
            return true;
        };
        if write_l4_frame(conn, &chunk_slot[..frame_len]) {
            return true;
        }
        offset = end;
        seq = seq.wrapping_add(1);
    }
    false
}

fn write_l4_frame(conn: &mut L4Conn, frame: &[u8]) -> bool {
    match &conn.io {
        L4ConnIo::Plain(tcp) | L4ConnIo::Tls(TlsStream::Ktls(tcp)) => {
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
        L4ConnIo::Tls(TlsStream::UserspaceServer(_)) => {
            conn.write_buf.extend_from_slice(frame);
            flush_l4_conn(conn).is_err()
        }
        L4ConnIo::Tls(TlsStream::UserspaceClient(_)) | L4ConnIo::TlsHandshaking { .. } => true,
    }
}

pub(super) fn flush_l4_conn(conn: &mut L4Conn) -> Result<()> {
    match &mut conn.io {
        L4ConnIo::Plain(tcp) | L4ConnIo::Tls(TlsStream::Ktls(tcp)) => {
            let fd = tcp.as_raw_fd();
            while conn.write_pos < conn.write_buf.len() {
                let written = write_fd_nonblocking(fd, &conn.write_buf[conn.write_pos..])?;
                if written == 0 {
                    break;
                }
                conn.write_pos += written;
            }
        }
        L4ConnIo::Tls(TlsStream::UserspaceServer(s)) => loop {
            while s.conn.wants_write() {
                match s.conn.write_tls(&mut s.sock) {
                    Ok(0) => {
                        return Err(ZenonError::Io(std::io::Error::new(
                            ErrorKind::WriteZero,
                            "l4 tls socket closed during write",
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
        L4ConnIo::Tls(TlsStream::UserspaceClient(_)) | L4ConnIo::TlsHandshaking { .. } => {}
    }
    if conn.write_pos >= conn.write_buf.len() {
        conn.write_buf.clear();
        conn.write_pos = 0;
    }
    Ok(())
}
