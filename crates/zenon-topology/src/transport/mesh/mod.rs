mod auth;
mod io;

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hashbrown::HashMap;
use zenon_core::{Result, ZenonError};
use zenon_tls::{TlsEngine, TlsHandshakeLimiter};

use crate::mode::NodeId;

use super::rdma::{RDMA_HANDSHAKE_SIZE, RdmaEngine, RdmaHandshake, RdmaMeshStats};
use super::wire::{MAX_PEER_FRAME_PAYLOAD, PeerMsgType, encode_peer_frame, try_decode_peer_frame};
use super::{PeerAuthenticator, TopologyNet};

use auth::{
    InboundTlsStep, InboundTransport, OutboundTransport, accept_inbound_tls, drive_inbound_tls,
    drive_outbound_tls, init_outbound_tls,
};
use io::{
    PeerListener, check_connect_ready, flush_plain_outbound, read_plain_nonblocking,
    read_tls_stream_nonblocking, send_plain_nonblocking, start_connect_nonblocking,
    tune_accepted_socket,
};

const PEER_CONNECT_TIMEOUT: Duration = Duration::from_millis(1000);
const PEER_CONNECT_BACKOFF: Duration = Duration::from_millis(80);
const PEER_WRITE_BACKOFF: Duration = Duration::from_millis(80);

struct InboundConn {
    transport: InboundTransport,
    authenticated_node: Option<NodeId>,
    read_buf: Vec<u8>,
}

pub struct LinuxPeerMesh<A: PeerAuthenticator> {
    local_node: NodeId,
    listener: PeerListener,
    auth: A,
    peer_tls: Option<Arc<TlsEngine>>,
    tls_limiter: TlsHandshakeLimiter,
    peer_addrs: HashMap<NodeId, SocketAddr>,
    outbound: HashMap<NodeId, OutboundTransport>,
    connecting: HashMap<NodeId, (OwnedFd, Instant)>,
    reconnect_backoff: HashMap<NodeId, Instant>,
    inbound: Vec<InboundConn>,
    rdma: Option<RdmaEngine>,
    pending_rdma_hs: HashMap<NodeId, RdmaHandshake>,
    rdma_hs_frame: Vec<u8>,
    recv_chunk: Vec<u8>,
}

impl<A: PeerAuthenticator> LinuxPeerMesh<A> {
    pub fn new(local_node: NodeId, listen_addr: SocketAddr, auth: A, seed: u64) -> Result<Self> {
        Self::new_with_tls(local_node, listen_addr, auth, seed, None)
    }

    pub fn new_with_tls(
        local_node: NodeId,
        listen_addr: SocketAddr,
        auth: A,
        _seed: u64,
        peer_tls: Option<Arc<TlsEngine>>,
    ) -> Result<Self> {
        let listener = PeerListener::bind(listen_addr, 128)?;
        Ok(Self {
            local_node,
            listener,
            auth,
            peer_tls,
            tls_limiter: TlsHandshakeLimiter::new(),
            peer_addrs: HashMap::new(),
            outbound: HashMap::new(),
            connecting: HashMap::new(),
            reconnect_backoff: HashMap::new(),
            inbound: Vec::new(),
            rdma: RdmaEngine::try_open(),
            pending_rdma_hs: HashMap::new(),
            rdma_hs_frame: Vec::with_capacity(RDMA_HANDSHAKE_SIZE + 32),
            recv_chunk: vec![0u8; 64 * 1024],
        })
    }

    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.listener.local_addr()
    }

    #[inline]
    pub fn rdma_stats(&self) -> RdmaMeshStats {
        match &self.rdma {
            Some(r) => r.stats(),
            None => RdmaMeshStats::default(),
        }
    }

    #[inline]
    pub fn is_peer_rdma_active(&self, peer: NodeId) -> bool {
        self.rdma.as_ref().is_some_and(|r| r.is_peer_rts(peer))
    }

    #[inline]
    pub fn register_peer(&mut self, node_id: NodeId, addr: SocketAddr) {
        self.peer_addrs.insert(node_id, addr);
        self.outbound.remove(&node_id);
        self.connecting.remove(&node_id);
        self.reconnect_backoff.remove(&node_id);
        self.pending_rdma_hs.remove(&node_id);
        if let Some(r) = &mut self.rdma {
            r.reset_peer(node_id);
        }
    }

    fn finish_outbound_plain(&mut self, to: NodeId, fd: OwnedFd) -> Result<()> {
        let mut pending_write = Vec::with_capacity(256);
        encode_peer_frame(
            PeerMsgType::AuthHello,
            self.local_node,
            self.auth.local_token(),
            &mut pending_write,
        )?;
        let mut write_pos = 0usize;
        if let Err(e) = flush_plain_outbound(fd.as_raw_fd(), &mut pending_write, &mut write_pos) {
            self.reconnect_backoff
                .insert(to, Instant::now() + PEER_CONNECT_BACKOFF);
            return Err(e);
        }
        self.outbound.insert(
            to,
            OutboundTransport::Plain {
                fd,
                pending_write,
                write_pos,
            },
        );
        Ok(())
    }

    fn ensure_outbound_plain(&mut self, to: NodeId) -> Result<()> {
        if matches!(self.outbound.get(&to), Some(OutboundTransport::Plain { .. })) {
            return Ok(());
        }
        let now = Instant::now();
        if let Some((fd, started)) = self.connecting.remove(&to) {
            match check_connect_ready(fd.as_raw_fd()) {
                Some(Ok(())) => return self.finish_outbound_plain(to, fd),
                Some(Err(e)) => {
                    self.reconnect_backoff
                        .insert(to, now + PEER_CONNECT_BACKOFF);
                    return Err(e);
                }
                None => {
                    if now.duration_since(started) >= PEER_CONNECT_TIMEOUT {
                        self.reconnect_backoff
                            .insert(to, now + PEER_CONNECT_BACKOFF);
                        return Err(ZenonError::Timeout("peer async connect timeout".into()));
                    }
                    self.connecting.insert(to, (fd, started));
                    return Err(ZenonError::Io(std::io::Error::from(ErrorKind::WouldBlock)));
                }
            }
        }
        if let Some(&until) = self.reconnect_backoff.get(&to) {
            if now < until {
                return Err(ZenonError::Io(std::io::Error::from(ErrorKind::WouldBlock)));
            }
            self.reconnect_backoff.remove(&to);
        }
        let &addr = self
            .peer_addrs
            .get(&to)
            .ok_or_else(|| ZenonError::NotFound(format!("unknown peer {:?}", to)))?;
        match start_connect_nonblocking(addr) {
            Ok((fd, true)) => self.finish_outbound_plain(to, fd),
            Ok((fd, false)) => {
                match check_connect_ready(fd.as_raw_fd()) {
                    Some(Ok(())) => return self.finish_outbound_plain(to, fd),
                    Some(Err(e)) => {
                        self.reconnect_backoff
                            .insert(to, now + PEER_CONNECT_BACKOFF);
                        return Err(e);
                    }
                    None => {}
                }
                self.connecting.insert(to, (fd, now));
                Err(ZenonError::Io(std::io::Error::from(ErrorKind::WouldBlock)))
            }
            Err(e) => {
                self.reconnect_backoff
                    .insert(to, now + PEER_CONNECT_BACKOFF);
                Err(e)
            }
        }
    }

    fn drive_all_outbound_plain(&mut self) {
        if self.peer_tls.is_some() || self.outbound.is_empty() {
            return;
        }
        let mut failed = Vec::new();
        for (&to, entry) in &mut self.outbound {
            if let OutboundTransport::Plain {
                fd,
                pending_write,
                write_pos,
            } = entry
                && *write_pos < pending_write.len()
                && flush_plain_outbound(fd.as_raw_fd(), pending_write, write_pos).is_err()
            {
                failed.push(to);
            }
        }
        for to in failed {
            self.outbound.remove(&to);
            self.reconnect_backoff
                .insert(to, Instant::now() + PEER_WRITE_BACKOFF);
        }
    }

    fn drive_all_outbound_tls(&mut self) {
        let Some(engine) = self.peer_tls.clone() else {
            return;
        };
        if self.outbound.is_empty() {
            return;
        }
        let peers: Vec<NodeId> = self.outbound.keys().copied().collect();
        for to in peers {
            if drive_outbound_tls(&mut self.outbound, &engine, to).is_err() {
                self.outbound.remove(&to);
            }
        }
    }

    fn accept_pending(&mut self) -> Result<()> {
        let listen_fd = self.listener.as_raw_fd();
        loop {
            // SAFETY: sockaddr_storage is a plain C struct safe to zero-initialize.
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut addr_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            // SAFETY: listen_fd is a valid non-blocking listening socket; storage/addr_len are valid out-params.
            let raw = unsafe {
                libc::accept4(
                    listen_fd,
                    (&raw mut storage).cast::<libc::sockaddr>(),
                    &raw mut addr_len,
                    libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                )
            };
            if raw < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::WouldBlock {
                    break;
                }
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(ZenonError::Io(err));
            }
            tune_accepted_socket(raw);
            if let Some(engine) = &self.peer_tls {
                if let Some(conn) = accept_inbound_tls(raw, &storage, engine, &mut self.tls_limiter)
                {
                    self.inbound.push(conn);
                }
            } else {
                // SAFETY: raw is a newly accepted valid file descriptor owned exclusively here.
                let fd = unsafe { OwnedFd::from_raw_fd(raw) };
                self.inbound.push(InboundConn {
                    transport: InboundTransport::Plain(fd),
                    authenticated_node: None,
                    read_buf: Vec::with_capacity(4096),
                });
            }
        }
        Ok(())
    }
    fn send_tcp_frame(&mut self, to: NodeId, frame: &[u8]) -> Result<()> {
        let Some(engine) = self.peer_tls.clone() else {
            self.ensure_outbound_plain(to)?;
            let send_res = if let Some(OutboundTransport::Plain {
                fd,
                pending_write,
                write_pos,
            }) = self.outbound.get_mut(&to)
            {
                let raw_fd = fd.as_raw_fd();
                let flushed = if *write_pos < pending_write.len() {
                    flush_plain_outbound(raw_fd, pending_write, write_pos)
                } else {
                    Ok(())
                };
                match flushed {
                    Err(e) => Err(e),
                    Ok(()) if *write_pos < pending_write.len() => {
                        let queued = pending_write.len() - *write_pos;
                        if queued.saturating_add(frame.len()) > MAX_PEER_FRAME_PAYLOAD * 2 {
                            Err(ZenonError::Io(std::io::Error::new(
                                ErrorKind::WriteZero,
                                "peer plain outbound buffer overflow",
                            )))
                        } else {
                            pending_write.extend_from_slice(frame);
                            flush_plain_outbound(raw_fd, pending_write, write_pos)
                        }
                    }
                    Ok(()) => match send_plain_nonblocking(raw_fd, frame) {
                        Ok(sent) if sent == frame.len() => Ok(()),
                        Ok(sent) => {
                            let rem = &frame[sent..];
                            if rem.len() > MAX_PEER_FRAME_PAYLOAD * 2 {
                                Err(ZenonError::Io(std::io::Error::new(
                                    ErrorKind::WriteZero,
                                    "peer plain outbound buffer overflow",
                                )))
                            } else {
                                pending_write.extend_from_slice(rem);
                                Ok(())
                            }
                        }
                        Err(e) => Err(e),
                    },
                }
            } else {
                Err(ZenonError::Io(std::io::Error::from(ErrorKind::WouldBlock)))
            };
            if let Err(e) = send_res {
                if !matches!(&e, ZenonError::Io(ioe) if ioe.kind() == ErrorKind::WouldBlock) {
                    self.outbound.remove(&to);
                    self.reconnect_backoff
                        .insert(to, Instant::now() + PEER_WRITE_BACKOFF);
                }
                return Err(e);
            }
            return Ok(());
        };

        if !self.outbound.contains_key(&to) {
            let &addr = self
                .peer_addrs
                .get(&to)
                .ok_or_else(|| ZenonError::NotFound(format!("unknown peer {:?}", to)))?;
            let transport = init_outbound_tls(
                &engine,
                self.local_node,
                self.auth.local_token(),
                to,
                addr,
                frame.len(),
            )?;
            self.outbound.insert(to, transport);
        }

        if let Some(entry) = self.outbound.get_mut(&to) {
            match entry {
                OutboundTransport::Plain { .. } => {}
                OutboundTransport::TlsHandshaking { pending_write, .. }
                | OutboundTransport::TlsActive { pending_write, .. } => {
                    if pending_write.len().saturating_add(frame.len()) > MAX_PEER_FRAME_PAYLOAD * 2
                    {
                        self.outbound.remove(&to);
                        return Err(ZenonError::Io(std::io::Error::new(
                            ErrorKind::WriteZero,
                            "peer TLS outbound buffer overflow",
                        )));
                    }
                    pending_write.extend_from_slice(frame);
                }
            }
        }

        if let Err(e) = drive_outbound_tls(&mut self.outbound, &engine, to) {
            self.outbound.remove(&to);
            return Err(e);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn try_send_rdma_handshake_frame(&mut self, to: NodeId, hs: &RdmaHandshake) -> bool {
        let mut raw = [0u8; RDMA_HANDSHAKE_SIZE];
        hs.encode(&mut raw);
        if encode_peer_frame(
            PeerMsgType::RdmaExchange,
            self.local_node,
            &raw,
            &mut self.rdma_hs_frame,
        )
        .is_err()
        {
            return false;
        }
        let frame = std::mem::take(&mut self.rdma_hs_frame);
        let ok = self.send_tcp_frame(to, &frame).is_ok();
        self.rdma_hs_frame = frame;
        if ok && let Some(ref mut rdma) = self.rdma {
            rdma.mark_handshake_sent(to);
        }
        ok
    }

    #[cold]
    #[inline(never)]
    fn flush_pending_rdma_handshakes(&mut self) {
        if self.pending_rdma_hs.is_empty() {
            return;
        }
        let entries: Vec<(NodeId, RdmaHandshake)> =
            self.pending_rdma_hs.iter().map(|(&k, &v)| (k, v)).collect();
        for (peer, hs) in entries {
            if self.try_send_rdma_handshake_frame(peer, &hs) {
                self.pending_rdma_hs.remove(&peer);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn maybe_initiate_rdma(&mut self, to: NodeId) {
        let Some(ref mut rdma) = self.rdma else {
            return;
        };
        if let Ok((hs, true)) = rdma.ensure_peer_handshake(to)
            && !self.try_send_rdma_handshake_frame(to, &hs)
        {
            self.pending_rdma_hs.insert(to, hs);
        }
    }
}

impl<A: PeerAuthenticator> TopologyNet for LinuxPeerMesh<A> {
    fn send_to(&mut self, to: NodeId, frame: &[u8]) -> Result<()> {
        let msg_type = if frame.len() >= 6 { frame[5] } else { 0 };
        if msg_type != PeerMsgType::AuthHello as u8
            && msg_type != PeerMsgType::RdmaExchange as u8
            && let Some(ref mut rdma) = self.rdma
            && rdma.try_send(to, msg_type, frame)
        {
            return Ok(());
        }
        self.send_tcp_frame(to, frame)?;
        if self.rdma.is_some()
            && msg_type != PeerMsgType::AuthHello as u8
            && msg_type != PeerMsgType::RdmaExchange as u8
        {
            self.maybe_initiate_rdma(to);
        }
        Ok(())
    }

    fn poll_incoming(&mut self, out: &mut Vec<(NodeId, Vec<u8>)>) -> Result<usize> {
        let mut delivered = 0usize;
        if let Some(ref mut rdma) = self.rdma {
            delivered += rdma.poll_incoming(out);
        }
        self.accept_pending()?;
        self.drive_all_outbound_plain();
        self.drive_all_outbound_tls();
        let peer_tls = self.peer_tls.clone();
        let mut rdma_replies: Vec<(NodeId, RdmaHandshake, bool)> = Vec::new();
        let mut idx = 0usize;
        while idx < self.inbound.len() {
            if matches!(
                self.inbound[idx].transport,
                InboundTransport::TlsHandshaking { .. }
            ) {
                match drive_inbound_tls(
                    &mut self.inbound,
                    idx,
                    peer_tls.as_deref(),
                    self.local_node,
                    &self.peer_addrs,
                    &mut self.tls_limiter,
                ) {
                    InboundTlsStep::Dropped => continue,
                    InboundTlsStep::StillHandshaking => {
                        idx += 1;
                        continue;
                    }
                    InboundTlsStep::Ready => {}
                }
            }

            let mut drop_conn = false;
            let inbound_conn = &mut self.inbound[idx];
            match &mut inbound_conn.transport {
                InboundTransport::Plain(fd) => {
                    drop_conn = read_plain_nonblocking(
                        fd.as_raw_fd(),
                        &mut self.recv_chunk,
                        &mut inbound_conn.read_buf,
                    );
                }
                InboundTransport::TlsActive { stream, meta } => {
                    if let Some(engine) = peer_tls.as_ref()
                        && engine.check_tls_session(meta).is_err()
                    {
                        drop_conn = true;
                    } else if read_tls_stream_nonblocking(
                        stream,
                        &mut self.recv_chunk,
                        &mut inbound_conn.read_buf,
                    ) {
                        drop_conn = true;
                    }
                }
                InboundTransport::TlsHandshaking { .. } => {}
            }

            let mut consumed_total = 0usize;
            if !drop_conn {
                let inbound_conn = &mut self.inbound[idx];
                loop {
                    let slice = &inbound_conn.read_buf[consumed_total..];
                    match try_decode_peer_frame(slice) {
                        Ok(None) => break,
                        Err(_) => {
                            drop_conn = true;
                            break;
                        }
                        Ok(Some((hdr, payload, frame_len))) => {
                            if let (Some(engine), InboundTransport::TlsActive { meta, .. }) =
                                (peer_tls.as_ref(), &mut inbound_conn.transport)
                                && engine.check_tls_session(meta).is_err()
                            {
                                drop_conn = true;
                                break;
                            }
                            if let Some(auth_node) = inbound_conn.authenticated_node {
                                if hdr.from_node != auth_node {
                                    drop_conn = true;
                                    break;
                                }
                                if hdr.msg_type == PeerMsgType::AuthHello {
                                    if self.auth.authenticate_peer(auth_node, payload).is_err() {
                                        drop_conn = true;
                                        break;
                                    }
                                } else if hdr.msg_type == PeerMsgType::RdmaExchange {
                                    if let (Some(rdma), Ok(remote_hs)) =
                                        (&mut self.rdma, RdmaHandshake::decode(payload))
                                        && let Ok((Some(reply_hs), restarted)) =
                                            rdma.on_remote_handshake(auth_node, &remote_hs)
                                    {
                                        rdma_replies.push((auth_node, reply_hs, restarted));
                                    }
                                } else {
                                    out.push((auth_node, slice[..frame_len].to_vec()));
                                    delivered += 1;
                                }
                            } else {
                                if hdr.msg_type != PeerMsgType::AuthHello {
                                    drop_conn = true;
                                    break;
                                }
                                if self.auth.authenticate_peer(hdr.from_node, payload).is_err() {
                                    drop_conn = true;
                                    break;
                                }
                                inbound_conn.authenticated_node = Some(hdr.from_node);
                            }
                            consumed_total += frame_len;
                        }
                    }
                }
            }

            if drop_conn {
                self.inbound.swap_remove(idx);
            } else {
                if consumed_total > 0 {
                    self.inbound[idx].read_buf.drain(..consumed_total);
                }
                idx += 1;
            }
        }
        for (peer, reply_hs, restarted) in rdma_replies {
            if restarted {
                self.outbound.remove(&peer);
                self.connecting.remove(&peer);
                self.reconnect_backoff.remove(&peer);
            }
            if !self.try_send_rdma_handshake_frame(peer, &reply_hs) {
                self.pending_rdma_hs.insert(peer, reply_hs);
            }
        }
        self.flush_pending_rdma_handshakes();
        Ok(delivered)
    }
}
