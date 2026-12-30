mod auth;
mod io;

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hashbrown::HashMap;
use zenon_core::{CoreId, NodeId, Result, ZenonError};
use zenon_tls::{TlsEngine, TlsHandshakeLimiter};

use super::rdma::{RDMA_HANDSHAKE_SIZE, RdmaEngine, RdmaHandshake, RdmaMeshStats};
use super::wire::{
    MAX_PEER_FRAME_PAYLOAD, PEER_FRAME_HEADER_SIZE, PeerLaneKind, PeerMsgType, encode_peer_frame,
    try_decode_peer_frame,
};
use super::{PeerAuthenticator, PeerNet};

use auth::{
    InboundTlsStep, InboundTransport, OutboundTransport, accept_inbound_tls, drive_inbound_tls,
    drive_outbound_tls, init_outbound_tls_from_fd,
};
use io::{
    PeerListener, check_connect_ready, flush_plain_outbound, read_plain_nonblocking,
    read_tls_stream_nonblocking, send_plain_nonblocking, start_connect_nonblocking,
    tune_accepted_socket,
};

pub const DEFAULT_PEER_LANES: usize = 2;
pub const MAX_PEER_LANES: usize = 4;

const PEER_CONNECT_TIMEOUT: Duration = Duration::from_millis(1000);
const PEER_CONNECT_BACKOFF: Duration = Duration::from_millis(80);
const PEER_WRITE_BACKOFF: Duration = Duration::from_millis(80);
const MAX_INBOUND_CONNS: usize = 256;
const MAX_PREAUTH_READ_BUF: usize = 4096;
const MAX_AUTH_READ_BUF: usize = MAX_PEER_FRAME_PAYLOAD + PEER_FRAME_HEADER_SIZE;

struct InboundConn {
    transport: InboundTransport,
    authenticated_node: Option<NodeId>,
    read_buf: Vec<u8>,
}

struct PeerLane {
    outbound: Option<OutboundTransport>,
    connecting: Option<(OwnedFd, Instant)>,
    reconnect_backoff: Option<Instant>,
}

impl PeerLane {
    const fn empty() -> Self {
        Self {
            outbound: None,
            connecting: None,
            reconnect_backoff: None,
        }
    }

    fn reset(&mut self) {
        self.outbound = None;
        self.connecting = None;
        self.reconnect_backoff = None;
    }
}

pub(super) struct PeerSlot {
    addr: SocketAddr,
    lanes: [PeerLane; MAX_PEER_LANES],
    next_bulk_lane: u8,
    pending_rdma_hs: Option<RdmaHandshake>,
}

impl PeerSlot {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            lanes: [
                PeerLane::empty(),
                PeerLane::empty(),
                PeerLane::empty(),
                PeerLane::empty(),
            ],
            next_bulk_lane: 1,
            pending_rdma_hs: None,
        }
    }

    #[inline(always)]
    fn select_lane(&mut self, msg_type: u8, lanes_per_peer: usize) -> usize {
        if lanes_per_peer <= 1 {
            return 0;
        }
        let is_bulk =
            PeerMsgType::from_u8(msg_type).is_some_and(|m| m.lane_kind() == PeerLaneKind::Bulk);
        if !is_bulk {
            return 0;
        }
        if lanes_per_peer == 2 {
            return 1;
        }
        let idx = (self.next_bulk_lane as usize).clamp(1, lanes_per_peer - 1);
        let next = idx + 1;
        self.next_bulk_lane = if next >= lanes_per_peer { 1 } else { next as u8 };
        idx
    }
}

pub struct CorePeerMesh<A: PeerAuthenticator> {
    local_node: NodeId,
    core_id: CoreId,
    lanes_per_peer: usize,
    listener: PeerListener,
    auth: A,
    peer_tls: Option<Arc<TlsEngine>>,
    tls_limiter: TlsHandshakeLimiter,
    peers: HashMap<NodeId, PeerSlot>,
    inbound: Vec<InboundConn>,
    rdma: Option<RdmaEngine>,
    pending_rdma_count: usize,
    rdma_hs_frame: Vec<u8>,
    recv_chunk: Vec<u8>,
}

impl<A: PeerAuthenticator> CorePeerMesh<A> {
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
        Self::new_for_core(
            local_node,
            CoreId(0),
            DEFAULT_PEER_LANES,
            listen_addr,
            auth,
            peer_tls,
        )
    }

    pub fn new_for_core(
        local_node: NodeId,
        core_id: CoreId,
        lanes_per_peer: usize,
        listen_addr: SocketAddr,
        auth: A,
        peer_tls: Option<Arc<TlsEngine>>,
    ) -> Result<Self> {
        if !(1..=MAX_PEER_LANES).contains(&lanes_per_peer) {
            return Err(ZenonError::InvalidArg(format!(
                "lanes_per_peer must be in 1..={MAX_PEER_LANES}"
            )));
        }
        let listener = PeerListener::bind(listen_addr, 128)?;
        Ok(Self {
            local_node,
            core_id,
            lanes_per_peer,
            listener,
            auth,
            peer_tls,
            tls_limiter: TlsHandshakeLimiter::new(),
            peers: HashMap::new(),
            inbound: Vec::new(),
            rdma: RdmaEngine::try_open(),
            pending_rdma_count: 0,
            rdma_hs_frame: Vec::with_capacity(RDMA_HANDSHAKE_SIZE + 32),
            recv_chunk: vec![0u8; 64 * 1024],
        })
    }

    #[inline(always)]
    pub fn core_id(&self) -> CoreId {
        self.core_id
    }

    #[inline(always)]
    pub fn lanes_per_peer(&self) -> usize {
        self.lanes_per_peer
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
    pub fn active_outbound_lanes(&self, peer: NodeId) -> usize {
        let Some(slot) = self.peers.get(&peer) else {
            return 0;
        };
        slot.lanes[..self.lanes_per_peer]
            .iter()
            .filter(|l| l.outbound.is_some())
            .count()
    }

    #[inline]
    pub fn register_peer(&mut self, node_id: NodeId, addr: SocketAddr) {
        if let Some(prev) = self.peers.insert(node_id, PeerSlot::new(addr))
            && prev.pending_rdma_hs.is_some()
        {
            self.pending_rdma_count = self.pending_rdma_count.saturating_sub(1);
        }
        if let Some(r) = &mut self.rdma {
            r.reset_peer(node_id);
        }
    }

    fn acquire_connected_fd(addr: SocketAddr, lane: &mut PeerLane) -> Result<OwnedFd> {
        let now = Instant::now();
        if let Some((fd, started)) = lane.connecting.take() {
            match check_connect_ready(fd.as_raw_fd()) {
                Some(Ok(())) => return Ok(fd),
                Some(Err(e)) => {
                    lane.reconnect_backoff = Some(now + PEER_CONNECT_BACKOFF);
                    return Err(e);
                }
                None => {
                    if now.duration_since(started) >= PEER_CONNECT_TIMEOUT {
                        lane.reconnect_backoff = Some(now + PEER_CONNECT_BACKOFF);
                        return Err(ZenonError::Timeout("peer async connect timeout".into()));
                    }
                    lane.connecting = Some((fd, started));
                    return Err(ZenonError::Io(std::io::Error::from(ErrorKind::WouldBlock)));
                }
            }
        }
        if let Some(until) = lane.reconnect_backoff {
            if now < until {
                return Err(ZenonError::Io(std::io::Error::from(ErrorKind::WouldBlock)));
            }
            lane.reconnect_backoff = None;
        }
        match start_connect_nonblocking(addr) {
            Ok((fd, true)) => Ok(fd),
            Ok((fd, false)) => match check_connect_ready(fd.as_raw_fd()) {
                Some(Ok(())) => Ok(fd),
                Some(Err(e)) => {
                    lane.reconnect_backoff = Some(now + PEER_CONNECT_BACKOFF);
                    Err(e)
                }
                None => {
                    lane.connecting = Some((fd, now));
                    Err(ZenonError::Io(std::io::Error::from(ErrorKind::WouldBlock)))
                }
            },
            Err(e) => {
                lane.reconnect_backoff = Some(now + PEER_CONNECT_BACKOFF);
                Err(e)
            }
        }
    }

    fn ensure_outbound_plain_lane(&mut self, to: NodeId, lane_idx: usize) -> Result<()> {
        let local_node = self.local_node;
        let local_token = self.auth.local_token();
        let slot = self
            .peers
            .get_mut(&to)
            .ok_or_else(|| ZenonError::NotFound(format!("unknown peer {:?}", to)))?;
        let addr = slot.addr;
        let lane = &mut slot.lanes[lane_idx];
        if matches!(lane.outbound, Some(OutboundTransport::Plain { .. })) {
            return Ok(());
        }
        let fd = Self::acquire_connected_fd(addr, lane)?;
        let mut pending_write = Vec::with_capacity(256);
        encode_peer_frame(
            PeerMsgType::AuthHello,
            local_node,
            local_token,
            &mut pending_write,
        )?;
        let mut write_pos = 0usize;
        if let Err(e) = flush_plain_outbound(fd.as_raw_fd(), &mut pending_write, &mut write_pos) {
            lane.reconnect_backoff = Some(Instant::now() + PEER_CONNECT_BACKOFF);
            return Err(e);
        }
        lane.outbound = Some(OutboundTransport::Plain {
            fd,
            pending_write,
            write_pos,
        });
        Ok(())
    }

    fn drive_all_outbound(&mut self) {
        let active_lanes = self.lanes_per_peer;
        if let Some(engine) = self.peer_tls.clone() {
            for (&to, slot) in &mut self.peers {
                for lane in &mut slot.lanes[..active_lanes] {
                    if lane.outbound.is_some()
                        && drive_outbound_tls(&mut lane.outbound, &engine, to).is_err()
                    {
                        lane.outbound = None;
                        lane.reconnect_backoff = Some(Instant::now() + PEER_WRITE_BACKOFF);
                    }
                }
            }
            return;
        }
        for slot in self.peers.values_mut() {
            for lane in &mut slot.lanes[..active_lanes] {
                if let Some(OutboundTransport::Plain {
                    fd,
                    pending_write,
                    write_pos,
                }) = &mut lane.outbound
                    && *write_pos < pending_write.len()
                    && flush_plain_outbound(fd.as_raw_fd(), pending_write, write_pos).is_err()
                {
                    lane.outbound = None;
                    lane.reconnect_backoff = Some(Instant::now() + PEER_WRITE_BACKOFF);
                }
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
            if self.inbound.len() >= MAX_INBOUND_CONNS {
                // SAFETY: raw is exclusively owned here and rejected due to inbound cap.
                unsafe { libc::close(raw) };
                break;
            }
            tune_accepted_socket(raw);
            if let Some(engine) = &self.peer_tls {
                if let Some(conn) =
                    accept_inbound_tls(raw, &storage, addr_len, engine, &mut self.tls_limiter)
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

    pub fn send_to_lane(&mut self, to: NodeId, lane_idx: usize, frame: &[u8]) -> Result<()> {
        if lane_idx >= self.lanes_per_peer {
            return Err(ZenonError::InvalidArg("peer lane index out of range".into()));
        }
        self.send_tcp_frame_lane(to, lane_idx, frame)
    }

    fn send_tcp_frame_lane(&mut self, to: NodeId, lane_idx: usize, frame: &[u8]) -> Result<()> {
        let Some(engine) = self.peer_tls.clone() else {
            self.ensure_outbound_plain_lane(to, lane_idx)?;
            let Some(slot) = self.peers.get_mut(&to) else {
                return Err(ZenonError::NotFound(format!("unknown peer {:?}", to)));
            };
            let lane = &mut slot.lanes[lane_idx];
            let send_res = if let Some(OutboundTransport::Plain {
                fd,
                pending_write,
                write_pos,
            }) = &mut lane.outbound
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
                            Err(ZenonError::Io(std::io::Error::from(ErrorKind::WouldBlock)))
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
                    lane.outbound = None;
                    lane.reconnect_backoff = Some(Instant::now() + PEER_WRITE_BACKOFF);
                }
                return Err(e);
            }
            return Ok(());
        };

        let local_node = self.local_node;
        let local_token = self.auth.local_token();
        let slot = self
            .peers
            .get_mut(&to)
            .ok_or_else(|| ZenonError::NotFound(format!("unknown peer {:?}", to)))?;
        let addr = slot.addr;
        let lane = &mut slot.lanes[lane_idx];
        if lane.outbound.is_none() {
            let fd = Self::acquire_connected_fd(addr, lane)?;
            let transport =
                init_outbound_tls_from_fd(&engine, local_node, local_token, to, fd, frame.len())?;
            lane.outbound = Some(transport);
        }

        if let Some(entry) = lane.outbound.as_mut() {
            match entry {
                OutboundTransport::Plain { .. } => {}
                OutboundTransport::TlsHandshaking { pending_write, .. }
                | OutboundTransport::TlsActive { pending_write, .. } => {
                    if !pending_write.is_empty()
                        && pending_write.len().saturating_add(frame.len())
                            > MAX_PEER_FRAME_PAYLOAD * 2
                    {
                        return Err(ZenonError::Io(std::io::Error::from(ErrorKind::WouldBlock)));
                    }
                    pending_write.extend_from_slice(frame);
                }
            }
        }

        if let Err(e) = drive_outbound_tls(&mut lane.outbound, &engine, to) {
            lane.outbound = None;
            lane.reconnect_backoff = Some(Instant::now() + PEER_WRITE_BACKOFF);
            return Err(e);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn queue_pending_rdma_hs(&mut self, peer: NodeId, hs: RdmaHandshake) {
        if let Some(slot) = self.peers.get_mut(&peer)
            && slot.pending_rdma_hs.replace(hs).is_none()
        {
            self.pending_rdma_count += 1;
        }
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
        let ok = self.send_tcp_frame_lane(to, 0, &frame).is_ok();
        self.rdma_hs_frame = frame;
        if ok && let Some(ref mut rdma) = self.rdma {
            rdma.mark_handshake_sent(to);
        }
        ok
    }

    #[cold]
    #[inline(never)]
    fn flush_pending_rdma_handshakes(&mut self) {
        if self.pending_rdma_count == 0 {
            return;
        }
        let entries: Vec<(NodeId, RdmaHandshake)> = self
            .peers
            .iter()
            .filter_map(|(&id, slot)| slot.pending_rdma_hs.map(|hs| (id, hs)))
            .collect();
        for (peer, hs) in entries {
            if self.try_send_rdma_handshake_frame(peer, &hs)
                && let Some(slot) = self.peers.get_mut(&peer)
                && slot.pending_rdma_hs.take().is_some()
            {
                self.pending_rdma_count = self.pending_rdma_count.saturating_sub(1);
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
            self.queue_pending_rdma_hs(to, hs);
        }
    }
}

impl<A: PeerAuthenticator> PeerNet for CorePeerMesh<A> {
    fn send_to(&mut self, to: NodeId, frame: &[u8]) -> Result<()> {
        let msg_type = if frame.len() >= 6 { frame[5] } else { 0 };
        if msg_type != PeerMsgType::AuthHello as u8
            && msg_type != PeerMsgType::RdmaExchange as u8
            && let Some(ref mut rdma) = self.rdma
            && rdma.try_send(to, msg_type, frame)
        {
            return Ok(());
        }
        let lane_idx = self
            .peers
            .get_mut(&to)
            .map(|slot| slot.select_lane(msg_type, self.lanes_per_peer))
            .ok_or_else(|| ZenonError::NotFound(format!("unknown peer {:?}", to)))?;
        self.send_tcp_frame_lane(to, lane_idx, frame)?;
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
        self.drive_all_outbound();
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
                    &self.peers,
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
            let max_read_buf = if inbound_conn.authenticated_node.is_some() {
                MAX_AUTH_READ_BUF
            } else {
                MAX_PREAUTH_READ_BUF
            };
            match &mut inbound_conn.transport {
                InboundTransport::Plain(fd) => {
                    drop_conn = read_plain_nonblocking(
                        fd.as_raw_fd(),
                        &mut self.recv_chunk,
                        &mut inbound_conn.read_buf,
                        max_read_buf,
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
                        max_read_buf,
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
                        Ok(None) => {
                            let effective_cap = if inbound_conn.authenticated_node.is_some() {
                                MAX_AUTH_READ_BUF
                            } else {
                                MAX_PREAUTH_READ_BUF
                            };
                            if slice.len() >= effective_cap {
                                drop_conn = true;
                            }
                            break;
                        }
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
                                if hdr.msg_type != PeerMsgType::AuthHello
                                    || hdr.from_node == self.local_node
                                    || !self.peers.contains_key(&hdr.from_node)
                                {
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
            if restarted && let Some(slot) = self.peers.get_mut(&peer) {
                for lane in &mut slot.lanes[..self.lanes_per_peer] {
                    lane.reset();
                }
            }
            if !self.try_send_rdma_handshake_frame(peer, &reply_hs) {
                self.queue_pending_rdma_hs(peer, reply_hs);
            }
        }
        self.flush_pending_rdma_handshakes();
        Ok(delivered)
    }
}
