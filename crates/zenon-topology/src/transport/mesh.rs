use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hashbrown::HashMap;
use io_uring::{IoUring, opcode, types};
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use rustls_pki_types::ServerName;
use zenon_core::{Result, SelectedSockIoPath, ZenonError, bootstrap_probe};
use zenon_tls::{
    KtlsUpgrade, TlsEngine, TlsHandshakeLimiter, TlsSessionMeta, TlsStream, parse_peer_cert_der,
    try_upgrade_client_to_ktls, try_upgrade_server_to_ktls,
};

use crate::mode::NodeId;

use super::wire::{MAX_PEER_FRAME_PAYLOAD, PeerMsgType, encode_peer_frame, try_decode_peer_frame};
use super::{PeerAuthenticator, TopologyNet};

const SEND_ZC_THRESHOLD: usize = 4096;
const PEER_RING_ENTRIES: u32 = 128;
const CONNECT_TIMEOUT_MS: i32 = 2000;
const WRITE_POLL_TIMEOUT_MS: i32 = 2000;

struct PeerIoRing {
    ring: Option<IoUring>,
    send_fn: fn(&mut Self, RawFd, &[u8]) -> Result<usize>,
}

impl PeerIoRing {
    fn new() -> Self {
        let probed = bootstrap_probe()
            .map(|p| p.sock_io_path)
            .unwrap_or(SelectedSockIoPath::PosixSend);
        if probed == SelectedSockIoPath::IoUringSendZc
            && let Ok(ring) = IoUring::builder()
                .setup_single_issuer()
                .setup_defer_taskrun()
                .setup_coop_taskrun()
                .build(PEER_RING_ENTRIES)
        {
            return Self {
                ring: Some(ring),
                send_fn: Self::send_io_uring_zc,
            };
        }
        Self {
            ring: None,
            send_fn: Self::send_posix,
        }
    }

    #[inline(always)]
    fn send_zc(&mut self, fd: RawFd, data: &[u8]) -> Result<usize> {
        (self.send_fn)(self, fd, data)
    }

    fn send_io_uring_zc(&mut self, fd: RawFd, data: &[u8]) -> Result<usize> {
        let entry = opcode::SendZc::new(types::Fd(fd), data.as_ptr(), data.len() as u32)
            .build()
            .user_data(0x5E4D);
        // SAFETY: `send_io_uring_zc` is only bound when `self.ring` is `Some`.
        let ring = unsafe { self.ring.as_mut().unwrap_unchecked() };
        // SAFETY: `data` stays valid until both completion and notification CQEs are reaped below.
        unsafe {
            ring.submission()
                .push(&entry)
                .map_err(|_| ZenonError::Full("sq full".into()))?;
        }
        if let Err(err) = ring.submit_and_wait(1) {
            if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) {
                self.ring = None;
                self.send_fn = Self::send_posix;
                return Self::send_posix(self, fd, data);
            }
            return Err(ZenonError::Io(err));
        }

        let mut sent = 0usize;
        let mut err_no: Option<i32> = None;
        let mut need_notif = false;
        loop {
            let mut got_any = false;
            for cqe in ring.completion() {
                got_any = true;
                if io_uring::cqueue::notif(cqe.flags()) {
                    need_notif = false;
                } else {
                    let res = cqe.result();
                    if res < 0 {
                        err_no = Some(-res);
                    } else {
                        sent = res as usize;
                    }
                    need_notif = io_uring::cqueue::more(cqe.flags());
                }
            }
            if !need_notif && got_any {
                break;
            }
            if need_notif {
                ring.submit_and_wait(1)?;
            }
        }
        if let Some(errno) = err_no {
            if matches!(
                errno,
                libc::ENOSYS | libc::EPERM | libc::EOPNOTSUPP | libc::EINVAL
            ) {
                self.ring = None;
                self.send_fn = Self::send_posix;
                return Self::send_posix(self, fd, data);
            }
            return Err(ZenonError::Io(std::io::Error::from_raw_os_error(errno)));
        }
        Ok(sent)
    }

    fn send_posix(&mut self, fd: RawFd, data: &[u8]) -> Result<usize> {
        // SAFETY: `data` points to valid initialized bytes and `fd` is an open TCP socket.
        let rc = unsafe {
            libc::send(
                fd,
                data.as_ptr().cast::<libc::c_void>(),
                data.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        if rc >= 0 {
            Ok(rc as usize)
        } else {
            Err(ZenonError::Io(std::io::Error::last_os_error()))
        }
    }
}

#[inline]
fn wall_clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_millis() as u64)
}

fn peer_ip_from_sockaddr(storage: &libc::sockaddr_storage) -> IpAddr {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            // SAFETY: ss_family == AF_INET guarantees storage holds a valid sockaddr_in.
            let sin =
                unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
            IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
        }
        libc::AF_INET6 => {
            // SAFETY: ss_family == AF_INET6 guarantees storage holds a valid sockaddr_in6.
            let sin6 = unsafe {
                &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in6)
            };
            IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr))
        }
        _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
    }
}

enum InboundTransport {
    Plain(OwnedFd),
    TlsHandshaking {
        sock: TcpStream,
        conn: Box<ServerConnection>,
        epoch: u64,
        peer_ip: IpAddr,
    },
    TlsActive {
        stream: TlsStream,
        meta: TlsSessionMeta,
    },
}

struct InboundConn {
    transport: InboundTransport,
    authenticated_node: Option<NodeId>,
    read_buf: Vec<u8>,
}

enum OutboundTransport {
    Plain(OwnedFd),
    TlsHandshaking {
        sock: TcpStream,
        conn: Box<ClientConnection>,
        epoch: u64,
        pending_write: Vec<u8>,
        write_pos: usize,
    },
    TlsActive {
        stream: TlsStream,
        meta: TlsSessionMeta,
        pending_write: Vec<u8>,
        write_pos: usize,
    },
}

struct PeerListener {
    fd: OwnedFd,
    addr: SocketAddr,
}

impl PeerListener {
    fn bind(addr: SocketAddr, backlog: i32) -> Result<Self> {
        let domain = match addr {
            SocketAddr::V4(_) => libc::AF_INET,
            SocketAddr::V6(_) => libc::AF_INET6,
        };
        // SAFETY: standard Linux non-blocking TCP socket creation.
        let raw = unsafe {
            libc::socket(
                domain,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw < 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: raw is a valid newly allocated file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let one: i32 = 1;
        // SAFETY: one is a valid i32 pointer with size_of::<i32>().
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&raw const one).cast::<libc::c_void>(),
                std::mem::size_of::<i32>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                (&raw const one).cast::<libc::c_void>(),
                std::mem::size_of::<i32>() as libc::socklen_t,
            );
        }
        tune_accepted_socket(fd.as_raw_fd());
        let rc = match addr {
            SocketAddr::V4(v4) => {
                let sa = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                // SAFETY: sa matches AF_INET.
                unsafe {
                    libc::bind(
                        fd.as_raw_fd(),
                        (&raw const sa).cast::<libc::sockaddr>(),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            }
            SocketAddr::V6(v6) => {
                let sa = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: v6.scope_id(),
                };
                // SAFETY: sa matches AF_INET6.
                unsafe {
                    libc::bind(
                        fd.as_raw_fd(),
                        (&raw const sa).cast::<libc::sockaddr>(),
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
        };
        if rc != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: bound valid socket fd.
        if unsafe { libc::listen(fd.as_raw_fd(), backlog.max(128)) } != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        let bound = match addr {
            SocketAddr::V4(_) => {
                let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
                // SAFETY: writable sockaddr_in storage.
                if unsafe {
                    libc::getsockname(
                        fd.as_raw_fd(),
                        (&raw mut sa).cast::<libc::sockaddr>(),
                        &mut len,
                    )
                } != 0
                {
                    return Err(ZenonError::Io(std::io::Error::last_os_error()));
                }
                SocketAddr::V4(std::net::SocketAddrV4::new(
                    std::net::Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes()),
                    u16::from_be(sa.sin_port),
                ))
            }
            SocketAddr::V6(_) => addr,
        };
        Ok(Self { fd, addr: bound })
    }

    #[inline(always)]
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    #[inline(always)]
    fn local_addr(&self) -> SocketAddr {
        self.addr
    }
}

fn tune_accepted_socket(fd: RawFd) {
    let one: i32 = 1;
    // SAFETY: one is a valid i32 pointer with size_of::<i32>().
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&raw const one).cast::<libc::c_void>(),
            std::mem::size_of::<i32>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_QUICKACK,
            (&raw const one).cast::<libc::c_void>(),
            std::mem::size_of::<i32>() as libc::socklen_t,
        );
    }
}

pub struct LinuxPeerMesh<A: PeerAuthenticator> {
    local_node: NodeId,
    listener: PeerListener,
    auth: A,
    peer_tls: Option<Arc<TlsEngine>>,
    tls_limiter: TlsHandshakeLimiter,
    ring: PeerIoRing,
    peer_addrs: HashMap<NodeId, SocketAddr>,
    outbound: HashMap<NodeId, OutboundTransport>,
    inbound: Vec<InboundConn>,
    scratch_frame: Vec<u8>,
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
        let ring = PeerIoRing::new();
        Ok(Self {
            local_node,
            listener,
            auth,
            peer_tls,
            tls_limiter: TlsHandshakeLimiter::new(),
            ring,
            peer_addrs: HashMap::new(),
            outbound: HashMap::new(),
            inbound: Vec::new(),
            scratch_frame: Vec::with_capacity(256),
            recv_chunk: vec![0u8; 64 * 1024],
        })
    }

    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.listener.local_addr()
    }

    #[inline]
    pub fn register_peer(&mut self, node_id: NodeId, addr: SocketAddr) {
        self.peer_addrs.insert(node_id, addr);
        self.outbound.remove(&node_id);
    }

    fn ensure_outbound_plain(&mut self, to: NodeId) -> Result<RawFd> {
        if let Some(OutboundTransport::Plain(fd)) = self.outbound.get(&to) {
            return Ok(fd.as_raw_fd());
        }
        let &addr = self
            .peer_addrs
            .get(&to)
            .ok_or_else(|| ZenonError::NotFound(format!("unknown peer {:?}", to)))?;
        let fd = connect_nonblocking(addr)?;
        let raw_fd = fd.as_raw_fd();
        encode_peer_frame(
            PeerMsgType::AuthHello,
            self.local_node,
            self.auth.local_token(),
            &mut self.scratch_frame,
        )?;
        let hello = std::mem::take(&mut self.scratch_frame);
        let send_res = self.write_all_fd(raw_fd, &hello);
        self.scratch_frame = hello;
        send_res?;
        self.outbound.insert(to, OutboundTransport::Plain(fd));
        Ok(raw_fd)
    }

    fn drive_outbound_tls(&mut self, engine: &TlsEngine, to: NodeId) -> Result<()> {
        let Some(entry) = self.outbound.get_mut(&to) else {
            return Ok(());
        };
        let mut completed_handshake = false;
        match entry {
            OutboundTransport::Plain(_) => return Ok(()),
            OutboundTransport::TlsHandshaking { sock, conn, .. } => loop {
                while conn.wants_write() {
                    match conn.write_tls(sock) {
                        Ok(0) => {
                            return Err(ZenonError::Io(std::io::Error::new(
                                ErrorKind::WriteZero,
                                "peer socket closed during TLS handshake write",
                            )));
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(ZenonError::Io(e)),
                    }
                }
                if !conn.is_handshaking() && !conn.wants_write() {
                    completed_handshake = true;
                    break;
                }
                if !conn.wants_read() {
                    break;
                }
                match conn.read_tls(sock) {
                    Ok(0) => {
                        return Err(ZenonError::AuthFailed(
                            "peer closed connection during TLS handshake".into(),
                        ));
                    }
                    Ok(_) => {
                        if let Err(e) = conn.process_new_packets() {
                            let _ = conn.write_tls(sock);
                            return Err(ZenonError::AuthFailed(format!(
                                "peer TLS client handshake failed: {e}"
                            )));
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(ZenonError::Io(e)),
                }
            },
            OutboundTransport::TlsActive {
                stream,
                meta,
                pending_write,
                write_pos,
            } => {
                engine.check_tls_session(meta)?;
                flush_tls_outbound(stream, pending_write, write_pos)?;
                check_tls_outbound_alert(stream)?;
                return Ok(());
            }
        }

        if !completed_handshake {
            return Ok(());
        }

        let Some(OutboundTransport::TlsHandshaking {
            sock,
            conn,
            epoch,
            mut pending_write,
            mut write_pos,
        }) = self.outbound.remove(&to)
        else {
            return Ok(());
        };

        let Some(leaf) = conn.peer_certificates().and_then(|c| c.first()) else {
            return Err(ZenonError::AuthFailed(
                "peer presented no certificate".into(),
            ));
        };
        let parsed = parse_peer_cert_der(leaf.as_ref())?;
        if parsed.extract_node_id() != Some(to.0) {
            return Err(ZenonError::AuthFailed(format!(
                "peer cert NodeId mismatch for {:?}",
                to
            )));
        }
        if engine.is_serial_revoked(&parsed.serial) {
            return Err(ZenonError::AuthFailed("peer certificate revoked".into()));
        }

        let meta = TlsSessionMeta::new(epoch, Some(&parsed));
        let mut stream = if engine.ktls_enabled() {
            match try_upgrade_client_to_ktls(sock, *conn)? {
                KtlsUpgrade::Offloaded(tcp) => TlsStream::Ktls(tcp),
                KtlsUpgrade::Fallback(tcp, c) => {
                    TlsStream::UserspaceClient(Box::new(StreamOwned::new(c, tcp)))
                }
            }
        } else {
            TlsStream::UserspaceClient(Box::new(StreamOwned::new(*conn, sock)))
        };

        flush_tls_outbound(&mut stream, &mut pending_write, &mut write_pos)?;
        self.outbound.insert(
            to,
            OutboundTransport::TlsActive {
                stream,
                meta,
                pending_write,
                write_pos,
            },
        );
        Ok(())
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
            if self.drive_outbound_tls(&engine, to).is_err() {
                self.outbound.remove(&to);
            }
        }
    }

    fn write_all_fd(&mut self, fd: RawFd, data: &[u8]) -> Result<()> {
        let mut sent = 0usize;
        while sent < data.len() {
            let chunk = &data[sent..];
            if chunk.len() >= SEND_ZC_THRESHOLD {
                match self.ring.send_zc(fd, chunk) {
                    Ok(0) => {
                        return Err(ZenonError::Io(std::io::Error::new(
                            ErrorKind::WriteZero,
                            "peer socket closed during send_zc",
                        )));
                    }
                    Ok(n) => {
                        sent += n;
                        continue;
                    }
                    Err(ZenonError::Io(e))
                        if e.kind() == ErrorKind::WouldBlock
                            || e.kind() == ErrorKind::Interrupted =>
                    {
                        poll_writable(fd, WRITE_POLL_TIMEOUT_MS)?;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            // SAFETY: chunk points to valid initialized bytes and fd is an open TCP socket.
            let rc = unsafe {
                libc::send(
                    fd,
                    chunk.as_ptr().cast::<libc::c_void>(),
                    chunk.len(),
                    libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                )
            };
            if rc > 0 {
                sent += rc as usize;
                continue;
            }
            if rc == 0 {
                return Err(ZenonError::Io(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "peer socket closed during send",
                )));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::WouldBlock || err.kind() == ErrorKind::Interrupted {
                poll_writable(fd, WRITE_POLL_TIMEOUT_MS)?;
                continue;
            }
            return Err(ZenonError::Io(err));
        }
        Ok(())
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
                let peer_ip = peer_ip_from_sockaddr(&storage);
                if self
                    .tls_limiter
                    .check_and_record_attempt(peer_ip, wall_clock_ms())
                    .is_err()
                {
                    // SAFETY: raw is uniquely owned here and rejected before wrapping.
                    unsafe { libc::close(raw) };
                    continue;
                }
                let Ok((conn, epoch)) = engine.new_nonblocking_server_conn() else {
                    // SAFETY: raw is uniquely owned here and rejected on setup failure.
                    unsafe { libc::close(raw) };
                    continue;
                };
                // SAFETY: raw is a newly accepted valid non-blocking TCP socket descriptor.
                let sock = unsafe { TcpStream::from_raw_fd(raw) };
                self.inbound.push(InboundConn {
                    transport: InboundTransport::TlsHandshaking {
                        sock,
                        conn: Box::new(conn),
                        epoch,
                        peer_ip,
                    },
                    authenticated_node: None,
                    read_buf: Vec::with_capacity(4096),
                });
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
}

impl<A: PeerAuthenticator> TopologyNet for LinuxPeerMesh<A> {
    fn send_to(&mut self, to: NodeId, frame: &[u8]) -> Result<()> {
        let Some(engine) = self.peer_tls.clone() else {
            let fd = self.ensure_outbound_plain(to)?;
            if let Err(e) = self.write_all_fd(fd, frame) {
                self.outbound.remove(&to);
                return Err(e);
            }
            return Ok(());
        };

        if !self.outbound.contains_key(&to) {
            let &addr = self
                .peer_addrs
                .get(&to)
                .ok_or_else(|| ZenonError::NotFound(format!("unknown peer {:?}", to)))?;
            let fd = connect_nonblocking(addr)?;
            // SAFETY: fd is a valid non-blocking connected TCP socket exclusively owned here.
            let sock = unsafe { TcpStream::from_raw_fd(fd.into_raw_fd()) };
            let bundle = engine.bundle();
            let client_cfg = bundle.client_config.as_ref().ok_or_else(|| {
                ZenonError::InvalidArg("peer TLS engine missing client_config".into())
            })?;
            let sni = ServerName::try_from(format!("node-{}.zenon.internal", to.0))
                .map_err(|e| ZenonError::InvalidArg(format!("invalid peer SNI: {e}")))?;
            let conn = ClientConnection::new(Arc::clone(client_cfg), sni).map_err(|e| {
                ZenonError::AuthFailed(format!("failed to create peer TLS client conn: {e}"))
            })?;
            let mut pending_write = Vec::with_capacity(256 + frame.len());
            encode_peer_frame(
                PeerMsgType::AuthHello,
                self.local_node,
                self.auth.local_token(),
                &mut pending_write,
            )?;
            self.outbound.insert(
                to,
                OutboundTransport::TlsHandshaking {
                    sock,
                    conn: Box::new(conn),
                    epoch: bundle.epoch,
                    pending_write,
                    write_pos: 0,
                },
            );
        }

        if let Some(entry) = self.outbound.get_mut(&to) {
            match entry {
                OutboundTransport::Plain(_) => {}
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

        if let Err(e) = self.drive_outbound_tls(&engine, to) {
            self.outbound.remove(&to);
            return Err(e);
        }
        Ok(())
    }

    fn poll_incoming(&mut self, out: &mut Vec<(NodeId, Vec<u8>)>) -> Result<usize> {
        self.accept_pending()?;
        self.drive_all_outbound_tls();
        let peer_tls = self.peer_tls.clone();
        let mut delivered = 0usize;
        let mut idx = 0usize;
        while idx < self.inbound.len() {
            let mut drop_conn = false;
            let mut still_handshaking = false;

            if matches!(
                self.inbound[idx].transport,
                InboundTransport::TlsHandshaking { .. }
            ) {
                let mut hs_done = false;
                if let InboundTransport::TlsHandshaking {
                    sock,
                    conn,
                    peer_ip,
                    ..
                } = &mut self.inbound[idx].transport
                {
                    let ip = *peer_ip;
                    loop {
                        while conn.wants_write() {
                            match conn.write_tls(sock) {
                                Ok(0) => {
                                    drop_conn = true;
                                    break;
                                }
                                Ok(_) => {}
                                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                                Err(_) => {
                                    drop_conn = true;
                                    break;
                                }
                            }
                        }
                        if drop_conn {
                            break;
                        }
                        if !conn.is_handshaking() && !conn.wants_write() {
                            hs_done = true;
                            break;
                        }
                        if !conn.wants_read() {
                            break;
                        }
                        match conn.read_tls(sock) {
                            Ok(0) => {
                                drop_conn = true;
                                break;
                            }
                            Ok(_) => {
                                if conn.process_new_packets().is_err() {
                                    let _ = conn.write_tls(sock);
                                    drop_conn = true;
                                    break;
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => {
                                drop_conn = true;
                                break;
                            }
                        }
                    }
                    if drop_conn {
                        self.tls_limiter.record_failure(ip, wall_clock_ms());
                    }
                }

                if drop_conn {
                    self.inbound.swap_remove(idx);
                    continue;
                }
                if !hs_done {
                    still_handshaking = true;
                } else {
                    let Some(engine) = peer_tls.as_ref() else {
                        self.inbound.swap_remove(idx);
                        continue;
                    };
                    let conn_owned = self.inbound.swap_remove(idx);
                    let InboundTransport::TlsHandshaking {
                        sock,
                        conn,
                        epoch,
                        peer_ip,
                    } = conn_owned.transport
                    else {
                        continue;
                    };
                    let parsed = conn
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .and_then(|leaf| parse_peer_cert_der(leaf.as_ref()).ok());
                    let peer_node = parsed
                        .as_ref()
                        .and_then(|c| c.extract_node_id())
                        .map(NodeId);
                    let valid = match (parsed.as_ref(), peer_node) {
                        (Some(cert), Some(pid))
                            if pid != self.local_node
                                && self.peer_addrs.contains_key(&pid)
                                && !engine.is_serial_revoked(&cert.serial) =>
                        {
                            Some((cert, pid))
                        }
                        _ => None,
                    };
                    let Some((cert, peer_node)) = valid else {
                        self.tls_limiter.record_failure(peer_ip, wall_clock_ms());
                        continue;
                    };
                    let meta = TlsSessionMeta::new(epoch, Some(cert));
                    let upgraded = if engine.ktls_enabled() {
                        match try_upgrade_server_to_ktls(sock, *conn) {
                            Ok(KtlsUpgrade::Offloaded(tcp)) => Ok(TlsStream::Ktls(tcp)),
                            Ok(KtlsUpgrade::Fallback(tcp, c)) => Ok(TlsStream::UserspaceServer(
                                Box::new(StreamOwned::new(c, tcp)),
                            )),
                            Err(e) => Err(e),
                        }
                    } else {
                        Ok(TlsStream::UserspaceServer(Box::new(StreamOwned::new(
                            *conn, sock,
                        ))))
                    };
                    let Ok(stream) = upgraded else {
                        self.tls_limiter.record_failure(peer_ip, wall_clock_ms());
                        continue;
                    };
                    self.tls_limiter.record_success(peer_ip);
                    self.inbound.push(InboundConn {
                        transport: InboundTransport::TlsActive { stream, meta },
                        authenticated_node: Some(peer_node),
                        read_buf: conn_owned.read_buf,
                    });
                    if idx < self.inbound.len() {
                        let last = self.inbound.len() - 1;
                        self.inbound.swap(idx, last);
                    }
                }
            }

            if still_handshaking {
                idx += 1;
                continue;
            }

            let inbound_conn = &mut self.inbound[idx];
            match &mut inbound_conn.transport {
                InboundTransport::Plain(fd) => {
                    let raw_fd = fd.as_raw_fd();
                    loop {
                        // SAFETY: recv_chunk is a valid writable buffer and raw_fd is a valid non-blocking socket.
                        let rc = unsafe {
                            libc::recv(
                                raw_fd,
                                self.recv_chunk.as_mut_ptr().cast::<libc::c_void>(),
                                self.recv_chunk.len(),
                                libc::MSG_DONTWAIT,
                            )
                        };
                        if rc > 0 {
                            let n = rc as usize;
                            inbound_conn
                                .read_buf
                                .extend_from_slice(&self.recv_chunk[..n]);
                            if n < self.recv_chunk.len() {
                                break;
                            }
                        } else if rc == 0 {
                            drop_conn = true;
                            break;
                        } else {
                            let err = std::io::Error::last_os_error();
                            if err.kind() == ErrorKind::WouldBlock {
                                break;
                            }
                            if err.kind() == ErrorKind::Interrupted {
                                continue;
                            }
                            drop_conn = true;
                            break;
                        }
                    }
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
        Ok(delivered)
    }
}

fn read_tls_stream_nonblocking(
    stream: &mut TlsStream,
    scratch: &mut [u8],
    out: &mut Vec<u8>,
) -> bool {
    match stream {
        TlsStream::Ktls(tcp) => {
            let fd = tcp.as_raw_fd();
            loop {
                // SAFETY: scratch is a valid writable buffer and fd is a valid non-blocking kTLS socket.
                let rc = unsafe {
                    libc::recv(
                        fd,
                        scratch.as_mut_ptr().cast::<libc::c_void>(),
                        scratch.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if rc > 0 {
                    let n = rc as usize;
                    out.extend_from_slice(&scratch[..n]);
                    if n < scratch.len() {
                        return false;
                    }
                } else if rc == 0 {
                    return true;
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == ErrorKind::WouldBlock {
                        return false;
                    }
                    if err.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    return true;
                }
            }
        }
        TlsStream::UserspaceServer(s) => {
            let mut drain_plain = |conn: &mut ServerConnection, dst: &mut Vec<u8>| -> bool {
                loop {
                    match conn.reader().read(scratch) {
                        Ok(0) => return true,
                        Ok(m) => dst.extend_from_slice(&scratch[..m]),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => return false,
                        Err(_) => return true,
                    }
                }
            };
            if drain_plain(&mut s.conn, out) {
                return true;
            }
            loop {
                match s.conn.read_tls(&mut s.sock) {
                    Ok(0) => return true,
                    Ok(_) => {
                        if s.conn.process_new_packets().is_err() {
                            return true;
                        }
                        if drain_plain(&mut s.conn, out) {
                            return true;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return true,
                }
            }
            while s.conn.wants_write() {
                match s.conn.write_tls(&mut s.sock) {
                    Ok(0) => return true,
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return true,
                }
            }
            false
        }
        TlsStream::UserspaceClient(s) => {
            let mut drain_plain = |conn: &mut ClientConnection, dst: &mut Vec<u8>| -> bool {
                loop {
                    match conn.reader().read(scratch) {
                        Ok(0) => return true,
                        Ok(m) => dst.extend_from_slice(&scratch[..m]),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => return false,
                        Err(_) => return true,
                    }
                }
            };
            if drain_plain(&mut s.conn, out) {
                return true;
            }
            loop {
                match s.conn.read_tls(&mut s.sock) {
                    Ok(0) => return true,
                    Ok(_) => {
                        if s.conn.process_new_packets().is_err() {
                            return true;
                        }
                        if drain_plain(&mut s.conn, out) {
                            return true;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return true,
                }
            }
            while s.conn.wants_write() {
                match s.conn.write_tls(&mut s.sock) {
                    Ok(0) => return true,
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return true,
                }
            }
            false
        }
    }
}

fn flush_tls_outbound(
    stream: &mut TlsStream,
    pending: &mut Vec<u8>,
    write_pos: &mut usize,
) -> Result<()> {
    match stream {
        TlsStream::Ktls(tcp) => {
            let fd = tcp.as_raw_fd();
            while *write_pos < pending.len() {
                let chunk = &pending[*write_pos..];
                // SAFETY: chunk points to valid bytes and fd is an open non-blocking kTLS socket.
                let rc = unsafe {
                    libc::send(
                        fd,
                        chunk.as_ptr().cast::<libc::c_void>(),
                        chunk.len(),
                        libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                    )
                };
                if rc > 0 {
                    *write_pos += rc as usize;
                    continue;
                }
                if rc == 0 {
                    return Err(ZenonError::Io(std::io::Error::new(
                        ErrorKind::WriteZero,
                        "peer kTLS socket closed during send",
                    )));
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::WouldBlock {
                    break;
                }
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(ZenonError::Io(err));
            }
        }
        TlsStream::UserspaceClient(s) => loop {
            while s.conn.wants_write() {
                match s.conn.write_tls(&mut s.sock) {
                    Ok(0) => {
                        return Err(ZenonError::Io(std::io::Error::new(
                            ErrorKind::WriteZero,
                            "peer TLS socket closed during write",
                        )));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(ZenonError::Io(e)),
                }
            }
            if s.conn.wants_write() || *write_pos >= pending.len() {
                break;
            }
            let n = s.conn.writer().write(&pending[*write_pos..])?;
            if n == 0 {
                break;
            }
            *write_pos += n;
        },
        TlsStream::UserspaceServer(s) => loop {
            while s.conn.wants_write() {
                match s.conn.write_tls(&mut s.sock) {
                    Ok(0) => {
                        return Err(ZenonError::Io(std::io::Error::new(
                            ErrorKind::WriteZero,
                            "peer TLS socket closed during write",
                        )));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(ZenonError::Io(e)),
                }
            }
            if s.conn.wants_write() || *write_pos >= pending.len() {
                break;
            }
            let n = s.conn.writer().write(&pending[*write_pos..])?;
            if n == 0 {
                break;
            }
            *write_pos += n;
        },
    }

    if *write_pos >= pending.len() {
        pending.clear();
        *write_pos = 0;
    } else if *write_pos >= 65_536 {
        pending.drain(..*write_pos);
        *write_pos = 0;
    }
    Ok(())
}

fn check_tls_outbound_alert(stream: &mut TlsStream) -> Result<()> {
    if let TlsStream::UserspaceClient(s) = stream {
        loop {
            match s.conn.read_tls(&mut s.sock) {
                Ok(0) => {
                    return Err(ZenonError::Io(std::io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "peer closed TLS outbound connection",
                    )));
                }
                Ok(_) => {
                    s.conn
                        .process_new_packets()
                        .map_err(|e| ZenonError::AuthFailed(format!("peer TLS alert: {e}")))?;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(ZenonError::Io(e)),
            }
        }
    }
    Ok(())
}

fn connect_nonblocking(addr: SocketAddr) -> Result<OwnedFd> {
    let domain = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    // SAFETY: standard non-blocking TCP socket creation.
    let raw = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: raw is a newly created valid file descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    tune_accepted_socket(fd.as_raw_fd());

    let rc = match addr {
        SocketAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: sa is a valid sockaddr_in matching AF_INET.
            unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&raw const sa).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sa = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: sa is a valid sockaddr_in6 matching AF_INET6.
            unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&raw const sa).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };

    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(ZenonError::Io(err));
        }
        poll_writable(fd.as_raw_fd(), CONNECT_TIMEOUT_MS)?;
        let mut so_err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: so_err points to writable c_int storage for getsockopt(SO_ERROR).
        let g = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut so_err).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if g != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        if so_err != 0 {
            return Err(ZenonError::Io(std::io::Error::from_raw_os_error(so_err)));
        }
    }
    Ok(fd)
}

fn poll_writable(fd: RawFd, timeout_ms: i32) -> Result<()> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: pfd is a valid pollfd entry with nfds = 1.
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    if rc == 0 {
        return Err(ZenonError::Timeout(
            "peer socket poll writable timeout".into(),
        ));
    }
    Ok(())
}
