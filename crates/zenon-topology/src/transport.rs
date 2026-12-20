use std::io::ErrorKind;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use hashbrown::HashMap;
use zenon_core::{LinuxCoreRing, Result, ZenonError, crc32c, crc32c_append};

use crate::mode::NodeId;

pub const PEER_FRAME_MAGIC: u32 = 0x5A43_4C55;
pub const PEER_FRAME_VERSION: u8 = 1;
pub const PEER_FRAME_HEADER_SIZE: usize = 16;
pub const MAX_PEER_FRAME_PAYLOAD: usize = 64 * 1024 * 1024;
const SEND_ZC_THRESHOLD: usize = 4096;
const CONNECT_TIMEOUT_MS: i32 = 2000;
const WRITE_POLL_TIMEOUT_MS: i32 = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PeerMsgType {
    AuthHello = 1,
    RaftMsg = 2,
    ColdPaxSnapshot = 3,
    TopologyPush = 4,
}

impl PeerMsgType {
    #[inline]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::AuthHello),
            2 => Some(Self::RaftMsg),
            3 => Some(Self::ColdPaxSnapshot),
            4 => Some(Self::TopologyPush),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerFrameHeader {
    pub version: u8,
    pub msg_type: PeerMsgType,
    pub from_node: NodeId,
    pub payload_len: u32,
    pub crc32c: u32,
}

pub fn encode_peer_frame(
    msg_type: PeerMsgType,
    from_node: NodeId,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if from_node.0 > u16::MAX as u32 {
        return Err(ZenonError::InvalidArg(
            "from_node exceeds u16 wire frame limit".into(),
        ));
    }
    if payload.len() > MAX_PEER_FRAME_PAYLOAD {
        return Err(ZenonError::InvalidArg(
            "peer frame payload exceeds limit".into(),
        ));
    }
    let mut hdr = [0u8; PEER_FRAME_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&PEER_FRAME_MAGIC.to_le_bytes());
    hdr[4] = PEER_FRAME_VERSION;
    hdr[5] = msg_type as u8;
    hdr[6..8].copy_from_slice(&(from_node.0 as u16).to_le_bytes());
    hdr[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let crc = crc32c_append(crc32c(&hdr[0..12]), payload);
    hdr[12..16].copy_from_slice(&crc.to_le_bytes());
    out.clear();
    out.reserve(PEER_FRAME_HEADER_SIZE + payload.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    Ok(())
}

pub fn decode_peer_frame(buf: &[u8]) -> Result<(PeerFrameHeader, &[u8], usize)> {
    match try_decode_peer_frame(buf)? {
        Some(decoded) => Ok(decoded),
        None => Err(ZenonError::WireProtocol("truncated peer frame".into())),
    }
}

#[inline]
pub fn try_decode_peer_frame(buf: &[u8]) -> Result<Option<(PeerFrameHeader, &[u8], usize)>> {
    if buf.len() < PEER_FRAME_HEADER_SIZE {
        return Ok(None);
    }
    let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if magic != PEER_FRAME_MAGIC {
        return Err(ZenonError::Corruption("invalid peer frame magic".into()));
    }
    let version = buf[4];
    if version != PEER_FRAME_VERSION {
        return Err(ZenonError::WireProtocol(
            "unsupported peer frame version".into(),
        ));
    }
    let Some(msg_type) = PeerMsgType::from_u8(buf[5]) else {
        return Err(ZenonError::WireProtocol(
            "unknown peer frame msg_type".into(),
        ));
    };
    let from_raw = u16::from_le_bytes([buf[6], buf[7]]);
    let payload_len = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
    if payload_len > MAX_PEER_FRAME_PAYLOAD {
        return Err(ZenonError::WireProtocol(
            "peer frame payload exceeds maximum".into(),
        ));
    }
    let stored_crc = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let total_len = PEER_FRAME_HEADER_SIZE + payload_len;
    if buf.len() < total_len {
        return Ok(None);
    }
    let payload = &buf[PEER_FRAME_HEADER_SIZE..total_len];
    let calc_crc = crc32c_append(crc32c(&buf[0..12]), payload);
    if calc_crc != stored_crc {
        return Err(ZenonError::Corruption("peer frame crc32c mismatch".into()));
    }
    let hdr = PeerFrameHeader {
        version,
        msg_type,
        from_node: NodeId(from_raw as u32),
        payload_len: payload_len as u32,
        crc32c: stored_crc,
    };
    Ok(Some((hdr, payload, total_len)))
}

pub trait PeerAuthenticator {
    fn authenticate_peer(&self, node_id: NodeId, token: &[u8]) -> Result<()>;
    fn local_token(&self) -> &[u8];
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAllAuth;

impl PeerAuthenticator for AllowAllAuth {
    #[inline]
    fn authenticate_peer(&self, _node_id: NodeId, _token: &[u8]) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn local_token(&self) -> &[u8] {
        &[]
    }
}

#[derive(Debug, Clone)]
pub struct PreSharedKeyAuth {
    secret: Vec<u8>,
}

impl PreSharedKeyAuth {
    pub fn new(secret: impl Into<Vec<u8>>) -> Result<Self> {
        let secret = secret.into();
        if secret.is_empty() {
            return Err(ZenonError::InvalidArg(
                "psk secret must not be empty".into(),
            ));
        }
        Ok(Self { secret })
    }
}

impl PeerAuthenticator for PreSharedKeyAuth {
    fn authenticate_peer(&self, node_id: NodeId, token: &[u8]) -> Result<()> {
        if token.len() != self.secret.len() {
            return Err(ZenonError::AuthFailed(format!(
                "peer {:?} authentication failed",
                node_id
            )));
        }
        let mut diff = 0u8;
        for (&a, &b) in token.iter().zip(self.secret.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(ZenonError::AuthFailed(format!(
                "peer {:?} authentication failed",
                node_id
            )));
        }
        Ok(())
    }

    #[inline]
    fn local_token(&self) -> &[u8] {
        &self.secret
    }
}

pub trait TopologyNet {
    fn send_to(&mut self, to: NodeId, frame: &[u8]) -> Result<()>;
    fn poll_incoming(&mut self, out: &mut Vec<(NodeId, Vec<u8>)>) -> Result<usize>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoopLocalNet;

impl TopologyNet for NoopLocalNet {
    #[inline]
    fn send_to(&mut self, _to: NodeId, _frame: &[u8]) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn poll_incoming(&mut self, _out: &mut Vec<(NodeId, Vec<u8>)>) -> Result<usize> {
        Ok(0)
    }
}

struct InboundConn {
    fd: OwnedFd,
    authenticated_node: Option<NodeId>,
    read_buf: Vec<u8>,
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
    ring: LinuxCoreRing,
    peer_addrs: HashMap<NodeId, SocketAddr>,
    outbound: HashMap<NodeId, OwnedFd>,
    inbound: Vec<InboundConn>,
    scratch_frame: Vec<u8>,
    recv_chunk: Vec<u8>,
}

impl<A: PeerAuthenticator> LinuxPeerMesh<A> {
    pub fn new(local_node: NodeId, listen_addr: SocketAddr, auth: A, seed: u64) -> Result<Self> {
        let listener = PeerListener::bind(listen_addr, 128)?;
        let ring = LinuxCoreRing::new(seed)?;
        Ok(Self {
            local_node,
            listener,
            auth,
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

    fn ensure_outbound(&mut self, to: NodeId) -> Result<RawFd> {
        if let Some(fd) = self.outbound.get(&to) {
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
        self.outbound.insert(to, fd);
        Ok(raw_fd)
    }

    fn write_all_fd(&mut self, fd: RawFd, data: &[u8]) -> Result<()> {
        let mut sent = 0usize;
        while sent < data.len() {
            let chunk = &data[sent..];
            if chunk.len() >= SEND_ZC_THRESHOLD {
                match self.ring.submit_send_zc(fd, chunk) {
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
            // SAFETY: null sockaddr/len pointers are valid for accept4 when peer addr is unused.
            let raw = unsafe {
                libc::accept4(
                    listen_fd,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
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
            // SAFETY: raw is a newly accepted valid file descriptor owned exclusively here.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            self.inbound.push(InboundConn {
                fd,
                authenticated_node: None,
                read_buf: Vec::with_capacity(4096),
            });
        }
        Ok(())
    }
}

impl<A: PeerAuthenticator> TopologyNet for LinuxPeerMesh<A> {
    fn send_to(&mut self, to: NodeId, frame: &[u8]) -> Result<()> {
        let fd = self.ensure_outbound(to)?;
        if let Err(e) = self.write_all_fd(fd, frame) {
            self.outbound.remove(&to);
            return Err(e);
        }
        Ok(())
    }

    fn poll_incoming(&mut self, out: &mut Vec<(NodeId, Vec<u8>)>) -> Result<usize> {
        self.accept_pending()?;
        let mut delivered = 0usize;
        let mut idx = 0usize;
        while idx < self.inbound.len() {
            let mut drop_conn = false;
            loop {
                let fd = self.inbound[idx].fd.as_raw_fd();
                // SAFETY: recv_chunk is a valid writable buffer and fd is a valid non-blocking socket.
                let rc = unsafe {
                    libc::recv(
                        fd,
                        self.recv_chunk.as_mut_ptr().cast::<libc::c_void>(),
                        self.recv_chunk.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if rc > 0 {
                    let n = rc as usize;
                    self.inbound[idx]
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

            let mut consumed_total = 0usize;
            loop {
                let slice = &self.inbound[idx].read_buf[consumed_total..];
                match try_decode_peer_frame(slice) {
                    Ok(None) => break,
                    Err(_) => {
                        drop_conn = true;
                        break;
                    }
                    Ok(Some((hdr, payload, frame_len))) => {
                        if let Some(auth_node) = self.inbound[idx].authenticated_node {
                            if hdr.from_node != auth_node {
                                drop_conn = true;
                                break;
                            }
                            if hdr.msg_type != PeerMsgType::AuthHello {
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
                            self.inbound[idx].authenticated_node = Some(hdr.from_node);
                        }
                        consumed_total += frame_len;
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
