use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use io_uring::{IoUring, opcode, types};
use rustls::{ClientConnection, ServerConnection};
use zenon_core::{Result, SelectedSockIoPath, ZenonError, bootstrap_probe};
use zenon_tls::TlsStream;

const SEND_ZC_THRESHOLD: usize = 4096;
const PEER_RING_ENTRIES: u32 = 128;
const CONNECT_TIMEOUT_MS: i32 = 50;
const WRITE_POLL_TIMEOUT_MS: i32 = 2;
const PEER_TCP_USER_TIMEOUT_MS: u32 = 1500;

pub(super) struct PeerIoRing {
    ring: Option<IoUring>,
    send_fn: fn(&mut Self, RawFd, &[u8]) -> Result<usize>,
}

impl PeerIoRing {
    pub(super) fn new() -> Self {
        // Initialize lazily on the first send so `setup_single_issuer()` binds to the
        // writer thread driving `LinuxPeerMesh` rather than the thread calling `open()`.
        Self {
            ring: None,
            send_fn: Self::send_lazy_init,
        }
    }

    #[inline(always)]
    fn send_zc(&mut self, fd: RawFd, data: &[u8]) -> Result<usize> {
        (self.send_fn)(self, fd, data)
    }

    fn send_lazy_init(&mut self, fd: RawFd, data: &[u8]) -> Result<usize> {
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
            self.ring = Some(ring);
            self.send_fn = Self::send_io_uring_zc;
            return Self::send_io_uring_zc(self, fd, data);
        }
        self.send_fn = Self::send_posix;
        Self::send_posix(self, fd, data)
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
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOSYS | libc::EPERM | libc::EEXIST)
            ) {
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
                libc::ENOSYS | libc::EPERM | libc::EOPNOTSUPP | libc::EINVAL | libc::EEXIST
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

    pub(super) fn write_all_fd(&mut self, fd: RawFd, data: &[u8]) -> Result<()> {
        let mut sent = 0usize;
        while sent < data.len() {
            let chunk = &data[sent..];
            if chunk.len() >= SEND_ZC_THRESHOLD {
                match self.send_zc(fd, chunk) {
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
                        if sent == 0 {
                            return Err(ZenonError::Io(std::io::Error::from(
                                ErrorKind::WouldBlock,
                            )));
                        }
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
                if sent == 0 {
                    return Err(ZenonError::Io(std::io::Error::from(ErrorKind::WouldBlock)));
                }
                poll_writable(fd, WRITE_POLL_TIMEOUT_MS)?;
                continue;
            }
            return Err(ZenonError::Io(err));
        }
        Ok(())
    }
}

pub(super) struct PeerListener {
    fd: OwnedFd,
    addr: SocketAddr,
}

impl PeerListener {
    pub(super) fn bind(addr: SocketAddr, backlog: i32) -> Result<Self> {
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
                // SAFETY: sockaddr_in is a plain C struct safe to zero-initialize.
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
                SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes()),
                    u16::from_be(sa.sin_port),
                ))
            }
            SocketAddr::V6(_) => addr,
        };
        Ok(Self { fd, addr: bound })
    }

    #[inline(always)]
    pub(super) fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    #[inline(always)]
    pub(super) fn local_addr(&self) -> SocketAddr {
        self.addr
    }
}

pub(super) fn tune_accepted_socket(fd: RawFd) {
    let one: i32 = 1;
    let user_timeout_ms: u32 = PEER_TCP_USER_TIMEOUT_MS;
    // SAFETY: `one` and `user_timeout_ms` are valid pointers matching their option sizes.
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
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&raw const one).cast::<libc::c_void>(),
            std::mem::size_of::<i32>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            (&raw const user_timeout_ms).cast::<libc::c_void>(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        );
    }
}

pub(super) fn peer_ip_from_sockaddr(storage: &libc::sockaddr_storage) -> IpAddr {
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

pub(super) fn read_plain_nonblocking(fd: RawFd, scratch: &mut [u8], out: &mut Vec<u8>) -> bool {
    loop {
        // SAFETY: scratch is a valid writable buffer and fd is a valid non-blocking socket.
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

pub(super) fn read_tls_stream_nonblocking(
    stream: &mut TlsStream,
    scratch: &mut [u8],
    out: &mut Vec<u8>,
) -> bool {
    match stream {
        TlsStream::Ktls(tcp) => read_plain_nonblocking(tcp.as_raw_fd(), scratch, out),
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

pub(super) fn flush_tls_outbound(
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

pub(super) fn check_tls_outbound_alert(stream: &mut TlsStream) -> Result<()> {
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

pub(super) fn start_connect_nonblocking(addr: SocketAddr) -> Result<(OwnedFd, bool)> {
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

    if rc == 0 {
        return Ok((fd, true));
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EINPROGRESS) {
        return Ok((fd, false));
    }
    Err(ZenonError::Io(err))
}

pub(super) fn check_connect_ready(fd: RawFd) -> Option<Result<()>> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: pfd is a valid pollfd entry with nfds = 1 and non-blocking timeout = 0.
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    if rc < 0 {
        return Some(Err(ZenonError::Io(std::io::Error::last_os_error())));
    }
    if rc == 0 {
        return None;
    }
    Some(check_socket_error(fd))
}

pub(super) fn check_socket_error(fd: RawFd) -> Result<()> {
    let mut so_err: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: so_err points to writable c_int storage for getsockopt(SO_ERROR).
    let g = unsafe {
        libc::getsockopt(
            fd,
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
    Ok(())
}

pub(super) fn connect_nonblocking(addr: SocketAddr) -> Result<OwnedFd> {
    let (fd, connected) = start_connect_nonblocking(addr)?;
    if !connected {
        poll_writable(fd.as_raw_fd(), CONNECT_TIMEOUT_MS)?;
        check_socket_error(fd.as_raw_fd())?;
    }
    Ok(fd)
}

pub(super) fn poll_writable(fd: RawFd, timeout_ms: i32) -> Result<()> {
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
