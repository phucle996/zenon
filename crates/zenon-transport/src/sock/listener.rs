use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use zenon_core::{Result, ZenonError, bootstrap_probe};

const BBR_NAME: &[u8] = b"bbr";

pub struct SockListener {
    fd: OwnedFd,
    addr: SocketAddr,
}

impl SockListener {
    pub fn bind_reuseport(addr: SocketAddr, backlog: i32) -> Result<Self> {
        let bbr_available = bootstrap_probe()?.kernel.bbr_available;
        let domain = match addr {
            SocketAddr::V4(_) => libc::AF_INET,
            SocketAddr::V6(_) => libc::AF_INET6,
        };
        // SAFETY: valid address family and Linux socket flags.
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
        // SAFETY: `raw` is a newly created valid file descriptor owned exclusively here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        set_sockopt_i32(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        set_sockopt_i32(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
        set_sockopt_i32(fd.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)?;
        let _ = set_sockopt_i32(fd.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_QUICKACK, 1);
        let _ = set_sockopt_i32(fd.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_FASTOPEN, 256);
        if bbr_available {
            set_tcp_congestion_bbr(fd.as_raw_fd());
        }

        let bind_rc = match addr {
            SocketAddr::V4(v4) => {
                let sa = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                // SAFETY: `sa` is a valid AF_INET sockaddr_in matching its size.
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
                // SAFETY: `sa` is a valid AF_INET6 sockaddr_in6 matching its size.
                unsafe {
                    libc::bind(
                        fd.as_raw_fd(),
                        (&raw const sa).cast::<libc::sockaddr>(),
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
        };
        if bind_rc != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: `fd` is a valid bound stream socket.
        if unsafe { libc::listen(fd.as_raw_fd(), backlog.max(128)) } != 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }

        let bound_addr = getsockname(fd.as_raw_fd())?;
        Ok(Self {
            fd,
            addr: bound_addr,
        })
    }

    #[inline(always)]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    #[inline(always)]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn accept_nonblocking(&self) -> Result<Option<(OwnedFd, SocketAddr)>> {
        loop {
            // SAFETY: sockaddr_storage is a plain POD C struct zero-initialized before accept4.
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            // SAFETY: `self.fd` is a valid listening socket and `storage` is writable of `len` bytes.
            let raw = unsafe {
                libc::accept4(
                    self.fd.as_raw_fd(),
                    (&raw mut storage).cast::<libc::sockaddr>(),
                    &mut len,
                    libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                )
            };
            if raw < 0 {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EAGAIN) => return Ok(None),
                    Some(libc::EINTR) => continue,
                    _ => return Err(ZenonError::Io(err)),
                }
            }
            // SAFETY: `raw` is a valid newly accepted descriptor uniquely owned here.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            tune_accepted_socket(fd.as_raw_fd());
            let peer = sockaddr_storage_to_addr(&storage)?;
            return Ok(Some((fd, peer)));
        }
    }
}

pub fn tune_accepted_socket(fd: RawFd) {
    let _ = set_sockopt_i32(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1);
    let _ = set_sockopt_i32(fd, libc::IPPROTO_TCP, libc::TCP_QUICKACK, 1);
    if bootstrap_probe()
        .map(|p| p.kernel.bbr_available)
        .unwrap_or(false)
    {
        set_tcp_congestion_bbr(fd);
    }
}

fn set_sockopt_i32(fd: RawFd, level: i32, opt: i32, val: i32) -> Result<()> {
    // SAFETY: `val` is a valid stack i32 matching size_of::<i32>().
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (&raw const val).cast::<libc::c_void>(),
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

fn set_tcp_congestion_bbr(fd: RawFd) {
    // SAFETY: `BBR_NAME` points to static ASCII bytes with matching byte length.
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            BBR_NAME.as_ptr().cast::<libc::c_void>(),
            BBR_NAME.len() as libc::socklen_t,
        );
    }
}

fn getsockname(fd: RawFd) -> Result<SocketAddr> {
    // SAFETY: sockaddr_storage is a plain POD C struct zero-initialized before getsockname.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `storage` is writable of `len` bytes and `fd` is valid.
    if unsafe { libc::getsockname(fd, (&raw mut storage).cast::<libc::sockaddr>(), &mut len) } != 0
    {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    sockaddr_storage_to_addr(&storage)
}

fn sockaddr_storage_to_addr(storage: &libc::sockaddr_storage) -> Result<SocketAddr> {
    match storage.ss_family as i32 {
        libc::AF_INET => {
            // SAFETY: ss_family == AF_INET guarantees storage holds a valid sockaddr_in.
            let sa =
                unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
            let port = u16::from_be(sa.sin_port);
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            // SAFETY: ss_family == AF_INET6 guarantees storage holds a valid sockaddr_in6.
            let sa = unsafe {
                &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
            let port = u16::from_be(sa.sin6_port);
            Ok(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sa.sin6_flowinfo,
                sa.sin6_scope_id,
            )))
        }
        other => Err(ZenonError::InvalidArg(format!(
            "unsupported socket address family {other}"
        ))),
    }
}
