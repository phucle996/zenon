pub(crate) mod ktls;

use std::io::{self, Read, Write};
use std::mem::size_of;
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::time::Duration;

use crate::cert::{CertSerial, ParsedPeerCert};
use crate::context::AlpnProtocol;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TlsSessionMeta {
    pub cached_tls_epoch: u64,
    pub peer_serial: CertSerial,
    pub has_peer_cert: bool,
    _pad: [u8; 2],
}

const _: () = assert!(size_of::<TlsSessionMeta>() == 32);

impl TlsSessionMeta {
    pub fn new(tls_epoch: u64, peer_cert: Option<&ParsedPeerCert>) -> Self {
        match peer_cert {
            Some(cert) => Self {
                cached_tls_epoch: tls_epoch,
                peer_serial: cert.serial,
                has_peer_cert: true,
                _pad: [0; 2],
            },
            None => Self {
                cached_tls_epoch: tls_epoch,
                peer_serial: CertSerial::default(),
                has_peer_cert: false,
                _pad: [0; 2],
            },
        }
    }
}

pub enum TlsStream {
    Ktls(TcpStream),
    UserspaceServer(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
    UserspaceClient(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl TlsStream {
    #[inline]
    pub fn is_ktls(&self) -> bool {
        matches!(self, Self::Ktls(_))
    }

    fn tcp_ref(&self) -> &TcpStream {
        match self {
            Self::Ktls(s) => s,
            Self::UserspaceServer(s) => s.get_ref(),
            Self::UserspaceClient(s) => s.get_ref(),
        }
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.tcp_ref().set_read_timeout(dur)
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.tcp_ref().set_write_timeout(dur)
    }

    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.tcp_ref().set_nodelay(nodelay)
    }

    #[inline]
    pub fn as_raw_fd(&self) -> RawFd {
        self.tcp_ref().as_raw_fd()
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.tcp_ref().set_nonblocking(nonblocking)
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.tcp_ref().peer_addr()
    }

    pub fn shutdown(&mut self, how: Shutdown) -> io::Result<()> {
        match self {
            Self::Ktls(s) => s.shutdown(how),
            Self::UserspaceServer(s) => {
                if !matches!(how, Shutdown::Read) {
                    s.conn.send_close_notify();
                    let _ = s.conn.write_tls(&mut s.sock);
                }
                s.sock.shutdown(how)
            }
            Self::UserspaceClient(s) => {
                if !matches!(how, Shutdown::Read) {
                    s.conn.send_close_notify();
                    let _ = s.conn.write_tls(&mut s.sock);
                }
                s.sock.shutdown(how)
            }
        }
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Ktls(s) => s.read(buf),
            Self::UserspaceServer(s) => s.read(buf),
            Self::UserspaceClient(s) => s.read(buf),
        }
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Ktls(s) => s.write(buf),
            Self::UserspaceServer(s) => s.write(buf),
            Self::UserspaceClient(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Ktls(s) => s.flush(),
            Self::UserspaceServer(s) => s.flush(),
            Self::UserspaceClient(s) => s.flush(),
        }
    }
}

pub struct AcceptedTlsStream {
    pub stream: TlsStream,
    pub peer_cert: Option<ParsedPeerCert>,
    pub tls_epoch: u64,
    pub alpn: Option<AlpnProtocol>,
    pub ktls_active: bool,
}

impl AcceptedTlsStream {
    pub fn session_meta(&self) -> TlsSessionMeta {
        TlsSessionMeta::new(self.tls_epoch, self.peer_cert.as_ref())
    }
}
