use std::net::{SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use zenon_core::{Result, ZenonError};
use zenon_pool::PoolableResource;
use zenon_worker::{
    CHUNK_HEADER_SIZE, CHUNK_MAGIC, CHUNK_MAX_PAYLOAD, CHUNK_SLOT_BYTES, ChunkHeader,
    decode_chunk_frame,
};

use crate::proto::{
    ChunkTransport, L4_REQ_HEADER_SIZE, L4_REQ_MAGIC, L4_REQ_MAX_PAYLOAD, L4ReqHeader,
    decode_l4_req,
};
use crate::sock::listener::tune_accepted_socket;
use crate::sock::zc::SockZcEngine;

#[derive(Debug)]
pub struct SockChunkLink {
    fd: Option<OwnedFd>,
    peer_addr: SocketAddr,
    healthy: bool,
    tx_clean: bool,
    created_ms: u64,
    last_used_ms: u64,
}

impl SockChunkLink {
    pub fn connect(addr: SocketAddr, now_ms: u64) -> Result<Self> {
        let stream = TcpStream::connect(addr)?;
        Self::from_stream(stream, now_ms)
    }

    pub fn from_stream(stream: TcpStream, now_ms: u64) -> Result<Self> {
        let peer_addr = stream.peer_addr()?;
        let fd = OwnedFd::from(stream);
        tune_accepted_socket(fd.as_raw_fd());
        Ok(Self {
            fd: Some(fd),
            peer_addr,
            healthy: true,
            tx_clean: true,
            created_ms: now_ms,
            last_used_ms: now_ms,
        })
    }

    pub fn from_accepted(fd: OwnedFd, peer_addr: SocketAddr, now_ms: u64) -> Self {
        tune_accepted_socket(fd.as_raw_fd());
        Self {
            fd: Some(fd),
            peer_addr,
            healthy: true,
            tx_clean: true,
            created_ms: now_ms,
            last_used_ms: now_ms,
        }
    }

    #[inline(always)]
    pub fn as_raw_fd(&self) -> Result<RawFd> {
        self.fd
            .as_ref()
            .map(AsRawFd::as_raw_fd)
            .ok_or_else(|| ZenonError::Io(std::io::Error::other("socket link closed")))
    }

    #[inline(always)]
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    #[inline(always)]
    pub fn set_tx_clean(&mut self, clean: bool) {
        self.tx_clean = clean;
    }

    pub fn send_l4_req(&mut self, frame: &[u8]) -> Result<()> {
        if frame.len() < L4_REQ_HEADER_SIZE || frame.len() > CHUNK_SLOT_BYTES {
            return Err(ZenonError::InvalidArg(format!(
                "invalid l4 req frame length {}",
                frame.len()
            )));
        }
        let fd = self.as_raw_fd()?;
        if let Err(err) = write_all_fd(fd, frame) {
            self.healthy = false;
            return Err(err);
        }
        Ok(())
    }

    pub fn recv_l4_req(&mut self, slot: &mut [u8]) -> Result<(L4ReqHeader, usize)> {
        if slot.len() < L4_REQ_HEADER_SIZE {
            return Err(ZenonError::InvalidArg(format!(
                "l4 req recv slot {} smaller than header {}",
                slot.len(),
                L4_REQ_HEADER_SIZE
            )));
        }
        let fd = self.as_raw_fd()?;
        if let Err(err) = read_exact_fd(fd, &mut slot[..L4_REQ_HEADER_SIZE]) {
            self.healthy = false;
            return Err(err);
        }
        let magic = u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]);
        if magic != L4_REQ_MAGIC {
            self.healthy = false;
            return Err(ZenonError::Corruption(format!(
                "invalid l4 req magic: 0x{magic:08X}"
            )));
        }
        let payload_len = u32::from_le_bytes([slot[16], slot[17], slot[18], slot[19]]) as usize;
        if payload_len > L4_REQ_MAX_PAYLOAD {
            self.healthy = false;
            return Err(ZenonError::Corruption(format!(
                "l4 req payload_len {payload_len} exceeds max {L4_REQ_MAX_PAYLOAD}"
            )));
        }
        let frame_len = L4_REQ_HEADER_SIZE + payload_len;
        if slot.len() < frame_len {
            return Err(ZenonError::InvalidArg(format!(
                "l4 req recv slot {} smaller than frame {frame_len}",
                slot.len()
            )));
        }
        if payload_len > 0
            && let Err(err) = read_exact_fd(fd, &mut slot[L4_REQ_HEADER_SIZE..frame_len])
        {
            self.healthy = false;
            return Err(err);
        }
        let (hdr, _) = decode_l4_req(&slot[..frame_len])?;
        Ok((hdr, frame_len))
    }

    pub fn send_chunk_zc(&mut self, engine: &mut SockZcEngine, frame: &[u8]) -> Result<()> {
        if frame.len() < CHUNK_HEADER_SIZE || frame.len() > CHUNK_SLOT_BYTES {
            return Err(ZenonError::InvalidArg(format!(
                "invalid chunk frame length {}",
                frame.len()
            )));
        }
        let fd = self.as_raw_fd()?;
        let mut offset = 0usize;
        while offset < frame.len() {
            match engine.send_zc(fd, &frame[offset..]) {
                Ok(0) => {
                    self.healthy = false;
                    return Err(ZenonError::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "send_zc wrote 0 bytes",
                    )));
                }
                Ok(n) => offset += n,
                Err(ZenonError::Io(ref e)) if e.kind() == std::io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(ZenonError::Io(ref e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if let Err(poll_err) = wait_fd(fd, libc::POLLOUT) {
                        self.healthy = false;
                        return Err(poll_err);
                    }
                }
                Err(err) => {
                    self.healthy = false;
                    return Err(err);
                }
            }
        }
        Ok(())
    }
}

impl ChunkTransport for SockChunkLink {
    fn send_chunk_frame(&mut self, frame: &[u8]) -> Result<()> {
        if frame.len() < CHUNK_HEADER_SIZE || frame.len() > CHUNK_SLOT_BYTES {
            return Err(ZenonError::InvalidArg(format!(
                "invalid chunk frame length {}",
                frame.len()
            )));
        }
        let fd = self.as_raw_fd()?;
        if let Err(err) = write_all_fd(fd, frame) {
            self.healthy = false;
            return Err(err);
        }
        Ok(())
    }

    fn recv_chunk_frame(&mut self, slot: &mut [u8]) -> Result<(ChunkHeader, usize)> {
        if slot.len() < CHUNK_HEADER_SIZE {
            return Err(ZenonError::InvalidArg(format!(
                "chunk recv slot {} smaller than header {}",
                slot.len(),
                CHUNK_HEADER_SIZE
            )));
        }
        let fd = self.as_raw_fd()?;
        if let Err(err) = read_exact_fd(fd, &mut slot[..CHUNK_HEADER_SIZE]) {
            self.healthy = false;
            return Err(err);
        }
        let magic = u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]);
        if magic != CHUNK_MAGIC {
            self.healthy = false;
            return Err(ZenonError::Corruption(format!(
                "invalid chunk magic: 0x{magic:08X}"
            )));
        }
        let payload_len = u16::from_le_bytes([slot[14], slot[15]]) as usize;
        if payload_len > CHUNK_MAX_PAYLOAD {
            self.healthy = false;
            return Err(ZenonError::Corruption(format!(
                "chunk payload_len {payload_len} exceeds max {CHUNK_MAX_PAYLOAD}"
            )));
        }
        let frame_len = CHUNK_HEADER_SIZE + payload_len;
        if slot.len() < frame_len {
            return Err(ZenonError::InvalidArg(format!(
                "chunk recv slot {} smaller than frame {frame_len}",
                slot.len()
            )));
        }
        if payload_len > 0
            && let Err(err) = read_exact_fd(fd, &mut slot[CHUNK_HEADER_SIZE..frame_len])
        {
            self.healthy = false;
            return Err(err);
        }
        let (hdr, _) = decode_chunk_frame(&slot[..frame_len])?;
        Ok((hdr, frame_len))
    }
}

impl PoolableResource for SockChunkLink {
    #[inline(always)]
    fn is_healthy(&self) -> bool {
        self.healthy && self.fd.is_some()
    }

    #[inline(always)]
    fn is_tx_clean(&self) -> bool {
        self.tx_clean
    }

    #[inline(always)]
    fn reset_session(&mut self) -> bool {
        if !self.is_healthy() {
            return false;
        }
        self.tx_clean = true;
        true
    }

    fn close(&mut self) {
        self.healthy = false;
        self.tx_clean = false;
        self.fd = None;
    }

    #[inline(always)]
    fn created_at_ms(&self) -> u64 {
        self.created_ms
    }

    #[inline(always)]
    fn last_used_at_ms(&self) -> u64 {
        self.last_used_ms
    }

    #[inline(always)]
    fn touch_at_ms(&mut self, now_ms: u64) {
        self.last_used_ms = now_ms;
    }
}

fn write_all_fd(fd: RawFd, mut buf: &[u8]) -> Result<()> {
    while !buf.is_empty() {
        // SAFETY: `fd` is a valid socket descriptor and `buf` points to readable memory of `buf.len()`.
        let n = unsafe {
            libc::send(
                fd,
                buf.as_ptr().cast::<libc::c_void>(),
                buf.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if n > 0 {
            buf = &buf[n as usize..];
            continue;
        }
        if n == 0 {
            return Err(ZenonError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "socket send returned 0",
            )));
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => wait_fd(fd, libc::POLLOUT)?,
            _ => return Err(ZenonError::Io(err)),
        }
    }
    Ok(())
}

fn read_exact_fd(fd: RawFd, mut buf: &mut [u8]) -> Result<()> {
    while !buf.is_empty() {
        // SAFETY: `fd` is a valid socket descriptor and `buf` points to writable memory of `buf.len()`.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len(), 0) };
        if n > 0 {
            buf = &mut buf[n as usize..];
            continue;
        }
        if n == 0 {
            return Err(ZenonError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "peer closed socket",
            )));
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => wait_fd(fd, libc::POLLIN)?,
            _ => return Err(ZenonError::Io(err)),
        }
    }
    Ok(())
}

fn wait_fd(fd: RawFd, events: libc::c_short) -> Result<()> {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    loop {
        // SAFETY: `pfd` is a valid single-element pollfd struct.
        let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
        if rc > 0 {
            if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                return Err(ZenonError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "socket poll error",
                )));
            }
            return Ok(());
        }
        if rc == 0 {
            continue;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(ZenonError::Io(err));
    }
}
