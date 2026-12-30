use std::io::{ErrorKind, Read as _, Write as _};
use std::os::fd::AsRawFd;

use zenon_core::{Result, ZenonError};
use zenon_tls::TlsStream;
use zenon_worker::CHUNK_SLOT_BYTES;

use crate::ingress::write_fd_nonblocking;

use super::{
    CONN_FLAG_URING_MODE, CONN_FLAG_URING_SEND, MAX_CONN_WRITE_BUF_BYTES, NativeConn, NativeConnIo,
};

pub(super) fn read_native_io(
    io: &mut NativeConnIo,
    recv_slot: &mut [u8],
    out: &mut Vec<u8>,
    max_buf_bytes: usize,
) -> std::result::Result<bool, ()> {
    match io {
        NativeConnIo::Plain(tcp) | NativeConnIo::Tls(TlsStream::Ktls(tcp)) => {
            let fd = tcp.as_raw_fd();
            loop {
                if out.len() >= max_buf_bytes {
                    return Err(());
                }
                let max_grow = max_buf_bytes - out.len();
                let want_spare = max_grow.min(CHUNK_SLOT_BYTES);
                if out.capacity() - out.len() < want_spare.min(4096) {
                    out.reserve(want_spare);
                }
                let old_len = out.len();
                let spare_len = (out.capacity() - old_len).min(max_grow);
                // SAFETY: fd is a valid non-blocking socket and spare capacity [old_len..old_len + spare_len] is writable.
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
        NativeConnIo::Tls(TlsStream::UserspaceServer(s)) => loop {
            loop {
                if out.len() >= max_buf_bytes {
                    return Err(());
                }
                let limit = (max_buf_bytes - out.len()).min(recv_slot.len());
                match s.conn.reader().read(&mut recv_slot[..limit]) {
                    Ok(0) => return Ok(true),
                    Ok(m) => out.extend_from_slice(&recv_slot[..m]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => return Err(()),
                }
            }
            match s.conn.read_tls(&mut s.sock) {
                Ok(0) => return Ok(true),
                Ok(_) => {
                    if s.conn.process_new_packets().is_err() {
                        return Err(());
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Err(()),
            }
        },
        NativeConnIo::Tls(TlsStream::UserspaceClient(_)) | NativeConnIo::TlsHandshaking { .. } => {
            Ok(false)
        }
    }
}

pub(super) fn write_native_frame(conn: &mut NativeConn, frame: &[u8]) -> bool {
    let pending_bytes = conn
        .write_buf
        .len()
        .saturating_sub(conn.write_pos as usize)
        .saturating_add(conn.cold.pending_write_tail.len());
    if pending_bytes.saturating_add(frame.len()) > MAX_CONN_WRITE_BUF_BYTES {
        return true;
    }
    match &conn.io {
        NativeConnIo::Plain(tcp) | NativeConnIo::Tls(TlsStream::Ktls(tcp)) => {
            if conn.has_flag(CONN_FLAG_URING_MODE) {
                if conn.has_flag(CONN_FLAG_URING_SEND) {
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

pub(super) fn flush_native_conn(conn: &mut NativeConn) -> Result<()> {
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
