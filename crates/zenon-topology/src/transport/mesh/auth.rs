use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hashbrown::HashMap;
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use rustls_pki_types::ServerName;
use zenon_core::{Result, ZenonError};
use zenon_tls::{
    KtlsUpgrade, TlsEngine, TlsHandshakeLimiter, TlsSessionMeta, TlsStream, parse_peer_cert_der,
    try_upgrade_client_to_ktls, try_upgrade_server_to_ktls,
};

use crate::mode::NodeId;
use crate::transport::wire::{PeerMsgType, encode_peer_frame};

use super::InboundConn;
use super::io::{
    check_tls_outbound_alert, connect_nonblocking, flush_tls_outbound, peer_ip_from_sockaddr,
};

pub(super) enum InboundTransport {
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

pub(super) enum OutboundTransport {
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

pub(super) enum InboundTlsStep {
    Dropped,
    StillHandshaking,
    Ready,
}

#[inline]
fn wall_clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_millis() as u64)
}

pub(super) fn accept_inbound_tls(
    raw: RawFd,
    storage: &libc::sockaddr_storage,
    engine: &TlsEngine,
    tls_limiter: &mut TlsHandshakeLimiter,
) -> Option<InboundConn> {
    let peer_ip = peer_ip_from_sockaddr(storage);
    if tls_limiter
        .check_and_record_attempt(peer_ip, wall_clock_ms())
        .is_err()
    {
        // SAFETY: raw is uniquely owned here and rejected before wrapping.
        unsafe { libc::close(raw) };
        return None;
    }
    let Ok((conn, epoch)) = engine.new_nonblocking_server_conn() else {
        // SAFETY: raw is uniquely owned here and rejected on setup failure.
        unsafe { libc::close(raw) };
        return None;
    };
    // SAFETY: raw is a newly accepted valid non-blocking TCP socket descriptor.
    let sock = unsafe { TcpStream::from_raw_fd(raw) };
    Some(InboundConn {
        transport: InboundTransport::TlsHandshaking {
            sock,
            conn: Box::new(conn),
            epoch,
            peer_ip,
        },
        authenticated_node: None,
        read_buf: Vec::with_capacity(4096),
    })
}

pub(super) fn init_outbound_tls(
    engine: &TlsEngine,
    local_node: NodeId,
    local_token: &[u8],
    to: NodeId,
    addr: SocketAddr,
    frame_len: usize,
) -> Result<OutboundTransport> {
    let fd = connect_nonblocking(addr)?;
    // SAFETY: fd is a valid non-blocking connected TCP socket exclusively owned here.
    let sock = unsafe { TcpStream::from_raw_fd(fd.into_raw_fd()) };
    let bundle = engine.bundle();
    let client_cfg = bundle
        .client_config
        .as_ref()
        .ok_or_else(|| ZenonError::InvalidArg("peer TLS engine missing client_config".into()))?;
    let sni = ServerName::try_from(format!("node-{}.zenon.internal", to.0))
        .map_err(|e| ZenonError::InvalidArg(format!("invalid peer SNI: {e}")))?;
    let conn = ClientConnection::new(Arc::clone(client_cfg), sni).map_err(|e| {
        ZenonError::AuthFailed(format!("failed to create peer TLS client conn: {e}"))
    })?;
    let mut pending_write = Vec::with_capacity(256 + frame_len);
    encode_peer_frame(
        PeerMsgType::AuthHello,
        local_node,
        local_token,
        &mut pending_write,
    )?;
    Ok(OutboundTransport::TlsHandshaking {
        sock,
        conn: Box::new(conn),
        epoch: bundle.epoch,
        pending_write,
        write_pos: 0,
    })
}

pub(super) fn drive_outbound_tls(
    outbound: &mut HashMap<NodeId, OutboundTransport>,
    engine: &TlsEngine,
    to: NodeId,
) -> Result<()> {
    let Some(entry) = outbound.get_mut(&to) else {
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
    }) = outbound.remove(&to)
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
    outbound.insert(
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

pub(super) fn drive_inbound_tls(
    inbound: &mut Vec<InboundConn>,
    idx: usize,
    engine: Option<&TlsEngine>,
    local_node: NodeId,
    peer_addrs: &HashMap<NodeId, SocketAddr>,
    tls_limiter: &mut TlsHandshakeLimiter,
) -> InboundTlsStep {
    let mut drop_conn = false;
    let mut hs_done = false;
    if let InboundTransport::TlsHandshaking {
        sock,
        conn,
        peer_ip,
        ..
    } = &mut inbound[idx].transport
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
            tls_limiter.record_failure(ip, wall_clock_ms());
        }
    }

    if drop_conn {
        inbound.swap_remove(idx);
        return InboundTlsStep::Dropped;
    }
    if !hs_done {
        return InboundTlsStep::StillHandshaking;
    }

    let Some(engine) = engine else {
        inbound.swap_remove(idx);
        return InboundTlsStep::Dropped;
    };
    let conn_owned = inbound.swap_remove(idx);
    let InboundTransport::TlsHandshaking {
        sock,
        conn,
        epoch,
        peer_ip,
    } = conn_owned.transport
    else {
        return InboundTlsStep::Dropped;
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
            if pid != local_node
                && peer_addrs.contains_key(&pid)
                && !engine.is_serial_revoked(&cert.serial) =>
        {
            Some((cert, pid))
        }
        _ => None,
    };
    let Some((cert, peer_node)) = valid else {
        tls_limiter.record_failure(peer_ip, wall_clock_ms());
        return InboundTlsStep::Dropped;
    };
    let meta = TlsSessionMeta::new(epoch, Some(cert));
    let upgraded = if engine.ktls_enabled() {
        match try_upgrade_server_to_ktls(sock, *conn) {
            Ok(KtlsUpgrade::Offloaded(tcp)) => Ok(TlsStream::Ktls(tcp)),
            Ok(KtlsUpgrade::Fallback(tcp, c)) => Ok(TlsStream::UserspaceServer(Box::new(
                StreamOwned::new(c, tcp),
            ))),
            Err(e) => Err(e),
        }
    } else {
        Ok(TlsStream::UserspaceServer(Box::new(StreamOwned::new(
            *conn, sock,
        ))))
    };
    let Ok(stream) = upgraded else {
        tls_limiter.record_failure(peer_ip, wall_clock_ms());
        return InboundTlsStep::Dropped;
    };
    tls_limiter.record_success(peer_ip);
    inbound.push(InboundConn {
        transport: InboundTransport::TlsActive { stream, meta },
        authenticated_node: Some(peer_node),
        read_buf: conn_owned.read_buf,
    });
    if idx < inbound.len() {
        let last = inbound.len() - 1;
        inbound.swap(idx, last);
    }
    InboundTlsStep::Ready
}
