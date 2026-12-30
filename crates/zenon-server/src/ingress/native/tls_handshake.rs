use std::io::ErrorKind;

use zenon_core::CoreClock;
use zenon_tls::{
    ClientAuthMode, KtlsUpgrade, TlsSessionMeta, TlsStream, parse_peer_cert_der,
    try_upgrade_server_to_ktls,
};

use crate::ingress::{ConnHandle, WorkerCtx};

use super::{NativeConnIo, NativeConnSlab};

pub(super) enum TlsHandshakeStep {
    Pending,
    Ready,
    Close,
}

#[cold]
#[inline(never)]
pub(super) fn advance_tls_handshake(
    handle: ConnHandle,
    native_slab: &mut NativeConnSlab,
    ctx: &mut WorkerCtx<'_>,
) -> TlsHandshakeStep {
    let mut hs_done = false;
    let mut hs_failed = false;
    let peer_ip;
    {
        let Some(conn) = native_slab.get_mut(handle) else {
            return TlsHandshakeStep::Close;
        };
        peer_ip = conn.cold.peer_ip;
        if let NativeConnIo::TlsHandshaking {
            sock,
            conn: tls_conn,
            ..
        } = &mut conn.io
        {
            loop {
                while tls_conn.wants_write() {
                    match tls_conn.write_tls(sock) {
                        Ok(0) => {
                            hs_failed = true;
                            break;
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => {
                            hs_failed = true;
                            break;
                        }
                    }
                }
                if hs_failed {
                    break;
                }
                if !tls_conn.is_handshaking() && !tls_conn.wants_write() {
                    hs_done = true;
                    break;
                }
                if !tls_conn.wants_read() {
                    break;
                }
                match tls_conn.read_tls(sock) {
                    Ok(0) => {
                        hs_failed = true;
                        break;
                    }
                    Ok(_) => {
                        if tls_conn.process_new_packets().is_err() {
                            let _ = tls_conn.write_tls(sock);
                            hs_failed = true;
                            break;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        hs_failed = true;
                        break;
                    }
                }
            }
        }
    }
    if hs_failed {
        ctx.tls_limiter.record_failure(peer_ip, CoreClock::wall_ms());
        return TlsHandshakeStep::Close;
    }
    if !hs_done {
        return TlsHandshakeStep::Pending;
    }
    let Some(client_tls) = &ctx.cfg.client_tls else {
        return TlsHandshakeStep::Close;
    };
    let Some((mut owned, prev_epoll_events)) = native_slab.take_for_upgrade(handle) else {
        return TlsHandshakeStep::Close;
    };
    let NativeConnIo::TlsHandshaking {
        sock,
        conn: tls_conn,
        epoch,
    } = owned.io
    else {
        native_slab.restore_taken(handle, owned, prev_epoll_events);
        return TlsHandshakeStep::Close;
    };

    let peer_cert = match tls_conn.peer_certificates().and_then(|c| c.first()) {
        Some(leaf) => match parse_peer_cert_der(leaf.as_ref()) {
            Ok(parsed) => Some(parsed),
            Err(_) => {
                ctx.tls_limiter.record_failure(peer_ip, CoreClock::wall_ms());
                native_slab.finish_release_taken(handle);
                return TlsHandshakeStep::Close;
            }
        },
        None => None,
    };
    if let Some(ref pc) = peer_cert
        && client_tls.is_serial_revoked(&pc.serial)
    {
        ctx.tls_limiter.record_failure(peer_ip, CoreClock::wall_ms());
        native_slab.finish_release_taken(handle);
        return TlsHandshakeStep::Close;
    }

    match client_tls.client_auth_mode() {
        ClientAuthMode::MtlsCertIdentity | ClientAuthMode::MtlsWithScram => {
            if peer_cert.is_none() {
                ctx.tls_limiter.record_failure(peer_ip, CoreClock::wall_ms());
                native_slab.finish_release_taken(handle);
                return TlsHandshakeStep::Close;
            }
        }
        ClientAuthMode::None => {}
    }

    let upgraded = if client_tls.ktls_enabled() {
        match try_upgrade_server_to_ktls(sock, *tls_conn) {
            Ok(KtlsUpgrade::Offloaded(tcp)) => Ok(TlsStream::Ktls(tcp)),
            Ok(KtlsUpgrade::Fallback(tcp, c)) => Ok(TlsStream::UserspaceServer(Box::new(
                rustls::StreamOwned::new(c, tcp),
            ))),
            Err(e) => Err(e),
        }
    } else {
        Ok(TlsStream::UserspaceServer(Box::new(
            rustls::StreamOwned::new(*tls_conn, sock),
        )))
    };
    let Ok(tls_stream) = upgraded else {
        ctx.tls_limiter.record_failure(peer_ip, CoreClock::wall_ms());
        native_slab.finish_release_taken(handle);
        return TlsHandshakeStep::Close;
    };

    ctx.tls_limiter.record_success(peer_ip);
    owned.cold.tls_cert_user = peer_cert
        .as_ref()
        .and_then(|c| c.extract_identity_username())
        .map(str::to_owned);
    owned.cold.tls_meta = TlsSessionMeta::new(epoch, peer_cert.as_ref());
    owned.io = NativeConnIo::Tls(tls_stream);
    native_slab.restore_taken(handle, owned, prev_epoll_events);
    TlsHandshakeStep::Ready
}
