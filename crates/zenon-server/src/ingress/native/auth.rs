use zenon_core::{CoreClock, NamespaceId, Result, ZenonError};
use zenon_identity::{
    SCRAM_MECHANISM, ScramCredentials, ScramServer, SessionIdentityCache, UserId,
    verify_password_direct,
};
use zenon_stream::ProducerId;
use zenon_tls::ClientAuthMode;
use zenon_transport::{
    AUTH_REQUIRED_CERT_IDENTITY, AUTH_REQUIRED_NONE, AUTH_REQUIRED_PASSWORD, AUTH_REQUIRED_SCRAM,
    HelloAck, HelloReq, NativeFlags, NativeFrameHeader, NativeOp, ZNW1_MAGIC,
    decode_l4_auth_payload,
};

use crate::config::AuthMode;
use crate::ingress::WorkerCtx;
use crate::runtime::server::DEFAULT_TENANT_ID;
use zenon_engine::ReadSnapshot;

use super::wire::{
    FrameBufs, WireHeader, send_error_resp, send_hello_ack, send_ok_ack, send_znw1_frame,
};
use super::{
    CONN_FLAG_AUTHENTICATED, CONN_FLAG_CLOSING, CONN_FLAG_HELLO_DONE, CONN_FLAG_USE_CRC,
    NativeConn, ZNW1_MAX_STREAMS, ZNW1_SERVER_VERSION,
};

#[inline]
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..max_len {
        let ab = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= ab ^ bb;
    }
    diff == 0
}

pub(super) fn handle_hello(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> bool {
    conn.set_flag(
        CONN_FLAG_USE_CRC,
        !(conn.io.is_tls() && (hdr.flags & NativeFlags::CRC32C) == 0),
    );
    let crc_flag = conn.crc_flag();
    let mut bufs = FrameBufs {
        frame_slot,
        payload_scratch,
    };
    let req_target = WireHeader {
        stream_id: hdr.stream_id,
        ns_id: hdr.ns_id,
        tx_id: 0,
        crc_flag,
    };
    let zero_target = WireHeader {
        ns_id: 0,
        ..req_target
    };
    if conn.has_flag(CONN_FLAG_HELLO_DONE) {
        conn.set_flag(CONN_FLAG_CLOSING, true);
        return send_error_resp(
            conn,
            req_target,
            *b"08P01",
            400,
            "Hello already completed on this connection",
            &mut bufs,
        );
    }
    let req = match HelloReq::decode(payload) {
        Ok(r) => r,
        Err(e) => {
            conn.set_flag(CONN_FLAG_CLOSING, true);
            return send_error_resp(conn, req_target, *b"08P01", 400, &e.to_string(), &mut bufs);
        }
    };

    conn.cold.hello_user = req.user;
    conn.cold.requested_ns = if req.ns_name.trim().is_empty() {
        None
    } else {
        Some(req.ns_name.trim().to_owned())
    };
    match ProducerId::new(req.producer_id.trim()) {
        Ok(pid) => conn.cold.producer_id = pid,
        Err(e) => {
            conn.set_flag(CONN_FLAG_CLOSING, true);
            return send_error_resp(
                conn,
                req_target,
                *b"08P01",
                400,
                &e.to_string(),
                &mut bufs,
            );
        }
    }

    let rsnap = ctx.snapshot();
    let topo_epoch = ctx.topology_watch.epoch().0;
    let id_epoch = ctx.identity.epoch();

    let client_auth_mode = ctx
        .cfg
        .client_tls
        .as_ref()
        .map_or(ClientAuthMode::None, |t| t.client_auth_mode());
    let is_mtls_cert = client_auth_mode == ClientAuthMode::MtlsCertIdentity;

    if matches!(
        client_auth_mode,
        ClientAuthMode::MtlsWithScram | ClientAuthMode::MtlsCertIdentity
    ) {
        let Some(cert_user) = conn.cold.tls_cert_user.clone() else {
            conn.set_flag(CONN_FLAG_CLOSING, true);
            return send_error_resp(
                conn,
                zero_target,
                *b"28P01",
                401,
                "missing identity in client certificate",
                &mut bufs,
            );
        };
        if !conn.cold.hello_user.is_empty() && conn.cold.hello_user != cert_user {
            conn.set_flag(CONN_FLAG_CLOSING, true);
            return send_error_resp(
                conn,
                zero_target,
                *b"28000",
                401,
                "certificate identity mismatch",
                &mut bufs,
            );
        }
        if conn.cold.hello_user.is_empty() {
            conn.cold.hello_user = cert_user;
        }
    }

    if is_mtls_cert {
        let cert_user = conn.cold.hello_user.clone();
        if ctx.cfg.auth.is_identity() {
            let id_snap = ctx.identity.snapshot_guard();
            let resolved = resolve_identity_user_login(
                &id_snap,
                rsnap,
                &cert_user,
                conn.cold.requested_ns.as_deref(),
                0,
            )
            .and_then(|(uid, ns_id, _)| {
                let cache = id_snap.resolve_session_for_namespace(uid, ns_id)?;
                Ok((NamespaceId(ns_id), cache))
            });
            match resolved {
                Ok((resolved_ns, cache)) => {
                    conn.ns_id = resolved_ns;
                    conn.identity = cache;
                    conn.set_flag(CONN_FLAG_AUTHENTICATED, true);
                }
                Err(e) => return fail_identity_resolve(conn, zero_target, e, &mut bufs),
            }
        } else {
            let resolved_ns = match conn.cold.requested_ns.as_deref() {
                Some(ns_name) => match resolve_ns_id_from_str(rsnap, ns_name) {
                    Some(id) => NamespaceId(id),
                    None => {
                        conn.set_flag(CONN_FLAG_CLOSING, true);
                        return send_error_resp(
                            conn,
                            zero_target,
                            *b"42P01",
                            404,
                            "namespace not found",
                            &mut bufs,
                        );
                    }
                },
                None => NamespaceId(DEFAULT_TENANT_ID),
            };
            conn.ns_id = resolved_ns;
            conn.identity = SessionIdentityCache::root(id_epoch);
            conn.set_flag(CONN_FLAG_AUTHENTICATED, true);
        }
        conn.set_flag(CONN_FLAG_HELLO_DONE, true);
        conn.last_topology_epoch = topo_epoch;
        conn.last_identity_epoch = id_epoch;
        let ack = HelloAck {
            server_version: ZNW1_SERVER_VERSION,
            session_id: conn.session_id,
            ns_id: conn.ns_id.0,
            max_streams: ZNW1_MAX_STREAMS,
            topology_epoch: topo_epoch,
            identity_epoch: id_epoch,
            auth_required: AUTH_REQUIRED_CERT_IDENTITY,
        };
        return send_hello_ack(
            conn,
            hdr.stream_id,
            &ack,
            crc_flag,
            bufs.frame_slot,
            bufs.payload_scratch,
        );
    }

    let resolved_ns = match conn.cold.requested_ns.as_deref() {
        Some(ns_name) => match resolve_ns_id_from_str(rsnap, ns_name) {
            Some(id) => NamespaceId(id),
            None => {
                if !ctx.cfg.auth.is_identity() {
                    conn.set_flag(CONN_FLAG_CLOSING, true);
                    return send_error_resp(
                        conn,
                        zero_target,
                        *b"42P01",
                        404,
                        "namespace not found",
                        &mut bufs,
                    );
                }
                NamespaceId(DEFAULT_TENANT_ID)
            }
        },
        None => {
            if ctx.cfg.auth.is_identity() {
                NamespaceId(0)
            } else {
                NamespaceId(DEFAULT_TENANT_ID)
            }
        }
    };
    conn.ns_id = resolved_ns;

    let auth_required = match &ctx.cfg.auth {
        AuthMode::Trust => {
            conn.set_flag(CONN_FLAG_AUTHENTICATED, true);
            conn.identity = SessionIdentityCache::root(id_epoch);
            AUTH_REQUIRED_NONE
        }
        AuthMode::Cleartext { .. } => {
            conn.set_flag(CONN_FLAG_AUTHENTICATED, false);
            AUTH_REQUIRED_PASSWORD
        }
        AuthMode::ScramSha256 { .. } | AuthMode::Identity { .. } => {
            conn.set_flag(CONN_FLAG_AUTHENTICATED, false);
            AUTH_REQUIRED_SCRAM
        }
    };

    conn.set_flag(CONN_FLAG_HELLO_DONE, true);
    conn.last_topology_epoch = topo_epoch;
    conn.last_identity_epoch = id_epoch;
    let ack = HelloAck {
        server_version: ZNW1_SERVER_VERSION,
        session_id: conn.session_id,
        ns_id: conn.ns_id.0,
        max_streams: ZNW1_MAX_STREAMS,
        topology_epoch: topo_epoch,
        identity_epoch: id_epoch,
        auth_required,
    };
    send_hello_ack(
        conn,
        hdr.stream_id,
        &ack,
        crc_flag,
        bufs.frame_slot,
        bufs.payload_scratch,
    )
}

pub(super) fn handle_auth_password(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    let crc_flag = conn.crc_flag();
    let mut bufs = FrameBufs {
        frame_slot,
        payload_scratch,
    };
    let req_target = WireHeader {
        stream_id: hdr.stream_id,
        ns_id: hdr.ns_id,
        tx_id: 0,
        crc_flag,
    };
    let conn_ns_target = WireHeader {
        ns_id: conn.ns_id.0,
        ..req_target
    };
    if let Some(close) = check_pre_auth_state(conn, req_target, &mut bufs) {
        return close;
    }
    let (username, password) = if let Ok((u, p)) = decode_l4_auth_payload(payload) {
        let user = if u.is_empty() {
            conn.cold.hello_user.clone()
        } else {
            u.to_owned()
        };
        (user, p.to_owned())
    } else if let Ok(pass_str) = std::str::from_utf8(payload) {
        (conn.cold.hello_user.clone(), pass_str.to_owned())
    } else {
        conn.set_flag(CONN_FLAG_CLOSING, true);
        return send_error_resp(
            conn,
            req_target,
            *b"08P01",
            400,
            "invalid AuthPassword payload",
            &mut bufs,
        );
    };

    if let Some(close) = check_mtls_scram_binding(conn, ctx, &username, None, req_target, &mut bufs)
    {
        return close;
    }

    match &ctx.cfg.auth {
        AuthMode::Trust => {
            conn.set_flag(CONN_FLAG_AUTHENTICATED, true);
            conn.identity = SessionIdentityCache::root(ctx.identity.epoch());
            send_ok_ack(conn, conn_ns_target, 0, "AUTH OK", &mut bufs)
        }
        AuthMode::Cleartext {
            user: exp_user,
            password: exp_pass,
        } => {
            let now_ms = CoreClock::wall_ms();
            if let Err(e) = ctx
                .rate_limiter
                .check_allowed(&username, conn.cold.peer_ip, now_ms)
            {
                conn.set_flag(CONN_FLAG_CLOSING, true);
                return send_error_resp(
                    conn,
                    req_target,
                    *b"28P01",
                    429,
                    &e.to_string(),
                    &mut bufs,
                );
            }
            let user_ok = exp_user.is_empty() || ct_eq_bytes(username.as_bytes(), exp_user.as_bytes());
            if user_ok && ct_eq_bytes(password.as_bytes(), exp_pass.as_bytes()) {
                ctx.rate_limiter
                    .record_success(&username, conn.cold.peer_ip);
                conn.set_flag(CONN_FLAG_AUTHENTICATED, true);
                conn.identity = SessionIdentityCache::root(ctx.identity.epoch());
                send_ok_ack(conn, conn_ns_target, 0, "AUTH OK", &mut bufs)
            } else {
                ctx.rate_limiter
                    .record_failure(&username, conn.cold.peer_ip, now_ms);
                conn.set_flag(CONN_FLAG_CLOSING, true);
                send_error_resp(
                    conn,
                    req_target,
                    *b"28P01",
                    401,
                    "authentication failed",
                    &mut bufs,
                )
            }
        }
        AuthMode::ScramSha256 { .. } => {
            conn.set_flag(CONN_FLAG_CLOSING, true);
            send_error_resp(
                conn,
                req_target,
                *b"28P01",
                401,
                "SCRAM-SHA-256 authentication required",
                &mut bufs,
            )
        }
        AuthMode::Identity { .. } => {
            let now_ms = CoreClock::wall_ms();
            if let Err(e) = ctx
                .rate_limiter
                .check_allowed(&username, conn.cold.peer_ip, now_ms)
            {
                conn.set_flag(CONN_FLAG_CLOSING, true);
                return send_error_resp(
                    conn,
                    req_target,
                    *b"28P01",
                    429,
                    &e.to_string(),
                    &mut bufs,
                );
            }
            let id_snap = ctx.identity.snapshot_guard();
            let (uid, target_ns, scram) = match resolve_identity_user_login(
                &id_snap,
                ctx.snapshot(),
                &username,
                conn.cold.requested_ns.as_deref(),
                hdr.ns_id,
            ) {
                Ok(found) => found,
                Err(ZenonError::NotFound(msg)) => {
                    conn.set_flag(CONN_FLAG_CLOSING, true);
                    return send_error_resp(conn, req_target, *b"42P01", 404, &msg, &mut bufs);
                }
                Err(_) => {
                    ctx.rate_limiter
                        .record_failure(&username, conn.cold.peer_ip, now_ms);
                    conn.set_flag(CONN_FLAG_CLOSING, true);
                    return send_error_resp(
                        conn,
                        req_target,
                        *b"28P01",
                        401,
                        "authentication failed",
                        &mut bufs,
                    );
                }
            };
            if !verify_password_direct(&password, scram) {
                ctx.rate_limiter
                    .record_failure(&username, conn.cold.peer_ip, now_ms);
                conn.set_flag(CONN_FLAG_CLOSING, true);
                return send_error_resp(
                    conn,
                    req_target,
                    *b"28P01",
                    401,
                    "authentication failed",
                    &mut bufs,
                );
            }
            finish_identity_auth(
                conn,
                &id_snap,
                (uid, target_ns),
                req_target,
                "AUTH OK",
                Some((&username, ctx)),
                &mut bufs,
            )
        }
    }
}

pub(super) fn handle_auth_scram_start(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    let crc_flag = conn.crc_flag();
    let mut bufs = FrameBufs {
        frame_slot,
        payload_scratch,
    };
    let req_target = WireHeader {
        stream_id: hdr.stream_id,
        ns_id: hdr.ns_id,
        tx_id: 0,
        crc_flag,
    };
    if let Some(close) = check_pre_auth_state(conn, req_target, &mut bufs) {
        return close;
    }
    let sasl_payload = if payload.starts_with(b"SCRAM-SHA-256\0") {
        payload.to_vec()
    } else {
        let mut wrapped = Vec::with_capacity(SCRAM_MECHANISM.len() + 5 + payload.len());
        wrapped.extend_from_slice(SCRAM_MECHANISM.as_bytes());
        wrapped.push(0);
        wrapped.extend_from_slice(&(payload.len() as i32).to_be_bytes());
        wrapped.extend_from_slice(payload);
        wrapped
    };

    let scram_user = extract_scram_user(&sasl_payload);
    let username = if !conn.cold.hello_user.is_empty() {
        conn.cold.hello_user.clone()
    } else {
        scram_user.clone().unwrap_or_default()
    };

    if let Some(close) = check_mtls_scram_binding(
        conn,
        ctx,
        &username,
        scram_user.as_deref(),
        req_target,
        &mut bufs,
    ) {
        return close;
    }

    let (mut server, pending_user) = match &ctx.cfg.auth {
        AuthMode::ScramSha256 { user, creds } => {
            let now_ms = CoreClock::wall_ms();
            if let Err(e) = ctx
                .rate_limiter
                .check_allowed(&username, conn.cold.peer_ip, now_ms)
            {
                conn.set_flag(CONN_FLAG_CLOSING, true);
                return send_error_resp(
                    conn,
                    req_target,
                    *b"28P01",
                    429,
                    &e.to_string(),
                    &mut bufs,
                );
            }
            if !user.is_empty() && !ct_eq_bytes(username.as_bytes(), user.as_bytes()) {
                ctx.rate_limiter
                    .record_failure(&username, conn.cold.peer_ip, now_ms);
                conn.set_flag(CONN_FLAG_CLOSING, true);
                return send_error_resp(
                    conn,
                    req_target,
                    *b"28P01",
                    401,
                    "authentication failed",
                    &mut bufs,
                );
            }
            (
                ScramServer::new(creds.clone()),
                Some((UserId(0), conn.ns_id.0, username)),
            )
        }
        AuthMode::Identity { .. } => {
            let now_ms = CoreClock::wall_ms();
            if let Err(e) = ctx
                .rate_limiter
                .check_allowed(&username, conn.cold.peer_ip, now_ms)
            {
                conn.set_flag(CONN_FLAG_CLOSING, true);
                return send_error_resp(
                    conn,
                    req_target,
                    *b"28P01",
                    429,
                    &e.to_string(),
                    &mut bufs,
                );
            }
            let id_snap = ctx.identity.snapshot_guard();
            let (uid, target_ns, scram) = match resolve_identity_user_login(
                &id_snap,
                ctx.snapshot(),
                &username,
                conn.cold.requested_ns.as_deref(),
                hdr.ns_id,
            ) {
                Ok(found) => found,
                Err(ZenonError::NotFound(msg)) => {
                    conn.set_flag(CONN_FLAG_CLOSING, true);
                    return send_error_resp(conn, req_target, *b"42P01", 404, &msg, &mut bufs);
                }
                Err(_) => {
                    ctx.rate_limiter
                        .record_failure(&username, conn.cold.peer_ip, now_ms);
                    conn.set_flag(CONN_FLAG_CLOSING, true);
                    return send_error_resp(
                        conn,
                        req_target,
                        *b"28P01",
                        401,
                        "authentication failed",
                        &mut bufs,
                    );
                }
            };
            (
                ScramServer::new(ScramCredentials::from_identity_record(scram)),
                Some((uid, target_ns, username)),
            )
        }
        AuthMode::Trust | AuthMode::Cleartext { .. } => {
            conn.set_flag(CONN_FLAG_CLOSING, true);
            return send_error_resp(
                conn,
                req_target,
                *b"28P01",
                401,
                "SCRAM authentication not enabled",
                &mut bufs,
            );
        }
    };

    let server_first = match server.handle_client_first(&sasl_payload) {
        Ok(s) => s,
        Err(e) => {
            if let Some((_, _, uname)) = pending_user {
                ctx.rate_limiter
                    .record_failure(&uname, conn.cold.peer_ip, CoreClock::wall_ms());
            }
            conn.set_flag(CONN_FLAG_CLOSING, true);
            return send_error_resp(conn, req_target, *b"28P01", 401, &e.to_string(), &mut bufs);
        }
    };
    conn.cold.scram = Some(Box::new(server));
    conn.cold.pending_scram_user = pending_user;

    let resp_hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id: hdr.stream_id,
        ns_id: conn.ns_id.0,
        op: NativeOp::AuthScramContinue as u8,
        flags: NativeFlags::EOS | crc_flag,
        bucket_id: 0,
        tx_id: 0,
        payload_len: server_first.len() as u32,
        crc32c: 0,
    };
    send_znw1_frame(conn, &resp_hdr, server_first.as_bytes(), bufs.frame_slot)
}

pub(super) fn handle_auth_scram_continue(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    let crc_flag = conn.crc_flag();
    let mut bufs = FrameBufs {
        frame_slot,
        payload_scratch,
    };
    let req_target = WireHeader {
        stream_id: hdr.stream_id,
        ns_id: hdr.ns_id,
        tx_id: 0,
        crc_flag,
    };
    let Some(mut server) = conn.cold.scram.take() else {
        conn.set_flag(CONN_FLAG_CLOSING, true);
        return send_error_resp(
            conn,
            req_target,
            *b"08P01",
            400,
            "SCRAM handshake not initialized",
            &mut bufs,
        );
    };

    let server_final = match server.handle_client_final(payload) {
        Ok(v) => v,
        Err(_) => {
            if let Some((_, _, uname)) = conn.cold.pending_scram_user.take() {
                ctx.rate_limiter
                    .record_failure(&uname, conn.cold.peer_ip, CoreClock::wall_ms());
            }
            conn.set_flag(CONN_FLAG_CLOSING, true);
            return send_error_resp(
                conn,
                req_target,
                *b"28P01",
                401,
                "authentication failed",
                &mut bufs,
            );
        }
    };

    if let Some((uid, target_ns, uname)) = conn.cold.pending_scram_user.take() {
        ctx.rate_limiter.record_success(&uname, conn.cold.peer_ip);
        if ctx.cfg.auth.is_identity() {
            let id_snap = ctx.identity.snapshot_guard();
            return finish_identity_auth(
                conn,
                &id_snap,
                (uid, target_ns),
                req_target,
                &server_final,
                None,
                &mut bufs,
            );
        }
    }
    conn.set_flag(CONN_FLAG_AUTHENTICATED, true);
    conn.identity = SessionIdentityCache::root(ctx.identity.epoch());
    let ok_target = WireHeader {
        ns_id: conn.ns_id.0,
        ..req_target
    };
    send_ok_ack(conn, ok_target, 0, &server_final, &mut bufs)
}

#[cold]
#[inline(never)]
fn check_pre_auth_state(
    conn: &mut NativeConn,
    target: WireHeader,
    bufs: &mut FrameBufs<'_>,
) -> Option<bool> {
    if !conn.has_flag(CONN_FLAG_HELLO_DONE) {
        conn.set_flag(CONN_FLAG_CLOSING, true);
        return Some(send_error_resp(
            conn,
            target,
            *b"08P01",
            400,
            "Hello required before authentication",
            bufs,
        ));
    }
    if conn.has_flag(CONN_FLAG_AUTHENTICATED) {
        return Some(send_error_resp(
            conn,
            target,
            *b"08P01",
            400,
            "already authenticated",
            bufs,
        ));
    }
    None
}

#[cold]
#[inline(never)]
fn check_mtls_scram_binding(
    conn: &mut NativeConn,
    ctx: &WorkerCtx<'_>,
    username: &str,
    scram_user: Option<&str>,
    target: WireHeader,
    bufs: &mut FrameBufs<'_>,
) -> Option<bool> {
    let client_auth_mode = ctx
        .cfg
        .client_tls
        .as_ref()
        .map_or(ClientAuthMode::None, |t| t.client_auth_mode());
    if client_auth_mode != ClientAuthMode::MtlsWithScram {
        return None;
    }
    let cert_ok = conn.cold.tls_cert_user.as_deref().is_some_and(|cert_u| {
        username == cert_u && scram_user.is_none_or(|su| su == cert_u)
    });
    if !cert_ok {
        conn.set_flag(CONN_FLAG_CLOSING, true);
        return Some(send_error_resp(
            conn,
            target,
            *b"28000",
            401,
            "certificate identity mismatch",
            bufs,
        ));
    }
    None
}

#[cold]
#[inline(never)]
fn fail_identity_resolve(
    conn: &mut NativeConn,
    target: WireHeader,
    err: ZenonError,
    bufs: &mut FrameBufs<'_>,
) -> bool {
    conn.set_flag(CONN_FLAG_CLOSING, true);
    match err {
        ZenonError::NotFound(msg) => send_error_resp(conn, target, *b"42P01", 404, &msg, bufs),
        e => send_error_resp(conn, target, *b"28P01", 401, &e.to_string(), bufs),
    }
}

#[cold]
#[inline(never)]
fn finish_identity_auth(
    conn: &mut NativeConn,
    id_snap: &zenon_identity::IdentitySnapshot,
    (uid, target_ns): (UserId, u32),
    req_target: WireHeader,
    tag: &str,
    record_success: Option<(&str, &mut WorkerCtx<'_>)>,
    bufs: &mut FrameBufs<'_>,
) -> bool {
    match id_snap.resolve_session_for_namespace(uid, target_ns) {
        Ok(cache) => {
            if let Some((username, ctx)) = record_success {
                ctx.rate_limiter
                    .record_success(username, conn.cold.peer_ip);
            }
            conn.ns_id = NamespaceId(target_ns);
            conn.identity = cache;
            conn.set_flag(CONN_FLAG_AUTHENTICATED, true);
            conn.last_identity_epoch = id_snap.epoch;
            let ok_target = WireHeader {
                ns_id: target_ns,
                ..req_target
            };
            send_ok_ack(conn, ok_target, 0, tag, bufs)
        }
        Err(e) => fail_identity_resolve(conn, req_target, e, bufs),
    }
}

pub(super) fn resolve_ns_id_from_str(rsnap: &ReadSnapshot, raw: &str) -> Option<u32> {
    crate::sql::ddl_namespace::resolve_ns_id_from_str(rsnap, raw)
}

fn resolve_identity_user_login<'a>(
    id_snap: &'a zenon_identity::IdentitySnapshot,
    rsnap: &ReadSnapshot,
    username: &str,
    requested_ns: Option<&str>,
    hdr_ns_id: u32,
) -> Result<(UserId, u32, &'a zenon_identity::ScramCredentialRecord)> {
    let target_ns = if let Some(req) = requested_ns {
        resolve_ns_id_from_str(rsnap, req)
            .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?
    } else if hdr_ns_id != 0 {
        if !rsnap.namespaces.iter().any(|n| n.ns_id == hdr_ns_id) {
            return Err(ZenonError::NotFound("namespace not found".into()));
        }
        hdr_ns_id
    } else if id_snap.authenticate_user_in_ns(0, username).is_some() {
        0
    } else {
        DEFAULT_TENANT_ID
    };
    let Some((uid, _, _, _, _, scram)) = id_snap.authenticate_user_in_ns(target_ns, username)
    else {
        return Err(ZenonError::AuthFailed("authentication failed".into()));
    };
    Ok((uid, target_ns, scram))
}

fn extract_scram_user(sasl_payload: &[u8]) -> Option<String> {
    let mech_end = sasl_payload.iter().position(|&b| b == 0)?;
    if mech_end + 5 > sasl_payload.len() {
        return None;
    }
    let body = std::str::from_utf8(&sasl_payload[mech_end + 5..]).ok()?;
    for part in body.split(',') {
        if let Some(u) = part.strip_prefix("n=")
            && !u.is_empty()
        {
            return Some(u.to_owned());
        }
    }
    None
}
