use zenon_core::{CoreClock, NamespaceId, Result, ZenonError};
use zenon_identity::{
    SCRAM_MECHANISM, ScramCredentials, ScramServer, SessionIdentityCache, UserId,
    verify_password_direct,
};
use zenon_tls::ClientAuthMode;
use zenon_transport::{
    AUTH_REQUIRED_CERT_IDENTITY, AUTH_REQUIRED_NONE, AUTH_REQUIRED_PASSWORD, AUTH_REQUIRED_SCRAM,
    HelloAck, HelloReq, NativeFlags, NativeFrameHeader, NativeOp, ZNW1_MAGIC,
    decode_l4_auth_payload,
};

use crate::config::AuthMode;
use crate::engine::ReadSnapshot;
use crate::ingress::WorkerCtx;
use crate::server::DEFAULT_TENANT_ID;

use super::wire::{send_error_resp, send_hello_ack, send_ok_ack, send_znw1_frame};
use super::{NativeConn, ZNW1_MAX_STREAMS, ZNW1_SERVER_VERSION};

pub(super) fn handle_hello(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> bool {
    conn.use_crc = !(conn.io.is_tls() && (hdr.flags & NativeFlags::CRC32C) == 0);
    let crc_flag = conn.crc_flag();
    let req = match HelloReq::decode(payload) {
        Ok(r) => r,
        Err(e) => {
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                0,
                *b"08P01",
                400,
                &e.to_string(),
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
    };

    conn.hello_user = req.user;
    conn.requested_ns = if req.ns_name.trim().is_empty() {
        None
    } else {
        Some(req.ns_name.trim().to_owned())
    };
    conn.hello_done = true;

    let rsnap = ctx.read_snapshot.load();
    let topo_epoch = ctx.topology_watch.current().epoch.0;
    let id_epoch = ctx.identity.epoch();

    let client_auth_mode = ctx
        .cfg
        .client_tls
        .as_ref()
        .map_or(ClientAuthMode::None, |t| t.client_auth_mode());
    let is_mtls_cert = client_auth_mode == ClientAuthMode::MtlsCertIdentity;

    if client_auth_mode == ClientAuthMode::MtlsWithScram {
        let Some(cert_user) = conn.tls_cert_user.clone() else {
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                0,
                0,
                *b"28P01",
                401,
                "missing identity in client certificate",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        };
        if !conn.hello_user.is_empty() && conn.hello_user != cert_user {
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                0,
                0,
                *b"28000",
                401,
                "certificate identity mismatch",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
        if conn.hello_user.is_empty() {
            conn.hello_user = cert_user;
        }
    }

    if is_mtls_cert {
        let Some(cert_user) = conn.tls_cert_user.clone() else {
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                0,
                0,
                *b"28P01",
                401,
                "missing identity in client certificate",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        };
        if !conn.hello_user.is_empty() && conn.hello_user != cert_user {
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                0,
                0,
                *b"28000",
                401,
                "certificate identity mismatch",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
        if conn.hello_user.is_empty() {
            conn.hello_user = cert_user.clone();
        }
        if ctx.cfg.auth.is_identity() {
            let id_snap = ctx.identity.snapshot_guard();
            let resolved = match id_snap.authenticate_user_lookup(&cert_user) {
                Some((uid, _, _, _, _, _)) => {
                    resolve_login_session(&id_snap, &rsnap, uid, conn.requested_ns.as_deref())
                }
                None => Err(ZenonError::AuthFailed("authentication failed".into())),
            };
            match resolved {
                Ok((resolved_ns, cache)) => {
                    conn.ns_id = resolved_ns;
                    conn.identity = cache;
                    conn.authenticated = true;
                }
                Err(ZenonError::NotFound(msg)) => {
                    conn.closing = true;
                    return send_error_resp(
                        conn,
                        hdr.stream_id,
                        0,
                        0,
                        *b"42P01",
                        404,
                        &msg,
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    );
                }
                Err(e) => {
                    conn.closing = true;
                    return send_error_resp(
                        conn,
                        hdr.stream_id,
                        0,
                        0,
                        *b"28P01",
                        401,
                        &e.to_string(),
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    );
                }
            }
        } else {
            let resolved_ns = match conn.requested_ns.as_deref() {
                Some(ns_name) => match resolve_ns_id_from_str(&rsnap, ns_name) {
                    Some(id) => NamespaceId(id),
                    None => {
                        conn.closing = true;
                        return send_error_resp(
                            conn,
                            hdr.stream_id,
                            0,
                            0,
                            *b"42P01",
                            404,
                            "namespace not found",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                    }
                },
                None => NamespaceId(DEFAULT_TENANT_ID),
            };
            conn.ns_id = resolved_ns;
            conn.identity = SessionIdentityCache::root(id_epoch);
            conn.authenticated = true;
        }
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
            frame_slot,
            payload_scratch,
        );
    }

    let resolved_ns = match conn.requested_ns.as_deref() {
        Some(ns_name) => match resolve_ns_id_from_str(&rsnap, ns_name) {
            Some(id) => NamespaceId(id),
            None => {
                if !ctx.cfg.auth.is_identity() {
                    conn.closing = true;
                    return send_error_resp(
                        conn,
                        hdr.stream_id,
                        0,
                        0,
                        *b"42P01",
                        404,
                        "namespace not found",
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    );
                }
                NamespaceId(DEFAULT_TENANT_ID)
            }
        },
        None => NamespaceId(DEFAULT_TENANT_ID),
    };
    conn.ns_id = resolved_ns;

    let auth_required = match &ctx.cfg.auth {
        AuthMode::Trust => {
            conn.authenticated = true;
            conn.identity = SessionIdentityCache::root(id_epoch);
            AUTH_REQUIRED_NONE
        }
        AuthMode::Cleartext { .. } => {
            conn.authenticated = false;
            AUTH_REQUIRED_PASSWORD
        }
        AuthMode::ScramSha256 { .. } | AuthMode::Identity { .. } => {
            conn.authenticated = false;
            AUTH_REQUIRED_SCRAM
        }
    };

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
        frame_slot,
        payload_scratch,
    )
}

pub(super) fn handle_auth_password(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> bool {
    let crc_flag = conn.crc_flag();
    let (username, password) = if let Ok((u, p)) = decode_l4_auth_payload(payload) {
        let user = if u.is_empty() {
            conn.hello_user.clone()
        } else {
            u.to_owned()
        };
        (user, p.to_owned())
    } else if let Ok(pass_str) = std::str::from_utf8(payload) {
        (conn.hello_user.clone(), pass_str.to_owned())
    } else {
        conn.closing = true;
        return send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            0,
            *b"08P01",
            400,
            "invalid AuthPassword payload",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    };

    match &ctx.cfg.auth {
        AuthMode::Trust => {
            conn.authenticated = true;
            conn.identity = SessionIdentityCache::root(ctx.identity.epoch());
            send_ok_ack(
                conn,
                hdr.stream_id,
                conn.ns_id.0,
                0,
                0,
                "AUTH OK",
                crc_flag,
                frame_slot,
                payload_scratch,
            )
        }
        AuthMode::Cleartext {
            user: exp_user,
            password: exp_pass,
        } => {
            let user_ok = exp_user.is_empty() || username == *exp_user;
            if user_ok && password == *exp_pass {
                conn.authenticated = true;
                conn.identity = SessionIdentityCache::root(ctx.identity.epoch());
                send_ok_ack(
                    conn,
                    hdr.stream_id,
                    conn.ns_id.0,
                    0,
                    0,
                    "AUTH OK",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                )
            } else {
                conn.closing = true;
                send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    401,
                    "authentication failed",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                )
            }
        }
        AuthMode::ScramSha256 { .. } => {
            conn.closing = true;
            send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                0,
                *b"28P01",
                401,
                "SCRAM-SHA-256 authentication required",
                crc_flag,
                frame_slot,
                payload_scratch,
            )
        }
        AuthMode::Identity { .. } => {
            let now_ms = CoreClock::wall_ms();
            if let Err(e) = ctx
                .rate_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_allowed(&username, conn.peer_ip, now_ms)
            {
                conn.closing = true;
                return send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    429,
                    &e.to_string(),
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
            }
            let id_snap = ctx.identity.snapshot_guard();
            let rsnap = ctx.read_snapshot.load();
            let Some((uid, _, _, _, _, scram)) = id_snap.authenticate_user_lookup(&username) else {
                ctx.rate_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure(&username, conn.peer_ip, now_ms);
                conn.closing = true;
                return send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    401,
                    "authentication failed",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
            };
            if !verify_password_direct(&password, scram) {
                ctx.rate_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure(&username, conn.peer_ip, now_ms);
                conn.closing = true;
                return send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    401,
                    "authentication failed",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
            }
            let resolved = resolve_native_identity_login(&id_snap, &rsnap, uid, conn, hdr.ns_id);
            match resolved {
                Ok((resolved_ns, cache)) => {
                    ctx.rate_limiter
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_success(&username, conn.peer_ip);
                    conn.ns_id = resolved_ns;
                    conn.identity = cache;
                    conn.authenticated = true;
                    conn.last_identity_epoch = id_snap.epoch;
                    send_ok_ack(
                        conn,
                        hdr.stream_id,
                        resolved_ns.0,
                        0,
                        0,
                        "AUTH OK",
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    )
                }
                Err(ZenonError::NotFound(msg)) => {
                    conn.closing = true;
                    send_error_resp(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        0,
                        *b"42P01",
                        404,
                        &msg,
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    )
                }
                Err(e) => {
                    conn.closing = true;
                    send_error_resp(
                        conn,
                        hdr.stream_id,
                        hdr.ns_id,
                        0,
                        *b"28P01",
                        401,
                        &e.to_string(),
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    )
                }
            }
        }
    }
}

pub(super) fn handle_auth_scram_start(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> bool {
    let crc_flag = conn.crc_flag();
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

    let username = if !conn.hello_user.is_empty() {
        conn.hello_user.clone()
    } else {
        extract_scram_user(&sasl_payload).unwrap_or_default()
    };

    let (mut server, pending_user) = match &ctx.cfg.auth {
        AuthMode::ScramSha256 { user, creds } => {
            if !user.is_empty() && username != *user {
                conn.closing = true;
                return send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    401,
                    "authentication failed",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
            }
            (ScramServer::new(creds.clone()), None)
        }
        AuthMode::Identity { .. } => {
            let now_ms = CoreClock::wall_ms();
            if let Err(e) = ctx
                .rate_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_allowed(&username, conn.peer_ip, now_ms)
            {
                conn.closing = true;
                return send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    429,
                    &e.to_string(),
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
            }
            let id_snap = ctx.identity.snapshot_guard();
            let Some((uid, _, _, _, _, scram)) = id_snap.authenticate_user_lookup(&username) else {
                ctx.rate_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure(&username, conn.peer_ip, now_ms);
                conn.closing = true;
                return send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    401,
                    "authentication failed",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
            };
            (
                ScramServer::new(ScramCredentials::from_identity_record(scram)),
                Some((uid, username)),
            )
        }
        AuthMode::Trust | AuthMode::Cleartext { .. } => {
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                0,
                *b"28P01",
                401,
                "SCRAM authentication not enabled",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
    };

    let server_first = match server.handle_client_first(&sasl_payload) {
        Ok(s) => s,
        Err(e) => {
            if let Some((_, uname)) = pending_user {
                ctx.rate_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure(&uname, conn.peer_ip, CoreClock::wall_ms());
            }
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                0,
                *b"28P01",
                401,
                &e.to_string(),
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
    };
    conn.scram = Some(server);
    conn.pending_scram_user = pending_user;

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
    send_znw1_frame(conn, &resp_hdr, server_first.as_bytes(), frame_slot)
}

pub(super) fn handle_auth_scram_continue(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> bool {
    let crc_flag = conn.crc_flag();
    let Some(mut server) = conn.scram.take() else {
        conn.closing = true;
        return send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            0,
            *b"08P01",
            400,
            "SCRAM handshake not initialized",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    };

    let server_final = match server.handle_client_final(payload) {
        Ok(v) => v,
        Err(_) => {
            if let Some((_, uname)) = conn.pending_scram_user.take() {
                ctx.rate_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure(&uname, conn.peer_ip, CoreClock::wall_ms());
            }
            conn.closing = true;
            return send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                0,
                *b"28P01",
                401,
                "authentication failed",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
    };

    if let Some((uid, uname)) = conn.pending_scram_user.take() {
        ctx.rate_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_success(&uname, conn.peer_ip);
        let id_snap = ctx.identity.snapshot_guard();
        let rsnap = ctx.read_snapshot.load();
        match resolve_native_identity_login(&id_snap, &rsnap, uid, conn, hdr.ns_id) {
            Ok((resolved_ns, cache)) => {
                conn.ns_id = resolved_ns;
                conn.identity = cache;
                conn.authenticated = true;
                conn.last_identity_epoch = id_snap.epoch;
                send_ok_ack(
                    conn,
                    hdr.stream_id,
                    resolved_ns.0,
                    0,
                    0,
                    &server_final,
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                )
            }
            Err(ZenonError::NotFound(msg)) => {
                conn.closing = true;
                send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"42P01",
                    404,
                    &msg,
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                )
            }
            Err(e) => {
                conn.closing = true;
                send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    0,
                    *b"28P01",
                    401,
                    &e.to_string(),
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                )
            }
        }
    } else {
        conn.authenticated = true;
        conn.identity = SessionIdentityCache::root(ctx.identity.epoch());
        send_ok_ack(
            conn,
            hdr.stream_id,
            conn.ns_id.0,
            0,
            0,
            &server_final,
            crc_flag,
            frame_slot,
            payload_scratch,
        )
    }
}

pub(super) fn resolve_ns_id_from_str(rsnap: &ReadSnapshot, raw: &str) -> Option<u32> {
    if let Some(id) = rsnap.ns_id_by_name(raw) {
        return Some(id);
    }
    if let Ok(id) = raw.parse::<u32>()
        && rsnap.namespaces.iter().any(|n| n.ns_id == id)
    {
        return Some(id);
    }
    None
}

fn resolve_login_session(
    id_snap: &zenon_identity::IdentitySnapshot,
    rsnap: &ReadSnapshot,
    user_id: UserId,
    requested_ns: Option<&str>,
) -> Result<(NamespaceId, SessionIdentityCache)> {
    if let Some(req) = requested_ns {
        let target_ns = resolve_ns_id_from_str(rsnap, req)
            .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
        let cache = id_snap.resolve_session_for_namespace(user_id, target_ns)?;
        return Ok((NamespaceId(target_ns), cache));
    }
    if let Ok(cache) = id_snap.resolve_session_for_namespace(user_id, DEFAULT_TENANT_ID) {
        return Ok((NamespaceId(DEFAULT_TENANT_ID), cache));
    }
    if let Some(user) = id_snap.user_slot(user_id)
        && let Ok(cache) = id_snap.resolve_session_for_namespace(user_id, user.tenant_id)
    {
        return Ok((NamespaceId(user.tenant_id), cache));
    }
    for (ns_id, _) in id_snap.list_user_namespaces(user_id) {
        if let Ok(cache) = id_snap.resolve_session_for_namespace(user_id, ns_id) {
            return Ok((NamespaceId(ns_id), cache));
        }
    }
    Err(ZenonError::AuthFailed("no namespace binding".into()))
}

fn resolve_native_identity_login(
    id_snap: &zenon_identity::IdentitySnapshot,
    rsnap: &ReadSnapshot,
    user_id: UserId,
    conn: &NativeConn,
    hdr_ns_id: u32,
) -> Result<(NamespaceId, SessionIdentityCache)> {
    if conn.requested_ns.is_some() {
        return resolve_login_session(id_snap, rsnap, user_id, conn.requested_ns.as_deref());
    }
    if hdr_ns_id != 0 {
        if !rsnap.namespaces.iter().any(|n| n.ns_id == hdr_ns_id) {
            return Err(ZenonError::NotFound("namespace not found".into()));
        }
        let cache = id_snap.resolve_session_for_namespace(user_id, hdr_ns_id)?;
        return Ok((NamespaceId(hdr_ns_id), cache));
    }
    resolve_login_session(id_snap, rsnap, user_id, None)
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
