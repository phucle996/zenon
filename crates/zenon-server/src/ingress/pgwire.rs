use std::io::{Read as _, Write as _};
use std::sync::Arc;

use hashbrown::HashMap;

use zenon_core::{CoreClock, NamespaceId, Result, SpscRing, TxId, ZenonError};
use zenon_identity::{RoleId, SessionIdentityCache, UserId};
use zenon_tls::{ClientAuthMode, TlsSessionMeta, parse_peer_cert_der};
use zenon_transport::tune_accepted_socket;
use zenon_wire::{
    AuthCredential, AuthOutcome, AuthSession, CancelKey, ConnHandle, ConnSlab, ConnSlot, ConnState,
    FrontendMsg, ScramCredentials, SqlState, StartupPacket, StartupParams, TargetKind, TxStatus,
    decode_frontend, decode_startup, encode_backend_key_data, encode_close_complete,
    encode_command_complete, encode_data_row, encode_error_response, encode_parameter_status,
    encode_portal_suspended, encode_ready_for_query, new_tls_server_connection, write_ssl_response,
};

use crate::config::AuthMode;
use crate::engine::wal_writer::{ReplyMeta, WriteReply, WriteReq};
use crate::engine::{ReadSnapshot, prebaked_row_desc_cached};
use crate::ingress::{
    ConnAux, WorkerCtx, peer_ip_from_sockaddr, push_to_writer_ring, write_fd_nonblocking,
};
use crate::server::{DEFAULT_TENANT_ID, SharedAdmission};
use crate::sql::dispatch::{
    drive_pending_simple, handle_bind, handle_describe, handle_execute, handle_parse,
    handle_simple_query, query_error_sqlstate, update_tx_state_from_reply,
};

pub(super) fn handle_writer_reply(
    reply: WriteReply,
    slab: &mut ConnSlab,
    aux_map: &mut HashMap<u32, ConnAux>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    let Some(slot) = slab.get_mut(reply.handle) else {
        if let Some(tx_id) = reply.conn_tx {
            push_to_writer_ring(ctx.to_writer, WriteReq::AbortTx { tx_id });
            ctx.pushed_to_writer = true;
        }
        return false;
    };
    let aux = aux_map.entry(reply.handle.index).or_default();

    if slot.inflight_query {
        ctx.admission
            .release_query(slot.tenant_id, slot.reserved_mem_bytes);
        slot.inflight_query = false;
        slot.reserved_mem_bytes = 0;
    }
    aux.awaiting_writer = false;

    match reply.meta {
        ReplyMeta::Simple => {
            match reply.result {
                Ok(exec) => {
                    slot.tx_id = reply.conn_tx.unwrap_or(TxId(0));
                    slot.state = if reply.conn_tx.is_some() {
                        ConnState::InTx
                    } else {
                        ConnState::Idle
                    };
                    if !exec.columns.is_empty() {
                        let epoch = ctx.read_snapshot.load().epoch;
                        prebaked_row_desc_cached(ctx.row_desc_cache, epoch, &exec.columns, &[])
                            .write_to(&mut slot.write_buf);
                        for row in &exec.rows {
                            encode_data_row(row, &[], &mut slot.write_buf);
                        }
                    }
                    encode_command_complete(&exec.command_tag, &mut slot.write_buf);
                }
                Err(e) => {
                    update_tx_state_from_reply(slot, reply.conn_tx, reply.tx_still_pending);
                    encode_error_response(
                        "ERROR",
                        query_error_sqlstate(&e),
                        &e.to_string(),
                        None,
                        &mut slot.write_buf,
                    );
                    aux.pending_simple.clear();
                }
            }
            drive_pending_simple(reply.handle, slot, aux, ctx);
        }
        ReplyMeta::Extended {
            portal_name,
            result_formats,
            max_rows,
        } => match reply.result {
            Ok(exec) => {
                slot.tx_id = reply.conn_tx.unwrap_or(TxId(0));
                slot.state = if reply.conn_tx.is_some() {
                    ConnState::InTx
                } else {
                    ConnState::Idle
                };
                let limit = if max_rows == 0 {
                    exec.rows.len()
                } else {
                    (max_rows as usize).min(exec.rows.len())
                };
                for row in &exec.rows[..limit] {
                    encode_data_row(row, &result_formats, &mut slot.write_buf);
                }
                if max_rows > 0 && exec.rows.len() > limit {
                    encode_portal_suspended(&mut slot.write_buf);
                } else {
                    if let Some(p) = slot.portals.get_mut(&portal_name) {
                        p.completed = true;
                    }
                    encode_command_complete(&exec.command_tag, &mut slot.write_buf);
                }
            }
            Err(e) => {
                update_tx_state_from_reply(slot, reply.conn_tx, reply.tx_still_pending);
                encode_error_response(
                    "ERROR",
                    query_error_sqlstate(&e),
                    &e.to_string(),
                    None,
                    &mut slot.write_buf,
                );
                aux.extended_skip_until_sync = true;
            }
        },
        ReplyMeta::L4 { .. } => return false,
    }

    if !aux.closing && !aux.awaiting_writer {
        process_conn_frames(reply.handle, slot, aux, ctx);
    }

    if flush_conn(slot, aux).is_err() {
        aux.closing = true;
        return true;
    }
    false
}

pub(super) fn accept_pending(
    listen_fd: i32,
    slab: &mut ConnSlab,
    aux_map: &mut HashMap<u32, ConnAux>,
    active_handles: &mut Vec<ConnHandle>,
    next_pid: &mut i32,
) {
    loop {
        // SAFETY: sockaddr_storage is a plain C struct safe to zero-initialize.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut addr_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: listen_fd is a valid non-blocking listening socket; storage/addr_len are valid out-params.
        let client_fd = unsafe {
            libc::accept4(
                listen_fd,
                (&raw mut storage).cast::<libc::sockaddr>(),
                &raw mut addr_len,
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            )
        };
        if client_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::Interrupted
            {
                break;
            }
            break;
        }
        tune_accepted_socket(client_fd);
        let peer_ip = peer_ip_from_sockaddr(&storage);
        let pid = *next_pid;
        *next_pid = next_pid.wrapping_add(1);
        let cancel_key = CancelKey {
            process_id: pid,
            secret_key: pid.wrapping_mul(0x045d_9f3b),
        };
        if let Some(handle) = slab.allocate(client_fd, cancel_key) {
            if let Some(slot) = slab.get_mut(handle) {
                slot.peer_ip = peer_ip;
            }
            aux_map.insert(handle.index, ConnAux::default());
            active_handles.push(handle);
        } else {
            let mut err_buf = Vec::with_capacity(128);
            encode_error_response(
                "FATAL",
                SqlState::TooManyConnections,
                "connection slab exhausted",
                None,
                &mut err_buf,
            );
            let _ = write_fd_nonblocking(client_fd, &err_buf);
            // SAFETY: client_fd is freshly accepted and not owned elsewhere.
            unsafe {
                libc::close(client_fd);
            }
        }
    }
}

pub(super) fn drive_connection(
    handle: ConnHandle,
    revents: i16,
    slab: &mut ConnSlab,
    aux_map: &mut HashMap<u32, ConnAux>,
    ctx: &mut WorkerCtx<'_>,
    read_scratch: &mut [u8],
) -> bool {
    let Some(slot) = slab.get_mut(handle) else {
        return true;
    };
    let aux = aux_map.entry(handle.index).or_default();

    if (revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
        return true;
    }

    let mut peer_eof = false;
    if (revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
        match read_conn(slot, aux, ctx, read_scratch) {
            Ok(true) => peer_eof = true,
            Ok(false) => {}
            Err(_) => return true,
        }
    }

    if !aux.closing && !aux.awaiting_writer {
        process_conn_frames(handle, slot, aux, ctx);
    }

    if flush_conn(slot, aux).is_err() {
        return true;
    }

    if aux.closing
        && !aux.awaiting_writer
        && slot.write_buf.is_empty()
        && !aux.tls.as_ref().is_some_and(|t| t.wants_write())
    {
        return true;
    }

    peer_eof && !aux.awaiting_writer && slot.unread().is_empty() && slot.write_buf.is_empty()
}

fn read_conn(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &WorkerCtx<'_>,
    scratch: &mut [u8],
) -> Result<bool> {
    let fd = slot.fd;
    loop {
        // SAFETY: fd is valid and scratch is writable.
        let n = unsafe {
            libc::recv(
                fd,
                scratch.as_mut_ptr().cast::<libc::c_void>(),
                scratch.len(),
                0,
            )
        };
        if n == 0 {
            return Ok(true);
        }
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(false);
            }
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ZenonError::Io(err));
        }

        let got = &scratch[..n as usize];
        if let Some(tls) = aux.tls.as_mut() {
            let mut cursor = std::io::Cursor::new(got);
            while (cursor.position() as usize) < got.len() {
                tls.read_tls(&mut cursor)
                    .map_err(|e| ZenonError::WireProtocol(format!("tls read: {e}")))?;
                if let Err(e) = tls.process_new_packets() {
                    let mut alert = Vec::new();
                    while tls.wants_write() && tls.write_tls(&mut alert).is_ok() {}
                    if !alert.is_empty() {
                        let _ = write_fd_nonblocking(fd, &alert);
                    }
                    if !aux.tls_handshake_done && ctx.cfg.pg_tls.is_some() {
                        ctx.tls_limiter
                            .lock()
                            .unwrap_or_else(|err| err.into_inner())
                            .record_failure(slot.peer_ip, CoreClock::wall_ms());
                    }
                    return Err(ZenonError::WireProtocol(format!("tls handshake: {e}")));
                }
                if !aux.tls_handshake_done && !tls.is_handshaking() {
                    aux.tls_handshake_done = true;
                    if let Some(pg_tls) = &ctx.cfg.pg_tls {
                        let parsed = match tls.peer_certificates().and_then(|c| c.first()) {
                            Some(leaf) => Some(parse_peer_cert_der(leaf.as_ref())?),
                            None => None,
                        };
                        if let Some(ref pc) = parsed {
                            if pg_tls.is_serial_revoked(&pc.serial) {
                                ctx.tls_limiter
                                    .lock()
                                    .unwrap_or_else(|err| err.into_inner())
                                    .record_failure(slot.peer_ip, CoreClock::wall_ms());
                                return Err(ZenonError::AuthFailed("certificate revoked".into()));
                            }
                            aux.tls_meta =
                                TlsSessionMeta::new(aux.tls_meta.cached_tls_epoch, Some(pc));
                            aux.tls_cert_user = pc.extract_identity_username().map(str::to_owned);
                        }
                        ctx.tls_limiter
                            .lock()
                            .unwrap_or_else(|err| err.into_inner())
                            .record_success(slot.peer_ip);
                    }
                }
                let mut plain = [0u8; 4096];
                loop {
                    match tls.reader().read(&mut plain) {
                        Ok(0) => break,
                        Ok(m) => slot.append_read(&plain[..m]),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(ZenonError::Io(e)),
                    }
                }
            }
        } else {
            slot.append_read(got);
        }
    }
}

pub(super) fn flush_conn(slot: &mut ConnSlot, aux: &mut ConnAux) -> Result<()> {
    if let Some(tls) = aux.tls.as_mut() {
        if !slot.write_buf.is_empty() {
            tls.writer()
                .write_all(&slot.write_buf)
                .map_err(|e| ZenonError::WireProtocol(format!("tls write: {e}")))?;
            slot.write_buf.clear();
        }
        let mut encrypted = Vec::new();
        while tls.wants_write() {
            tls.write_tls(&mut encrypted)
                .map_err(|e| ZenonError::WireProtocol(format!("tls flush: {e}")))?;
        }
        if !encrypted.is_empty() {
            let written = write_fd_nonblocking(slot.fd, &encrypted)?;
            if written < encrypted.len() {
                return Err(ZenonError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "partial tls socket write",
                )));
            }
        }
        return Ok(());
    }

    while !slot.write_buf.is_empty() {
        let written = write_fd_nonblocking(slot.fd, &slot.write_buf)?;
        if written == 0 {
            break;
        }
        slot.write_buf.drain(..written);
    }
    Ok(())
}

pub(super) fn close_connection(
    handle: ConnHandle,
    slab: &mut ConnSlab,
    aux_map: &mut HashMap<u32, ConnAux>,
    admission: &SharedAdmission,
    to_writer: &SpscRing<WriteReq>,
) -> bool {
    let Some(slot) = slab.get_mut(handle) else {
        return false;
    };
    let fd = slot.fd;
    let tx_id = slot.tx_id;
    let mut sent_abort = false;
    if tx_id.0 != 0 {
        push_to_writer_ring(to_writer, WriteReq::AbortTx { tx_id });
        sent_abort = true;
    }
    admission.release_conn_slot(slot);
    aux_map.remove(&handle.index);
    slab.release(handle);
    if fd >= 0 {
        // SAFETY: fd was uniquely owned by this ConnSlot.
        unsafe {
            libc::close(fd);
        }
    }
    sent_abort
}

fn process_conn_frames(
    handle: ConnHandle,
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &mut WorkerCtx<'_>,
) {
    loop {
        if aux.closing || aux.awaiting_writer {
            return;
        }
        if aux.in_simple_query {
            drive_pending_simple(handle, slot, aux, ctx);
            if aux.awaiting_writer {
                return;
            }
            continue;
        }

        if slot.state == ConnState::Startup {
            match decode_startup(slot.unread()) {
                Ok(None) => return,
                Ok(Some((pkt, consumed))) => {
                    slot.consume_read(consumed);
                    handle_startup_packet(slot, aux, ctx, pkt);
                }
                Err(e) => {
                    encode_error_response(
                        "FATAL",
                        SqlState::from_zenon_error(&e),
                        &e.to_string(),
                        None,
                        &mut slot.write_buf,
                    );
                    aux.closing = true;
                    return;
                }
            }
            continue;
        }

        let decoded = decode_frontend(slot.unread());
        let (msg, consumed) = match decoded {
            Ok(None) => return,
            Ok(Some(pair)) => pair,
            Err(e) => {
                encode_error_response(
                    "FATAL",
                    SqlState::from_zenon_error(&e),
                    &e.to_string(),
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            }
        };

        if slot.state == ConnState::Auth {
            match msg {
                FrontendMsg::Password(payload) => {
                    let payload_owned = payload.to_vec();
                    slot.consume_read(consumed);
                    match slot
                        .auth
                        .handle_password(&payload_owned, &mut slot.write_buf)
                    {
                        Ok(AuthOutcome::Continue) => {}
                        Ok(AuthOutcome::Authenticated) => {
                            if let Some((user_id, username)) = aux.pending_user.take() {
                                ctx.rate_limiter
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .record_success(&username, slot.peer_ip);
                                let id_snap = ctx.identity.snapshot_guard();
                                let rsnap = ctx.read_snapshot.load();
                                match resolve_login_session(
                                    &id_snap,
                                    &rsnap,
                                    user_id,
                                    aux.requested_ns.as_deref(),
                                ) {
                                    Ok((new_tid, cache)) => {
                                        if slot.admitted && slot.tenant_id != new_tid {
                                            ctx.admission.release_connection(slot.tenant_id);
                                            if let Err(adm_err) =
                                                ctx.admission.admit_connection(new_tid)
                                            {
                                                slot.admitted = false;
                                                adm_err.write_error_response(&mut slot.write_buf);
                                                aux.closing = true;
                                                return;
                                            }
                                            slot.tenant_id = new_tid;
                                        }
                                        slot.identity = cache;
                                        finish_authentication(slot);
                                    }
                                    Err(e) => {
                                        encode_error_response(
                                            "FATAL",
                                            SqlState::InvalidPassword,
                                            &e.to_string(),
                                            None,
                                            &mut slot.write_buf,
                                        );
                                        aux.closing = true;
                                        return;
                                    }
                                }
                            } else {
                                slot.identity = SessionIdentityCache::root(ctx.identity.epoch());
                                finish_authentication(slot);
                            }
                        }
                        Err(e) => {
                            if let Some((_, username)) = aux.pending_user.take() {
                                ctx.rate_limiter
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .record_failure(&username, slot.peer_ip, CoreClock::wall_ms());
                            }
                            encode_error_response(
                                "FATAL",
                                SqlState::from_zenon_error(&e),
                                &e.to_string(),
                                None,
                                &mut slot.write_buf,
                            );
                            aux.closing = true;
                            return;
                        }
                    }
                }
                FrontendMsg::Terminate => {
                    slot.consume_read(consumed);
                    aux.closing = true;
                    return;
                }
                _ => {
                    slot.consume_read(consumed);
                    encode_error_response(
                        "FATAL",
                        SqlState::ProtocolViolation,
                        "expected password message during authentication",
                        None,
                        &mut slot.write_buf,
                    );
                    aux.closing = true;
                    return;
                }
            }
            continue;
        }

        match msg {
            FrontendMsg::Terminate => {
                slot.consume_read(consumed);
                aux.closing = true;
                return;
            }
            FrontendMsg::Query(sql) => {
                let sql_owned = sql.to_owned();
                slot.consume_read(consumed);
                handle_simple_query(handle, slot, aux, ctx, &sql_owned);
            }
            FrontendMsg::Parse {
                name,
                query,
                param_oids,
            } => {
                let name = name.to_owned();
                let query = query.to_owned();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                handle_parse(slot, aux, ctx, name, query, param_oids);
            }
            FrontendMsg::Bind {
                portal,
                statement,
                param_formats,
                params,
                result_formats,
            } => {
                let portal = portal.to_owned();
                let statement = statement.to_owned();
                let params: Vec<Option<Vec<u8>>> =
                    params.into_iter().map(|p| p.map(|b| b.to_vec())).collect();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                handle_bind(
                    slot,
                    aux,
                    ctx,
                    portal,
                    statement,
                    param_formats,
                    params,
                    result_formats,
                );
            }
            FrontendMsg::Describe { kind, name } => {
                let name = name.to_owned();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                handle_describe(slot, aux, kind, &name);
            }
            FrontendMsg::Execute { portal, max_rows } => {
                let portal = portal.to_owned();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                handle_execute(handle, slot, aux, ctx, &portal, max_rows);
            }
            FrontendMsg::Close { kind, name } => {
                let name = name.to_owned();
                slot.consume_read(consumed);
                if aux.extended_skip_until_sync {
                    continue;
                }
                match kind {
                    TargetKind::Statement => {
                        slot.stmts.remove(&name);
                        aux.stmt_output_cols.remove(&name);
                    }
                    TargetKind::Portal => {
                        slot.portals.remove(&name);
                    }
                }
                encode_close_complete(&mut slot.write_buf);
            }
            FrontendMsg::Flush => {
                slot.consume_read(consumed);
                let _ = flush_conn(slot, aux);
            }
            FrontendMsg::Sync => {
                slot.consume_read(consumed);
                aux.extended_skip_until_sync = false;
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
            }
            FrontendMsg::Password(_)
            | FrontendMsg::CopyData(_)
            | FrontendMsg::CopyDone
            | FrontendMsg::CopyFail(_) => {
                slot.consume_read(consumed);
                encode_error_response(
                    "ERROR",
                    SqlState::FeatureNotSupported,
                    "unexpected message in current connection state",
                    None,
                    &mut slot.write_buf,
                );
                encode_ready_for_query(slot.tx_status(), &mut slot.write_buf);
            }
        }
    }
}

fn handle_startup_packet(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &WorkerCtx<'_>,
    pkt: StartupPacket,
) {
    match pkt {
        StartupPacket::SslRequest => {
            if let Some(pg_tls) = &ctx.cfg.pg_tls {
                let rate_ok = ctx
                    .tls_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .check_and_record_attempt(slot.peer_ip, CoreClock::wall_ms());
                if rate_ok.is_err() {
                    write_ssl_response(false, &mut slot.write_buf);
                    aux.closing = true;
                    return;
                }
                match pg_tls.new_nonblocking_server_conn() {
                    Ok((conn, epoch)) => {
                        write_ssl_response(true, &mut slot.write_buf);
                        let _ = flush_conn(slot, aux);
                        aux.tls = Some(conn);
                        aux.tls_meta = TlsSessionMeta::new(epoch, None);
                        aux.tls_handshake_done = false;
                        aux.tls_cert_user = None;
                        slot.tls_upgraded = true;
                    }
                    Err(e) => {
                        encode_error_response(
                            "FATAL",
                            SqlState::from_zenon_error(&e),
                            &e.to_string(),
                            None,
                            &mut slot.write_buf,
                        );
                        aux.closing = true;
                    }
                }
            } else if let Some(tls_cfg) = &ctx.cfg.tls_config {
                write_ssl_response(true, &mut slot.write_buf);
                let _ = flush_conn(slot, aux);
                match new_tls_server_connection(Arc::clone(tls_cfg)) {
                    Ok(conn) => {
                        aux.tls = Some(conn);
                        slot.tls_upgraded = true;
                    }
                    Err(e) => {
                        encode_error_response(
                            "FATAL",
                            SqlState::from_zenon_error(&e),
                            &e.to_string(),
                            None,
                            &mut slot.write_buf,
                        );
                        aux.closing = true;
                    }
                }
            } else {
                write_ssl_response(false, &mut slot.write_buf);
            }
        }
        StartupPacket::GssEncRequest => {
            write_ssl_response(false, &mut slot.write_buf);
        }
        StartupPacket::CancelRequest(_) => {
            aux.closing = true;
        }
        StartupPacket::Startup(params) => {
            handle_startup_auth(slot, aux, ctx, params);
        }
    }
}

fn extract_requested_namespace(params: &StartupParams) -> Option<String> {
    if let Some((_, v)) = params
        .extra
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("namespace") || k.eq_ignore_ascii_case("tenant_id"))
        && !v.trim().is_empty()
    {
        return Some(v.trim().to_owned());
    }
    let db = params.database.trim();
    if !db.is_empty() && !db.eq_ignore_ascii_case("zenon") && !db.eq_ignore_ascii_case("postgres") {
        return Some(db.to_owned());
    }
    None
}

fn resolve_ns_id_from_str(rsnap: &ReadSnapshot, raw: &str) -> Option<u32> {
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

pub(super) fn resolve_login_session(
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

fn handle_startup_auth(
    slot: &mut ConnSlot,
    aux: &mut ConnAux,
    ctx: &WorkerCtx<'_>,
    params: StartupParams,
) {
    let requested_ns = extract_requested_namespace(&params);
    aux.requested_ns = requested_ns.clone();

    let rsnap = ctx.read_snapshot.load();
    let tenant_id = match requested_ns.as_deref() {
        Some(req) => match resolve_ns_id_from_str(&rsnap, req) {
            Some(id) => NamespaceId(id),
            None => {
                if !ctx.cfg.auth.is_identity() {
                    encode_error_response(
                        "FATAL",
                        SqlState::UndefinedTable,
                        "namespace not found",
                        None,
                        &mut slot.write_buf,
                    );
                    aux.closing = true;
                    return;
                }
                NamespaceId(DEFAULT_TENANT_ID)
            }
        },
        None => NamespaceId(DEFAULT_TENANT_ID),
    };

    if let Err(adm_err) = ctx.admission.admit_connection(tenant_id) {
        adm_err.write_error_response(&mut slot.write_buf);
        aux.closing = true;
        return;
    }

    slot.tenant_id = tenant_id;
    slot.admitted = true;
    slot.user = params.user;
    slot.database = params.database;
    slot.application_name = params.application_name;

    if let Some(pg_tls) = &ctx.cfg.pg_tls {
        let mode = pg_tls.client_auth_mode();
        if mode != ClientAuthMode::None && (!slot.tls_upgraded || !aux.tls_meta.has_peer_cert) {
            encode_error_response(
                "FATAL",
                SqlState::InvalidAuthorizationSpecification,
                "mTLS client certificate required",
                None,
                &mut slot.write_buf,
            );
            aux.closing = true;
            return;
        }
        if slot.tls_upgraded && pg_tls.check_tls_session(&mut aux.tls_meta).is_err() {
            encode_error_response(
                "FATAL",
                SqlState::InvalidPassword,
                "certificate revoked",
                None,
                &mut slot.write_buf,
            );
            aux.closing = true;
            return;
        }
        if mode == ClientAuthMode::MtlsCertIdentity {
            let Some(cert_user) = aux.tls_cert_user.as_deref() else {
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidPassword,
                    "missing identity in client certificate",
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            };
            if !slot.user.is_empty() && slot.user != cert_user {
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidAuthorizationSpecification,
                    "certificate identity mismatch",
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            }
            if slot.user.is_empty() {
                slot.user = cert_user.to_owned();
            }
            let id_snap = ctx.identity.snapshot_guard();
            let resolved =
                id_snap
                    .authenticate_user_lookup(cert_user)
                    .and_then(|(uid, _, _, _, _, _)| {
                        resolve_login_session(&id_snap, &rsnap, uid, aux.requested_ns.as_deref())
                            .ok()
                    });
            let Some((new_tid, cache)) = resolved else {
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidPassword,
                    "authentication failed",
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            };
            if slot.admitted && slot.tenant_id != new_tid {
                ctx.admission.release_connection(slot.tenant_id);
                if let Err(adm_err) = ctx.admission.admit_connection(new_tid) {
                    slot.admitted = false;
                    adm_err.write_error_response(&mut slot.write_buf);
                    aux.closing = true;
                    return;
                }
                slot.tenant_id = new_tid;
            }
            slot.identity = cache;
            let (auth_sess, _) = AuthSession::start(AuthCredential::Trust, &mut slot.write_buf);
            slot.auth = auth_sess;
            finish_authentication(slot);
            return;
        }
    }

    let cred = match &ctx.cfg.auth {
        AuthMode::Trust => {
            slot.identity = SessionIdentityCache::root(ctx.identity.epoch());
            AuthCredential::Trust
        }
        AuthMode::Cleartext { user, password } => {
            if !user.is_empty() && slot.user != *user {
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidAuthorizationSpecification,
                    &format!("role '{}' does not exist", slot.user),
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            }
            slot.identity = SessionIdentityCache::root(ctx.identity.epoch());
            AuthCredential::Cleartext(password.clone())
        }
        AuthMode::ScramSha256 { user, creds } => {
            if !user.is_empty() && slot.user != *user {
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidAuthorizationSpecification,
                    &format!("role '{}' does not exist", slot.user),
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            }
            slot.identity = SessionIdentityCache::root(ctx.identity.epoch());
            AuthCredential::ScramSha256(creds.clone())
        }
        AuthMode::Identity { .. } => {
            let now_ms = CoreClock::wall_ms();
            if let Err(e) = ctx
                .rate_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_allowed(&slot.user, slot.peer_ip, now_ms)
            {
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidPassword,
                    &e.to_string(),
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            }
            let id_snap = ctx.identity.snapshot_guard();
            let Some((user_id, _, _, _, _, scram)) = id_snap.authenticate_user_lookup(&slot.user)
            else {
                ctx.rate_limiter
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure(&slot.user, slot.peer_ip, now_ms);
                encode_error_response(
                    "FATAL",
                    SqlState::InvalidPassword,
                    "authentication failed",
                    None,
                    &mut slot.write_buf,
                );
                aux.closing = true;
                return;
            };
            let creds = ScramCredentials::from_identity_record(scram);
            aux.pending_user = Some((user_id, slot.user.clone()));
            AuthCredential::ScramSha256(creds)
        }
    };

    let (auth_sess, outcome) = AuthSession::start(cred, &mut slot.write_buf);
    slot.auth = auth_sess;
    if outcome == AuthOutcome::Authenticated {
        finish_authentication(slot);
    } else {
        slot.state = ConnState::Auth;
    }
}

fn finish_authentication(slot: &mut ConnSlot) {
    let superuser = if slot.identity.role_id == RoleId::ROOT_ROLE_ID {
        "on"
    } else {
        "off"
    };
    encode_parameter_status("server_version", "16.0 (Zenon 0.1.0)", &mut slot.write_buf);
    encode_parameter_status("server_encoding", "UTF8", &mut slot.write_buf);
    encode_parameter_status("client_encoding", "UTF8", &mut slot.write_buf);
    encode_parameter_status("standard_conforming_strings", "on", &mut slot.write_buf);
    encode_parameter_status("DateStyle", "ISO, MDY", &mut slot.write_buf);
    encode_parameter_status("TimeZone", "UTC", &mut slot.write_buf);
    encode_parameter_status("integer_datetimes", "on", &mut slot.write_buf);
    encode_parameter_status("is_superuser", superuser, &mut slot.write_buf);
    encode_backend_key_data(
        slot.cancel_key.process_id,
        slot.cancel_key.secret_key,
        &mut slot.write_buf,
    );
    encode_ready_for_query(TxStatus::Idle, &mut slot.write_buf);
    slot.state = ConnState::Idle;
}
