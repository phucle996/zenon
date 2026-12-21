use zenon_core::{NamespaceId, SpscRing};
use zenon_identity::SessionIdentityCache;
use zenon_transport::{
    NativeFlags, NativeFrameHeader, NativeOp, ZNW1_HEADER_SIZE, ZNW1_MAGIC, ZNW1_MAX_FRAME_BYTES,
    ZNW1_MAX_PAYLOAD, decode_znw1_frame,
};
use zenon_worker::IsolatedWorkerArena;

use crate::engine::wal_writer::{ReplyMeta, WriteReply, WriteReq};
use crate::ingress::{ConnHandle, WorkerCtx, push_to_writer_ring};

use super::auth::{
    handle_auth_password, handle_auth_scram_continue, handle_auth_scram_start, handle_hello,
};
use super::dispatch::{dispatch_native_sql, handle_exec_prepared, handle_prepare};
use super::wire::{send_error_resp, send_exec_result, send_ok_ack, send_zenon_error};
use super::{
    ActiveNativeTx, NativeConn, NativeConnIo, NativeConnSlab, TlsHandshakeStep,
    advance_tls_handshake, flush_native_conn, read_native_io, send_topology_hint,
};

pub(in crate::ingress) fn close_native_connection(
    handle: ConnHandle,
    native_slab: &mut NativeConnSlab,
    to_writer: &SpscRing<WriteReq>,
) -> bool {
    let Some(mut conn) = native_slab.take_release(handle) else {
        return false;
    };
    let mut sent_abort = false;
    for (_, active_tx) in conn.active_txs.drain() {
        push_to_writer_ring(
            to_writer,
            WriteReq::AbortTx {
                tx_id: active_tx.engine_tx_id,
            },
        );
        sent_abort = true;
    }
    sent_abort
}

pub(in crate::ingress) fn drive_native_connection(
    handle: ConnHandle,
    revents: i16,
    native_slab: &mut NativeConnSlab,
    worker_arena: &mut IsolatedWorkerArena,
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    if (revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
        return true;
    }

    let is_handshaking = matches!(
        native_slab.get(handle).map(|c| &c.io),
        Some(NativeConnIo::TlsHandshaking { .. })
    );
    if is_handshaking {
        match advance_tls_handshake(handle, native_slab, ctx) {
            TlsHandshakeStep::Pending => return false,
            TlsHandshakeStep::Close => return true,
            TlsHandshakeStep::Ready => {}
        }
    }

    let Some(conn) = native_slab.get_mut(handle) else {
        return true;
    };

    let mut peer_eof = false;
    if is_handshaking || (revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
        let recv_slot = worker_arena.slot_mut(1).expect("native recv slot 1");
        match read_native_io(&mut conn.io, recv_slot, &mut conn.read_buf) {
            Ok(eof) => peer_eof = eof,
            Err(()) => return true,
        }
    }

    if !conn.closing && !conn.awaiting_writer {
        let frame_slot = worker_arena.slot_mut(0).expect("native frame slot 0");
        if process_native_frames(handle, conn, frame_slot, payload_scratch, ctx) {
            return true;
        }
    }

    if flush_native_conn(conn).is_err() {
        return true;
    }

    if conn.closing && !conn.awaiting_writer && !conn.has_pending_write() {
        return true;
    }

    peer_eof
        && !conn.awaiting_writer
        && conn.pending_batch.is_empty()
        && conn.unread().is_empty()
        && !conn.has_pending_write()
}

pub(in crate::ingress) fn handle_native_writer_reply(
    reply: WriteReply,
    native_slab: &mut NativeConnSlab,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    let ReplyMeta {
        stream_id,
        ns_id,
        req_tx_id,
        op,
        req_flags,
        use_crc,
    } = reply.meta;
    let Some(conn) = native_slab.get_mut(reply.handle) else {
        if let Some(tx_id) = reply.conn_tx {
            push_to_writer_ring(ctx.to_writer, WriteReq::AbortTx { tx_id });
            ctx.pushed_to_writer = true;
        }
        return false;
    };
    conn.awaiting_writer = false;

    let mut close_now = false;
    let topo_snap = ctx.topology_watch.current();
    let id_epoch = ctx.identity.epoch();
    if conn.authenticated
        && (conn.last_topology_epoch != topo_snap.epoch.0 || conn.last_identity_epoch != id_epoch)
    {
        close_now =
            send_topology_hint(conn, &topo_snap, id_epoch, frame_slot, payload_scratch, ctx);
    }

    if !close_now {
        let crc_flag = if use_crc { NativeFlags::CRC32C } else { 0 };
        match NativeOp::from_u8(op) {
            Some(NativeOp::BeginTx) => match reply.result {
                Ok(_) => {
                    if let Some(engine_tx_id) = reply.conn_tx {
                        let wire_tx_id = conn.next_tx_id;
                        conn.next_tx_id = conn.next_tx_id.wrapping_add(1).max(1);
                        let tx_ns = if ns_id != 0 {
                            NamespaceId(ns_id)
                        } else {
                            conn.ns_id
                        };
                        conn.active_txs.insert(
                            wire_tx_id,
                            ActiveNativeTx {
                                engine_tx_id,
                                ns_id: tx_ns,
                            },
                        );
                        close_now = send_ok_ack(
                            conn,
                            stream_id,
                            ns_id,
                            wire_tx_id,
                            0,
                            "BEGIN",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                    } else {
                        close_now = send_error_resp(
                            conn,
                            stream_id,
                            ns_id,
                            0,
                            *b"XX000",
                            500,
                            "failed to allocate transaction handle",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                    }
                }
                Err(e) => {
                    close_now = send_zenon_error(
                        conn,
                        stream_id,
                        ns_id,
                        0,
                        &e,
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    );
                }
            },
            Some(NativeOp::CommitTx) => {
                conn.active_txs.remove(&req_tx_id);
                match reply.result {
                    Ok(_) => {
                        close_now = send_ok_ack(
                            conn,
                            stream_id,
                            ns_id,
                            req_tx_id,
                            0,
                            "COMMIT",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                    }
                    Err(e) => {
                        close_now = send_zenon_error(
                            conn,
                            stream_id,
                            ns_id,
                            req_tx_id,
                            &e,
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                    }
                }
            }
            Some(NativeOp::RollbackTx) => {
                conn.active_txs.remove(&req_tx_id);
                match reply.result {
                    Ok(_) => {
                        close_now = send_ok_ack(
                            conn,
                            stream_id,
                            ns_id,
                            req_tx_id,
                            0,
                            "ROLLBACK",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                    }
                    Err(e) => {
                        close_now = send_zenon_error(
                            conn,
                            stream_id,
                            ns_id,
                            req_tx_id,
                            &e,
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                    }
                }
            }
            _ => match reply.result {
                Ok(exec) => {
                    if req_tx_id != 0 && reply.conn_tx.is_none() {
                        conn.active_txs.remove(&req_tx_id);
                    }
                    close_now = send_exec_result(
                        conn,
                        stream_id,
                        ns_id,
                        req_tx_id,
                        req_flags,
                        crc_flag,
                        &exec,
                        frame_slot,
                        payload_scratch,
                    );
                }
                Err(e) => {
                    if req_tx_id != 0 && (!reply.tx_still_pending || reply.conn_tx.is_none()) {
                        conn.active_txs.remove(&req_tx_id);
                    }
                    close_now = send_zenon_error(
                        conn,
                        stream_id,
                        ns_id,
                        req_tx_id,
                        &e,
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    );
                }
            },
        }
    }

    if close_now {
        conn.closing = true;
        return true;
    }

    if !conn.closing
        && !conn.awaiting_writer
        && process_native_frames(reply.handle, conn, frame_slot, payload_scratch, ctx)
    {
        conn.closing = true;
        return true;
    }

    if flush_native_conn(conn).is_err() {
        conn.closing = true;
        return true;
    }
    false
}

fn process_native_frames(
    handle: ConnHandle,
    conn: &mut NativeConn,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    loop {
        if conn.closing || conn.awaiting_writer {
            return false;
        }

        if let Some(sub_frame) = conn.pending_batch.pop_front() {
            let (hdr, payload) = match decode_znw1_frame(&sub_frame) {
                Ok(pair) => pair,
                Err(e) => {
                    let crc_flag = conn.crc_flag();
                    let _ = send_error_resp(
                        conn,
                        0,
                        conn.ns_id.0,
                        0,
                        *b"08P01",
                        400,
                        &e.to_string(),
                        crc_flag,
                        frame_slot,
                        payload_scratch,
                    );
                    conn.closing = true;
                    return false;
                }
            };
            let (close_now, dispatched) = handle_single_frame(
                handle,
                conn,
                hdr,
                payload,
                true,
                frame_slot,
                payload_scratch,
                ctx,
            );
            if close_now {
                return true;
            }
            if dispatched {
                conn.awaiting_writer = true;
                return false;
            }
            continue;
        }

        let unread = conn.unread();
        if unread.len() < ZNW1_HEADER_SIZE {
            return false;
        }
        let magic = u32::from_le_bytes([unread[0], unread[1], unread[2], unread[3]]);
        if magic != ZNW1_MAGIC {
            let crc_flag = conn.crc_flag();
            let _ = send_error_resp(
                conn,
                0,
                conn.ns_id.0,
                0,
                *b"08P01",
                400,
                &format!("invalid znw1 magic: 0x{magic:08X}"),
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            conn.closing = true;
            return false;
        }
        let payload_len =
            u32::from_le_bytes([unread[24], unread[25], unread[26], unread[27]]) as usize;
        if payload_len > ZNW1_MAX_PAYLOAD {
            let crc_flag = conn.crc_flag();
            let _ = send_error_resp(
                conn,
                0,
                conn.ns_id.0,
                0,
                *b"08P01",
                400,
                "znw1 payload exceeds max 32 KiB frame limit",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            conn.closing = true;
            return false;
        }
        let frame_len = ZNW1_HEADER_SIZE + payload_len;
        if unread.len() < frame_len {
            return false;
        }

        let raw_copy = unread[..frame_len].to_vec();
        conn.consume_read(frame_len);
        let (hdr, payload) = match decode_znw1_frame(&raw_copy) {
            Ok(pair) => pair,
            Err(e) => {
                let crc_flag = conn.crc_flag();
                let _ = send_error_resp(
                    conn,
                    0,
                    conn.ns_id.0,
                    0,
                    *b"08P01",
                    400,
                    &e.to_string(),
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
                conn.closing = true;
                return false;
            }
        };

        let (close_now, dispatched) = handle_single_frame(
            handle,
            conn,
            hdr,
            payload,
            false,
            frame_slot,
            payload_scratch,
            ctx,
        );
        if close_now {
            return true;
        }
        if dispatched {
            conn.awaiting_writer = true;
            return false;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_single_frame(
    handle: ConnHandle,
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    in_batch: bool,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> (bool, bool) {
    let Some(op) = NativeOp::from_u8(hdr.op) else {
        let crc_flag = conn.crc_flag();
        let close = send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"08P01",
            400,
            "unknown znw1 opcode",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
        return (close, false);
    };

    if let Some(client_tls) = &ctx.cfg.client_tls
        && client_tls.check_tls_session(&mut conn.tls_meta).is_err()
    {
        ctx.forward_pool
            .on_identity_epoch_change(ctx.identity.epoch(), Some(conn.identity.tenant_id));
        let crc_flag = conn.crc_flag();
        let close = send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"28P01",
            401,
            "certificate revoked",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
        conn.closing = true;
        return (close, false);
    }

    match op {
        NativeOp::Hello => {
            let close = handle_hello(conn, hdr, payload, frame_slot, payload_scratch, ctx);
            (close, false)
        }
        NativeOp::AuthPassword => {
            let close = handle_auth_password(conn, hdr, payload, frame_slot, payload_scratch, ctx);
            (close, false)
        }
        NativeOp::AuthScramStart => {
            let close =
                handle_auth_scram_start(conn, hdr, payload, frame_slot, payload_scratch, ctx);
            (close, false)
        }
        NativeOp::AuthScramContinue => {
            let close =
                handle_auth_scram_continue(conn, hdr, payload, frame_slot, payload_scratch, ctx);
            (close, false)
        }
        NativeOp::Ping => {
            let crc_flag = conn.crc_flag();
            let close = send_ok_ack(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                0,
                "PONG",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            (close, false)
        }
        NativeOp::CreditAck => {
            let delta = if payload.len() >= 4 {
                u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
            } else {
                64
            };
            conn.stream_credits = conn.stream_credits.saturating_add(delta);
            (false, false)
        }
        NativeOp::Close => {
            conn.closing = true;
            (false, false)
        }
        NativeOp::BatchExec => {
            if in_batch {
                let crc_flag = conn.crc_flag();
                let close = send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    hdr.tx_id,
                    *b"08P01",
                    400,
                    "nested BatchExec is not permitted",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
                return (close, false);
            }
            let close = handle_batch_exec(conn, hdr, payload, frame_slot, payload_scratch);
            (close, false)
        }
        NativeOp::Query
        | NativeOp::Prepare
        | NativeOp::ExecPrepared
        | NativeOp::BeginTx
        | NativeOp::CommitTx
        | NativeOp::RollbackTx => {
            let (target_ns, req_identity) =
                match validate_authed_request(conn, hdr, frame_slot, payload_scratch, ctx) {
                    Ok(pair) => pair,
                    Err(close) => return (close, false),
                };
            match op {
                NativeOp::Query => {
                    let Ok(sql) = std::str::from_utf8(payload) else {
                        let crc_flag = conn.crc_flag();
                        let close = send_error_resp(
                            conn,
                            hdr.stream_id,
                            hdr.ns_id,
                            hdr.tx_id,
                            *b"22021",
                            400,
                            "invalid UTF-8 SQL payload",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                        return (close, false);
                    };
                    dispatch_native_sql(
                        handle,
                        conn,
                        hdr,
                        target_ns,
                        req_identity,
                        sql,
                        Vec::new(),
                        frame_slot,
                        payload_scratch,
                        ctx,
                    )
                }
                NativeOp::Prepare => {
                    let close = handle_prepare(
                        conn,
                        hdr,
                        target_ns,
                        req_identity,
                        payload,
                        frame_slot,
                        payload_scratch,
                        ctx,
                    );
                    (close, false)
                }
                NativeOp::ExecPrepared => handle_exec_prepared(
                    handle,
                    conn,
                    hdr,
                    target_ns,
                    req_identity,
                    payload,
                    frame_slot,
                    payload_scratch,
                    ctx,
                ),
                NativeOp::BeginTx => {
                    push_to_writer_ring(
                        ctx.to_writer,
                        WriteReq::Exec {
                            worker_id: ctx.worker_id,
                            handle,
                            ns_id: target_ns,
                            conn_tx: None,
                            sql: String::from("BEGIN"),
                            params: Vec::new(),
                            meta: ReplyMeta {
                                stream_id: hdr.stream_id,
                                ns_id: hdr.ns_id,
                                req_tx_id: 0,
                                op: NativeOp::BeginTx as u8,
                                req_flags: hdr.flags,
                                use_crc: conn.use_crc,
                            },
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, true)
                }
                NativeOp::CommitTx => {
                    let Some(active) = conn.active_txs.get(&hdr.tx_id) else {
                        let crc_flag = conn.crc_flag();
                        let close = send_error_resp(
                            conn,
                            hdr.stream_id,
                            hdr.ns_id,
                            hdr.tx_id,
                            *b"25P01",
                            400,
                            "no active transaction for tx_id",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                        return (close, false);
                    };
                    push_to_writer_ring(
                        ctx.to_writer,
                        WriteReq::Exec {
                            worker_id: ctx.worker_id,
                            handle,
                            ns_id: active.ns_id,
                            conn_tx: Some(active.engine_tx_id),
                            sql: String::from("COMMIT"),
                            params: Vec::new(),
                            meta: ReplyMeta {
                                stream_id: hdr.stream_id,
                                ns_id: hdr.ns_id,
                                req_tx_id: hdr.tx_id,
                                op: NativeOp::CommitTx as u8,
                                req_flags: hdr.flags,
                                use_crc: conn.use_crc,
                            },
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, true)
                }
                NativeOp::RollbackTx => {
                    let Some(active) = conn.active_txs.get(&hdr.tx_id) else {
                        let crc_flag = conn.crc_flag();
                        let close = send_error_resp(
                            conn,
                            hdr.stream_id,
                            hdr.ns_id,
                            hdr.tx_id,
                            *b"25P01",
                            400,
                            "no active transaction for tx_id",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                        return (close, false);
                    };
                    push_to_writer_ring(
                        ctx.to_writer,
                        WriteReq::Exec {
                            worker_id: ctx.worker_id,
                            handle,
                            ns_id: active.ns_id,
                            conn_tx: Some(active.engine_tx_id),
                            sql: String::from("ROLLBACK"),
                            params: Vec::new(),
                            meta: ReplyMeta {
                                stream_id: hdr.stream_id,
                                ns_id: hdr.ns_id,
                                req_tx_id: hdr.tx_id,
                                op: NativeOp::RollbackTx as u8,
                                req_flags: hdr.flags,
                                use_crc: conn.use_crc,
                            },
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, true)
                }
                _ => (false, false),
            }
        }
        NativeOp::ChunkData | NativeOp::TopologyHint | NativeOp::OkAck | NativeOp::ErrorResp => {
            let crc_flag = conn.crc_flag();
            let close = send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"08P01",
                400,
                "unexpected server-only znw1 opcode from client",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
            (close, false)
        }
    }
}

fn handle_batch_exec(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    payload: &[u8],
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
) -> bool {
    let crc_flag = conn.crc_flag();
    if payload.is_empty() {
        return send_ok_ack(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            0,
            "BATCH 0",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
    }
    let mut cursor = 0usize;
    let mut frames: Vec<Vec<u8>> = Vec::new();
    while cursor < payload.len() {
        if cursor + 4 > payload.len() {
            return send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"08P01",
                400,
                "truncated BatchExec sub-frame length",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
        let sub_len = u32::from_le_bytes(payload[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        if !(ZNW1_HEADER_SIZE..=ZNW1_MAX_FRAME_BYTES).contains(&sub_len)
            || cursor + sub_len > payload.len()
        {
            return send_error_resp(
                conn,
                hdr.stream_id,
                hdr.ns_id,
                hdr.tx_id,
                *b"08P01",
                400,
                "invalid BatchExec sub-frame bounds",
                crc_flag,
                frame_slot,
                payload_scratch,
            );
        }
        frames.push(payload[cursor..cursor + sub_len].to_vec());
        cursor += sub_len;
    }
    for f in frames.into_iter().rev() {
        conn.pending_batch.push_front(f);
    }
    false
}

fn validate_authed_request(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    ctx: &WorkerCtx<'_>,
) -> std::result::Result<(NamespaceId, SessionIdentityCache), bool> {
    let crc_flag = conn.crc_flag();
    if !conn.authenticated {
        let close = send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"28P01",
            401,
            "authentication required",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
        return Err(close);
    }

    let topo_snap = ctx.topology_watch.current();
    let id_epoch = ctx.identity.epoch();
    if (conn.last_topology_epoch != topo_snap.epoch.0 || conn.last_identity_epoch != id_epoch)
        && send_topology_hint(conn, &topo_snap, id_epoch, frame_slot, payload_scratch, ctx)
    {
        return Err(true);
    }

    let enforce = ctx.cfg.auth.is_identity();
    if hdr.ns_id == 0 || hdr.ns_id == conn.ns_id.0 {
        if enforce {
            let id_snap = ctx.identity.snapshot_guard();
            if conn.identity.cached_epoch != id_snap.epoch {
                match id_snap.refresh_session_for_namespace(conn.identity.user_id, conn.ns_id.0) {
                    Ok(refreshed) => conn.identity = refreshed,
                    Err(_) => {
                        ctx.forward_pool
                            .on_identity_epoch_change(id_snap.epoch, Some(conn.ns_id.0));
                        conn.closing = true;
                        let close = send_error_resp(
                            conn,
                            hdr.stream_id,
                            hdr.ns_id,
                            hdr.tx_id,
                            *b"28P01",
                            401,
                            "session revoked",
                            crc_flag,
                            frame_slot,
                            payload_scratch,
                        );
                        return Err(close);
                    }
                }
            }
        }
        return Ok((conn.ns_id, conn.identity));
    }

    let rsnap = ctx.read_snapshot.load();
    if !rsnap.namespaces.iter().any(|n| n.ns_id == hdr.ns_id) {
        let close = send_error_resp(
            conn,
            hdr.stream_id,
            hdr.ns_id,
            hdr.tx_id,
            *b"42P01",
            404,
            "namespace not found",
            crc_flag,
            frame_slot,
            payload_scratch,
        );
        return Err(close);
    }
    if enforce {
        let id_snap = ctx.identity.snapshot_guard();
        match id_snap.resolve_session_for_namespace(conn.identity.user_id, hdr.ns_id) {
            Ok(ns_cache) => Ok((NamespaceId(hdr.ns_id), ns_cache)),
            Err(_) => {
                let close = send_error_resp(
                    conn,
                    hdr.stream_id,
                    hdr.ns_id,
                    hdr.tx_id,
                    *b"28P01",
                    401,
                    "namespace access denied",
                    crc_flag,
                    frame_slot,
                    payload_scratch,
                );
                Err(close)
            }
        }
    } else {
        Ok((NamespaceId(hdr.ns_id), conn.identity))
    }
}
