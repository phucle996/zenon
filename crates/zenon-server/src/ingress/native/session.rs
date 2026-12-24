use zenon_core::{CoreClock, Lsn, NamespaceId, SpscRing, TxId};
use zenon_identity::SessionIdentityCache;
use zenon_lock::WaiterId;
use zenon_stream::{
    ConnStreamTarget, ListenOpenReq, StageNotifyReq, WatchOpenReq, WatchOpenStatus, WireListenOpen,
    WireNotifySend, WireWatchAck, WireWatchOpen,
};
use zenon_transport::{
    BoxAckReq, BoxPushReq, BoxWatchCloseReq, BoxWatchOpenReq, LockAcquireReq, LockCancelReq,
    LockReleaseReq, NativeFlags, NativeFrameHeader, NativeOp, ZNW1_HEADER_SIZE, ZNW1_MAGIC,
    ZNW1_MAX_FRAME_BYTES, ZNW1_MAX_PAYLOAD, decode_znw1_frame,
};
use zenon_worker::IsolatedWorkerArena;

use crate::ingress::epoll::WorkerEpoll;
use crate::ingress::{ConnHandle, WorkerCtx, push_to_writer_ring};
use crate::runtime::stream_hub::{StreamHub, StreamPushMsg, session_key_for_conn};
use crate::runtime::writer::{ReplyMeta, WriteReply, WriteReq};

use super::auth::{
    handle_auth_password, handle_auth_scram_continue, handle_auth_scram_start, handle_hello,
};
use super::dispatch::{AuthedRequest, dispatch_native_sql, handle_exec_prepared, handle_prepare};
use super::wire::{
    FrameBufs, WireHeader, send_error_resp, send_exec_result, send_ok_ack, send_zenon_error,
    send_znw1_frame,
};
use super::{
    ActiveNativeTx, NativeConn, NativeConnIo, NativeConnSlab, TlsHandshakeStep,
    advance_tls_handshake, flush_native_conn, read_native_io, send_topology_hint,
};

#[derive(Clone, Copy)]
struct FrameDispatch<'a> {
    handle: ConnHandle,
    hdr: NativeFrameHeader,
    payload: &'a [u8],
    in_batch: bool,
}

pub(in crate::ingress) fn deliver_stream_push(
    push: StreamPushMsg,
    native_slab: &mut NativeConnSlab,
    epoll: Option<&WorkerEpoll>,
    frame_slot: &mut [u8],
) -> bool {
    let Some(conn) = native_slab.get_mut(push.handle) else {
        return false;
    };
    let flags = push.flags | conn.crc_flag();
    let hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id: push.stream_id,
        ns_id: push.ns_id,
        op: push.op as u8,
        flags,
        bucket_id: push.bucket_id,
        tx_id: push.tx_id,
        payload_len: push.payload.len() as u32,
        crc32c: 0,
    };
    let close = send_znw1_frame(conn, &hdr, &push.payload, frame_slot)
        || (!conn.is_uring_mode() && flush_native_conn(conn).is_err());
    if close {
        conn.set_closing(true);
    }
    native_slab.sync_epoll(push.handle, epoll);
    close
}

pub(in crate::ingress) fn close_native_connection(
    worker_id: usize,
    handle: ConnHandle,
    native_slab: &mut NativeConnSlab,
    epoll: Option<&WorkerEpoll>,
    to_writer: &SpscRing<WriteReq>,
    stream_hub: &StreamHub,
) -> bool {
    let Some(mut conn) = native_slab.take_release(handle) else {
        return false;
    };
    if let Some(ep) = epoll {
        ep.del(conn.io.as_raw_fd());
    }
    let now_ns = CoreClock::coarse_ns();
    stream_hub.detach_connection(conn.session_id, now_ns);
    let mut sent_abort = false;
    if conn.is_authenticated() {
        push_to_writer_ring(
            to_writer,
            WriteReq::ConnClosed {
                worker_id,
                handle,
                ns_id: conn.ns_id,
                producer: conn.cold.producer_id,
                now_ns,
            },
        );
        sent_abort = true;
    }
    for (_, active_tx) in conn.cold.active_txs.drain() {
        stream_hub.notify_rollback_tx(active_tx.engine_tx_id);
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

#[inline]
fn register_authed_producer(handle: ConnHandle, conn: &NativeConn, ctx: &mut WorkerCtx<'_>) {
    ctx.stream_hub.register_producer_conn(
        conn.ns_id,
        conn.cold.producer_id,
        ctx.worker_id,
        handle,
        conn.session_id,
    );
    push_to_writer_ring(
        ctx.to_writer,
        WriteReq::ProducerConnect {
            ns_id: conn.ns_id,
            producer: conn.cold.producer_id,
        },
    );
    ctx.pushed_to_writer = true;
}

pub(in crate::ingress) fn drive_native_connection(
    handle: ConnHandle,
    epoll_events: u32,
    native_slab: &mut NativeConnSlab,
    worker_arena: &mut IsolatedWorkerArena,
    payload_scratch: &mut Vec<u8>,
    frame_copy_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    if (epoll_events & (libc::EPOLLERR as u32)) != 0 {
        return true;
    }

    let is_handshaking = matches!(
        native_slab.get(handle).map(|c| &c.io),
        Some(NativeConnIo::TlsHandshaking { .. })
    );
    if is_handshaking {
        match advance_tls_handshake(handle, native_slab, ctx) {
            TlsHandshakeStep::Pending => {
                native_slab.sync_epoll(handle, ctx.epoll);
                return false;
            }
            TlsHandshakeStep::Close => return true,
            TlsHandshakeStep::Ready => {}
        }
    }

    let Some(conn) = native_slab.get_mut(handle) else {
        return true;
    };

    let mut peer_eof = false;
    if is_handshaking
        || (epoll_events & (libc::EPOLLIN | libc::EPOLLHUP | libc::EPOLLRDHUP) as u32) != 0
    {
        let recv_slot = worker_arena.slot_mut(1).expect("native recv slot 1");
        match read_native_io(&mut conn.io, recv_slot, &mut conn.read_buf) {
            Ok(eof) => peer_eof = eof,
            Err(()) => return true,
        }
    }

    if !conn.is_closing() && !conn.is_awaiting_writer() {
        let frame_slot = worker_arena.slot_mut(0).expect("native frame slot 0");
        if process_native_frames(
            handle,
            conn,
            frame_slot,
            payload_scratch,
            frame_copy_scratch,
            ctx,
        ) {
            conn.set_closing(true);
            native_slab.sync_epoll(handle, ctx.epoll);
            return true;
        }
    }

    if (conn.has_pending_write() || conn.io.is_tls()) && flush_native_conn(conn).is_err() {
        conn.set_closing(true);
        native_slab.sync_epoll(handle, ctx.epoll);
        return true;
    }

    let close_now = (conn.is_closing() && !conn.is_awaiting_writer() && !conn.has_pending_write())
        || (peer_eof
            && !conn.is_awaiting_writer()
            && !conn.has_pending_batch()
            && conn.unread().is_empty()
            && !conn.has_pending_write());
    native_slab.sync_epoll(handle, ctx.epoll);
    close_now
}

pub(in crate::ingress) fn handle_native_writer_reply(
    reply: WriteReply,
    native_slab: &mut NativeConnSlab,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    frame_copy_scratch: &mut Vec<u8>,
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
    conn.set_awaiting_writer(false);

    let mut close_now = false;
    let topo_snap = ctx.topology_watch.current();
    let id_epoch = ctx.identity.epoch();
    if conn.is_authenticated()
        && (conn.last_topology_epoch != topo_snap.epoch.0 || conn.last_identity_epoch != id_epoch)
    {
        close_now =
            send_topology_hint(conn, &topo_snap, id_epoch, frame_slot, payload_scratch, ctx);
    }

    if !close_now {
        let crc_flag = if use_crc { NativeFlags::CRC32C } else { 0 };
        let mut bufs = FrameBufs {
            frame_slot,
            payload_scratch,
        };
        let req_target = WireHeader {
            stream_id,
            ns_id,
            tx_id: req_tx_id,
            crc_flag,
        };
        let zero_target = WireHeader {
            tx_id: 0,
            ..req_target
        };
        match NativeOp::from_u8(op) {
            Some(NativeOp::BeginTx) => match reply.result {
                Ok(_) => {
                    if let Some(engine_tx_id) = reply.conn_tx {
                        let wire_tx_id = conn.cold.next_tx_id;
                        conn.cold.next_tx_id = conn.cold.next_tx_id.wrapping_add(1).max(1);
                        let tx_ns = if ns_id != 0 {
                            NamespaceId(ns_id)
                        } else {
                            conn.ns_id
                        };
                        conn.cold.active_txs.insert(
                            wire_tx_id,
                            ActiveNativeTx {
                                engine_tx_id,
                                ns_id: tx_ns,
                            },
                        );
                        let begin_target = WireHeader {
                            tx_id: wire_tx_id,
                            ..req_target
                        };
                        close_now = send_ok_ack(conn, begin_target, 0, "BEGIN", &mut bufs);
                    } else {
                        close_now = send_error_resp(
                            conn,
                            zero_target,
                            *b"XX000",
                            500,
                            "failed to allocate transaction handle",
                            &mut bufs,
                        );
                    }
                }
                Err(e) => {
                    close_now = send_zenon_error(conn, zero_target, &e, &mut bufs);
                }
            },
            Some(NativeOp::CommitTx) => {
                let removed = conn.cold.active_txs.remove(&req_tx_id);
                match reply.result {
                    Ok(_) => {
                        if let Some(active) = removed {
                            let id_snap = ctx.identity.snapshot_guard();
                            ctx.stream_hub.notify_commit_tx(
                                active.engine_tx_id,
                                Lsn(0),
                                CoreClock::wall_ns(),
                                &id_snap,
                            );
                        }
                        close_now = send_ok_ack(conn, req_target, 0, "COMMIT", &mut bufs);
                    }
                    Err(e) => {
                        if let Some(active) = removed {
                            ctx.stream_hub.notify_rollback_tx(active.engine_tx_id);
                        }
                        close_now = send_zenon_error(conn, req_target, &e, &mut bufs);
                    }
                }
            }
            Some(NativeOp::RollbackTx) => {
                if let Some(active) = conn.cold.active_txs.remove(&req_tx_id) {
                    ctx.stream_hub.notify_rollback_tx(active.engine_tx_id);
                }
                match reply.result {
                    Ok(_) => {
                        close_now = send_ok_ack(conn, req_target, 0, "ROLLBACK", &mut bufs);
                    }
                    Err(e) => {
                        close_now = send_zenon_error(conn, req_target, &e, &mut bufs);
                    }
                }
            }
            _ => match reply.result {
                Ok(exec) => {
                    if req_tx_id != 0 && reply.conn_tx.is_none() {
                        conn.cold.active_txs.remove(&req_tx_id);
                    }
                    close_now = send_exec_result(conn, req_target, req_flags, &exec, &mut bufs);
                }
                Err(e) => {
                    if req_tx_id != 0 && (!reply.tx_still_pending || reply.conn_tx.is_none()) {
                        conn.cold.active_txs.remove(&req_tx_id);
                    }
                    close_now = send_zenon_error(conn, req_target, &e, &mut bufs);
                }
            },
        }
    }

    if close_now {
        conn.set_closing(true);
        native_slab.sync_epoll(reply.handle, ctx.epoll);
        return true;
    }

    if !conn.is_closing()
        && !conn.is_awaiting_writer()
        && process_native_frames(
            reply.handle,
            conn,
            frame_slot,
            payload_scratch,
            frame_copy_scratch,
            ctx,
        )
    {
        conn.set_closing(true);
        native_slab.sync_epoll(reply.handle, ctx.epoll);
        return true;
    }

    if !conn.is_uring_mode()
        && (conn.has_pending_write() || conn.io.is_tls())
        && flush_native_conn(conn).is_err()
    {
        conn.set_closing(true);
        native_slab.sync_epoll(reply.handle, ctx.epoll);
        return true;
    }
    native_slab.sync_epoll(reply.handle, ctx.epoll);
    false
}

pub(in crate::ingress) fn process_native_frames(
    handle: ConnHandle,
    conn: &mut NativeConn,
    frame_slot: &mut [u8],
    payload_scratch: &mut Vec<u8>,
    frame_copy_scratch: &mut Vec<u8>,
    ctx: &mut WorkerCtx<'_>,
) -> bool {
    let mut bufs = FrameBufs {
        frame_slot,
        payload_scratch,
    };
    loop {
        if conn.is_closing() || conn.is_awaiting_writer() {
            return false;
        }

        if conn.has_pending_batch() {
            if let Some(sub_frame) = conn.cold.pending_batch.pop_front() {
                conn.set_has_pending_batch(!conn.cold.pending_batch.is_empty());
                let (hdr, payload) = match decode_znw1_frame(&sub_frame) {
                    Ok(pair) => pair,
                    Err(e) => {
                        let target = WireHeader {
                            stream_id: 0,
                            ns_id: conn.ns_id.0,
                            tx_id: 0,
                            crc_flag: conn.crc_flag(),
                        };
                        let _ = send_error_resp(
                            conn,
                            target,
                            *b"08P01",
                            400,
                            &e.to_string(),
                            &mut bufs,
                        );
                        conn.set_closing(true);
                        return false;
                    }
                };
                let frame = FrameDispatch {
                    handle,
                    hdr,
                    payload,
                    in_batch: true,
                };
                let (close_now, dispatched) = handle_single_frame(conn, frame, &mut bufs, ctx);
                if close_now {
                    return true;
                }
                if dispatched {
                    conn.set_awaiting_writer(true);
                    return false;
                }
                continue;
            }
            conn.set_has_pending_batch(false);
        }

        let unread = conn.unread();
        if unread.len() < ZNW1_HEADER_SIZE {
            return false;
        }
        let magic = u32::from_le_bytes([unread[0], unread[1], unread[2], unread[3]]);
        if magic != ZNW1_MAGIC {
            let target = WireHeader {
                stream_id: 0,
                ns_id: conn.ns_id.0,
                tx_id: 0,
                crc_flag: conn.crc_flag(),
            };
            let _ = send_error_resp(
                conn,
                target,
                *b"08P01",
                400,
                &format!("invalid znw1 magic: 0x{magic:08X}"),
                &mut bufs,
            );
            conn.set_closing(true);
            return false;
        }
        let payload_len =
            u32::from_le_bytes([unread[24], unread[25], unread[26], unread[27]]) as usize;
        if payload_len > ZNW1_MAX_PAYLOAD {
            let target = WireHeader {
                stream_id: 0,
                ns_id: conn.ns_id.0,
                tx_id: 0,
                crc_flag: conn.crc_flag(),
            };
            let _ = send_error_resp(
                conn,
                target,
                *b"08P01",
                400,
                "znw1 payload exceeds max 32 KiB frame limit",
                &mut bufs,
            );
            conn.set_closing(true);
            return false;
        }
        let frame_len = ZNW1_HEADER_SIZE + payload_len;
        if unread.len() < frame_len {
            return false;
        }

        frame_copy_scratch.clear();
        frame_copy_scratch.extend_from_slice(&unread[..frame_len]);
        conn.consume_read(frame_len);
        let (hdr, payload) = match decode_znw1_frame(frame_copy_scratch) {
            Ok(pair) => pair,
            Err(e) => {
                let target = WireHeader {
                    stream_id: 0,
                    ns_id: conn.ns_id.0,
                    tx_id: 0,
                    crc_flag: conn.crc_flag(),
                };
                let _ = send_error_resp(conn, target, *b"08P01", 400, &e.to_string(), &mut bufs);
                conn.set_closing(true);
                return false;
            }
        };

        let frame = FrameDispatch {
            handle,
            hdr,
            payload,
            in_batch: false,
        };
        let (close_now, dispatched) = handle_single_frame(conn, frame, &mut bufs, ctx);
        if close_now {
            return true;
        }
        if dispatched {
            conn.set_awaiting_writer(true);
            return false;
        }
    }
}

fn handle_single_frame(
    conn: &mut NativeConn,
    frame: FrameDispatch<'_>,
    bufs: &mut FrameBufs<'_>,
    ctx: &mut WorkerCtx<'_>,
) -> (bool, bool) {
    let FrameDispatch {
        handle,
        hdr,
        payload,
        in_batch,
    } = frame;
    let crc_flag = conn.crc_flag();
    let target = WireHeader {
        stream_id: hdr.stream_id,
        ns_id: hdr.ns_id,
        tx_id: hdr.tx_id,
        crc_flag,
    };
    let Some(op) = NativeOp::from_u8(hdr.op) else {
        let close = send_error_resp(conn, target, *b"08P01", 400, "unknown znw1 opcode", bufs);
        return (close, false);
    };

    if let Some(client_tls) = &ctx.cfg.client_tls
        && client_tls
            .check_tls_session(&mut conn.cold.tls_meta)
            .is_err()
    {
        ctx.forward_pool
            .on_identity_epoch_change(ctx.identity.epoch(), Some(conn.identity.tenant_id));
        let close = send_error_resp(conn, target, *b"28P01", 401, "certificate revoked", bufs);
        conn.set_closing(true);
        return (close, false);
    }

    match op {
        NativeOp::Hello => {
            let was_authed = conn.is_authenticated();
            let close = handle_hello(
                conn,
                hdr,
                payload,
                bufs.frame_slot,
                bufs.payload_scratch,
                ctx,
            );
            if !was_authed && conn.is_authenticated() {
                register_authed_producer(handle, conn, ctx);
            }
            (close, false)
        }
        NativeOp::AuthPassword => {
            let was_authed = conn.is_authenticated();
            let close = handle_auth_password(
                conn,
                hdr,
                payload,
                bufs.frame_slot,
                bufs.payload_scratch,
                ctx,
            );
            if !was_authed && conn.is_authenticated() {
                register_authed_producer(handle, conn, ctx);
            }
            (close, false)
        }
        NativeOp::AuthScramStart => {
            let close = handle_auth_scram_start(
                conn,
                hdr,
                payload,
                bufs.frame_slot,
                bufs.payload_scratch,
                ctx,
            );
            (close, false)
        }
        NativeOp::AuthScramContinue => {
            let was_authed = conn.is_authenticated();
            let close = handle_auth_scram_continue(
                conn,
                hdr,
                payload,
                bufs.frame_slot,
                bufs.payload_scratch,
                ctx,
            );
            if !was_authed && conn.is_authenticated() {
                register_authed_producer(handle, conn, ctx);
            }
            (close, false)
        }
        NativeOp::Ping => {
            let close = send_ok_ack(conn, target, 0, "PONG", bufs);
            (close, false)
        }
        NativeOp::CreditAck => (false, false),
        NativeOp::Close => {
            conn.set_closing(true);
            (false, false)
        }
        NativeOp::BatchExec => {
            if in_batch {
                let close = send_error_resp(
                    conn,
                    target,
                    *b"08P01",
                    400,
                    "nested BatchExec is not permitted",
                    bufs,
                );
                return (close, false);
            }
            let close = handle_batch_exec(conn, target, payload, bufs);
            (close, false)
        }
        NativeOp::Query
        | NativeOp::Prepare
        | NativeOp::ExecPrepared
        | NativeOp::BeginTx
        | NativeOp::CommitTx
        | NativeOp::RollbackTx
        | NativeOp::WatchOpen
        | NativeOp::WatchAck
        | NativeOp::WatchClose
        | NativeOp::ListenOpen
        | NativeOp::NotifySend
        | NativeOp::ListenClose
        | NativeOp::LockAcquire
        | NativeOp::LockRelease
        | NativeOp::LockCancel
        | NativeOp::BoxPush
        | NativeOp::BoxWatchOpen
        | NativeOp::BoxAck
        | NativeOp::BoxWatchClose => {
            let (target_ns, req_identity) = match validate_authed_request(conn, hdr, bufs, ctx) {
                Ok(pair) => pair,
                Err(close) => return (close, false),
            };
            let req_ctx = AuthedRequest {
                hdr,
                target_ns,
                identity: req_identity,
            };
            match op {
                NativeOp::Query => {
                    let Ok(sql) = std::str::from_utf8(payload) else {
                        let close = send_error_resp(
                            conn,
                            target,
                            *b"22021",
                            400,
                            "invalid UTF-8 SQL payload",
                            bufs,
                        );
                        return (close, false);
                    };
                    dispatch_native_sql(handle, conn, req_ctx, sql, Vec::new(), bufs, ctx)
                }
                NativeOp::Prepare => {
                    let close = handle_prepare(conn, req_ctx, payload, bufs, ctx);
                    (close, false)
                }
                NativeOp::ExecPrepared => {
                    handle_exec_prepared(handle, conn, req_ctx, payload, bufs, ctx)
                }
                NativeOp::BeginTx => {
                    push_to_writer_ring(
                        ctx.to_writer,
                        WriteReq::Exec {
                            worker_id: ctx.worker_id,
                            handle,
                            ns_id: target_ns,
                            conn_tx: None,
                            producer: conn.cold.producer_id,
                            sql: String::from("BEGIN"),
                            params: Vec::new(),
                            meta: ReplyMeta {
                                stream_id: hdr.stream_id,
                                ns_id: hdr.ns_id,
                                req_tx_id: 0,
                                op: NativeOp::BeginTx as u8,
                                req_flags: hdr.flags,
                                use_crc: conn.use_crc(),
                            },
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, true)
                }
                NativeOp::CommitTx => {
                    let Some(active) = conn.cold.active_txs.get(&hdr.tx_id) else {
                        let close = send_error_resp(
                            conn,
                            target,
                            *b"25P01",
                            400,
                            "no active transaction for tx_id",
                            bufs,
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
                            producer: conn.cold.producer_id,
                            sql: String::from("COMMIT"),
                            params: Vec::new(),
                            meta: ReplyMeta {
                                stream_id: hdr.stream_id,
                                ns_id: hdr.ns_id,
                                req_tx_id: hdr.tx_id,
                                op: NativeOp::CommitTx as u8,
                                req_flags: hdr.flags,
                                use_crc: conn.use_crc(),
                            },
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, true)
                }
                NativeOp::RollbackTx => {
                    let Some(active) = conn.cold.active_txs.get(&hdr.tx_id) else {
                        let close = send_error_resp(
                            conn,
                            target,
                            *b"25P01",
                            400,
                            "no active transaction for tx_id",
                            bufs,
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
                            producer: conn.cold.producer_id,
                            sql: String::from("ROLLBACK"),
                            params: Vec::new(),
                            meta: ReplyMeta {
                                stream_id: hdr.stream_id,
                                ns_id: hdr.ns_id,
                                req_tx_id: hdr.tx_id,
                                op: NativeOp::RollbackTx as u8,
                                req_flags: hdr.flags,
                                use_crc: conn.use_crc(),
                            },
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, true)
                }
                NativeOp::WatchOpen => {
                    if !ctx.stream_hub.is_enabled() {
                        let close = send_error_resp(
                            conn,
                            target,
                            *b"0A000",
                            400,
                            "streaming disabled in configuration",
                            bufs,
                        );
                        return (close, false);
                    }
                    let req = match WireWatchOpen::decode(payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let close = send_zenon_error(conn, target, &e, bufs);
                            return (close, false);
                        }
                    };
                    let resolved_table_id = {
                        let rsnap = ctx.read_snapshot.load();
                        let Some(schema) = rsnap.table_by_name_in_ns(target_ns, &req.table_name)
                        else {
                            let close = send_error_resp(
                                conn,
                                target,
                                *b"42P01",
                                404,
                                &format!("table not found: {}", req.table_name),
                                bufs,
                            );
                            return (close, false);
                        };
                        schema.id
                    };
                    let id_snap = ctx.identity.snapshot_guard();
                    let open_req = WatchOpenReq {
                        ns_id: target_ns,
                        user_id: req_identity.user_id,
                        producer_id: conn.cold.producer_id,
                        target: ConnStreamTarget {
                            conn_id: conn.session_id,
                            stream_id: hdr.stream_id,
                        },
                        table_id: resolved_table_id,
                        mode: req.mode,
                        granularity: req.granularity,
                        resume_from_lsn: req.resume_from_lsn,
                    };
                    let ack_target = WireHeader {
                        tx_id: resolved_table_id.0 as u64,
                        ..target
                    };
                    let close =
                        match ctx
                            .stream_hub
                            .watch_open(ctx.worker_id, handle, open_req, &id_snap)
                        {
                            Ok(WatchOpenStatus::Fresh) => {
                                send_ok_ack(conn, ack_target, 0, "WATCH OPEN", bufs)
                            }
                            Ok(WatchOpenStatus::Resumed { replayed }) => send_ok_ack(
                                conn,
                                ack_target,
                                replayed as u64,
                                "WATCH RESUMED",
                                bufs,
                            ),
                            Ok(WatchOpenStatus::ResumedWithGap { .. }) => {
                                send_ok_ack(conn, ack_target, 0, "WATCH GAP", bufs)
                            }
                            Err(e) => send_zenon_error(conn, target, &e, bufs),
                        };
                    (close, false)
                }
                NativeOp::WatchAck => {
                    let ack = match WireWatchAck::decode(payload) {
                        Ok(a) => a,
                        Err(e) => {
                            let close = send_zenon_error(conn, target, &e, bufs);
                            return (close, false);
                        }
                    };
                    let sess = session_key_for_conn(
                        target_ns,
                        req_identity.user_id,
                        conn.cold.producer_id,
                    );
                    let ok = ctx
                        .stream_hub
                        .watch_ack(sess, ack.table_id, ack.mode, ack.lsn);
                    let close = send_ok_ack(conn, target, u64::from(ok), "WATCH ACK", bufs);
                    (close, false)
                }
                NativeOp::WatchClose => {
                    let closed = ctx.stream_hub.watch_close(ConnStreamTarget {
                        conn_id: conn.session_id,
                        stream_id: hdr.stream_id,
                    });
                    let close = send_ok_ack(conn, target, closed as u64, "WATCH CLOSE", bufs);
                    (close, false)
                }
                NativeOp::ListenOpen => {
                    let req = match WireListenOpen::decode(payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let close = send_zenon_error(conn, target, &e, bufs);
                            return (close, false);
                        }
                    };
                    let id_snap = ctx.identity.snapshot_guard();
                    let open_req = ListenOpenReq {
                        ns_id: target_ns,
                        user_id: req_identity.user_id,
                        producer_id: conn.cold.producer_id,
                        target: ConnStreamTarget {
                            conn_id: conn.session_id,
                            stream_id: hdr.stream_id,
                        },
                        channel: &req.channel,
                        mode: req.mode,
                    };
                    let close =
                        match ctx
                            .stream_hub
                            .listen_open(ctx.worker_id, handle, open_req, &id_snap)
                        {
                            Ok(ch_hash) => send_ok_ack(conn, target, ch_hash, "LISTEN OPEN", bufs),
                            Err(e) => send_zenon_error(conn, target, &e, bufs),
                        };
                    (close, false)
                }
                NativeOp::NotifySend => {
                    let req = match WireNotifySend::decode(payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let close = send_zenon_error(conn, target, &e, bufs);
                            return (close, false);
                        }
                    };
                    let id_snap = ctx.identity.snapshot_guard();
                    let close = if hdr.tx_id != 0 {
                        let Some(active) = conn.cold.active_txs.get(&hdr.tx_id) else {
                            let close = send_error_resp(
                                conn,
                                target,
                                *b"25P01",
                                400,
                                "no active transaction for tx_id",
                                bufs,
                            );
                            return (close, false);
                        };
                        if active.ns_id != target_ns {
                            let close = send_error_resp(
                                conn,
                                target,
                                *b"0A000",
                                400,
                                "cannot notify across namespaces in transaction",
                                bufs,
                            );
                            return (close, false);
                        }
                        match ctx.stream_hub.notify_stage_tx(
                            StageNotifyReq {
                                tx_id: active.engine_tx_id,
                                ns_id: target_ns,
                                user_id: req_identity.user_id,
                                producer: conn.cold.producer_id,
                                channel: &req.channel,
                                payload: &req.payload,
                            },
                            &id_snap,
                        ) {
                            Ok(()) => send_ok_ack(conn, target, 0, "NOTIFY STAGED", bufs),
                            Err(e) => send_zenon_error(conn, target, &e, bufs),
                        }
                    } else {
                        let synth_tx = TxId(conn.session_id ^ ((hdr.stream_id as u64) << 32) | 1);
                        match ctx.stream_hub.notify_send_autocommit(
                            StageNotifyReq {
                                tx_id: synth_tx,
                                ns_id: target_ns,
                                user_id: req_identity.user_id,
                                producer: conn.cold.producer_id,
                                channel: &req.channel,
                                payload: &req.payload,
                            },
                            Lsn(0),
                            CoreClock::wall_ns(),
                            &id_snap,
                        ) {
                            Ok(n) => send_ok_ack(conn, target, n as u64, "NOTIFY", bufs),
                            Err(e) => send_zenon_error(conn, target, &e, bufs),
                        }
                    };
                    (close, false)
                }
                NativeOp::ListenClose => {
                    let close = send_ok_ack(conn, target, 0, "LISTEN CLOSE", bufs);
                    (close, false)
                }
                NativeOp::LockAcquire => {
                    let req = match LockAcquireReq::decode(payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let close = send_zenon_error(conn, target, &e, bufs);
                            return (close, false);
                        }
                    };
                    push_to_writer_ring(
                        ctx.to_writer,
                        WriteReq::LockAcquire {
                            worker_id: ctx.worker_id,
                            handle,
                            ns_id: target_ns,
                            producer: conn.cold.producer_id,
                            stream_id: hdr.stream_id,
                            req,
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, false)
                }
                NativeOp::LockRelease => {
                    let req = match LockReleaseReq::decode(payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let close = send_zenon_error(conn, target, &e, bufs);
                            return (close, false);
                        }
                    };
                    push_to_writer_ring(
                        ctx.to_writer,
                        WriteReq::LockRelease {
                            worker_id: ctx.worker_id,
                            handle,
                            ns_id: target_ns,
                            producer: conn.cold.producer_id,
                            stream_id: hdr.stream_id,
                            req,
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, false)
                }
                NativeOp::LockCancel => {
                    let req = match LockCancelReq::decode(payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let close = send_zenon_error(conn, target, &e, bufs);
                            return (close, false);
                        }
                    };
                    push_to_writer_ring(
                        ctx.to_writer,
                        WriteReq::LockCancel {
                            worker_id: ctx.worker_id,
                            handle,
                            ns_id: target_ns,
                            producer: conn.cold.producer_id,
                            stream_id: hdr.stream_id,
                            waiter_id: WaiterId(req.waiter_id),
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, false)
                }
                NativeOp::BoxPush => {
                    let req = match BoxPushReq::decode(payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let close = send_zenon_error(conn, target, &e, bufs);
                            return (close, false);
                        }
                    };
                    push_to_writer_ring(
                        ctx.to_writer,
                        WriteReq::BoxPush {
                            worker_id: ctx.worker_id,
                            handle,
                            ns_id: target_ns,
                            producer: conn.cold.producer_id,
                            stream_id: hdr.stream_id,
                            req,
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, false)
                }
                NativeOp::BoxWatchOpen => {
                    let req = match BoxWatchOpenReq::decode(payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let close = send_zenon_error(conn, target, &e, bufs);
                            return (close, false);
                        }
                    };
                    push_to_writer_ring(
                        ctx.to_writer,
                        WriteReq::BoxWatchOpen {
                            worker_id: ctx.worker_id,
                            handle,
                            ns_id: target_ns,
                            producer: conn.cold.producer_id,
                            stream_id: hdr.stream_id,
                            req,
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, false)
                }
                NativeOp::BoxAck => {
                    let req = match BoxAckReq::decode(payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let close = send_zenon_error(conn, target, &e, bufs);
                            return (close, false);
                        }
                    };
                    push_to_writer_ring(
                        ctx.to_writer,
                        WriteReq::BoxAck {
                            worker_id: ctx.worker_id,
                            handle,
                            ns_id: target_ns,
                            producer: conn.cold.producer_id,
                            stream_id: hdr.stream_id,
                            req,
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, false)
                }
                NativeOp::BoxWatchClose => {
                    let req = match BoxWatchCloseReq::decode(payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let close = send_zenon_error(conn, target, &e, bufs);
                            return (close, false);
                        }
                    };
                    push_to_writer_ring(
                        ctx.to_writer,
                        WriteReq::BoxWatchClose {
                            worker_id: ctx.worker_id,
                            handle,
                            ns_id: target_ns,
                            producer: conn.cold.producer_id,
                            stream_id: hdr.stream_id,
                            req,
                        },
                    );
                    ctx.pushed_to_writer = true;
                    (false, false)
                }
                _ => (false, false),
            }
        }
        NativeOp::ChunkData
        | NativeOp::TopologyHint
        | NativeOp::OkAck
        | NativeOp::ErrorResp
        | NativeOp::WatchEvent
        | NativeOp::NotifyPush
        | NativeOp::LockEvent
        | NativeOp::BoxEvent => {
            let close = send_error_resp(
                conn,
                target,
                *b"08P01",
                400,
                "unexpected server-only znw1 opcode from client",
                bufs,
            );
            (close, false)
        }
    }
}

fn handle_batch_exec(
    conn: &mut NativeConn,
    target: WireHeader,
    payload: &[u8],
    bufs: &mut FrameBufs<'_>,
) -> bool {
    if payload.is_empty() {
        return send_ok_ack(conn, target, 0, "BATCH 0", bufs);
    }
    let mut cursor = 0usize;
    let mut frames: Vec<Vec<u8>> = Vec::new();
    while cursor < payload.len() {
        if cursor + 4 > payload.len() {
            return send_error_resp(
                conn,
                target,
                *b"08P01",
                400,
                "truncated BatchExec sub-frame length",
                bufs,
            );
        }
        let sub_len = u32::from_le_bytes(payload[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        if !(ZNW1_HEADER_SIZE..=ZNW1_MAX_FRAME_BYTES).contains(&sub_len)
            || cursor + sub_len > payload.len()
        {
            return send_error_resp(
                conn,
                target,
                *b"08P01",
                400,
                "invalid BatchExec sub-frame bounds",
                bufs,
            );
        }
        frames.push(payload[cursor..cursor + sub_len].to_vec());
        cursor += sub_len;
    }
    for f in frames.into_iter().rev() {
        conn.cold.pending_batch.push_front(f);
    }
    conn.set_has_pending_batch(!conn.cold.pending_batch.is_empty());
    false
}

fn validate_authed_request(
    conn: &mut NativeConn,
    hdr: NativeFrameHeader,
    bufs: &mut FrameBufs<'_>,
    ctx: &WorkerCtx<'_>,
) -> std::result::Result<(NamespaceId, SessionIdentityCache), bool> {
    let target = WireHeader {
        stream_id: hdr.stream_id,
        ns_id: hdr.ns_id,
        tx_id: hdr.tx_id,
        crc_flag: conn.crc_flag(),
    };
    if !conn.is_authenticated() {
        let close = send_error_resp(
            conn,
            target,
            *b"28P01",
            401,
            "authentication required",
            bufs,
        );
        return Err(close);
    }

    let topo_snap = ctx.topology_watch.current();
    let id_epoch = ctx.identity.epoch();
    if (conn.last_topology_epoch != topo_snap.epoch.0 || conn.last_identity_epoch != id_epoch)
        && send_topology_hint(
            conn,
            &topo_snap,
            id_epoch,
            bufs.frame_slot,
            bufs.payload_scratch,
            ctx,
        )
    {
        return Err(true);
    }

    let enforce = ctx.cfg.auth.is_identity();
    if hdr.ns_id != 0 && hdr.ns_id != conn.ns_id.0 {
        let close = send_error_resp(
            conn,
            target,
            *b"42501",
            403,
            "cross-namespace frame forbidden; reconnect to target namespace",
            bufs,
        );
        return Err(close);
    }
    if enforce && conn.identity.cached_epoch != id_epoch {
        let id_snap = ctx.identity.snapshot_guard();
        if conn.identity.cached_epoch != id_snap.epoch {
            match id_snap.refresh_session_for_namespace(conn.identity.user_id, conn.ns_id.0) {
                Ok(refreshed) => conn.identity = refreshed,
                Err(_) => {
                    ctx.forward_pool
                        .on_identity_epoch_change(id_snap.epoch, Some(conn.ns_id.0));
                    conn.set_closing(true);
                    let close =
                        send_error_resp(conn, target, *b"28P01", 401, "session revoked", bufs);
                    return Err(close);
                }
            }
        }
    }
    Ok((conn.ns_id, conn.identity))
}
