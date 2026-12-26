use zenon_core::{CoreClock, Lsn, NamespaceId, TxId};
use zenon_identity::UserId;
use zenon_lock::WaiterId;
use zenon_stream::{
    ConnStreamTarget, ListenOpenReq, StageNotifyReq, WatchOpenReq, WatchOpenStatus, WireListenOpen,
    WireNotifySend, WireWatchAck, WireWatchOpen,
};
use zenon_transport::{
    BoxAckReq, BoxPushReq, BoxWatchCloseReq, BoxWatchOpenReq, FetchMetadataReq, LockAcquireReq,
    LockCancelReq, LockReleaseReq, NativeFlags, NativeFrameHeader, NativeOp, ZNW1_MAGIC,
};

use crate::ingress::{ConnHandle, WorkerCtx, push_to_writer_ring};
use crate::runtime::stream_hub::session_key_for_conn;
use crate::runtime::writer::WriteReq;

use super::NativeConn;
use super::wire::{
    FrameBufs, WireHeader, send_error_resp, send_ok_ack, send_zenon_error, send_znw1_frame,
};

pub(super) struct StreamOpInput<'a> {
    pub(super) op: NativeOp,
    pub(super) handle: ConnHandle,
    pub(super) hdr: NativeFrameHeader,
    pub(super) payload: &'a [u8],
    pub(super) target: WireHeader,
    pub(super) target_ns: NamespaceId,
    pub(super) user_id: UserId,
    pub(super) crc_flag: u8,
}

#[cold]
#[inline(never)]
pub(super) fn handle_stream_and_meta_op(
    conn: &mut NativeConn,
    input: StreamOpInput<'_>,
    bufs: &mut FrameBufs<'_>,
    ctx: &mut WorkerCtx<'_>,
) -> (bool, bool) {
    let StreamOpInput {
        op,
        handle,
        hdr,
        payload,
        target,
        target_ns,
        user_id,
        crc_flag,
    } = input;
    match op {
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
                ctx.sync_snapshot();
                let rsnap = ctx.snapshot();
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
                user_id,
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
                user_id,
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
                user_id,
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
                        user_id,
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
                        user_id,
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
        NativeOp::FetchMetadata => {
            let req = match FetchMetadataReq::decode(payload) {
                Ok(r) => r,
                Err(e) => {
                    let close = send_zenon_error(conn, target, &e, bufs);
                    return (close, false);
                }
            };
            let meta_ns = if target_ns.is_system() && req.ns_id != 0 {
                NamespaceId(req.ns_id)
            } else if target_ns.is_system() {
                NamespaceId::DEFAULT
            } else {
                target_ns
            };
            ctx.sync_snapshot();
            let topo = ctx.topology_watch.current();
            let wire = ctx.snap_cache.get_or_encode_metadata(
                meta_ns,
                &topo,
                ctx.cfg.writer_cores,
            );
            let resp_hdr = NativeFrameHeader {
                magic: ZNW1_MAGIC,
                stream_id: hdr.stream_id,
                ns_id: meta_ns.0,
                op: NativeOp::MetadataResp as u8,
                flags: NativeFlags::EOS | crc_flag,
                bucket_id: 0,
                tx_id: 0,
                payload_len: wire.len() as u32,
                crc32c: 0,
            };
            let close = send_znw1_frame(conn, &resp_hdr, wire, bufs.frame_slot);
            (close, false)
        }
        _ => (false, false),
    }
}
