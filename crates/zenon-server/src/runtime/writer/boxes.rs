use hashbrown::HashMap;
use zenon_core::{BoxId, CoreClock, NamespaceId, ProducerId, StorageEnv, TableId, ZenonError};
use zenon_engine::ZenonEngine;
use zenon_transport::{
    BoxAckReq, BoxEventPayload, BoxPushReq, BoxWatchCloseReq, BoxWatchOpenReq, ErrorRespPayload,
    NativeFlags, NativeOp, OkAckPayload,
};

use crate::ingress::ConnHandle;
use crate::ingress::native::wire::sqlstate_and_code_for_error;
use crate::runtime::stream_hub::{StreamHub, StreamPushMsg};

use super::ClientStreamTarget;

pub(super) struct PendingBoxAck {
    pub(super) target: ClientStreamTarget,
    pub(super) rows_affected: u64,
    pub(super) tx_id: u64,
    pub(super) tag: &'static str,
}

struct BoxWatcher {
    worker_id: usize,
    handle: ConnHandle,
    ns_id: NamespaceId,
    producer: ProducerId,
    stream_id: u32,
    box_id: BoxId,
    max_inflight: u32,
    lease_ms: u64,
    claimed_seqs: Vec<(u64, u64)>,
}

#[derive(Default)]
pub(super) struct BoxWatchHub {
    by_box: HashMap<BoxId, Vec<BoxWatcher>>,
    rr_cursor: HashMap<BoxId, usize>,
}

impl BoxWatchHub {
    #[inline(always)]
    pub(super) fn has_watchers(&self) -> bool {
        !self.by_box.is_empty()
    }

    pub(super) fn handle_box_push<E: StorageEnv>(
        &mut self,
        engine: &mut ZenonEngine<E>,
        stream_hub: &StreamHub,
        pending_box_acks: &mut Vec<PendingBoxAck>,
        target: ClientStreamTarget,
        req: BoxPushReq,
    ) -> (bool, Vec<(TableId, Vec<u8>)>) {
        let Some(box_id) = engine.box_id_by_name(target.ns_id, &req.box_name) else {
            push_err(
                stream_hub,
                target,
                *b"42P01",
                404,
                &format!("box '{}' not found", req.box_name),
            );
            return (false, Vec::new());
        };
        match engine.box_push_direct(target.ns_id, box_id, &req.key, &req.payload, false) {
            Ok(outcome) => {
                let seq = outcome.seq.unwrap_or(0);
                if outcome.wal_dirty {
                    pending_box_acks.push(PendingBoxAck {
                        target,
                        rows_affected: seq,
                        tx_id: u64::from(box_id.0),
                        tag: "BOX PUSH",
                    });
                } else {
                    push_ok(stream_hub, target, seq, u64::from(box_id.0), "BOX PUSH");
                }
                (outcome.wal_dirty, outcome.dirty_keys)
            }
            Err(e) => {
                push_zenon_err(stream_hub, target, &e);
                (false, Vec::new())
            }
        }
    }

    pub(super) fn handle_box_watch_open<E: StorageEnv>(
        &mut self,
        engine: &mut ZenonEngine<E>,
        stream_hub: &StreamHub,
        target: ClientStreamTarget,
        req: BoxWatchOpenReq,
    ) {
        let Some(box_id) = engine.box_id_by_name(target.ns_id, &req.box_name) else {
            push_err(
                stream_hub,
                target,
                *b"42P01",
                404,
                &format!("box '{}' not found", req.box_name),
            );
            return;
        };
        let list = self.by_box.entry(box_id).or_default();
        list.retain(|w| {
            !(w.worker_id == target.worker_id
                && w.handle == target.handle
                && w.stream_id == target.stream_id)
        });
        list.push(BoxWatcher {
            worker_id: target.worker_id,
            handle: target.handle,
            ns_id: target.ns_id,
            producer: target.producer,
            stream_id: target.stream_id,
            box_id,
            max_inflight: req.max_inflight.max(1),
            lease_ms: req.lease_ms.max(100),
            claimed_seqs: Vec::with_capacity(req.max_inflight.clamp(1, 64) as usize),
        });
        push_ok(stream_hub, target, 0, u64::from(box_id.0), "BOX WATCH OPEN");
        self.dispatch_box(box_id, engine, stream_hub);
    }

    pub(super) fn handle_box_ack<E: StorageEnv>(
        &mut self,
        engine: &mut ZenonEngine<E>,
        stream_hub: &StreamHub,
        pending_box_acks: &mut Vec<PendingBoxAck>,
        target: ClientStreamTarget,
        req: BoxAckReq,
    ) -> bool {
        let box_id = BoxId(req.box_id);
        let mut wal_dirty = false;
        let res = if req.nack {
            engine.box_nack_direct(target.ns_id, box_id, &req.seqs, target.producer)
        } else {
            engine
                .box_ack_direct(target.ns_id, box_id, &req.seqs, false)
                .map(|(n, dirty)| {
                    wal_dirty = dirty;
                    n
                })
        };
        match res {
            Ok(count) => {
                if let Some(list) = self.by_box.get_mut(&box_id) {
                    for w in list.iter_mut() {
                        if w.ns_id == target.ns_id && w.producer == target.producer {
                            w.claimed_seqs.retain(|(s, _)| !req.seqs.contains(s));
                        }
                    }
                }
                let tag = if req.nack { "BOX NACK" } else { "BOX ACK" };
                if wal_dirty {
                    pending_box_acks.push(PendingBoxAck {
                        target,
                        rows_affected: count,
                        tx_id: u64::from(box_id.0),
                        tag,
                    });
                } else {
                    push_ok(stream_hub, target, count, u64::from(box_id.0), tag);
                    self.dispatch_box(box_id, engine, stream_hub);
                }
                wal_dirty
            }
            Err(e) => {
                push_zenon_err(stream_hub, target, &e);
                false
            }
        }
    }

    pub(super) fn handle_box_watch_close<E: StorageEnv>(
        &mut self,
        engine: &mut ZenonEngine<E>,
        stream_hub: &StreamHub,
        target: ClientStreamTarget,
        req: BoxWatchCloseReq,
    ) {
        let filter_box = (req.box_id != 0).then_some(BoxId(req.box_id));
        let released = self.remove_watchers_matching(engine, filter_box, |w| {
            w.worker_id == target.worker_id
                && w.handle == target.handle
                && (w.stream_id == target.stream_id || filter_box.is_some())
        });
        push_ok(
            stream_hub,
            target,
            released.len() as u64,
            u64::from(req.box_id),
            "BOX WATCH CLOSE",
        );
        for bid in released {
            self.dispatch_box(bid, engine, stream_hub);
        }
    }

    pub(super) fn on_conn_closed<E: StorageEnv>(
        &mut self,
        engine: &mut ZenonEngine<E>,
        stream_hub: &StreamHub,
        worker_id: usize,
        handle: ConnHandle,
    ) {
        let released = self.remove_watchers_matching(engine, None, |w| {
            w.worker_id == worker_id && w.handle == handle
        });
        for bid in released {
            self.dispatch_box(bid, engine, stream_hub);
        }
    }

    fn remove_watchers_matching<E: StorageEnv>(
        &mut self,
        engine: &mut ZenonEngine<E>,
        filter_box: Option<BoxId>,
        mut pred: impl FnMut(&BoxWatcher) -> bool,
    ) -> Vec<BoxId> {
        let mut released_boxes = Vec::new();
        self.by_box.retain(|&bid, list| {
            if filter_box.is_some_and(|want| want != bid) {
                return !list.is_empty();
            }
            let mut idx = 0usize;
            while idx < list.len() {
                if pred(&list[idx]) {
                    let removed = list.swap_remove(idx);
                    if !removed.claimed_seqs.is_empty() {
                        let seqs: Vec<u64> = removed.claimed_seqs.iter().map(|(s, _)| *s).collect();
                        let _ = engine.box_nack_direct(
                            removed.ns_id,
                            removed.box_id,
                            &seqs,
                            removed.producer,
                        );
                        released_boxes.push(removed.box_id);
                    }
                } else {
                    idx += 1;
                }
            }
            !list.is_empty()
        });
        released_boxes
    }

    pub(super) fn sweep_expired_claims(&mut self, now_ns: u64) {
        for list in self.by_box.values_mut() {
            for w in list.iter_mut() {
                w.claimed_seqs.retain(|&(_, dl)| dl > now_ns);
            }
        }
    }

    pub(super) fn dispatch_ready_boxes<E: StorageEnv>(
        &mut self,
        engine: &mut ZenonEngine<E>,
        stream_hub: &StreamHub,
    ) {
        let ready = engine.take_ready_boxes();
        for bid in ready {
            self.dispatch_box(bid, engine, stream_hub);
        }
    }

    pub(super) fn dispatch_box<E: StorageEnv>(
        &mut self,
        box_id: BoxId,
        engine: &mut ZenonEngine<E>,
        stream_hub: &StreamHub,
    ) {
        loop {
            let Some(list) = self.by_box.get_mut(&box_id) else {
                return;
            };
            let len = list.len();
            if len == 0 {
                return;
            }
            let mut start = self.rr_cursor.get(&box_id).copied().unwrap_or(0);
            if start >= len {
                start = 0;
            }
            let mut chosen = None;
            let mut idx = start;
            for _ in 0..len {
                let Some(w) = list.get(idx) else {
                    break;
                };
                if (w.claimed_seqs.len() as u32) < w.max_inflight {
                    chosen = Some(idx);
                    break;
                }
                idx += 1;
                if idx == len {
                    idx = 0;
                }
            }
            let Some(idx) = chosen else {
                return;
            };
            let Some(w) = list.get_mut(idx) else {
                return;
            };
            let Ok(mut recs) = engine.box_claim_direct(w.ns_id, box_id, w.producer, 1, w.lease_ms)
            else {
                return;
            };
            let Some(rec) = recs.pop() else {
                return;
            };
            w.claimed_seqs.push((
                rec.seq,
                CoreClock::coarse_ns().saturating_add(w.lease_ms.saturating_mul(1_000_000)),
            ));
            let mut payload = Vec::with_capacity(31 + rec.key.len() + rec.payload.len());
            BoxEventPayload {
                box_id: box_id.0,
                seq: rec.seq,
                created_ms: rec.created_ms,
                source_table: rec.source_table.0,
                op_flags: rec.op as u8,
                key: rec.key,
                payload: rec.payload,
            }
            .encode(&mut payload);
            stream_hub.push_to_conn(
                w.worker_id,
                StreamPushMsg {
                    handle: w.handle,
                    stream_id: w.stream_id,
                    ns_id: w.ns_id.0,
                    bucket_id: 0,
                    tx_id: 0,
                    op: NativeOp::BoxEvent,
                    flags: NativeFlags::PUSH,
                    payload,
                },
            );
            let next = idx + 1;
            self.rr_cursor.insert(box_id, if next == len { 0 } else { next });
        }
    }
}

pub(super) fn deliver_pending_box_acks(
    pending: &mut Vec<PendingBoxAck>,
    stream_hub: &StreamHub,
    wal_ok: bool,
    err_msg: Option<&str>,
) {
    for ack in pending.drain(..) {
        if wal_ok {
            push_ok(
                stream_hub,
                ack.target,
                ack.rows_affected,
                ack.tx_id,
                ack.tag,
            );
        } else {
            push_err(
                stream_hub,
                ack.target,
                *b"XX000",
                500,
                err_msg.unwrap_or("WAL durability flush failed"),
            );
        }
    }
}

fn push_ok(
    stream_hub: &StreamHub,
    target: ClientStreamTarget,
    rows_affected: u64,
    tx_id: u64,
    tag: &str,
) {
    let mut payload = Vec::with_capacity(24 + tag.len());
    if OkAckPayload::encode_borrowed(rows_affected, tx_id, tag, &mut payload).is_ok() {
        stream_hub.push_to_conn(
            target.worker_id,
            StreamPushMsg {
                handle: target.handle,
                stream_id: target.stream_id,
                ns_id: target.ns_id.0,
                bucket_id: 0,
                tx_id,
                op: NativeOp::OkAck,
                flags: NativeFlags::EOS,
                payload,
            },
        );
    }
}

fn push_err(
    stream_hub: &StreamHub,
    target: ClientStreamTarget,
    sqlstate: [u8; 5],
    code: u16,
    msg: &str,
) {
    let mut payload = Vec::with_capacity(16 + msg.len());
    if ErrorRespPayload::encode_borrowed(sqlstate, code, msg, &mut payload).is_ok() {
        stream_hub.push_to_conn(
            target.worker_id,
            StreamPushMsg {
                handle: target.handle,
                stream_id: target.stream_id,
                ns_id: target.ns_id.0,
                bucket_id: 0,
                tx_id: 0,
                op: NativeOp::ErrorResp,
                flags: NativeFlags::EOS | NativeFlags::ERROR,
                payload,
            },
        );
    }
}

fn push_zenon_err(stream_hub: &StreamHub, target: ClientStreamTarget, e: &ZenonError) {
    let (sqlstate, code) = sqlstate_and_code_for_error(e);
    push_err(stream_hub, target, sqlstate, code, &e.to_string());
}
