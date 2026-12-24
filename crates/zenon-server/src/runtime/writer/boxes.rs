use hashbrown::HashMap;
use zenon_core::{BoxId, CoreClock, NamespaceId, ProducerId, StorageEnv, TableId, ZenonError};
use zenon_engine::ZenonEngine;
use zenon_transport::{
    BoxAckReq, BoxEventPayload, BoxPushReq, BoxWatchCloseReq, BoxWatchOpenReq, ErrorRespPayload,
    NativeFlags, NativeOp, OkAckPayload,
};

use crate::ingress::ConnHandle;
use crate::runtime::stream_hub::{StreamHub, StreamPushMsg};

#[derive(Clone, Copy)]
pub(super) struct BoxClientTarget {
    pub(super) worker_id: usize,
    pub(super) handle: ConnHandle,
    pub(super) ns_id: NamespaceId,
    pub(super) producer: ProducerId,
    pub(super) stream_id: u32,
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
        target: BoxClientTarget,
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
                push_ok(
                    stream_hub,
                    target,
                    outcome.seq.unwrap_or(0),
                    u64::from(box_id.0),
                    "BOX PUSH",
                );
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
        target: BoxClientTarget,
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
        target: BoxClientTarget,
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
                push_ok(stream_hub, target, count, u64::from(box_id.0), tag);
                self.dispatch_box(box_id, engine, stream_hub);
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
        target: BoxClientTarget,
        req: BoxWatchCloseReq,
    ) {
        let mut released_boxes = Vec::new();
        let filter_box = if req.box_id == 0 {
            None
        } else {
            Some(BoxId(req.box_id))
        };
        self.by_box.retain(|&bid, list| {
            if filter_box.is_some_and(|want| want != bid) {
                return !list.is_empty();
            }
            let mut idx = 0usize;
            while idx < list.len() {
                let matches = list[idx].worker_id == target.worker_id
                    && list[idx].handle == target.handle
                    && (list[idx].stream_id == target.stream_id || filter_box.is_some());
                if matches {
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
        push_ok(
            stream_hub,
            target,
            released_boxes.len() as u64,
            u64::from(req.box_id),
            "BOX WATCH CLOSE",
        );
        for bid in released_boxes {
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
        let mut released_boxes = Vec::new();
        self.by_box.retain(|_, list| {
            let mut idx = 0usize;
            while idx < list.len() {
                if list[idx].worker_id == worker_id && list[idx].handle == handle {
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
        for bid in released_boxes {
            self.dispatch_box(bid, engine, stream_hub);
        }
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
            if list.is_empty() {
                return;
            }
            let len = list.len();
            let start = self.rr_cursor.get(&box_id).copied().unwrap_or(0) % len;
            let mut chosen = None;
            for off in 0..len {
                let idx = (start + off) % len;
                if (list[idx].claimed_seqs.len() as u32) < list[idx].max_inflight {
                    chosen = Some(idx);
                    break;
                }
            }
            let Some(idx) = chosen else {
                return;
            };
            let w = &mut list[idx];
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
            self.rr_cursor.insert(box_id, (idx + 1) % len);
        }
    }
}

fn push_ok(
    stream_hub: &StreamHub,
    target: BoxClientTarget,
    rows_affected: u64,
    tx_id: u64,
    tag: &str,
) {
    let mut payload = Vec::with_capacity(24 + tag.len());
    let ok = OkAckPayload {
        rows_affected,
        tx_id,
        tag: tag.to_owned(),
    };
    if ok.encode(&mut payload).is_ok() {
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
    target: BoxClientTarget,
    sqlstate: [u8; 5],
    code: u16,
    msg: &str,
) {
    let mut payload = Vec::with_capacity(16 + msg.len());
    let err = ErrorRespPayload {
        sqlstate,
        code,
        message: msg.to_owned(),
    };
    if err.encode(&mut payload).is_ok() {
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

fn push_zenon_err(stream_hub: &StreamHub, target: BoxClientTarget, e: &ZenonError) {
    let (sqlstate, code) = match e {
        ZenonError::NotFound(_) => (*b"42P01", 404),
        ZenonError::DuplicateKey(_) => (*b"23505", 409),
        ZenonError::AuthFailed(_) => (*b"42501", 403),
        ZenonError::InvalidSql(_) => (*b"42601", 400),
        ZenonError::InvalidArg(_) => (*b"22023", 400),
        _ => (*b"XX000", 500),
    };
    push_err(stream_hub, target, sqlstate, code, &e.to_string());
}
