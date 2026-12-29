use std::collections::VecDeque;
use std::sync::Arc;

use hashbrown::HashMap;
use zenon_core::{LockOwner, NamespaceId, ProducerId, StorageEnv, TxId, Value, ZenonError};
use zenon_engine::{ProducerLockAcquire, ZenonEngine};
use zenon_lock::{LockAcquireOutcome, LockKey, LockWakeupKind, WaiterId};
use zenon_transport::{
    LockAcquireReq, LockEventPayload, LockEventStatus, LockReleaseReq, NativeFlags, NativeOp,
};

use crate::ingress::ConnHandle;
use crate::runtime::stream_hub::{ProducerPush, StreamHub};

use super::{
    ReplyMeta, WorkerReplyBus, WriteReply, WriteReq, flush_worker_signals, push_reply_to_worker,
};

pub(super) struct ParkedSqlWaiter {
    pub(super) worker_id: usize,
    pub(super) handle: ConnHandle,
    pub(super) ns_id: NamespaceId,
    pub(super) conn_tx: Option<TxId>,
    pub(super) autocommit_tx: Option<TxId>,
    pub(super) producer: ProducerId,
    pub(super) sql: Arc<str>,
    pub(super) params: Vec<Value>,
    pub(super) meta: ReplyMeta,
}

pub(super) struct ParkedStreamWaiter {
    pub(super) worker_id: usize,
    pub(super) handle: ConnHandle,
    pub(super) ns_id: NamespaceId,
    pub(super) producer: ProducerId,
    pub(super) stream_id: u32,
    pub(super) key: i64,
}

#[derive(Default)]
pub(super) struct LockWaiterTable {
    pub(super) sql_waiters: HashMap<WaiterId, ParkedSqlWaiter>,
    pub(super) stream_waiters: HashMap<WaiterId, ParkedStreamWaiter>,
    pub(super) ready_sql_retries: VecDeque<WriteReq>,
}

impl LockWaiterTable {
    #[inline(always)]
    pub(super) fn has_waiters(&self) -> bool {
        !self.sql_waiters.is_empty() || !self.stream_waiters.is_empty()
    }

    #[cold]
    #[inline(never)]
    pub(super) fn fail_all_sql_waiters<E: StorageEnv>(
        &mut self,
        engine: &mut ZenonEngine<E>,
        reason: &str,
        reply_bus: &mut WorkerReplyBus<'_>,
    ) -> bool {
        if self.sql_waiters.is_empty() {
            return false;
        }
        let drained: Vec<(WaiterId, ParkedSqlWaiter)> = self.sql_waiters.drain().collect();
        for (wid, parked) in drained {
            engine.cancel_lock_waiter(wid);
            if let Some(atx) = parked.autocommit_tx {
                engine.abort_tx(atx);
            }
            let tx_still_pending = parked.conn_tx.is_some_and(|t| engine.is_tx_pending(t));
            push_reply_to_worker(
                parked.worker_id,
                WriteReply {
                    handle: parked.handle,
                    meta: parked.meta,
                    conn_tx: parked.conn_tx,
                    tx_still_pending,
                    result: Err(ZenonError::TxConflict(reason.into())),
                },
                reply_bus.out_rings,
                reply_bus.out_efds,
                reply_bus.notify_workers,
            );
        }
        flush_worker_signals(reply_bus.out_efds, reply_bus.notify_workers);
        true
    }

    pub(super) fn on_conn_closed<E: StorageEnv>(
        &mut self,
        engine: &mut ZenonEngine<E>,
        worker_id: usize,
        handle: ConnHandle,
        ns_id: NamespaceId,
        producer: ProducerId,
        now_ns: u64,
    ) {
        let mut cancel_ids = Vec::new();
        for (&wid, parked) in &self.sql_waiters {
            if parked.worker_id == worker_id && parked.handle == handle {
                cancel_ids.push(wid);
            }
        }
        for wid in cancel_ids {
            if let Some(parked) = self.sql_waiters.remove(&wid) {
                engine.cancel_lock_waiter(wid);
                if let Some(atx) = parked.autocommit_tx {
                    engine.abort_tx(atx);
                }
            }
        }
        engine.on_producer_disconnect(ns_id, producer, now_ns);
    }

    pub(super) fn handle_lock_acquire<E: StorageEnv>(
        &mut self,
        engine: &mut ZenonEngine<E>,
        stream_hub: &StreamHub,
        target: StreamLockTarget,
        req: LockAcquireReq,
    ) {
        let outcome = engine.acquire_producer_lock(ProducerLockAcquire {
            ns_id: target.ns_id,
            producer: target.producer,
            key: req.key,
            mode: req.mode,
            policy: req.policy,
            timeout_ms: req.timeout_ms,
            lease_ms: req.lease_ms,
        });
        match outcome {
            LockAcquireOutcome::Acquired { fence_token, .. } => {
                push_lock_event(
                    stream_hub,
                    target.ns_id,
                    target.producer,
                    Some((target.worker_id, target.handle)),
                    target.stream_id,
                    NativeFlags::PUSH | NativeFlags::EOS,
                    LockEventPayload {
                        status: LockEventStatus::Granted,
                        key: req.key,
                        fence_token: fence_token.0,
                        waiter_id: 0,
                        lease_ms: req.lease_ms,
                    },
                );
            }
            LockAcquireOutcome::Queued { waiter_id, .. } => {
                self.stream_waiters.insert(
                    waiter_id,
                    ParkedStreamWaiter {
                        worker_id: target.worker_id,
                        handle: target.handle,
                        ns_id: target.ns_id,
                        producer: target.producer,
                        stream_id: target.stream_id,
                        key: req.key,
                    },
                );
                push_lock_event(
                    stream_hub,
                    target.ns_id,
                    target.producer,
                    Some((target.worker_id, target.handle)),
                    target.stream_id,
                    NativeFlags::PUSH,
                    LockEventPayload {
                        status: LockEventStatus::Queued,
                        key: req.key,
                        fence_token: 0,
                        waiter_id: waiter_id.0,
                        lease_ms: req.lease_ms,
                    },
                );
            }
            LockAcquireOutcome::Conflict | LockAcquireOutcome::Skipped => {
                push_lock_event(
                    stream_hub,
                    target.ns_id,
                    target.producer,
                    Some((target.worker_id, target.handle)),
                    target.stream_id,
                    NativeFlags::PUSH | NativeFlags::EOS,
                    LockEventPayload {
                        status: LockEventStatus::Denied,
                        key: req.key,
                        fence_token: 0,
                        waiter_id: 0,
                        lease_ms: 0,
                    },
                );
            }
            LockAcquireOutcome::Deadlock => {
                push_lock_event(
                    stream_hub,
                    target.ns_id,
                    target.producer,
                    Some((target.worker_id, target.handle)),
                    target.stream_id,
                    NativeFlags::PUSH | NativeFlags::EOS,
                    LockEventPayload {
                        status: LockEventStatus::Deadlock,
                        key: req.key,
                        fence_token: 0,
                        waiter_id: 0,
                        lease_ms: 0,
                    },
                );
            }
        }
    }

    pub(super) fn handle_lock_release<E: StorageEnv>(
        &mut self,
        engine: &mut ZenonEngine<E>,
        stream_hub: &StreamHub,
        target: StreamLockTarget,
        req: LockReleaseReq,
    ) {
        let released = engine.release_producer_lock(
            target.ns_id,
            target.producer,
            req.key,
            req.mode,
            req.release_all,
        );
        push_lock_event(
            stream_hub,
            target.ns_id,
            target.producer,
            Some((target.worker_id, target.handle)),
            target.stream_id,
            NativeFlags::PUSH | NativeFlags::EOS,
            LockEventPayload {
                status: if released {
                    LockEventStatus::Released
                } else {
                    LockEventStatus::Denied
                },
                key: req.key,
                fence_token: 0,
                waiter_id: 0,
                lease_ms: 0,
            },
        );
    }

    pub(super) fn handle_lock_cancel<E: StorageEnv>(
        &mut self,
        engine: &mut ZenonEngine<E>,
        stream_hub: &StreamHub,
        target: StreamLockTarget,
        waiter_id: WaiterId,
    ) {
        let allowed = self
            .stream_waiters
            .get(&waiter_id)
            .is_some_and(|w| w.ns_id == target.ns_id && w.producer == target.producer);
        let (status, key) = if allowed {
            let sw = self.stream_waiters.remove(&waiter_id).unwrap();
            let _ = engine.cancel_lock_waiter(waiter_id);
            (LockEventStatus::Released, sw.key)
        } else {
            (LockEventStatus::Denied, 0)
        };
        push_lock_event(
            stream_hub,
            target.ns_id,
            target.producer,
            Some((target.worker_id, target.handle)),
            target.stream_id,
            NativeFlags::PUSH | NativeFlags::EOS,
            LockEventPayload {
                status,
                key,
                fence_token: 0,
                waiter_id: waiter_id.0,
                lease_ms: 0,
            },
        );
    }

    pub(super) fn process_wakeups<E: StorageEnv>(
        &mut self,
        engine: &mut ZenonEngine<E>,
        stream_hub: &StreamHub,
        reply_bus: &mut WorkerReplyBus<'_>,
    ) -> bool {
        let wakeups = engine.take_lock_wakeups();
        if wakeups.is_empty() {
            return false;
        }
        let mut sent_reply = false;
        for w in wakeups {
            if let Some(parked) = self.sql_waiters.remove(&w.waiter_id) {
                match w.kind {
                    LockWakeupKind::Retry => {
                        if let Some(atx) = parked.autocommit_tx {
                            engine.abort_tx(atx);
                        }
                        self.ready_sql_retries.push_back(WriteReq::Exec {
                            worker_id: parked.worker_id,
                            handle: parked.handle,
                            ns_id: parked.ns_id,
                            conn_tx: parked.conn_tx,
                            producer: parked.producer,
                            sql: parked.sql,
                            params: parked.params,
                            meta: parked.meta,
                        });
                    }
                    LockWakeupKind::SerializationFailure => {
                        if let Some(atx) = parked.autocommit_tx {
                            engine.abort_tx(atx);
                            self.ready_sql_retries.push_back(WriteReq::Exec {
                                worker_id: parked.worker_id,
                                handle: parked.handle,
                                ns_id: parked.ns_id,
                                conn_tx: parked.conn_tx,
                                producer: parked.producer,
                                sql: parked.sql,
                                params: parked.params,
                                meta: parked.meta,
                            });
                        } else {
                            let tx_still_pending =
                                parked.conn_tx.is_some_and(|t| engine.is_tx_pending(t));
                            push_reply_to_worker(
                                parked.worker_id,
                                WriteReply {
                                    handle: parked.handle,
                                    meta: parked.meta,
                                    conn_tx: parked.conn_tx,
                                    tx_still_pending,
                                    result: Err(ZenonError::TxConflict(
                                        "could not serialize access due to concurrent update"
                                            .into(),
                                    )),
                                },
                                reply_bus.out_rings,
                                reply_bus.out_efds,
                                reply_bus.notify_workers,
                            );
                            sent_reply = true;
                        }
                    }
                    LockWakeupKind::Timeout => {
                        if let Some(atx) = parked.autocommit_tx {
                            engine.abort_tx(atx);
                        }
                        let tx_still_pending =
                            parked.conn_tx.is_some_and(|t| engine.is_tx_pending(t));
                        push_reply_to_worker(
                            parked.worker_id,
                            WriteReply {
                                handle: parked.handle,
                                meta: parked.meta,
                                conn_tx: parked.conn_tx,
                                tx_still_pending,
                                result: Err(ZenonError::LockNotAvailable(
                                    "canceling statement due to lock timeout".into(),
                                )),
                            },
                            reply_bus.out_rings,
                            reply_bus.out_efds,
                            reply_bus.notify_workers,
                        );
                        sent_reply = true;
                    }
                    LockWakeupKind::Granted { .. } | LockWakeupKind::Revoked { .. } => {}
                }
            } else if let Some(sw) = self.stream_waiters.remove(&w.waiter_id) {
                match w.kind {
                    LockWakeupKind::Granted {
                        fence_token,
                        lease_ms,
                        ..
                    } => {
                        push_lock_event(
                            stream_hub,
                            sw.ns_id,
                            sw.producer,
                            Some((sw.worker_id, sw.handle)),
                            sw.stream_id,
                            NativeFlags::PUSH | NativeFlags::EOS,
                            LockEventPayload {
                                status: LockEventStatus::Granted,
                                key: sw.key,
                                fence_token: fence_token.0,
                                waiter_id: w.waiter_id.0,
                                lease_ms,
                            },
                        );
                    }
                    LockWakeupKind::Timeout => {
                        push_lock_event(
                            stream_hub,
                            sw.ns_id,
                            sw.producer,
                            Some((sw.worker_id, sw.handle)),
                            sw.stream_id,
                            NativeFlags::PUSH | NativeFlags::EOS,
                            LockEventPayload {
                                status: LockEventStatus::Timeout,
                                key: sw.key,
                                fence_token: 0,
                                waiter_id: w.waiter_id.0,
                                lease_ms: 0,
                            },
                        );
                    }
                    _ => {}
                }
            } else if let LockWakeupKind::Revoked {
                key: LockKey::Advisory { ns_id, key },
                fence_token,
            } = w.kind
                && let LockOwner::Producer { producer_id, .. } = w.owner
            {
                push_lock_event(
                    stream_hub,
                    ns_id,
                    producer_id,
                    None,
                    0,
                    NativeFlags::PUSH | NativeFlags::EOS,
                    LockEventPayload {
                        status: LockEventStatus::Revoked,
                        key: key as i64,
                        fence_token: fence_token.0,
                        waiter_id: 0,
                        lease_ms: 0,
                    },
                );
            }
        }
        if sent_reply {
            flush_worker_signals(reply_bus.out_efds, reply_bus.notify_workers);
        }
        true
    }
}

#[derive(Clone, Copy)]
pub(super) struct StreamLockTarget {
    pub(super) worker_id: usize,
    pub(super) handle: ConnHandle,
    pub(super) ns_id: NamespaceId,
    pub(super) producer: ProducerId,
    pub(super) stream_id: u32,
}

fn push_lock_event(
    stream_hub: &StreamHub,
    ns_id: NamespaceId,
    producer: ProducerId,
    preferred: Option<(usize, ConnHandle)>,
    stream_id: u32,
    flags: u8,
    event: LockEventPayload,
) {
    let mut payload = Vec::with_capacity(33);
    event.encode(&mut payload);
    let _ = stream_hub.push_to_producer(ProducerPush {
        ns_id,
        producer,
        preferred,
        stream_id,
        op: NativeOp::LockEvent,
        flags,
        payload,
    });
}
