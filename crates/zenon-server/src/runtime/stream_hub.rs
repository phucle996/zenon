use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use hashbrown::HashMap;
use zenon_config::StreamConfig;
use zenon_core::{Lsn, NamespaceId, Result, SpscRing, TableId, TxId};
use zenon_identity::{IdentitySnapshot, UserId};
use zenon_stream::{
    ClientSessionKey, CommitTapEvent, ConnStreamTarget, ListenOpenReq, NotifyEngine,
    NotifyOutbound, ProducerId, StageNotifyReq, WatchConfig, WatchDeliveryMode, WatchEngine,
    WatchOpenReq, WatchOpenStatus, WatchOutbound, WireNotifyPush, WireWatchEvent, WireWatchGap,
};
use zenon_transport::{NativeFlags, NativeOp};
use zenon_wal::{
    WalChangeRecord, WalPollOutcome, WalReaderId, WalReaderKind, WalReaderPolicy, WalReaderSpec,
    WalRingBroker,
};

use crate::ingress::ConnHandle;
use crate::runtime::server::EventFd;

pub(crate) struct StreamPushMsg {
    pub(crate) handle: ConnHandle,
    pub(crate) stream_id: u32,
    pub(crate) ns_id: u32,
    pub(crate) bucket_id: u16,
    pub(crate) tx_id: u64,
    pub(crate) op: NativeOp,
    pub(crate) flags: u8,
    pub(crate) payload: Vec<u8>,
}

const STREAM_PUSH_RING_CAP: usize = 512;
const MAX_OVERFLOW_QUEUE: usize = 4096;

#[repr(align(64))]
struct WorkerPushSlot {
    has_overflow: AtomicBool,
    writer_ring: SpscRing<StreamPushMsg>,
    overflow_queue: Mutex<VecDeque<StreamPushMsg>>,
    efd: Arc<EventFd>,
}

#[derive(Clone, Copy)]
struct ProducerConnRoute {
    worker_id: usize,
    handle: ConnHandle,
    session_id: u64,
}

pub(crate) struct ProducerPush {
    pub(crate) ns_id: NamespaceId,
    pub(crate) producer: ProducerId,
    pub(crate) preferred: Option<(usize, ConnHandle)>,
    pub(crate) stream_id: u32,
    pub(crate) op: NativeOp,
    pub(crate) flags: u8,
    pub(crate) payload: Vec<u8>,
}

struct StreamHubInner {
    watch: WatchEngine,
    notify: NotifyEngine,
    conn_routes: HashMap<u64, (usize, ConnHandle)>,
    producer_conns: HashMap<(NamespaceId, ProducerId), Vec<ProducerConnRoute>>,
    conn_producers: HashMap<u64, Vec<(NamespaceId, ProducerId)>>,
    coalesce_interval_ns: u64,
    last_flush_ns: u64,
    watch_out_scratch: Vec<WatchOutbound>,
    notify_out_scratch: Vec<NotifyOutbound>,
    wal_scratch: Vec<Arc<WalChangeRecord>>,
}

pub(crate) struct StreamHub {
    enabled: bool,
    watch_reader: Option<WalReaderId>,
    staged_notify_count: AtomicUsize,
    inner: Mutex<StreamHubInner>,
    worker_slots: Vec<WorkerPushSlot>,
}

impl StreamHub {
    pub(crate) fn new(
        cfg: &StreamConfig,
        wal_broker: &WalRingBroker,
        worker_efds: Vec<Arc<EventFd>>,
    ) -> Self {
        let watch_cfg = WatchConfig {
            replay_max_events_per_ns: cfg.replay_max_events_per_ns.max(1),
            resume_ttl_ns: cfg.resume_ttl_ms.saturating_mul(1_000_000),
        };
        let watch_reader = if cfg.enabled {
            wal_broker
                .register_reader(WalReaderSpec {
                    name: "watch-hub".into(),
                    kind: WalReaderKind::Watch,
                    policy: WalReaderPolicy::Evictable {
                        max_lag_entries: (cfg.replay_max_events_per_ns.max(256)) as u64,
                    },
                    ns_filter: None,
                    start_after_lsn: 0,
                    durable: false,
                })
                .ok()
        } else {
            None
        };
        let worker_slots = worker_efds
            .into_iter()
            .map(|efd| WorkerPushSlot {
                has_overflow: AtomicBool::new(false),
                writer_ring: SpscRing::with_capacity(STREAM_PUSH_RING_CAP),
                overflow_queue: Mutex::new(VecDeque::with_capacity(16)),
                efd,
            })
            .collect();
        Self {
            enabled: cfg.enabled,
            watch_reader,
            staged_notify_count: AtomicUsize::new(0),
            inner: Mutex::new(StreamHubInner {
                watch: WatchEngine::new(watch_cfg),
                notify: NotifyEngine::new(watch_cfg.resume_ttl_ns),
                conn_routes: HashMap::new(),
                producer_conns: HashMap::new(),
                conn_producers: HashMap::new(),
                coalesce_interval_ns: cfg.coalesce_interval_ms.saturating_mul(1_000_000),
                last_flush_ns: 0,
                watch_out_scratch: Vec::with_capacity(32),
                notify_out_scratch: Vec::with_capacity(32),
                wal_scratch: Vec::with_capacity(64),
            }),
            worker_slots,
        }
    }

    #[inline(always)]
    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled
    }

    #[inline(always)]
    pub(crate) fn has_pending_for_worker(&self, worker_id: usize) -> bool {
        self.worker_slots.get(worker_id).is_some_and(|s| {
            !s.writer_ring.is_empty() || s.has_overflow.load(Ordering::Acquire)
        })
    }

    pub(crate) fn drain_worker_pushes(&self, worker_id: usize, out: &mut Vec<StreamPushMsg>) {
        let Some(slot) = self.worker_slots.get(worker_id) else {
            return;
        };
        while let Some(msg) = slot.writer_ring.try_pop() {
            out.push(msg);
        }
        if slot.has_overflow.load(Ordering::Acquire) {
            let mut q = slot
                .overflow_queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            while let Some(msg) = q.pop_front() {
                out.push(msg);
            }
            slot.has_overflow.store(false, Ordering::Release);
        }
    }

    pub(crate) fn watch_open(
        &self,
        worker_id: usize,
        handle: ConnHandle,
        req: WatchOpenReq,
        snap: &IdentitySnapshot,
    ) -> Result<WatchOpenStatus> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.conn_routes
            .insert(req.target.conn_id, (worker_id, handle));
        let mut replay = Vec::new();
        let status = g.watch.open_or_resume(req, snap, &mut replay)?;
        self.dispatch_watch_outbound(&g.conn_routes, &replay);
        Ok(status)
    }

    pub(crate) fn watch_ack(
        &self,
        session: ClientSessionKey,
        table_id: TableId,
        mode: WatchDeliveryMode,
        lsn: u64,
    ) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.watch.ack_lsn(session, table_id, mode, lsn)
    }

    pub(crate) fn watch_close(&self, target: ConnStreamTarget) -> usize {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.watch.close_stream(target)
    }

    pub(crate) fn listen_open(
        &self,
        worker_id: usize,
        handle: ConnHandle,
        req: ListenOpenReq<'_>,
        snap: &IdentitySnapshot,
    ) -> Result<u64> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.conn_routes
            .insert(req.target.conn_id, (worker_id, handle));
        g.notify.open_or_resume_listener(req, snap)
    }

    pub(crate) fn listen_close(&self, target: ConnStreamTarget) -> usize {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.notify.close_stream(target)
    }

    pub(crate) fn notify_stage_tx(
        &self,
        req: StageNotifyReq<'_>,
        snap: &IdentitySnapshot,
    ) -> Result<()> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.notify.stage_tx_notify(req, snap)?;
        self.staged_notify_count.fetch_add(1, Ordering::Release);
        Ok(())
    }

    pub(crate) fn notify_send_autocommit(
        &self,
        req: StageNotifyReq<'_>,
        lsn: Lsn,
        hlc_ts: u64,
        snap: &IdentitySnapshot,
    ) -> Result<usize> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let tx_id = req.tx_id;
        g.notify.stage_tx_notify(req, snap)?;
        let mut out = Vec::new();
        let delivered = g.notify.commit_tx(tx_id, lsn, hlc_ts, snap, &mut out);
        self.dispatch_notify_outbound(&g.conn_routes, &out);
        Ok(delivered)
    }

    #[inline]
    pub(crate) fn notify_commit_tx(
        &self,
        tx_id: TxId,
        lsn: Lsn,
        hlc_ts: u64,
        snap: &IdentitySnapshot,
    ) {
        if self.staged_notify_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out = Vec::new();
        let delivered = g.notify.commit_tx(tx_id, lsn, hlc_ts, snap, &mut out);
        if delivered > 0 {
            self.staged_notify_count
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                    Some(c.saturating_sub(1))
                })
                .ok();
        }
        if !out.is_empty() {
            self.dispatch_notify_outbound(&g.conn_routes, &out);
        }
    }

    #[inline]
    pub(crate) fn notify_rollback_tx(&self, tx_id: TxId) {
        if self.staged_notify_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let removed = g.notify.rollback_tx(tx_id);
        if removed > 0 {
            self.staged_notify_count
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                    Some(c.saturating_sub(removed))
                })
                .ok();
        }
    }

    pub(crate) fn register_producer_conn(
        &self,
        ns_id: NamespaceId,
        producer: ProducerId,
        worker_id: usize,
        handle: ConnHandle,
        session_id: u64,
    ) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.conn_routes.insert(session_id, (worker_id, handle));
        let key = (ns_id, producer);
        let list = g.producer_conns.entry(key).or_default();
        if !list.iter().any(|r| r.session_id == session_id) {
            list.push(ProducerConnRoute {
                worker_id,
                handle,
                session_id,
            });
            g.conn_producers.entry(session_id).or_default().push(key);
        }
    }

    pub(crate) fn push_to_producer(&self, msg: ProducerPush) -> bool {
        let target = {
            let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(list) = g.producer_conns.get(&(msg.ns_id, msg.producer)) else {
                return false;
            };
            if let Some((pw, ph)) = msg.preferred
                && list.iter().any(|r| r.worker_id == pw && r.handle == ph)
            {
                (pw, ph)
            } else if let Some(first) = list.first() {
                (first.worker_id, first.handle)
            } else {
                return false;
            }
        };
        self.push_from_writer(
            target.0,
            StreamPushMsg {
                handle: target.1,
                stream_id: msg.stream_id,
                ns_id: msg.ns_id.0,
                bucket_id: 0,
                tx_id: 0,
                op: msg.op,
                flags: msg.flags,
                payload: msg.payload,
            },
        );
        true
    }

    pub(crate) fn detach_connection(&self, conn_id: u64, now_ns: u64) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = g.watch.detach_connection(conn_id, now_ns);
        let _ = g.notify.detach_connection(conn_id, now_ns);
        g.conn_routes.remove(&conn_id);
        if let Some(keys) = g.conn_producers.remove(&conn_id) {
            for key in keys {
                let empty = if let Some(list) = g.producer_conns.get_mut(&key) {
                    list.retain(|r| r.session_id != conn_id);
                    list.is_empty()
                } else {
                    false
                };
                if empty {
                    g.producer_conns.remove(&key);
                }
            }
        }
    }

    pub(crate) fn drain_wal_and_tick(
        &self,
        wal_broker: &WalRingBroker,
        snap: &IdentitySnapshot,
        now_ns: u64,
    ) {
        if !self.enabled {
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let inner = &mut *g;
        inner.watch_out_scratch.clear();
        inner.notify_out_scratch.clear();

        if let Some(reader_id) = self.watch_reader
            && let WalPollOutcome::Records { last_lsn, .. } =
                wal_broker.poll_batch(reader_id, 64, &mut inner.wal_scratch)
        {
            for rec in &inner.wal_scratch {
                let ev = CommitTapEvent::from_wal_change(rec);
                inner
                    .watch
                    .ingest_commit(&ev, snap, &mut inner.watch_out_scratch);
            }
            wal_broker.ack(reader_id, last_lsn);
        }

        if inner.coalesce_interval_ns == 0
            || now_ns.saturating_sub(inner.last_flush_ns) >= inner.coalesce_interval_ns
        {
            inner.last_flush_ns = now_ns;
            inner.watch.flush_coalesced(&mut inner.watch_out_scratch);
            let _ = inner.watch.expire_detached(now_ns);
            let _ = inner.notify.expire_detached(now_ns);
        }

        let _ = inner
            .watch
            .reconcile_identity_epoch(snap, &mut inner.watch_out_scratch);
        let _ = inner
            .notify
            .reconcile_identity_epoch(snap, &mut inner.notify_out_scratch);

        if !inner.watch_out_scratch.is_empty() {
            self.dispatch_watch_outbound(&inner.conn_routes, &inner.watch_out_scratch);
        }
        if !inner.notify_out_scratch.is_empty() {
            self.dispatch_notify_outbound(&inner.conn_routes, &inner.notify_out_scratch);
        }
    }

    fn dispatch_watch_outbound(
        &self,
        routes: &HashMap<u64, (usize, ConnHandle)>,
        items: &[WatchOutbound],
    ) {
        let mut wake_mask = 0u128;
        for item in items {
            match item {
                WatchOutbound::Event {
                    target,
                    ns_id,
                    table_id,
                    bucket_id,
                    lsn,
                    hlc_ts,
                    op,
                    producer,
                    coalesced_count,
                } => {
                    let Some(&(worker_id, handle)) = routes.get(&target.conn_id) else {
                        continue;
                    };
                    let mut payload = Vec::with_capacity(64);
                    WireWatchEvent {
                        table_id: *table_id,
                        bucket_id: *bucket_id,
                        lsn: *lsn,
                        hlc_ts: *hlc_ts,
                        op: *op,
                        coalesced_count: *coalesced_count,
                        producer: *producer,
                    }
                    .encode_into(&mut payload);
                    let mut flags = NativeFlags::PUSH;
                    if *coalesced_count > 1 {
                        flags |= NativeFlags::COALESCED;
                    }
                    self.push_to_worker_nosig(
                        worker_id,
                        StreamPushMsg {
                            handle,
                            stream_id: target.stream_id,
                            ns_id: ns_id.0,
                            bucket_id: bucket_id.0,
                            tx_id: 0,
                            op: NativeOp::WatchEvent,
                            flags,
                            payload,
                        },
                        &mut wake_mask,
                    );
                }
                WatchOutbound::GapDetected {
                    target,
                    ns_id,
                    table_id,
                    missed_from_lsn,
                    resume_lsn,
                } => {
                    let Some(&(worker_id, handle)) = routes.get(&target.conn_id) else {
                        continue;
                    };
                    let mut payload = Vec::with_capacity(20);
                    WireWatchGap {
                        table_id: *table_id,
                        missed_from_lsn: *missed_from_lsn,
                        resume_lsn: *resume_lsn,
                    }
                    .encode_into(&mut payload);
                    self.push_to_worker_nosig(
                        worker_id,
                        StreamPushMsg {
                            handle,
                            stream_id: target.stream_id,
                            ns_id: ns_id.0,
                            bucket_id: 0,
                            tx_id: 0,
                            op: NativeOp::WatchEvent,
                            flags: NativeFlags::PUSH | NativeFlags::GAP,
                            payload,
                        },
                        &mut wake_mask,
                    );
                }
                WatchOutbound::Revoked {
                    target,
                    ns_id,
                    table_id,
                } => {
                    let Some(&(worker_id, handle)) = routes.get(&target.conn_id) else {
                        continue;
                    };
                    let msg = format!("watch revoked on table {}", table_id.0);
                    self.push_to_worker_nosig(
                        worker_id,
                        StreamPushMsg {
                            handle,
                            stream_id: target.stream_id,
                            ns_id: ns_id.0,
                            bucket_id: 0,
                            tx_id: 0,
                            op: NativeOp::WatchClose,
                            flags: NativeFlags::PUSH | NativeFlags::EOS | NativeFlags::ERROR,
                            payload: msg.into_bytes(),
                        },
                        &mut wake_mask,
                    );
                }
            }
        }
        self.flush_wake_mask(wake_mask);
    }

    fn dispatch_notify_outbound(
        &self,
        routes: &HashMap<u64, (usize, ConnHandle)>,
        items: &[NotifyOutbound],
    ) {
        let mut wake_mask = 0u128;
        for item in items {
            match item {
                NotifyOutbound::Push {
                    target,
                    ns_id,
                    channel_hash,
                    lsn,
                    hlc_ts,
                    producer,
                    payload,
                } => {
                    let Some(&(worker_id, handle)) = routes.get(&target.conn_id) else {
                        continue;
                    };
                    let mut encoded = Vec::with_capacity(64 + payload.len());
                    WireNotifyPush {
                        channel_hash: *channel_hash,
                        lsn: *lsn,
                        hlc_ts: *hlc_ts,
                        producer: *producer,
                        payload: payload.clone(),
                    }
                    .encode_into(&mut encoded);
                    self.push_to_worker_nosig(
                        worker_id,
                        StreamPushMsg {
                            handle,
                            stream_id: target.stream_id,
                            ns_id: ns_id.0,
                            bucket_id: 0,
                            tx_id: 0,
                            op: NativeOp::NotifyPush,
                            flags: NativeFlags::PUSH,
                            payload: encoded,
                        },
                        &mut wake_mask,
                    );
                }
                NotifyOutbound::Revoked { target, ns_id, .. } => {
                    let Some(&(worker_id, handle)) = routes.get(&target.conn_id) else {
                        continue;
                    };
                    self.push_to_worker_nosig(
                        worker_id,
                        StreamPushMsg {
                            handle,
                            stream_id: target.stream_id,
                            ns_id: ns_id.0,
                            bucket_id: 0,
                            tx_id: 0,
                            op: NativeOp::ListenClose,
                            flags: NativeFlags::PUSH | NativeFlags::EOS | NativeFlags::ERROR,
                            payload: b"listen revoked".to_vec(),
                        },
                        &mut wake_mask,
                    );
                }
            }
        }
        self.flush_wake_mask(wake_mask);
    }

    pub(crate) fn push_to_conn(&self, worker_id: usize, msg: StreamPushMsg) {
        self.push_from_writer(worker_id, msg);
    }

    fn push_from_writer(&self, worker_id: usize, msg: StreamPushMsg) {
        let Some(slot) = self.worker_slots.get(worker_id) else {
            return;
        };
        if let Err(returned) = slot.writer_ring.try_push(msg) {
            let mut q = slot
                .overflow_queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if q.len() < MAX_OVERFLOW_QUEUE {
                q.push_back(returned);
                slot.has_overflow.store(true, Ordering::Release);
            }
        }
        slot.efd.signal();
    }

    fn push_to_worker_nosig(&self, worker_id: usize, msg: StreamPushMsg, wake_mask: &mut u128) {
        let Some(slot) = self.worker_slots.get(worker_id) else {
            return;
        };
        {
            let mut q = slot
                .overflow_queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if q.len() < MAX_OVERFLOW_QUEUE {
                q.push_back(msg);
                slot.has_overflow.store(true, Ordering::Release);
            }
        }
        if worker_id < 128 {
            *wake_mask |= 1u128 << worker_id;
        } else {
            slot.efd.signal();
        }
    }

    fn flush_wake_mask(&self, mut mask: u128) {
        while mask != 0 {
            let w = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if let Some(slot) = self.worker_slots.get(w) {
                slot.efd.signal();
            }
        }
    }
}

#[inline]
pub(crate) fn session_key_for_conn(
    ns_id: NamespaceId,
    user_id: UserId,
    producer_id: ProducerId,
) -> ClientSessionKey {
    ClientSessionKey {
        ns_id,
        user_id,
        producer_id,
    }
}
