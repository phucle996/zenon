use std::cell::Cell;
use std::collections::VecDeque;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zenon_core::{BucketId, Lsn, NamespaceId, SpscRing, TableId};
use zenon_wal::{WalChangeOp, WalChangeRecord};

use crate::identity::ProducerId;

pub const MAX_PK_HINT_LEN: usize = 32;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitOpKind {
    Insert = 1,
    Update = 2,
    Delete = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitTapEvent {
    pub ns_id: NamespaceId,
    pub table_id: TableId,
    pub bucket_id: BucketId,
    pub lsn: Lsn,
    pub hlc_ts: u64,
    pub op: CommitOpKind,
    pub producer: ProducerId,
    pub pk_len: u8,
    pub pk_hint: [u8; MAX_PK_HINT_LEN],
}

const _: () = assert!(std::mem::size_of::<CommitTapEvent>() <= 128);

impl CommitTapEvent {
    #[inline]
    pub const fn new(
        ns_id: NamespaceId,
        table_id: TableId,
        bucket_id: BucketId,
        lsn: Lsn,
        hlc_ts: u64,
        op: CommitOpKind,
        producer: ProducerId,
    ) -> Self {
        Self {
            ns_id,
            table_id,
            bucket_id,
            lsn,
            hlc_ts,
            op,
            producer,
            pk_len: 0,
            pk_hint: [0u8; MAX_PK_HINT_LEN],
        }
    }

    #[inline]
    pub fn with_pk_hint(mut self, pk_bytes: &[u8]) -> Self {
        let len = pk_bytes.len().min(MAX_PK_HINT_LEN);
        self.pk_hint[..len].copy_from_slice(&pk_bytes[..len]);
        self.pk_len = len as u8;
        self
    }

    #[inline(always)]
    pub fn pk_hint(&self) -> &[u8] {
        let len = (self.pk_len as usize).min(MAX_PK_HINT_LEN);
        &self.pk_hint[..len]
    }

    #[inline]
    pub fn from_wal_change(rec: &WalChangeRecord) -> Self {
        let op = match rec.op {
            WalChangeOp::Insert => CommitOpKind::Insert,
            WalChangeOp::Update => CommitOpKind::Update,
            WalChangeOp::Delete => CommitOpKind::Delete,
        };
        let producer = ProducerId::new(rec.producer_str()).unwrap_or(ProducerId::ZENON);
        Self::new(
            rec.ns_id,
            rec.table_id,
            rec.bucket_id,
            rec.lsn,
            rec.hlc_ts,
            op,
            producer,
        )
        .with_pk_hint(&rec.pk)
    }
}

#[repr(align(64))]
struct AlignedCounter(AtomicU64);

struct CommitTapInner {
    ring: SpscRing<CommitTapEvent>,
    dropped: AlignedCounter,
}

pub struct CommitTapProducer {
    inner: Arc<CommitTapInner>,
    _not_sync: PhantomData<Cell<()>>,
}

pub struct CommitTapConsumer {
    inner: Arc<CommitTapInner>,
    _not_sync: PhantomData<Cell<()>>,
}

const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<CommitTapProducer>();
    assert_send::<CommitTapConsumer>();
};

pub fn commit_tap_channel(capacity: usize) -> (CommitTapProducer, CommitTapConsumer) {
    let inner = Arc::new(CommitTapInner {
        ring: SpscRing::with_capacity(capacity),
        dropped: AlignedCounter(AtomicU64::new(0)),
    });
    (
        CommitTapProducer {
            inner: Arc::clone(&inner),
            _not_sync: PhantomData,
        },
        CommitTapConsumer {
            inner,
            _not_sync: PhantomData,
        },
    )
}

impl CommitTapProducer {
    #[inline(always)]
    pub fn try_publish(&self, event: CommitTapEvent) -> bool {
        if self.inner.ring.try_push(event).is_err() {
            self.inner.dropped.0.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    #[inline(always)]
    pub fn dropped_count(&self) -> u64 {
        self.inner.dropped.0.load(Ordering::Relaxed)
    }
}

impl CommitTapConsumer {
    #[inline]
    pub fn drain_into(&self, out: &mut Vec<CommitTapEvent>, max: usize) -> usize {
        let mut n = 0;
        while n < max {
            let Some(ev) = self.inner.ring.try_pop() else {
                break;
            };
            out.push(ev);
            n += 1;
        }
        n
    }

    #[inline(always)]
    pub fn dropped_count(&self) -> u64 {
        self.inner.dropped.0.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct NsReplayRing {
    max_events: usize,
    events: VecDeque<CommitTapEvent>,
    evicted_up_to_lsn: u64,
    latest_lsn: u64,
}

impl NsReplayRing {
    pub(crate) fn new(max_events: usize) -> Self {
        let cap = max_events.max(1);
        Self {
            max_events: cap,
            events: VecDeque::with_capacity(cap.min(256)),
            evicted_up_to_lsn: 0,
            latest_lsn: 0,
        }
    }

    pub(crate) fn push(&mut self, ev: CommitTapEvent) {
        if self.events.len() >= self.max_events
            && let Some(old) = self.events.pop_front()
        {
            self.evicted_up_to_lsn = self.evicted_up_to_lsn.max(old.lsn.0);
        }
        self.latest_lsn = self.latest_lsn.max(ev.lsn.0);
        self.events.push_back(ev);
    }

    #[inline(always)]
    pub(crate) fn evicted_up_to_lsn(&self) -> u64 {
        self.evicted_up_to_lsn
    }

    #[inline(always)]
    pub(crate) fn latest_lsn(&self) -> u64 {
        self.latest_lsn
    }

    pub(crate) fn collect_after(
        &self,
        table_id: TableId,
        after_lsn: u64,
        out: &mut Vec<CommitTapEvent>,
    ) {
        for ev in &self.events {
            if ev.table_id == table_id && ev.lsn.0 > after_lsn {
                out.push(*ev);
            }
        }
    }
}
