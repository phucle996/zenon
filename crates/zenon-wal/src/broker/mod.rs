use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::Duration;

use zenon_core::{BucketId, Lsn, NamespaceId, Result, TableId, ZenonError, crc32c, fsync_dir};

pub const MAX_WAL_READERS: usize = 64;
const READER_INDEX_MASK: usize = MAX_WAL_READERS - 1;
const CKPT_MAGIC: [u8; 4] = *b"WRC1";
const CKPT_VERSION: u8 = 1;
const ALL_NAMESPACES_SENTINEL: u64 = u64::MAX;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WalChangeOp {
    Insert = 1,
    Update = 2,
    Delete = 3,
}

impl WalChangeOp {
    #[inline(always)]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Insert),
            2 => Some(Self::Update),
            3 => Some(Self::Delete),
            _ => None,
        }
    }

    #[inline(always)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Insert => "insert",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WalReaderKind {
    Checkpointer = 1,
    Watch = 2,
    CdcSink = 3,
    Replication = 4,
    Pitr = 5,
}

impl WalReaderKind {
    #[inline(always)]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Checkpointer),
            2 => Some(Self::Watch),
            3 => Some(Self::CdcSink),
            4 => Some(Self::Replication),
            5 => Some(Self::Pitr),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalReaderPolicy {
    Critical,
    Evictable { max_lag_entries: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WalReaderId(pub u8);

impl WalReaderId {
    #[inline(always)]
    pub const fn bit(self) -> u64 {
        1u64 << (self.0 as u32)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalChangeRecord {
    pub lsn: Lsn,
    pub hlc_ts: u64,
    pub ns_id: NamespaceId,
    pub table_id: TableId,
    pub bucket_id: BucketId,
    pub op: WalChangeOp,
    pub producer_len: u8,
    pub producer: [u8; 32],
    pub pk: Vec<u8>,
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
}

impl WalChangeRecord {
    #[inline]
    pub fn producer_str(&self) -> &str {
        let len = (self.producer_len as usize).min(self.producer.len());
        std::str::from_utf8(&self.producer[..len]).unwrap_or("")
    }

    #[inline]
    pub fn set_producer(&mut self, raw: &[u8]) {
        let len = raw.len().min(self.producer.len());
        self.producer = [0u8; 32];
        self.producer[..len].copy_from_slice(&raw[..len]);
        self.producer_len = len as u8;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalReaderSpec {
    pub name: String,
    pub kind: WalReaderKind,
    pub policy: WalReaderPolicy,
    pub ns_filter: Option<NamespaceId>,
    pub start_after_lsn: u64,
    pub durable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalPollOutcome {
    Empty,
    Records {
        count: usize,
        last_lsn: u64,
    },
    GapDetected {
        missed_from_lsn: u64,
        resume_lsn: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedWalReaderCheckpoint {
    pub name: String,
    pub kind: WalReaderKind,
    pub ns_filter: Option<NamespaceId>,
    pub acked_lsn: u64,
}

#[derive(Debug, Clone)]
struct WalReaderMeta {
    name: String,
    kind: WalReaderKind,
    durable: bool,
}

#[repr(align(64))]
struct WalReaderSlot {
    acked_lsn: AtomicU64,
    cursor_lsn: AtomicU64,
    gap_from_lsn: AtomicU64,
    evictions: AtomicU64,
    max_lag_entries: AtomicU64,
    ns_filter: AtomicU64,
    is_critical: AtomicBool,
}

const _: () = assert!(std::mem::size_of::<WalReaderSlot>() == 64);
const _: () = assert!(std::mem::align_of::<WalReaderSlot>() == 64);

impl WalReaderSlot {
    fn new() -> Self {
        Self {
            acked_lsn: AtomicU64::new(0),
            cursor_lsn: AtomicU64::new(0),
            gap_from_lsn: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            max_lag_entries: AtomicU64::new(0),
            ns_filter: AtomicU64::new(ALL_NAMESPACES_SENTINEL),
            is_critical: AtomicBool::new(false),
        }
    }
}

#[repr(align(64))]
struct BrokerMasks {
    active_mask: AtomicU64,
    critical_mask: AtomicU64,
}

const _: () = assert!(std::mem::size_of::<BrokerMasks>() == 64);
const _: () = assert!(std::mem::align_of::<BrokerMasks>() == 64);

#[repr(align(64))]
struct BrokerPublishState {
    latest_lsn: AtomicU64,
    evicted_up_to_lsn: AtomicU64,
    total_published: AtomicU64,
    total_evictions: AtomicU64,
}

const _: () = assert!(std::mem::size_of::<BrokerPublishState>() == 64);
const _: () = assert!(std::mem::align_of::<BrokerPublishState>() == 64);

struct RingData {
    slots: Box<[Option<Arc<WalChangeRecord>>]>,
    head_seq: u64,
    latest_lsn: u64,
    evicted_up_to_lsn: u64,
}

pub struct WalRingBroker {
    masks: BrokerMasks,
    publish: BrokerPublishState,
    capacity: usize,
    readers: Box<[WalReaderSlot; MAX_WAL_READERS]>,
    reader_meta: Mutex<Box<[Option<WalReaderMeta>; MAX_WAL_READERS]>>,
    ring: RwLock<RingData>,
    wake_mu: Mutex<u64>,
    wake_cv: Condvar,
}

impl WalRingBroker {
    pub fn new(capacity: usize, initial_lsn: u64) -> Self {
        let cap = capacity.max(64).next_power_of_two();
        let slots = vec![None; cap].into_boxed_slice();
        let readers: Box<[WalReaderSlot; MAX_WAL_READERS]> =
            Box::new(std::array::from_fn(|_| WalReaderSlot::new()));
        let reader_meta: Box<[Option<WalReaderMeta>; MAX_WAL_READERS]> =
            Box::new(std::array::from_fn(|_| None));
        Self {
            masks: BrokerMasks {
                active_mask: AtomicU64::new(0),
                critical_mask: AtomicU64::new(0),
            },
            publish: BrokerPublishState {
                latest_lsn: AtomicU64::new(initial_lsn),
                evicted_up_to_lsn: AtomicU64::new(initial_lsn),
                total_published: AtomicU64::new(0),
                total_evictions: AtomicU64::new(0),
            },
            capacity: cap,
            readers,
            reader_meta: Mutex::new(reader_meta),
            ring: RwLock::new(RingData {
                slots,
                head_seq: 0,
                latest_lsn: initial_lsn,
                evicted_up_to_lsn: initial_lsn,
            }),
            wake_mu: Mutex::new(0),
            wake_cv: Condvar::new(),
        }
    }

    #[inline(always)]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline(always)]
    pub fn latest_lsn(&self) -> u64 {
        self.publish.latest_lsn.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn evicted_up_to_lsn(&self) -> u64 {
        self.publish.evicted_up_to_lsn.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn active_reader_mask(&self) -> u64 {
        self.masks.active_mask.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn active_reader_count(&self) -> u32 {
        self.masks.active_mask.load(Ordering::Acquire).count_ones()
    }

    #[inline(always)]
    pub fn total_published(&self) -> u64 {
        self.publish.total_published.load(Ordering::Relaxed)
    }

    #[inline(always)]
    pub fn total_evictions(&self) -> u64 {
        self.publish.total_evictions.load(Ordering::Relaxed)
    }

    #[cold]
    #[inline(never)]
    pub fn register_reader(&self, spec: WalReaderSpec) -> Result<WalReaderId> {
        if spec.name.is_empty() || spec.name.len() > 128 {
            return Err(ZenonError::InvalidArg(
                "wal reader name length must be 1..=128".into(),
            ));
        }
        let mut cur = self.masks.active_mask.load(Ordering::Acquire);
        let slot_idx = loop {
            let free = !cur;
            if free == 0 {
                return Err(ZenonError::Full(
                    "wal ring reader table full (max 64)".into(),
                ));
            }
            let idx = (free.trailing_zeros() as usize) & READER_INDEX_MASK;
            let bit = 1u64 << idx;
            match self.masks.active_mask.compare_exchange_weak(
                cur,
                cur | bit,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break idx,
                Err(next) => cur = next,
            }
        };

        let slot = &self.readers[slot_idx];
        let (is_crit, max_lag) = match spec.policy {
            WalReaderPolicy::Critical => (true, 0),
            WalReaderPolicy::Evictable { max_lag_entries } => (false, max_lag_entries),
        };
        let ns_raw = spec
            .ns_filter
            .map_or(ALL_NAMESPACES_SENTINEL, |n| u64::from(n.0));

        let evicted = self.publish.evicted_up_to_lsn.load(Ordering::Acquire);
        let (init_lsn, gap) = if spec.start_after_lsn > 0 && spec.start_after_lsn < evicted {
            (evicted, spec.start_after_lsn.saturating_add(1))
        } else {
            (spec.start_after_lsn, 0)
        };

        slot.acked_lsn.store(init_lsn, Ordering::Release);
        slot.cursor_lsn.store(init_lsn, Ordering::Release);
        slot.gap_from_lsn.store(gap, Ordering::Release);
        slot.evictions.store(0, Ordering::Release);
        slot.max_lag_entries.store(max_lag, Ordering::Release);
        slot.ns_filter.store(ns_raw, Ordering::Release);
        slot.is_critical.store(is_crit, Ordering::Release);
        {
            let mut meta = self.reader_meta.lock().unwrap_or_else(|e| e.into_inner());
            meta[slot_idx] = Some(WalReaderMeta {
                name: spec.name,
                kind: spec.kind,
                durable: spec.durable,
            });
        }

        let bit = 1u64 << slot_idx;
        if is_crit {
            self.masks.critical_mask.fetch_or(bit, Ordering::AcqRel);
        } else {
            self.masks.critical_mask.fetch_and(!bit, Ordering::AcqRel);
        }
        Ok(WalReaderId(slot_idx as u8))
    }

    #[cold]
    #[inline(never)]
    pub fn unregister_reader(&self, id: WalReaderId) -> bool {
        let idx = usize::from(id.0);
        if idx >= MAX_WAL_READERS {
            return false;
        }
        let bit = id.bit();
        self.masks.critical_mask.fetch_and(!bit, Ordering::AcqRel);
        let prev = self.masks.active_mask.fetch_and(!bit, Ordering::AcqRel);
        if (prev & bit) == 0 {
            return false;
        }
        let mut meta = self.reader_meta.lock().unwrap_or_else(|e| e.into_inner());
        meta[idx] = None;
        true
    }

    #[inline(always)]
    pub fn reader_acked_lsn(&self, id: WalReaderId) -> u64 {
        let Some(slot) = self.readers.get(usize::from(id.0)) else {
            return 0;
        };
        slot.acked_lsn.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn reader_evictions(&self, id: WalReaderId) -> u64 {
        let Some(slot) = self.readers.get(usize::from(id.0)) else {
            return 0;
        };
        slot.evictions.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn ack(&self, id: WalReaderId, lsn: u64) {
        let Some(slot) = self.readers.get(usize::from(id.0)) else {
            return;
        };
        slot.acked_lsn.fetch_max(lsn, Ordering::Release);
        slot.cursor_lsn.fetch_max(lsn, Ordering::Release);
    }

    #[inline]
    pub fn pin_mask_for_lsn(&self, slot_max_lsn: u64) -> u64 {
        if slot_max_lsn == 0 {
            return 0;
        }
        let mut active = self.masks.active_mask.load(Ordering::Acquire);
        let mut pins = 0u64;
        while active != 0 {
            let idx = (active.trailing_zeros() as usize) & READER_INDEX_MASK;
            let bit = 1u64 << idx;
            active &= !bit;
            if self.readers[idx].acked_lsn.load(Ordering::Acquire) < slot_max_lsn {
                pins |= bit;
            }
        }
        pins
    }

    #[inline]
    pub fn critical_pin_mask_for_lsn(&self, slot_max_lsn: u64) -> u64 {
        if slot_max_lsn == 0 {
            return 0;
        }
        let mut mask = self.masks.active_mask.load(Ordering::Acquire)
            & self.masks.critical_mask.load(Ordering::Acquire);
        let mut pins = 0u64;
        while mask != 0 {
            let idx = (mask.trailing_zeros() as usize) & READER_INDEX_MASK;
            let bit = 1u64 << idx;
            mask &= !bit;
            if self.readers[idx].acked_lsn.load(Ordering::Acquire) < slot_max_lsn {
                pins |= bit;
            }
        }
        pins
    }

    #[inline]
    pub fn reclaimable_lsn(&self, checkpoint_lsn: u64) -> u64 {
        let mut effective = checkpoint_lsn;
        let mut active = self.masks.active_mask.load(Ordering::Acquire);
        while active != 0 {
            let idx = (active.trailing_zeros() as usize) & READER_INDEX_MASK;
            let bit = 1u64 << idx;
            active &= !bit;
            let acked = self.readers[idx].acked_lsn.load(Ordering::Acquire);
            if acked < effective {
                effective = acked;
            }
        }
        effective
    }

    #[inline]
    pub fn reclaimable_critical_lsn(&self, checkpoint_lsn: u64) -> u64 {
        let mut effective = checkpoint_lsn;
        let mut mask = self.masks.active_mask.load(Ordering::Acquire)
            & self.masks.critical_mask.load(Ordering::Acquire);
        while mask != 0 {
            let idx = (mask.trailing_zeros() as usize) & READER_INDEX_MASK;
            let bit = 1u64 << idx;
            mask &= !bit;
            let acked = self.readers[idx].acked_lsn.load(Ordering::Acquire);
            if acked < effective {
                effective = acked;
            }
        }
        effective
    }

    pub fn publish_batch<I>(&self, records: I) -> u64
    where
        I: IntoIterator<Item = WalChangeRecord>,
    {
        let mut pushed = 0u64;
        let (latest, evicted) = {
            let mut ring = self.ring.write().unwrap_or_else(|e| e.into_inner());
            let mask = ring.slots.len().wrapping_sub(1);
            for mut rec in records {
                if rec.lsn.0 <= ring.latest_lsn {
                    rec.lsn = Lsn(ring.latest_lsn.saturating_add(1));
                }
                let rec_lsn = rec.lsn.0;
                let idx = (ring.head_seq as usize) & mask;
                let old = ring
                    .slots
                    .get_mut(idx)
                    .and_then(|slot| slot.replace(Arc::new(rec)));
                if let Some(old) = old {
                    ring.evicted_up_to_lsn = ring.evicted_up_to_lsn.max(old.lsn.0);
                }
                ring.latest_lsn = rec_lsn;
                ring.head_seq = ring.head_seq.saturating_add(1);
                pushed += 1;
            }
            (ring.latest_lsn, ring.evicted_up_to_lsn)
        };

        if pushed == 0 {
            return latest;
        }

        self.publish
            .evicted_up_to_lsn
            .store(evicted, Ordering::Release);
        self.publish.latest_lsn.store(latest, Ordering::Release);
        self.publish
            .total_published
            .fetch_add(pushed, Ordering::Relaxed);
        self.enforce_evictable_bounds(latest, evicted);

        let mut epoch = self.wake_mu.lock().unwrap_or_else(|e| e.into_inner());
        *epoch = epoch.saturating_add(1);
        self.wake_cv.notify_all();
        latest
    }

    fn enforce_evictable_bounds(&self, latest_lsn: u64, evicted_up_to_lsn: u64) {
        let mut evictable = self.masks.active_mask.load(Ordering::Acquire)
            & !self.masks.critical_mask.load(Ordering::Acquire);
        while evictable != 0 {
            let idx = (evictable.trailing_zeros() as usize) & READER_INDEX_MASK;
            let bit = 1u64 << idx;
            evictable &= !bit;
            let slot = &self.readers[idx];
            if slot.is_critical.load(Ordering::Acquire) {
                continue;
            }
            let acked = slot.acked_lsn.load(Ordering::Acquire);
            let max_lag = slot.max_lag_entries.load(Ordering::Acquire);
            let lag_floor = if max_lag > 0 {
                latest_lsn.saturating_sub(max_lag)
            } else {
                0
            };
            let min_allowed = evicted_up_to_lsn.max(lag_floor);
            if acked < min_allowed {
                let _ = slot.gap_from_lsn.compare_exchange(
                    0,
                    acked.saturating_add(1),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                slot.acked_lsn.fetch_max(min_allowed, Ordering::Release);
                slot.cursor_lsn.fetch_max(min_allowed, Ordering::Release);
                slot.evictions.fetch_add(1, Ordering::Relaxed);
                self.publish
                    .total_evictions
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn wait_for_updates(&self, last_gen: &mut u64, timeout: Duration) {
        let mut g = self.wake_mu.lock().unwrap_or_else(|e| e.into_inner());
        if *g == *last_gen {
            let (guard, _) = self
                .wake_cv
                .wait_timeout(g, timeout)
                .unwrap_or_else(|e| e.into_inner());
            g = guard;
        }
        *last_gen = *g;
    }

    pub fn wake_all(&self) {
        let mut g = self.wake_mu.lock().unwrap_or_else(|e| e.into_inner());
        *g = g.saturating_add(1);
        self.wake_cv.notify_all();
    }

    pub fn poll_batch(
        &self,
        id: WalReaderId,
        max: usize,
        out: &mut Vec<Arc<WalChangeRecord>>,
    ) -> WalPollOutcome {
        out.clear();
        let Some(slot) = self.readers.get(usize::from(id.0)) else {
            return WalPollOutcome::Empty;
        };
        if (self.masks.active_mask.load(Ordering::Acquire) & id.bit()) == 0 {
            return WalPollOutcome::Empty;
        }
        let gap_from = slot.gap_from_lsn.swap(0, Ordering::AcqRel);
        if gap_from != 0 {
            let resume = slot
                .cursor_lsn
                .load(Ordering::Acquire)
                .max(self.publish.evicted_up_to_lsn.load(Ordering::Acquire));
            return WalPollOutcome::GapDetected {
                missed_from_lsn: gap_from,
                resume_lsn: resume,
            };
        }

        let after_lsn = slot.cursor_lsn.load(Ordering::Acquire);
        let ns_filter = slot.ns_filter.load(Ordering::Acquire);
        let ring = self.ring.read().unwrap_or_else(|e| e.into_inner());
        if ring.head_seq == 0 || ring.latest_lsn <= after_lsn {
            return WalPollOutcome::Empty;
        }
        let cap = ring.slots.len() as u64;
        let mask = ring.slots.len().wrapping_sub(1);
        let start_seq = ring.head_seq.saturating_sub(cap);
        let mut last_seen = after_lsn;
        let mut matched = 0usize;
        let limit = max.max(1);

        for seq in start_seq..ring.head_seq {
            let Some(rec) = ring
                .slots
                .get((seq as usize) & mask)
                .and_then(|s| s.as_ref())
            else {
                continue;
            };
            if rec.lsn.0 <= after_lsn {
                continue;
            }
            last_seen = rec.lsn.0;
            if ns_filter == ALL_NAMESPACES_SENTINEL || u64::from(rec.ns_id.0) == ns_filter {
                out.push(Arc::clone(rec));
                matched += 1;
                if matched >= limit {
                    break;
                }
            }
        }

        if last_seen > after_lsn {
            slot.cursor_lsn.store(last_seen, Ordering::Release);
            if matched == 0 {
                slot.acked_lsn.fetch_max(last_seen, Ordering::Release);
                return WalPollOutcome::Empty;
            }
            return WalPollOutcome::Records {
                count: matched,
                last_lsn: last_seen,
            };
        }
        WalPollOutcome::Empty
    }

    pub fn rewind_cursor_to_acked(&self, id: WalReaderId) {
        let Some(slot) = self.readers.get(usize::from(id.0)) else {
            return;
        };
        let acked = slot.acked_lsn.load(Ordering::Acquire);
        slot.cursor_lsn.store(acked, Ordering::Release);
    }

    #[cold]
    #[inline(never)]
    pub fn snapshot_durable_checkpoints(&self) -> Vec<SavedWalReaderCheckpoint> {
        let mut out = Vec::new();
        let meta_table = self.reader_meta.lock().unwrap_or_else(|e| e.into_inner());
        let mut active = self.masks.active_mask.load(Ordering::Acquire);
        while active != 0 {
            let idx = (active.trailing_zeros() as usize) & READER_INDEX_MASK;
            let bit = 1u64 << idx;
            active &= !bit;
            let Some(meta) = meta_table[idx].as_ref() else {
                continue;
            };
            if !meta.durable {
                continue;
            }
            let slot = &self.readers[idx];
            let ns_raw = slot.ns_filter.load(Ordering::Acquire);
            let ns_filter = if ns_raw == ALL_NAMESPACES_SENTINEL {
                None
            } else {
                Some(NamespaceId(ns_raw as u32))
            };
            out.push(SavedWalReaderCheckpoint {
                name: meta.name.clone(),
                kind: meta.kind,
                ns_filter,
                acked_lsn: slot.acked_lsn.load(Ordering::Acquire),
            });
        }
        out
    }

    #[cold]
    #[inline(never)]
    pub fn save_checkpoints(&self, path: &Path) -> Result<()> {
        let entries = self.snapshot_durable_checkpoints();
        let mut buf = Vec::with_capacity(16 + entries.len() * 48);
        buf.extend_from_slice(&CKPT_MAGIC);
        buf.push(CKPT_VERSION);
        buf.push(entries.len().min(MAX_WAL_READERS) as u8);
        buf.extend_from_slice(&0u16.to_le_bytes());

        for e in entries.iter().take(MAX_WAL_READERS) {
            buf.push(e.kind as u8);
            let has_ns = u8::from(e.ns_filter.is_some());
            buf.push(has_ns);
            let name_bytes = e.name.as_bytes();
            buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            buf.extend_from_slice(&e.ns_filter.map_or(0u32, |n| n.0).to_le_bytes());
            buf.extend_from_slice(&e.acked_lsn.to_le_bytes());
            buf.extend_from_slice(name_bytes);
        }
        let crc = crc32c(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("ckpt.tmp");
        {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(&buf)?;
            file.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fsync_dir(parent)?;
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    pub fn load_checkpoints(path: &Path) -> Result<Vec<SavedWalReaderCheckpoint>> {
        if !path.exists() {
            return Ok(Vec::new());
        }
        let data = fs::read(path)?;
        if data.len() < 12 {
            return Err(ZenonError::Corruption(
                "truncated wal reader checkpoint file".into(),
            ));
        }
        let body_len = data.len() - 4;
        let Some(crc_bytes) = data.last_chunk::<4>() else {
            return Err(ZenonError::Corruption(
                "truncated wal reader checkpoint crc".into(),
            ));
        };
        let stored_crc = u32::from_le_bytes(*crc_bytes);
        if crc32c(&data[..body_len]) != stored_crc {
            return Err(ZenonError::Corruption(
                "wal reader checkpoint crc mismatch".into(),
            ));
        }
        if data[0..4] != CKPT_MAGIC || data[4] != CKPT_VERSION {
            return Err(ZenonError::Corruption(
                "invalid wal reader checkpoint header".into(),
            ));
        }
        let count = data[5] as usize;
        let mut cur = 8usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let Some(hdr) = data[..body_len]
                .get(cur..cur + 16)
                .and_then(|s| s.first_chunk::<16>())
            else {
                return Err(ZenonError::Corruption(
                    "truncated wal reader checkpoint entry".into(),
                ));
            };
            let Some(kind) = WalReaderKind::from_u8(hdr[0]) else {
                return Err(ZenonError::Corruption("invalid wal reader kind".into()));
            };
            let has_ns = hdr[1] != 0;
            let name_len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
            let ns_raw = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let acked_lsn = u64::from_le_bytes([
                hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
            ]);
            cur += 16;
            let Some(name_slice) = data[..body_len].get(cur..cur + name_len) else {
                return Err(ZenonError::Corruption(
                    "truncated wal reader checkpoint name".into(),
                ));
            };
            let name = String::from_utf8(name_slice.to_vec())
                .map_err(|_| ZenonError::Corruption("invalid utf8 reader name".into()))?;
            cur += name_len;
            out.push(SavedWalReaderCheckpoint {
                name,
                kind,
                ns_filter: has_ns.then_some(NamespaceId(ns_raw)),
                acked_lsn,
            });
        }
        Ok(out)
    }
}
