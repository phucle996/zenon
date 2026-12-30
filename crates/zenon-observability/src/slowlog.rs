use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use zenon_core::CoreClock;

pub const SLOW_LOG_CAP: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlowQueryEntry {
    pub ts_ns: u64,
    pub elapsed_us: u64,
    pub rows: u64,
    pub ns_id: u32,
    pub fingerprint: String,
}

#[repr(align(64))]
struct AlignedThreshold(AtomicU64);

#[repr(C)]
pub struct SlowQueryRing {
    threshold_us: AlignedThreshold,
    entries: Mutex<VecDeque<SlowQueryEntry>>,
}

const _: () = assert!(std::mem::offset_of!(SlowQueryRing, entries) == 64);

impl SlowQueryRing {
    pub fn new(threshold_ms: u64) -> Self {
        Self {
            threshold_us: AlignedThreshold(AtomicU64::new(threshold_ms.saturating_mul(1_000))),
            entries: Mutex::new(VecDeque::with_capacity(SLOW_LOG_CAP)),
        }
    }

    #[inline(always)]
    pub fn threshold_us(&self) -> u64 {
        self.threshold_us.0.load(Ordering::Relaxed)
    }

    #[inline(always)]
    pub fn maybe_record(&self, elapsed_us: u64, rows: u64, ns_id: u32, fingerprint: &str) -> bool {
        let th = self.threshold_us.0.load(Ordering::Relaxed);
        if th == 0 || elapsed_us < th {
            return false;
        }
        self.record_cold(elapsed_us, rows, ns_id, fingerprint)
    }

    #[cold]
    #[inline(never)]
    fn record_cold(&self, elapsed_us: u64, rows: u64, ns_id: u32, fingerprint: &str) -> bool {
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= SLOW_LOG_CAP {
                guard.pop_front();
            }
            guard.push_back(SlowQueryEntry {
                ts_ns: CoreClock::coarse_ns(),
                elapsed_us,
                rows,
                ns_id,
                fingerprint: fingerprint.to_owned(),
            });
        }
        true
    }

    pub fn snapshot(&self) -> Vec<SlowQueryEntry> {
        self.entries
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.snapshot()).unwrap_or_else(|_| "[]".into())
    }
}
