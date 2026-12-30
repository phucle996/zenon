mod http;

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

pub use http::spawn_metrics_http_server;

pub const LATENCY_BUCKETS: usize = 16;

pub const LATENCY_BUCKET_BOUNDS_US: [u64; LATENCY_BUCKETS] = [
    16,
    32,
    64,
    128,
    256,
    512,
    1_024,
    2_048,
    4_096,
    8_192,
    16_384,
    32_768,
    65_536,
    131_072,
    262_144,
    u64::MAX,
];

#[inline(always)]
pub fn latency_bucket_idx(elapsed_us: u64) -> usize {
    if elapsed_us < 16 {
        return 0;
    }
    let log2 = (63 - elapsed_us.leading_zeros()) as usize;
    log2.saturating_sub(3).min(LATENCY_BUCKETS - 1)
}

#[repr(C, align(64))]
#[derive(Default)]
pub struct CoreMetricsShard {
    pub queries_total: AtomicU64,
    pub queries_point: AtomicU64,
    pub queries_scan: AtomicU64,
    pub queries_batch_pipeline: AtomicU64,
    pub queries_dml: AtomicU64,
    pub queries_explain_analyze: AtomicU64,
    pub queries_explain_perf: AtomicU64,
    pub plan_cache_hits: AtomicU64,
    pub plan_cache_misses: AtomicU64,
    pub slow_queries: AtomicU64,
    pub dropped_logs: AtomicU64,
    pub batches_yielded: AtomicU64,
    pub rows_returned: AtomicU64,
    pub latency_sum_us: AtomicU64,
    pub latency_hist: [AtomicU64; LATENCY_BUCKETS],
}

const _: () = assert!(std::mem::size_of::<CoreMetricsShard>() == 256);
const _: () = assert!(std::mem::align_of::<CoreMetricsShard>() == 64);

impl CoreMetricsShard {
    #[inline]
    pub fn record_latency_us(&self, elapsed_us: u64) {
        self.latency_sum_us.fetch_add(elapsed_us, Ordering::Relaxed);
        let idx = latency_bucket_idx(elapsed_us);
        self.latency_hist[idx].fetch_add(1, Ordering::Relaxed);
    }
}

#[repr(align(64))]
struct ReadOnlyShards {
    shards: Box<[CoreMetricsShard]>,
    logical_cores: usize,
}

#[repr(C)]
pub struct MetricsRegistry {
    ro: ReadOnlyShards,
    pub active_conns: AtomicU64,
    _pad_conns: [u8; 56],
    pub wal_sync_barriers: AtomicU64,
    _pad_wal: [u8; 56],
    pub pax_seals: AtomicU64,
    _pad_pax: [u8; 56],
}

const _: () = assert!(std::mem::offset_of!(MetricsRegistry, active_conns) == 64);
const _: () = assert!(std::mem::offset_of!(MetricsRegistry, wal_sync_barriers) == 128);
const _: () = assert!(std::mem::offset_of!(MetricsRegistry, pax_seals) == 192);

impl MetricsRegistry {
    pub fn new(cores: usize) -> Self {
        let logical_cores = cores.max(1);
        let slot_count = logical_cores.next_power_of_two();
        let mut shards = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            shards.push(CoreMetricsShard::default());
        }
        Self {
            ro: ReadOnlyShards {
                shards: shards.into_boxed_slice(),
                logical_cores,
            },
            active_conns: AtomicU64::new(0),
            _pad_conns: [0; 56],
            wal_sync_barriers: AtomicU64::new(0),
            _pad_wal: [0; 56],
            pax_seals: AtomicU64::new(0),
            _pad_pax: [0; 56],
        }
    }

    #[inline(always)]
    pub fn shard(&self, core_id: usize) -> &CoreMetricsShard {
        let mask = self.ro.shards.len().wrapping_sub(1);
        let idx = core_id & mask;
        // SAFETY: `MetricsRegistry::new` constructs `ro.shards` with a non-zero power-of-two
        // length and never mutates it, so `core_id & (len - 1) < len` for every `core_id`.
        unsafe { self.ro.shards.get_unchecked(idx) }
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let mut snap = MetricsSnapshot {
            cores: self.ro.logical_cores as u64,
            active_conns: self.active_conns.load(Ordering::Relaxed),
            wal_sync_barriers: self.wal_sync_barriers.load(Ordering::Relaxed),
            pax_seals: self.pax_seals.load(Ordering::Relaxed),
            ..MetricsSnapshot::default()
        };
        for s in self.ro.shards.iter() {
            snap.queries_total += s.queries_total.load(Ordering::Relaxed);
            snap.queries_point += s.queries_point.load(Ordering::Relaxed);
            snap.queries_scan += s.queries_scan.load(Ordering::Relaxed);
            snap.queries_batch_pipeline += s.queries_batch_pipeline.load(Ordering::Relaxed);
            snap.queries_dml += s.queries_dml.load(Ordering::Relaxed);
            snap.queries_explain_analyze += s.queries_explain_analyze.load(Ordering::Relaxed);
            snap.queries_explain_perf += s.queries_explain_perf.load(Ordering::Relaxed);
            snap.plan_cache_hits += s.plan_cache_hits.load(Ordering::Relaxed);
            snap.plan_cache_misses += s.plan_cache_misses.load(Ordering::Relaxed);
            snap.slow_queries += s.slow_queries.load(Ordering::Relaxed);
            snap.dropped_logs += s.dropped_logs.load(Ordering::Relaxed);
            snap.batches_yielded += s.batches_yielded.load(Ordering::Relaxed);
            snap.rows_returned += s.rows_returned.load(Ordering::Relaxed);
            snap.latency_sum_us += s.latency_sum_us.load(Ordering::Relaxed);
            for (dst, src) in snap.latency_hist.iter_mut().zip(s.latency_hist.iter()) {
                *dst += src.load(Ordering::Relaxed);
            }
        }
        snap
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub cores: u64,
    pub queries_total: u64,
    pub queries_point: u64,
    pub queries_scan: u64,
    pub queries_batch_pipeline: u64,
    pub queries_dml: u64,
    pub queries_explain_analyze: u64,
    pub queries_explain_perf: u64,
    pub plan_cache_hits: u64,
    pub plan_cache_misses: u64,
    pub slow_queries: u64,
    pub dropped_logs: u64,
    pub batches_yielded: u64,
    pub rows_returned: u64,
    pub latency_sum_us: u64,
    pub latency_hist: [u64; LATENCY_BUCKETS],
    pub active_conns: u64,
    pub wal_sync_barriers: u64,
    pub pax_seals: u64,
}

impl MetricsSnapshot {
    pub fn format_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);
        let _ = writeln!(out, "# TYPE zenon_queries_total counter");
        let _ = writeln!(out, "zenon_queries_total {}", self.queries_total);
        let _ = writeln!(out, "zenon_queries_point_total {}", self.queries_point);
        let _ = writeln!(out, "zenon_queries_scan_total {}", self.queries_scan);
        let _ = writeln!(
            out,
            "zenon_queries_batch_pipeline_total {}",
            self.queries_batch_pipeline
        );
        let _ = writeln!(out, "zenon_queries_dml_total {}", self.queries_dml);
        let _ = writeln!(
            out,
            "zenon_queries_explain_analyze_total {}",
            self.queries_explain_analyze
        );
        let _ = writeln!(
            out,
            "zenon_queries_explain_perf_total {}",
            self.queries_explain_perf
        );
        let _ = writeln!(out, "# TYPE zenon_plan_cache_hits_total counter");
        let _ = writeln!(out, "zenon_plan_cache_hits_total {}", self.plan_cache_hits);
        let _ = writeln!(
            out,
            "zenon_plan_cache_misses_total {}",
            self.plan_cache_misses
        );
        let _ = writeln!(out, "zenon_slow_queries_total {}", self.slow_queries);
        let _ = writeln!(out, "zenon_dropped_logs_total {}", self.dropped_logs);
        let _ = writeln!(out, "zenon_batches_yielded_total {}", self.batches_yielded);
        let _ = writeln!(out, "zenon_rows_returned_total {}", self.rows_returned);
        let _ = writeln!(out, "# TYPE zenon_active_connections gauge");
        let _ = writeln!(out, "zenon_active_connections {}", self.active_conns);
        let _ = writeln!(
            out,
            "zenon_wal_sync_barriers_total {}",
            self.wal_sync_barriers
        );
        let _ = writeln!(out, "zenon_pax_seals_total {}", self.pax_seals);
        let _ = writeln!(out, "# TYPE zenon_query_latency_us histogram");
        let mut cum = 0u64;
        for (i, &count) in self.latency_hist.iter().enumerate() {
            cum += count;
            if i + 1 < LATENCY_BUCKETS {
                let _ = writeln!(
                    out,
                    "zenon_query_latency_us_bucket{{le=\"{}\"}} {cum}",
                    LATENCY_BUCKET_BOUNDS_US[i]
                );
            } else {
                let _ = writeln!(out, "zenon_query_latency_us_bucket{{le=\"+Inf\"}} {cum}");
            }
        }
        let _ = writeln!(out, "zenon_query_latency_us_sum {}", self.latency_sum_us);
        let _ = writeln!(out, "zenon_query_latency_us_count {cum}");
        out
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".into())
    }
}
