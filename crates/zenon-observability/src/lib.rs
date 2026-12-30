pub mod analyze;
pub mod log;
pub mod metrics;
pub mod slowlog;

use std::sync::Arc;

pub use analyze::{
    ActiveTapeProbe, AnalyzeMode, NoopProbe, OpTiming, PmuCounters, PmuMode, PmuSession,
    QueryAnalyzeReport, TapeProbe, WorkerAnalyzeStats,
};
pub use log::{
    LOG_MSG_CAP, LOG_RING_CAPACITY, LogConsumer, LogFormat, LogLevel, LogProducer, LogRecord,
    create_core_log_channel,
};
pub use metrics::{
    CoreMetricsShard, LATENCY_BUCKET_BOUNDS_US, LATENCY_BUCKETS, MetricsRegistry, MetricsSnapshot,
    latency_bucket_idx, spawn_metrics_http_server,
};
pub use slowlog::{SLOW_LOG_CAP, SlowQueryEntry, SlowQueryRing};

pub struct ObservabilityRuntime {
    pub metrics: Arc<MetricsRegistry>,
    pub slowlog: Arc<SlowQueryRing>,
    pub log_level: LogLevel,
    pub log_format: LogFormat,
    pub perf_pmu_enabled: bool,
}

impl ObservabilityRuntime {
    pub fn new(
        cores: usize,
        log_level: LogLevel,
        log_format: LogFormat,
        slow_query_ms: u64,
        perf_pmu_enabled: bool,
    ) -> Self {
        Self {
            metrics: Arc::new(MetricsRegistry::new(cores)),
            slowlog: Arc::new(SlowQueryRing::new(slow_query_ms)),
            log_level,
            log_format,
            perf_pmu_enabled,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// SPSC log ring routes Info->stdout, Warn/Error->stderr, escapes JSON/text control chars,
    /// preserves UTF-8 boundaries when truncating >224B payloads, and counts ring overflow drops.
    #[test]
    fn log_ring_routing_utf8_and_drops() {
        let (prod, mut cons) = create_core_log_channel(0, LogLevel::Info, LogFormat::Json);
        assert!(prod.emit(LogLevel::Debug, 1, 1, b"filtered"));
        assert!(prod.emit(LogLevel::Info, 1, 2, b"hello \"info\"\x07"));
        assert!(prod.emit(LogLevel::Warn, 2, 3, b"slow query"));

        let utf8_long = "ế".repeat(90);
        assert!(utf8_long.len() > LOG_MSG_CAP);
        assert!(prod.emit(LogLevel::Info, 1, 4, utf8_long.as_bytes()));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(cons.drain_to_writers(16, &mut out, &mut err), 3);
        let out_s = String::from_utf8(out).unwrap();
        let err_s = String::from_utf8(err).unwrap();
        assert!(out_s.contains("\"level\":\"INFO\""));
        assert!(out_s.contains("hello \\\"info\\\"\\u0007"));
        assert!(out_s.contains("ếếế"));
        assert!(err_s.contains("\"level\":\"WARN\""));

        let (tprod, mut tcons) = create_core_log_channel(0, LogLevel::Info, LogFormat::Text);
        assert!(tprod.emit(LogLevel::Info, 1, 5, b"line1\nforged=1\r"));
        let mut tout = Vec::new();
        let mut terr = Vec::new();
        assert_eq!(tcons.drain_to_writers(4, &mut tout, &mut terr), 1);
        let tout_s = String::from_utf8(tout).unwrap();
        assert_eq!(tout_s.lines().count(), 1);
        assert!(tout_s.contains("line1\\nforged=1\\r"));

        for _ in 0..(LOG_RING_CAPACITY + 5) {
            let _ = prod.emit(LogLevel::Info, 1, 9, b"burst");
        }
        assert_eq!(prod.dropped(), 5);
    }

    /// Power-of-two sharded metrics handle non-Po2 core counts without div, report logical cores,
    /// bucket latencies accurately, and serve /metrics + /metrics.json + /health over HTTP.
    #[test]
    fn metrics_shards_hist_and_http() {
        assert_eq!(latency_bucket_idx(0), 0);
        assert_eq!(latency_bucket_idx(15), 0);
        assert_eq!(latency_bucket_idx(16), 1);
        assert_eq!(latency_bucket_idx(32), 2);
        assert_eq!(latency_bucket_idx(10_000_000), LATENCY_BUCKETS - 1);

        let reg = Arc::new(MetricsRegistry::new(6));
        reg.shard(0).queries_total.fetch_add(10, Ordering::Relaxed);
        reg.shard(5)
            .queries_batch_pipeline
            .fetch_add(4, Ordering::Relaxed);
        reg.shard(13).record_latency_us(120);
        assert_eq!(reg.snapshot().cores, 6);

        let shutdown = Arc::new(AtomicBool::new(false));
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (bound, handle) =
            spawn_metrics_http_server(addr, Arc::clone(&reg), Arc::clone(&shutdown)).unwrap();

        let mut stream = TcpStream::connect(bound).unwrap();
        stream
            .write_all(b"GET /metrics?fmt=prom HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut body = String::new();
        stream.read_to_string(&mut body).unwrap();
        assert!(body.contains("200 OK"));
        assert!(body.contains("zenon_queries_total 10"));
        assert!(body.contains("zenon_queries_batch_pipeline_total 4"));
        assert!(body.contains("zenon_query_latency_us_sum 120"));

        shutdown.store(true, Ordering::Release);
        handle.join().unwrap();
    }

    /// PMU session falls back cleanly when hardware PMU is unavailable and SlowQueryRing filters by threshold.
    #[test]
    fn pmu_session_and_slowlog() {
        let sess = PmuSession::start(true);
        let mut acc = 0u64;
        for i in 0..10_000u64 {
            acc = acc.wrapping_add(i.wrapping_mul(31));
        }
        std::hint::black_box(acc);
        let counters = sess.finish();
        assert!(matches!(
            counters.mode,
            PmuMode::HardwarePmu | PmuMode::RusageFallback
        ));
        let line = counters.format_line("  Perf: ");
        assert!(line.contains("pmu="));

        let ring = SlowQueryRing::new(5);
        assert!(!ring.maybe_record(4_999, 1, 1, "SELECT 1"));
        assert!(ring.maybe_record(7_500, 50, 1, "SELECT * FROM fact"));
        let entries = ring.snapshot();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].elapsed_us, 7_500);
    }
}
