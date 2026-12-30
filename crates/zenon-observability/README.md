# `zenon-observability`

Zero-contention per-core observability subsystem for **Zenon**, providing lock-free SPSC structured logging (`stdout`/`stderr`), 64B-isolated per-core Prometheus/JSON metrics with `lzcnt` log2 latency histograms, cache-line-isolated slow-query capture, and 2-tier `EXPLAIN (ANALYZE, PERF)` execution profiling backed by Linux `perf_event_open` hardware PMU counters.

## Responsibilities

- **Per-Core SPSC Structured Logging (`log.rs`):**
  - 512-slot × 256B (`LogRecord`, 64B-aligned) wait-free SPSC ring per core with 4 isolated 64B cache lines (`slots`, `head`, `tail`, `dropped`).
  - Cached producer `cached_head: Cell<usize>` (makes `LogProducer: Send + !Sync`, eliminating concurrent-producer UB at compile time while avoiding cross-core `head` loads on every emit) and cached consumer `cached_tail: usize`.
  - UTF-8 char-boundary truncation (`<= 224B`), newline/control-char sanitization (`Text` log-injection defense + RFC 8259 `\u00xx` `Json` escaping), and lazy `stdout`/`stderr` locking (zero stdio locks on idle drains).
- **Per-Core Sharded Metrics & HTTP Exporter (`metrics/`):**
  - `metrics/mod.rs`: 256B / 64B-aligned `CoreMetricsShard` with 16-bucket `lzcnt` log2 latency histogram (`latency_bucket_idx`), power-of-two sharded `MetricsRegistry::shard(core_id)` (bitmask `& mask`, 0 `div`, 0 panic traps), and 64B-isolated global counters (`active_conns`, `wal_sync_barriers`, `pax_seals`).
  - `metrics/http.rs`: Cold background HTTP scrape server (`/metrics`, `/metrics.json`, `/health`) with zero-alloc request-line parsing, query-string stripping, and single-pass header + body writes (no response body double-copy).
- **Slow-Query Ring (`slowlog.rs`):**
  - 64-entry bounded `SlowQueryRing` isolating `threshold_us` onto its own 64B cache line separate from `Mutex<VecDeque<SlowQueryEntry>>` and outlining capture to `#[cold] #[inline(never)] record_cold`.
- **2-Tier Execution Profiling & Linux Hardware PMU (`analyze/`):**
  - `analyze/mod.rs`: Zero-cost ZST `NoopProbe`, `ActiveTapeProbe`, `OpTiming`, `WorkerAnalyzeStats`, and `QueryAnalyzeReport`.
  - `analyze/pmu.rs`: Isolated `unsafe` Linux `perf_event_open` (`PERF_ATTR_SIZE_VER6`, 120B ABI-checked `PerfEventAttr`) + `getrusage(RUSAGE_THREAD)` fallback (`PmuSession`, `PmuCounters`, `PmuMode`).

## Module Layout

```text
crates/zenon-observability/src/
├── lib.rs             # ObservabilityRuntime, public facade re-exports, unit tests
├── log.rs             # SPSC CoreLogRing, !Sync LogProducer, LogConsumer, Text/JSON formatter
├── slowlog.rs         # Cache-line-isolated SlowQueryRing (64-entry bounded buffer)
├── metrics/
│   ├── mod.rs         # CoreMetricsShard (256B), MetricsRegistry (Po2 shards + 64B globals), Prometheus/JSON
│   └── http.rs        # Cold poll()-driven HTTP /metrics, /metrics.json, /health server
└── analyze/
    ├── mod.rs         # AnalyzeMode, TapeProbe, NoopProbe, ActiveTapeProbe, QueryAnalyzeReport
    └── pmu.rs         # Isolated Linux perf_event_open + getrusage(RUSAGE_THREAD) PmuSession
```

## Further Reading

- [Architecture & Memory Layouts](ARCHITECTURE.md)
- [Concurrency & Threading Model](THREAD_MODEL.md)
