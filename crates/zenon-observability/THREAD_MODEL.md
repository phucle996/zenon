# `zenon-observability` Threading & Concurrency Model

---

## 1. Ownership & Thread Affinity Matrix

| Type | `Send` | `Sync` | Thread Ownership | Synchronization |
| :--- | :---: | :---: | :--- | :--- |
| `LogProducer` | Yes | **No** (`Cell<usize>`) | Pinned to 1 Frontline core | Wait-free SPSC producer (`Release` on `tail`, cached `head`) |
| `LogConsumer` | Yes | No (`&mut self` API) | Pinned to paired Logistics core | Wait-free SPSC consumer (`Acquire` on `tail`, `Release` on `head`, cached `tail`) |
| `CoreMetricsShard` | Yes | Yes | Written by 1 core, read on scrape | `Ordering::Relaxed` `AtomicU64` counters on 64B-aligned 256B shards |
| `MetricsRegistry` | Yes | Yes | Shared via `Arc` | Read-only Po2 shard table on CL0; global atomics isolated on CL1–CL3 |
| `SlowQueryRing` | Yes | Yes | Shared via `Arc` | `Relaxed` load on isolated `threshold_us` (CL0); cold `Mutex` on CL1+ |
| `PmuSession` | No (thread-local FD semantics) | No | Active query thread only | `perf_event_open(pid=0, cpu=-1)` & `getrusage(RUSAGE_THREAD)` measure calling thread; `Drop` closes all FDs |
| `NoopProbe` / `ActiveTapeProbe` | Yes | — | Single execution worker | Zero-cost ZST (`NoopProbe`) or worker-owned `Vec<OpTiming>` |

---

## 2. Memory Ordering & Safety Proofs

### 2.1 SPSC Log Ring (`CoreLogRing`)
- **Single-Producer Invariant (Type-Enforced):** `LogProducer` contains `cached_head: Cell<usize>`, making it `!Sync`. It can be moved once to its owning core thread (`Send`), but cannot be concurrently shared via `&LogProducer` across threads — eliminating multi-producer data races on `UnsafeCell<LogRecord>` at compile time.
- **Acquire/Release Happens-Before:**
  1. Producer writes `slots[tail & MASK]` exclusively while `tail.wrapping_sub(head) < LOG_RING_CAPACITY`, then publishes with `tail.store(tail + 1, Ordering::Release)`.
  2. Consumer refreshes `cached_tail` with `tail.load(Ordering::Acquire)` only when `head == cached_tail`, reads `slots[head & MASK]`, then releases the slot with `head.store(head + 1, Ordering::Release)`.
  3. Producer refreshes `cached_head` with `head.load(Ordering::Acquire)` only when `tail.wrapping_sub(cached_head) >= LOG_RING_CAPACITY`.
  4. On full ring, producer increments `dropped` (`Relaxed`) on isolated Cache Line 3 and returns `false` without blocking or allocating.
- **Idle Logistics Drains:** `LogConsumer::drain_to_stdio` drains into reusable buffers first and only acquires `io::stdout().lock()` / `io::stderr().lock()` when the respective buffer is non-empty.

### 2.2 Per-Core Metrics & HTTP Scraper
- Worker cores update only their own `CoreMetricsShard` via `Ordering::Relaxed` (single writer per shard). Scrapers (`MetricsRegistry::snapshot()`) perform `Relaxed` reads across all shards to produce a point-in-time aggregate without stalling any worker core.
- `spawn_metrics_http_server` runs on a single cold `zenon-metrics-http` OS thread using `libc::poll(..., 100ms)` with `2s` socket read/write timeouts and exits cleanly when `shutdown.load(Ordering::Acquire)` becomes `true`.
