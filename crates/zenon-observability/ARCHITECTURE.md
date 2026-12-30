# `zenon-observability` Architecture

`zenon-observability` is engineered so normal OLTP/OLAP query execution pays near-zero observability overhead: zero locks, zero heap allocations, zero `div` instructions, and zero cross-core cache-line invalidation on the hot path.

---

## 1. Subsystem Topology

```mermaid
flowchart LR
    subgraph Frontline["Frontline Worker Cores (Pinned, Zero Mutex)"]
        Worker["Worker Query Loop"]
        LP["LogProducer (!Sync, cached_head)"]
        MS["CoreMetricsShard (256B, 64B-aligned)"]
        SLHot["SlowQueryRing::maybe_record (4-insn threshold check)"]
        Probe["NoopProbe (ZST) / ActiveTapeProbe + PmuSession"]
    end

    subgraph Shared["Cache-Line-Isolated Shared Structures"]
        Ring["CoreLogRing (4 x 64B lines + 512 x 256B slots)"]
        Reg["MetricsRegistry (CL0: Po2 shards, CL1: conns, CL2: wal, CL3: pax)"]
        SLCold["SlowQueryRing::record_cold (#[cold], Mutex<VecDeque>)"]
    end

    subgraph Cold["Logistics & Control Plane"]
        LC["LogConsumer (cached_tail, lazy stdout/stderr lock)"]
        Http["metrics::http (/metrics, /metrics.json, /health)"]
        Uds["zenonctl UDS Diagnostics"]
    end

    Worker -->|"emit()"| LP --> Ring --> LC
    Worker -->|"shard(core_id)"| Reg --> MS
    Worker --> SLHot -.->|"elapsed >= threshold"| SLCold
    Worker --> Probe
    Reg --> Http
    Reg --> Uds
    SLCold --> Uds
```

---

## 2. Cache-Line Layouts & Compile-Time Guards

### 2.1 `CoreLogRing` (`log.rs`)

```text
Offset 0..64    [Cache Line 0 — Read-Only]  slots: Box<[UnsafeCell<LogRecord>]>  (512 x 256B = 128 KiB)
Offset 64..128  [Cache Line 1 — Consumer]   head: AtomicUsize
Offset 128..192 [Cache Line 2 — Producer]   tail: AtomicUsize
Offset 192..256 [Cache Line 3 — Overflow]   dropped: AtomicU64
```

- Enforced via `const _: () = assert!(offset_of!(CoreLogRing, head) == 64 / tail == 128 / dropped == 192)`.
- Each `LogRecord` is `#[repr(C, align(64))]` and exactly **256 bytes** (`size_of == 256`, `align_of == 64`).
- `truncate_utf8_len` backs off at most 3 bytes from `LOG_MSG_CAP` (224) on continuation bytes (`0x80..=0xBF`) so multi-byte UTF-8 payloads never corrupt into empty strings.

### 2.2 `MetricsRegistry` & `CoreMetricsShard` (`metrics/mod.rs`)

```text
MetricsRegistry (#[repr(C)], 256B):
Offset 0..64    [Cache Line 0 — Read-Only]  ro: { shards: Box<[CoreMetricsShard]>, logical_cores: usize }
Offset 64..128  [Cache Line 1 — Ingress]    active_conns: AtomicU64 + [u8; 56]
Offset 128..192 [Cache Line 2 — Writer/WAL] wal_sync_barriers: AtomicU64 + [u8; 56]
Offset 192..256 [Cache Line 3 — Logistics]  pax_seals: AtomicU64 + [u8; 56]

CoreMetricsShard (#[repr(C, align(64))], 256B = 4 cache lines):
  14 AtomicU64 counters (112B) + 16 AtomicU64 log2 histogram buckets (128B) + 16B tail pad
```

- `ro.shards` is allocated with `logical_cores.next_power_of_two()` slots, while `MetricsSnapshot::cores` reports `logical_cores`.
- `MetricsRegistry::shard(core_id)` indexes `ro.shards` via `core_id & (len - 1)` — **0 `div`, 0 branches, 0 `panic_bounds_check`**.
- `latency_bucket_idx(elapsed_us)` maps latencies into 16 power-of-two microsecond buckets using `leading_zeros()` (`lzcnt`).

### 2.3 `SlowQueryRing` (`slowlog.rs`)

```text
Offset 0..64    [Cache Line 0 — Read-Mostly] threshold_us: AtomicU64
Offset 64..     [Cache Line 1 — Cold Mutex]  entries: Mutex<VecDeque<SlowQueryEntry>>
```

- Hot queries read only `Cache Line 0` (`threshold_us`), never contending with slow-query insertions locking `entries`.
- `record_cold` is marked `#[cold] #[inline(never)]` to keep `Mutex` locking and `String` allocation out of L1i.

### 2.4 Linux PMU ABI (`analyze/pmu.rs`)

- `PerfEventAttr` is locked to Linux `PERF_ATTR_SIZE_VER6` via `const _: () = assert!(size_of::<PerfEventAttr>() == 120)`.
- Both the hardware group leader (`cycles` + `instructions`/`branches`/`branch_misses`/`cache_refs`/`cache_misses`) and standalone counters (`L1D_READ_MISS`, `DTLB_READ_MISS`, `SW_CONTEXT_SWITCHES`, `SW_PAGE_FAULTS`) open `disabled = true`, then reset and enable together to avoid pre-start skew.
- When `perf_event_open` is blocked (`EACCES`/`ENOSYS`/container seccomp), `PmuSession` degrades seamlessly to `PmuMode::RusageFallback` (`getrusage(RUSAGE_THREAD)`).
