# `zenon-worker`

Per-core cooperative task scheduler (`FuelScheduler`) and mechanical vectorized SQL executor for Zenon. Runs single-owner per core with zero shared locks on the scheduling loop, 1-bit OLTP/background priority, explicit 3-tier cache prefetching, and native Micro-JIT batch filtering.

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — `FuelScheduler` 64B cache-line layout, 3-tier prefetch strategy (`prefetcht0` L1d / `prefetcht2` L3), JIT batch filter execution, and `WorkerPool` design.
- [`THREAD_MODEL.md`](THREAD_MODEL.md) — Pinned-core ownership, SPSC ring communication, cooperative fuel yielding, anti-starvation guarantees, and memory-safety invariants.

## Module Layout

```text
crates/zenon-worker/src/
├── lib.rs                 # Public exports
├── scheduler/
│   └── mod.rs             # FuelScheduler (64B), FuelTaskSlot (64B), local L1/L3 prefetch
├── runtime.rs             # WorkerPool + WorkerTask driven by FuelScheduler
├── arena.rs               # IsolatedWorkerArena (MMU guard pages + 32 KiB chunk slots)
├── batch.rs               # Columnar VectorBatch, ColumnVector & NullMask
├── chunk.rs               # 32 KiB chunk frame codec, CreditTracker & DrrChunkScheduler
├── parallel.rs            # N-core page mapping & key-affinity write sharding
├── simd.rs                # AVX2 / scalar columnar filters & aggregations
├── hlc.rs / tx_table.rs   # 64-bit HLC & MVCC transaction table
├── coordinator/           # Parallel Commits 2PC coordinator
└── exec/                  # Vectorized SQL executor (scan, eval, agg, dml, join/, wcte)
```

## Verification

```bash
cargo test -p zenon-worker
cargo test -p zenon-sim --test execution_dst
cargo test -p zenon-sim --test join_dst
```
