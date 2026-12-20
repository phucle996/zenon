# Zenon

**Zenon** (`zenond`) is a standalone, Linux-kernel-native **OLTP & heavy-query relational database** written from scratch in Rust (Edition 2024 / Rust 1.98), built as the transactional storage engine for the **Velda Ecosystem** (`velda-edge`, `velda-pack`, and future specialized data engines).

Zenon is **not** a PostgreSQL clone. It exposes PostgreSQL Wire Protocol v3 (`psql`, `pgx`, `tokio-postgres`, `velda-etp`) in Phase 1 for immediate ecosystem interoperability and 1-to-1 benchmarking, while keeping the wire layer strictly isolated at the edge for a zero-overhead **Zenon Native Binary Wire** (`velda-pack` SDK/pool/ORM) in future phases.

---

## Core Design Principles

1. **Linux-First, Zero Fallback Toggles:**
   - Fails fast at boot if required Linux 6.1+ / 6.6+ primitives are missing (`IORING_SETUP_SINGLE_ISSUER | DEFER_TASKRUN | COOP_TASKRUN`, `ReadFixed`/`WriteFixed`, `Fsync`, `SendZc`, `AcceptMulti`, `RecvMulti`).
   - Strict `O_DIRECT` (zero OS Page Cache double-buffering), Registered Fixed Buffers & Fixed Files, `FALLOC_FL_KEEP_SIZE` extent pre-allocation, 2 MiB HugePages (`MAP_HUGETLB` / `MADV_HUGEPAGE`), `SO_REUSEPORT`, `TCP_NODELAY`/`QUICKACK`/`FASTOPEN`, `PBUF_RING`, and `SCHED_IDLE + IOPRIO_CLASS_IDLE` shadow maintenance.
2. **Ahead-of-Time Pre-Computation ("Tiên phát chế nhân"):**
   - Defeats lazy event-driven database stalls across 3 stages:
     - **DDL / Prepare-Time:** Pre-bound fixed column byte offsets, L1 flat routing table, pre-baked PGv3 `RowDescription` wire frames, and fingerprinted Plan Cache.
     - **Seal-Time & Shadow (`SCHED_IDLE`):** Per-page & per-tablet `PreAggregates` (`COUNT/SUM/MIN/MAX/NULL_COUNT`), `ZoneMap` bounds, 64B `BloomFilter64`, `all_visible` MVCC flattening (eliding Undo Log reads), Incremental Materialized Rollups, and Co-located Partition Clustering.
     - **Resource Runway:** 80% WAL segment pre-allocation (`< 10 ns` rollover), 5–10% clean Buffer Pool runway, 85% tablet pre-split, and preemptive per-tenant Admission Control.
3. **Asymmetric Ownership & Disjoint Range Tablets:**
   - **Hot Writes:** Exclusive single-core ownership over Hot-Row B-Tree, 64-bit Undo Log (no `VACUUM`, no 32-bit XID wraparound), and Per-Core `raft-engine` Segmented WAL.
   - **No LSM Compaction Storms:** Hash-Prefix Buckets + Disjoint Key-Range Tablets (eliminating right-edge hotspots) with immutable **Cold-Sealed-PAX** mini-columnar pages, Delete Bitmap/Delta Overlay, `SCHED_IDLE` single-tablet local repack (`>20%` dead), and adjacent coalesce (`<15%` full).
   - **Transactions:** 64-bit HLC (48-bit ms physical horizon ≈ 8,919 years + 16-bit logical), Snapshot Isolation (First-Committer-Wins), Single-Tablet Fast Path, **Parallel Commits 2PC** (1-round `fdatasync`), and Hybrid Secondary Indexes (`Global` + `LOCAL INDEX`).
4. **Compile-Time Deterministic Simulation Testing (DST):**
   - Zero-overhead static-dispatch `StorageEnv` (`LinuxKernelEnv` monomorphized in `zenond`; `SimulatedEnv` in `zenon-sim` for seeded power-loss, 4 KiB torn-write, and 2PC crash simulation).

---

## Workspace Layout (8 + 1 Crates)

| Crate | Responsibility |
| :--- | :--- |
| [`zenon-core`](crates/zenon-core) | Zero-IO vocabulary, strongly typed IDs, `TupleLayout` pre-computed offsets, hardware SSE4.2 CRC32C, lock-free `SpscRing`, `AlignedBuf`/`ScratchArena`, `ZoneMap`/`PreAggregates`/`BloomFilter64` |
| [`zenon-env`](crates/zenon-env) | Static-dispatch `StorageEnv`, `LinuxKernelEnv` (`io_uring`, `O_DIRECT`, Fixed Files/Buffers, `PBUF_RING`, `SEND_ZC`), `HugeSlab`, `NetListener` (`SO_REUSEPORT`), core pinning & `SCHED_IDLE`/`IOPRIO_CLASS_IDLE` |
| [`zenon-wal`](crates/zenon-wal) | Per-Core 64 MiB Segmented WAL (`raft-engine` layout with `(tablet_id, raft_term, tablet_lsn)`), 80% pre-alloc rollover, Group Commit, torn-tail crash recovery, `SCHED_IDLE` segment GC |
| [`zenon-storage`](crates/zenon-storage) | HugePage Buffer Pool (10% clean runway), Hot-Row B-Tree + 64-bit Undo MVCC, Hash-Prefix + Disjoint Range Auto-Split, Cold-Sealed-PAX + Delete Overlay + Repack/Coalesce, CoW Snapshot manifests |
| [`zenon-tx`](crates/zenon-tx) | 64-bit HLC, Snapshot Isolation, Single-Tablet Fast Path, Parallel Commits 2PC over SPSC rings, Hybrid Global/Local Secondary Indexes, Incremental Materialized Rollups |
| [`zenon-sql`](crates/zenon-sql) | Clean Modern SQL parser, Pre-Bound Planner (`PreAggregateShortcut`, PK/Index fast paths, ZoneMap pushdown), Plan Cache, Expression IR, hand-tuned x86-64 AVX2 SIMD kernels |
| [`zenon-wire`](crates/zenon-wire) | Isolated PGv3 wire protocol (StartTLS, SCRAM-SHA-256, Simple & Extended Query, Binary/Text, `COPY`, `PrebakedRowDesc`), contiguous `ConnSlab` multiplexer, Preemptive Admission Control |
| [`zenon-server`](crates/zenon-server) | `zenond` binary, composition root, pinned frontline + `SCHED_IDLE` shadow workers, persistent DDL catalog, HTTP admin/telemetry hooks, PGv3 E2E tests |
| [`zenon-sim`](crates/zenon-sim) | Dev-only `SimulatedEnv` DST fault injector, PostgreSQL/`pgrust` SQL & Hermitage compatibility suite, Hot-vs-Cold differential oracle, and `zenon_bench` PGv3 benchmark client |

---

## Quickstart

### Requirements
- Linux **6.1+ / 6.6+** (`x86_64` with SSE4.2 / AVX2 recommended)
- Rust **1.98+** (Edition 2024)
- Filesystem supporting `O_DIRECT` (e.g., ext4, xfs, nvme — not `tmpfs`)

### Build & Run
```bash
# Build release binary with x86-64-v3 (AVX2 + SSE4.2 + BMI2)
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release --bin zenond --bin zenon_bench

# Start zenond
./target/release/zenond \
  --listen 127.0.0.1:5432 \
  --data-dir ./zenon_data \
  --cores 4 \
  --auth trust \
  --admin-addr 127.0.0.1:8081
```

### Verify All Tests (Unit + E2E + 280 DST Seeds + PG Compat + Differential Oracle)
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

---

## Verified Phase-1 Highlights

All numbers below are directly measured on hardware (see linked reports for full methodology, PMU tables, and known Phase-1 gaps):

- **Correctness & Durability:** `45/45` workspace tests pass (`0` warnings), **280 seeded DST crash/torn-write runs** (256 WAL + 24 Parallel Commits 2PC), **360 Hot-Row vs Cold-PAX bit-for-bit differential oracle checks**, and full SQL-level Hermitage Snapshot Isolation verification.
- **x86-64-v3 ASM Audit:** All 6 AVX2 SIMD kernels emit `vpcmpeqq`/`vpcmpgtq`/`vpaddq`/`vmovmskpd`/`vaddpd` with **0 heap allocs, 0 register spills, 0 `div`/`idiv`, 0 `lock`**, and inline SSE4.2 `crc32q` (`0` GOT indirect calls on page checksums).
- **Dual-VM KVM (`velda-obs` → `velda-gw`, Linux 6.8, `cache=none`, strict `fdatasync`):**
  - `point_select` (16 conns): **50,050 QPS** (P50 `282 µs`, P99 `792 µs`) vs PostgreSQL 17.12 `26,908 QPS` (**1.86× QPS**, **-55.1% P99**, User IPC **1.35 vs 0.53**, **153× fewer context switches**, **0 CPU migrations**).
  - `agg_full` (`COUNT/SUM/MIN/MAX`, O(1) Cold-PAX): **62,846 QPS** (P50 `249 µs`) vs PostgreSQL 17.12 `1,893 QPS` (**33.2× faster**).
  - `agg_filtered` (`WHERE + GROUP BY`): User IPC **3.04**, branch-miss **0.17%**, dTLB miss **0.03%** (Phase-1 single-core baseline — multi-core Morsel & cross-connection group commit are targeted next).

---

## Documentation

- [Architecture Blueprint (RFC v1)](docs/ARCHITECTURE.md)
- [Formal Mathematical Proofs (Theorems 1–6)](docs/FORMAL_PROOFS.md)
- [x86-64-v3 Assembly Audit](docs/ASM_AUDIT.md)
- [PostgreSQL & `pgrust` Test Parity Report](docs/TEST_PARITY.md)
- [Dual-VM KVM Benchmark & Kernel PMU Report](docs/BENCHMARK.md)
- [Operations & Verification Runbook](docs/RUNBOOK.md)
- [Engineering & Coding Style Contract](AGENTS.md)

## License

Apache License 2.0 — see [LICENSE](LICENSE).
