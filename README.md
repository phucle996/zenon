# Zenon

**Zenon** (`zenond`) is a standalone, Linux-kernel-native **OLTP & heavy-query relational database** written from scratch in Rust (Edition 2024 / Rust 1.98), built as the transactional storage engine for the **Velda Ecosystem** (`velda-edge`, `velda-pack`, and future specialized data engines).

Zenon is **not** a PostgreSQL clone. Its SQL dialect is built 100% from scratch (`zenon-planner`, zero external SQL parser crates) with familiar relational syntax, while communicating exclusively over **Zenon Native Binary Wire v1 (`ZNW1`)** — zero PGv3 compatibility overhead — backed by an independently buildable polyglot machine-code SDK (`sdk/` `v0.3.0`: Rust, C11, C++20, Go 1.27, Python 3.14, Node.js 24/TS, Java 21 LTS, Zig 0.17.1).

> **Explicit Non-Goal:** Zenon does **not** implement cross-node distributed intra-table sharding / cross-node 2PC. Horizontal scale beyond a single cluster is achieved cleanly via multiple isolated Zenon clusters routed at the edge (`velda-edge`) by `ns_id` / shard key.

---

## Core Design Principles

1. **Boot-Probed Kernel Acceleration with Runtime Downgrade:**
   - `zenon-core` depends strictly on `libc` + `serde` and runs `bootstrap_probe()` **once** at boot to detect Linux kernel version, `io_uring` capabilities, CPU ISA/SMT/NUMA topology, `kTLS`, RDMA, and XDP availability — producing an immutable `BootstrapHardwareProfile` SOT with zero runtime branches on the hot path.
   - Kernel-native acceleration engines are localized in their owning crates and selected once at boot from the SOT: `zenon-wal` owns `LinuxIoUringEnv` (`O_DIRECT` + `RWF_DSYNC` + fixed buffers/files) and `LinuxPosixEnv` (`pread`/`pwrite`/`fdatasync` downgrade); `zenon-transport` owns `SockZcEngine` (`SEND_ZC`, `SO_REUSEPORT`, `TCP_NODELAY`/`QUICKACK`/`FASTOPEN`); `zenon-topology` owns `PeerIoRing`.
   - Background maintenance runs on dedicated `SCHED_IDLE + IOPRIO_CLASS_IDLE` `LogisticsLane` workers paired 1-to-1 with each `FrontlineLane`.
2. **Ahead-of-Time Pre-Computation ("Tiên phát chế nhân"):**
   - **DDL / Prepare-Time:** Pre-bound fixed column byte offsets, L1 flat routing table, pre-baked `ZNW1` Row/Columnar descriptors, and per-core `PlanCache` / alpha-renaming `MicroPlanCache`.
   - **Seal-Time & Shadow (`SCHED_IDLE`):** Per-page & per-tablet `PreAggregates` (`COUNT/SUM/MIN/MAX/NULL_COUNT`), `ZoneMap` bounds, 64B `BloomFilter64`, `all_visible` MVCC flattening, Incremental Materialized Rollups, and Zero-Copy `ColdPaxPage → AVX2` Hash Aggregates.
   - **Resource Runway:** 80% WAL pre-allocation (`< 10 ns` rollover), 5–10% clean Buffer Pool runway, 85% tablet pre-split, and preemptive per-tenant Admission Control.
3. **Unified Topology Engine (`zenon-topology`) — Standalone, Quorum Raft & Edge Learners:**
   - **`Standalone`:** Full N-core lock-free `ArcSwap<ReadSnapshot>` readers + Cross-Connection WAL Group Commit (0 network RTT).
   - **`Quorum` (RPO = 0):** Per-Tablet Multi-Raft over Single Unified `raft-engine` WAL (0 double-WAL, 0 LSM compaction), Pre-Vote, Quiescent idle tablets, Coalesced Heartbeats, **Hot-Standby Round-1 Failover (`140.77 ms` live `kill -9` on KVM)**, 0-RTT Leader Lease Reads, Joint Consensus rebalance, and Cold-PAX `SEND_ZC` snapshots.
   - **`LocalAsync`:** 0-RTT local writes on Primary Voter + async WAL streaming to Edge `Learner` read replicas with bounded-staleness reads.
4. **Compile-Time Deterministic Simulation Testing (DST):**
   - Zero-overhead static-dispatch `StorageEnv` & `TopologyNet` running 15 domain-organized DST & fuzz suites in `zenon-sim` (WAL crash/torn-write, Cold-PAX manifest, SQL differential oracle, Multi-Raft chaos, execution backpressure, RBAC security, DER/TLS, TOML/LKG/ZCTL, 100k-NS isolation, `ZBK1`/PITR, `ZNW1` wire, Auto-IDs, `wCTE`, N-core batch partitioning, and unified `FlatHashJoin`).

---

## Implemented Capabilities

### Core & Hardware Probe
- Purified zero-IO foundation (`zenon-core`: `libc` + `serde` only) organized into 4 SRP folders (`types/`, `sys/`, `mem/`, `algo/`).
- One-shot `bootstrap_probe()` SOT (`sys/probe/{kernel,cpu,net}.rs`) over raw Linux syscalls selecting `SelectedBlockIoPath` + `SelectedSockIoPath` and auto-probing 100% of online CPUs (zero manual `cores` knob).
- Unified `CoreClock` (4-insn `RDTSCP`, vDSO `CLOCK_MONOTONIC_COARSE`), 1-to-1 `FrontlineLane` / `LogisticsLane` (`!Sync` SPSC `LogisticsTask`), `HugeSlab`, SSE4.2 CRC32C, `SpscRing`, and AVX2 `vmovntdq` + `sfence` streaming copies.

### Storage, WAL & Cold-PAX
- Localized block I/O in `zenon-wal`: `LinuxIoUringEnv` (`O_DIRECT`, fixed buffers/files, single-SQE `WriteFixed(RWF_DSYNC)`) and `LinuxPosixEnv` downgrade.
- Zero-Unlink Ring WAL (`4 MiB` fixed buffers, 1-bit `TX_FLAG_DURABLE` + `slot_free_mask` `tzcnt`, `InOrderCommitBarrier`, `RaftTruncate`, oversized `WalChunk`), `CoreWal` (`raft-engine` layout), and share-nothing N-core `PartitionedWalCluster`.
- HugePage Buffer Pool (10% clean runway), Hot-Row B-Tree + 64-bit Undo MVCC, Hash-Prefix + Disjoint Range Auto-Split, Cold-Sealed-PAX (`Fixed16` for 16B IDs) + Delete Overlay + `SCHED_IDLE` Repack/Coalesce.
- `PaxDiskStore` (`ZPX1` `*.pax` `O_DIRECT` + dual-buffer atomic `manifest_a/b.bin` CRC32C Instant Recovery — `65 ms` cold restart on KVM).
- Hard namespace isolation (`NamespaceRegistry` `ZNS1` — 100k-NS `13.99 ms` boot with `0` per-NS FDs, 2-level hex fanout `namespaces/{hi}/{lo}/ns_{id:08x}/pax/`, lazy mount + `Dormant ↔ Active` auto-hibernation, per-NS `NamespaceQuota`) and local CoW hardlink snapshots (`create`, `list`, `< 5 ms` `rollback`, `< 1 ms` `clone`, `drop`).

### Native `ZNW1` Wire & Polyglot SDK
- Single-protocol **Zenon Native Binary Wire v1 (`ZNW1`)** (`ALPN = "zenon-native/1"`): 32B zero-padding `NativeFrameHeader`, 19-insn `kTLS` fast path, 64-stream multiplexing, Row Binary + PAX-native `FLAG_COLUMNAR` dual-acc AVX2 `2× vpaddq`, AOT `Prepare`/`ExecPrepared`, explicit `tx_id` with disconnect auto-rollback, and `TopologyHint`.
- L4 transport engines in `zenon-transport`: `sock/` (`SO_REUSEPORT` + `SockZcEngine` `SEND_ZC`), `rdma/`, `xdp/`, and `uds/` (`0600` + `SO_PEERCRED` + `ZCTL`).
- Standalone polyglot SDK workspace (`sdk/` `v0.3.0`, zero `velda` deps): `zenon-client` (Rust) and `libzenon.so` (`29` C-ABI symbols, `zenon.h`) live-verified across **8 languages** — **Rust, C11, C++20, Go 1.27, Python 3.14, Node.js 24/TS, Java 21 LTS, Zig 0.17.1** — with strict command/parameter separation (SQLi & stacked-query immune).

### SQL, Vocab LUT, `wCTE` & Auto-IDs
- Zero-dep SQL & RBAC/Namespace/Snapshot/Backup DDL frontend (`zenon-planner`) using `zenon-core/src/types/vocab.rs` 1-byte `KeywordId(u8)` (`119` keywords incl. `RIGHT` and `PERF`, `lookup_keyword_lut_asm` `47` insns / `0 B` stack / `0` `div`, `fast_range_asm` `3` insns BMI2 `mulxq`, `fast_hash_bytes_asm` `54` insns dual-lane SSE4.2 `crc32q`).
- Layered flat-arena Planner + Batch Tape (`zenon-planner` + `zenon-worker`): `bind` → `optimize` (join filter pushdown) → contiguous `u16`-indexed `FlatPlanArena`/`FlatExprArena` (linear cost orientation, sink propagation, column pruning) → `BatchPipelinePlan` (`WorkerBatchOp[]` + `FinalizeOp`, cached with `stats_epoch`), executed by a pure mechanical worker over 64B-aligned SoA `FlatTableBuffer` with L2-targeted `prefetcht1` probe (`probe_flat_hash_i64_l2_asm`: `285` insns, `0` `div`/`idiv`, `0` `prefetcht0`, `0` NT stores, `0` alloc).
- Native Observability (`zenon-observability`): zero-syscall per-core SPSC log ring (`Frontline` → `Logistics` → `stdout`/`stderr`), lock-free 64B-aligned `CoreMetricsShard` with `lzcnt` log2 latency histogram + optional HTTP `/metrics` Prometheus exporter (`[observability] metrics_enabled`), bounded `SlowQueryRing` (`zenonctl slowlog`), and zero-cost static-dispatch (`NoopProbe` ZST) 2-tier query profiler (`EXPLAIN ANALYZE` shallow + `EXPLAIN (ANALYZE, PERF)` Linux `perf_event_open` PMU with `RUSAGE_THREAD` downgrade), guarded by dedicated RBAC permissions `PermMask::ANALYZE` and `PermMask::PERF`.
- Flat linear `WriteCtePipeline` with `CteRegister[0..K-1]`, semantic `ExistenceGuard` (`RequiresNonEmpty`/`RequiresEmpty`) 1-branch short-circuiting, alpha-renaming power-of-2 bitmasked `MicroPlanCache` (`0` `div`), pre-computed fail-fast RBAC union, and single-`tx_id` / single-`RWF_DSYNC` atomic commit with full rollback on error.
- Native Auto-ID engine: lock-free `BIGSERIAL` (`AtomicI64` w/ boot/PAX/rollback/restore recovery & `fetch_max`), `35`-insn lock-free `SNOWFLAKE` (BMI2 `bzhiq` + `lock cmpxchgq`, clock-rollback safe), and fixed 16-byte binary `UUID7`, `UUID4`, `ULID` across Hot B-Tree, Cold-PAX `Fixed16` (`ZoneMap` + `BloomFilter64`, `0` false negatives), `ZNW1`, and `/sdk/`.

### Multi-Core Parallelism & Topology
- Pinned-core execution engine (`zenon-worker`): MMU Guard-Page `IsolatedWorkerArena`, Uniform `32 KiB` Chunk Slots + Credit Backpressure + DRR OLTP Preemption + SPSC Triad, 64-bit HLC/MVCC/Parallel Commits 2PC, and audited x86-64 AVX2 SIMD kernels.
- Deterministic intra-table batch parallelism: `route_core_by_key_asm` (`24` insns, `0` `div`), `route_core_by_bytes_asm` (`78` insns, `0` `div`), stack-resident `BatchPartitionPlan`, `parallel_map_pages` Cold-PAX parallel aggregation, key-affinity batch insert encoding, and atomic multi-shard `PartitionedWalCluster` commit with `(hlc_ts, core_idx, lsn)` recovery.
- Unified `zenon-topology` (`Standalone`/`Quorum`/`LocalAsync`): pure zero-IO `MultiRaftCore`, Pre-Vote, Hot-Standby, Quiescent Raft, Coalesced Heartbeats, Leader Lease Reads, Meta-Raft Tablet `0` (incl. `MetaCommand::IdentityOp`), `PlacementDriver`, and `LinuxPeerMesh` (`PeerIoRing` + Mutual TLS 1.3 + `kTLS` + cryptographic `NodeId` SAN binding).

### Identity, TLS, Backup, Snapshots & Ops
- `zenon-identity`: uniform multi-namespace `UserNsBinding(user_id, ns_id) -> role_id` with strict zero-fallback exact lookup (`52`-insn zero-alloc binary search), bit-packed `RoleId(u16)`, hidden `role_level`, 2-tier 64-bit `PermMask` (6-insn BMI1 `andnq`), SCRAM-SHA-256 + `AuthRateLimiter`, binary `ZID1` v2 CRC32C store, and RCU `ArcSwap<IdentitySnapshot>` + `identity_epoch` live revocation & pool poisoning.
- `zenon-tls`: TLS 1.3-only mTLS, zero-dep ASN.1 DER X.509 v3 parser, Linux `SOL_TLS` (`TLS_TX`/`TLS_RX`) `kTLS` offload dropping `rustls` state post-handshake, `ArcSwap<TlsBundle>` + `tls_epoch` + `SIGHUP` zero-downtime rotation, 6-insn `check_tls_epoch_asm` serial revocation, and `TlsHandshakeLimiter`.
- `zenon-backup`: off-node multi-core chunked `ZBK1` single-file binary archive (independent Zstd + AES-256-GCM chunks staged via AVX2 `vmovntdq` + `sfence`, `31`-insn unrolled `crc32q` footer index), incremental `O(Δ PAX)` reuse, parallel & selective single-NS `Range` restore, zero-SDK S3 Multipart + AWS SigV4, `ns_0` `ZBP1` profiles (`PermMask::BACKUP_ADMIN`), and bounded in-RAM `CoreWalArchiveQueue` PITR (`0` disk spill).
- `zenon-config` & `zenon-ctl`: zero-dep strict line-numbered `zenon.toml` parser, fail-fast SOT validation, atomic `0600` `config.lkg.bin` (`ZCF1` CRC32C) fallback, and standalone `zenonctl` UDS (`0600` + `SO_PEERCRED` + `ZCTL`) debugger, snapshot/backup controller, and offline bare-metal DR restore CLI.

---

## Workspace Layout (16 Engine Crates + Standalone `/sdk`)

| Crate | Responsibility |
| :--- | :--- |
| [`zenon-core`](crates/zenon-core) | Purified zero-IO foundation (`libc` + `serde` only, 4 SRP folders: `types/`, `sys/`, `mem/`, `algo/`): `NamespaceId(u32)` / `ns_id`, `vocab.rs` 119-keyword LUT, **Bootstrap Hardware/Kernel SOT (`sys/probe/{kernel,cpu,net}.rs` deciding `SelectedBlockIoPath` + `SelectedSockIoPath` once at boot)**, `CoreClock` (`RDTSCP`, vDSO), 1-to-1 `FrontlineLane` / `LogisticsLane`, `HugeSlab`, SSE4.2 CRC32C, `SpscRing`, `libc::getrandom` Auto-IDs, `algo/partition.rs` |
| [`zenon-config`](crates/zenon-config) | Zero-dep strict line-numbered **`zenon.toml`** parser (no manual `cores` knob — 100% auto-probed from SOT; `[observability]` & namespace scale caps), fail-fast SOT validation, and atomic `0600` binary **`config.lkg.bin`** (`ZCF1` CRC32C) fallback |
| [`zenon-observability`](crates/zenon-observability) | Native zero-hot-path observability: per-core 256B-slot SPSC log ring (`Frontline` → `Logistics` → `stdout`/`stderr`), 64B-aligned `CoreMetricsShard` (`lzcnt` log2 latency histogram) + optional HTTP `/metrics` Prometheus exporter, bounded `SlowQueryRing`, and zero-cost `NoopProbe` ZST + 2-tier `EXPLAIN ANALYZE` / `EXPLAIN (ANALYZE, PERF)` (`perf_event_open` PMU + `RUSAGE_THREAD` downgrade) |
| [`zenon-identity`](crates/zenon-identity) | Flat strict-hierarchy RBAC & RFC 5802 SCRAM-SHA-256: uniform multi-namespace `UserNsBinding(user_id, ns_id) -> role_id` (zero-fallback 52-insn binary search), bit-packed `RoleId(u16)`, hidden `role_level`, 2-tier 64-bit `PermMask` (6-insn `andnq`), `AuthRateLimiter`, binary `ZID1` v2 CRC32C store, `ArcSwap<IdentitySnapshot>` & `identity_epoch` live revocation |
| [`zenon-tls`](crates/zenon-tls) | TLS 1.3-only mTLS & Linux `kTLS` offload: zero-dep ASN.1 DER X.509 v3 parser (`CertSerial`, `CN`, `SAN` `NodeId`/`username`), `SOL_TLS` (`TLS_TX`/`TLS_RX`) kernel offload dropping `rustls` state post-handshake, `ArcSwap<TlsBundle>` + `tls_epoch` + `SIGHUP` zero-downtime rotation, 6-insn `check_tls_epoch_asm`, `TlsHandshakeLimiter`, ECDSA-P256 PKI test gen |
| [`zenon-transport`](crates/zenon-transport) | **Zenon Native Binary Wire v1 (`native/`: 32B `NativeFrameHeader` `ZNW1`, 19-insn `kTLS` fast path, 64-stream mux, Row Binary + PAX-native `FLAG_COLUMNAR` dual-acc AVX2 `2× vpaddq`)**, L4 transport mechanics (`sock/` `SO_REUSEPORT` + `SockZcEngine` `SEND_ZC`, `rdma/`, `xdp/`, **`uds/` `0600` + `SO_PEERCRED` + `ZCTL`**) |
| [`zenon-wal`](crates/zenon-wal) | **Localized Block I/O Engines (`LinuxIoUringEnv` `O_DIRECT` + `RWF_DSYNC` & `LinuxPosixEnv` downgrade, boot-selected once via SOT)**, **Zero-Unlink Ring WAL** (`4 MiB` fixed buffers, 1-bit `TX_FLAG_DURABLE` + `slot_free_mask` `tzcnt`, AVX2 `vmovntdq` + `sfence`, `InOrderCommitBarrier`, `RaftTruncate`, `WalChunk`), **`PartitionedWalCluster`** (N-core share-nothing shards), and `CoreWal` (`raft-engine` layout) |
| [`zenon-topology`](crates/zenon-topology) | Unified `Standalone`/`Quorum`/`LocalAsync` topology engine: pure zero-IO `MultiRaftCore`, Pre-Vote, Hot-Standby, Quiescent Raft, Coalesced Heartbeats, Lease Reads, Meta-Raft Tablet `0` (incl. `MetaCommand::IdentityOp`), RCU `TopologySnapshot`/`TopologyWatch`, `LinuxPeerMesh` (**`PeerIoRing` + Mutual TLS 1.3 + `kTLS` + cryptographic `NodeId` SAN binding**), `PlacementDriver` |
| [`zenon-storage`](crates/zenon-storage) | HugePage Buffer Pool (10% clean runway), Hot-Row B-Tree + 64-bit Undo MVCC, Hash-Prefix + Disjoint Range Auto-Split, Cold-Sealed-PAX (`Fixed16`) + Delete Overlay + Repack/Coalesce, **`PaxDiskStore`** (`ZPX1` `*.pax` `O_DIRECT` + dual-buffer atomic `manifest_a/b.bin` CRC32C), **Hard Namespace Isolation** (`NamespaceRegistry` `ZNS1` 100k-NS boot, 2-level hex fanout, lazy mount + `Dormant` hibernation + `NamespaceQuota`), and **Local CoW Snapshots** |
| [`zenon-backup`](crates/zenon-backup) | Off-node multi-core chunked Backup, Restore & In-RAM PITR: **`ZBK1`** single-file binary archive (Zstd + AES-256-GCM staged via AVX2 `vmovntdq` + `sfence`, unrolled `crc32q` footer index), incremental `O(Δ PAX)` reuse, parallel & selective single-NS `Range` restore, zero-SDK S3 Multipart + AWS SigV4, `ns_0` `ZBP1` profiles (`PermMask::BACKUP_ADMIN`), and bounded in-RAM `CoreWalArchiveQueue` PITR |
| [`zenon-pool`](crates/zenon-pool) | Pure connection pooling logic: 24B `ZenonPoolKey`, `PageAlignedSlab`, per-core `CoreLane` (`ready_mask: u64` + `tzcnt`), 64B `MuxBitmap`, Dirty-TX RAII Drop Guard, `TopologyWatch` proactive failover drain, `on_identity_epoch_change` instant session poisoning |
| [`zenon-planner`](crates/zenon-planner) | SQL & RBAC/Namespace/Snapshot/Backup DDL frontend (`vocab` `KeywordId` lexer), Pre-Bound Planner, O(1) `required_permission` classifier, `PlanCache` & alpha-renaming `MicroPlanCache`, `WriteCtePipeline`, `CompiledProgram` Flat Op-Tape & TX Fast-Path/2PC compiler, `TopologySnapshot` Scatter & 32 KiB Gather Merger |
| [`zenon-worker`](crates/zenon-worker) | Pre-warmed pinned-core execution engine: MMU Guard-Page `IsolatedWorkerArena`, Uniform `32 KiB` Chunk Slots + Credit Backpressure + DRR OLTP Preemption + SPSC Triad, 64-bit HLC/MVCC/Parallel Commits 2PC, `parallel.rs` deterministic Cold-PAX parallel agg & key-affinity batch insert encoding, unified `exec/join/` (`FlatHashJoin` + L2-targeted SoA `FlatTableBuffer`), audited x86-64 AVX2 SIMD kernels |
| [`zenon-server`](crates/zenon-server) | `zenond` binary (SRP `engine/`, `ingress/native.rs`, `sql/`, `control/`, `logistics.rs`): single-protocol **`ZNW1`** Direct TLS 1.3/`kTLS` (`ALPN = "zenon-native/1"`), 100% SOT auto-probed cores (`Frontline` + `Logistics`), `--auth identity` live RBAC & Zero-Fallback `UserNsBinding`, `PaxDiskStore` Instant Boot (`65 ms` KVM) |
| [`zenon-ctl`](crates/zenon-ctl) | Standalone `zenonctl` UDS debugger, snapshot/backup controller & offline bare-metal DR restore CLI (one-shot + interactive `attach` REPL + offline `config validate`) |
| [`sdk/`](sdk) | **Standalone Polyglot SDK Workspace `v0.3.0` (`sdk/Cargo.toml`, zero `velda` deps)**: `sdk/rust` (`zenon-client` w/ `query_params` cache, `zenon-pool`, `kTLS`), `sdk/ffi` (`libzenon.so` `4.5 MiB` / `29` C-ABI symbols + `include/zenon.h`), plus **8/8 live-verified** bindings: **Rust, C11, C++20, Go 1.27 (`sdk/go/v0.3.0`), Python 3.14, Node.js 24/TS (N-API), Java 21 (JNI), Zig 0.17.1** (`sdk/run_polyglot_e2e.sh`) |
| [`zenon-sim`](crates/zenon-sim) | Dev-only `SimulatedEnv` & `SimulatedCluster` DST fault injectors, **15 domain DST & fuzz suites** (`tests/*_dst.rs`), Hot-vs-Cold differential oracle, Elle SI checker, `zenon_bench`, and `wal_poc_bench` |

---

## Verified Highlights (Directly Measured on Dual-VM KVM)

Testbed: `velda-obs` → `velda-gw` (`Linux 6.8`, 4 vCPUs pinned disjointly, `host-passthrough`, `virtio-blk cache=none`, strict `fdatasync`/`RWF_DSYNC` / `synchronous_commit = on`):

- **Correctness:** **`219/219` Rust tests across `54` suites + `8/8` SDKs pass (`0` warnings)**, **15 domain DST & fuzz suites** (incl. 200-seed `join_dst.rs` with 4,798 differential queries & 53,901 tiny-cap probe fuzz calls), **360 Hot-vs-Cold differential oracle checks**, and **23 formal theorems** (re-verified by `./scripts/test_harness.sh --all`).
- **Zenon Pure `ZNW1` Surpasses PostgreSQL 17.12 Across 100% of Benchmark Categories (`20,000` rows, `0` errors):**
  - `point_select` (16c): **`100,749 QPS`** (`P50 145 µs`, **`P99 350 µs`**) vs PG17 `26,908 QPS` (**`3.74× PG17`**).
  - `point_select` (64c): **`131,663 QPS`** (`P50 420 µs`) vs PG17 `52,953 QPS` (**`2.49× PG17`**).
  - `agg_full` (`COUNT/SUM/MIN/MAX`, O(1) Cold-PAX): **`111,014 QPS`** (**`P50 120 µs`**) vs PG17 `1,893 QPS` (**`58.6× PG17`**); **`80,266 QPS`** immediately after Cold-PAX disk restart with zero re-seal!
  - `agg_filtered` (`WHERE val > 500 GROUP BY bucket`): **`20,492–35,932 QPS`** vs PG17 `1,231 QPS` (**`16.6×–29.2× PG17`**).
  - **`oltp_update` (16c, strict durability, pure `ZNW1`):** **`14,964 TPS`** (**`P50 1.04 ms`, `P99 1.45 ms`**) vs PG17 `8,000 TPS` (**`1.87× PG17`**); **`25,439 TPS`** at 64c `ZNW1` (**`77.9 MiB` RSS**)!
  - `mixed` (75% pt / 15% upd / 10% agg): **`29,527 QPS`** (`P50 157 µs`, OLTP P99 **`3.38 ms`**) vs PG17 `8,417 QPS` (OLTP P99 `25.41 ms`) — **`3.51× PG17`**, **`7.52× lower OLTP P99`**.
  - **On-Disk Cold-PAX Instant Boot (`PaxDiskStore`):** 20,000 rows sealed to `932 KiB` (`4 × *.pax` + `2 × 196 B` `manifest_a/b.bin`) cold-restart on KVM in **`65 ms`** (`4 × zenon-frontline` + `4 × zenon-logistics` `SCHED_IDLE`, live WAL reclamation & async pre-conversion).
- **Live Mutual TLS 1.3 (`Cert-Identity`) + Linux `kTLS` Offload + Live RBAC vs PG17 Plaintext:**
  - **Linux `kTLS` mTLS (`100%` offloaded, `rustls` state dropped post-handshake):** `point_select` 16c **`49,687 QPS`** (**`1.85×`** PG17 Plaintext, **`-53.0%` userspace insns** vs userspace TLS, `-33.3%` dTLB misses, **`69.7 MiB` RSS**); `point_select` 64c **`96,478 QPS`** (Userspace TLS **`111,245 QPS`**); `agg_full` **`70,149 QPS`** (**`37.1×`** PG17); `agg_filtered` **`28,660 QPS`** (**`23.3×`** PG17); `mixed` **`18,679 QPS`** (`OLTP P99 6.20 ms` — **`2.22×`** PG17 & **`4.10×` lower OLTP P99**).
- **3-Node Quorum Cluster (`MtlsPeerAuth` / `PreSharedKeyAuth` `LinuxPeerMesh`):**
  - Leader Lease Read (`point_select`, 16c, 0-RTT): **`66,021 QPS`** (`P50 199 µs`, `P99 783 µs`, `0` errors).
  - Live `kill -9` Leader Failover: **`140.77 ms`** (`HotStandby` elected Leader cleanly in Round 1, zero split-vote).

---

## Quickstart

```bash
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release --bin zenond --bin zenonctl --bin zenon_bench

# Run the unified 4-tier verification harness (--all|--unit|--dst|--e2e|--sdk)
./scripts/test_harness.sh --all

# Standalone with Mutual TLS 1.3 (kTLS auto from SOT, 100% online CPUs auto-probed) + Cert-Identity RBAC
./target/release/zenond --config ./docs/zenon.example.toml --auth identity --root-password secret --tls-cert ./server.pem --tls-key ./server.key --tls-client-ca ./ca.pem --tls-client-auth mtls-cert

# Live inspection & graceful control over 0600 UDS (zenonctl)
./target/release/zenonctl --socket ./zenon_data/zenond.sock status
./target/release/zenonctl --socket ./zenon_data/zenond.sock namespaces
```

---

## Documentation

- [Architecture Blueprint](docs/ARCHITECTURE.md)
- [Formal Mathematical Proofs (Theorems 1–22)](docs/FORMAL_PROOFS.md)
- [x86-64-v3 Assembly Audit](docs/ASM_AUDIT.md)
- [Test Parity & 4-Tier Verification Report](docs/TEST_PARITY.md)
- [Dual-VM KVM Benchmark & Kernel PMU Report](docs/BENCHMARK.md)
- [Operations & Verification Runbook](docs/RUNBOOK.md)
- [Polyglot SDK v0.3.0 Guide (8 Languages)](sdk/README.md)
- [Example `zenon.toml` Configuration](docs/zenon.example.toml)
- [Engineering & Coding Style Contract](AGENTS.md)

## License

Apache License 2.0 — see [LICENSE](LICENSE).
