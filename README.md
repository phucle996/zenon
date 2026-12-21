# Zenon

**Zenon** (`zenond`) is a standalone, Linux-kernel-native **OLTP & heavy-query relational database** written from scratch in Rust (Edition 2024 / Rust 1.98), built as the transactional storage engine for the **Velda Ecosystem** (`velda-edge`, `velda-pack`, and future specialized data engines).

Zenon is **not** a PostgreSQL clone. Its SQL dialect is built 100% from scratch (`zenon-planner`, zero external SQL parser crates) with familiar relational syntax, while communicating exclusively over **Zenon Native Binary Wire v1 (`ZNW1`)** — zero PGv3 compatibility overhead — backed by an independently buildable polyglot machine-code SDK (`sdk/`: Rust `zenon-client`, `libzenon.so`/`libzenon.a` + `zenon.h`, C, Go, Python).

> **Explicit Non-Goal:** Zenon does **not** implement cross-node distributed intra-table sharding / cross-node 2PC. Horizontal scale beyond a single cluster is achieved cleanly via multiple isolated Zenon clusters routed at the edge (`velda-edge`) by `ns_id` / shard key.

---

## Core Design Principles

1. **Linux-First, Zero Fallback Toggles:**
   - Fails fast at boot if required Linux 6.1+ / 6.6+ primitives are missing (`IORING_SETUP_SINGLE_ISSUER | DEFER_TASKRUN | COOP_TASKRUN`, `ReadFixed`/`WriteFixed`, `Fsync`, `SendZc`, `AcceptMulti`, `RecvMulti`).
   - Strict `O_DIRECT`, Registered Fixed Buffers & Fixed Files, `FALLOC_FL_KEEP_SIZE`, 2 MiB HugePages, `SO_REUSEPORT` per core, `TCP_NODELAY`/`QUICKACK`/`FASTOPEN`, `PBUF_RING`, and `SCHED_IDLE + IOPRIO_CLASS_IDLE` shadow maintenance.
2. **Ahead-of-Time Pre-Computation ("Tiên phát chế nhân"):**
   - **DDL / Prepare-Time:** Pre-bound fixed column byte offsets, L1 flat routing table, pre-baked PGv3 `RowDescription` frames, and per-core Plan Cache.
   - **Seal-Time & Shadow (`SCHED_IDLE`):** Per-page & per-tablet `PreAggregates` (`COUNT/SUM/MIN/MAX/NULL_COUNT`), `ZoneMap` bounds, 64B `BloomFilter64`, `all_visible` MVCC flattening, Incremental Materialized Rollups, and Zero-Copy `ColdPaxPage → AVX2` Hash Aggregates.
   - **Resource Runway:** 80% WAL pre-allocation (`< 10 ns` rollover), 5–10% clean Buffer Pool runway, 85% tablet pre-split, and preemptive per-tenant Admission Control.
3. **Unified Topology Engine (`zenon-topology`) — Standalone, Quorum Raft & Edge Learners:**
   - **`Standalone`:** Full N-core lock-free `ArcSwap<ReadSnapshot>` readers + Cross-Connection WAL Group Commit (0 network RTT).
   - **`Quorum` (RPO = 0):** Per-Tablet Multi-Raft over Single Unified `raft-engine` WAL (0 double-WAL, 0 LSM compaction), Pre-Vote, Quiescent idle tablets, Coalesced Heartbeats, **Hot-Standby Round-1 Failover (`140.77 ms` live `kill -9` on KVM)**, 0-RTT Leader Lease Reads, Joint Consensus rebalance, and Cold-PAX `SEND_ZC` snapshots.
   - **`LocalAsync`:** 0-RTT local writes on Primary Voter + async WAL streaming to Edge `Learner` read replicas with bounded-staleness reads.
4. **Compile-Time Deterministic Simulation Testing (DST):**
   - Zero-overhead static-dispatch `StorageEnv` & `TopologyNet` (`780` total seeded crash/chaos DST runs: 256 WAL + 24 2PC + 500 Multi-Node Quorum Raft).

---

## Workspace Layout (15 Engine Crates + Standalone `/sdk`)

| Crate | Responsibility |
| :--- | :--- |
| [`zenon-core`](crates/zenon-core) | 100% pure zero-IO foundation (`libc` + `serde` only, 4 SRP folders: `types/`, `sys/`, `mem/`, `algo/`): vocabulary (`NamespaceId(u32)` / `ns_id`, `SYSTEM=0`, `DEFAULT=1`, `vocab.rs`), **Bootstrap Hardware/Kernel SOT (`src/sys/probe/{kernel,cpu,net}.rs` via raw Linux syscalls deciding `SelectedBlockIoPath` + `SelectedSockIoPath` ONCE at boot)**, unified **`CoreClock`** (4-insn `RDTSCP`, vDSO `CLOCK_MONOTONIC_COARSE`), 1-to-1 **`FrontlineLane` / `LogisticsLane`** (`!Sync` SPSC `LogisticsTask`), `HugeSlab`, SSE4.2 CRC32C, `SpscRing`, `libc::getrandom` Auto-IDs |
| [`zenon-config`](crates/zenon-config) | Zero-dep strict line-numbered **`zenon.toml`** parser (no manual `cores` knob — 100% auto-probed from SOT; namespace scale caps `max_namespaces`/`max_active_namespaces`/`ns_idle_evict_ms`), fail-fast SOT validation, and atomic `0600` binary **`config.lkg.bin`** (`ZCF1` CRC32C) fallback |
| [`zenon-identity`](crates/zenon-identity) | Flat strict-hierarchy RBAC & SCRAM-SHA-256 auth: **uniform multi-namespace `UserNsBinding(user_id, ns_id) -> role_id` with strict zero-fallback exact lookup (52-insn zero-alloc binary search)**, bit-packed `RoleId(u16)` (`bit 15` Global/Namespace, `bits 0..14` dense O(1) index), hidden `role_level: u16` ("Thượng tôn thứ bậc"), 2-tier 64-bit `PermMask` (6-insn branchless BMI1 `andnq`), preemptive `AuthRateLimiter`, binary `ZID1` v2 CRC32C store, RCU `ArcSwap<IdentitySnapshot>` & `identity_epoch` live revocation |
| [`zenon-tls`](crates/zenon-tls) | TLS 1.3-only mTLS engine & Linux `kTLS` offload: zero-dep ASN.1 DER X.509 v3 parser (`CertSerial`, `CN`, `SAN` `NodeId`/`username`), `SOL_TLS` (`TLS_TX`/`TLS_RX`) kernel offload dropping `rustls` state post-handshake, `ArcSwap<TlsBundle>` + `tls_epoch` + `SIGHUP` zero-downtime rotation, 6-insn `check_tls_epoch_asm` serial revocation, `TlsHandshakeLimiter`, pure-Rust ECDSA-P256 PKI test gen |
| [`zenon-transport`](crates/zenon-transport) | **Zenon Native Binary Wire v1 (`native/`: 32B `NativeFrameHeader` `ZNW1`, 19-insn kTLS fast path, 64-stream multiplexing, Row Binary + PAX-native `FLAG_COLUMNAR` dual-acc AVX2 `2x vpaddq`)**, L4 transport mechanics (`sock/` `SO_REUSEPORT` + `SEND_ZC`, `rdma/`, `xdp/`, **`uds/` `0600` + `SO_PEERCRED` + `ZCTL`**) |
| [`zenon-wal`](crates/zenon-wal) | **Localized Block I/O Engines (`LinuxIoUringEnv` `O_DIRECT` + `RWF_DSYNC` & `LinuxPosixEnv` `pread`/`pwrite`/`fdatasync` fallback, boot-selected once via SOT)** + **Zero-Unlink Ring WAL** (`ring_wal.rs` `4 MiB` `O_DIRECT` fixed buffers, 1-bit `TX_FLAG_DURABLE` + `slot_free_mask` `tzcnt`, AVX2 `vmovntdq` + `sfence`, `RWF_DSYNC`, `InOrderCommitBarrier`, `RaftTruncate`, `WalChunk`) + `CoreWal` (`raft-engine` layout with zero-unlink slot recycling & torn-tail crash recovery) |
| [`zenon-topology`](crates/zenon-topology) | Unified `Standalone`/`Quorum`/`LocalAsync` topology engine: Pure Zero-IO `MultiRaftCore`, Pre-Vote, Hot-Standby, Quiescent Raft, Coalesced Heartbeats, Lease Reads, Meta-Raft Tablet `0` (incl. `MetaCommand::IdentityOp`), flat RCU `TopologySnapshot`/`TopologyWatch`, `LinuxPeerMesh` (**Mutual TLS 1.3 + `kTLS` + cryptographic `NodeId` SAN binding**), `PlacementDriver` |
| [`zenon-storage`](crates/zenon-storage) | HugePage Buffer Pool (10% clean runway), Hot-Row B-Tree + 64-bit Undo MVCC, Hash-Prefix + Disjoint Range Auto-Split, Cold-Sealed-PAX + Delete Overlay + Repack/Coalesce, **`PaxDiskStore` (`ZPX1` `*.pax` `O_DIRECT` + dual-buffer atomic `manifest_a/b.bin` CRC32C Instant Recovery)**, **Hard Namespace Isolation (`NamespaceRegistry` `ZNS1` 100k-NS `13.99 ms` boot, 2-level hex fanout `namespaces/{hi}/{lo}/ns_{id:08x}/pax/`, `NamespaceLifecycleManager` lazy mount + `Dormant` hibernation + `NamespaceQuota`)**, and **Local CoW Snapshots (`create`, `list`, `<5 ms` `rollback`, `<1 ms` `clone`, `drop`)** |
| [`zenon-backup`](crates/zenon-backup) | Off-node multi-core chunked Backup, Restore & In-RAM PITR: **`ZBK1` single-file binary archive** (independent Zstd + AES-256-GCM AEAD chunks staged via AVX2 **`vmovntdq` + `sfence`** for zero LLC pollution + `31`-insn unrolled `crc32q` footer index), incremental `O(Δ PAX)` reuse, parallel & selective single-NS `Range` restore, **zero-SDK S3 Multipart + AWS SigV4** (`zenon-tls`) & `LocalFsTarget`, `ns_0` `ZBP1` profiles (`PermMask::BACKUP_ADMIN`), and per-core bounded in-RAM `CoreWalArchiveQueue` (`0` disk spill, `PitrArchiveGap` on timeout) |
| [`zenon-pool`](crates/zenon-pool) | 100% pure connection pooling logic (modeled on `velda-connection-pool`): 24B `ZenonPoolKey`, `PageAlignedSlab`, per-core `CoreLane` (`ready_mask: u64` + `tzcnt`), 64B `MuxBitmap`, Dirty-TX RAII Drop Guard, `TopologyWatch` proactive failover drain, `on_identity_epoch_change` instant session poisoning |
| [`zenon-planner`](crates/zenon-planner) | SQL & RBAC DDL frontend, Pre-Bound Planner, O(1) `required_permission` classifier, `PlanCache`, `CompiledProgram` Flat Op-Tape & TX Fast-Path/2PC compiler, `TopologySnapshot` Scatter & 32 KiB Gather Merger |
| [`zenon-worker`](crates/zenon-worker) | Pre-warmed pinned-core execution engine: MMU Guard-Page `IsolatedWorkerArena`, Uniform `32 KiB` Chunk Slots + Credit Backpressure + DRR OLTP Preemption + SPSC Triad, 64-bit HLC/MVCC/Parallel Commits 2PC, audited x86-64 AVX2 SIMD kernels |
| [`zenon-server`](crates/zenon-server) | `zenond` binary (SRP `engine/`, `ingress/native.rs`, `sql/`, `control/`, `logistics.rs`): single-protocol **`ZNW1`** Direct TLS 1.3/`kTLS` (`ALPN = "zenon-native/1"`), 100% SOT auto-probed cores (`Frontline` + `Logistics`), `--auth identity` live RBAC & Zero-Fallback `UserNsBinding`, `PaxDiskStore` Instant Boot (`65 ms` KVM) |
| [`zenon-ctl`](crates/zenon-ctl) | Standalone `zenonctl` UDS debugger, snapshot/backup controller & offline bare-metal DR restore CLI (one-shot + interactive `attach` REPL + offline `config validate`) |
| [`sdk/`](sdk) | **Standalone Polyglot SDK Workspace v0.3.0 (`sdk/Cargo.toml`, zero `velda` deps)**: `sdk/rust` (`zenon-client` w/ `query_params` cache, `zenon-pool`, `kTLS`), `sdk/ffi` (`libzenon.so` `4.5 MiB` / `29` C-ABI symbols + `include/zenon.h`), plus **8/8 live-verified** bindings: **Rust, C11, C++20, Go 1.27 (`sdk/go/v0.3.0`), Python 3.14, Node.js 24/TS (N-API), Java 21 (JNI), Zig 0.17.1** (`sdk/run_polyglot_e2e.sh`) |
| [`zenon-sim`](crates/zenon-sim) | Dev-only `SimulatedEnv` & `SimulatedCluster` DST fault injectors, PG/`pgrust` SQL & Hermitage compatibility suite, Hot-vs-Cold differential oracle, Elle SI checker, Theorem 10–16 invariant suites (incl. 570 TOML/LKG/ZCTL fuzz checks), `zenon_bench`, and `wal_poc_bench` |

---

## Verified Highlights (Directly Measured on Dual-VM KVM)

Testbed: `velda-obs` → `velda-gw` (`Linux 6.8`, 4 vCPUs pinned disjointly, `host-passthrough`, `virtio-blk cache=none`, strict `fdatasync`/`RWF_DSYNC` / `synchronous_commit = on`):

- **Correctness:** **`200/200` workspace + SDK tests pass (`0` warnings)**, **27,100+ DST, RBAC security, DER/TOML/LKG/ZCTL/ZBK1/ZBP1/ZNW1/Auto-ID/Vocab/wCTE/N-Core WAL fuzz, Dual-Manifest, 100k-NS & PITR chaos seeds**, **360 Hot-vs-Cold differential oracle checks**, and **22 formal theorems**.
- **Zenon Pure `ZNW1` Surpasses PostgreSQL 17.12 Across 100% of Benchmark Categories (`20,000` rows, `0` errors):**
  - `point_select` (16c): **`100,749 QPS`** (`P50 145 µs`, **`P99 350 µs`**) vs PG17 `26,908 QPS` (**`3.74× PG17`**).
  - `point_select` (64c): **`131,663 QPS`** (`P50 420 µs`) vs PG17 `52,953 QPS` (**`2.49× PG17`**).
  - `agg_full` (`COUNT/SUM/MIN/MAX`, O(1) Cold-PAX): **`111,014 QPS`** (**`P50 120 µs`**) vs PG17 `1,893 QPS` (**`58.6× PG17`**); **`80,266 QPS`** immediately after Cold-PAX disk restart with zero re-seal!
  - `agg_filtered` (`WHERE val > 500 GROUP BY bucket`): **`20,492–35,932 QPS`** vs PG17 `1,231 QPS` (**`16.6×–29.2× PG17`**).
  - **`oltp_update` (16c, strict durability, pure `ZNW1`):** **`14,964 TPS`** (**`P50 1.04 ms`, `P99 1.45 ms`**) vs PG17 `8,000 TPS` (**`1.87× PG17`**); **`25,439 TPS`** at 64c `ZNW1` (**`77.9 MiB` RSS**)!
  - `mixed` (75% pt / 15% upd / 10% agg): **`29,527 QPS`** (`P50 157 µs`, OLTP P99 **`3.38 ms`**) vs PG17 `8,417 QPS` (OLTP P99 `25.41 ms`) — **`3.51× PG17`**, **`7.52× lower OLTP P99`**.
  - **On-Disk Cold-PAX Instant Boot (`PaxDiskStore`):** 20,000 rows sealed to `932 KiB` (`4 × *.pax` + `2 × 196 B` `manifest_a/b.bin`) cold-restart on KVM in **`65 ms`** (`4 × zenon-frontline` + `4 × zenon-logistics` `SCHED_IDLE`, live WAL reclamation & async pre-conversion).
- **Phase 5 & 6 Live Mutual TLS 1.3 (`Cert-Identity`) + Linux `kTLS` Offload + Live RBAC vs PG17 Plaintext:**
  - **Linux `kTLS` mTLS (`100%` offloaded, `rustls` state dropped post-handshake):** `point_select` 16c **`49,687 QPS`** (**`1.85×`** PG17 Plaintext, **`-53.0%` userspace insns** vs userspace TLS, `-33.3%` dTLB misses, **`69.7 MiB` RSS**); `point_select` 64c **`96,478 QPS`** (Userspace TLS **`111,245 QPS`**); `agg_full` **`70,149 QPS`** (**`37.1×`** PG17); `agg_filtered` **`28,660 QPS`** (**`23.3×`** PG17); `mixed` **`18,679 QPS`** (`OLTP P99 6.20 ms` — **`2.22×`** PG17 & **`4.10×` lower OLTP P99**).
- **Phase 2 3-Node Quorum Cluster (`MtlsPeerAuth` / `PreSharedKeyAuth` `LinuxPeerMesh`):**
  - Leader Lease Read (`point_select`, 16c, 0-RTT): **`66,021 QPS`** (`P50 199 µs`, `P99 783 µs`, `0` errors).
  - Live `kill -9` Leader Failover: **`140.77 ms`** (`HotStandby` elected Leader cleanly in Round 1, zero split-vote).

---

## Quickstart

```bash
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release --bin zenond --bin zenon_bench

# Standalone with Mutual TLS 1.3 (kTLS auto from SOT, 100% online CPUs auto-probed) + Cert-Identity RBAC
./target/release/zenond --config ./docs/zenon.example.toml --auth identity --root-password secret --tls-cert ./server.pem --tls-key ./server.key --tls-client-ca ./ca.pem --tls-client-auth mtls-cert

# Live inspection & graceful control over 0600 UDS (zenonctl)
./target/release/zenonctl --socket ./zenon_data/zenond.sock status
./target/release/zenonctl --socket ./zenon_data/zenond.sock namespaces
```

---

## Documentation

- [Architecture Blueprint (RFC v1)](docs/ARCHITECTURE.md)
- [Formal Mathematical Proofs (Theorems 1–22)](docs/FORMAL_PROOFS.md)
- [x86-64-v3 Assembly Audit (Phases 1–15)](docs/ASM_AUDIT.md)
- [PostgreSQL & `pgrust` Test Parity Report](docs/TEST_PARITY.md)
- [Dual-VM KVM Benchmark & Kernel PMU Report](docs/BENCHMARK.md)
- [Operations & Verification Runbook](docs/RUNBOOK.md)
- [Phase 3 RFC — `zenon-pool` & Uniform 32 KiB L4 Chunked Streaming](docs/PHASE3_POOL_RFC.md)
- [Phase 5 RFC — `zenon-identity` (Strict-Hierarchy RBAC & SCRAM-SHA-256)](docs/PHASE5_IDENTITY_RFC.md)
- [Phase 6 RFC — `zenon-tls` (TLS 1.3 / mTLS, Linux `kTLS` & Hot Rotation)](docs/PHASE6_TLS_RFC.md)
- [Phase 7 RFC — Zero-Unlink Ring WAL, `RWF_DSYNC` & AVX2 `vmovntdq`](docs/PHASE7_WAL_PIPELINE_RFC.md)
- [Phase 8 RFC — `FrontlineLane`/`LogisticsLane`, `CoreClock` & Cold-PAX On-Disk](docs/PHASE8_LOGISTICS_PAX_RFC.md)
- [Phase 9 RFC — `zenon.toml`, `zenon-transport/uds` & Standalone `zenonctl`](docs/PHASE9_CONFIG_CLI_RFC.md)
- [Phase 10 RFC — Hard Namespace Isolation, Zero-Fallback `UserNsBinding` & 100k-NS Hibernation](docs/PHASE10_NAMESPACE_RFC.md)
- [Phase 11 RFC — Local CoW Snapshot vs Off-Node Multi-Core NT-Chunk Backup/Restore & In-RAM PITR](docs/PHASE11_BACKUP_RFC.md)
- [Phase 12 RFC — Zenon Native Binary Wire v1 (`ZNW1`) & Standalone Polyglot SDK (`sdk/`)](docs/PHASE12_NATIVE_WIRE_RFC.md)
- [Phase 14 RFC — Core SQL Vocabulary LUT, Zero-`div` Fast Hashing & Semantic Micro-Query `wCTE`](docs/PHASE14_VOCAB_WCTE_RFC.md)
- [Phase 15 RFC — N-Core Share-Nothing `PerCoreRingWal[0..C-1]` & Parallel Intra-Table Batch Scan/Write](docs/PHASE15_NCORE_BATCH_RFC.md)
- [Example `zenon.toml` Configuration](docs/zenon.example.toml)
- [Engineering & Coding Style Contract](AGENTS.md)

## Roadmap

- **Phase 1 (Complete):** Linux kernel-native single-node core, Hot-Row/Cold-PAX, Parallel Commits 2PC, AVX2 SIMD, PGv3 wire, DST, ASM audit, KVM PMU.
- **Phase 2 (Complete):** `zenon-topology` (`Standalone`/`Quorum`/`LocalAsync` Multi-Raft, Hot-Standby failover, Meta-Raft Tablet `0`, 500-seed Network DST, Theorems 7–9) + N-core lock-free readers, Group Commit & Zero-Copy `PaxColumn → AVX2`.
- **Phase 3 (Complete):** `zenon-pool` (pure logic modeled on `velda-connection-pool`) + Brain/Muscle split `zenon-planner` (Flat Op-Tape + Scatter/Gather) & `zenon-worker` (MMU Guard-Page Arena, Uniform `32 KiB` Chunks + Credit/DRR, MVCC/2PC, AVX2 SIMD) — retiring `zenon-sql` & `zenon-tx` (Theorem 10 + ASM Audit).
- **Phase 4 (Complete):** `zenon-core/probe` (Linux 6.1–7.0+ Kernel/CPU/Net Bootstrap SOT) + `zenon-transport` (`sock/`, `rdma/`, `xdp/`, Uniform `32 KiB` L4 Binary Chunk Server `--l4-listen`) — retiring `zenon-env` (Theorem 11, ASM Audit, Dual-VM KVM `183k QPS` / `55.6×` PG17).
- **Phase 5 (Complete):** `zenon-identity` (Bit-packed `RoleId(u16)` Global/Tenant, hidden `role_level` strict hierarchy, 2-tier 64-bit `PermMask` 6-insn `andnq`, SCRAM-SHA-256 + preemptive rate limiter, binary `ZID1` CRC32C store + Meta-Raft Tablet `0` sync, `identity_epoch` live revocation & pool poisoning, Theorem 12, 220 security seeds, 3-node E2E & KVM PMU).
- **Phase 6 (Complete):** `zenon-tls` (TLS 1.3-only mTLS, zero-dep X.509 DER parser, Linux `kTLS` `SOL_TLS` TX/RX offload cutting userspace insns `-53%`, `MtlsPeerAuth` cryptographic `NodeId` SAN binding, `Cert-Identity` & 2-factor mTLS, `ArcSwap` + `tls_epoch` + `SIGHUP` zero-downtime rotation, 6-insn `check_tls_epoch_asm`, Theorem 13, 300+ DER fuzz cases, 3-node mTLS E2E & KVM PMU).
- **Phase 7 (Complete):** Zero-Unlink Ring WAL, pre-converted written extents, single-SQE `WriteFixed(RWF_DSYNC)`, single-source AVX2 `vmovntdq` + `sfence` (`-34.6%` LLC misses, `+46%` user IPC), 1-bit `TX_FLAG_DURABLE` + `slot_free_mask` `tzcnt` (26 insns), 512 out-of-order NVMe crash DST seeds, Theorem 14 & KVM `oltp_update` **`10,371 TPS` (`1.30×` PG17)**.
- **Phase 8 (Complete):** 1-to-1 `FrontlineLane` + `LogisticsLane` (`!Sync` SPSC `LogisticsTask`, `SCHED_IDLE + IOPRIO_CLASS_IDLE`), unified `CoreClock` (4-insn `RDTSCP`, vDSO `CLOCK_MONOTONIC_COARSE`), `PaxDiskStore` (`ZPX1` `*.pax` `O_DIRECT` + dual-buffer atomic `manifest_a/b.bin` CRC32C, `65 ms` KVM Instant Boot, `80k QPS` immediate post-boot `agg_full`, `19.7k TPS` 64c `oltp_update`, Theorem 15 & 200-seed manifest crash DST).
- **Phase 9 (Complete):** Zero-dep strict **`zenon.toml`** (`zenon-config` + SOT fail-fast validation + `0600` atomic `config.lkg.bin`), **`zenon-transport/src/uds/`** (`0600` + kernel `SO_PEERCRED` + `ZCTL` 107-insn zero-alloc CRC32C framing on `LogisticsLane[0]`), and standalone `672 KiB` **`zenonctl`** debugger CLI (one-shot + interactive REPL `attach`, Theorem 16, 570 fuzz checks & KVM live verification).
- **Phase 10 (Complete):** Hard Namespace Isolation (`NamespaceId(u32)` / `ns_id` unified vocabulary, `NamespaceId(0)` = `system` global views, uniform multi-namespace **`UserNsBinding`** with **strict zero-fallback** entry, 2-level hex fanout `namespaces/{hi}/{lo}/ns_{id:08x}/pax/`, `ZNS1` `registry.bin` **100k-NS `13.99 ms` boot** with `0` per-NS FDs, `LogisticsLane` `Dormant ↔ Active` auto-hibernation, `<1 ms` hardlink CoW snapshots, per-NS `NamespaceQuota`, `zenonctl namespaces`, 100% SOT auto-probed cores with zero `cores` knob, Theorem 17, 200-seed DST & live KVM verification).
- **Phase 11 (Complete):** Strict separation of **Local CoW Checkpoint/Snapshot (`zenon-storage`: `create`/`list`/`rollback`/`clone`/`drop`)** vs **Off-Node Multi-Core Chunked Backup/Restore & In-RAM PITR (`zenon-backup`)** — `ns_0` RBAC Backup Profiles (`ZBP1`, `PermMask::BACKUP_ADMIN`, redacted `system.backup_profiles`), `LogisticsLane[0..C-1]` parallel Zstd + AES-256-GCM chunking with AVX2 `vmovntdq` + `sfence` zero-LLC-pollution staging into single `0600` `*.zbk` archives (`LocalFs` + zero-SDK S3 Multipart/SigV4), selective single-NS `Range` restore, per-core bounded in-RAM `CoreWalArchiveQueue` PITR (`0` disk spill), `zenonctl backup --profile` / `restore` bare-metal DR (`40 ms` KVM), Theorem 18, 260 tamper fuzz + 150-seed PITR/CoW DST & live KVM verification.
- **Phase 12 (Complete):** Unified **Zenon Native Binary Wire v1 (`ZNW1`)** (32B zero-padding header, 19-insn `kTLS` fast path, 64-stream multiplexing, Row Binary + PAX-native `FLAG_COLUMNAR` dual-acc AVX2 `2x vpaddq`, AOT `Prepare`/`ExecPrepared`, explicit `tx_id` + disconnect auto-rollback, `TopologyHint`), **complete retirement of PGv3 (`crates/zenon-wire/`, `pgwire.rs`, `l4.rs`)**, **standalone `/sdk/` workspace** (`sdk/rust` `zenon-client`, `sdk/ffi` `libzenon.so` `4.5 MiB` + `zenon.h`, live-verified **C11 / Go / Python** bindings), Theorem 19, 500-case fuzz/columnar DST, and Dual-VM KVM **`100,749 QPS` `point_select` (`3.74×` PG17)** / **`111,014 QPS` `agg_full` (`58.6×` PG17)** / **`14,964 TPS` 16c & `25,439 TPS` 64c `oltp_update` (`1.87×` PG17)** @ **`77.9 MiB` RSS**!
- **Phase 13 (Complete):** **Native Auto-ID Engine** (`BIGSERIAL`, `SNOWFLAKE`, `UUID7`, `UUID4`, `ULID`) — per-table lock-free `AtomicI64` `BIGSERIAL` with boot/PAX/rollback/restore recovery & `fetch_max`, `35`-insn lock-free `SNOWFLAKE` (BMI2 `bzhiq` + `lock cmpxchgq`, clock-rollback safe), fixed **16-byte binary** `UUID7`/`UUID4`/`ULID` across Hot B-Tree, Cold-PAX `Fixed16` (`ZoneMap` + `BloomFilter64`, `0` false negatives), `ZNW1`, and `/sdk/` (branchless `format_uuid_36_asm` & `encode_ulid_26_asm` `0B` stack), Theorem 20 & 800-case DST.
- **Phase 14 (Complete):** **Core SQL Vocab LUT, Zero-`div` Fast Hashing & Semantic Micro-Query `wCTE`** — `zenon-core/src/vocab.rs` 1-byte `KeywordId(u8)` (`117` keywords, `lookup_keyword_lut_asm` `47` insns / `0 B` stack / `0` GOT / `0` `div`, `fast_range_asm` `3` insns BMI2 `mulxq`, `fast_hash_bytes_asm` `54` insns dual-lane SSE4.2 `crc32q`), flat linear `WriteCtePipeline` with `CteRegister[0..K-1]`, semantic `ExistenceGuard` (`RequiresNonEmpty`/`RequiresEmpty`) 1-branch short-circuiting, alpha-renaming power-of-2 bitmasked `MicroPlanCache` (`0` `div`), pre-computed fail-fast RBAC union, single-`tx_id` / **single-`RWF_DSYNC`** atomic commit with full rollback on error, Theorem 21 & 10,800-case DST/fuzz suite.
- **Phase 15 (Complete):** **N-Core Share-Nothing `PartitionedWalCluster` & Parallel Intra-Table Batch Scan/Write** — `zenon-core/src/algo/partition.rs` (`route_core_by_key_asm` `24` insns / `0 B` stack / `0` GOT / `0` `div`, `route_core_by_bytes_asm` `78` insns / `0` GOT / `0` `div`, `BatchPartitionPlan` stack-resident disjoint cover), `zenon-wal/src/ring/cluster.rs` (lock-free `std::thread::scope` parallel `C`-core shards + atomic cross-core prepare/commit + HLC recovery), `zenon-worker/src/parallel.rs` deterministic Cold-PAX parallel agg & key-affinity batch insert encoding, Theorem 22 & 200-seed/150-seed DST.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
