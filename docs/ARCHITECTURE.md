# Zenon — System Architecture Blueprint

Architectural blueprint for **Zenon** (`zenond`), a standalone Linux-kernel-native **Transactional Data River** (OLTP & analytical relational database + transactional outbox/inbox & locking + native CDC streaming) written from scratch in Rust (Edition 2024 / Rust 1.98). Zenon communicates exclusively over **Zenon Native Binary Wire v1 (`ZNW1`)** (`ALPN = "zenon-native/1"`) backed by a standalone polyglot SDK (`sdk/` `v0.3.0`, 8 languages), organized across **20 engine crates** plus the independent `/sdk` workspace.

> [!IMPORTANT]
> **Ecosystem Boundaries & Hardware-Probed Kernel-Native Philosophy:**
> - `velda-edge` remains stateless with zero disk I/O on its hot path and routes client/service traffic to **Zenon** clusters by `ns_id` / shard key.
> - **Zenon** owns strictly **transactional storage, replication, security, backup, and relational query execution** (no Vector DB, KV cache, or log store).
> - **Boot-Probed Kernel Acceleration with Runtime Downgrade:** `zenon-core` depends strictly on `libc` + `serde` and runs `bootstrap_probe()` once at startup to produce an immutable `BootstrapHardwareProfile` SOT. Each I/O crate owns its concrete engines and selects once from the SOT at boot: `zenon-wal` owns `LinuxIoUringEnv` (`O_DIRECT` + `RWF_DSYNC`) and `LinuxPosixEnv` downgrade; `zenon-transport` owns `SockZcEngine` (`SEND_ZC`); `zenon-topology` owns `PeerIoRing`.

---

## 1. System Architecture

```mermaid
flowchart TD
    Clients["Clients: Polyglot SDK v0.3.0 (8 Languages) / velda-edge / velda-etp"]
    Ops["zenonctl (0600 UDS + SO_PEERCRED + ZCTL)"]

    subgraph EdgeLayer["Wire, Auth & Security Layer"]
        TLS["zenon-tls (TLS 1.3 mTLS, kTLS SOL_TLS, X.509 DER, tls_epoch)"]
        ID["zenon-identity (UserNsBinding, RoleId, PermMask, SCRAM-SHA-256, ZID1 v2)"]
        Wire["zenon-transport (ZNW1 32B Native Wire, SockZcEngine, rdma/, xdp/, uds/)"]
        Pool["zenon-pool (ZenonPoolKey, CoreLane tzcnt, MuxBitmap, TopologyWatch)"]
    end

    subgraph QueryLayer["Planner & Control Layer (zenon-planner + zenon-config)"]
        Cfg["zenon-config (zenon.toml + ZCF1 LKG fallback)"]
        Planner["zenon-planner (119-Keyword LUT, FlatPlanArena, Cost/Stats Cache, BatchPipelinePlan)"]
    end

    subgraph CorePool["Pinned CPU Cores (1-to-1 FrontlineLane + LogisticsLane)"]
        subgraph Frontline["FrontlineLane (zenon-worker + zenon-storage)"]
            Arena["IsolatedWorkerArena (MMU Guard-Page) + 32 KiB Chunks + Credit/DRR"]
            Hot["Hot-Row B-Tree + 64-bit Undo MVCC + Delete Overlay"]
            Exec["AVX2 SIMD + HLC/MVCC/Parallel Commits 2PC + Parallel Batch Scan/Write"]
            Wal["zenon-wal (CoreWal / PartitionedWalCluster / WalRingBroker)"]
        end
        subgraph Logistics["LogisticsLane (SCHED_IDLE + IOPRIO_CLASS_IDLE)"]
            Maint["WAL Pre-Conversion + Cold-PAX Seal/Repack/Coalesce + NS Hibernation + ZBK1 Backup"]
        end
        SPSC["!Sync SPSC LogisticsTask Ring"]
        Frontline <--> SPSC
        SPSC <--> Logistics
    end

    subgraph ColdLayer["Immutable Cold Storage, Namespaces & Backup"]
        PAX["PaxDiskStore (ZPX1 *.pax O_DIRECT + Dual-Manifest ZMN1 + Fixed16 Auto-IDs)"]
        NS["NamespaceRegistry (ZNS1 100k-NS, 2-level hex fanout, Local CoW Snapshots)"]
        Backup["zenon-backup (ZBK1 NT-chunk Zstd+AES-256-GCM, ZBP1, S3 SigV4, In-RAM PITR)"]
    end

    subgraph TopoLayer["Unified Topology Engine (zenon-topology)"]
        Topo["Standalone / Quorum Multi-Raft / LocalAsync + Meta-Raft Tablet 0 + PeerIoRing (mTLS)"]
    end

    subgraph Foundation["Pure Zero-IO Foundation & DST Boundary"]
        Core["zenon-core (libc + serde: types/, sys/, mem/, algo/, bootstrap_probe, CoreClock)"]
        Sim["zenon-sim (SimulatedEnv + SimulatedCluster — 14 Domain DST Suites, Test-Only)"]
    end

    Clients --> TLS --> Wire --> Pool --> Planner --> Arena
    Ops --> Wire
    Cfg --> Planner
    ID --> TLS
    ID --> Planner
    Arena --> Exec --> Hot --> Wal
    Wal --> Topo
    Hot --> PAX
    PAX --> Exec
    Maint --> PAX
    Maint --> NS
    Maint --> Backup
    Maint --> Wal
    Core -.-> Foundation
    Sim -.-> Wal
    Sim -.-> Topo
```

---

## 2. Locked Architectural Decisions

| Subsystem | Design Decision | Rationale & Invariants |
| :--- | :--- | :--- |
| **Crate Boundaries** | 20 bounded engine crates in root `Cargo.toml` + independent `/sdk` workspace (`v0.3.0`) | Keeps `zenon-core` pure (`libc` + `serde`), isolates I/O engines in owning crates, and keeps `/sdk` free of `velda` dependencies. |
| **Hardware Probe & Kernel I/O** | One-shot `bootstrap_probe()` SOT (`zenon-core/src/sys/probe/`) selecting `SelectedBlockIoPath` + `SelectedSockIoPath` and auto-probing 100% online CPUs (no manual `cores` knob) | Enables `io_uring` (`SINGLE_ISSUER \| DEFER_TASKRUN \| COOP_TASKRUN`, `O_DIRECT`, fixed files/buffers, `RWF_DSYNC`, `SEND_ZC`) where supported, while cleanly downgrading to `LinuxPosixEnv` on older kernels without hot-path branches. |
| **Wire Protocol & SDK** | Exclusive **Zenon Native Binary Wire v1 (`ZNW1`)** (`ALPN = "zenon-native/1"`, 32B header, 64-stream mux, Row Binary + `FLAG_COLUMNAR`) + `/sdk` `v0.3.0` (`libzenon.so`, 29 C-ABI symbols, 8 languages) | Eliminates PGv3 parsing/framing overhead. Commands and typed binary parameters never share a string buffer, making SQL injection structurally impossible. |
| **Storage Engine** | Disk-backed Hot-Row B-Tree + 64-bit Undo MVCC + Cold-Sealed-PAX (`ZPX1`, `Fixed16` for 16B IDs) + `PaxDiskStore` dual-buffer atomic `manifest_a/b.bin` (`ZMN1`) | In-place OLTP updates with zero `VACUUM` or 32-bit XID wraparound; immutable Cold-PAX unlocks O(1) `PreAggregates`, `ZoneMap`, `BloomFilter64`, instant `65 ms` KVM boot, and hardlink CoW snapshots. |
| **Partitioning & Parallelism** | Hash-Prefix Buckets + Disjoint Range Tablets with auto-split (85%) / adjacent coalesce (<15%), plus `route_core_by_key_asm` / `route_core_by_bytes_asm`, `BatchPartitionPlan`, and `PartitionedWalCluster` | Prevents right-edge write hotspots on monotonic keys (`BIGSERIAL`, `SNOWFLAKE`, `UUID7`, `ULID`), enables lock-free parallel Cold-PAX scans, and delivers atomic multi-shard batch commits with `(hlc_ts, core_idx, lsn)` recovery. |
| **WAL & Durability** | Zero-unlink recycling `CoreWal` (`O_DIRECT` + `RWF_DSYNC` / `IO_LINK` fallback, 32B flat `VecDeque<WalIndexEntry>` tablet index), `PartitionedWalCluster` (flat 2-pass counting sort + 2PC HLC recovery), and `WalRingBroker` (64B reader slots + durable `WRC1` checkpoints) | Single sequential write stream per core; zero double-WAL with Multi-Raft; torn-tail CRC32C prefix recovery; pin-safe CDC/replication GC gating. |
| **Frontline vs Logistics Lanes** | 1-to-1 `FrontlineLane` (`TS`) + `LogisticsLane` (`SCHED_IDLE + IOPRIO_CLASS_IDLE`) connected via `!Sync` SPSC `LogisticsTask` ring | Keeps WAL pre-conversion, Cold-PAX sealing/repacking, namespace hibernation, `ZCTL` UDS servicing, and `ZBK1` backup chunking off the OLTP hot path. |
| **SQL, Vocab LUT & `wCTE`** | Zero-dep parser over 1-byte `KeywordId(u8)` (117 keywords, 47-insn LUT, BMI2 `mulxq` `fast_range_asm`), flat linear `WriteCtePipeline` with `ExistenceGuard`, alpha-renaming power-of-2 `MicroPlanCache` | Single-`tx_id` / single-`RWF_DSYNC` atomic multi-table writes (`InsertPost`, `ToggleLike`) with pre-computed fail-fast RBAC union and zero `div` instructions on lexer/routing hot paths. |
| **Auto-IDs** | Native `BIGSERIAL`, `SNOWFLAKE`, `UUID7`, `UUID4`, `ULID` | Per-table `AtomicI64` (`BIGSERIAL`), lock-free 35-insn BMI2 `bzhiq` + `lock cmpxchgq` (`SNOWFLAKE`), and fixed 16-byte binary `UUID7`/`UUID4`/`ULID` across Hot B-Tree, Cold-PAX `Fixed16`, `ZNW1`, and `/sdk/`. |
| **Transactions & Replication** | Single-tablet fast path (0 cross-core hop) + Parallel Commits 2PC (1 `RWF_DSYNC` / 1 Raft RTT) + `zenon-topology` (`Standalone` / `Quorum` Multi-Raft / `LocalAsync`) | Pre-Vote, Hot-Standby Round-1 failover (`140.77 ms` live KVM `kill -9`), Quiescent idle tablets, Coalesced Heartbeats, 0-RTT Leader Lease Reads, Meta-Raft Tablet `0`, and `PeerIoRing` Mutual TLS 1.3 + `kTLS`. |
| **Security & Multi-Tenancy** | `zenon-identity` (`UserNsBinding` zero-fallback 52-insn binary search, hidden `role_level`, 6-insn `andnq` `PermMask`, SCRAM-SHA-256, `ZID1` v2) + `zenon-tls` (TLS 1.3 mTLS, `SOL_TLS` `kTLS`, `tls_epoch`) + `NamespaceRegistry` (`ZNS1` 100k-NS) | Hard physical isolation via 2-level hex fanout (`namespaces/{hi}/{lo}/ns_{id:08x}/pax/`), lazy mount + `Dormant ↔ Active` hibernation, zero implicit fallback from `ns_0`, and live revocation across server & client pools. |
| **Snapshots, Backup & PITR** | Local CoW hardlink snapshots (`zenon-storage`) strictly separated from off-node `ZBK1` multi-core NT-chunk Zstd + AES-256-GCM archives, S3 Multipart/SigV4, `ZBP1` profiles, and bounded in-RAM PITR (`zenon-backup`) | `< 1 ms` clone / `< 5 ms` rollback locally; zero-SDK encrypted off-node DR with selective single-NS `Range` restore and zero NVMe spill on in-RAM PITR queue. |
| **Deterministic Simulation** | Compile-time static-dispatch `StorageEnv` & `TopologyNet` in `zenon-sim` (14 canonical `tests/*_dst.rs` files) | Zero runtime overhead in `zenond`; deterministic single-seed replay of power loss, torn sectors, out-of-order NVMe drops, network partitions, clock skew, RBAC escalation, DER/TOML/ZCTL/ZBK1/ZNW1 fuzzing, and parallel batch crashes. |

---

## 3. Ahead-of-Time Pre-Computation ("Tiên phát chế nhân")

1. **DDL / Prepare-Time (Zero Hot-Path Work):**
   - Fixed column byte offsets, null-bitmap masks, and SIMD kernel dispatch resolved once into immutable snapshots.
   - Pre-baked `ZNW1` Row/Columnar descriptors and per-core `PlanCache` / alpha-renaming `MicroPlanCache` (power-of-2 bitmasked, zero `div`).
   - Flat L1 routing arrays (`hash_bucket -> (core_id, tablet_handle)`) and `route_core_by_key_asm` / `route_core_by_bytes_asm`.
2. **Seal-Time & `LogisticsLane` (`SCHED_IDLE`):**
   - Seal-time `PreAggregates` (`COUNT/SUM/MIN/MAX/NULL_COUNT`), `ZoneMap` bounds, and 64B `BloomFilter64` (including `Fixed16` ID columns) answer large aggregations in O(tablets) microseconds and prune >95% of irrelevant pages.
   - `all_visible` MVCC flattening eliminates per-row Undo traversal on immutable Cold-PAX pages (with active-snapshot guard preventing unsafe compaction/repacking while older snapshots are live).
   - Incremental Materialized Rollups consume WAL deltas on shadow lanes for O(1) hot views.
3. **Resource Runway (Zero Runtime Stall):**
   - 80% WAL pre-allocation (`FALLOC_FL_KEEP_SIZE`, `< 10 ns` rollover) executed asynchronously on `LogisticsLane`.
   - 5–10% clean Buffer Pool runway maintained by background flushing.
   - 85% tablet pre-split and preemptive admission control (`AuthRateLimiter`, `TlsHandshakeLimiter`, `NamespaceQuota`).

---

## 4. Crate Ownership Map (20 Engine Crates + Standalone `/sdk`)

| Layer | Crate | Core Ownership |
| :--- | :--- | :--- |
| **Foundation** | `zenon-core` | Pure zero-IO foundation (`libc` + `serde` only): `types/` (`ids`, `schema`, `vocab`, `auto_id`, `task`/`CronSpec`, `error`), `sys/` (`probe/` with `CpuArch`/`CpuIsaLevel`, `clock`, `lanes`, `storage_env`), `mem/` (`arena`, `hugepage`, `spsc`), `algo/` (`crc32c`, `stats`, `partition`). |
| **Config & Ops** | [`zenon-config`](../crates/zenon-config/README.md) | Strict line-numbered `zenon.toml` parser (`toml_parser`, `bind`), SOT fail-fast `validate`, atomic `0600` `ZCF1` LKG (`fsync_dir`), and Linux MMU-isolated `PROT_NONE` `ConfigVault` + 112B `Copy` `RuntimeKnobs`. |
| | `zenon-observability` | Native zero-hot-path observability: per-core SPSC log ring (`stdout`/`stderr`), 64B-aligned `CoreMetricsShard` (`lzcnt` log2 histogram) + optional HTTP `/metrics` exporter, `SlowQueryRing`, and zero-cost `NoopProbe` ZST + 2-tier `EXPLAIN ANALYZE` / `EXPLAIN (ANALYZE, PERF)` (`perf_event_open` PMU + `RUSAGE_THREAD` downgrade). |
| | `zenon-ctl` | Standalone `zenonctl` CLI over `0600` UDS (`ZCTL` + `SO_PEERCRED`): inspection (`metrics`, `slowlog`), namespaces, local snapshots, `backup`/`restore` bare-metal DR, `attach` REPL, `config validate`. |
| **Security** | [`zenon-identity`](../crates/zenon-identity/README.md) | Zero-fallback multi-namespace RBAC (`perm.rs`, `context.rs`, unified `NamespaceIdentity`, 0-alloc `NsNameRef`), 7-insn branchless `check_base_perm_asm`, single-source SCRAM-SHA-256 (`auth/`), 4-way $O(1)$ `AuthRateLimiter`, OOM-proof `ZID1` v4 (`codec/`), `ArcSwap` + `identity_epoch`. |
| | [`zenon-tls`](../crates/zenon-tls/README.md) | Pure Zenon TLS 1.2 + 1.3 (TLS & mTLS), 1-byte `AlpnProtocol` (`Native`/`Peer`), zero-alloc `Copy` `ParsedPeerCert` (`[u8; 64]`), `SOL_TLS` `kTLS` offload, `ArcSwap` CRL + `SIGHUP` rotation, 64B `IpSlot` `TlsHandshakeLimiter`. |
| **Locking** | [`zenon-lock`](../crates/zenon-lock/README.md) | Contiguous slab + dense open-addressed LUT lock manager (zero `HashMap`): 64B `RowSlot` (`pk_inline: u128`), 64B `AdvisorySlot` (`u64`), active-NS RAM lifecycle, `RowMetaFlags` fast-path gate, iterative deadlock detector. |
| **Transport & Pool** | `zenon-transport` | `native/` (`ZNW1` 32B wire, `FLAG_COLUMNAR`), `sock/` (`SO_REUSEPORT` + `SockZcEngine` `SEND_ZC`), `rdma/`, `xdp/`, `uds/` (`0600` + `SO_PEERCRED` + `ZCTL`). |
| | [`zenon-pool`](../crates/zenon-pool/README.md) | 2-tier connection pool (`cluster/` & `ingress/`, zero `PoolMode`/`SessionLease`): 24B `ZenonPoolKey`, L1d `ConnBitmask` (bit 0 reserved for cluster), `CoreLoadBalancer`, `PageAlignedSlab`, `MuxBitmap`, 15s zombie idle timeout. |
| **Storage & WAL** | [`zenon-wal`](../crates/zenon-wal/README.md) | `io/` (`LinuxIoUringEnv`, `LinuxPosixEnv`), `core_wal/` (zero-unlink `CoreWal`, 32B flat `TabletIndex`), `cluster/` (`PartitionedWalCluster`, 2-pass counting sort, 2PC HLC recovery), `broker/` (`WalRingBroker`, 64B slots, durable `WRC1`), `format.rs`. |
| | [`zenon-storage`](../crates/zenon-storage/README.md) | Buffer Pool, `HugeSlab`, Hot-Row B-Tree, 64-bit Undo MVCC, Tablet split/coalesce/repack, Cold-PAX (`Fixed16`, `ZoneMap`, `PreAggregates`, `BloomFilter64`), `PaxDiskStore` (`ZPX1`/`ZMN1`), `NamespaceRegistry` (`ZNS1`), local CoW snapshots. |
| | [`zenon-backup`](../crates/zenon-backup/README.md) | Streaming Folder-of-Chunks (`chunk_XXXXXX.zbc` + atomic `manifest.zbm`, O(workers × chunk) RAM) driven by `BackupPlanner` + `FuelScheduler`, independent `OnceLock` S3 TLS + SigV4, `ZBP1` v2 `cron_schedule` + Shadow Cron, in-RAM PITR. |
| | [`zenon-box`](../crates/zenon-box/README.md) | Zero-`HashMap` WAL-first Transactional Outbox/Inbox engine: mandatory `RETENTION` with balanced 2–32 time-window SSD segments, bounded per-NS/box RAM with zero-loss flush-and-evict, 64 KiB dual-bitmap `tzcnt` slabs, 16B flat dedup + resident 64-bit Bloom, SoA `ClaimTable`, 2-level hex fanout batch `unlink` + `fsync_dir`. |
| **Streaming / CDC** | `zenon-stream` | Native WAL-tapped CDC (`CommitTap`), `WATCH` & `LISTEN/NOTIFY` push engines, and one-way outbound sinks (Kafka Produce v3 / RecordBatch v2, NATS PUB, HTTP Webhook). |
| **Replication** | `zenon-topology` | `Standalone`/`Quorum`/`LocalAsync`, pure `MultiRaftCore`, Pre-Vote, Hot-Standby, Quiescent Raft, Coalesced Heartbeats, Leader Lease Reads, Meta-Raft Tablet `0`, `PlacementDriver`, `PeerIoRing` mTLS mesh. |
| **Execution** | [`zenon-planner`](../crates/zenon-planner/README.md) | 3-stage compiler (`sql/` → `plan/` → `jit/`): 119-keyword LUT lexer/parser, unified `CompiledPlan` + `BackupPlan` (zero `scatter`/`program`/`zenon-topology`), `BatchPipelinePlan`, `PlanCache`, `WriteCtePipeline`, ISA-gated W^X native Micro-JIT (`x86_64` + `aarch64`). |
| | [`zenon-worker`](../crates/zenon-worker/README.md) | Per-core cooperative `FuelScheduler` (64B struct + 64B `FuelTaskSlot`, 1-bit priority + anti-starve, local `prefetcht0` L1d / `prefetcht2` L3), JIT-accelerated vectorized scan & partitioned fuel execution, `WorkerPool` (`WorkerTask`), `IsolatedWorkerArena`, 64-bit HLC/MVCC/2PC, AVX2 SIMD. |
| | `zenon-engine` | Unified transactional engine core wiring `TableStore`/`PaxDiskStore`, CoW B+Tree ordered & partial indexes, `BoxStore`, `LockManager`, `TxManager`, `IdempotencyCache`, `ReadSnapshot`, and Raft replication state machine. |
| **Server & Sim** | `zenon-server` | `zenond` composition root (`runtime/`, `ingress/native.rs`, `cluster/`, `control/`, `logistics.rs`). |
| | `zenon-sim` | Test-only `SimulatedEnv`, `SimulatedCluster`, 14 domain DST & fuzz suites, differential oracle, `zenon_bench`, `wal_poc_bench`. |
| **Client SDK** | `sdk/` (`v0.3.0`) | Independent workspace (zero `velda` deps): `sdk/rust` (`zenon-client`), `sdk/ffi` (`libzenon.so`, 29 C-ABI symbols + `zenon.h`), and bindings for C11, C++20, Go 1.27, Python 3.14, Node.js 24/TS, Java 21 LTS, Zig 0.17.1. |

---

## 5. Verification Strategy

All invariants are verified through the unified 4-tier harness ([`scripts/test_harness.sh`](../scripts/test_harness.sh)):
- **Tier 1 (Unit):** In-crate unit tests across the 14 engine library crates (excl. `zenon-sim`).
- **Tier 2 (DST & Fuzz):** 14 canonical domain simulation/fuzz suites in `crates/zenon-sim/tests/` covering durability, consensus, isolation, security, wire, Auto-IDs, `wCTE`, and N-core batch partitioning.
- **Tier 3 (Live E2E):** 11 live `zenond` suites in `crates/zenon-server/tests/` plus `crates/zenon-ctl/tests/cli_e2e.rs`.
- **Tier 4 (Polyglot SDK):** 8-language live conformance runner (`sdk/run_polyglot_e2e.sh`) asserting 9/9 checks per language including strict SQLi and stacked-query rejection.

See [`FORMAL_PROOFS.md`](FORMAL_PROOFS.md), [`ASM_AUDIT.md`](ASM_AUDIT.md), [`TEST_PARITY.md`](TEST_PARITY.md), and [`BENCHMARK.md`](BENCHMARK.md) for detailed evidence.
