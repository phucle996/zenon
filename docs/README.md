# Zenon Documentation

Welcome to the Zenon documentation hub. Documents are split by audience so the repository root stays concise while deep engineering details remain close to the code.

## User & Operator Guides

| Document | Audience | Contents |
| :--- | :--- | :--- |
| [Getting Started](GETTING_STARTED.md) | Developers | Prerequisites, building from source, launching `zenond`, SQL + `CREATE BOX` walkthrough, `zenonctl`, and running tests. |
| [Operations Runbook](RUNBOOK.md) | Operators / SRE | Production deployment, `zenon.toml`, TLS/mTLS rotation, snapshots, off-node backups, and bare-metal DR restore. |
| [Example Configuration](zenon.example.toml) | Operators | Annotated reference `zenon.toml` covering storage, WAL, cluster, TLS, and observability. |
| [Polyglot SDK Guide](../sdk/README.md) | Application Devs | Installing and using the standalone `v0.3.0` SDK across Rust, C11, C++20, Go, Python, Node.js/TS, Java, and Zig. |

## Architecture & Engineering Reports

| Document | Contents |
| :--- | :--- |
| [Architecture Blueprint](ARCHITECTURE.md) | High-level system architecture, boot-probed hardware SOT, WAL/Cold-PAX/Multi-Raft design, and ahead-of-time pre-computation. |
| [Workspace & Crate Map](CRATES.md) | Complete index of all 20 engine crates + `/sdk` with direct links to each crate's internal `README.md`, `ARCHITECTURE.md`, and `THREAD_MODEL.md`. |
| [Formal Mathematical Proofs](FORMAL_PROOFS.md) | Invariant and safety proofs covering WAL durability, MVCC, Multi-Raft failover, RBAC, locking, and bounded execution. |
| [x86-64 Assembly Audit](ASM_AUDIT.md) | Release-build instruction audits verifying zero hot-path `div`/bounds traps, L1d/L1i separation, and SIMD codegen. |
| [Test Parity & Verification](TEST_PARITY.md) | 4-tier verification matrix (Unit, 15 DST/Fuzz suites, Live E2E, and 8-language Polyglot SDK conformance). |
| [Dual-VM KVM Benchmarks](BENCHMARK.md) | Reproducible KVM throughput, tail-latency, PMU counter, and `kTLS` benchmarks vs. PostgreSQL 17.12. |

## In-Crate Documentation

Core refactored subsystems maintain dedicated `README.md`, `ARCHITECTURE.md` (with Mermaid + ASCII memory layouts), and `THREAD_MODEL.md` directly inside their crate directory:

- [`crates/zenon-core`](../crates/zenon-core/README.md) — Minimal shared foundation (`datum/`, `record/`, `algo/`, `mem/`, `sys/`)
- [`crates/zenon-config`](../crates/zenon-config/README.md) — Strict `zenon.toml` parser, `0600` `ZCF1` LKG, and MMU-isolated `PROT_NONE` `ConfigVault`
- [`crates/zenon-observability`](../crates/zenon-observability/README.md) — SPSC per-core logging, 64B-isolated Po2 metrics & HTTP exporter, slow-query ring, and Linux PMU profiler
- [`crates/zenon-wal`](../crates/zenon-wal/README.md) — Localized direct I/O WAL (`CoreWal`, `PartitionedWalCluster`, `WalRingBroker`)
- [`crates/zenon-storage`](../crates/zenon-storage/README.md) — Hybrid Hot-Row B-Tree, Cold-Sealed-PAX, Buffer Pool, and 100k-NS isolation
- [`crates/zenon-lock`](../crates/zenon-lock/README.md) — Zero-`HashMap` row & advisory lock manager
- [`crates/zenon-box`](../crates/zenon-box/README.md) — Transactional Outbox / Inbox engine (`RETENTION`, bounded RAM eviction)
- [`crates/zenon-identity`](../crates/zenon-identity/README.md) — Zero-fallback multi-namespace RBAC, SCRAM-SHA-256, and $O(1)$ auth rate limiter
- [`crates/zenon-tls`](../crates/zenon-tls/README.md) — Pure Zenon TLS 1.2/1.3, mTLS, and Linux `kTLS` offload
- [`crates/zenon-transport`](../crates/zenon-transport/README.md) — Two-plane wire & I/O: Client/Admin (`ZNW1`, `SO_REUSEPORT` TCP, `ZCTL` UDS) and per-core multi-lane Cluster Peering (`ZCLU`, `CorePeerMesh` mTLS/`kTLS`, `RdmaEngine`)
- [`crates/zenon-raft`](../crates/zenon-raft/README.md) — Pure sans-I/O Multi-Raft consensus, Meta-Raft placement, `TopologyWatch`, and pipelined live sync
- [`crates/zenon-stream`](../crates/zenon-stream/README.md) — Wait-free `CommitTap`, resumable `WATCH`, transactional `LISTEN/NOTIFY`, and CDC sinks
- [`crates/zenon-pool`](../crates/zenon-pool/README.md) — 2-tier (`cluster/` & `ingress/`) L1d bitmask connection pool
- [`crates/zenon-planner`](../crates/zenon-planner/README.md) — 3-stage compiler (`sql/` → `plan/` → `jit/`) with W^X native Micro-JIT
- [`crates/zenon-worker`](../crates/zenon-worker/README.md) — Per-core cooperative `FuelScheduler` and vectorized execution
- [`crates/zenon-engine`](../crates/zenon-engine/README.md) — Unified transactional engine core, `ReadSnapshot`, Cold-PAX agg, boxes, locks, and Raft state machine
- [`crates/zenon-server`](../crates/zenon-server/README.md) — `zenond` multi-core runtime (`ingress/`, `cluster/`, `runtime/`, `control/`) with L4 binary Raft peering, `io_uring`/`kTLS`, and RAII rollback
- [`crates/zenon-ctl`](../crates/zenon-ctl/README.md) — Standalone `zenonctl` ZNW1 SQL/stream shell, UDS control CLI/REPL, config validator, and offline DR restore
- [`crates/zenon-backup`](../crates/zenon-backup/README.md) — Streaming Folder-of-Chunks backup, S3 SigV4, Shadow Cron, and PITR

## Project Standards

- [Contributing Guide](../CONTRIBUTING.md)
- [Engineering & Coding Style Contract](../AGENTS.md)
- [Security Policy](../SECURITY.md)
- [Changelog](../CHANGELOG.md)
