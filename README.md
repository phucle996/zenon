# Zenon

**Zenon** (`zenond`) is a Linux-kernel-native **Transactional Data River** written from scratch in Rust (Edition 2024). It unifies **relational OLTP/analytical storage**, **transactional outbox/inbox & row/advisory locking**, and **native WAL-tapped CDC streaming** over a single Write-Ahead Log and binary wire protocol (`ZNW1`).

```mermaid
flowchart LR
    App["Apps & Services<br/>(Polyglot SDK v0.3.0 — 8 Languages)"] --> Wire["ZNW1 Binary Wire<br/>TLS 1.2/1.3 · mTLS · kTLS"]
    Wire --> WAL["Single Atomic WAL<br/>(io_uring O_DIRECT + RWF_DSYNC)"]

    WAL --> Rest["State at Rest<br/>Hot B-Tree · 64-bit MVCC<br/>CoW Indexes · Cold-PAX · Snapshots"]
    WAL --> Stage["Transactional Staging &amp; Locks<br/>zenon-box (Outbox/Inbox + RETENTION)<br/>zenon-lock (Zero-HashMap Slab/LUT)"]
    WAL --> Flow["Data in Motion<br/>zenon-stream (CommitTap CDC, WATCH,<br/>LISTEN/NOTIFY, Kafka/NATS/HTTP Sinks)"]
```

## Why Zenon?

- **One Atomic WAL Instead of Fragile Glue:** Replace PostgreSQL + Debezium + Redis + Kafka dual-writes with a single transactional engine where relational tables, `CREATE BOX ... RETENTION` outbox/inbox logs, and CDC streams commit together.
- **Kernel-Native & Hardware-Probed:** Auto-probes Linux `io_uring` (`O_DIRECT` + `RWF_DSYNC`), `kTLS`, `SEND_ZC`, and CPU ISA (`x86_64` / `aarch64`) once at boot, with clean runtime downgrade on older kernels.
- **Data-Oriented Performance:** Zero-`HashMap` hot paths (`zenon-lock`, `zenon-box`, `zenon-pool`), ISA-gated native Micro-JIT (`zenon-planner`), cooperative per-core `FuelScheduler` (`zenon-worker`), and immutable Cold-PAX storage with O(1) pre-aggregates.
- **Multi-Tenant & Durable by Design:** 100k-namespace isolation (2-level hex fanout, lazy mount/hibernation), zero-fallback RBAC, streaming Folder-of-Chunks encrypted backups, and `Standalone` / `Quorum` Multi-Raft / `LocalAsync` replication.
- **Polyglot Native SDK (`v0.3.0`):** Strict command/parameter separation over `ZNW1` across **Rust, C11, C++20, Go, Python, Node.js/TS, Java, and Zig**.

> **Explicit Non-Goal:** Zenon does not implement cross-node intra-table SQL sharding or cross-node 2PC. Multi-cluster scale is handled cleanly at the edge by routing on `ns_id` / shard key.

## Quickstart

```bash
# Build release binaries
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release --bin zenond --bin zenonctl

# Start a standalone node
./target/release/zenond --config ./docs/zenon.example.toml

# Inspect node status and namespaces over 0600 UDS
./target/release/zenonctl --socket ./zenon_data/zenond.sock status
./target/release/zenonctl --socket ./zenon_data/zenond.sock namespaces
```

See the full walkthrough (TLS/mTLS setup, SQL + Transactional Outbox/Inbox `CREATE BOX ... RETENTION`, and 4-tier test harness) in [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md).

## Performance Snapshot (Dual-VM KVM vs. PostgreSQL 17.12)

Measured under strict durability (`RWF_DSYNC` / `synchronous_commit = on`, 4 vCPUs, 20,000 rows, 0 errors):

| Workload | Zenon (`ZNW1`) | PostgreSQL 17.12 | Speedup |
| :--- | ---: | ---: | ---: |
| `point_select` (16c) | 100,749 QPS (P50 145 µs) | 26,908 QPS | **3.74×** |
| `oltp_update` (16c, durable) | 14,964 TPS (P50 1.04 ms) | 8,000 TPS | **1.87×** |
| `agg_full` (O(1) Cold-PAX) | 111,014 QPS (P50 120 µs) | 1,893 QPS | **58.6×** |
| `mixed` (75% pt / 15% upd / 10% agg) | 29,527 QPS (OLTP P99 3.38 ms) | 8,417 QPS (P99 25.41 ms) | **3.51×** |
| 3-Node Raft `kill -9` Failover | **140.77 ms** (Round-1 Hot-Standby) | — | — |

Full methodology, PMU counters, and mTLS + `kTLS` benchmarks are in [docs/BENCHMARK.md](docs/BENCHMARK.md).

## Documentation

- **[Documentation Index](docs/README.md)** — Complete guide map for users, operators, and contributors.
- **[Getting Started](docs/GETTING_STARTED.md)** — Building, configuring, SQL + Outbox/Inbox examples, and running tests.
- **[Architecture Blueprint](docs/ARCHITECTURE.md)** — System topology, storage/WAL lifecycle, and locked design decisions.
- **[Workspace & Crate Map](docs/CRATES.md)** — Ownership map for all 20 engine crates and direct links to in-crate docs.
- **[Polyglot SDK Guide](sdk/README.md)** — Standalone `v0.3.0` SDK across 8 languages.
- **[Operations Runbook](docs/RUNBOOK.md)** — Deployment, backups, failover, and `zenonctl` administration.

## Community & Governance

- [Contributing Guide](CONTRIBUTING.md) · [Engineering Contract](AGENTS.md)
- [Security Policy](SECURITY.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Changelog](CHANGELOG.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
