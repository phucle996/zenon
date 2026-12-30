# Changelog

All notable changes to **Zenon** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- **Transactional Outbox / Inbox (`zenon-box`):** Rebuilt as a zero-`HashMap` WAL-first engine depending solely on `zenon-core`, enforcing mandatory `CREATE BOX ... RETENTION '<duration>'`, adaptive balanced 2–32 time-window SSD segments, bounded per-namespace / per-box RAM with zero-loss flush-and-evict to SSD, dual-bitmap `tzcnt` claiming, 16B flat dedup + resident 64-bit Bloom prefilter, and batch segment `unlink` + `fsync_dir`.
- **Single-Source Namespace Fanout (`zenon-core`):** Centralized `namespace_dir` / `namespace_fanout_bucket_asm` (2-level hex fanout `namespaces/{hi}/{lo}/ns_{id:08x}/`) shared across `zenon-storage`, `zenon-box`, and `zenon-backup`.
- **Zero-`HashMap` Lock Manager (`zenon-lock`):** Replaced hash-based lock tables with contiguous slabs and dense open-addressed LUTs (64B `RowSlot` with inline `u128` PK, 64B `AdvisorySlot` with `u64` key), active-namespace RAM lifecycle, `RowMetaFlags` fast-path gate, and iterative deadlock detection.
- **ISA-Gated Native Micro-JIT (`zenon-planner`):** Added runtime-probed `CpuArch`/`CpuIsaLevel` W^X native machine-code JIT (`x86_64` and `aarch64`, including macOS `MAP_JIT`) cached on unified `CompiledPlan`, plus `BackupPlan` for scheduled backups.
- **Cooperative Per-Core `FuelScheduler` (`zenon-worker`):** Unified query and maintenance execution on a 64B `FuelScheduler` + 64B `FuelTaskSlot` with 1-bit priority, anti-starvation, and thread-local `prefetcht0` (L1d) / `prefetcht2` (L3).
- **Streaming Folder-of-Chunks Backup (`zenon-backup`):** Replaced single-file archive buffering with streaming `chunk_XXXXXX.zbc` + atomic `manifest.zbm` ($O(\text{workers} \times \text{chunk})$ RAM), decoupled `OnceLock` S3 TLS, and `ZBP1` v2 `cron_schedule` + Shadow Cron.
- **2-Tier Connection Pool & 15s Zombie Reaper (`zenon-pool` & `zenon-server`):** Split pool into `cluster/` and `ingress/`, added L1d `ConnBitmask` (bit 0 reserved for cluster), `CoreLoadBalancer`, 4B `ConnHandle`, and strict 15-second idle timeout.
- **Open-Source Documentation Suite:** Added crate-local `README.md`, `ARCHITECTURE.md` (Mermaid + ASCII layouts), and `THREAD_MODEL.md` across 7 core crates, plus root `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, and `docs/{README,GETTING_STARTED,CRATES}.md`.

### Changed
- **Pure Zenon TLS (`zenon-tls`):** Flattened structs, restricted ALPNs strictly to `Native` and `Peer`, supported TLS 1.2 + 1.3 (TLS & mTLS), and replaced heap-allocated peer cert metadata with `Copy` `ParsedPeerCert`.
- **`zenon-wal` Refactor & Cleanup:** Reorganized into 5 production modules (`format.rs`, `io/`, `core_wal/`, `cluster/`, `broker/`), removed unused `PerCoreRingWal` PoC (~1,720 lines) and migrated `zenon-sim` DST suites onto production `CoreWal`/`PartitionedWalCluster`/`WalRingBroker`, replaced nested `BTreeMap` tablet index with flat 32B `VecDeque<WalIndexEntry>`, flattened `PartitionedWalCluster` scatter via 2-pass counting sort, collapsed 64 `RwLock`s in `WalRingBroker` into 1 cold `Mutex`, cached `capacity`, and eliminated hot-path bounds panics (`poll_batch`, `format.rs`).
- **`zenon-planner` Consolidation:** Reorganized into 3 stages (`sql/` → `plan/` → `jit/`), removing legacy `scatter.rs`, `program.rs`, and the `zenon-topology` dependency.
- **Breaking DDL Change:** `CREATE BOX` now requires mandatory `RETENTION '<duration>'` (and optional `MAX_RAM_BYTES` / `DEDUP`); legacy `MODE QUEUE|RING|TTL` and `TTL` keywords were removed.

### Fixed
- **Box & WAL Crash Durability (`zenon-box`, `zenon-wal`):** Added missing parent-directory `fsync_dir` in `zenon-box`'s `atomic_write` (plus eliminated `namespaces/{ns_id}` hex-bucket directory collisions) and fixed `WalRingBroker::save_checkpoints` (`WRC1`) to `File::sync_all()` + atomic `rename` + `fsync_dir(parent)`.
- **Multi-Raft & E2E Hardening:** Added CVE/RFC adversarial E2E harness covering auth DoS, RBAC plan-cache isolation, Box savepoint fencing, and 3-node Raft failover sync.
