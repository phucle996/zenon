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
- **`zenon-identity` Refactor & Hardening:** Eliminated `types.rs` in favor of domain modules (`perm.rs`, `context.rs`, `auth/`, `codec/`, `store/`), unified 4 per-namespace `HashMap`s into one `NamespaceIdentity` table, eliminated per-login `String` heap allocations via `hashbrown::Equivalent` (`NsNameRef`), consolidated SCRAM PBKDF2 key derivation into a single zeroizing primitive (+ `ScramClient` `Drop` zeroization), and replaced `HashMap`-backed `AuthRateLimiter` with a flat 4-way set-associative $O(1)$ DoS-proof table.
- **MMU-Isolated `PROT_NONE` `ConfigVault` (`zenon-config` & `zenon-server`):** Split `zenon-config` into `schema`, `toml_parser` (zero-alloc ints, control-char guard), `bind`, `validate` (checked WAL byte overflow + cross-field bounds + duplicate sink rejection), `lkg` (`fsync_dir`), and `vault`; sealed declarative config + secrets into a dedicated `mmap` page sandwiched between `PROT_NONE` guard pages (`MADV_DONTDUMP`, `MADV_WIPEONFORK`, best-effort `mlock`, `PROT_NONE` at rest with panic-safe RAII `ResealGuard`, volatile zeroize on `Drop`) paired with lock-free 112B `Copy` `RuntimeKnobs`, wired into `zenond` startup.
- **`zenon-planner` Consolidation:** Reorganized into 3 stages (`sql/` → `plan/` → `jit/`), removing legacy `scatter.rs`, `program.rs`, and the `zenon-topology` dependency.
- **Breaking DDL Change:** `CREATE BOX` now requires mandatory `RETENTION '<duration>'` (and optional `MAX_RAM_BYTES` / `DEDUP`); legacy `MODE QUEUE|RING|TTL` and `TTL` keywords were removed.

### Fixed
- **Box, WAL & Identity Crash Durability / OOM Hardening (`zenon-box`, `zenon-wal`, `zenon-identity`):** Added missing parent-directory `fsync_dir` across `zenon-box` (`atomic_write`), `zenon-wal` (`WRC1` checkpoints), and `zenon-identity` (`save_identity_file`), plus added header-count and sparse-slot OOM-bomb rejection in `zenon-identity::decode_snapshot_bin`.
- **Multi-Raft & E2E Hardening:** Added CVE/RFC adversarial E2E harness covering auth DoS, RBAC plan-cache isolation, Box savepoint fencing, and 3-node Raft failover sync.
