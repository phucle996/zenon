# zenon-wal

Localized Linux direct-I/O **Write-Ahead Log (WAL)**, N-core parallel WAL cluster, and lock-free change-stream ring broker for **Zenon**.

## Key Capabilities

- **Record & Sector-Aligned Batch Codec (`src/format.rs`):** 48-byte `ZWAL` record headers (8-byte aligned stride) packed into 40-byte `ZBAT` sector-aligned (`4 KiB`) batches with hardware-accelerated CRC32C checksums, zero `unwrap_failed` / `panic_bounds_check` traps, and 1-byte `TxDurabilityBits` (`TX_FLAG_DURABLE`, `TX_FLAG_ABORTED`).
- **Hardware-Probed Direct Block I/O (`src/io/`):** One-shot boot-selected `LinuxKernelEnv` dispatching to `LinuxIoUringEnv` (`io_uring` `O_DIRECT`, sparse fixed files, registered buffers, `RWF_DSYNC` with automatic `IO_LINK` `Write`+`Fsync` fallback, `RLIMIT_MEMLOCK`-aware scratch sizing, `EINTR`-safe completion reaping) or `LinuxPosixEnv` (`pread`/`pwrite`/`fdatasync`) downgrade.
- **Zero-Unlink Recycling `CoreWal` (`src/core_wal/`):** Single-writer sequential segment WAL (`wal-{id:016x}.seg`) with group commit, 80% preemptive segment preallocation (`FALLOC_FL_KEEP_SIZE`), flat contiguous `VecDeque<WalIndexEntry>` (32B entries, 2 per cache line) per-tablet indexing, survivor-rewriting GC, and zero-unlink segment recycling (up to 64 recycled FDs zeroed at sector 0).
- **N-Core `PartitionedWalCluster` (`src/cluster/`):** Per-core independent `CoreWal` shards (`wal_core_XX/`) with deterministic `route_core_by_bytes` sharding, zero-nested-`Vec` 2-pass counting-sort batch scattering, persistent `ShardWorkerPool` parallel flushes, 2PC atomic multi-shard commits (`PART_WAL_TAG_PREPARE` + shard-0 `PART_WAL_TAG_COMMIT`), and deterministic `(hlc_ts, core_idx, lsn)` HLC-ordered recovery.
- **Pin-Safe `WalRingBroker` (`src/broker/`):** Power-of-two change-record ring fanout for up to 64 concurrent readers (`Checkpointer`, `Watch`, `CdcSink`, `Replication`, `Pitr`) with 64B cache-line-isolated `WalReaderSlot`s, `Critical` vs. `Evictable` lag policies (`GapDetected`), `tzcnt`-driven `pin_mask_for_lsn` / `reclaimable_lsn` GC gating, and crash-durable `WRC1` reader checkpoints (`sync_all` + atomic `rename` + `fsync_dir`).

## Module Layout

| Path | Contents |
| :--- | :--- |
| `src/format.rs` | `WalRecord`, `WalRecordKind`, `WalRecordMeta`, `BatchHeader`, `TxDurabilityBits` (`TX_FLAG_DURABLE`, `TX_FLAG_ABORTED`), `encode_record_parts_into`, `decode_record`, `finalize_batch`, `check_batch`. |
| `src/io/` | `LinuxKernelEnv` (`mod.rs`), `LinuxIoUringEnv` (`uring.rs`), `LinuxPosixEnv` (`posix.rs`), and backend parity tests (`tests.rs`). |
| `src/core_wal/` | `CoreWal<E>`, `WalConfig`, `WalLocation`, 32B `WalIndexEntry` / `TabletIndex` (`mod.rs`), group commit / rollover / zero-unlink GC (`append.rs`), and torn-tail prefix recovery (`recover.rs`). |
| `src/cluster/` | `PartitionedWalCluster<E>`, `ShardWriteItem`, flat 2-pass counting-sort scatter & 2PC coordinator (`mod.rs`), persistent `ShardWorkerPool` (`worker_pool.rs`), HLC-ordered recovery (`recover.rs`), and cluster tests (`tests.rs`). |
| `src/broker/` | `WalRingBroker`, `WalChangeRecord`, `WalChangeOp`, `WalReaderSpec`, `WalReaderPolicy`, `WalPollOutcome`, 64B `WalReaderSlot`, and durable `WRC1` checkpoints (`mod.rs`). |

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — On-disk batch/record formats, segment recycling lifecycle, flat tablet index, N-core 2PC protocol, and `WalRingBroker` cache-line layout.
- [THREAD_MODEL.md](THREAD_MODEL.md) — Single-owner `CoreWal` discipline, `ShardWorkerPool` scoped dispatch safety, lock-free broker atomics, and crash-durability ordering.
