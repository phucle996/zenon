# zenon-core

Minimal shared foundation for **Zenon** depending strictly on `libc` and `serde`. `zenon-core` contains **only** truly cross-cutting primitives shared across 5+ workspace crates (plus OS/hardware probe and raw POSIX FD syscall helpers) — avoiding generic `types/` junk drawers so subsystem-specific data structures remain strictly in their owning crates (`zenon-storage`, `zenon-planner`, `zenon-box`, `zenon-server`).

## Module Layout

| Path | Responsibility |
| :--- | :--- |
| `src/ids.rs` | Compact newtype IDs (`NamespaceId`, `TableId`, `IndexId`, `BoxId`, `BoxRuleId`, `TabletId`, `PageId`, `TxId`, `Lsn`, `RaftTerm`, `BucketId`, `CoreId`), `SECTOR_SIZE` / `PAGE_SIZE`, `align_up`. |
| `src/error.rs` | Shared `ZenonError` enum and `Result<T>` alias. |
| `src/lock.rs` | Cross-crate lock & identity primitives (`ProducerId`, `LockOwner`, `FenceToken`, `RowMetaFlags`, `RowLockMode`, `RowLockPolicy`, `RowLockClause`). |
| `src/task.rs` | Unified scheduler contract (`SubTaskDesc` 64B, `SubTaskKind`, `CronSpec` 24B, `civil_from_days`). |
| `src/datum/` | Scalar values (`value.rs`), exact 64/128-bit decimals (`decimal.rs`), and lock-free Auto-IDs (`auto_id.rs`: `SnowflakeGen`, `Uuid7Gen`, `Uuid4Gen`, `UlidGen`). |
| `src/record/` | Relational table schema (`schema.rs`: `TableSchema`, `ColDef`, `ColType`, `IndexDef`, `CheckConstraintDef`, `TupleLayout`) and binary row/key codecs (`tuple_codec.rs`, `key_codec.rs`). |
| `src/algo/` | Single-source deterministic algorithms: SSE4.2/SW CRC32C (`crc32c.rs`), unified hashing & Lemire FastRange (`hash.rs`: `wyhash`, `fast_hash`, `fnv1a_64`, `fast_range`, `ShardLaneLut`), and deterministic batch partitioning (`partition.rs`). |
| `src/mem/` | Low-level memory primitives: `O_DIRECT` `AlignedBuf` (`aligned_buf.rs`) and cache-line-isolated cached-head/tail `SpscRing<T>` + `CachePadded<T>` (`spsc.rs`). Prefetch intrinsics are intentionally excluded and owned by each I/O / execution thread. |
| `src/sys/` | OS & hardware primitives: `CoreClock` (`clock.rs`), raw POSIX FD + `fsync_dir` + single-source 2-level hex `namespace_dir` (`fs.rs`), static-dispatch `BlockIo`/`Clock`/`Rng`/`StorageEnv` traits (`io_traits.rs`), CPU affinity / `SCHED_IDLE` thread config (`thread.rs`), and one-shot `bootstrap_probe()` SOT (`probe/`). |

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Dependency layering, cache-line layouts (`SpscRing`, `SubTaskDesc`, `ShardLaneLut`), and boot-probe SOT flow.
- [THREAD_MODEL.md](THREAD_MODEL.md) — Lock-free memory ordering proofs (`SpscRing`, `SnowflakeGen`, `OnceLock` ISA probe) and static-dispatch `StorageEnv` guarantees.
