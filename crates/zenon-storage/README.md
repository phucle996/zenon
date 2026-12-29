# zenon-storage

Hybrid **Hot-Row B-Tree + Cold-Sealed-PAX** storage engine, HugePage Buffer Pool, 100k-namespace isolation registry, and CoW hardlink snapshot subsystem for **Zenon**.

## Key Capabilities

- **Hot-Row B-Tree (`src/btree/`):** Arena-backed, cache-line-friendly B-Tree with SIMD head-prefix routing, local L1d node prefetching, and zero-`HashMap` flat node arrays.
- **64-Bit Undo MVCC (`src/undo.rs`):** In-place OLTP updates with packed 32-byte `UndoRecord` headers and contiguous undo byte arena — zero PostgreSQL-style `VACUUM` or 32-bit XID wraparound.
- **Immutable Cold-Sealed-PAX (`src/pax/`, `src/stats.rs`, `src/pax_store.rs`):** Columnar SoA pages (`PAX_PAGE_ROWS = 1024`, native `Fixed16` for 16B Auto-IDs) sealed with O(1) `PreAggregates`, `ZoneMap` bounds, 64-byte `BloomFilter64`, delete overlays, `O_DIRECT` `*.pax` (`ZPX1`) files, and dual-slot atomic `manifest_a/b.bin` (`ZMN1`) CRC32C instant recovery.
- **Hash-Prefix + Disjoint Range Tablets (`src/tablet/`):** Auto-split (85%) and adjacent coalesce (< 15%) with lock-free `ArcSwap` routing snapshots.
- **HugePage Buffer Pool (`src/buffer_pool.rs`, `src/hugepage.rs`):** 2 MiB `MAP_HUGETLB` (with THP `MADV_HUGEPAGE` fallback), CLOCK eviction, 10% clean runway tracking, and SwissTable SIMD page table (`hashbrown`, empirically verified at 2.0–3.1 ns across 8..100k frames).
- **100k-Namespace Registry & Local CoW Snapshots (`src/namespace/`):** `ZNS1` binary registry (`~14 ms` boot for 100k namespaces with `0` per-NS open FDs), shared 2-level hex fanout (`zenon_core::namespace_dir`), lazy `Dormant ↔ Active` hibernation, per-NS quotas, and sub-millisecond hardlink CoW snapshots (`create`, `rollback`, `clone`, `drop`).

## Module Layout

| Folder | Contents |
| :--- | :--- |
| `src/btree/` | Arena-backed Hot-Row B-Tree (`mod.rs`, `node.rs`, `arena.rs`, `simd.rs`) and 64-bit Undo MVCC (`undo.rs`: `RowVersionMeta`, 32B `UndoRecord`, `UndoLog`, `Snapshot`). |
| `src/buffer/` | HugePage Buffer Pool (`pool.rs`), 2 MiB `HugeSlab` mmap allocator (`hugepage.rs`), and 16 KiB `PageHeader` / CRC32C helpers (`page.rs`). |
| `src/pax/` | Columnar Cold-PAX (`mod.rs`, `codec.rs`, `seal.rs`), pruning metadata (`stats.rs`: `ZoneMap`, `PreAggregates`, `BloomFilter64`), and `PaxDiskStore` (`disk_store.rs`: `ZPX1` `*.pax` `O_DIRECT` + dual-slot `manifest_a/b.bin` `ZMN1`). |
| `src/tablet/` | `TableStore`, `Tablet`, `BucketRangeTable` (`mod.rs`), auto-split/coalesce (`split.rs`), WAL codecs (`wal_ops.rs`), and in-memory CoW `CowSnapshotManifest` (`snapshot.rs`). |
| `src/namespace/` | `NamespaceRegistry` (`ZNS1`), `NamespaceLifecycleManager` (lazy mount/hibernation/quotas), and on-disk hardlink CoW snapshots (`snapshot.rs`). |

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Hot-to-Cold storage lifecycle, memory/disk layouts, and empirical lookup benchmark notes.
- [THREAD_MODEL.md](THREAD_MODEL.md) — Single-writer ownership, lock-free `ArcSwap` routing & snapshot reads, and crash-durability ordering.
