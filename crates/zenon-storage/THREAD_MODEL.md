# zenon-storage — Threading & Concurrency Model

## 1. Single-Writer Ownership & Lock-Free Reads

`zenon-storage` contains **zero `Mutex` and zero `RwLock` primitives**:

- **Exclusive Writer Mutation:** All mutations to `HotBTree`, `UndoLog`, `TableStore`, `BufferPool`, `PaxDiskStore`, and `NamespaceLifecycleManager` run under exclusive `&mut` ownership on the pinned writer thread.
- **Lock-Free Routing & Cold-PAX Sharing:**
  - `TableStore` publishes updated `Vec<BucketRangeTable>` snapshots via `ArcSwap` after split/coalesce/install (`routing_snapshot()`), allowing concurrent reader cores to route keys with zero locking.
  - Sealed `ColdPaxTablet` instances are immutable and shared via `Arc<ColdPaxTablet>` across `ReadSnapshot`s, parallel scan workers, and CoW snapshot manifests.

---

## 2. Crash-Durability & Recovery Ordering

1. **Dual-Buffer Manifest Protocol (`PaxDiskStore`):**
   - New immutable `*.pax` segment files are written with `O_DIRECT` + `fdatasync_fd` + `fsync_dir` **before** publishing the next manifest generation.
   - Manifests alternate between `manifest_a.bin` and `manifest_b.bin` with monotonic generation numbers and trailing CRC32C checksums (`tmp -> sync_all -> rename -> fsync_dir`).
   - On startup, `PaxDiskStore::open` validates both slots and selects the highest valid CRC32C generation, surviving torn writes or power loss cleanly.
2. **Namespace Registry & CoW Snapshots:**
   - `NamespaceRegistry` writes `registry.bin` atomically (`tmp -> sync_all -> rename -> fsync_dir`).
   - Local hardlink CoW snapshots link immutable `*.pax` files and call `fsync_dir` on both the snapshot directory and snapshots root; `rollback` swaps the active manifest atomically while keeping unreferenced old generations clean via GC.
3. **Active-Snapshot Safety Guard:**
   - `UndoLog::gc_before(min_active_tx)` and Cold-PAX repack/coalesce strictly respect `min_active_tx` so concurrent MVCC snapshots never observe reclaimed versions.
