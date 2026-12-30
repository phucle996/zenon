# zenon-wal Threading & Durability Model

## 1. Ownership & Concurrency Boundaries

| Component | Threading Contract | Synchronization Mechanism |
| :--- | :--- | :--- |
| `CoreWal<E>` | **Single-owner mutable (`&mut self`)** per core or Raft group | Zero internal locks or atomics; pinned to the owning writer thread. |
| `LinuxIoUringEnv` / `LinuxPosixEnv` | **Single-owner mutable (`&mut self`)**, `Send` across shard workers | Omits `IORING_SETUP_SINGLE_ISSUER` / `DEFER_TASKRUN` so `PartitionedWalCluster` can safely hand shards to worker threads without `EEXIST`. |
| `PartitionedWalCluster<E>` | **Single coordinator (`&mut self`)** fanning out to `ShardWorkerPool` | `DispatchGuard` guarantees every worker finishes (`busy == false`) and panics are caught/propagated before stack-allocated `ShardTask<E>` contexts or disjoint shard borrows end. |
| `WalRingBroker` | **Multi-reader, multi-caller `Send + Sync`** | Lock-free 64B cache-line-isolated atomics for `ack`, `pin_mask_for_lsn`, `reclaimable_lsn`, `latest_lsn`, `capacity`; `RwLock<RingData>` for ring writes/polls; single cold `Mutex` for `reader_meta` registration/checkpointing. |

---

## 2. Memory Ordering Invariants (`WalRingBroker`)

1. **Publish Visibility:**
   - `publish_batch` updates `RingData::slots` under the exclusive `ring.write()` lock, drops the write lock, and performs `Release` stores to `publish.evicted_up_to_lsn` and `publish.latest_lsn`.
   - Readers perform `Acquire` loads on `latest_lsn` / `evicted_up_to_lsn` and acquire `ring.read()` before cloning `Arc<WalChangeRecord>` entries.
2. **Evictable Reader Lag & Gap Detection:**
   - `enforce_evictable_bounds` iterates `active_mask & !critical_mask` (`Acquire`).
   - When an evictable reader's `acked_lsn < max(evicted_up_to_lsn, latest_lsn - max_lag)`, it records the first missed LSN via `gap_from_lsn.compare_exchange(0, acked + 1, AcqRel, Acquire)` **before** advancing `acked_lsn` and `cursor_lsn` via `fetch_max(..., Release)`.
   - On the next `poll_batch`, the reader atomically consumes `gap_from_lsn.swap(0, AcqRel)` and receives `WalPollOutcome::GapDetected { missed_from_lsn, resume_lsn }`.
   - `Critical` readers (`Replication`, `Checkpointer`) are never evicted; they back-pressure WAL segment GC via `reclaimable_lsn` / `reclaimable_critical_lsn`.
3. **Reader Registration & Unregistration:**
   - Slot acquisition uses `active_mask.compare_exchange_weak(cur, cur | bit, AcqRel, Acquire)`, initializes all slot fields with `Release` stores, writes cold metadata under `reader_meta.lock()`, and updates `critical_mask` (`AcqRel`).
   - Unregistration clears `critical_mask` then `active_mask` (`AcqRel`) before clearing the cold metadata slot.
   - All internal `Mutex`/`RwLock` acquisitions use poison-resilient `.unwrap_or_else(|e| e.into_inner())` so no lock call panics on poison.

---

## 3. Crash-Durability Ordering Proofs

1. **Group Commit (`CoreWal::flush_group_commit(true)`):**
   - `finalize_batch` writes header + CRC32C and zero-pads to a `4096 B` sector boundary.
   - `write_batch_and_sync` issues a single `O_DIRECT` `RWF_DSYNC` write (falling back automatically to `IO_LINK` `Write` + `Fsync(DATASYNC)` on filesystems returning `EOPNOTSUPP`/`EINVAL`, or `pwrite` + `fdatasync` on `LinuxPosixEnv`).
   - `synced_lsn` and `tablet_index` are updated **only after** the sync syscall returns `Ok(())`.
2. **Torn-Tail & Stale-Recycled-Segment Recovery (`CoreWal::recover`):**
   - Every valid batch must match `WAL_BATCH_MAGIC`, `WAL_VERSION`, expected `segment_id`, strictly increasing `batch_seq`, batch CRC32C, and every contained record's `ZWAL` header + CRC32C.
   - Recovery halts at the first `EmptyTail`, `StaleTail`, or `TornTail`. Segments with torn tails are sealed (never appended to in place); a fresh active segment is opened for subsequent writes.
   - Recycled segments always overwrite and sync sector `0` with `ZERO_SECTOR` before entering `recycled_slots`, preventing stale batch replay across power loss.
3. **2PC Multi-Shard Atomic Commit (`PartitionedWalCluster`):**
   - Phase 1 persists `PART_WAL_TAG_PREPARE` records across all participant shards (`flush_group_commit(true)` on every shard).
   - Phase 2 persists a single `PART_WAL_TAG_COMMIT` record on shard `0` (`flush_group_commit(true)`).
   - Crash before Phase 2 sync leaves shard `0` without `PART_WAL_TAG_COMMIT`, causing `recover_open` to discard all prepared records for that `tx_id`.
4. **Reader Checkpoints (`WRC1`):**
   - `save_checkpoints` writes `*.ckpt.tmp` → `File::sync_all()` → `fs::rename` → `zenon_core::fsync_dir(parent)`.
   - `load_checkpoints` verifies magic `WRC1`, version `1`, bounds, and trailing CRC32C before accepting any entry.
