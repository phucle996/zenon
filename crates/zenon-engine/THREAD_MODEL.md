# `zenon-engine` Threading & Concurrency Model

`zenon-engine` follows a **single-writer / many-lock-free-readers** architecture designed for pinned-core servers (`zenon-server`). No internal `Mutex` or `RwLock` sits on any OLTP or OLAP hot path inside `zenon-engine`.

---

## 1. Ownership & Thread Affinity Matrix

| Component | Thread Ownership | Synchronization Mechanism | Notes |
| :--- | :--- | :--- | :--- |
| `ZenonEngine<E>` | **Single Writer Thread** (`&mut self`) | Exclusive mutable ownership (no internal locks) | Owns `TxManager`, `Catalog`, `BoxStore`, `LockManager`, `tx_state`, `ns_meta`, `session`, `idempotency`. |
| `ReadSnapshot` | **Immutable Shared** (`Arc<ReadSnapshot>`) | Published by writer via `ArcSwap` in `zenon-server`; readers load atomically | Zero locks on read path; CoW sharing via `Arc` on `TableSnapshot`, `TabletSnapshot`, `OverlayShard`, `OrderedIndexMap`. |
| `LocalReadCtx` / `try_execute_local` | **Per-Worker Thread** | Thread-local `PlanCache` + `session_vars`; reads immutable `&ReadSnapshot` | Escalates to writer via `LocalTryResult::NeedsWriter` on writes, dormant namespaces, lock builtins, or stale leader lease. |
| `WorkerReadMetrics` | **Per-Worker Cache Line** (`#[repr(align(64))]`) | `Ordering::Relaxed` atomic counters | Written by one worker core, sampled periodically by observability/metrics scraping; zero false sharing. |
| `pax::agg::try_exec_pax_hash_aggregate` | **Scoped Worker Pool** (`parallel_map_pages`) | Embarrassingly parallel immutable `&[ColdPageRef]` slices; deterministic post-merge | Each worker owns a private stack `[u16; PAX_PAGE_ROWS]` and private `PartialAggState`; zero shared mutation during scan. |
| `sql::batch_insert::exec_parallel_batch_insert` | **Scoped Worker Pool** (`parallel_encode_write_shards`) | Disjoint key-partitioned index slices; writer applies pre-encoded batch & partitioned WAL | Workers perform pure key/tuple encoding and per-shard duplicate detection; writer retains exclusive mutation of `TxManager`. |
| `WalRingBroker` (handle) | **Shared Lock-Free Ring** (`Option<Arc<WalRingBroker>>`) | Single atomic `active_reader_mask()` check on writer | Writer skips `PendingRowChange` tuple encoding completely when `active_reader_mask() == 0`. |

---

## 2. Concurrency & Visibility Invariants

### 2.1 Snapshot Isolation & Reader/Writer Separation
1. Readers never touch `ZenonEngine` directly. They execute exclusively against an immutable `ReadSnapshot` loaded at query start.
2. When the writer commits a transaction (`commit_tx_epilogue` / `commit_tx_epilogue_sql`), it produces `dirty_keys` and updates the next `ReadSnapshot` via CoW (`apply_dirty_keys_to_snapshot`), cloning only the modified `TableSnapshot` / `TabletSnapshot` / `OverlayShard` / `OrderedIndexMap` nodes and swapping the `Arc` pointer.
3. Any in-flight reader holding a previous `Arc<ReadSnapshot>` continues observing a consistent point-in-time view across `ColdPaxTablet`, `deleted_bits`, `HotOverlayMap`, and `OrderedIndexMap` until its query completes.

### 2.2 Single-Owner Mutation & Zero False Sharing
- `ZenonEngine` uses `Cell<u64>` for writer-local diagnostic counters (`pre_agg_hits`, `pages_pruned`, `batches_yielded`) because `ZenonEngine` is never concurrently accessed from multiple threads (`!Sync` by design).
- Cross-core read telemetry lives on 64-byte-aligned `WorkerReadMetrics` owned per worker thread, eliminating cross-core cache-line bouncing.
- `SessionVars` caches parsed `statement_timeout_ms`, `work_mem_kb_bytes`, `work_mem_mb_bytes`, and `lock_timeout_ms` on `SET`, making per-query and per-lock timeout reads single-instruction field loads on the writer thread.

### 2.3 Multi-Core Parallel Batch Paths
- **Parallel Cold-PAX Hash Aggregation (`pax/agg.rs`):** Activated only when `cold_pages.len() >= PARALLEL_SCAN_MIN_PAGES && total_cold_rows >= PARALLEL_SCAN_MIN_ROWS && batch_worker_count() > 1`. Each thread computes an independent `PartialAggState` and the coordinator merges partials sequentially before evaluating `HAVING`/`ORDER BY`/`LIMIT`.
- **Parallel Batch `INSERT` (`sql/batch_insert.rs`):** Evaluates `BIGSERIAL` sequences and namespace RAM quotas sequentially on the writer (rolling back `SequenceLease` high-water marks cleanly on any error), then fans out pure tuple encoding and shard-local PK deduplication across cores, followed by a single atomic `tx_put_preencoded_batch` and `PartitionedWalCluster` 2PC commit.

### 2.4 Lock Waiter & Box Wakeup Handoff
- `ZenonEngine` never blocks a thread waiting on a row or advisory lock. When `LockManager::acquire_row` returns `Queued { waiter_id, .. }`, the writer records `blocked_waiter` on `DeferredExecOutcome` and returns immediately so the server event loop parks the connection asynchronously.
- On commit/abort/disconnect/timeout, `release_tx_locks` / `sweep_expired_locks` writes updates into the reusable `lock_release_scratch: LockReleaseReport` buffer, applies row lock bits to `TableStore`, and appends wakeups to `pending_lock_wakeups` for the server runtime to drain via `take_lock_wakeups()`.
- Similarly, committed box pushes and lease expirations append ready `BoxId`s to `pending_box_ready`, drained via `take_ready_boxes()` to notify `WATCH` subscribers without blocking the writer loop.
