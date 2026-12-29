# `zenon-lock` Thread & Concurrency Model

## 1. Execution & Ownership Model

- **Pinned Single-Writer Execution:** All mutating lock operations (`acquire_row`, `acquire_advisory`, `release_owner`, `evict_namespace`) execute exclusively on the owning writer core / serialized engine lane. No internal `Mutex`, `RwLock`, or cross-core atomic counters are used on the lock-table hot path.
- **Namespace Partitioning:** Each active `NamespaceId` owns an isolated `NsLockArena`. Operations in namespace $A$ never contend with or scan slots belonging to namespace $B$.
- **Lifecycle Synchronization:**
  - `activate_namespace(ns_id)` initializes the contiguous slab/LUT before the first query is dispatched.
  - `hibernate_namespace(ns_id)` verifies zero live lock owners remain before dropping the arena memory.

## 2. Concurrency & Safety Invariants

1. **Mutual Exclusion:** At most one `LockOwner` may hold an `Exclusive` row or advisory lock on a given key at any time. Multiple owners may hold `Shared` locks concurrently, provided no `Exclusive` holder exists.
2. **Re-entrancy & Upgrade:** An owner already holding `Exclusive` succeeds idempotently; upgrading `Shared -> Exclusive` succeeds immediately only if the requester is the sole holder.
3. **Deadlock Freedom:** Before enqueuing a waiter edge `requester -> holder`, `WaitForGraph` performs an iterative cycle search. Any edge closing a cycle is rejected immediately with `ZenonError::Deadlock` without mutating the wait queue.
4. **Zero Orphaned Locks (Fault Boundary):**
   - Explicit `COMMIT` / `ROLLBACK` releases all locks owned by `TxId`.
   - Client disconnect (`ConnClosed`) and transaction abort unconditionally invoke `release_owner`, waking queued waiters in FIFO order and clearing `RowMetaFlags` bits when the last holder/waiter exits.
5. **Non-Blocking Policies:** `NOWAIT` returns an immediate conflict error without entering the wait queue; `SKIP LOCKED` skips contended rows without blocking or modifying wait-for edges.
