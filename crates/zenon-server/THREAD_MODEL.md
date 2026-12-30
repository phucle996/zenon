# zenon-server Thread & Concurrency Model

## Thread Topology

| Thread(s) | Pinning | Ownership & Hot-Path Synchronization |
| :--- | :--- | :--- |
| `zenon-frontline-0..N` | Physical frontline cores | Exclusively own `NativeConnSlab`, `WorkerIoUring`/`WorkerEpoll`, `IsolatedWorkerArena`, `PlanCache`, `AuthRateLimiter`, `TlsHandshakeLimiter`. Read snapshots via epoch-gated `SnapshotPublisher` (`AtomicU64` + `ArcSwap`). Communicate with writer strictly over per-worker SPSC rings (`to_writer`, `reply_ring`). |
| `zenon-writer` | Primary writer core | Exclusively owns `ZenonEngine`, `ClusterRuntime` (`MultiRaftCore` + `CorePeerMesh` + `CoreWal`), `LockWaiterTable`, and `BoxWatchHub`. Zero locks on storage or Raft state. |
| `zenon-writer-1..W` | Secondary writer cores | Own per-lane 2PC intent state; communicate with primary writer via SPSC `IntraLaneMesh` rings and an atomic `shutdown` flag (never cross-thread SPSC pushes). |
| `zenon-logistics-0..N` | Sibling HT / logistics cores | Drain frontline/writer `LogisticsTask` SPSC rings (`preconvert_wal_slot`, pool sweep, TLS reload), WAL-tap `StreamHub`, and `SO_PEERCRED` UDS control (`lane 0`). |
| `zenon-cron-backup` | Unpinned cold thread | Dedicated background worker spawned by `logistics-0` so scheduled `run_parallel_backup` jobs never stall UDS, `WATCH`/`NOTIFY`, or TLS reload. |
| `zenon-forwarder` | Unpinned (cluster mode) | Receives `ForwardReq` over `mpsc`, maintains per-`(leader, ns_id)` pooled ZNW1 connections (TLS or plaintext), and returns `ForwardedReply` + `writer_wake.notify_always()`. |
| `zenon-cdc-egress` | Unpinned (optional) | Consumes `WalRingBroker` batches and persists `wal_readers.ckpt` for Kafka/NATS/Webhook sinks. |
| `zenon-admin` / `zenon-metrics` | Unpinned (optional) | Cold HTTP `/health`, `/topology`, `/metrics`, `/transfer-leader`, `/seal`, `/snapshot` endpoints. |

## Synchronization Proofs

### 1. Dekker Wakeup Protocol (`WriterWake::sleep_poll_if_empty`)

`WriterWake` isolates `sleeping: AtomicBool` on its own 64-byte cache line separate from `efd: EventFd`.

- **Producer:** pushes into SPSC ring (`Release`), then calls `notify()` → `fence(SeqCst)` → `if sleeping.load(Relaxed) { efd.signal(); }`.
- **Consumer (`writer` / `secondary lane`):** calls `sleep_poll_if_empty(timeout_ms, has_work)` → `sleeping.store(true, SeqCst)` → re-checks `has_work()` → enters `poll(efd)` only if still empty → `efd.drain()` → `sleeping.store(false, Release)`.
- By sequential consistency between `fence(SeqCst)` and `sleeping.store(true, SeqCst)`, either the producer observes `sleeping == true` and writes to `efd`, or the consumer observes `!ring.is_empty()` and skips `poll`. Lost wakeups are impossible.

### 2. Zero-Lock `COMMIT` Fast Path (`StreamHub`)

`StreamHub` maintains `staged_notify_count: AtomicUsize`. Normal SQL transactions that do not stage transactional `NOTIFY` messages check `staged_notify_count.load(Acquire) == 0` in `notify_commit_tx` / `notify_rollback_tx` and return immediately without touching `StreamHub::inner`. Connection teardown removes producer routes in $O(1)$ via the `conn_producers` reverse index.

### 3. Panic- and Error-Safe Startup Rollback (`bootstrap.rs`)

`StartupRollback` records every spawned thread handle incrementally during `start_server`. If any later initialization step (e.g., `ready_rx` writer failure, metrics bind error, CDC sink parse error) returns `Err`, `StartupRollback::drop` sets `shutdown_flag`, signals every `EventFd`/`WriterWake`/`IntraLaneMesh`, sends `EngineCmd::Shutdown`, and joins every already-spawned thread before returning the error.
