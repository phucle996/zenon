# `zenon-engine`

Unified transactional database engine core for **Zenon**, binding SQL compilation/execution, hybrid Hot-Row / Cold-PAX storage, transactional Outbox/Inbox (`zenon-box`), row & advisory locking (`zenon-lock`), multi-namespace isolation & CoW snapshots, lock-free read snapshots (`ReadSnapshot`), and Raft replication / live-sync state transitions into a single writer-owned state machine.

## Responsibilities

- **Transactional SQL & DML Execution (`sql/`):** Statement classification, prepared-statement planning, single-writer transactional SQL dispatch (including `SAVEPOINT` / `ROLLBACK TO SAVEPOINT` / `wCTE`), parallel N-core batch `INSERT`, and zero-contention local read execution (`try_execute_local`).
- **Transaction Lifecycle & Epilogue (`tx.rs`):** Unified per-transaction scratch state (`TxScratch`), single-source `commit_tx_epilogue` / `commit_tx_epilogue_sql` (atomic WAL / partitioned-WAL commit, box WAL flush, CDC change capture, lock release), `SequenceLease` (`BIGSERIAL`), and deterministic CDC bucket routing.
- **Transactional Outbox / Inbox Integration (`boxes/`):** Direct and SQL APIs for `CREATE/DROP/SHOW BOX`, `CREATE/DROP/SHOW BOX RULE`, `BOX PUSH/CLAIM/POP/ACK/NACK/PEEK`, table-write rule firing, and atomic WAL durability with `ProducerId::LOCAL` fallback.
- **Row & Advisory Locking (`locks.rs`):** Bridges SQL `SELECT ... FOR UPDATE/SHARE`, `pg_advisory_*` builtins, and native producer locks to `zenon-lock`, applying row lock bits to `TableStore` and draining wakeup reports via a reusable scratch buffer.
- **Multi-Namespace Lifecycle & Backups (`namespace/`):** Active/Dormant/Hibernated namespace transitions, RAM/disk quota enforcement, unified `NsRuntimeMeta`, shared table teardown (including `box_rules` cleanup), PAX hydration, local CoW hardlink snapshots, rollback, cloning, and online restored namespace mounting.
- **Cold-PAX Scanning, Aggregation & Checkpointing (`pax/`):** SIMD-filtered Cold-PAX page scanning, dense + flat-arena parallel hash aggregation (`try_exec_pax_hash_aggregate`), materialized rollup scans, and durable PAX + Box checkpointing.
- **State, Catalog, Snapshots & Replication (`state/`):**
  - `bootstrap.rs`: Engine recovery (`CoreWal`, `PartitionedWalCluster`, `PaxDiskStore`, `BoxStore`, `NamespaceLifecycleManager`).
  - `catalog.rs`: Multi-namespace catalog with zero-allocation stack-lowercased lookups (`lookup_ns_name_lower`) and atomic `fsync_dir`-backed `catalog.json` persistence.
  - `snapshot/`: Lock-free `ReadSnapshot` + `TableSnapshot` (O(1) direct single-tablet bucket routing, binary-searched namespace lookup, incremental dirty-key patching with in-place namespace RAM refresh) + `SnapshotBackend` (wrap-around partition scan distribution, 0 `div`).
  - `hot_overlay.rs`: 128-shard CoW hot overlay (`HotOverlayMap`) with wyhash probing.
  - `ordered_index/`: Persistent CoW B+Tree secondary & partial indexes.
  - `idempotency.rs`: Fixed 4-way set-associative `(producer_hash, req_seq)` deduplication cache (`idempotency_lookup_asm`, 49 insns, 0 `div`, 0 panic traps).
  - `replication.rs` & `live_sync.rs`: OOM-proof Raft log entry codec (`ReplicatedEntry`) and `ZNSP`/`ZNSH` live-sync snapshot export/install.

## Module Layout

```text
crates/zenon-engine/src/
├── lib.rs             # ZenonEngine struct, public facade re-exports, durable file I/O helpers
├── metrics.rs         # EngineStats, 64B-aligned WorkerReadMetrics, snapshot/backup views
├── session.rs         # SessionVars (cached timeouts/work_mem), probe queries, lenient SET
├── tx.rs              # TxScratch, SequenceLease, DeferredExecOutcome, unified commit epilogue
├── locks.rs           # Row/advisory lock SQL & producer API, lock bit & wakeup flush
├── boxes/
│   ├── mod.rs         # Direct Box API, WAL commit/replay, checkpointing
│   ├── rules.rs       # Table-write & box-push rule firing, claim/pop staging
│   └── sql.rs         # Box DDL/DML SQL execution and JSON/raw formatting
├── namespace/
│   ├── mod.rs         # NsRuntimeMeta, CRUD, quotas, teardown, PAX hydration, hibernation
│   └── backup.rs      # CoW hardlink snapshots, rollback, clone, backup view, online mount
├── pax/
│   ├── mod.rs         # Module wiring
│   ├── agg.rs         # Parallel SIMD Cold-PAX hash aggregation driver
│   ├── agg_acc.rs     # FastAggAcc (<=32B), PartialAggState (dense + flat overflow arena)
│   ├── lifecycle.rs   # Sealing, compaction, PAX & Box checkpoint commits
│   └── scan.rs        # PAX page decoding, live-row selection, rollup formatting
├── sql/
│   ├── mod.rs         # SQL re-exports
│   ├── dispatch.rs    # SQL classifier, statement dispatch, tx control & savepoints
│   ├── batch_insert.rs# Parallel multi-core batch INSERT encoder & WAL sharding
│   ├── backend.rs     # CatalogProvider & QueryBackend impls for ZenonEngine
│   ├── local_read.rs  # Worker-local ReadSnapshot execution path (try_execute_local)
│   └── prepare.rs     # Extended-protocol / ZNW1 prepared statement analysis
└── state/
    ├── mod.rs         # State submodules
    ├── bootstrap.rs   # Cold/warm startup and WAL/PAX/Box recovery
    ├── catalog.rs     # Multi-namespace catalog & DDL executor
    ├── hot_overlay.rs # 128-shard CoW HotOverlayMap
    ├── idempotency.rs # 4-way set-associative IdempotencyCache
    ├── live_sync.rs   # ZNSP/ZNSH live-sync snapshot export & install
    ├── ordered_index/ # Persistent CoW B+Tree index (mod.rs, mutate.rs, tests.rs)
    ├── replication.rs # Raft ReplicatedEntry wire codec & follower batch apply
    └── snapshot/
        ├── mod.rs     # ReadSnapshot, NsSnapshotView, incremental dirty-key apply
        ├── table.rs   # TableSnapshot, TabletSnapshot, O(1) bucket routing
        └── backend.rs # Read-only QueryBackend & LazyScanCursor over ReadSnapshot
```

## Public Surface

All external symbols remain re-exported at the crate root (`zenon_engine::*`): `ZenonEngine`, `EngineOpenOptions`, `ReadSnapshot`, `TableSnapshot`, `LocalReadCtx`, `try_execute_local`, `prepare_statement_on_snapshot`, `WorkerReadMetrics`, `EngineStats`, `DeferredExecOutcome`, `PendingRowChange`, `SequenceLease`, `BoxPushOutcome`, `ProducerLockAcquire`, `IdempotencyCache`, `idempotency_lookup_asm`, `ReplicatedEntry`, `ExportedTxBatch`, `encode_replicated_entry`, `decode_replicated_entry`, and formatting helpers.

## Further Reading

- [Architecture & Memory Layouts](ARCHITECTURE.md)
- [Concurrency & Threading Model](THREAD_MODEL.md)
