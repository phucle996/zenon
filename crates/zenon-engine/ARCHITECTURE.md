# `zenon-engine` Architecture

`zenon-engine` is the single-writer transactional coordinator and read-snapshot publisher of Zenon. It separates mutable write-side state (`ZenonEngine`) from immutable lock-free read snapshots (`ReadSnapshot`) so OLTP/OLAP reader workers execute concurrently with zero locks while every mutation maintains strict ACID, WAL, PAX, Box, and namespace durability invariants.

---

## 1. High-Level Data & Execution Flow

```mermaid
flowchart TD
    subgraph Readers["Reader Cores (Lock-Free, Zero Mutex)"]
        Local["sql::local_read::try_execute_local"]
        PaxAgg["pax::agg::try_exec_pax_hash_aggregate"]
        SnapBack["state::snapshot::backend::SnapshotBackend"]
    end

    subgraph Snapshot["Immutable CoW Read Plane"]
        RS["ReadSnapshot (Arc-published)"]
        TS["TableSnapshot (direct bucket_single[] + HotOverlayMap + CoW OrderedIndexMap)"]
    end

    subgraph Writer["Writer Core (Single-Owner ZenonEngine<E>)"]
        Dispatch["sql::dispatch (classify_sql / execute_sql_statement_deferred)"]
        Session["session::SessionVars (cached timeout & work_mem knobs)"]
        TxState["tx::TxScratch (1 HashMap<TxId, TxScratch>)"]
        Backend["sql::backend::QueryBackend + sql::batch_insert"]
        Boxes["boxes/ (BoxStore + Rule Engine)"]
        Locks["locks.rs (LockManager + LockReleaseReport scratch)"]
        Ns["namespace/ (1 HashMap<u32, NsRuntimeMeta> + CoW Snapshots)"]
        Cat["state::catalog::Catalog (0-alloc stack-lower lookup)"]
        Idem["state::idempotency::IdempotencyCache (4-way flat)"]
        Repl["state::replication & state::live_sync (OOM-checked codecs)"]
    end

    subgraph Storage["Storage & WAL Layer"]
        TxMgr["zenon-worker::TxManager<E> (Hot B-Tree + Cold-PAX + CoreWal)"]
        PWal["zenon-wal::PartitionedWalCluster<E>"]
        Broker["zenon-wal::WalRingBroker (CDC)"]
    end

    Local --> RS
    Local --> PaxAgg --> RS
    Local --> SnapBack --> RS
    RS --> TS

    Dispatch --> Session
    Dispatch --> Backend
    Dispatch --> Boxes
    Dispatch --> Locks
    Dispatch --> Ns
    Backend --> TxState
    Backend --> Cat
    Backend --> TxMgr
    TxState -->|"commit_tx_epilogue / _sql"| TxMgr
    TxState -->|"partitioned batch / wCTE"| PWal
    TxState -->|"PendingRowChange"| Broker
    Writer -->|"apply_dirty_keys_to_snapshot / build_read_snapshot"| RS
    Repl --> Writer
    Idem --> Writer
```

---

## 2. Memory Layouts & Hot-Path Data Structures

### 2.1 Unified Engine State Maps (Eliminated Redundant Lookups)

Rather than maintaining separate `HashMap`s per concern on `ZenonEngine`, per-transaction and per-namespace metadata are consolidated into two flat owning tables:

```text
ZenonEngine.tx_state: HashMap<TxId, TxScratch>
┌────────────────────────────────────────────────────────────────────┐
│ TxScratch (1 lookup per BEGIN/DML/SAVEPOINT/COMMIT/ABORT)         │
│  dirty_tables:        HashSet<TableId>                             │
│  dirty_keys:          Vec<(TableId, Vec<u8>)>                      │
│  row_changes:         Vec<PendingRowChange>   (CDC before/after)   │
│  box_ops:             Vec<PendingBoxOp>       (Push / Ack)         │
│  savepoints:          Vec<TxSavepointEntry>                        │
│  use_partitioned_wal: bool                                         │
└────────────────────────────────────────────────────────────────────┘

ZenonEngine.ns_meta: HashMap<u32, NsRuntimeMeta>
┌────────────────────────────────────────────────────────────────────┐
│ NsRuntimeMeta (1 lookup per quota / hydration / hibernation)       │
│  ram_bytes:        u64                                             │
│  quota_override:   Option<NamespaceQuota>                          │
│  pax_table_id_map: Vec<(u32, u32)>  (flat sorted pairs, no inner HM)│
│  hibernated:       bool                                            │
└────────────────────────────────────────────────────────────────────┘
```

### 2.2 Cache-Line Alignment & Compile-Time Layout Guards

| Struct | Alignment / Size Guard | Purpose |
| :--- | :--- | :--- |
| `WorkerReadMetrics` | `#[repr(align(64))]`, `assert!(align_of == 64)` | Isolates per-worker atomic read counters onto dedicated cache lines. |
| `FastAggAcc` | `assert!(size_of <= 32)` | Dense L1d-friendly aggregator slots in `PartialAggState::dense_acc` & flat `overflow_arena`. |
| `SequenceLease` | `assert!(size_of == 16)` | Compact `(next_val, lease_end)` `Copy` pair for `BIGSERIAL` leases. |
| `IdempotencyCache` | 1024 buckets × 4 × 32B slots (128 KiB flat array) | 4-way set-associative direct-indexed deduplication table (0 heap chasing, 0 `div`). |

### 2.3 Cold-PAX Parallel Hash Aggregation (`pax/agg.rs` & `pax/agg_acc.rs`)

```text
scan_cold_page_slice (per worker thread):
  sel_buf: [u16; PAX_PAGE_ROWS]   <-- 8 KiB stack array (0 heap alloc per slice)
  PartialAggState:
    ├── dense_used:     [bool; 256]          (fast path for group keys 0..256)
    ├── dense_acc:      Vec<FastAggAcc>      (flat 256 * num_aggs slab)
    ├── overflow_index: HashMap<Option<i64>, u32>  (key -> arena offset)
    ├── overflow_arena: Vec<FastAggAcc>      (flat contiguous overflow slab, 0 per-group Vec)
    └── ungrouped_acc:  Vec<FastAggAcc>      (empty when grouped == true)
```

### 2.4 Lock-Free Read Snapshot (`state/snapshot/`)

- **O(1) Single-Tablet Routing:** `TableSnapshot::route_bucket_idx` reads `bucket_single[bucket]` (`u32`, `u32::MAX` sentinel for split buckets) and falls through to `#[cold] #[inline(never)] route_split_bucket_cold` only on split buckets.
- **128-Shard CoW Hot Overlay:** `HotOverlayMap` partitions live/tombstone hot entries into 128 `Arc<OverlayShard>` buckets so dirty-key updates clone only the touched shard(s).
- **Incremental Dirty-Key Refresh:** `apply_dirty_keys_to_snapshot` clones only touched `TableSnapshot`/`TabletSnapshot`/`OrderedIndexMap` nodes and updates only the dirty table's `NamespaceSnapshotEntry` in-place via binary search (`next.namespaces.binary_search_by_key`), avoiding full namespace list rebuilds on every commit.

---

## 3. Crash Durability & Adversarial Hardening Invariants

1. **Atomic File Persistence (`atomic_write_file`, `link_or_copy`):** Every catalog (`catalog.json`, `manifest_catalog.bin`) and snapshot copy writes to `<target>.tmp`, calls `sync_all()`, atomically `rename()`s into place, and calls `zenon_core::fsync_dir(parent)` so directory entries survive sudden power loss.
2. **Unified Commit Epilogue (`commit_tx_epilogue` / `commit_tx_epilogue_sql`):** All SQL commits, auto-commit DML, `box_push_direct`, `BoxOpPlan::Push`, and `commit_staged_tx_deferred` route through one epilogue so WAL sync barriers, partitioned WAL commits, Box WAL records, CDC `PendingRowChange` delivery, and lock release never diverge.
3. **Unified Namespace Teardown (`teardown_namespace_tables`):** Drop, rollback, and online-restore all tear down `TableStore` tables, `bigserial_counters`, catalog indexes, rollups, and `box_rules` atomically with zero leaked rules.
4. **OOM-Bomb Proof Codecs (`replication.rs`, `live_sync.rs`):** Both `decode_replicated_entry` and `install_live_sync_snapshot` validate every header count (`row_count`, `box_count`, `ns_count`, `cat_len`, `cold_count`, `hot_count`, `seq_count`) against remaining payload bytes with checked arithmetic before allocating any `Vec`.
5. **Release x86_64 ASM Verification:** Audited with `0` `div`/`idiv` instructions and `0` bounds-check panics on `idempotency_lookup_asm` (49 insns), `HotOverlayMap::get_with_hash` (170 insns), `TableSnapshot::lookup_pk_bytes_mask_with_hash_into` (152 insns), `TableSnapshot::route_split_bucket_cold` (83 insns), and `SnapshotBackend::open_partition_scans` (765 insns).
