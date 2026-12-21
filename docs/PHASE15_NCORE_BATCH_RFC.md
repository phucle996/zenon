# Phase 15 RFC — N-Core Share-Nothing `PerCoreRingWal[0..C-1]` & Parallel Intra-Table Batch Scan/Write

Architectural specification for **Phase 15**, scaling single-node write durability and heavy single-table scans/writes linearly across all auto-probed online CPU cores (`C`) using zero-`div` Lemire FastRange routing, share-nothing per-core WAL shards, and deterministic parallel batch execution.

---

## 1. Division-Free Core & Batch Partition Router (`crates/zenon-core/src/algo/partition.rs`)

- **`route_core_by_key_asm(table_id: u32, key_hash: u64, num_cores: u64) -> u64`**:
  - Mixes `((table_id as u64) << 32) ^ key_hash` via `fast_hash_u64_asm` (SplitMix64, `0 div`), then maps to `[0, num_cores)` via `fast_range_asm` (single BMI2 `mulxq`, **`0 divq`**).
  - Guarantees deterministic affinity: identical `(table_id, key)` pairs ALWAYS map to the exact same core `c`, eliminating cross-core key contention.
- **`route_core_by_bytes_asm(table_id: u32, key_bytes: &[u8], num_cores: u64) -> u64`**:
  - Hashes `key_bytes` via dual-lane SSE4.2 `fast_hash_bytes_asm` (`0 div`), then calls `route_core_by_key_asm`.
- **`compute_batch_slice_asm(total_items: usize, num_workers: usize, worker_idx: usize) -> (usize, usize)`**:
  - Computes contiguous disjoint `(start, len)` partition bounds for worker `worker_idx ∈ [0, num_workers)` such that `⋃ [start_i, start_i + len_i) == [0, total_items)` with zero overlap and load skew `<= 1` item.
- **`BatchPartitionPlan`**: Flat stack-friendly contiguous `[BatchSlice; MAX_BATCH_WORKERS]` layout (`0` heap alloc on hot path).

---

## 2. N-Core Share-Nothing `PartitionedWalCluster` (`crates/zenon-wal/src/ring/cluster.rs`)

- Owns **`C` independent share-nothing WAL shards** (`wal_core_00..wal_core_{C-1}`), each backed by its own `CoreWal<E>` / `PerCoreRingWal` with zero shared locks across shards.
- **Disjoint Parallel Durability:**
  - Single-shard mutations route to `core_c = route_core_by_key_asm(table_id, key_hash, C)` and flush directly to shard `c` in parallel with all other cores.
  - Multi-shard batches scatter rows into `C` contiguous per-core buffers and flush all touched shards concurrently across `C` threads (each shard issuing its own `RWF_DSYNC` / boot-selected `PosixFallback`).
- **Atomic Cross-Core Transactions (`tx_id` + `hlc_ts`):**
  - Multi-shard transactions record a `tx_id` + monotonic `hlc_ts` + expected `shard_count` across touched shards, followed by a deterministic coordinator commit barrier on shard `0` so partial crashes leave zero torn multi-shard transactions.
- **Deterministic HLC Multi-Core Crash Recovery (`recover_partitioned_hlc`):**
  - Recovers each shard `0..C-1` independently (truncating any torn tail per shard), filters incomplete cross-core transactions, and k-way merges committed records in strict total order `(hlc_ts, core_id, lsn)`.

---

## 3. Parallel Intra-Table Batch Scan/Aggregate & Batch Write (`zenon-worker` & `zenon-server`)

- **Parallel Cold-PAX Batch Scan & Hash Aggregate (`crates/zenon-worker/src/parallel.rs` & `crates/zenon-server/src/engine/pax_agg.rs`):**
  - Tables below `PARALLEL_SCAN_MIN_PAGES` (`2` pages) / `PARALLEL_SCAN_MIN_ROWS` (`4,096` rows) execute strictly inline on the frontline thread (`0` thread-dispatch overhead).
  - Larger tables split their flat `&[Arc<ColdPaxPage>]` across `C` workers using `BatchPartitionPlan`, run AVX2 vectorized filter + per-worker private aggregate state (zero shared locks / zero false sharing), and merge partials in fixed `0..C-1` order for bit-identical determinism vs single-thread execution.
- **Parallel Intra-Table Batch Write (`crates/zenon-server/src/engine/`):**
  - Multi-row batch `INSERT` / bulk updates partition incoming rows across `C` shards by primary-key hash (`route_core_by_bytes_asm`, `0 div`), validate/encode tuples in parallel per core, flush touched WAL shards in parallel via `PartitionedWalCluster`, and atomically publish `ReadSnapshot`.
  - Exposes `wal_cores`, `partitioned_wal_commits`, `parallel_batch_scans`, and `parallel_batch_writes` in `EngineStats`.

---

## 4. Formal Verification Target (Theorem 22)

Prove in `docs/FORMAL_PROOFS.md`:
1. **Division-Free Core Routing & Disjoint Batch Partitioning:** `route_core_by_key_asm` is deterministic, returns `< num_cores` for all inputs with `0 divq`, and `BatchPartitionPlan` forms an exact disjoint cover of `[0, N)` with max skew `<= 1`.
2. **Share-Nothing Multi-Core WAL Linearizability & Crash Equivalence:** Any crash/torn-tail across any subset of `C` WAL cores recovers the exact committed prefix in strict `(hlc_ts, core_id, lsn)` order with zero lost commits and zero partial multi-shard transactions.
3. **Parallel Intra-Table Scan/Aggregate Determinism:** For all tables, filters, and `GROUP BY` keys, `C`-core parallel Cold-PAX scan/aggregate produces bit-identical results to the sequential single-core oracle.
4. **Parallel Batch Write Key-Affinity Safety:** Routing by primary-key hash ensures duplicate keys within the same batch always land on the same core shard, preserving unique/PK invariants without cross-core locking.
