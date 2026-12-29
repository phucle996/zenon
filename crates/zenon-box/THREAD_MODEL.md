# zenon-box — Threading & Concurrency Model

## 1. Single-Owner Pinned-Writer Execution

`BoxStore` is designed for **exclusive mutable ownership (`&mut BoxStore`)** inside the pinned `ZenonEngine` writer loop:

- **Zero Locks, Zero Atomics:** All state mutations (`push_committed`, `claim`, `ack`, `nack`, `peek`, `sweep_expired`, `release_claims_for_producer`, `checkpoint_all`, RAM eviction) run sequentially under the engine's single writer owner — zero `Mutex`, `RwLock`, or atomics exist in the crate.
- **Deterministic Clocks:** `zenon-box` never invokes OS wall-clock syscalls internally. Every time-dependent call takes explicit `now_ns` (lease clock) and/or `now_ms` (retention clock) from the caller.

---

## 2. Core Safety Invariants

### 2.1 Dual-Bitmap & Claim Exclusivity

For every slab $s$ and slot $i < s.\text{record\_count}()$:

- **Disjointness:** `acked_bits[i]` and `claimed_bits[i]` are **never both `1`**.
  - `append` initializes both bits to `0` and increments both `live_count` and `unclaimed_live`.
  - `claim` draws slots strictly from `!(acked_word | claimed_word)`, sets `claimed_bits[i] = 1`, decrements `unclaimed_live`, and inserts `(seq, ClaimTarget)` into `ClaimTable`.
  - `nack`, lease expiry (`expire_claims`), and producer disconnect (`release_claims_for_producer`) remove the `ClaimTable` entry and clear `claimed_bits[i]`, incrementing `unclaimed_live` iff `acked_bits[i] == 0`.
  - `ack` removes any `ClaimTable` entry, sets `acked_bits[i] = 1`, clears `claimed_bits[i]`, decrements `live_count`, and decrements `unclaimed_live` iff the slot was not previously claimed.
- **Zero-I/O Ack on Evicted Slabs:** When a claimed record is acknowledged, `ClaimTarget` supplies `(slab_first_seq, slot)` directly in RAM, allowing `mark_acked(slot)` without reloading an evicted slab body from SSD.

### 2.2 Zero-Loss RAM Eviction & Reload Coherence

- **Flush Before Evict:** `evict_cold_slabs` only drops a slab's body (`data`, `offsets`, `dedup.slots`) **after** `write_segment_file` completes `sync_all + rename + fsync_dir`.
- **Fresher RAM Bitmap Preservation:** If a slab is evicted and later receives in-RAM `ack`s (`acked_bits` updated, `dirty = true`), reloading its body uses `read_segment_body_bytes` (body bytes only) and rebuilds `offsets` + `dedup` **without overwriting** the fresher in-RAM `acked_bits`, `claimed_bits`, `live_count`, or `unclaimed_live`.
- **Crash-Safe Checkpoint Boundary:** RAM eviction never advances `box.meta.checkpoint_lsn`. If power is lost between an eviction and the next `checkpoint_all`, WAL replay from the prior `checkpoint_lsn` still reconstructs 100% of committed pushes and acks idempotently.

### 2.3 Monotonic Segment Ordering Under Clock Skew

- `slabs: VecDeque<BoxSlab>` maintains monotonically non-decreasing `[first_seq, last_seq]`, `time_bucket`, and `expires_ms`.
- Backwards wall-clock jumps are clamped (`bucket = raw_bucket.max(prev.time_bucket)`), preserving $O(\log S)$ `partition_point` lookup and $O(1)$ head-first batch retention expiry.

---

## 3. Interaction with Server & Engine Lanes

| Caller | Thread / Lane | Operations Called |
| :--- | :--- | :--- |
| `ZenonEngine` DML / Box ops | Frontline writer thread | `alloc_seq`, `check_dedup`, `push_committed`, `claim`, `ack`, `nack`, `peek` |
| Writer periodic tick | Frontline writer thread | `sweep_expired(now_ns, now_ms, Some(&data_dir))` |
| Client disconnect handler | Frontline writer thread | `release_claims_for_producer(ns_id, producer)` |
| Checkpoint / Shutdown | Writer checkpoint barrier | `checkpoint_all(&data_dir, checkpoint_lsn, now_ms)` |
| Node startup / Recovery | Bootstrap thread (single-threaded) | `load_from_disk`, `replay_wal_push`, `replay_wal_ack` |
| DDL (`CREATE BOX RULE`) | Control / Writer thread | `validate_rule_no_cycle` (pure stateless function) |
