# zenon-wal Architecture

## 1. Subsystem Data Flow

```mermaid
flowchart TD
    Writer["Frontline Writer / Raft / Engine"]

    subgraph SingleShard["Single-Shard Path"]
        CW["CoreWal&lt;E&gt;<br/>AlignedBuf batch + TabletIndex"]
    end

    subgraph MultiShard["N-Core Partitioned Path"]
        Cluster["PartitionedWalCluster&lt;E&gt;<br/>2-Pass Flat Counting Sort"]
        Pool["ShardWorkerPool<br/>(N-1 persistent threads + caller)"]
        Shards["CoreWal[0..N-1]<br/>wal_core_00 .. wal_core_NN"]
        Cluster --> Pool --> Shards
    end

    subgraph IO["Static-Dispatch BlockIo (zenon-core)"]
        Uring["LinuxIoUringEnv<br/>O_DIRECT + RWF_DSYNC / IO_LINK"]
        Posix["LinuxPosixEnv<br/>pread / pwrite + fdatasync"]
        Sim["SimulatedEnv (zenon-sim DST)"]
    end

    subgraph Fanout["In-Memory Change Stream Fanout"]
        Broker["WalRingBroker<br/>Power-of-2 Ring + 64B Reader Slots"]
        Readers["CDC / Watch / Replication / PITR<br/>(up to 64 readers)"]
        Ckpt["WRC1 Checkpoints<br/>tmp -&gt; sync_all -&gt; rename -&gt; fsync_dir"]
        Broker --> Readers
        Broker --> Ckpt
    end

    Writer --> CW
    Writer --> Cluster
    CW --> IO
    Shards --> IO
    Writer -->|"post-commit WalChangeRecord"| Broker
    Broker -.->|"reclaimable_lsn(ckpt)"| CW
```

---

## 2. On-Disk Binary Formats

### 2.1 Sector-Aligned Batch (`ZBAT`, 40-byte header)

Every `flush_group_commit` writes one contiguous sector-aligned (`4096 B`) batch directly to the active segment via `O_DIRECT`.

```text
Offset  Size  Field
──────  ────  ──────────────────────────────────────────────────
0x00       4  magic         = 0x5A42_4154 ("ZBAT" LE)
0x04       4  version       = 1 (u32 LE)
0x08       8  segment_id    = monotonic active segment ID (u64 LE)
0x10       8  batch_seq     = strictly monotonic batch sequence (u64 LE)
0x18       4  byte_len      = sum of 8B-aligned record strides (u32 LE)
0x1C       4  record_count  = number of records in body (u32 LE)
0x20       4  crc32c        = CRC32C(hdr[0..32] || body[0..byte_len])
0x24       4  reserved      = 0 (u32 LE)
0x28       *  body          = packed WalRecord stream
...        *  zero padding  = padded up to 4096-byte sector boundary
```

### 2.2 Record Frame (`ZWAL`, 48-byte header, 8-byte aligned stride)

```text
Offset  Size  Field
──────  ────  ──────────────────────────────────────────────────
0x00       4  magic         = 0x5A57_414C ("ZWAL" LE)
0x04       1  version       = 1
0x05       1  kind          = WalRecordKind (1..=11)
0x06       2  reserved      = 0
0x08       8  tablet_id     = TabletId (u64 LE)
0x10       8  raft_term     = RaftTerm (u64 LE)
0x18       8  tablet_lsn    = Lsn (u64 LE)
0x20       8  tx_id         = TxId (u64 LE)
0x28       4  payload_len   = unpadded payload length (u32 LE)
0x2C       4  crc32c        = CRC32C(hdr[0..44] || payload)
0x30       *  payload       = raw bytes + 0..7 zero pad to 8B stride
```

### 2.3 Partitioned Envelope (`ZPW1`, 16-byte prefix inside `WalRecord::payload`)

`PartitionedWalCluster` prepends a 16-byte envelope directly inside `encode_record_parts_into` with **zero intermediate payload copy**:

```text
[0..4]   magic           = 0x5A50_5731 ("ZPW1")
[4]      tag             = 1 (SINGLE) | 2 (PREPARE) | 3 (COMMIT)
[5]      reserved        = 0
[6..8]   expected_shards = participant shard count (u16 LE)
[8..16]  hlc_ts          = Hybrid Logical Clock timestamp (u64 LE)
[16..]   user_payload
```

---

## 3. CoreWal Segment Lifecycle & Flat Tablet Index

1. **80% Preemptive Preallocation:** Once `active_segment.write_offset >= 4/5 * segment_size`, `CoreWal` acquires a recycled FD (via `slot_free_mask.trailing_zeros()`) or creates `wal-{id:016x}.seg` with `FALLOC_FL_KEEP_SIZE` before rollover is needed.
2. **Zero-Unlink Segment Recycling:** During `gc_before(checkpoints)`, any sealed segment whose live ratio drops below `gc_live_ratio_threshold` has its surviving records rewritten into the active segment, then sector `0` (`4096 B`) is overwritten with `ZERO_SECTOR` and synced before storing its FD in `recycled_slots` (up to 64 slots). If the process crashes before the recycled file is reused, sector `0` reads as `BatchCheck::EmptyTail` — never replaying stale batches.
3. **Flat `TabletIndex` (`VecDeque<WalIndexEntry>`):**
   - Replaces nested `BTreeMap<TabletId, BTreeMap<Lsn, WalLocation>>` with a contiguous `VecDeque<WalIndexEntry>` per tablet.
   - `WalIndexEntry` is `#[repr(C)]`, **32 bytes** (2 entries per 64-byte cache line): `{ lsn: Lsn, segment_id: u64, offset: u64, len: u32 }`.
   - Common-case monotonic append is $O(1)$ `push_back` (zero node allocations); `get` / `read_tablet_range` use $O(\log N)$ `partition_point` over contiguous memory; `gc_before` pops expired entries from the head in $O(K)$ with zero allocations.

---

## 4. PartitionedWalCluster Flat Scatter & 2PC Recovery

- **Zero-Nested-`Vec` 2-Pass Counting Sort:** Incoming `ShardWriteItem` batches are routed across shards using 4 flat reusable scratch arrays (`scratch_counts`, `scratch_offsets`, `scratch_cursors`, `scratch_indices`) instead of `Vec<Vec<usize>>`. Each touched shard receives a single contiguous `&[usize]` slice of item indices, preserving input order.
- **Parallel Commit:** When `touched_shards == 1`, execution stays inline on the caller thread. For `touched_shards >= 2`, the caller executes shard `0` while dispatching the remaining `touched_shards - 1` shards to persistent `ShardWorkerPool` threads, writing output LSNs into cache-line-padded disjoint slices (`((len + 7) & !7).max(8)`).
- **2PC Multi-Shard Atomicity:** `prepare_multi_shard` writes `PART_WAL_TAG_PREPARE` across all participant shards, followed by a single `PART_WAL_TAG_COMMIT` barrier on shard `0`. `recover_open` replays `PART_WAL_TAG_PREPARE` entries **if and only if** `tx_id` has a durable `PART_WAL_TAG_COMMIT` on shard `0`, then sorts all committed records deterministically by `(hlc_ts, core_idx, lsn)`.

---

## 5. WalRingBroker Cache-Line Layout & Durability

```text
WalRingBroker Memory Layout:
┌────────────────────────────────────────────────────────────────────┐
│ Cache Line 0 (64B, align 64): BrokerMasks                          │
│   active_mask: AtomicU64 | critical_mask: AtomicU64                │
├────────────────────────────────────────────────────────────────────┤
│ Cache Line 1 (64B, align 64): BrokerPublishState                   │
│   latest_lsn | evicted_up_to_lsn | total_published | total_evict   │
├────────────────────────────────────────────────────────────────────┤
│ Read-Mostly / Cold Control Fields                                  │
│   capacity: usize (immutable, lock-free read)                      │
│   readers: Box<[WalReaderSlot; 64]>  (each slot = 64B, align 64)   │
│   reader_meta: Mutex<Box<[Option<WalReaderMeta>; 64]>> (cold only) │
│   ring: RwLock<RingData>  (power-of-2 slots, mask derived from len)│
│   wake_mu: Mutex<u64> + wake_cv: Condvar                           │
└────────────────────────────────────────────────────────────────────┘
```

- **Zero False Sharing:** Each of the 64 `WalReaderSlot` entries occupies its own 64-byte cache line (`assert!(size_of == 64 && align_of == 64)`), so concurrent `ack()` / `poll_batch()` calls from independent CDC/replication readers never contend on sibling slots or publisher counters.
- **Pin-Safe GC Gating:** `pin_mask_for_lsn` and `reclaimable_lsn` scan only set bits in `active_mask` via `trailing_zeros()` (`tzcnt`/`bsf`) with `idx & 63` mask-proven bounds (zero `panic_bounds_check` in release ASM).
- **Durable `WRC1` Checkpoints:** `save_checkpoints` serializes durable reader cursors with a trailing CRC32C, writes to `*.ckpt.tmp`, calls `File::sync_all()`, atomically `rename`s over the live file, and calls `zenon_core::fsync_dir(parent)`.
