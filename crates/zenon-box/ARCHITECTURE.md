# zenon-box — Architecture

## 1. Transactional Outbox / Inbox Pipeline

```mermaid
flowchart LR
    Tx["ZenonEngine Transaction<br/>(SQL DML + BoxPush / BoxAck)"] --> WAL["WAL Group Commit<br/>(WalRecordKind::BoxPush / BoxAck)"]
    WAL --> Store["BoxStore (SoA + ns_ram_budget)<br/>ids: Vec&lt;BoxId&gt; | states: Vec&lt;BoxState&gt;"]

    subgraph BoxState["BoxState (Hot Scalars + Box&lt;BoxSchema&gt; Cold)"]
        Slabs["slabs: VecDeque&lt;BoxSlab&gt;<br/>Monotonic [first_seq, last_seq] &amp; time_bucket"]
        Claims["ClaimTable (SoA)<br/>meta: Vec&lt;ClaimMeta&gt; (16B)<br/>targets: Vec&lt;ClaimTarget&gt; (64B)<br/>min_deadline_ns cache"]
    end

    Store --> BoxState
    Slabs -->|"RAM &gt; box/NS budget"| Evict["Flush to seg_w*.box + evict_body()<br/>(keep bitmaps + 8B dedup_bloom in RAM)"]
    Evict -->|"claim / peek / bloom hit"| Reload["read_segment_body_bytes()<br/>(preserves fresher RAM acked_bits)"]
    Reload --> Slabs
    Slabs -->|"claim(): !(acked | claimed) + tzcnt"| Consumer["Consumer Batch Lease<br/>(ProducerId + deadline_ns)"]
    Slabs -->|"now_ms &gt;= front.expires_ms"| BatchGC["unlink_segments_batch()<br/>N x remove_file + 1 x fsync_dir"]
```

---

## 2. Memory Layouts & Cache Hierarchy

### 2.1 `BoxStore` (SoA Index) & Hot/Cold `BoxState`

```text
BoxStore (SoA — binary search touches only 4-byte BoxId array)
+---------------------------------------------------------------+
| ids:           [ BoxId(1) | BoxId(2) | BoxId(7) | ... ]       |
| states:        [ BoxState | BoxState | BoxState | ... ]       |
| ns_ram_budget: u64 (default 64 MiB per namespace)             |
+---------------------------------------------------------------+

BoxState (hot scalars inline; BoxSchema with heap String boxed cold)
+---------------------------------------------------------------+
| slabs: VecDeque<BoxSlab>       | claims: ClaimTable           |
| next_seq, checkpoint_lsn, last_lsn                            |
| resident_bytes, total_bytes, retention_ms, window_ms          |
| max_ram_bytes, id, ns_id, dedup                               |
| schema: Box<BoxSchema>  -----> [ cold: name: String, ... ]    |
+---------------------------------------------------------------+
```

### 2.2 `BoxSlab` (64 KiB Resident vs. Evicted Footprint)

```text
BoxRecordHeader (32 bytes, #[repr(C)], align 8)
+--------+------------+--------------+-------------+---------+----------+-------+
| seq(8) | created(8) | src_table(4) | pay_len(4)  | klen(2) | flags(1) | pad(5)|
+--------+------------+--------------+-------------+---------+----------+-------+
 0        8            16             20            24        26         27..32

Resident slab:
  data:         packed [Header(32) | Key | Payload] (<= 64 KiB)
  offsets:      Vec<u32>
  dedup.slots:  Vec<DedupSlot> (16B each, load <= 0.5)
  acked_bits:   Vec<u64> (1 bit / record)
  claimed_bits: Vec<u64> (1 bit / record, disjoint from acked_bits)
  dedup.bloom:  u64 (2-bit Bloom prefilter)

Evicted slab (after flush to seg_w*.box):
  data = [] (0B), offsets = [] (0B), dedup.slots = [] (0B)
  Retained in RAM: first_seq..last_seq, expires_ms, disk_seg,
                   acked_bits, claimed_bits, dedup.bloom (8B)
```

### 2.3 `ClaimTable` (SoA Hot/Cold Lease Storage)

```text
meta: Vec<ClaimMeta> (16B each, 4 per 64B L1d cache line — scanned on ack/expire)
+------------------+------------------+
| seq: u64 (8B)    | deadline_ns (8B) |
+------------------+------------------+

targets: Vec<ClaimTarget> (64B each, exact 1 cache line — touched only on match/expire)
+-------------------------+---------------------+------------+---------+
| owner: ProducerId (48B) | slab_first_seq (8B) | slot (4B)  | _pad(4) |
+-------------------------+---------------------+------------+---------+
```

---

## 3. Adaptive Segment Windows & SSD Layout

### 3.1 Balanced Window Table (`retention_window_ms`, Zero `div`)

Every Box requires `RETENTION > 0` at creation (`CREATE BOX <name> RETENTION '<duration>' [MAX_RAM_BYTES <n>] [DEDUP]`). Window size scales cleanly by pure right-shifts to balance segment file count across short and long retentions:

| Retention Range | Shift | Time Windows | Example |
| :--- | :---: | :---: | :--- |
| `< 1 min` | `>> 1` | **2** | `10s` → `5s` / window |
| `1 min – 1 hour` | `>> 2` | **4** | `20m` → `5m` / window |
| `1 hour – 24 hours` | `>> 3` | **8** | `8h` → `1h` / window |
| `1 day – 7 days` | `>> 4` | **16** | `3d` → `4.5h` / window |
| `>= 7 days` | `>> 5` | **32** | `30d` → `22.5h` / window |

### 3.2 Disk Directory Layout (Shared 2-Level Hex Fanout)

```text
<data_dir>/
  └── namespaces/
        └── {hi:02x}/                      # (ns_id >> 8) & 0xff
              └── {lo:02x}/                # ns_id & 0xff
                    └── ns_{ns_id:08x}/
                          ├── pax/
                          └── boxes/
                                └── {box_id}/
                                      ├── box.meta
                                      ├── seg_w0000000000000100_00000000000000000001.box
                                      ├── seg_w0000000000000100_00000000000000000420.box
                                      └── seg_w0000000000000101_00000000000000000900.box
```

### 3.3 Segment-Level Expiry & Zero-Rewrite SSD GC

1. Every slab in `time_bucket = b` shares the exact same expiry timestamp: `expires_ms = (b + 1) * window_ms + retention_ms`.
2. **Zero Per-Record Audit:** Individual records are never scanned for expiry. Once `now_ms >= front.expires_ms`, all consecutive expired head slabs are popped in $O(1)$ per slab and removed in one `unlink_segments_batch` call followed by **one `fsync_dir`**.
3. **Crash Durability (`box.meta` v2 & `seg_w*.box` v2):** Every disk write uses trailing CRC32C and `tmp -> write_all -> sync_all -> rename -> fsync_dir(parent)`. RAM eviction flushes cold segments to SSD without advancing `checkpoint_lsn`; only `checkpoint_all` advances `box.meta.checkpoint_lsn`.
