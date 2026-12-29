# zenon-storage — Architecture

## 1. Hybrid Hot-Row → Cold-PAX Lifecycle

```mermaid
flowchart LR
    Write["OLTP Put / Update / Delete<br/>(WAL-first)"] --> Tablet["TableStore -> BucketRangeTable -> Tablet"]

    subgraph TabletState["Tablet (Hybrid Tier)"]
        Hot["HotBTree (Arena-backed, SIMD prefix)<br/>+ UndoLog (32B UndoRecord + Byte Arena)"]
        Cold["ColdPaxTablet (Immutable SoA Columns)<br/>+ ZoneMap · PreAggregates · BloomFilter64<br/>+ ColdDeltaOverlay (delete bitmap)"]
    end

    Tablet --> TabletState
    Hot -->|"seal_from_hot() (all_visible)"| Cold
    Cold -->|"PaxDiskStore O_DIRECT"| Disk["namespaces/{hi}/{lo}/ns_{id:08x}/pax/<br/>seg_*.pax (ZPX1) + manifest_a/b.bin (ZMN1)"]
    Disk -->|"hardlink CoW"| Snap["namespaces/{hi}/{lo}/ns_{id:08x}/snapshots/<name>/"]
```

---

## 2. Memory & Disk Layouts

### 2.1 Hot-Row B-Tree & 64-Bit Undo MVCC

```text
HotBTree:
  internals: Vec<InternalNode>   (flat index-addressed nodes, L1d prefetched)
  leaves:    Vec<LeafNode>       (packed 4B/8B key heads + ByteSpan handles)
  arena:     ByteArena           (contiguous byte slab for keys & row payloads)

UndoRecord (32 bytes, #[repr(C)]):
+--------------+---------------+---------------+--------------+-----------+-------+
| prev_tx (8B) | prev_ptr (8B) | pay_off (8B)  | pay_len (4B) | del (1B)  | pad(3)|
+--------------+---------------+---------------+--------------+-----------+-------+
```

### 2.2 Cold-PAX Page (`PAX_PAGE_ROWS = 1024`) & Pruning Metadata

```text
ColdPaxPage (immutable after seal):
  columns:  Vec<PaxColumn>         (SoA: Bool | I32 | I64 | F64 | Fixed16 | Bytes)
            each column carries `nulls: Vec<u64>` (1 bit/row, bounds-safe .get())
  zone_maps: Vec<ZoneMap>          (min/max i64, f64, [u8;16], null_count)
  pre_agg:   Vec<PreAggregates>    (row_count, null_count, sum_i128/f64, min/max)
  blooms:    Vec<BloomFilter64>    (#[repr(align(64))], 512-bit 3-hash filter)
```

### 2.3 On-Disk Namespace & Dual-Manifest Layout

Every namespace uses the single-source 2-level hex fanout from `zenon_core::namespace_dir`:

```text
<data_dir>/namespaces/
  ├── registry.bin                             # ZNS1 binary registry (atomic rename + fsync_dir)
  └── {hi:02x}/{lo:02x}/ns_{ns_id:08x}/
        ├── pax/
        │     ├── manifest_a.bin               # ZMN1 dual-slot CRC32C manifest (gen even)
        │     ├── manifest_b.bin               # ZMN1 dual-slot CRC32C manifest (gen odd)
        │     └── pax_<table_id>_<tablet_id>_<gen>.pax   # ZPX1 O_DIRECT immutable segment
        └── snapshots/
              └── <snap_name>/                 # Hardlink CoW manifest + hardlinked *.pax files
```

---

## 3. Empirical Index Design Note (SwissTable SIMD vs. Alternatives)

`BufferPool.page_table`, `TableStore.tablets`, `NamespaceRegistry.by_id`, and `NamespaceLifecycleManager.active` intentionally use `hashbrown::HashMap` (contiguous single-allocation SwissTable with 16-way SSE2 SIMD control bytes). A/B benchmarks on x86_64 (`-O -C target-cpu=native`, 500k random lookups) confirmed:

- `hashbrown::HashMap` stays flat at **`2.0–3.2 ns/lookup`** from `N = 8` through `N = 100,000`.
- Sorted binary search degrades to **`10.0–28.6 ns`** (up to 9× slower) at `N = 4k–100k` due to branch mispredictions.
- Non-SIMD custom open-addressed linear probing runs **`4.2–6.5 ns`** (~2× slower) for `N >= 256`.
