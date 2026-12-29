# zenon-box

Zero-`HashMap`, WAL-first **Transactional Outbox / Inbox** engine for **Zenon**. `zenon-box` depends strictly on `zenon-core` and delivers atomic SQL-coupled event durability with **mandatory `RETENTION`**, adaptive balanced time-window SSD segments (2–32 buckets), bounded per-namespace / per-box RAM with zero-loss flush-and-evict to SSD, dual-bitmap `tzcnt` claiming, and 64-bit Bloom-prefiltered flat open-addressed deduplication.

## Design Philosophy

- **Transactional Outbox / Inbox — Not a Redis Job Queue:** Every Box record commits atomically inside the owning SQL transaction's WAL barrier. Retention is **mandatory (`RETENTION > 0`)** at `CREATE BOX` time — infinite boxes are rejected fail-fast.
- **Kafka-Style Segment Retention (Zero Per-Record Audit):** Segments expire as whole time-window units (`now_ms >= expires_ms`), never by scanning or rewriting individual records. Acked segments stay on SSD until window expiry and are reclaimed via batch `unlink` + single `fsync_dir`.
- **Adaptive Balanced Segment Windows:** `retention_window_ms(retention_ms)` uses pure bit-shifts (`>> 1` through `>> 5`, zero `div`) to keep active time-window counts cleanly bounded between **2 and 32 buckets** across retentions from seconds to months.
- **Bounded Per-NS & Per-Box RAM (Zero-Loss Flush-and-Evict):** When a Box or its Namespace exceeds its RAM budget, cold sealed slabs flush to `seg_w*.box` on SSD and evict their `data`/`offsets`/`dedup` arrays from RAM while retaining tiny metadata + `acked_bits` + `claimed_bits` + 8-byte `dedup_bloom`. On-demand batch reload restores evicted slabs transparently with zero data loss.
- **Zero External Hash Dependencies:** Depends exclusively on `zenon-core` (no `hashbrown`, no `serde`).

## Module Layout

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | Public API exports (`BoxStore`, `BoxClaimReq`, `BoxPushInput`, `BoxStats`, `BoxRecordHeader`, `BoxRecordOwned`, `retention_window_ms`, `BoxWalPush`, WAL codecs, `validate_rule_no_cycle`). |
| `src/store.rs` | SoA `BoxStore` (`ids: Vec<BoxId>` + `states: Vec<BoxState>`, `ns_ram_budget`) and hot/cold `BoxState` orchestrating push, RAM flush-and-evict, claim, ack, nack, peek, segment retention GC, checkpoint, and WAL replay. |
| `src/slab.rs` | 64 KiB `BoxSlab` (32B `BoxRecordHeader`, dual bitmaps `acked_bits`/`claimed_bits`, adaptive `retention_window_ms`, body eviction/reload preserving live bitmaps, $O(1)$ fast-path `find_slot_by_seq`). |
| `src/dedup.rs` | Flat power-of-2 open-addressed `SlabDedupTable` (16B `DedupSlot`) and resident 64-bit 2-bit Bloom prefilter (`clear_slots_keep_bloom` keeps 0-I/O Bloom filtering active after RAM eviction). |
| `src/claim.rs` | SoA `ClaimTable` (`ClaimMeta` 16B hot / `ClaimTarget` 64B cold) with `min_deadline_ns` skip cache and $O(1)$ `swap_remove`. |
| `src/persist.rs` | WAL push/ack binary codecs, 2-level hex fanout paths (`zenon_core::namespace_dir`), CRC32C v2 `seg_w*.box` / `box.meta` codecs, atomic writes with `fsync_dir`, and batch segment unlinking. |
| `src/dag.rs` | Zero-hash flat edge-list DFS validator (`validate_rule_no_cycle`) preventing table/box trigger cycles. |

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Data structures, cache hierarchy, adaptive segment windows, RAM eviction lifecycle, and SSD layout.
- [THREAD_MODEL.md](THREAD_MODEL.md) — Ownership model, single-writer invariants, eviction/durability safety, and WAL replay guarantees.
