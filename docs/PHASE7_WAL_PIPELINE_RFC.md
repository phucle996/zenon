# Phase 7 RFC — Per-Core `4 MiB` Zero-Unlink Ring WAL, 1-Bit Durability & AVX2 `vmovntdq` `io_uring` `RWF_DSYNC` Pipeline

Architectural specification for **Phase 7**, eliminating the single-writer `mpsc` bottleneck and filesystem metadata journaling on `oltp_update` while strictly preserving RPO = 0 ACID durability and Multi-Raft correctness.

---

## 1. Per-Core Shared-Nothing `4 MiB` WAL Arena

Each Frontline Core $c \in \{0, \dots, N-1\}$ owns exclusively (zero mutex, zero cross-core `mpsc`):
1. **`4 MiB` Fixed `O_DIRECT` Buffer Ring (`8 × 512 KiB` slots, `4 KiB`-aligned)** registered once via `io_uring` `REGISTER_BUFFERS`.
2. **Pre-Allocated Zero-Unlink Circular Segment Pool (`wal_core_{c}_slot_{0..K-1}.seg`)** registered once via `io_uring` `REGISTER_FILES`.
   - Each slot is pre-allocated & initialized once at bootstrap so all physical extents are permanently converted to written extents (zero `ext4`/`xfs` journal metadata syncs on `RWF_DSYNC` overwrites).
   - **Zero `open`/`close`/`fallocate`/`unlink` on the hot path.**
   - **1-Bit O(1) Slot GC (`slot_free_mask: u64`):** Shadow (`SCHED_IDLE`) flips bit `s` when `slot[s]`'s `max_lsn <= checkpoint_lsn` (and proactively force-checkpoints tail-pinning tablets above 75% ring occupancy). Core $c$ claims a free slot in 1 instruction (`tzcnt`) and advances `segment_gen += 1`.

---

## 2. Per-Sector (`4 KiB`) Generation & CRC32C Framing (Closing All 3 Corner Cases)

Every physical `4 KiB` (`4096 B`) sector written to a ring slot carries a fixed 24-byte header (`RING_SECTOR_HEADER_SIZE = 24`, payload `4072 B`):
- `magic: u32` (`0x5A52_5737` = `"ZRW7"`)
- `segment_gen: u64` (strictly monotonic per-slot generation — distinguishes fresh writes from recycled-slot garbage without zero-fill)
- `sector_seq: u32` (contiguous 0-based sector sequence inside the slot)
- `used_bytes: u16` (`0..=4072`)
- `flags: u16` (`BATCH_START`, `BATCH_END`, `HAS_RAFT_TRUNCATE`, `IS_CHUNK`)
- `crc32c: u32` (hardware SSE4.2 CRC32C over header `[0..20]` + payload `[24..24+used_bytes]`)

This structurally closes all 3 WAL pipeline corner cases:
1. **Multi-Sector Torn Writes (`> 4 KiB`):** Every individual `4 KiB` sector is independently authenticated by `(segment_gen, sector_seq, crc32c)`. A single torn sector or stale recycled sector anywhere inside a multi-sector batch terminates recovery cleanly at the exact strict prefix boundary.
2. **Out-of-Order `QD > 1` NVMe Completions:** If Batch 2 (`sector_seq = 1`) reaches media before Batch 1 (`sector_seq = 0`) and power fails, the **In-Order Commit Barrier** guarantees Batch 2 was never acknowledged to any client, and recovery halts strictly at missing `sector_seq = 0` (zero hole skip).
3. **Multi-Raft Log Truncation & Oversized Payloads (`> 512 KiB`):**
   - Multi-Raft rollbacks NEVER overwrite backwards in-place; they append a `RingRecordKind::RaftTruncate { tablet_id, new_term, keep_lsn }` record forward.
   - Payloads exceeding a single `512 KiB` fixed slot are split into `WalChunk { tx_id, chunk_idx, flags: FIRST|CONT|LAST }` (`<= 256 KiB`) flowing through the exact same `QD = 8` fixed-buffer pipeline with zero fallback allocations.

---

## 3. 1-Pass L1 Scratch → AVX2 `vmovntdq` Non-Temporal Stream + `sfence` + `RWF_DSYNC`

Because `O_DIRECT` WAL buffers are **write-once-by-CPU, read-by-NVMe-DMA**, standard stores cause Read-For-Ownership (RFO) cache-line fetches that evict hot `HotBTree` and `IdentitySnapshot` lines from L1d (`32 KiB`).

Zenon's 1-Pass Streaming Pipeline:
1. Encode records + compute hardware `crc32q` strictly inside a single hot **`4 KiB` L1-resident scratch page** (zero reads from the NT destination!).
2. Stream each completed `4 KiB` sector (`128 × 32 B`) into `fixed_buf[slot]` using AVX2 **`_mm256_stream_si256` (`vmovntdq`)** (32B-aligned, 0 RFO, 0 L1/L2/L3 cache pollution).
3. Issue a **single `_mm_sfence()`** once per batch right before submitting **1 SQE `WriteFixed` + `IOSQE_FIXED_FILE` + `RWF_DSYNC`** (with `RWF_ATOMIC` when `bootstrap_probe().kernel.rwf_atomic == true`, or `IOSQE_IO_LINK(WriteFixed → Fsync)` fallback if `RWF_DSYNC` returns `EOPNOTSUPP` at init).
4. **1-Bit RAM Durability State (`TX_FLAG_DURABLE = 1 << 0`):** Core $c$ does not stall waiting for CQE; it continues serving reads and filling slot `(slot + 1) & 7`. When CQEs arrive, the In-Order Commit Barrier flips `TX_FLAG_DURABLE = 1` strictly in LSN order and notifies waiting clients.

---

## 4. Step 1 Validation Gate (PoC Before Engine Cutover)

1. **512+ Seed Crash/Out-of-Order DST (`ring_wal_dst.rs`):** PG/`pgrust`-style crash scenarios + out-of-order NVMe sector drops + mid-batch torn sectors + slot generation wraparound + `RaftTruncate` + oversized `WalChunk` + multi-core HLC merge.
2. **x86-64-v3 ASM Audit:** Verify `stream_sector_nt_avx2` emits pure `vmovntdq` + `sfence` with 0 alloc, 0 spill, 0 bounds checks.
3. **Live KVM `virtio-blk cache=none` PoC Benchmark (`wal_poc_bench`):** Direct 1-to-1 measurement on `velda-gw` comparing Legacy 1-writer `QD=1` (`WriteFixed+Fsync`) vs Per-Core `4 MiB` Ring WAL `RWF_DSYNC` (`QD=1`, `QD=8`, 4-Core Regular vs 4-Core AVX2 `vmovntdq`) with `perf stat` PMU cache-miss counters.
