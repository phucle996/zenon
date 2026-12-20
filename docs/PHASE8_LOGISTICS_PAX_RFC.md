# Phase 8 RFC — `FrontlineLane` / `LogisticsLane` + `CoreClock` (`zenon-core`) & Cold-PAX On-Disk Persistence / Instant Recovery

Architectural specification for **Phase 8**, formalizing Zenon's 1-to-1 per-core **Frontline vs Logistics** discipline and unified **`CoreClock`** inside `zenon-core`, and completing the closed-loop disk lifecycle with immutable **`*.pax`** files + dual-buffer atomic **`manifest_a/b.bin`** checkpoints.

---

## 1. Per-Core `FrontlineLane` + `LogisticsLane` Contract (`zenon-core::lanes`)

Defined directly in `zenon-core` (distinct from `zenon-worker`, which executes compiled Op-Tapes & SIMD kernels):
- Every active CPU core pair $i \in \{0, \dots, N-1\}$ consists of:
  1. **`FrontlineLane`** (`zenon-frontline-{i}`, pinned to `frontline_cores[i]`, normal scheduling priority): exclusively serves network/L4/TLS/`kTLS`, RBAC `andnq`, hot/cold reads, and WAL commits. **Forbidden:** `*.pax` encoding/disk writes, WAL segment pre-conversion, repack/coalesce, WAL GC, pool pre-warming, or PEM parsing.
  2. **`LogisticsLane`** (`zenon-logistics-{i}`, pinned to `logistics_cores[i]`, **`SCHED_IDLE + IOPRIO_CLASS_IDLE`**): strictly executes finite, typed **`LogisticsTask`** messages delivered over its paired lock-free `SpscRing<LogisticsTask>` — zero ad-hoc cross-module calls:
     - `PreconvertWalSlot { path, target_bytes }` (pre-converts `ext4`/`xfs` written extents in background before Frontline hits segment rollover — eliminating synchronous 64 MiB rollover pauses!)
     - `SealTabletToColdPax { table_id, tablet_id, checkpoint_lsn }`
     - `RepackColdPax { table_id, tablet_id }`
     - `ReclaimWalSlots { checkpoint_lsn }` (flips `SLOT_FREE_BIT` in Ring WAL after durable manifest swap)
     - `PrewarmPoolLane { lane_id }`
     - `ReloadTlsFromFiles` (`SIGHUP`)
     - `Shutdown`

---

## 2. Unified `CoreClock` (`zenon-core::clock`)

Single Source of Truth time provider in `zenon-core` used across `FrontlineLane`, `LogisticsLane` periodic tick scheduling, HLC, Multi-Raft leases, rate limiters, and connection pools:
- `CoreClock::coarse_ns()` — Linux vDSO `CLOCK_MONOTONIC_COARSE` (~2–4 ns, zero syscall on x86-64).
- `CoreClock::now_ns()` — Linux vDSO `CLOCK_MONOTONIC` (nanosecond monotonicity).
- `CoreClock::wall_ms()` / `CoreClock::wall_us()` — `CLOCK_REALTIME_COARSE` (zero syscall).
- `CoreClock::rdtscp_raw()` — hardware `RDTSCP` cycle counter when supported by Bootstrap SOT.

---

## 3. Immutable `*.pax` Files & Dual-Buffer Atomic Manifest (`zenon-storage::pax_store`)

- **`*.pax` Binary Format (`ZPX1` v1):** Header + serialized `ColdPaxTablet` (`tablet_id`, `table_id`, `min_key`, `max_key`, `sealed_at_tx`, `row_count`, `ZoneMap`, `BloomFilter64`, `PreAggregates`, `4 KiB`-aligned column pages) + trailing hardware SSE4.2 `crc32c`, written `O_DIRECT` + `fdatasync`.
- **Dual-Buffer Alternating Manifest (`manifest_a.bin` / `manifest_b.bin`, magic `ZMN1` v1):**
  - Carries monotonic `manifest_gen: u64`, `checkpoint_lsn: Lsn`, and flat contiguous `PaxManifestEntry` list `(table_id, tablet_id, pax_file_id, file_bytes, row_count, file_crc32c)` + trailing `crc32c`.
  - Checkpoint protocol: (1) write & `fdatasync` new `*.pax` files → (2) write & `fdatasync` inactive manifest slot (`a` if `gen` even, `b` if odd) → (3) publish `checkpoint_lsn` & dispatch `LogisticsTask::ReclaimWalSlots` → (4) unlink obsolete unreferenced `*.pax` files.
  - **Torn-Manifest Immunity:** A crash mid-write of slot `b` leaves slot `a` (`gen - 1`) 100% intact; recovery selects the highest valid `manifest_gen` and replays only WAL records with `lsn > checkpoint_lsn` (**instant recovery `< 50 ms`**!).

---

## 4. Formal Verification Target (Theorem 15)

Prove in `docs/FORMAL_PROOFS.md`:
1. **Dual-Manifest Crash Atomicity:** At every instant during checkpoint, at least one of `{manifest_a.bin, manifest_b.bin}` is CRC-valid and references exclusively `fdatasync`-durable `*.pax` files.
2. **Cold-PAX + WAL Tail Prefix Equivalence:** Replaying WAL entries `lsn > checkpoint_lsn` atop the recovered `ColdPaxTablet` set produces a state bit-identical to replaying the full WAL from `lsn = 0`.
3. **Safe WAL Slot Reclamation:** `ReclaimWalSlots(checkpoint_lsn)` only flips `SLOT_FREE_BIT` for segments whose `max_lsn <= checkpoint_lsn` strictly *after* manifest `fdatasync` completes, preserving RPO = 0.
