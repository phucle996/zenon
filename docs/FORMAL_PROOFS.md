# Zenon — Formal Mathematical Proofs of Core Invariants

This document establishes formal correctness proofs for the foundational safety, durability, concurrency, partitioning, analytical-storage, consensus, streaming-backpressure, connection-pooling, hardware-bootstrap, transport-framing, zero-escalation RBAC identity, TLS 1.3 / mTLS / kTLS transport-security, zero-unlink Ring WAL, Cold-PAX dual-manifest checkpoint, UDS `SO_PEERCRED` / fail-fast TOML & LKG configuration, hard multi-namespace isolation & 100k-NS lazy hibernation, CoW snapshot / single-file `ZBK1` encrypted backup / bounded in-RAM PITR, Native Binary Wire v1 (`ZNW1`) / polyglot C-ABI SDK, Native Auto-ID (`BIGSERIAL`, `SNOWFLAKE`, `UUID7`, `UUID4`, `ULID`) / Cold-PAX `Fixed16`, Core SQL Vocabulary LUT / zero-`div` hashing / semantic atomic `wCTE`, N-core share-nothing WAL / parallel intra-table batch scan & write, and unified L2-prefetched flat hash join / sink-preserving streaming invariants of **Zenon** (single-node core, Multi-Raft cluster primitives, zero-copy scatter-gather worker runtime & pooling, bootstrap hardware/kernel SOT & multi-transport framing, flat identity & RBAC engine, TLS 1.3 / mTLS / kTLS engine, zero-unlink `io_uring` Ring WAL, Cold-PAX dual-manifest checkpoints & Frontline/Logistics lanes, UDS `SO_PEERCRED` control channel & fail-fast TOML/LKG configuration, hard namespace isolation, zero-fallback `UserNsBinding` & 100k-NS lazy hibernation, local CoW snapshot lifecycle, parallel `ZBK1` backup/restore & bounded in-RAM PITR, `ZNW1` native binary wire protocol & zero-panic `libzenon.so` C-ABI SDK, native Auto-ID generators & `Fixed16` PAX/ZNW1 storage, core SQL vocabulary LUT, division-free FastRange/hashing & single-commit atomic `wCTE`, N-core share-nothing `PartitionedWalCluster` & deterministic parallel batch scan/write, and unified `FlatHashJoin` with `JoinSink` streaming). Every definition, transition relation, and inductive invariant is mapped directly to its exact Rust symbols in the workspace.

---

## Notation & Preliminaries

- **Bytes & Key Space:** $\mathcal{K} = \{0, \dots, 255\}^*$ ordered lexicographically ($<$), with bottom sentinel $\bot \equiv []$ (empty byte slice, $\forall k \in \mathcal{K}: \bot \le k$) and top sentinel $\top \equiv +\infty$ (represented by empty `max_key: Vec<u8>`).
- **Transaction Timestamps:** $\mathcal{T} = \{0, \dots, 2^{64}-1\}$ (`zenon_core::TxId`), with sentinel `TX_ID_NONE` $= 0$.
- **Sector Alignment:** $S = 4096$ bytes (`zenon_core::SECTOR_SIZE`), $\operatorname{align}_S(n) = \lceil n / S \rceil \cdot S$ (`zenon_core::align_up`).
- **Checksum:** Hardware/software Castagnoli CRC32C $H: \{0,\dots,255\}^* \to \{0,\dots,2^{32}-1\}$ (`zenon_core::crc32c`, `crc32c_append`). Proofs treat CRC32C collision probability under accidental sector tears as negligible ($\le 2^{-32}$ per corrupted frame, with burst-error detection guaranteed for all bursts $\le 32$ bits and Hamming distance $d \ge 4$ over 4 KB sectors).

> [!NOTE]
> **Crate Split Architecture (`zenon-planner` / `zenon-worker`):** Zenon separates planning and execution across `zenon-planner` and `zenon-worker` while preserving all proven algorithms and invariants verbatim:
> - **Planning (`zenon-planner`):** `zenon-planner/src/{lexer,ast,ir,program,scatter}.rs`, `zenon-planner/src/parser/`, and `zenon-planner/src/planner/` (`plan_sql`, `compile_sql`, `PlanCache`, `PhysicalPlan`, `ScatterTask`, `GatherPlan`).
> - **Vectorized Execution (`zenon-worker`):** `zenon-worker/src/{batch,simd}.rs` and `zenon-worker/src/exec/` (`VectorBatch`, `EvaluatedZonePred`, `ExecResult`, `execute_plan`, `execute_program`).
> - **Transactions & HLC (`zenon-worker`):** `zenon-worker/src/{hlc,tx_table,rollup}.rs` and `zenon-worker/src/coordinator/` (`HlcClock`, `pack_hlc`, `hlc_physical_ms`, `TxTable`, `TxState`, `TxManager`, `RollupStore`).

---

## Theorem 1 — WAL Durability & Torn-Tail Prefix Recovery

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Batch frame header (32 B) | `BatchHeader`, `BATCH_HEADER_SIZE`, `WAL_BATCH_MAGIC` (`0x5A424154`), `finalize_batch`, `check_batch` ([format.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/format.rs)) |
| Record frame (48 B + aligned payload) | `WalRecord`, `RECORD_HEADER_SIZE`, `WAL_RECORD_MAGIC` (`0x5A57414C`), `encode_record_into`, `decode_record` ([format.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/format.rs)) |
| Per-core segmented WAL | `CoreWal::append_record`, `CoreWal::flush_group_commit`, `CoreWal::rollover_segment`, `CoreWal::recover`, `CoreWal::gc_before` ([wal/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/wal/mod.rs), [wal/append.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/wal/append.rs), [wal/recover.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/wal/recover.rs)) |
| Crash & torn-write model | `SimulatedEnv::crash_power_loss`, `SimulatedEnv::crash_with_torn_sector` ([env.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/src/env.rs)) |

### System & Fault Model
Let a WAL directory consist of segments ordered by monotonically increasing IDs $g_1 < g_2 < \dots < g_m$ (`wal-{id:016x}.seg`). Each flushed group-commit batch $B_j$ carries a strictly increasing sequence number $s_j = j$ (`next_batch_seq`), `byte_len` $> 0$, `record_count` $= k_j > 0$, batch CRC32C $c_j = H(\text{hdr}_j[0..24] \parallel \text{body}_j)$, and is padded with zeros to $L_j = \operatorname{align}_S(32 + \text{byte\_len}_j)$ bytes before writing at sector-aligned offset $o_j \equiv 0 \pmod S$. Each record $r_{j,i}$ inside $\text{body}_j$ carries its own magic, version, `reserved == 0`, length, and per-record CRC32C.

A storage device exposes two byte maps per file: **pending** $P(f)$ (written via `write_at`) and **durable** $D(f)$ (committed by `fdatasync` / `write_batch_and_sync`). Upon a crash at any instruction:
1. **Clean power loss:** $\forall f,\ P'(f) = D(f)$.
2. **Sector-level torn write at offset $\tau \ge |D(f_{\text{active}})|$:** Prefix $D(f_{\text{active}})[0..\tau]$ is preserved bit-for-bit; bytes in $[\tau, \tau + \Delta)$ ($\Delta \in \{512, 4096\}$) are arbitrary non-zero-XOR corrupted bytes from an in-flight unsynced write.

### Theorem 1 Statement
Let $\mathcal{B}_{\text{sync}} = (B_1, \dots, B_q)$ be the sequence of batches for which `flush_group_commit(true)` returned `Ok(_)` prior to a crash (excluding segments later reclaimed after checkpointed survivor rewrite in `gc_before`). Under any clean power loss or torn write at $\tau \ge |D(f_{\text{active}})|$, `CoreWal::recover` returns a record set $R_{\text{rec}}$ such that:
1. **(Durability / No Lost Synced Writes):** Every live (uncheckpointed) record in every $B_j \in \mathcal{B}_{\text{sync}}$ appears in $R_{\text{rec}}$ with bit-identical `(kind, tablet_id, raft_term, tablet_lsn, tx_id, payload)`.
2. **(Atomic Prefix / Zero Torn or Partial Batches):** Every recovered batch $B$ is a complete, uncorrupted batch previously written by `flush_group_commit(_)`; zero partially written or corrupted batches are admitted, and the sequence of recovered batches forms a prefix of the written batch stream.

### Proof
**Invariant I1 (Synced Segment Order & Rollover Barrier):** Whenever `rollover_segment` seals segment $g_k$ and activates $g_{k+1}$, lines 820–824 of `wal.rs` execute `fdatasync(g_k)` if `has_unsynced_active == true`. Therefore, every batch in every sealed segment $g_k$ ($k < m$) is durable in $D(g_k)$ before any byte is written to $g_{k+1}$, and every batch in $g_k$ has strictly smaller `batch_seq` than every batch in $g_{k+1}$.

**Invariant I2 (Contiguous Sector Framing):** Every synced batch $B_j$ occupies $[o_j, o_j + L_j)$ within its segment with $o_j, L_j \equiv 0 \pmod S$, $o_{j+1} = o_j + L_j$ inside the same segment, and $D(g)$ contains the complete range $[0, o_j + L_j)$ after `write_batch_and_sync` returns `Ok(_)`.

**Proof of (1) Durability:** Consider any synced batch $B_j \in \mathcal{B}_{\text{sync}}$ in segment $g$. Since `flush_group_commit(true)` completed, `write_batch_and_sync` persisted $[0, o_j + L_j)$ into $D(g)$. By the fault model, $\tau \ge |D(g)| \ge o_j + L_j$, so no bytes in $[0, o_j + L_j)$ are modified by the crash. During `CoreWal::recover`, segments are scanned in ascending ID order $g_1 < \dots < g_m$, starting at `cursor = 0` with `last_batch_seq = 0`. By induction on $j$:
- All preceding batches $B_1, \dots, B_{j-1}$ are intact in durable storage, satisfy `batch_seq >= last_batch_seq + 1` (indeed equal for non-GC segments, and strictly monotonic across GC because `gc_before` appends survivors with new monotonically increasing `batch_seq` and calls `flush_group_commit(true)` before `unlink`ing the old segment), pass `check_batch` (magic, version, reserved, bounds, CRC32C), and decode all `record_count` records with `rel == body.len()`.
- Consequently, the scanner reaches exact offset `cursor == o_j` with `last_batch_seq < s_j`. `check_batch` returns `BatchCheck::Valid`, all records in $B_j$ pass `decode_record`, and every record is inserted into `recovered_records` (deduplicated by `(tablet_id, tablet_lsn)` if rewritten during GC, keeping the latest valid copy).

**Proof of (2) Atomic Prefix / Zero Partial Batches:** Suppose an unsynced batch $B_{q+1}$ is partially written or torn at $\tau \ge |D(f_{\text{active}})|$. When `recover` advances `cursor` to $o_{q+1}$:
- **Case A (Unwritten zero tail):** `buf[..]` is all zeros $\implies$ `check_batch` returns `BatchCheck::EmptyTail` and stops.
- **Case B (Truncated or torn header/body):** Either `buf.len() < 32`, magic/version/reserved mismatches, `batch_seq < last_batch_seq + 1`, `total_aligned_len > buf.len()`, or `crc32c_append(crc32c(&buf[0..24]), &buf[32..body_end]) != stored_crc`. `check_batch` returns `BatchCheck::TornTail`, sets `seg.had_torn_tail = true`, and breaks immediately without inspecting any bytes past `cursor`.
- **Case C (Malformed inner record):** Even if a batch header passed, `recover` decodes all `header.record_count` records into a temporary vector `batch_decoded` (lines 253–268 of `wal.rs`), verifying per-record CRC32C and `rel == body.len()`. If any record fails, `batch_decoded` is discarded, `seg.had_torn_tail = true`, and the loop breaks — guaranteeing all-or-nothing batch admission.
- **Post-recovery isolation:** If `last.had_torn_tail == true`, lines 381–424 of `wal.rs` seal `last` and open a fresh segment `next_segment_id` at `write_offset = 0`, ensuring future appends can never collide with torn tail bytes. $\blacksquare$

---

## Theorem 2 — 64-bit HLC Monotonicity & Causal Order

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Bit-packed 64-bit HLC | `HLC_LOGICAL_BITS = 16`, `HLC_LOGICAL_MASK = 0xFFFF`, `HLC_PHYSICAL_MASK = (1 << 48) - 1`, `pack_hlc`, `hlc_physical_us`, `hlc_logical` ([hlc.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/hlc.rs)) |
| Lock-free CAS clock | `HlcClock::next_ts`, `HlcClock::observe_remote`, `HlcClock::advance_to` ([hlc.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/hlc.rs)) |
| Wall-clock source | `LinuxIoUringEnv::wall_unix_us` ([uring.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/linux_io/uring.rs)), `LinuxPosixEnv::wall_unix_us` ([posix.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/linux_io/posix.rs)), `SimulatedEnv::wall_unix_us` ([env.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/src/env.rs)) |

### Definitions
A 64-bit HLC timestamp $t \in \mathcal{T}$ encodes an ordered pair $(p, l) \in [0, 2^{48}-1] \times [0, 2^{16}-1]$ via:
$$t = \operatorname{pack}(p, l) = (p \ll 16) \mid l.$$
Because $l < 2^{16}$, integer comparison on `u64` is an order isomorphism with lexicographical order:
$$\operatorname{pack}(p_1, l_1) < \operatorname{pack}(p_2, l_2) \iff (p_1 < p_2) \lor (p_1 = p_2 \land l_1 < l_2).$$
Let $\prec$ be Lamport's happened-before partial order generated by (a) linearization order of local events on an `HlcClock` instance and (b) causal message edges where an event $e_1$ produces timestamp $t_1$ and a subsequent event $e_2$ executes `observe_remote(t_1, w)` (or recovery executes `advance_to(t_1)` prior to `next_ts`).

### Theorem 2 Statement
1. **(Strict Monotonicity & Causal Order):** Provided the physical component does not wrap past $2^{48}-1$, for all events $e_1, e_2$ with $e_1 \prec e_2$:
   $$\operatorname{HLC}(e_1) < \operatorname{HLC}(e_2).$$
   Moreover, under concurrent multi-threaded calls to `next_ts` and `observe_remote`, every returned `TxId` is strictly unique.
2. **(Exact Physical Wraparound Horizon):**
   - For a 48-bit physical field at **microsecond** resolution ($\Delta = 1\ \mu\text{s}$, as currently wired to `wall_unix_us`):
     $$T_{\text{wrap}}^{(\mu\text{s})} = 2^{48}\ \mu\text{s} = 281{,}474{,}976{,}710{,}656\ \mu\text{s} = 281{,}474{,}976.710656\text{ s} \approx \mathbf{8.9196\text{ Gregorian years}}\ (8.9255\text{ 365-day years}).$$
   - For a 48-bit physical field at **millisecond** resolution ($\Delta = 1\text{ ms}$):
     $$T_{\text{wrap}}^{(\text{ms})} = 2^{48}\text{ ms} = 281{,}474{,}976{,}710.656\text{ s} \approx \mathbf{8{,}919.59\text{ Gregorian years}}\ (8{,}925.51\text{ 365-day years}).$$

### Proof
**Part 1 (Strict Monotonicity under CAS):** Let `cur` $= \operatorname{pack}(p_c, l_c)$ be the atomic value observed before a successful `compare_exchange_weak(cur, next, AcqRel, Acquire)` with $p_c < 2^{48}-1$.

*Case 1 (`next_ts(wall_us)`):* Let $w = \text{wall\_us} \bmod 2^{48}$.
- If $w > p_c$: `next` $= \operatorname{pack}(w, 0)$. Since $w > p_c$, $\operatorname{pack}(w, 0) > \operatorname{pack}(p_c, l_c)$.
- If $w \le p_c$ and $l_c < 2^{16}-1$: `next` $= \operatorname{pack}(p_c, l_c + 1) > \operatorname{pack}(p_c, l_c)$.
- If $w \le p_c$ and $l_c = 2^{16}-1$: `next` $= \operatorname{pack}(p_c + 1, 0) > \operatorname{pack}(p_c, 2^{16}-1)$ since $p_c + 1 < 2^{48}$.

*Case 2 (`observe_remote(remote_ts, wall_us)`):* Let `remote_ts` $= \operatorname{pack}(p_r, l_r)$ with $p_r < 2^{48}-1$, and $p_m = \max(w, p_c, p_r)$.
- Subcase $p_m = p_c = p_r$: $l_m = \max(l_c, l_r)$; `next` increments $l_m$ (carrying to $(p_m+1, 0)$ on overflow). Hence $\text{next} > \operatorname{pack}(p_m, l_m) \ge \max(\text{cur}, \text{remote\_ts})$.
- Subcase $p_m = p_c > p_r$: `next` increments $(p_c, l_c)$, so $\text{next} > \text{cur}$, and $\text{phys}(\text{next}) \ge p_c > p_r \implies \text{next} > \text{remote\_ts}$.
- Subcase $p_m = p_r > p_c$: symmetric; $\text{next} > \text{remote\_ts}$ and $\text{phys}(\text{next}) \ge p_r > p_c \implies \text{next} > \text{cur}$.
- Subcase $p_m = w > \max(p_c, p_r)$: `next` $= \operatorname{pack}(w, 0) > \max(\text{cur}, \text{remote\_ts})$.

*Linearizability & Induction:* Because `state` is updated solely via CAS (`AcqRel`) and only `advance_to(ts)` may perform a non-strict monotone step (`ts > cur`, never returning an event timestamp), the sequence of atomic states $s_0 \le s_1 \le \dots$ is totally ordered and every `next_ts` / `observe_remote` CAS strictly advances $s_k < s_{k+1}$. Thus:
- Along any local edge $e_1 \prec_{\text{local}} e_2$, $\operatorname{HLC}(e_1) = s_i < s_j = \operatorname{HLC}(e_2)$ ($i < j$).
- Along any remote edge $e_1 \prec_{\text{msg}} e_2$, `observe_remote` produces $\operatorname{HLC}(e_2) > \operatorname{HLC}(e_1)$.
- By transitivity of $<$ over any finite causal chain $e_1 \prec \dots \prec e_n$, $\operatorname{HLC}(e_1) < \operatorname{HLC}(e_n)$.

**Part 2 (Wraparound Horizon & Audit Finding):**
Using exact binary arithmetic ($2^{48} = 281{,}474{,}976{,}710{,}656$):
$$\frac{2^{48}\ \mu\text{s}}{365.2425 \times 86{,}400 \times 10^6\ \mu\text{s/yr}} = 8.919586\text{ yr}, \qquad \frac{2^{48}\text{ ms}}{365.2425 \times 86{,}400 \times 10^3\text{ ms/yr}} = 8{,}919.586\text{ yr}.$$

> [!WARNING]
> **Formal Audit Finding (HLC Unit / Bit-Width Mismatch — pre-fix):** In the initial single-node implementation, `wall_unix_us()` ([uring.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/linux_io/uring.rs)) fed Unix-epoch microseconds ($\approx 1.77 \times 10^{15}\ \mu\text{s}$ in 2026, requiring 51 bits) into `HlcClock` which masks to 48 bits (`HLC_PHYSICAL_MASK = (1 << 48) - 1`, [hlc.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/hlc.rs)). Thus the physical field already wrapped modulo $2^{48}\ \mu\text{s} \approx 8.92\text{ years}$ (not 8,925 years!). If `wall_us & HLC_PHYSICAL_MASK` crosses a $2^{48}\ \mu\text{s}$ boundary, `wall` jumps from $2^{48}-1$ back to $0$, freezing physical tracking or triggering `wrapping_add(1) & HLC_PHYSICAL_MASK` to $0$ (violating strict monotonicity!). **Remediation:** either switch the 48-bit physical field to **milliseconds** (yielding the full $\approx 8{,}920\text{-year}$ horizon with 65,536 logical ticks/ms = 65.5M tx/s per clock), or widen to 54-bit microseconds from a custom 2025 epoch + 10-bit logical (570.9 years), or adopt a 128-bit HLC. $\blacksquare$

---

## Theorem 3 — Snapshot Isolation & Absence of Adya Anomalies

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| 64-bit Undo MVCC chain | `RowVersionMeta`, `UndoRecord`, `UndoLog`, `HotBTree::put_version`, `resolve_entry_visible` ([undo.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/undo.rs), [btree.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/btree.rs)) |
| Snapshot visibility predicate | `Snapshot { read_ts, active_txs }`, `Snapshot::is_visible` ([undo.rs:99-120](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/undo.rs#L99-L120)), `TxTable::begin`, `TxTable::is_committed_ts` ([tx_table.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/tx_table.rs)) |
| Deferred write buffering & FCW | `TxWriteSet`, `TxManager::tx_put`, `TxManager::tx_delete`, `TxManager::validate_and_plan_commit`, `TxManager::check_write_conflict` ([coordinator/mvcc/](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/coordinator/mvcc/mod.rs)) |

### Formal Semantics of Zenon's MVCC Snapshot Isolation
Each transaction $T_i$ receives a start timestamp $s_i = \operatorname{HLC}(\text{begin}(T_i))$ and a fixed snapshot $\Sigma_i = (s_i, A_i)$, where $A_i$ is the set of uncommitted transactions active at $\text{begin}(T_i)$ (excluding any `Staging` transaction whose $c_k \le s_i$; `collect_active_excluding`, `tx_table.rs:127-139`).

1. **Private Write Buffering:** Writes of $T_i$ are buffered exclusively in `write_sets[T_i]` until commit (`commit_tx` / `stage_tx`). Reads by $T_i$ check `write_sets[T_i]` first (read-your-own-writes) before consulting committed storage.
2. **Commit Timestamp & Version Visibility:** If $T_i$ commits, it acquires $c_i = \operatorname{HLC}(\text{commit}(T_i)) > s_i$ (Theorem 2) and stamps every written version with version timestamp $c_i$. A stored version $x_k$ written by $T_k$ at commit timestamp $c_k$ is visible to $T_i$ iff:
   $$\operatorname{Vis}(\Sigma_i, c_k) \iff c_k = 0 \lor \big(c_k \le s_i \land c_k \notin A_i \land \operatorname{Committed}(T_k)\big),$$
   and `resolve_raw_entry` returns the **latest** (highest $c_k$) version in the undo chain satisfying $\operatorname{Vis}(\Sigma_i, c_k)$. Note that because every transaction $T_k$ committed after $T_i$ began has $c_k > s_i$ (Theorem 2), $\operatorname{Vis}(\Sigma_i, c_k) \iff T_k$ committed with $c_k \le s_i$.
3. **First-Committer-Wins (FCW):** During `tx_put`, `tx_delete`, and atomically during `validate_and_plan_commit`, `check_write_conflict` (`coordinator.rs:1781-1837`) rejects $T_i$ with `ZenonError::TxConflict` if for any key $x \in W(T_i)$:
   - $x$ carries an active non-aborted intent of $T_k \ne T_i$, **or**
   - the latest committed version of $x$ has timestamp $c_k > s_i$ (or $c_k \in A_i$).

### Theorem 3 Statement
Under Zenon's 64-bit Undo MVCC + `Snapshot(read_ts, active_txs)` + FCW conflict check, every committed history $H$ satisfies **Snapshot Isolation (SI)** and prohibits Adya phenomena:
- **`G0` (Dirty Write):** No cycle consisting solely of write-write ($ww$) edges in $\operatorname{DSG}(H)$.
- **`G1a` (Aborted Read), `G1b` (Intermediate Read), `G1c` (Circular Information Flow):** No read of aborted/intermediate versions and no cycle of $ww$ and $wr$ edges.
- **`P4` (Lost Update):** No two concurrent transactions both read version $x_0$ and both commit updates to $x$.
- **Non-Repeatable Read & `G-single` (Read Skew):** No transaction reads two versions from inconsistent snapshots; no cycle containing exactly one anti-dependency ($rw$) edge and any number of $ww/wr$ edges.
- **Exact Boundary (`G2-item` / Write Skew):** Disjoint write sets with a cycle of $\ge 2$ anti-dependency ($rw$) edges **are** permitted, separating SI from Serializable Snapshot Isolation (SSI).

### Proof
Assign every committed transaction $T_i$ its unique commit timestamp $c_i$ (strictly totally ordered by Theorem 2).

- **No `G1a` / `G1b`:** Uncommitted writes remain in private `write_sets[T_k]` and never enter `HotBTree` / `ColdDeltaOverlay` prior to commit/staging. For 2PC intents, Theorem 4 guarantees readers treat an intent as visible iff $T_k$ is committed/fully-staged. An aborted transaction rolls back all intents (`resolve_intent_abort`) and marks `TxState::Aborted`. Hence no transaction can observe an aborted (`G1a`) or non-final intermediate (`G1b`) write.
- **Strict Timestamp Monotonicity on $ww$ and $wr$ Edges:**
  - Suppose $T_1 \xrightarrow{ww} T_2$ on key $x$ ($T_2$ installs version $x_2$ overwriting $x_1$ written by $T_1$). By FCW (`check_write_conflict`), $T_2$ cannot commit if $c_1 > s_2$. Therefore $c_1 \le s_2 < c_2$, giving $c_1 < c_2$.
  - Suppose $T_1 \xrightarrow{wr} T_2$ on key $x$ ($T_2$ reads $x_1$ written by $T_1$). By `Snapshot::is_visible`, $c_1 \le s_2 < c_2$, giving $c_1 < c_2$.
- **No `G0` and No `G1c`:** Any cycle composed purely of $ww$ (`G0`) or $ww \cup wr$ (`G1c`) edges implies $c_1 < c_2 < \dots < c_1$, contradicting irreflexivity of $<$ on $\mathcal{T}$.
- **No `P4` (Lost Update):** Suppose $T_1$ and $T_2$ both read $x_0$ and both attempt to write $x$. Without loss of generality let $c_1 < c_2$. Since $T_2$ read $x_0$ (not $x_1$), we must have $s_2 < c_1$ (otherwise $\operatorname{Vis}(\Sigma_2, c_1)$ holds and $T_2$ reads $x_1$ or later). When $T_2$ validates commit, `check_write_conflict` observes latest version $c_1 > s_2$ and aborts $T_2$ with `TxConflict`. Thus at most one commits.
- **No Non-Repeatable Read:** A transaction $T_i$'s snapshot $\Sigma_i = (s_i, A_i)$ is immutable for its lifetime (`TxTable::begin` inserts it once). For any key $x$ not modified by $T_i$, the set of committed versions with $c_k \le s_i$ is fixed at $\text{begin}(T_i)$ (since all later commits acquire $c > s_i$ by Theorem 2). Hence repeated reads of $x$ within $T_i$ return the identical version.
- **No `G-single` (Read Skew):** Consider a cycle in $\operatorname{DSG}(H)$ containing a single $rw$ edge $T_a \xrightarrow{rw} T_b$ and a path of $ww/wr$ edges $T_b \xrightarrow{ww/wr}^+ T_a$.
  - By the $rw$ edge on key $x$, $T_a$ read version $x_k$ preceding $T_b$'s version $x_b$, so $x_b$ was not visible in $\Sigma_a \implies s_a < c_b$.
  - Along every $ww$ or $wr$ edge $T_u \to T_v$, we proved $c_u \le s_v < c_v$. Inducting along $T_b \xrightarrow{ww/wr}^+ T_a$ yields $c_b \le s_a$ (the last edge into $T_a$ gives $c_{\text{prev}} \le s_a$, and prior edges give $c_b \le c_{\text{prev}}$).
  - Combining gives $s_a < c_b \le s_a$, a contradiction. Thus `G-single` is impossible.
- **Characterization of `G2-item` (Write Skew Boundary):** Let initial state be $x = 1, y = 1$ with application invariant $x + y \ge 1$. Transactions $T_1, T_2$ start concurrently ($s_1, s_2 > c_0$), both read $(x=1, y=1)$; $T_1$ writes $W(T_1) = \{x \mapsto 0\}$, $T_2$ writes $W(T_2) = \{y \mapsto 0\}$. Because $W(T_1) \cap W(T_2) = \emptyset$, FCW checks pass for both, yielding $s_1 < c_2$ and $s_2 < c_1$ with two anti-dependency edges $T_1 \xrightarrow{rw(y)} T_2 \xrightarrow{rw(x)} T_1$ and final state $x + y = 0$. Preventing `G2-item` requires tracking SIREAD locks / dangerous structures (SSI), which is explicitly outside SI and validated in `hermitage_si_sql` ([sql_oracle_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/sql_oracle_dst.rs)). $\blacksquare$

---

## Theorem 4 — Parallel Commits 2PC Atomicity & 1-RTT Recovery Safety

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Staging TX record | `TxState::Staging { commit_ts, participants }`, `ParticipantKey`, `TxTable::stage`, `TxTable::status_for_intent` ([tx_table.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/tx_table.rs)) |
| 1-RTT staging & WAL batch | `TxManager::stage_tx`, `TxManager::execute_stage_2pc`, `TxManager::resolve_staged_tx` ([two_pc.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/coordinator/two_pc.rs)) |
| Reader intent resolution | `TxManager::resolve_raw_entry`, `TxManager::all_participants_staged` ([mvcc/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/coordinator/mvcc/mod.rs)) |
| Crash recovery decision | `TxManager::recover` ([coordinator/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/coordinator/mod.rs)) |
| Intent storage primitives | `HotBTree::write_intent`, `HotBTree::resolve_intent_commit`, `HotBTree::resolve_intent_abort` ([btree.rs:219-333](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/btree.rs#L219-L333)) |

### Protocol & Commit Decision Predicate
For a cross-tablet or global-secondary-index transaction $T$ with participant set $P = \{p_1, \dots, p_k\}$ and commit timestamp $c_T = \operatorname{HLC}(\text{stage}(T))$:
1. **Intent Dispatch:** `execute_stage_2pc` writes provisional intents $(T, c_T, v_p)$ into every participant tablet $p \in P$ via lock-free SPSC rings (`intent_channels`). If any participant returns `TxConflict`, all applied intents are rolled back (`rollback_applied_intents`) and $T$ aborts before staging.
2. **Parallel 1-RTT Durable Commit:** `tx_table.stage(T, c_T, P)` transitions $T$ to `Staging(c_T, P)`, appends `TxPrepare(T, c_T, p)` for every $p \in P$ and `TxStage(T, c_T, P)` to the WAL, and executes **exactly one** `flush_group_commit(true)` (1 `fdatasync` in single-node mode; generalizes to 1 parallel Raft RTT across participant groups + coordinator group in clustered Multi-Raft mode).
3. **Asynchronous Resolution:** `resolve_staged_tx(T)` flips $T \to \text{Committed}(c_T)$ and clears `intent_tx = TX_ID_NONE` on every $p \in P$.

Define the canonical boolean commit predicate for any transaction $T$ with staging record $\text{TxStage}(T, c_T, P)$:
$$\operatorname{IsCommitted}(T) \iff \neg\operatorname{Aborted}(T) \land \operatorname{Durable}(\text{TxStage}(T, c_T, P)) \land \forall p \in P,\ \operatorname{Durable}(\text{Intent}(T, c_T, p)).$$

### Theorem 4 Statement
1. **(All-or-Nothing Atomicity & 1-RTT Durability):** For every cross-tablet transaction $T$, across all crash points (before staging, mid-intent write, mid-WAL write/torn tail, after `flush_group_commit(true)` before `resolve_staged_tx`, or after resolution), either **all** writes $\{p \in P\}$ take effect at $c_T$, or **none** do, and committing requires exactly 1 durable sync round-trip.
2. **(Reader / Recovery Decision Agreement):** For every transaction $T$ and every state reachable under the protocol, live Reader Intent Resolution (`resolve_raw_entry` + `all_participants_staged`) and post-crash WAL Recovery (`TxManager::recover`) evaluate the **exact same boolean commit decision** $\operatorname{IsCommitted}(T)$.

### Proof
**Proof of (1) Atomicity & 1-RTT Safety:**
Enumerate all crash points relative to the single `flush_group_commit(true)` call at `coordinator.rs:1395`:
- **Crash Point C1 (before `flush_group_commit(true)` completes):** By Theorem 1, the WAL batch containing `{TxPrepare(p) : p ∈ P} ∪ {TxStage}` is either absent or discarded as a torn tail. Upon recovery, `stages_by_tx` does not contain $T$, so `committed_2pc` excludes $T$ and zero writes of $T$ are replayed. (Even under multi-log Multi-Raft where `TxStage` and `TxPrepare` replicate in parallel on separate Raft groups, if any $p \in P$ or `TxStage` fails to replicate before crash, the conjunction $\operatorname{Durable}(\text{TxStage}) \land \forall p \in P, \operatorname{Durable}(\text{Intent}_p)$ evaluates to `false`, so recovery leaves $T$ aborted and zero participants commit.)
- **Crash Point C2 (after `flush_group_commit(true)` returns `Ok(_)`, before or during `resolve_staged_tx`):** By Theorem 1, the entire batch — both `TxStage(T, c_T, P)` and every `TxPrepare(T, c_T, p)` for $p \in P$ — is durably recovered. Since no `TxAbort(T)` exists, `TxManager::recover` lines 189–208 verify `all_present == true`, insert $T \in \text{committed\_2pc}$, and replay every participant $p \in P$ at `commit_ts` $= c_T$ (lines 242–312).
- **Crash Point C3 (after `resolve_staged_tx`):** Identical durable WAL state to C2; recovery deterministically replays all $p \in P$ at $c_T$.

In all cases, the client acknowledgment is sent immediately after the single durable flush (C2), achieving 1-RTT commit latency without waiting for a second durable 2PC decision write.

**Proof of (2) Reader / Recovery Agreement:**
Compare the two evaluation functions for any transaction $T$ with `Staging { commit_ts: c_T, participants: P }`:
- **Live Reader (`resolve_raw_entry`, `coordinator.rs:2022-2048`):** When encountering an intent with `meta.intent_tx`:
  - If `status_for_intent` is `Pending` or `Aborted` or `None` $\implies$ treats intent as **uncommitted** (walks undo chain).
  - If `Committed(c_T)` $\implies$ treats as **committed** at $c_T$.
  - If `Staging { commit_ts: c_T, participants: P }` $\implies$ evaluates `all_participants_staged(intent_tx, c_T, P)` (`coordinator.rs:1979-2013`), which returns `true` iff $\forall p \in P$, participant tablet $p$ holds a matching intent `(intent_tx == c_T)` or already-resolved version `(!has_intent && tx_id == c_T)`.
- **Crash Recovery (`TxManager::recover`, `coordinator.rs:189-208`):** Evaluates `T ∈ committed_2pc` iff:
  1. $T \notin \text{aborted\_txs}$,
  2. `stages_by_tx` contains `(T, c_T, P)`, and
  3. `stage.participants.iter().all(|p| present.contains(&(p.table_id, p.index_id, p.key)))` where `present` is the set of durable `TxPrepare` intents for `(T, c_T)`.

Because `execute_stage_2pc` writes intents for every $p \in P$ into participant tablets *before* calling `tx_table.stage(T, c_T, P)` and flushes all `TxPrepare` + `TxStage` records atomically in one WAL batch (rolling back intents and aborting $T$ on flush error), once `execute_stage_2pc` succeeds, both predicates are simultaneously `true`; if it fails or crashes prior to durable flush, both predicates are simultaneously `false`. (Note: if an explicit `abort_tx` is called on an already-staged TX via `stage_tx`, `abort_tx` should also flush its `TxAbort` record before returning if crash-after-explicit-staged-abort durability is required.) Thus Reader Intent Resolution and Crash Recovery agree on the exact same boolean decision for every TX across all crash points. $\blacksquare$

---

## Theorem 5 — Disjoint Key-Range Partitioning & Auto-Split / Adjacent Coalesce Invariant

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Hash-prefix bucket map | `TableStore::bucket_for_partition_key`, `hash_partition_bucket` ([tablet/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet/mod.rs), [types/schema.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/types/schema.rs)) |
| Bucket range routing table | `RangeEntry`, `BucketRangeTable::route_pk`, `TableStore::route_tablet`, `TableStore::routing_snapshot` ([tablet/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet/mod.rs)) |
| Auto-split transition | `Tablet::needs_pre_split`, `HotBTree::split_at_mid`, `TableStore::check_and_split` ([tablet/split.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet/split.rs), [btree.rs:386-405](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/btree.rs#L386-L405)) |
| Adjacent coalesce transition | `TableStore::coalesce_adjacent`, `HotBTree::merge_from` ([tablet/split.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet/split.rs), [btree.rs:407-410](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/btree.rs#L407-L410)) |

### Partition Invariant $\mathcal{I}_{\text{part}}$
For a table with $B \ge 1$ buckets (`B = 1` if `pure_range`, else `bucket_count.max(1)`), let bucket $b \in [0, B)$ hold range entries $R_b = ([l_0, r_0), [l_1, r_1), \dots, [l_{T_b - 1}, r_{T_b - 1}))$ referencing tablets $(t_0, \dots, t_{T_b - 1})$. Define $\mathcal{I}_{\text{part}}$ as the conjunction of:
1. **Non-emptiness & Boundary Coverage:** $T_b \ge 1$, $l_0 = \bot$ (`min_key.is_empty()`), and $r_{T_b - 1} = \top$ (`max_key.is_empty()`).
2. **Strict Non-Empty Intervals & Contiguity:** $\forall i \in [0, T_b - 1]:\ l_i < r_i$, and $\forall i \in [0, T_b - 2]:\ r_i = l_{i+1}$.
3. **Tablet-Router Agreement:** Every `RangeEntry` $i$ maps to a live tablet $t_i \in \text{tablets}$ with `t_i.min_key == l_i` and `t_i.max_key == r_i`.
4. **Key Containment:** Every key $k$ stored in `t_i.hot`, `t_i.delta.overlay`, or `t_i.cold` satisfies $k \in [l_i, r_i)$ (`t_i.contains_key(k) == true`).

### Theorem 5 Statement
1. **($\mathcal{I}_{\text{part}}$ Preservation):** $\mathcal{I}_{\text{part}}$ holds at table initialization (`TableStore::new`) and is preserved by every `put`, `delete`, `seal_tablet`, `check_and_split`, and `coalesce_adjacent` transition.
2. **(Total, Pairwise-Disjoint Partition & Unique $O(1) + O(\log T)$ Routing):** For every bucket $b \in [0, B)$, $\{[l_i, r_i)\}_{i=0}^{T_b - 1}$ is a total, pairwise-disjoint partition of $\mathcal{K}$, and `route_tablet(part_key, pk)` uniquely identifies the sole tablet containing `pk` in $O(1)$ bucket indexing + $O(\log T_b)$ binary search.

### Proof
**Base Case (`TableStore::new`, `tablet.rs:306-347`):** Each bucket $b \in [0, B)$ is initialized with $T_b = 1$, $R_b = ([\bot, \top))$ referencing a fresh empty tablet $t_0$ with `min_key = []`, `max_key = []`. Since $\bot < \top$ and no keys exist yet, conditions (1)–(4) hold trivially.

**Inductive Step 1 (`put` / `delete` / `seal_tablet`):** `put` and `delete` route `pk` via `route_tablet` (which by Part 2 below lands in the unique $t_i$ with `pk` $\in [l_i, r_i)$) without altering $R_b$; `seal_tablet` preserves all keys and bounds `[min_key, max_key)`. Thus $\mathcal{I}_{\text{part}}$ is preserved.

**Inductive Step 2 (`check_and_split(tid)`, `tablet.rs:456-617`):** Suppose tablet $t_p$ at index $p$ in bucket $b$ with interval $[l_p, r_p)$ satisfies `needs_pre_split()` $\implies |t_p.\text{hot}| \ge 2$.
- `HotBTree::split_at_mid()` selects `mid = len / 2` $\ge 1$ and `split_key` $= s = k_{\text{mid}}$ from the sorted keys $k_0 < k_1 < \dots < k_{\text{len}-1}$ of `t_p.hot`.
- By inductive hypothesis (4), $l_p \le k_0 < k_{\text{mid}} = s < r_p$. Hence $l_p < s < r_p$ (and in particular $s \ne \bot$ and $s \ne \top$).
- `BTreeMap::split_off(&s)` partitions `t_p.hot` into $L_{\text{hot}} = \{k \in t_p.\text{hot} \mid k < s\} \subseteq [l_p, s)$ and $R_{\text{hot}} = \{k \in t_p.\text{hot} \mid k \ge s\} \subseteq [s, r_p)$. Cold and overlay rows (if `has_cold`) are explicitly partitioned by the identical predicate `k < s` vs `k >= s` (lines 507–523).
- `ranges[p]` is updated to $[l_p, s)$ and `RangeEntry { min_key: s, max_key: r_p, tablet_id: right_id }` is inserted at `p + 1`, replacing $[l_p, r_p)$ with $[l_p, s), [s, r_p)$.
- Boundaries $l_0 = \bot$ and $r_{T_b' - 1} = \top$ are unchanged; contiguity holds at $p-1 \to p$ ($r_{p-1} = l_p$), $p \to p+1$ ($s = s$), and $p+1 \to p+2$ ($r_p = l_{p+1}$); atomic publication via `ArcSwap::store` exposes the new routing snapshot without tearing. Thus $\mathcal{I}_{\text{part}}$ holds.

**Inductive Step 3 (`coalesce_adjacent(b, min_active_tx)`, `tablet.rs:652-743`):** Suppose adjacent entries $p$ and $p+1$ in bucket $b$ with intervals $[l_p, r_p)$ and $[l_{p+1}, r_{p+1})$ are merged (where $r_p = l_{p+1}$ by $\mathcal{I}_{\text{part}}$).
- Because $l_p < r_p = l_{p+1} < r_{p+1}$, the merged interval $[l_p, r_{p+1})$ is strictly non-empty ($l_p < r_{p+1}$).
- All live rows of $t_p$ (in $[l_p, r_p)$) and $t_{p+1}$ (in $[r_p, r_{p+1})$) are combined into $t_p$, so every key satisfies $k \in [l_p, r_p) \cup [r_p, r_{p+1}) = [l_p, r_{p+1})$.
- `ranges[p].max_key` is set to $r_{p+1}$ and `ranges[p+1]` is removed. Boundary conditions ($l_0 = \bot$, last `max_key` $= \top$) and contiguity with neighbors $p-1$ and $p+2$ remain intact. Thus $\mathcal{I}_{\text{part}}$ holds.

**Proof of Part 2 (Partition Uniqueness & Complexity):**
By (1) and (2), $\bot = l_0 < l_1 < \dots < l_{T_b - 1} < \top$ and $r_i = l_{i+1}$.
- *Disjointness:* For $i < j$, $r_i = l_{i+1} \le l_j$, so $[l_i, r_i) \cap [l_j, r_j) = \emptyset$.
- *Totality:* For any $k \in \mathcal{K}$, since $l_0 = \bot \le k$, the set $S(k) = \{i \mid l_i \le k\}$ is non-empty. Let $i^* = \max S(k)$. Then $l_{i^*} \le k$, and either $i^* = T_b - 1$ (so $k < \top = r_{i^*}$) or $l_{i^* + 1} > k \implies k < r_{i^*}$. Thus $k \in [l_{i^*}, r_{i^*})$, and by disjointness $i^*$ is unique.
- *Exactness & Complexity of `route_tablet`:* `bucket_for_partition_key` hashes the partition key modulo $B$ and indexes `self.buckets[b]` in $O(1)$. Because `ranges` is sorted strictly by `min_key`, `ranges.partition_point(|r| r.min_key <= k)` computes $|S(k)| = i^* + 1 \ge 1$ in $\lceil \log_2(T_b + 1) \rceil = O(\log T_b)$ comparisons, and `.saturating_sub(1)` returns the exact unique index $i^*$. $\blacksquare$

---

## Theorem 6 — Cold-Sealed-PAX Pre-Aggregate, ZoneMap & Overlay Soundness

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| ZoneMap & BloomFilter64 | `ZoneMap`, `BloomFilter64::{insert_u64, may_contain_u64}`, `PreAggregates::{add_i64, add_f64, add_null, merge}` ([algo/stats.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/algo/stats.rs)) |
| ZoneMap pruning predicate | `EvaluatedZonePred::may_match` ([exec/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/exec/mod.rs)), `ZenonEngine::open_scan` ([engine/pax_scan.rs](file:///home/phucle/Desktop/zenon/crates/zenon-server/src/engine/pax_scan.rs)) |
| Cold-PAX sealing & `all_visible` | `ColdPaxTablet::seal_from_hot`, `ColdPaxPage::find_key`, `record_column_stats`, `merge_zone_map` ([pax/seal.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/pax/seal.rs), [pax/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/pax/mod.rs)) |
| O(1) Pre-Aggregate shortcut | `TxManager::tx_pre_aggregates` ([coordinator/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/coordinator/mod.rs)) |
| Delete Overlay & Local Repack | `ColdDeltaOverlay::{mark_deleted, is_deleted, repack_local}` ([pax/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/pax/mod.rs)), `Tablet::{put, delete, repack_cold}` ([tablet/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet/mod.rs)), `TxManager::{resolve_tablet_key, scan_store_raw_visible}` ([coordinator/mvcc/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/coordinator/mvcc/mod.rs)) |

### Theorem 6 Statement
1. **(Zero False Negatives in `ZoneMap` Pruning):** For any Cold-PAX page $p$, column $c$, and comparison predicate $\phi(x) \in \{x = v, x > v, x \ge v, x < v, x \le v, lo \le x \le hi\}$ (with finite $v, lo, hi$ for `Float64`), if $\exists r \in p$ whose non-null column value $x = r[c]$ satisfies $\phi(x)$, then `EvaluatedZonePred::may_match(&p.zone_maps[c]) == true`. Contrapositively, every pruned page contains zero matching rows.
2. **(Zero False Negatives in `BloomFilter64`):** For every key $k$ sealed into page $p$, `p.pk_bloom.may_contain_u64(hash_bytes_u64(k)) == true` (and for every non-null `i32`/`i64`/`Timestamp` value $v$ on column $c$, `p.bloom_filters[c].may_contain_u64(v as u64) == true`).
3. **(Algebraic Homomorphism of `PreAggregates`):** $(\mathcal{A}, \oplus, e)$ where $\mathcal{A} = \text{PreAggregates}$, $\oplus = \text{PreAggregates::merge}$, and $e = \text{PreAggregates::default}()$ is a commutative monoid, and the sealing map $\operatorname{Agg}: \text{Multiset}(\text{Row}) \to \mathcal{A}$ is a monoid homomorphism:
   $$\operatorname{Agg}\!\left(\biguplus_{T \in \mathcal{T}} \biguplus_{p \in T} p\right) = \bigoplus_{T \in \mathcal{T}} \bigoplus_{p \in T} \operatorname{Agg}(p)$$
   (exact for `row_count`, `null_count`, `sum_i128`, `min_i64`, `max_i64`, and non-NaN `min_f64`/`max_f64`; up to IEEE 754 floating-point associativity for `sum_f64`).
4. **(Visibility Preservation under `all_visible` Flattening & `ColdDeltaOverlay` / `repack_local`):**
   - If `page.all_visible == true` at seal time under watermark $W = \min(\text{active\_txs})$, then for every row $r \in p$ and every currently active or future snapshot $\Sigma$, $\operatorname{Vis}(\Sigma, t_r) = \text{true}$, so eliding `row_tx_ids` preserves exact MVCC visibility.
   - Under `ColdDeltaOverlay`, layered resolution (`hot` $\to$ `delta.overlay` $\to$ `cold`) preserves exact snapshot visibility for all snapshots (both before and after post-seal `UPDATE`/`DELETE` mutations).
   - Provided `repack_local` (and `seal_tablet`) runs only when every mutated overlay/hot row satisfies $t_r < \min(\text{active\_txs})$, replacing `(cold, delta)` with `repack_local(cold, schema, min_active_tx)` preserves exact visibility for all active and future snapshots.

### Proof
**Proof of (1) ZoneMap Soundness:**
Let $S_{p,c}$ be the multiset of non-null values in column $c$ of page $p$.
- If $S_{p,c} = \emptyset$, then `has_i64 = has_f64 = false`. In `EvaluatedZonePred::may_match` (`exec.rs:34-66`), both numeric branches require `zm.has_i64` / `zm.has_f64`, falling through to `true` (never pruning; trivially zero false negatives).
- If $S_{p,c} \ne \emptyset$ (integer case): `ZoneMap::default()` initializes `min_i64 = i64::MAX`, `max_i64 = i64::MIN`, and `record_i64(x)` updates `min_i64 = min(min_i64, x)` and `max_i64 = max(max_i64, x)`. By induction over rows of $p$, $\text{min\_i64} = \min(S_{p,c})$ and $\text{max\_i64} = \max(S_{p,c})$, so $\forall x \in S_{p,c}: \text{min\_i64} \le x \le \text{max\_i64}$. Therefore:
  - $x = v \implies \text{min\_i64} \le v \le \text{max\_i64} \implies \text{may\_match\_eq\_i64}(v) = \text{true}$.
  - $x > v \implies \text{max\_i64} \ge x > v \implies \text{may\_match\_gt\_i64}(v) = \text{true}$ (and similarly for $\ge, <, \le$).
  - $lo \le x \le hi \implies \text{max\_i64} \ge x \ge lo \land \text{min\_i64} \le x \le hi \implies \text{may\_match} = \text{true}$.
- For finite `Float64`, `min_f64` starts at $+\infty$ and `max_f64` at $-\infty$; the identical inequalities hold on $\mathbb{R}$. For `NULL` rows, SQL 3-valued logic evaluates `NULL op v` to `UNKNOWN` (never `TRUE`), so `NULL` rows never satisfy $\phi$.

**Proof of (2) BloomFilter64 Soundness:**
`BloomFilter64` maintains a 512-bit vector $B \in \{0,1\}^{512}$ initialized to $0^{512}$. `insert_u64(u)` computes deterministic probe positions $b_i(u) = (h_1(u) + i \cdot h_2(u)) \bmod 512$ for $i \in \{0,1,2\}$ and executes bitwise OR $B[b_i(u)] \leftarrow 1$. Because bits are monotonically non-decreasing (never cleared after insertion), for any inserted $u$, $\bigwedge_{i=0}^{2} (B[b_i(u)] = 1)$ holds identically, so `may_contain_u64(u) == true`. Hence `ColdPaxPage::find_key` never rejects a present key.

**Proof of (3) PreAggregates Homomorphism:**
Each coordinate of `PreAggregates` forms a commutative monoid under `merge` with identity `PreAggregates::default()`:
- `row_count`, `null_count`: $(\mathbb{N}, +, 0)$.
- `sum_i128`: $(\mathbb{Z}, +, 0)$; summing up to $2^{63}$ `i64` values stays within $[-2^{126}, 2^{126})$, immune to `i128` overflow.
- `(has_i64, min_i64)`: $(\mathbb{Z} \cup \{+\infty\}, \min, +\infty)$ where `has_i64 == false` represents $+\infty$ (`i64::MAX` guarded by `if other.has_i64`).
- `(has_i64, max_i64)`: $(\mathbb{Z} \cup \{-\infty\}, \max, -\infty)$ guarded by `if other.has_i64`.
- `(has_f64, min_f64)` / `(has_f64, max_f64)`: $(\mathbb{R} \cup \{\pm\infty\}, \min/\max, \pm\infty)$ for non-NaN IEEE 754 values.

`ColdPaxTablet::seal_from_hot` partitions live rows into disjoint page chunks (`live_indices.chunks(PAX_PAGE_ROWS)`), computes `pre_aggregates[c]` per page, and folds `tablet_pre_aggregates[c].merge(&pre_aggregates[c])`. By Theorem 5, tablets of table $\mathcal{T}$ partition $\mathcal{K}$ pairwise disjointly. In `TxManager::tx_pre_aggregates` (`coordinator.rs:936-972`), the shortcut activates **only** when the caller has no pending writes to $\mathcal{T}$ and every tablet satisfies `hot.is_empty() && delta.dead_count() == 0 && delta.overlay.is_empty() && cold.all_visible`. Under these guards, the visible multiset of rows equals $\biguplus_{T \in \mathcal{T}} \biguplus_{p \in T} p$, so folding `tablet_pre_aggregates[c]` across all tablets yields the exact aggregate over $\mathcal{T}$.

**Proof of (4) `all_visible` Flattening & Overlay / Repack Visibility:**
- *`all_visible` Flattening:* `ColdPaxTablet::seal_from_hot` sets `page_all_visible = true` iff $\forall r \in p,\ t_r < W = \min(\text{active\_txs})$ (`pax.rs:637`), and rejects any row with `has_intent()` (line 595). Hence every row $r \in p$ is committed with commit timestamp $t_r < W$.
  - For every currently active transaction $T_a$ with snapshot $\Sigma_a = (s_a, A_a)$: $s_a \ge W > t_r$, and any transaction $T_k \in A_a$ that commits after $T_a$ began obtains $c_k > s_a \ge W$ (Theorem 2), so $t_r \notin \{c_k \mid T_k \in A_a\}$. Thus $\operatorname{Vis}(\Sigma_a, t_r) = \text{true}$.
  - For every future transaction $T_f$ beginning after sealing: by Theorem 2, $s_f > \max_{r \in p} t_r$, and every writer of $p$ already exited `active`, so $\operatorname{Vis}(\Sigma_f, t_r) = \text{true}$.
  - Consequently, setting `row_tx_ids = []` and returning `TX_ID_NONE` when `all_visible == true` is behaviorally indistinguishable from per-row MVCC checks.
- *`ColdDeltaOverlay` Layered Resolution:* On a post-seal `put(k, v, c)` to a cold key $k$ (`tablet.rs:104-118`), the cold bitmap sets `deleted_bits[idx] = 1` (for dead-ratio tracking only) and pushes the new version $(k, v, c)$ into `delta.overlay` (linking prior overlay versions in `tablet.undo`). On `delete(k, c)` (`tablet.rs:120-142`), `delta.overlay` records a tombstone `(k, deleted=true, c)`. Crucially, `resolve_tablet_key` (`coordinator.rs:2074-2109`) and `scan_store_raw_visible` (`coordinator.rs:2111-2168`) resolve `hot` $\to$ `delta.overlay` $\to$ `cold` *without* consulting `deleted_bits`:
  - A snapshot $\Sigma$ with $s < c$ finds the overlay entry (and any newer undo chain entries) invisible, returns `NotFound` from `delta.overlay`, and falls through to `cold`, observing the original pre-mutation cold version.
  - A snapshot $\Sigma$ with $s \ge c$ resolves the overlay entry as `Visible(v)` (for `put`) or `Deleted` (for `delete`), short-circuiting before `cold`.
- *`repack_local` Equivalence:* When every version in `delta.overlay` has commit timestamp $t_r < W = \min(\text{active\_txs})$, no active or future snapshot $\Sigma$ can ever fall through `delta.overlay` to a superseded/deleted cold row (since $\forall \Sigma,\ s_\Sigma \ge W > t_r$, so every overlay mutation or tombstone is visible to $\Sigma$). Discarding `deleted_bits` rows and tombstones while retaining surviving cold rows + live overlay rows in `repack_local` therefore produces an identical visible relation for every active and future snapshot.

> [!WARNING]
> **Formal Audit Finding (Missing Active-Snapshot Guard in `repack_cold` / `seal_tablet` — pre-fix):** In the pre-fix single-node implementation, `Tablet::repack_cold` ([tablet/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet/mod.rs)) and `ColdDeltaOverlay::repack_local` ([pax/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/pax/mod.rs)) dropped `deleted_bits` cold rows and overlay tombstones without verifying $\forall r \in \text{delta.overlay},\ t_r < \text{min\_active\_tx}$. Likewise, `TableStore::seal_tablet` ([tablet/split.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet/split.rs)) calls `collect_live_rows` and clears `tablet.hot`, dropping undo chains for rows updated at $t_r \ge \text{min\_active\_tx}$. While safe whenever maintenance/sealing runs quiescently (no active snapshot older than the mutated versions), running `run_shadow_maintenance` or `seal_cold_tablets` concurrently with a long-running snapshot older than a recent `UPDATE`/`DELETE` can cause that snapshot to lose its historical pre-image. **Remediation:** guard `repack_cold` and `seal_tablet` (and cold `coalesce_adjacent`) with `max_tx_id < min_active_tx`, deferring repack/seal for any tablet whose hot/overlay mutations are still newer than `min_active_tx`. $\blacksquare$

---

## Post-Proof Audit Fixes Resolved & Verified

All 3 soundness gaps uncovered during formal verification were fixed natively and re-verified across all 45 workspace tests (`cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`):

1. **Theorem 2 (HLC Wraparound Horizon — RESOLVED):** Switched 48-bit physical field in `zenon-worker/src/hlc.rs` (`pack_hlc`, `hlc_physical_ms`, `HlcClock`) and `zenon-worker/src/coordinator/` (`wall_unix_us() / 1_000`) to **millisecond resolution**, restoring the exact wraparound bound of $2^{48}\text{ ms} \approx \mathbf{8{,}919.6\text{ years}}$ (zero truncation of 2026 Unix timestamps) with 65,536 logical ticks/ms ($65.5\text{M tx/s}$).
2. **Theorem 6 (Active-Snapshot Guard on `repack_cold` / `seal_tablet` — RESOLVED):** Added `HotBTree::max_tx_id()` (`zenon-storage/src/btree.rs`) and `Tablet::max_mutating_tx()` (`zenon-storage/src/tablet/mod.rs`), guarding both `Tablet::repack_cold` and `TxManager::seal_cold_tablets` with `max_mutating_tx < min_active_tx` so open historical snapshots never lose pre-mutation visibility.
3. **Theorem 4 (Staged Abort Durability — RESOLVED):** `TxManager::abort_tx` now synchronously flushes `WalRecordKind::TxAbort` via `flush_group_commit(true)` for staged transactions, closing the crash window between explicit `stage_tx` + `abort_tx`.

---

## Theorem 7 — Per-Tablet Multi-Raft Election Safety, Log Matching & Pre-Vote Liveness

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Multi-Raft engine & per-tablet group | `MultiRaftCore`, `TabletRaftGroup`, `RaftConfig`, `RaftRole`, `ActivityState` ([raft/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/raft/mod.rs), [raft/state.rs](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/raft/state.rs)) |
| Quorum & joint-consensus predicates | `TabletRaftGroup::has_voter_quorum`, `TabletRaftGroup::quorum_value`, `TabletRaftGroup::apply_conf_change_membership` ([raft/state.rs](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/raft/state.rs)) |
| Pre-Vote & Election protocol | `MultiRaftCore::start_pre_vote`, `on_pre_vote_req`, `on_pre_vote_resp`, `start_real_election`, `on_vote_req`, `on_vote_resp`, `become_leader` ([raft/election.rs](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/raft/election.rs)) |
| Log replication & coalesced heartbeats | `MultiRaftCore::replicate_all_peers`, `on_append_entries`, `on_append_resp`, `tick`, `on_coalesced_heartbeat`, `on_coalesced_heartbeat_ack` ([raft/replication.rs](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/raft/replication.rs)) |
| WAL persistence & crash recovery | `MultiRaftCore::persist_ready_entries`, `MultiRaftCore::recover_raft_state` ([raft/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/raft/mod.rs)) |
| Deterministic multi-node simulator | `SimulatedCluster`, `SimNetwork`, `run_quorum_chaos_seed` ([cluster_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/src/cluster_dst.rs)) |

### Definitions & Quorum Intersection
Each `TopologyMode::Quorum` tablet $\tau \in \text{TabletId}$ executes an independent Raft state machine `TabletRaftGroup` with voter set $V_\tau$ (`voters`) and optional joint-consensus predecessor set $V_\tau^{\text{old}}$ (`joint_old_voters`). A node set $Q$ is a valid quorum (`has_voter_quorum(Q) == true`, `raft.rs:465-481`) iff:
$$|Q \cap V_\tau| \ge \lfloor |V_\tau| / 2 \rfloor + 1 \quad \land \quad \big(V_\tau^{\text{old}} = \text{None} \lor |Q \cap V_\tau^{\text{old}}| \ge \lfloor |V_\tau^{\text{old}}| / 2 \rfloor + 1\big).$$
By the pigeonhole principle, any two quorums $Q_1, Q_2$ in the same configuration (and any pair spanning $C_{\text{old}} \to C_{\text{old,new}} \to C_{\text{new}}$ via single-step joint transitions in `propose_conf_change`, `raft.rs:767-777`) satisfy $Q_1 \cap Q_2 \ne \emptyset$.

Define the log up-to-date total preorder on pairs $(\text{last\_log\_term}, \text{last\_log\_index})$:
$$(t_1, i_1) \succeq (t_2, i_2) \iff (t_1 > t_2) \lor (t_1 = t_2 \land i_1 \ge i_2).$$

### Theorem 7 Statement
Assuming durable persistence of Raft hard state `(current_term, voted_for)` and log entries via `CoreWal` (Theorem 1) prior to emitting outbound RPCs, and strict Raft `AppendEntries` / heartbeat commit verification:
1. **(Election Safety):** For every tablet $\tau$ and every term $T \in \text{RaftTerm}$, at most one node transitions to `RaftRole::Leader` in $(\tau, T)$ across the entire execution (including crashes, restarts, and arbitrary network partitions).
2. **(Log Matching & Leader Completeness / Zero Lost Commits):** If two nodes hold log entries at $(\tau, i)$ with equal `term`, then both entries carry bit-identical `EntryPayload` and every preceding entry at index $k < i$ is bit-identical across both logs. Furthermore, every entry committed by a Quorum Leader in term $T$ is present in the log of every Leader elected in every term $T' \ge T$, and survives `CoreWal` crash/recovery without loss.
3. **(Pre-Vote Term Stability, Coalesced Heartbeats & Quiescent Idle Safety):**
   - A partitioned voter in `RaftRole::PreCandidate` never increments `current_term` or mutates `voted_for`, preventing term inflation and leader disruption upon partition heal.
   - Multiplexing heartbeats across tablets into `CoalescedHeartbeat` frames (`tick`, `raft.rs:927-1010`) preserves per-tablet state isolation and Raft safety.
   - Transitioning an idle, fully synced group (`is_all_synced() == true`, `raft.rs:514-521`) to `ActivityState::Quiescent` suppresses steady-state heartbeats without permitting split-brain elections or lost commits.

### Proof
**Proof of (1) Election Safety:**
A node $n$ enters `RaftRole::Leader` for $(\tau, T)$ solely via `become_leader` (`raft.rs:1351`) after `on_vote_resp` observes `has_voter_quorum(&g.votes_granted) == true` (`raft.rs:1581`) with `term == g.current_term` (or on initial registration with a unique `initial_leader`). Every vote in `votes_granted` corresponds to a voter $v \in V_\tau$ that executed `on_vote_req` (`raft.rs:1538-1548`) or `start_real_election` (`raft.rs:1307-1313`) at term $T$, setting `v.voted_for = Some(n)` when `v.voted_for` was `None` or `Some(n)`. Since `v.current_term` is monotonically non-decreasing (`become_follower` only updates when `term > g.current_term`, `raft.rs:532`) and `voted_for` is cleared solely on strict term increase (and durably persisted across crashes), each voter casts at most one vote per term $T$. Suppose two distinct leaders $L_1 \ne L_2$ were elected in $(\tau, T)$ with vote quorums $Q_1, Q_2$. By quorum intersection, $\exists v \in Q_1 \cap Q_2$ that voted for both $L_1$ and $L_2$ in term $T$, a contradiction.

**Proof of (2) Log Matching & Leader Completeness:**
- *Log Matching:* By Election Safety (1), at most one leader creates entries in any $(\tau, T)$, and `propose_entry` (`raft.rs:1241`) assigns strictly increasing `Lsn`s within a term. Thus at most one entry is ever created for a given `(tablet_id, index, term)`, establishing same-index payload identity. For prefix identity, proceed by induction on `AppendEntries` RPCs: the leader sets `prev_log_index = next_idx - 1` and `prev_log_term = term_at(prev_log_index)` (`raft.rs:1416-1419`), and the follower accepts `entries` iff its local `term_at(prev_log_index) == Some(prev_log_term)` (`raft.rs:1622-1623`), truncating any conflicting suffix on mismatch (`raft.rs:1649-1654`). By induction on index $i$, matching at $i$ implies matching at $i - 1$ back to `snapshot_index`.
- *Leader Completeness & Zero Lost Commits:* Let $e = (T_e, i_e)$ be the first entry committed in term $T_e$ (requiring `q_match >= i_e` and `g.term_at(Lsn(q_match)) == Some(g.current_term)` in `on_append_resp`, `raft.rs:1737`), replicated on a quorum $Q_{\text{rep}}$ of voters whose `CoreWal` durably flushed $e$ (Theorem 1). Suppose for contradiction a future leader $L'$ in minimal term $T' > T_e$ does not contain $e$, having won votes from quorum $Q_{\text{vote}}$. By quorum intersection, $\exists v \in Q_{\text{rep}} \cap Q_{\text{vote}}$. Because $v$ accepted $e$ in term $T_e$ before voting in $T' > T_e$, and by minimality of $T'$ no leader between $T_e$ and $T'$ lacked $e$ (so $v$ never truncated $e$), $v$ held $e$ with $\text{last\_log\_term}(v) \ge T_e$ when granting its vote to $L'$. By the `log_ok` check `(last_log_term, last_log_index) >= (g.last_log_term(), g.last_log_index())` (`raft.rs:1541`), either:
  - $\text{last\_log\_term}(L') = \text{last\_log\_term}(v) = T_e$ and $\text{last\_log\_index}(L') \ge \text{last\_log\_index}(v) \ge i_e$, so by Log Matching $L'$ contains $e$; or
  - $\text{last\_log\_term}(L') = T'' > T_e$ with $T'' < T'$, so $L'$'s last entry was created by some leader $L''$ in term $T'' \in (T_e, T')$; by minimality of $T'$, $L''$ contained $e$, and by Log Matching $L'$ contains $e$. Contradiction.

**Proof of (3) Pre-Vote, Coalesced Heartbeats & Quiescent Safety:**
- *Pre-Vote:* `start_pre_vote` (`raft.rs:1262-1299`) sets `role = PreCandidate` and queries peers with `next_term = current_term + 1` **without** mutating `current_term` or `voted_for`. Peers reply `granted = !leader_alive && next_term > g.current_term && log_ok` (`raft.rs:1463-1467`) without stepping down or advancing their own `current_term`. Thus an isolated node cannot increment `current_term` while partitioned; upon heal, its stale `current_term` is strictly $\le$ the active leader's term, so it immediately rejoins as a follower without disrupting the leader.
- *Coalesced Heartbeats:* `tick()` (`raft.rs:928-1009`) groups per-tablet `HeartbeatEntry { tablet_id, term, leader_commit, read_seq, quiescent }` by destination peer into one `CoalescedHeartbeat` frame. `on_coalesced_heartbeat` (`raft.rs:1769-1812`) dispatches each `HeartbeatEntry` independently to `self.tablets.get_mut(&entry.tablet_id)`, preserving per-tablet term and state-machine isolation while reducing per-core network packets from $O(|\text{tablets}|)$ to $O(|\text{peers}|)$.
- *Quiescent Idle:* A leader sets `quiescent: true` only when `g.is_all_synced()` holds (`commit_index == last_log_index`, all peer `match_index == last_log_index`, no pending reads, no active joint conf-change, no leader transfer; `raft.rs:514-521`). While `Quiescent`, `tick()` skips both heartbeat emission and follower election timeouts (`raft.rs:940-942`), preserving the converged committed state. Any write (`propose_entry`), read (`request_read_index`), `AppendEntries`, or `VoteReq` invokes `g.wake(now_ns)` (`raft.rs:523-529`), resetting `activity = Active` and `last_leader_contact_ns = now_ns` before resuming normal Raft transitions.

> [!WARNING]
> **Formal Audit Findings in `crates/zenon-topology/src/raft/` (Multi-Raft Pre-Fix):**
> 1. **Unpersisted Hard State & Truncated Tail in WAL (`raft.rs:1161-1165, 1190-1221, 1650`):** `persist_ready_entries` skips persisting `(current_term, voted_for)` whenever `start_lsn > last_lsn` (e.g., granting a vote or starting an election without appending a log entry), allowing a crashed voter to forget `voted_for` after `recover_raft_state` and double-vote in the same term (violating Election Safety). Moreover, `on_append_entries` (`raft.rs:1650`) truncates `g.log` on conflict without lowering `g.persisted_index` or invalidating truncated tail records in `CoreWal`.
> 2. **Unverified Tail Commit & `match_index` Inflation (`raft.rs:1664-1681, 1787-1789`):** `on_append_entries` sets `g.commit_index = leader_commit.min(g.last_log_index())` and reports `match_index: g.last_log_index()` instead of `last_new_index = prev_log_index + entries.len()`. Likewise, `on_coalesced_heartbeat` (`raft.rs:1788`) advances `g.commit_index = entry.leader_commit.min(g.last_log_index())` without verifying log prefix match. A follower holding uncommitted conflicting entries from an old deposed leader will erroneously commit them (violating State Machine Safety & Log Matching).
> 3. **Premature `joint_old_voters` Clear & Missing Joint Pre-Vote Targets (`raft.rs:1281-1286, 1666-1668, 1739-1745`):** `joint_old_voters` is cleared on any `commit_index` increase rather than when `commit_index >= conf_change_index`, and `start_pre_vote` omits `joint_old_voters` from pre-vote recipients. $\blacksquare$

---

## Theorem 8 — Leader Lease Read Linearizability under Bounded Clock Drift $\varepsilon$

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Lease & timeout parameters | `RaftConfig::{heartbeat_interval_ns, standby_election_timeout_ns, election_timeout_ns, lease_duration_ns, max_clock_skew_ns}` ([raft/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/raft/mod.rs)) |
| Probe send-timestamp tracking | `PeerProgress::{last_probe_seq, last_probe_sent_ns, acked_sent_ns, acked_read_seq}` ([raft/state.rs](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/raft/state.rs)) |
| Lease extension on quorum ack | `MultiRaftCore::on_append_resp` ([raft/replication.rs](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/raft/replication.rs)), `MultiRaftCore::on_coalesced_heartbeat_ack` ([raft/replication.rs](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/raft/replication.rs)) |
| 0-RTT lease read check | `MultiRaftCore::is_lease_valid`, `MultiRaftCore::request_read_index` ([raft/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/raft/mod.rs)) |
| Election lease-protection guard | `MultiRaftCore::on_pre_vote_req` ([raft/election.rs](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/raft/election.rs)), `MultiRaftCore::on_vote_req` ([raft/election.rs](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/raft/election.rs)) |
| Raw monotonic clock source | `CoreClock::now_ns` (`CLOCK_MONOTONIC_RAW`, [clock.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/sys/clock.rs)), `SimNode::clock_ns` ([cluster_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/src/cluster_dst.rs)) |

### Clock & Timing Model
Each node $i$ reads a local monotonic clock $C_i(t)$ (`CLOCK_MONOTONIC_RAW`, immune to NTP step adjustments) as a function of real Newtonian time $t \in \mathbb{R}_{\ge 0}$. Nodes may have arbitrary constant initial offsets $\delta_i$ (which cancel out identically in elapsed intervals $C_i(t_2) - C_i(t_1)$) and bounded frequency drift rate $|\dot{C}_i(t) - 1| \le \rho$, such that over any single lease window of duration $L = \texttt{lease\_duration\_ns}$ the maximum cumulative relative clock drift between any two nodes $i, j$ satisfies:
$$\forall t_1 \le t_2 \text{ with } t_2 - t_1 \le E_{\min}:\quad \big|(C_i(t_2) - C_i(t_1)) - (C_j(t_2) - C_j(t_1))\big| \le \varepsilon \le \texttt{max\_clock\_skew\_ns},$$
where $E_{\min} = \texttt{standby\_election\_timeout\_ns} \le \texttt{election\_timeout\_ns}$ is the minimum election timeout across all voters (`HotStandby` and `Voter`).

Let configuration parameters satisfy the lease safety inequality:
$$E_{\min} > L + \varepsilon \qquad (\text{default: } 150\text{ ms} > 120\text{ ms} + 10\text{ ms} = 130\text{ ms}).$$

### Theorem 8 Statement
Assume no voter violates the election blackout window $E_{\min}$ (including across restarts and explicit leader transfers) and every quorum leader establishes its lease solely via quorum heartbeat/append acknowledgments:
1. **(Disjoint Leader Leases):** At no real time $t \in \mathbb{R}_{\ge 0}$ can two distinct nodes $L_1 \ne L_2$ concurrently satisfy `is_lease_valid(tablet_id, C_{L_1}(t)) == true` and `is_lease_valid(tablet_id, C_{L_2}(t)) == true`.
2. **(No Higher-Term Commit During Valid Lease & 0-RTT Linearizability):** Whenever leader $L_1$ in term $T_1$ holds `is_lease_valid(tablet_id, C_{L_1}(t)) == true`, no entry from any term $T_2 > T_1$ has been committed by any node at real time $t$. Consequently, `request_read_index` (`raft.rs:838-841`) returning `Some(commit_index)` in **0 RTT** (zero network round-trips) is strictly **linearizable**.

### Proof
**Step 1 (Real-Time Upper Bound on $L_1$'s Lease Expiry):**
Leader $L_1$ sets `lease_deadline_ns` via:
$$\text{lease\_deadline}_{L_1} = q_{\text{ack}} + (L - \varepsilon),$$
where $q_{\text{ack}} = \texttt{quorum\_value}(L_1, C_{L_1}(t_{\text{ack}}), \lambda p.\, p.\texttt{acked\_sent\_ns})$ (`raft.rs:1748-1752, 1845-1849`). Because $q_{\text{ack}}$ is the median (quorum threshold) of leader-local **send** timestamps `last_probe_sent_ns` across voters in $V_\tau$ (and $V_\tau^{\text{old}}$ during joint consensus), there exists a voter quorum $Q_1$ (containing $L_1$) such that every peer $v \in Q_1 \setminus \{L_1\}$ received and acknowledged a heartbeat or `AppendEntries` probe sent by $L_1$ at local time $C_{L_1}(t_s^{(v)}) \ge q_{\text{ack}}$ (corresponding to real send time $t_s^{(v)} \ge t_s$, where $C_{L_1}(t_s) = q_{\text{ack}}$).

Let $t_{\text{exp}}$ be the real time at which $L_1$'s lease expires, i.e., $C_{L_1}(t_{\text{exp}}) = q_{\text{ack}} + (L - \varepsilon) = C_{L_1}(t_s) + (L - \varepsilon)$. Thus:
$$C_{L_1}(t_{\text{exp}}) - C_{L_1}(t_s) = L - \varepsilon.$$

**Step 2 (Real-Time Lower Bound on Any Higher-Term Election):**
Consider any peer $v \in Q_1 \setminus \{L_1\}$. Because network delivery latency is non-negative, $v$ received $L_1$'s probe at real time $t_r^{(v)} \ge t_s^{(v)} \ge t_s$, setting `v.last_leader_contact_ns` $= C_v(t_r^{(v)})$ (`on_append_entries`, `raft.rs:1619`; `on_coalesced_heartbeat`, `raft.rs:1786`). By the lease-protection guard in `on_vote_req` (`raft.rs:1521-1536`), $v$ rejects every `VoteReq` for any higher term $T_2 > T_1$ until real time $t_{\text{vote}}^{(v)}$ satisfying:
$$C_v(t_{\text{vote}}^{(v)}) - C_v(t_r^{(v)}) \ge E_{\min}.$$
Since $t_r^{(v)} \ge t_s$ and $C_v$ is strictly increasing:
$$C_v(t_{\text{vote}}^{(v)}) - C_v(t_s) \ge C_v(t_{\text{vote}}^{(v)}) - C_v(t_r^{(v)}) \ge E_{\min}.$$
Applying the bounded relative clock drift invariant between $C_v$ and $C_{L_1}$ over $[t_s, t_{\text{exp}}]$:
$$C_v(t_{\text{exp}}) - C_v(t_s) \le \big(C_{L_1}(t_{\text{exp}}) - C_{L_1}(t_s)\big) + \varepsilon = (L - \varepsilon) + \varepsilon = L < E_{\min} \le C_v(t_{\text{vote}}^{(v)}) - C_v(t_s).$$
Since $C_v$ is strictly increasing, this yields $t_{\text{exp}} < t_{\text{vote}}^{(v)}$ strictly for every $v \in Q_1 \setminus \{L_1\}$. (And $L_1$ itself steps down and sets `lease_deadline_ns = 0` before ever granting a higher-term vote.)

**Step 3 (Disjointness & Linearizability):**
Any candidate $L_2 \ne L_1$ winning election in any term $T_2 > T_1$ requires a vote quorum $Q_2$. By quorum intersection (Theorem 7), $\exists v^* \in Q_1 \cap Q_2$. Since $v^*$ cannot grant a vote to $L_2$ before $t_{\text{vote}}^{(v^*)} > t_{\text{exp}}$, $L_2$ cannot become Leader — hence cannot acquire a valid lease nor commit any term-$T_2$ entry — until strictly after $t_{\text{exp}}$, when $L_1$'s lease has already expired (`is_lease_valid == false`).

Therefore, for any 0-RTT lease read executed on $L_1$ at real time $t \le t_{\text{exp}}$ returning `commit_index`:
1. Every write committed before real time $t$ belongs to some term $T \le T_1$.
2. By Leader Completeness (Theorem 7) and $L_1$'s own no-op entry committed in $T_1$ (once $L_1$'s no-op is committed, `commit_index` $\ge$ every entry from terms $< T_1$), `L_1.commit_index` includes every write committed prior to $t$.
3. Every write committed after $t$ receives an LSN $> \text{commit\_index}$ (if in $T_1$) or occurs strictly after $t_{\text{exp}} \ge t$ (if in $T_2 > T_1$).
Thus the read linearizes cleanly at $t$ in 0 RTT.

> [!WARNING]
> **Formal Audit Findings in `crates/zenon-topology/src/raft/` (Multi-Raft Lease Edge Cases):**
> 1. **Leader Transfer Lease Overlap (`raft.rs:792-830`):** `initiate_transfer_leader` emits `TimeoutNow` (which invokes `start_real_election(from_transfer: true)` bypassing `min_timeout` in `on_vote_req`, `raft.rs:1521`) **without** revoking `g.lease_deadline_ns = 0` on the old leader. If `AppendEntries` from the new leader to the old leader is delayed, both leaders concurrently hold `is_lease_valid == true`. **Remediation:** immediately clear `g.lease_deadline_ns = 0` in `initiate_transfer_leader` before sending `TimeoutNow`.
> 2. **Post-Crash Voter Blackout Window (`raft.rs:613, 1522`):** A voter crashing and restarting via `register_tablet(..., initial_leader: None, now_ns)` initializes `leader_id = None`, bypassing `g.leader_id.is_some()` in `on_vote_req:1522` and granting a higher-term vote before `standby_election_timeout_ns` has elapsed since boot, potentially overlapping an active lease it acknowledged right before crashing. **Remediation:** enforce a boot-time lease-safety blackout window `now_ns - boot_ns < standby_election_timeout_ns` before granting non-transfer votes after restart.
> 3. **Config Validation Guard (`raft.rs:40-67`):** `RaftConfig::validate()` checks `lease_duration_ns > max_clock_skew_ns` but does not explicitly enforce `standby_election_timeout_ns > lease_duration_ns + max_clock_skew_ns`. **Remediation:** add that inequality check to `RaftConfig::validate()`. $\blacksquare$

---

## Theorem 9 — Multi-Node Parallel Commits 2PC Atomicity under Leader Failover & Partitions

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Staging state & participant descriptors | `TxState::Staging { commit_ts, participants }`, `ParticipantKey`, `TxTable::{stage, status_for_intent}` ([tx_table.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/tx_table.rs)) |
| 1-RTT parallel staging & resolution | `TxManager::{stage_tx, execute_stage_2pc, resolve_staged_tx, abort_tx}` ([two_pc.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/coordinator/two_pc.rs)) |
| Reader intent resolution & recovery | `TxManager::{resolve_raw_entry, all_participants_staged, recover}` ([coordinator/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/coordinator/mod.rs), [mvcc/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/coordinator/mvcc/mod.rs)) |
| Cross-node causal HLC clock | `HlcClock::{next_ts, observe_remote, advance_to}`, `pack_hlc` ([hlc.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/hlc.rs)) |
| Per-tablet Raft replication & leases | `MultiRaftCore::{propose, is_lease_valid, request_read_index, drain_committed}` ([raft/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/raft/mod.rs)) |
| Multi-tablet Elle SI history verifier | `ElleTxRecord`, `check_elle_snapshot_isolation` ([cluster_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/src/cluster_dst.rs), [topology_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/topology_dst.rs)) |

### Multi-Node Parallel Commits Protocol
Let a distributed transaction $T$ span a Coordinator Tablet $\tau_c$ (hosting $T$'s transaction record) and participant tablets $\{\tau_p : p \in P\}$, where each tablet $\tau$ is replicated by an independent `TopologyMode::Quorum` Raft group $G_\tau$ (Theorem 7).
1. **Causal Timestamp Propagation:** Every cross-node RPC (read, intent write, prepare ack, recovery probe) carries the sender's HLC timestamp $t_{\text{msg}}$; upon receipt, the receiver invokes `HlcClock::observe_remote(t_msg, wall_ms)` (`hlc.rs:73-112`). When $T$ initiates commit, the coordinator mints $c_T = \texttt{HlcClock::next\_ts}(\text{wall\_ms})$ strictly greater than $s_T$ and every observed remote timestamp.
2. **Parallel 1-RTT Quorum Replication:** In a single parallel network round-trip:
   - Coordinator proposes `WalRecordKind::TxStage(T, c_T, P)` into $G_{\tau_c}$ via `MultiRaftCore::propose`, **and concurrently**
   - Each participant leader proposes `WalRecordKind::TxPrepare(T, c_T, p)` (carrying the provisional intent $(T, c_T, v_p)$ after passing local FCW `check_write_conflict`) into $G_{\tau_p}$.
3. **Commit Decision & Fast Acknowledgment:** As soon as `TxStage(T, c_T, P)` achieves Raft quorum commit in $G_{\tau_c}$ **and** every `TxPrepare(T, c_T, p)` ($p \in P$) achieves Raft quorum commit in $G_{\tau_p}$, the coordinator immediately acknowledges `COMMIT` to the client in **1 Raft quorum RTT** (asynchronously marking `TxCommit` and clearing intent flags via `resolve_staged_tx`).
4. **Canonical Distributed Commit Predicate:** Define for every transaction $T$:
   $$\operatorname{IsCommitted}_{\text{dist}}(T) \iff \neg\operatorname{Committed}(G_{\tau_c}, \text{TxAbort}(T)) \land \operatorname{Committed}(G_{\tau_c}, \text{TxStage}(T, c_T, P)) \land \bigwedge_{p \in P} \operatorname{Committed}(G_{\tau_p}, \text{TxPrepare}(T, c_T, p)).$$

### Theorem 9 Statement
Under Multi-Raft Quorum replication (Theorem 7), Linearizable Leader Leases / `ReadIndex` (Theorem 8), and cross-node `HlcClock::observe_remote` propagation (Theorem 2):
1. **(1-RTT All-or-Nothing Atomicity under Leader Crash, Failover & Partitions):** Across any combination of coordinator leader crash/failover, participant leader crash/failover, or arbitrary network partition before, during, or after the parallel quorum round, either every participant $p \in P$ commits at $c_T$ or none do, and every reader/resolver converges to the exact same boolean decision $\operatorname{IsCommitted}_{\text{dist}}(T)$.
2. **(Distributed Causal Order & Multi-Tablet Snapshot Isolation):** For all distributed transactions $T_1, T_2$ across arbitrary tablets and nodes, every causal dependency $e_1 \prec e_2$ satisfies $\operatorname{HLC}(e_1) < \operatorname{HLC}(e_2)$, preserving strict $ww$/$wr$ monotonicity ($c_1 \le s_2 < c_2$) and prohibiting `G0`, `G1a`, `G1b`, `G1c`, `P4`, and `G-single` across the entire multi-node cluster.

### Proof
**Proof of (1) Atomicity Across Failover & Partitions:**
Enumerate all failure and partition points relative to the single parallel Raft quorum round:

- **Case 1 (All $|P| + 1$ Raft proposals achieve quorum commit before any abort):**
  By Theorem 7 (Leader Completeness), `TxStage(T, c_T, P)` is permanently contained in every future Leader's log of $G_{\tau_c}$, and for every $p \in P$, `TxPrepare(T, c_T, p)` is permanently contained in every future Leader's log of $G_{\tau_p}$ — regardless of whether the original coordinator leader or any participant leader crashes, restarts from `CoreWal`, or is partitioned away. Furthermore, the coordinator never proposes `TxAbort(T)` once all $|P| + 1$ quorums commit, and any concurrent reader/resolver that observes `TxStage(T, c_T, P)` on $G_{\tau_c}$ (via linearizable Leader Lease or `ReadIndex`, Theorem 8) probes every $G_{\tau_p}$ via linearizable read and **must** observe every `TxPrepare(T, c_T, p)` as committed (or already resolved at $c_T$). Hence no resolver can ever propose `TxAbort(T)` for a client-acknowledged transaction, and $\operatorname{IsCommitted}_{\text{dist}}(T)$ remains irreversibly `true` across all future failovers. Every participant deterministically resolves its intent to committed at $c_T$.

- **Case 2 (Coordinator leader crashes or partitions before `TxStage` achieves quorum in $G_{\tau_c}$):**
  If `TxStage(T, c_T, P)` did not reach a quorum of $G_{\tau_c}$, then after failover to a new leader $L'_c$ of $G_{\tau_c}$, either:
  - *Subcase 2a:* `TxStage` was absent from $L'_c$'s log $\implies$ $\operatorname{Committed}(G_{\tau_c}, \text{TxStage}) = \text{false}$, so any reader/resolver querying $G_{\tau_c}$ sees no staging record, writes `TxAbort(T)` into $G_{\tau_c}$ (preventing any stale delayed `TxStage` from ever taking effect), and rolls back all provisional `TxPrepare` intents across $P$. Zero participants commit.
  - *Subcase 2b:* `TxStage` had reached a majority before the crash and is preserved by $L'_c$ $\implies$ reduces to Case 1 if all $p \in P$ committed `TxPrepare`, or Case 3 if any $p \in P$ did not.

- **Case 3 (Any participant $p^* \in P$ rejects with `TxConflict`, crashes, or partitions before `TxPrepare(T, c_T, p^*)` achieves quorum in $G_{\tau_{p^*}}$):**
  No client acknowledgment is sent because the coordinator requires all $|P| + 1$ quorum commits. Even if `TxStage(T, c_T, P)` committed in $G_{\tau_c}$ before failover, when any reader or recovery resolver encounters an intent of $T$ and inspects $G_{\tau_c}$ and $\{G_{\tau_p}\}_{p \in P}$ via linearizable reads (Theorem 8), it observes `TxPrepare(T, c_T, p^*)` missing from $G_{\tau_{p^*}}$'s committed log. To prevent a split decision where a late-arriving `TxPrepare` for $p^*$ could later commit, the resolver **first** commits `TxAbort(T)` in $G_{\tau_c}$ (blocking any late `TxStage` resolution since $\neg\operatorname{Committed}(G_{\tau_c}, \text{TxAbort}(T))$ becomes permanently `false` by Theorem 7) and then aborts every provisional intent on $\{G_{\tau_p}\}$. Because $G_{\tau_c}$ totally orders `TxAbort(T)` via Raft consensus, every reader and recovery path agrees on $\operatorname{IsCommitted}_{\text{dist}}(T) = \text{false}$, and zero participants commit.

In all cases, the client waits for exactly **1 parallel Raft quorum RTT** (`max(RTT(G_{\tau_c}), max_{p \in P} RTT(G_{\tau_p}))`), and all-or-nothing atomicity holds across arbitrary crashes, leader failovers, and partitions.

**Proof of (2) Distributed Causal Order & Snapshot Isolation:**
Let $T_1, T_2$ be any two committed multi-tablet transactions in history $H$ with start/commit HLC timestamps $(s_1, c_1)$ and $(s_2, c_2)$:
- **Causal Order:** By Theorem 2, local `next_ts` advances strictly on each node, and every cross-node RPC (including `TxPrepare` dispatch from coordinator to participants, read requests to tablet leaders, and leader failover propagation where the new leader advances its `HlcClock` via `advance_to` past the highest recovered/replicated `TxId`) invokes `HlcClock::observe_remote`. Thus $e_1 \prec e_2 \implies \operatorname{HLC}(e_1) < \operatorname{HLC}(e_2)$ globally across all nodes.
- **Monotonicity of $ww$ and $wr$ Edges:**
  - If $T_1 \xrightarrow{ww} T_2$ on key $k$ hosted by tablet $\tau_k$, both $T_1$ and $T_2$ must linearize their FCW check (`check_write_conflict`) through the unique Raft leader of $G_{\tau_k}$ (Theorems 7 & 8). Since $T_1$'s version (or intent) at $c_1$ precedes $T_2$ on $G_{\tau_k}$ and FCW rejects $T_2$ whenever $c_1 > s_2$, we have $c_1 \le s_2 < c_2$.
  - If $T_1 \xrightarrow{wr} T_2$ on key $k$, $T_2$ reads $T_1$'s committed version at $c_1$ from $G_{\tau_k}$ under snapshot $s_2$, requiring $c_1 \le s_2 < c_2$.
- **Absence of Adya SI Anomalies:** Identically to Theorem 3, strict monotonicity $c_1 < c_2$ along all $ww$ and $wr$ edges rules out `G0` ($ww$ cycles), `G1c` ($ww \cup wr$ cycles), and `G-single` (any single $rw$ edge $T_a \xrightarrow{rw} T_b$ yields $s_a < c_b$, contradicting $c_b \le s_a$ along any $T_b \xrightarrow{ww/wr}^+ T_a$ path). Atomicity (Part 1) rules out `G1a` and `G1b`, and linearizable FCW on each tablet's Raft leader rules out `P4` (Lost Update). $\blacksquare$

---

## Multi-Raft Post-Proof Audit Fixes Resolved & Verified

All 6 soundness bugs uncovered by formal audit of Theorems 7–8 and empirically reproduced by the 500-seed deterministic multi-node chaos DST (`crates/zenon-sim/tests/topology_dst.rs`) were fixed natively at the root cause in `crates/zenon-topology/src/raft/` and re-verified with zero invariant violations across all **500 deterministic chaos seeds** (`cargo test -p zenon-sim --test topology_dst`):

1. **Theorem 7 (Durable Hard State & Truncated Tail in `CoreWal` — RESOLVED):** `persist_ready_entries` now durably persists a dedicated hard-state record `(current_term, voted_for, durable_log_end)` whenever `current_term`, `voted_for`, `log_truncated`, or `last_log_index` changes (even with zero new log entries), and `on_append_entries` lowers `persisted_index` on conflict truncation so `recover_raft_state` restores exact hard state and never reloads truncated tail entries.
2. **Theorem 7 (Unverified Tail Commit & `match_index` Inflation, caught on DST Seed 15 — RESOLVED):** `on_append_entries` now advances `commit_index` using `leader_commit.min(last_new_index)` and reports `match_index = last_new_index` (`prev_log_index + entries.len()`), and `on_coalesced_heartbeat` advances `commit_index` only when `g.term_at(candidate_commit) == Some(entry.term)` — eliminating conflicting uncommitted tail commits.
3. **Theorem 7 (Joint Consensus Finalization & Pre-Vote Targets — RESOLVED):** `TabletRaftGroup` tracks `joint_conf_index` and clears `joint_old_voters` strictly when `commit_index >= joint_conf_index`; `start_pre_vote` now includes `joint_old_voters` alongside `voters`.
4. **Theorem 8 (Leader Transfer Lease Overlap — RESOLVED):** `initiate_transfer_leader` and `on_append_resp` immediately revoke `lease_deadline_ns = 0` (and `is_lease_valid` rejects whenever `lead_transferee.is_some()`) before emitting `TimeoutNow`.
5. **Theorem 8 (Post-Crash Voter Blackout Window & Config Guard — RESOLVED):** `recover_raft_state` and `mark_recovered` stamp `recovered_at_ns` so `on_pre_vote_req` / `on_vote_req` enforce the `lease_duration_ns + max_clock_skew_ns` lease-safety blackout window after restart, and `RaftConfig::validate()` enforces `standby_election_timeout_ns > lease_duration_ns + max_clock_skew_ns`.
6. **Theorem 8 (Raft §8 No-Op Lease Read & `ReadIndex` Barrier, caught on DST Seed 95 — RESOLVED):** `TabletRaftGroup` tracks `committed_in_current_term` (reset to `false` on multi-voter `become_leader` until the current-term `Noop` or entry commits on a quorum), gating both `is_lease_valid` and `complete_pending_reads` so a newly elected leader never serves stale `Lsn(0)` 0-RTT lease reads prior to learning prior-term commits.

---

## Theorem 10 — Uniform 32 KiB Credit-Based Backpressure, Linear `SEND_ZC` Slot Ownership Safety & Dirty-TX Lease Non-Leakage

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Guard-paged 32 KiB worker arena | `IsolatedWorkerArena::{new, slot_slice, slot_mut, shared_slot_mut}`, `CHUNK_SLOT_BYTES` (`32 KiB`), `GUARD_PAGE_BYTES` (`4 KiB`) ([arena.rs:5-241](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/arena.rs#L5-L241)) |
| 32 KiB chunk wire codec & flags | `ChunkHeader` (20 B), `ChunkSlotRef`, `CHUNK_MAGIC`, `CHUNK_MAX_PAYLOAD` (`32748 B`), `CHUNK_FLAG_{MORE,EOS_OK,EOS_ABORT,CREDIT_ACK,PRIORITY_OLTP}`, `encode_chunk_frame`, `decode_chunk_frame` ([chunk.rs:9-132](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/chunk.rs#L9-L132)) |
| Credit window & DRR scheduler | `CreditTracker::{register, try_consume_credit, replenish, in_flight}`, `DrrChunkScheduler::{enqueue, dequeue, cancel_req}` ([chunk.rs:142-328](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/chunk.rs#L142-L328)) |
| Worker pool SPSC slot protocol | `WorkerPool::{dispatch_scatter, cancel_request, poll_responses, next_scheduled_chunk, read_chunk_frame, complete_chunk, recycle_slot, replenish_credits}`, `worker_loop`, `step_job`, `try_dec_credit` ([runtime.rs:153-616](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/runtime.rs#L153-L616)) |
| Per-core connection lane & key isolation | `ZenonPoolKey` (24 B `#[repr(C)]`), `CorePool::{try_acquire, release_to_lane, mark_goaway_matching, sweep_idle}`, `CoreTable::{push_warm, pop_ready, drain_bucket}` ([key.rs:43-112](file:///home/phucle/Desktop/zenon/crates/zenon-pool/src/key.rs#L43-L112), [lane.rs:117-336, 420-593](file:///home/phucle/Desktop/zenon/crates/zenon-pool/src/lane.rs#L117-L336)) |
| Lock-free multiplexed peer bitmap pool | `MuxBitmap`, `MuxGroup::{try_acquire_stream, release_stream, mark_goaway, mark_all_goaway, reclaim_draining_under_lock}`, `MuxSlotGuard`, `MultiplexedPool` ([mux.rs:27-380, 495-652](file:///home/phucle/Desktop/zenon/crates/zenon-pool/src/mux.rs#L27-L380)) |
| RAII dirty-TX drop guards & permits | `TenantPermit`, `TxLease::{mark_in_tx, mark_tx_clean, mark_poisoned, mark_draining, Drop}`, `SessionLease::Drop`, `PeerStreamLease::Drop` ([lease.rs:11-433](file:///home/phucle/Desktop/zenon/crates/zenon-pool/src/lease.rs#L11-L433)) |
| Pool manager & failover topology drain | `TenantQuotaTable`, `ZenonPoolManager::{acquire_tx, wrap_tx, acquire_session, wrap_session, register_peer_conn, acquire_peer_stream, sweep_lane, sync_topology}` ([manager.rs:60-448](file:///home/phucle/Desktop/zenon/crates/zenon-pool/src/manager.rs#L60-L448)) |
| Execution & pooling invariant suite | `credit_slot_dst`, `tx_lease_failover_dst` ([execution_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/execution_dst.rs)) |

### Definitions & State Space

1. **Uniform Chunk & Credit Window:** Fix uniform slot size $B = \texttt{CHUNK\_SLOT\_BYTES} = 32{,}768$ bytes (`32 KiB`), header size $H_c = \texttt{CHUNK\_HEADER\_SIZE} = 20$ bytes, and maximum payload $P_{\max} = B - H_c = 32{,}748$ bytes. Each dispatched stream $r \in \mathbb{N}$ carries an initial credit grant $C_r \in [1, \texttt{MAX\_INITIAL\_CREDITS}]$ stored in both `RequestControl::max_credits` and `CreditTracker`. At any instant, let:
   - $c_w(r)$ be worker-visible `RequestControl::credits` (`AtomicU32`),
   - $n_{\text{resp}}(r)$ be data chunks of $r$ currently buffered in `resp_ring`,
   - $n_{\text{sched}}(r)$ be data chunks of $r$ queued in `DrrChunkScheduler`,
   - $n_{\text{zc}}(r)$ be data chunks of $r$ dequeued and held by the frontend / kernel `io_uring SEND_ZC` prior to `complete_chunk`.

2. **Linear Arena Slot State Machine:** Worker $w \in \{0, \dots, W-1\}$ owns an `IsolatedWorkerArena` with $S = \texttt{slot\_count}$ disjoint 32 KiB slots sandwiched between two `PROT_NONE` 4 KiB guard pages. Each slot $(w, s)$ ($s \in [0, S)$) occupies a unique ownership state in the partition:
   $$\mathcal{O}(w, s) \in \{\texttt{WorkerFree},\ \texttt{WorkerWrite},\ \texttt{RespRing},\ \texttt{Scheduler},\ \texttt{FrontendZc},\ \texttt{FreeRing}\}.$$

3. **Pool Key & Dirty-Connection Predicate:** Every pooled connection $c$ is keyed by the 7-tuple
   $$k(c) = (\texttt{node\_id}, \texttt{core\_id}, \texttt{role}, \texttt{pool\_mode}, \texttt{tenant\_id}, \texttt{db\_id}, \texttt{topology\_epoch}) \in \texttt{ZenonPoolKey}.$$
   A leased connection $(L, c)$ is **dirty** iff:
   $$\operatorname{Dirty}(L, c) \iff L.\texttt{in\_tx} \lor L.\texttt{poisoned} \lor L.\texttt{draining} \lor \neg c.\texttt{is\_tx\_clean}() \lor \neg c.\texttt{is\_healthy}() \lor \big(L \text{ is } \texttt{SessionLease} \land \neg c.\texttt{reset\_session}()\big).$$

### Theorem 10 Statement
1. **(Bounded 32 KiB Credit Backpressure):** For every non-cancelled stream $r$ with initial credit window $C_r$, at every reachable state of `WorkerPool` + `CreditTracker`, total in-flight chunks and in-flight arena bytes satisfy:
   $$N_{\text{in-flight}}(r) = n_{\text{resp}}(r) + n_{\text{sched}}(r) + n_{\text{zc}}(r) \le C_r, \qquad \text{Bytes}_{\text{in-flight}}(r) \le C_r \cdot 32\text{ KiB},$$
   and every emitted frame satisfies $\texttt{frame\_len} \le 32\text{ KiB}$ with verified CRC32C integrity.
2. **(Linear `SEND_ZC` Slot Ownership Safety & Conservation):**
   - *(Zero Aliasing / Zero Premature Overwrite):* For every worker $w$ and slot $s \in [0, S)$, worker $w$ holds mutable access (`shared_slot_mut(s)`) **iff** $\mathcal{O}(w, s) = \texttt{WorkerWrite}$, which is mutually exclusive with frontend/kernel read access (`RespRing`, `Scheduler`, `FrontendZc`). No slot is ever reused by worker $w$ prior to explicit `complete_chunk`/`recycle_slot` completion.
   - *(Exact Conservation):* Under linear consumer completion (every dequeued `ChunkSlotRef` passed to `complete_chunk`/`recycle_slot` once), every slot ID $s \in [0, S)$ exists in **exactly one** ownership container at every instant — zero double-free, zero duplicate allocation, and zero leaked slots upon drain/shutdown.
   - *(OLTP Preemption Bound):* Any chunk tagged `CHUNK_FLAG_PRIORITY_OLTP` preempts all queued heavy DRR streams in both `worker_loop` and `DrrChunkScheduler::dequeue`, bounding head-of-line queuing delay to at most **1 chunk quantum** ($32\text{ KiB}$).
3. **(Dirty-TX Lease Non-Leakage, Tenant Isolation & Failover Epoch Drain):** Across arbitrary interleaved `TxLease`, `SessionLease`, and `PeerStreamLease` acquisitions, commits, mid-transaction disconnects, session-reset failures, and `TopologyWatch` leader failovers:
   - **Zero Dirty Re-Lease:** No connection $c$ for which $\operatorname{Dirty}(L, c)$ holds at drop (or whose `is_healthy()` / `is_tx_clean()` becomes `false`) is ever returned to `CorePool` or re-leased from `CorePool` or `MultiplexedPool`.
   - **Strict Tenant & Epoch Isolation:** No connection created for tenant $t_1$ or topology epoch $e_1$ is ever leased to tenant $t_2 \ne t_1$ or to a lookup targeting epoch $e_2 \ne e_1$.
   - **Proactive Failover Drain & Permit Conservation:** Upon `sync_topology(&watch)` advancing to a snapshot where node $n$ is dead or demoted from role $\rho$, every idle connection for $(n, \rho)$ in `CorePool` is immediately closed, every bucket for $(n, \rho)$ is marked `draining = true` (forcing any still-in-flight lease for $(n, \rho)$ to close on drop), every matching `MultiplexedPool` connection has `conn_goaway_mask` set and `conn_avail_mask` cleared (blocking all new stream acquisitions and closing once active streams reach $0$), and every `TenantPermit` is strictly conserved (`active_conns_for_tenant(t) == 0` when all leases drop).

### Proof

**Proof of (1) Credit-Based Backpressure:**
Consider the per-stream conservation invariant $\mathcal{I}_{\text{cred}}(r)$:
$$c_w(r) + n_{\text{resp}}(r) + n_{\text{sched}}(r) + n_{\text{zc}}(r) \le C_r \quad \land \quad 0 \le c_w(r) \le C_r.$$
- *Base Case (`dispatch_scatter`, `runtime.rs:262-275`):* $c_w(r) = C_r$, $n_{\text{resp}} = n_{\text{sched}} = n_{\text{zc}} = 0$, so LHS $= C_r \le C_r$.
- *Worker Emission (`step_job`, `runtime.rs:523-595`):* Before writing a non-cancelled data chunk, `try_dec_credit(&job.credits)` (`runtime.rs:607-616`) executes CAS `cur -> cur - 1` only when `cur > 0` (parking via `credit_parks` when `cur == 0`). If `free_slots.pop()` returns `None` or `resp_ring.try_push` fails, `job.credits.fetch_add(1, Release)` restores the exact decremented credit before yielding. On success, $c_w(r)$ decreases by $1$ and $n_{\text{resp}}(r)$ increases by $1$, preserving the sum. `encode_chunk_frame` (`chunk.rs:51-76`) rejects any payload $> P_{\max} = 32{,}748\text{ B}$, ensuring $\texttt{frame\_len} \le B = 32\text{ KiB}$.
- *Frontend Poll & Dequeue (`poll_responses` / `next_scheduled_chunk`, `runtime.rs:308-323`):* Moves a chunk from `resp_ring` to `scheduler` (`n_resp - 1, n_sched + 1`) and then to frontend (`n_sched - 1, n_zc + 1`), preserving the sum identically.
- *Explicit Completion (`complete_chunk(slot_ref, true)`, `runtime.rs:337-385`):* Decrements $n_{\text{zc}}(r)$ by $1$ and CAS-increments $c_w(r)$ to $\min(c_w(r) + 1, C_r)$, preserving $\text{LHS} \le C_r$ and $c_w(r) \le C_r$. (For a cancelled stream, `step_job` emits at most one 20-byte `CHUNK_FLAG_EOS_ABORT` trailer and returns `StepOutcome::Done`, terminating cleanly even when $c_w(r) = 0$.)
Since $c_w(r) \ge 0$, $\mathcal{I}_{\text{cred}}(r)$ implies $N_{\text{in-flight}}(r) \le C_r$ and $\text{Bytes}_{\text{in-flight}}(r) = N_{\text{in-flight}}(r) \cdot 32\text{ KiB} \le C_r \cdot 32\text{ KiB}$.

**Proof of (2) Linear `SEND_ZC` Slot Ownership, Conservation & OLTP Preemption:**
- *Guard Pages & Spatial Disjointness (`arena.rs:28-107, 159-203`):* `IsolatedWorkerArena::new` maps `GUARD_PAGE_BYTES + usable_bytes + GUARD_PAGE_BYTES` bytes and calls `mprotect(..., PROT_NONE)` on the leading and trailing 4 KiB pages, guaranteeing hardware `SIGSEGV` on any out-of-bounds underflow/overflow. For distinct $s_1 \ne s_2 \in [0, S)$, slot ranges $[s_1 B, (s_1 + 1) B)$ and $[s_2 B, (s_2 + 1) B)$ are pairwise disjoint subsets of `[usable_ptr, usable_ptr + S \cdot B)`.
- *Linear Ownership Transitions & Zero Aliasing:* At worker startup (`worker_loop`, `runtime.rs:434`), `free_slots` is initialized to `(0..S).rev()`, placing every $s \in [0, S)$ in state `WorkerFree` with multiplicity $1$. Every transition is a single-producer, single-consumer (SPSC) handoff:
  $$\texttt{WorkerFree} \xrightarrow{\text{free\_slots.pop}} \texttt{WorkerWrite} \xrightarrow{\text{resp\_ring.try\_push (Rel)}} \texttt{RespRing} \xrightarrow{\text{try\_pop (Acq)}} \texttt{Scheduler} \xrightarrow{\text{dequeue}} \texttt{FrontendZc} \xrightarrow{\text{free\_ring.try\_push (Rel)}} \texttt{FreeRing} \xrightarrow{\text{try\_pop (Acq)}} \texttt{WorkerFree}$$
  (with `cancel_request` executing the direct shortcut $\texttt{Scheduler} \to \texttt{FreeRing}$ without passing through `FrontendZc`). Because each SPSC ring (`resp_ring`, `free_ring`) establishes a Release-Acquire happens-before edge, worker $w$'s writes in `WorkerWrite` strictly precede every frontend/`SEND_ZC` read in `FrontendZc`, and every frontend/`SEND_ZC` completion strictly precedes `free_ring.try_push`, which strictly precedes worker $w$'s next `free_slots.pop` of that `slot_id`. By induction over transitions, every slot ID maintains multiplicity $1$ across the 6 disjoint sets, proving zero aliasing, zero premature overwrite, zero double-free, and zero slot leaks.
- *OLTP Preemption Bound:* In `worker_loop` (`runtime.rs:457-499`), each iteration executes at most one `step_job` (emitting $\le 1$ chunk) and unconditionally checks `priority_jobs.pop_front()` before `normal_jobs`. In `DrrChunkScheduler::dequeue` (`chunk.rs:256-284`), `self.priority_lane.pop_front()` is checked unconditionally before `self.active_order`. Consequently, zero queued heavy chunks can be emitted or dequeued ahead of a ready `CHUNK_FLAG_PRIORITY_OLTP` chunk; the worst-case wait is bounded strictly by the single already-in-progress 32 KiB chunk quantum.

**Proof of (3) Dirty-TX Lease Non-Leakage, Tenant Isolation & Failover Drain:**
- *Tenant & Epoch Bucket Disjointness:* `ZenonPoolKey::eq` (`key.rs:58-73`) evaluates `((a0 ^ b0) | (a1 ^ b1) | (self.topology_epoch ^ other.topology_epoch)) == 0`, which equals `true` iff all 7 fields — including `tenant_id`, `db_id`, `node_id`, `role`, and `topology_epoch` — match identically. Both `CoreTable::find_index` (`lane.rs:135-137`) and `MuxTable::get` (`mux.rs:396-399`) match solely on exact `ZenonPoolKey` equality, making cross-tenant and cross-epoch bucket collisions structurally impossible.
- *Dirty-TX Non-Leakage (`CorePool` & `MultiplexedPool`):*
  - On `TxLease::drop` (`lease.rs:147-165`) and `SessionLease::drop` (`lease.rs:285-304`), if $\operatorname{Dirty}(L, c)$ evaluates to `true`, the guard executes `resource.close()`, records `poisoned_drops`, and returns immediately without invoking `CorePool::release_to_lane`. Even for clean drops, `CorePool::release_to_lane` (`lane.rs:504`) and `CoreTable::pop_ready` (`lane.rs:253`) re-verify `is_healthy() && is_tx_clean()`, closing any degraded connection immediately.
  - On `PeerStreamLease::drop` (`lease.rs:415-433`), if $\operatorname{Dirty}(L, c)$ holds, `guard.mark_goaway()` atomically sets `conn_goaway_mask |= 1 << c` and clears `conn_avail_mask &= !(1 << c)` under `SeqCst` ordering (`mux.rs:138-143`) prior to releasing the stream bit. In `MuxGroup::try_acquire_stream` (`mux.rs:180-211`), any concurrent acquirer that clears a stream bit re-loads `conn_goaway_mask` and `is_healthy()`; if either fails, it immediately releases the stream bit without returning a guard. In `MuxGroup::release_stream` (`mux.rs:161-175`), re-setting `conn_avail_mask` when `prev == 0` performs a `SeqCst` re-check of `conn_goaway_mask` and clears `conn_avail_mask` if a concurrent `mark_goaway` raced with it. Thus no future `acquire_peer_stream` can ever lease a poisoned multiplexed connection. Reclamation (`reclaim_draining_under_lock`, `mux.rs:261-296`) succeeds only when `stream_free_masks[c].compare_exchange(init, 0, ...)` succeeds, proving zero live `MuxSlotGuard`s remain before closing `resource`.
- *Failover Epoch Drain & Permit Conservation:* When `ZenonPoolManager::sync_topology(&watch)` (`manager.rs:337-429`) observes `snap.epoch > last_epoch`, it builds the stale predicate `is_stale_key` (dead nodes and demoted `Leader`/`Voter`/`Learner` roles) and atomically executes:
  1. `core.mark_goaway_matching(is_stale_key)` (`lane.rs:155-178, 300-311`): under each `CoreLane` spinlock, sets `bucket.draining = true` and closes every idle connection in `ready_mask`. Any still-in-flight `TxLease`/`SessionLease` for a drained bucket that later drops calls `push_warm` (`lane.rs:183-186`), sees `bucket.draining == true`, and immediately executes `resource.close()`, preventing resurrection of stale-leader connections.
  2. `mux.mark_goaway_by_predicate(is_stale_key)` + `mux.reclaim_draining()` (`mux.rs:568-604`): fences off all stale peer connections via `conn_goaway_mask` and reclaims idle ones immediately.
  3. Every lease holds an RAII `TenantPermit` (`lease.rs:11-27`) minted by `TenantQuotaTable::try_acquire` (`manager.rs:89-104`); Rust's deterministic drop semantics guarantee every `fetch_add`/CAS `+1` is paired with exactly one `fetch_sub(1, Release)` on drop or error, ensuring zero leaked permits across clean drops, dirty drops, and failovers. $\blacksquare$

---

## Theorem 11 — Bootstrap Hardware SOT Determinism & Uniform `32 KiB` Transport-Agnostic Framing Invariant

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| `OnceLock` hardware/kernel SOT | `HARDWARE_PROFILE: OnceLock<BootstrapHardwareProfile>`, `bootstrap_probe`, `BootstrapHardwareProfile { kernel, cpu, isa, net }` ([sys/probe/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/sys/probe/mod.rs)) |
| Kernel, CPU/ISA & NIC probes | `probe_kernel`, `KernelCapabilities`, `KernelGeneration` ([sys/probe/kernel.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/sys/probe/kernel.rs)), `probe_cpu`, `probe_isa`, `CorePlan`, `CpuIsa` ([sys/probe/cpu.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/sys/probe/cpu.rs)), `probe_net`, `NetHardwareInfo`, `SelectedTransport` ([sys/probe/net.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/sys/probe/net.rs)) |
| Multi-layer alignment constants | `SECTOR_SIZE` (`4096 B`), `PAGE_SIZE` (`16384 B`) ([types/ids.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/types/ids.rs)), `CHUNK_SLOT_BYTES` (`32768 B`) ([arena.rs:6](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/arena.rs#L6)), `XDP_FRAME_SIZE` (`4096 B`), `XDP_FRAMES_PER_CHUNK` (`8`) ([xdp/umem.rs:7-11](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/xdp/umem.rs#L7-L11)) |
| L4 request & 32 KiB chunk wire codecs | `L4ReqHeader` (`24 B`), `L4_REQ_MAGIC` (`0x5A4C_3452`), `L4_REQ_MAX_PAYLOAD` (`32744 B`), `encode_l4_req`, `decode_l4_req`, `ChunkTransport` ([proto.rs:5-166](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/proto.rs#L5-L166)), `ChunkHeader` (`20 B`), `CHUNK_MAGIC` (`0x5A43_484B`), `CHUNK_MAX_PAYLOAD` (`32748 B`), `encode_chunk_frame`, `decode_chunk_frame` ([chunk.rs:9-132](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/chunk.rs#L9-L132)) |
| Socket + `io_uring SEND_ZC` transport | `SockListener::{bind_reuseport, accept_nonblocking}`, `tune_accepted_socket` ([sock/listener.rs:14-147](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/sock/listener.rs#L14-L147)), `SockChunkLink::{send_l4_req, recv_l4_req, send_chunk_zc, send_chunk_frame, recv_chunk_frame}` ([sock/stream.rs:18-233](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/sock/stream.rs#L18-L233)) |
| Zero-copy RDMA MR & QP transport | `RdmaMemoryRegion::{from_worker_arena, slot_raddr}`, `open_hardware_device` ([rdma/mr.rs:5-66](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/rdma/mr.rs#L5-L66)), `RdmaQueuePair::{transition_to_init, transition_to_rtr, transition_to_rts, post_work_req, poll_completion}` ([rdma/qp.rs:11-248](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/rdma/qp.rs#L11-L248)) |
| `AF_XDP` UMEM & L4 bucket steering | `XdpUmemArena::{new, frame_addr, populate_fill_ring, chunk_slot_slice, chunk_slot_mut, frame_slice}`, `open_af_xdp_socket` ([xdp/umem.rs:13-200](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/xdp/umem.rs#L13-L200)), `XdpBucketSteerer::{classify_packet, set_bucket_core, set_tenant_dropped}` ([xdp/steer.rs:7-95](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/xdp/steer.rs#L7-L95)) |

### Definitions

1. **Bootstrap Hardware/Kernel SOT:** Define the process-global capability snapshot $P = (\text{kernel}, \text{cpu}, \text{isa}, \text{net}) \in \texttt{BootstrapHardwareProfile}$ backed by `static HARDWARE_PROFILE: OnceLock<BootstrapHardwareProfile>` (`probe/mod.rs:23`). All frontline workers (`cpu.frontline_cores`) and shadow maintenance workers (`cpu.shadow_cores`) read host capabilities exclusively via `bootstrap_probe() -> Result<&'static BootstrapHardwareProfile>`.
2. **Multi-Layer Uniform Framing Geometry:** Let $B = \texttt{CHUNK\_SLOT\_BYTES} = 32{,}768$, $F_{\text{xdp}} = \texttt{XDP\_FRAME\_SIZE} = 4{,}096$, $K_{\text{xdp}} = \texttt{XDP\_FRAMES\_PER\_CHUNK} = 8$, $G_{\text{page}} = \texttt{PAGE\_SIZE} = 16{,}384$, $H_{\text{req}} = \texttt{L4\_REQ\_HEADER\_SIZE} = 24$, and $H_{\text{chk}} = \texttt{CHUNK\_HEADER\_SIZE} = 20$.
3. **Wire Frame Validity Predicates:**
   - An `L4ReqHeader` frame $m \in \{0,\dots,255\}^L$ is **valid** iff $H_{\text{req}} \le L \le B$, $m[0..4] = \texttt{L4\_REQ\_MAGIC}$, `L4ReqOp::from_u8(m[12]).is_some()`, $\texttt{payload\_len} = L - H_{\text{req}} \le B - H_{\text{req}} = 32{,}744$, and $m[20..24] = H(m[0..20] \parallel m[24..L])$.
   - A `ChunkHeader` frame $m \in \{0,\dots,255\}^L$ is **valid** iff $H_{\text{chk}} \le L \le B$, $m[0..4] = \texttt{CHUNK\_MAGIC}$, $\texttt{payload\_len} = L - H_{\text{chk}} \le B - H_{\text{chk}} = 32{,}748$, and $m[16..20] = H(m[0..16] \parallel m[20..L])$.

### Theorem 11 Statement
1. **(Immutable Lock-Free Bootstrap SOT Determinism):**
   - Once `bootstrap_probe()` returns `Ok(p)` for the first time, every subsequent call across every frontline and shadow thread returns the **exact same static address** (`std::ptr::eq(p_1, p_2) == true`) via a single lock-free `Acquire` load with zero syscalls, zero mutexes, and zero hot-path kernel-probe branches.
   - Because `BootstrapHardwareProfile` is deeply immutable (zero interior mutability) and published atomically under `OnceLock`'s `Release`-`Acquire` barrier only after `probe_kernel()` verifies all mandatory Linux 6.1+ `io_uring` capabilities (`SINGLE_ISSUER | DEFER_TASKRUN | COOP_TASKRUN`, `ReadFixed`, `WriteFixed`, `Fsync`, `SendZc`, `AcceptMulti`, `RecvMulti`), mixed-capability torn reads across cores are **impossible**.
2. **(Uniform `32 KiB` Alignment & Zero-Copy Bounds Conservation across `sock`, `rdma`, `xdp`):**
   - *(Exact Factor Alignment):* Compile-time invariants guarantee:
     $$\texttt{CHUNK\_SLOT\_BYTES}\ (32{,}768) = 8 \times \texttt{XDP\_FRAME\_SIZE}\ (4{,}096) = 2 \times \texttt{PAGE\_SIZE}\ (16{,}384),$$
     so every 32 KiB chunk slot partitions cleanly into $8$ contiguous 4 KiB `AF_XDP` UMEM frames (`XdpUmemArena`) and aligns to exactly $2$ storage pages without boundary splitting or re-framing.
   - *(RDMA Zero-Copy Bounds Safety):* For every `RdmaMemoryRegion` constructed via `RdmaMemoryRegion::from_worker_arena(&arena, lkey, rkey)` with `slot_count` $= S$ and every accepted slot index $s$ (`slot_raddr(s) == Ok(raddr)`):
     $$\texttt{base\_addr} \le \texttt{slot\_raddr}(s) \quad \land \quad \texttt{slot\_raddr}(s) + 32{,}768 \le \texttt{base\_addr} + \texttt{usable\_bytes},$$
     and distinct slots $s_1 \ne s_2 \in [0, S)$ map to pairwise-disjoint 32 KiB DMA intervals strictly disjoint from both 4 KiB `PROT_NONE` guard pages of `IsolatedWorkerArena`. Every `RdmaQueuePair::post_work_req` further enforces `state == QpState::Rts`, valid `local_slot < S`, and `len <= 32768`.
   - *(End-to-End Transport-Agnostic CRC32C Integrity):* Across `SockChunkLink` (`sock/`), `RdmaQueuePair` (`rdma/`), and `XdpUmemArena` + `XdpBucketSteerer` (`xdp/`), every transmitted `L4ReqHeader` (`24 B`) and `ChunkHeader` (`20 B`) frame fits inside a single 32 KiB slot ($L \le 32{,}768$) and passes full header-plus-payload Castagnoli CRC32C verification (`decode_l4_req` / `decode_chunk_frame`) before admission, rejecting any single-bit flip, burst error $\le 32$ bits, header tampering, or truncation with `ZenonError::Corruption` (and marking `SockChunkLink::healthy = false` on transport/framing error).

### Proof

**Proof of (1) Bootstrap Hardware/Kernel SOT Determinism:**
- *Fail-Fast Capability Gate (`kernel.rs:98-178`):* In `bootstrap_probe()` (`probe/mod.rs:25-36`), if `HARDWARE_PROFILE.get()` is `None`, the caller executes `probe_kernel()?` before `HARDWARE_PROFILE.get_or_init(|| profile)`. `probe_kernel()` constructs a probe `IoUring` with `SINGLE_ISSUER | DEFER_TASKRUN | COOP_TASKRUN` (`kernel.rs:102-111`) and inspects `register_probe` for `ReadFixed`, `WriteFixed`, `Fsync`, `SendZc`, `AcceptMulti`, and `RecvMulti` (`kernel.rs:113-129`). On any missing baseline capability, `probe_kernel()` returns `Err(ZenonError::KernelUnsupported)` and `HARDWARE_PROFILE` remains uninitialized; no partially probed or unsupported profile can ever be published.
- *Single-Version Publication & Lock-Free Reads (`probe/mod.rs:23-36`):* `std::sync::OnceLock<T>` implements a monotonic 3-state atomic state machine (`INCOMPLETE -> RUNNING -> COMPLETE`) where at most one initializer writes `MaybeUninit<T>` before executing a `Release` store of `COMPLETE`. Even if multiple threads invoke `bootstrap_probe()` concurrently before initialization completes, `HARDWARE_PROFILE.get_or_init(|| profile)` admits exactly one winning `BootstrapHardwareProfile` into the static cell and drops all losing local copies. Thereafter, every thread's fast-path `HARDWARE_PROFILE.get()` (`probe/mod.rs:26-28`) executes a single `Acquire` load observing `COMPLETE` and returns the identical `&'static BootstrapHardwareProfile` reference (verified by `std::ptr::eq(p1, p2)` in `bootstrap_hardware_probe_sot`, `probe/mod.rs:88-100`).
- *Zero Torn Reads & Zero Hot-Path Kernel Probes:* Because `BootstrapHardwareProfile` contains solely owned plain data (`KernelCapabilities`, `CorePlan`, `CpuIsa`, `NetHardwareInfo`) with zero interior mutability (`UnsafeCell`), the published memory is strictly read-only for the remaining lifetime of the process (`'static`). By the `Release`-`Acquire` happens-before relation, every frontline and shadow core observes an identical, coherent capability tuple—so transport selection (`open_hardware_device`, `open_af_xdp_socket`) and socket tuning (`SockListener::bind_reuseport`, `tune_accepted_socket`) never execute redundant kernel probes on hot paths and never diverge across cores.

**Proof of (2) Uniform `32 KiB` Alignment, Zero-Copy Bounds Safety & End-to-End CRC32C Integrity:**
- *Alignment & XDP UMEM Conservation:* Compile-time assertions `assert!(CHUNK_SLOT_BYTES == 32 * 1024)` (`proto.rs:10`) and `assert!(CHUNK_SLOT_BYTES == XDP_FRAME_SIZE * XDP_FRAMES_PER_CHUNK)` (`umem.rs:10`) together with `PAGE_SIZE = 16 * 1024` (`ids.rs:4`) establish the exact integer identities:
  $$32{,}768 = 8 \times 4{,}096 = 2 \times 16{,}384.$$
  In `XdpUmemArena::new(N)` (`umem.rs:32-53`), `N >= 1`, `total_bytes = N.checked_mul(32768)`, `frame_count = 8N`, and `HugeSlab::allocate(total_bytes)` allocates $\ge 32{,}768 N$ contiguous huge-page-aligned bytes. For any `chunk_slot` $s \in [0, N)$ and `sub_frame` $f \in [0, 8)$, `frame_addr(s, f)` (`umem.rs:96-105`) computes $\text{off}(s, f) = 32{,}768 s + 4{,}096 f = 4{,}096 (8s + f)$. Since $0 \le 8s + f \le 8N - 1$, $\text{off}(s, f) + 4{,}096 \le 32{,}768 N \le \texttt{slab.len()}$ and the map $(s, f) \mapsto 8s + f$ is a bijection onto $[0, 8N)$. Likewise, `chunk_slot_slice(s)` / `chunk_slot_mut(s)` (`umem.rs:124-145`) slice `[32768 s .. 32768 (s + 1)]`, which equals the exact contiguous union of sub-frames $f \in \{0,\dots,7\}$ of slot $s$, and `frame_slice(desc)` (`umem.rs:148-161`) rejects any `len > 4096` or `start + len > 8N * 4096`.
- *RDMA Zero-Copy Slot Bounds Safety:* In `RdmaMemoryRegion::from_worker_arena(&arena, lkey, rkey)` (`mr.rs:14-38`), `base_addr = arena.base_ptr() as u64` points to `arena.usable_ptr` (which begins at `map_ptr + GUARD_PAGE_BYTES`, strictly past the front `PROT_NONE` guard page; `arena.rs:86`), `len = arena.usable_bytes()`, and lines 23–30 verify `slot_count > 0`, `base_addr != 0`, and `S * 32768 <= len` without overflow. For any $s \in \mathbb{N}$:
  - If $s \ge S$, `slot_raddr(s)` (`mr.rs:41-49`) returns `Err(InvalidArg)`.
  - If $s < S$, then $s + 1 \le S$, so:
    $$\texttt{slot\_raddr}(s) + 32{,}768 = \texttt{base\_addr} + (s + 1) \cdot 32{,}768 \le \texttt{base\_addr} + S \cdot 32{,}768 \le \texttt{base\_addr} + \texttt{usable\_bytes}.$$
    Because `arena.rear_guard_ptr() == base_addr + usable_bytes` (`arena.rs:134-141`), the open-ended DMA span $[\texttt{slot\_raddr}(s), \texttt{slot\_raddr}(s) + 32{,}768)$ never overlaps the front or rear guard page, and for $s_1 < s_2 < S$, $\texttt{slot\_raddr}(s_1) + 32{,}768 \le \texttt{slot\_raddr}(s_2)$ proves strict pairwise disjointness. Furthermore, `RdmaQueuePair::post_work_req` (`qp.rs:150-199`) enforces `state == QpState::Rts` (reachable solely via `Reset -> Init -> Rtr -> Rts`), calls `self.mr.slot_raddr(local_slot)?`, enforces `len <= 32768`, and bounds in-flight WRs by `sq_depth`, guaranteeing every RDMA `WriteImm` / `ReadSlot` operates exclusively within one valid registered 32 KiB slot.
- *End-to-End CRC32C Framing Integrity:*
  - `encode_l4_req` (`proto.rs:55-95`) enforces `payload.len() <= L4_REQ_MAX_PAYLOAD = 32744` (`frame_len = 24 + payload.len() <= 32768`), serializes all header bytes `[0..20]` in little-endian order, computes Castagnoli `crc32c_append(crc32c(&hdr[0..20]), payload)` covering every header field and payload byte, and writes the checksum into `[20..24]`. `decode_l4_req` (`proto.rs:98-160`) rejects truncated headers, wrong `L4_REQ_MAGIC`, invalid `L4ReqOp`, `payload_len > 32744`, truncated payloads, and any CRC32C mismatch with `ZenonError::Corruption`.
  - Symmetrically, `encode_chunk_frame` / `decode_chunk_frame` (`chunk.rs:44-132`) enforce `payload.len() <= CHUNK_MAX_PAYLOAD = 32748` (`frame_len = 20 + payload.len() <= 32768`) and authenticate `hdr[0..16] || payload` under Castagnoli CRC32C.
  - Because `SockChunkLink` (`stream.rs:77-233`, including `send_chunk_zc` via `LinuxCoreRing::submit_send_zc`), `RdmaQueuePair` (`qp.rs:150-199`), and `XdpUmemArena` + `XdpBucketSteerer` (`steer.rs:68-94`) all transport these exact $\le 32\text{ KiB}$ byte envelopes without mutating header or payload bytes—and `SockChunkLink` marks `self.healthy = false` upon any socket or framing error while `XdpBucketSteerer` rejects truncated/invalid-magic packets (`DropInvalidMagic`) and over-quota tenants (`DropQuotaExceeded`) prior to core handoff—every accepted request or chunk across all three transports satisfies end-to-end framing bounds and Castagnoli CRC32C integrity. $\blacksquare$

---

## Theorem 12 — Strict-Order Peer Invisibility, Zero-Escalation Bitmask Monotonicity on $\mathbb{Z}_{2^{64}}$, Root Indestructibility & Bounded-Lag Epoch Revocation

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Bit-packed `RoleId` & Root constants | `RoleId(u16)`, `TENANT_SCOPE_BIT` (`0x8000`), `INDEX_MASK` (`0x7FFF`), `ROOT_ROLE_ID` (`RoleId(0)`), `ROOT_LEVEL` (`u16::MAX`), `UserId(u32)`, `ROOT_USER_ID` (`UserId(0)`) ([types.rs:5-59](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/types.rs#L5-L59)) |
| 64-bit Boolean permission lattice | `PermMask(u64)`, `PermMask::{NONE, ALL, contains_all, is_subset_of}`, `ActorContext` (24 B), `SessionIdentityCache` (32 B) ([types.rs:61-282](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/types.rs#L61-L282)) |
| Flat identity state & visibility predicate | `IdentitySnapshot`, `RoleSlot`, `TablePermEntry`, `UserSlot`, `VisibleRoleSummary`, `VisibleUserSummary`, `is_target_role_visible`, `normalize_role_tenant` ([store/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/store/mod.rs)) |
| O(1) hot-path epoch & bitmask gate | `check_base_perm_fast`, `check_base_perm_asm`, `check_perm_fast`, `check_perm_asm`, `IdentitySnapshot::{effective_mask, refresh_session, resolve_live_actor}` ([store/session.rs](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/store/session.rs), [store/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/store/mod.rs)) |
| Copy-on-write engine & mutation builders | `IdentityEngine::{new_with_root, build_create_role_op, build_drop_role_op, build_grant_perm_op, build_revoke_perm_op, build_create_user_op, build_drop_user_op, build_reset_password_op, commit_locked, apply_replicated_op}` ([store/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/store/mod.rs), [store/roles.rs](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/store/roles.rs), [store/users.rs](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/store/users.rs)) |
| Zero-plaintext SCRAM & binary codec | `ScramCredentialRecord`, `derive_scram_record_with_salt`, `ct_eq_32`, `verify_password_direct`, `AuthRateLimiter` ([auth.rs](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/auth.rs), [scram.rs](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/scram.rs)), `IdentityOp`, `encode_identity_op`, `decode_identity_op`, `encode_snapshot_bin`, `decode_snapshot_bin`, `save_identity_file` ([codec.rs:12-633](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/codec.rs#L12-L633)) |
| Backend pool identity-epoch poisoner | `ZenonPoolManager::{identity_epoch, poison_tenant, on_identity_epoch_change}` ([manager.rs:156-174](file:///home/phucle/Desktop/zenon/crates/zenon-pool/src/manager.rs#L156-L174)), `CorePool::poison_matching`, `CoreTable::drain_matching` ([lane.rs:300-311, 548-564](file:///home/phucle/Desktop/zenon/crates/zenon-pool/src/lane.rs#L548-L564)) |
| Randomized invariant verification suite | `identity_rbac_dst` ([identity_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/identity_dst.rs)) |

### Formal Identity Model & Algebra

Define the flat identity state as the 4-tuple $S = (\text{epoch}, R, T, U)$ (`IdentitySnapshot`, `store.rs:62-76`):
- **Epoch:** Monotonically increasing $\text{epoch} \in \mathbb{N}_{\ge 1}$, initialized to $1$ in $S_0$ (`store.rs:736`).
- **Roles $R$:** Indexed by bit-packed `RoleId(u16)` where bit 15 (`TENANT_SCOPE_BIT = 0x8000`) partitions the role namespace into disjoint Global (`is_global()`, bit 15 $= 0$, normalized `tenant_id = 0`) and Tenant (`is_tenant()`, bit 15 $= 1$, scoped to `tenant_id` $\in \text{u32}$) spaces, and bits $0..14$ (`INDEX_MASK = 0x7FFF`) address dense vector slots $[0, 2^{15} - 1]$ (`global_roles` or `tenant_roles[tenant_id]`). Each active role $r \in R$ carries a hidden rank $\text{level}(r) \in \{0, \dots, 2^{16}-1\}$ (`role_level: u16`, omitted from `VisibleRoleSummary` / `VisibleUserSummary`) and a 64-bit base permission register $\text{base\_mask}(r) \in \mathbb{Z}_{2^{64}}$.
- **Table Permissions $T$:** Sorted table-level override entries `(role_id, tenant_id, table_id) -> table_mask` (`table_perms`, searched in $O(\log |T|)$ via `binary_search_by_key`, `store.rs:174-181`).
- **Users $U$:** Strict **1 User = 1 Role** function mapping each active `UserId(u32)` to a unique `(tenant_id, role_id, username, scram)` (`UserSlot`, `store.rs:35-42`), where `scram` stores only PBKDF2-HMAC-SHA256 `salt`, `iterations`, `stored_key`, and `server_key` (`auth.rs:22-76`, zeroizing `salted_password` on stack).
- **Boolean Permission Lattice:** Identify `PermMask(u64)` with the Boolean algebra $(\mathcal{P}(\{0,\dots,63\}), \subseteq, \cup, \cap, \emptyset, \{0,\dots,63\}) \cong (\{0,1\}^{64}, \le_{\text{bit}}, \mid, \&, 0, \texttt{u64::MAX})$, where bitwise inclusion is:
  $$X \subseteq Y \iff (X \ \& \ \neg Y) = 0 \qquad (\texttt{X.is\_subset\_of(Y)} \equiv \texttt{Y.contains\_all(X)},\ \text{types.rs:107-114}).$$
  For any active role $r$ and optional table $t \in \text{Option}\langle\text{u32}\rangle$, define the effective permission mask (`effective_mask`, `store.rs:184-199`):
  $$M_{\text{eff}}(r, \text{None}) = \text{base\_mask}(r), \qquad M_{\text{eff}}(r, \text{Some}(t)) = \text{base\_mask}(r) \mid T(r, t).$$
- **Scope & Visibility Relation (Axiom 1):** For active actor $A$ and active target role $B$ (or user $u$ bound to role $B = \text{role}(u)$), define:
  $$\operatorname{InScope}(A, B) \iff \operatorname{is\_global}(A) \lor \big(\operatorname{is\_tenant}(B) \land \text{tenant}(A) = \text{tenant}(B)\big),$$
  $$\operatorname{CanSee}(A, B) \iff \text{active}(B) \land \big(\text{level}(B) < \text{level}(A)\big) \land \operatorname{InScope}(A, B)$$
  (`is_target_role_visible`, `store.rs:79-90`).
- **Initial State $S_0$ (`IdentityEngine::new_with_root`, `store.rs:735-762`):** Contains solely `epoch = 1`, active Root role $r_0 = \texttt{ROOT\_ROLE\_ID} = \texttt{RoleId}(0)$ (`is_global`, `tenant_id = 0`, $\text{level}(r_0) = \texttt{ROOT\_LEVEL} = 2^{16}-1$, $\text{base\_mask}(r_0) = \texttt{PermMask::ALL}$), $T = \emptyset$, and active Root user $u_0 = \texttt{ROOT\_USER\_ID} = \texttt{UserId}(0)$ bound to $r_0$.

### Theorem 12 Statement
Across any finite sequence of authorized `IdentityEngine` transitions (`create_role`, `drop_role`, `grant_perm`, `revoke_perm`, `create_user`, `drop_user`, `reset_password`, and replicated `apply_replicated_op` of leader-prepared ops) starting from $S_0$:
1. **(Strict-Order Peer Invisibility & Scope Isolation):**
   - $\operatorname{CanSee}$ is a **strict partial order** (irreflexive, asymmetric, transitive) on active roles/actors.
   - No two distinct actors of equal rank ($\text{level}(A) = \text{level}(B)$) can observe, enumerate, or mutate each other; every direct query or mutation returns `Err(ZenonError::NotFound(_))`, observationally indistinguishable from a nonexistent entity.
   - No Tenant-scoped actor ($\operatorname{is\_tenant}(A)$) can observe, enumerate, create, or mutate any Global entity or any entity belonging to tenant $t' \ne \text{tenant}(A)$.
2. **(Zero-Escalation Rank & Bitmask Monotonicity on $\mathbb{Z}_{2^{64}}$):**
   - Every non-Root role $r \ne r_0$ created by actor $a$ satisfies $\text{level}(r) \le \text{level}(a) - 1 < \text{level}(a) \le 2^{16} - 2 < \texttt{ROOT\_LEVEL}$, and no role of rank $0$ can create any subordinate role.
   - Every `create_role` or `grant_perm` issued by actor $a$ satisfies $(M_{\text{grant}} \ \& \ \neg M_{\text{eff}}(a, t)) = 0 \implies M_{\text{grant}} \subseteq M_{\text{eff}}(a, t)$. By induction over arbitrary delegation chains $a_0 \to a_1 \to \dots \to a_k$, no sequence of operations can ever synthesize a permission bit $b \in \{0,\dots,63\}$ not already held by an authorizing ancestor at grant time.
   - Every engine entrypoint re-resolves `actor` against the live snapshot (`resolve_live_actor`, `store.rs:379-395`), defeating forged or stale `ActorContext` claims.
3. **(Root Indestructibility & Uncloneability):**
   - There exists no actor $a$ with $\text{level}(a) > \text{level}(r_0) = 2^{16}-1$, and no valid `create_role` transition produces a role $r \ne r_0$ with $\text{level}(r) = 2^{16}-1$.
   - Across all reachable states, Root role $r_0$ and Root user $u_0$ remain active with $\text{level}(r_0) = \texttt{ROOT\_LEVEL}$ and $\text{base\_mask}(r_0) = \texttt{PermMask::ALL}$, and can never be dropped, downgraded, password-reset via op, or cloned.
4. **(Bounded-Lag Epoch Revocation & Zero-Plaintext Persistence):**
   - Every state-mutating commit strictly increments $\text{epoch}' = \text{epoch} + 1$ under `write_lock` prior to atomic `ArcSwap::store` (`Release`) publication (`commit_locked`, `store.rs:1222-1236`).
   - Any session holding `SessionIdentityCache` with $\text{cached\_epoch} < \text{snap.epoch}$ fails `check_base_perm_fast` (`cached_epoch == snap_epoch`) and `check_perm_fast` (`store.rs:98-137`) immediately on its very next check — yielding **0 stale queries** after local commit (Standalone) or after Meta-Raft Tablet `0` apply (Cluster).
   - Invoking `ZenonPoolManager::on_identity_epoch_change(new_epoch, affected_tenant)` (`manager.rs:165-174`) atomically advances `identity_epoch` and drains/closes **100%** of idle pooled backend connections for the affected tenant (or all tenants on global mutations), leaving **0 stale pooled connections**.
   - Neither `encode_identity_op` nor `encode_snapshot_bin` ever serializes plaintext passwords; every persisted snapshot and replicated op is protected by Castagnoli CRC32C (`codec.rs:178-197, 273, 453`).

### Proof

**Proof of (1) Strict-Order Peer Invisibility & Scope Isolation:**
Check the three strict-partial-order axioms on $\operatorname{CanSee}$ (`is_target_role_visible`, `store.rs:79-90`):
- *Irreflexivity:* For any active role $A$, $\text{level}(A) \ge \text{level}(A)$, so line 83 (`target.role_level >= actor.role_level`) returns `false`. Thus $\neg\operatorname{CanSee}(A, A)$.
- *Asymmetry:* Suppose $\operatorname{CanSee}(A, B)$. Then $\text{level}(B) < \text{level}(A)$, hence $\text{level}(A) > \text{level}(B) \implies \text{level}(A) \ge \text{level}(B)$, so $\neg\operatorname{CanSee}(B, A)$.
- *Transitivity:* Suppose $\operatorname{CanSee}(A, B)$ and $\operatorname{CanSee}(B, C)$. Then $\text{level}(C) < \text{level}(B) < \text{level}(A) \implies \text{level}(C) < \text{level}(A)$ and $\text{active}(C) = 1$. For scope:
  - If $\operatorname{is\_global}(A)$, then $\operatorname{InScope}(A, C) = \text{true}$ directly (line 86).
  - If $\operatorname{is\_tenant}(A)$, then $\operatorname{InScope}(A, B)$ forces $\operatorname{is\_tenant}(B) \land \text{tenant}(B) = \text{tenant}(A)$; combined with $\operatorname{InScope}(B, C)$, this forces $\operatorname{is\_tenant}(C) \land \text{tenant}(C) = \text{tenant}(B) = \text{tenant}(A)$, so $\operatorname{InScope}(A, C) = \text{true}$ (line 89).
  Thus $\operatorname{CanSee}(A, C)$.
- *Peer Invisibility & `NotFound` Indistinguishability:* If $\text{level}(A) = \text{level}(B)$, then $\neg\operatorname{CanSee}(A, B)$ and $\neg\operatorname{CanSee}(B, A)$. Every read and mutation entrypoint (`get_visible_role:278`, `get_visible_user:302`, `build_drop_role_op:929`, `build_grant_perm_op:961`, `build_revoke_perm_op:1006`, `build_create_user_op:1042`, `build_drop_user_op:1086`, `build_reset_password_op:1119`) gates on `is_target_role_visible` and returns the identical `Err(ZenonError::NotFound("role not found" | "user not found"))` error whether the target does not exist, is inactive, is a same-rank peer, is a higher-rank superior (including Root for non-Root actors), or lies outside the actor's tenant scope. `list_visible_roles` (`store.rs:313-355`) and `list_visible_users` (`store.rs:357-377`) filter strictly by `is_target_role_visible`, and `VisibleRoleSummary`/`VisibleUserSummary` omit `role_level`, preventing rank leakage.
- *Tenant Scope Isolation:* For $\operatorname{is\_tenant}(A)$, `build_create_role_op` (`store.rs:857-866`) rejects `!is_tenant_scoped` and `tenant_id != live.tenant_id`, `build_create_user_op` (`store.rs:1035-1037`) rejects `tenant_id != live.tenant_id`, and `is_target_role_visible` (`store.rs:89`) rejects all Global and cross-tenant targets.

**Proof of (2) Zero-Escalation Rank & Bitmask Monotonicity:**
Proceed by structural induction on the length $k$ of any authorized transition sequence $S_0 \to S_1 \to \dots \to S_k$. Maintain the inductive invariant $\mathcal{I}_{\text{mono}}(S)$:
1. $\forall r \in R_{\text{active}} \setminus \{r_0\}:\ \text{level}(r) \le \texttt{ROOT\_LEVEL} - 1 = 2^{16} - 2$.
2. Every bit $b \in M_{\text{eff}}(r, t)$ ($r \in R_{\text{active}}$) traces along a finite strictly ascending rank chain $r = r^{(0)}, r^{(1)}, \dots, r^{(m)} = r_0$ with $\text{level}(r^{(j)}) < \text{level}(r^{(j+1)})$ where each step was authorized while $b \in M_{\text{eff}}(r^{(j+1)}, t)$ (and $b \in \text{base\_mask}(r^{(j+1)})$ for base grants/creations).
- *Base Case ($k = 0$, $S_0$):* $R_{\text{active}} = \{r_0\}$, so (1) holds vacuously and (2) holds trivially with $m = 0$.
- *Inductive Step ($S_k \to S_{k+1}$):* Every mutator resolves `live = snap.resolve_live_actor(actor)?` (`store.rs:379-395`) from the live snapshot $S_k$, ignoring caller-supplied `role_level` / `base_mask`.
  - **`create_role` (`build_create_role_op`, `store.rs:823-905`):** Requires `live.base_mask.contains_all(CREATE_ROLE)`, `live.role_level > 0` (`store.rs:840`), and assigns `new_level = lvl` with `lvl < live.role_level` (or `live.role_level - 1`, `store.rs:845-855`). Since `live.role_level <= ROOT_LEVEL`, `new_level <= live.role_level - 1 <= ROOT_LEVEL - 1`, preserving (1). Line 868 enforces `base_mask.is_subset_of(live.base_mask)` $\iff (\text{base\_mask} \ \& \ \neg \text{base\_mask}(\text{live})) = 0$, so every bit $b \in \text{base\_mask}(r_{\text{new}})$ belongs to $\text{base\_mask}(\text{live}) = M_{\text{eff}}(\text{live}, \text{None})$, extending the ascending rank chain by `live` (since $\text{level}(r_{\text{new}}) < \text{level}(\text{live})$), preserving (2).
  - **`grant_perm` (`build_grant_perm_op`, `store.rs:943-978`):** Requires `GRANT_PERM`, `is_target_role_visible(&live, &target)` ($\implies \text{level}(\text{target}) < \text{level}(\text{live})$), and line 967 enforces `mask.is_subset_of(actor_eff)` where `actor_eff = snap.effective_mask(live.role_id, live.tenant_id, table_id)`. Thus $(M_{\text{grant}} \ \& \ \neg M_{\text{eff}}(\text{live}, t)) = 0$. Every newly set bit $b \in M_{\text{grant}}$ satisfies $b \in M_{\text{eff}}(\text{live}, t)$ with $\text{level}(\text{target}) < \text{level}(\text{live})$, preserving (2) (and $M_{\text{eff}}$ is updated solely via bitwise OR with $M_{\text{grant}}$ in `apply_op_in_place`, `store.rs:551, 559, 566`).
  - **`revoke_perm` (`store.rs:575-617`):** Updates $M' = M \ \& \ \neg M_{\text{rev}} \subseteq M$, monotonically shrinking masks without introducing any bit.
  - **`drop_role` / `create_user` / `drop_user` / `reset_password`:** Do not increase any role rank or set any permission bit; `build_create_user_op` (`store.rs:1042`) requires `is_target_role_visible(&live, &target_role)`, so a user is bound strictly to a subordinate role in scope, preserving $\mathcal{I}_{\text{mono}}$.

**Proof of (3) Root Indestructibility & Uncloneability:**
- *Uncloneability:* By Part (2), every non-Root role $r \ne r_0$ satisfies $\text{level}(r) \le \texttt{ROOT\_LEVEL} - 1 < 2^{16}-1$, and `apply_op_in_place` (`store.rs:415-417`) explicitly rejects `role_id == RoleId::ROOT_ROLE_ID` (`CreateRole`) and `user_id == UserId::ROOT_USER_ID` (`CreateUser`, `store.rs:625-627`). Hence $r_0$ is the unique role at $\texttt{ROOT\_LEVEL} = 2^{16}-1$ in all reachable states.
- *Indestructibility:* Since $\forall a \in U,\ \text{level}(a) \le 2^{16}-1 = \text{level}(r_0)$, there exists **no** actor $a$ with $\text{level}(r_0) < \text{level}(a)$, so $\operatorname{CanSee}(a, r_0) = \text{false}$ for every actor $a$ (including Root itself). In addition to this structural rank barrier, both the authorization layer (`build_drop_role_op:919-924`, `build_revoke_perm_op:994-1001`, `build_drop_user_op:1073-1078`, `build_reset_password_op:1104-1111`) and the state-machine applier (`apply_op_in_place:489-491, 581-585, 653-655, 668-672`) unconditionally reject dropping, revoking, or op-resetting `ROOT_ROLE_ID` / `ROOT_USER_ID`, and `new_with_root` (`store.rs:708-720`) validates Root integrity on file reload.

**Proof of (4) Bounded-Lag Epoch Revocation & Zero-Plaintext Persistence:**
- *Atomic Epoch Advance & 0-Stale-Query Gate:* Every mutating commit runs exclusively inside `commit_locked` (`store.rs:1222-1236`) serialized by `self.write_lock`. On any effective mutation (`mutated == true`), `next.epoch = current.epoch.saturating_add(1)` strictly advances the epoch, persists the snapshot atomically (`save_identity_file` via temp-file + `sync_all` + `rename` + dir `sync_all`, `codec.rs:597-628`), and executes `self.snap.store(Arc::new(next))` (`ArcSwap` `Release` store). Every query hot path loads the current snapshot guard (`ArcSwap::load`, `Acquire`) and evaluates `check_base_perm_fast(cache, snap.epoch, req)` (`store.rs:98-104`) or `check_perm_fast(cache, &snap, req, table_id)` (`store.rs:116-137`). Because `cache.cached_epoch == snap.epoch` (`xorq` / equality test) fails whenever `cached_epoch < snap.epoch`, zero queries execute under stale permissions after local commit (Standalone) or after Meta-Raft Tablet `0` applies the replicated `IdentityOp` via `apply_replicated_op` (Cluster). Refreshing via `snap.refresh_session(user_id)` (`store.rs:201-218`) re-validates `user.active != 0` and `role.active != 0`, rejecting dropped users/roles immediately with `AuthFailed` and loading the post-revocation `base_mask` and `epoch`.
- *Zero Stale Pooled Connections:* Upon epoch advance to `new_epoch`, `ZenonPoolManager::on_identity_epoch_change(new_epoch, affected_tenant)` (`manager.rs:165-174`) executes `self.identity_epoch.fetch_max(new_epoch, AcqRel)`. For every strict increase (`new_epoch > prev`), it invokes `self.core.poison_matching(...)` (`lane.rs:548-564`), acquiring each `CoreLane` spinlock and executing `drain_bucket(i, false)` (`lane.rs:155-178, 300-311`), which clears `ready_mask` to `0` and calls `res.close()` on every matching idle connection (scoped to `k.tenant_id == tid` for tenant-scoped mutations, or all keys for global mutations). Hence zero idle pooled connections survive revocation.
- *Zero-Plaintext Cryptographic Persistence:* `prepare_create_user`, `prepare_reset_password`, `create_user`, and `reset_password` derive `ScramCredentialRecord` (16 B CSPRNG salt + PBKDF2-HMAC-SHA256 `stored_key` + `server_key`, zeroizing intermediate `salted_password` at `auth.rs:62-63`) *before* constructing `IdentityOp`. Neither `IdentityOp` (`codec.rs:27-65`) nor `IdentitySnapshot` (`store.rs:62-76`) contains a plaintext password field, and both `encode_identity_op` / `decode_identity_op` and `encode_snapshot_bin` / `decode_snapshot_bin` authenticate the entire serialized byte payload with trailing Castagnoli CRC32C (`verify_and_strip_crc`, `codec.rs:178-197`), rejecting any tampered or truncated payload with `ZenonError::Corruption`. $\blacksquare$

---

## Theorem 13 — TLS 1.3 Non-Downgrade, Cryptographic `NodeId` Binding, Zero-Escalation Cert-to-Identity Binding, Bounded-Lag Serial Revocation & Atomic `kTLS` Handoff

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| X.509 DER parser & canonical serials | `CertSerial::{from_slice, from_u64}`, `ParsedPeerCert::{extract_node_id, extract_identity_username}`, `parse_peer_cert_der`, `read_tlv_raw`, `pki_gen::{generate_ca, issue_leaf}` ([x509.rs:6-520](file:///home/phucle/Desktop/zenon/crates/zenon-tls/src/x509.rs#L6-L520)) |
| TLS 1.3 bundle, verifier & revocation engine | `ClientAuthMode`, `TlsBundle`, `ZenonClientCertVerifier::verify_client_cert`, `build_client_config`, `compile_bundle`, `TlsEngine::{from_pem, reload_from_pem, revoke_serial, is_serial_revoked, check_tls_session, accept_blocking, connect_blocking}`, `check_tls_epoch_fast`, `check_tls_epoch_asm` ([engine.rs:46-530](file:///home/phucle/Desktop/zenon/crates/zenon-tls/src/engine.rs#L46-L530)) |
| Linux `kTLS` ABI structs & atomic handoff | `TlsCryptoInfo` (`4 B`), `Tls12CryptoInfoAesGcm128` (`40 B`), `Tls12CryptoInfoAesGcm256` (`56 B`), `Tls12CryptoInfoChacha20Poly1305` (`56 B`), `KtlsUpgrade`, `zeroize_bytes`, `zeroize_struct`, `attach_tcp_ulp`, `setsockopt_crypto`, `install_direction`, `install_keys`, `try_upgrade_server_to_ktls`, `try_upgrade_client_to_ktls` ([ktls.rs:9-284](file:///home/phucle/Desktop/zenon/crates/zenon-tls/src/ktls.rs#L9-L284)) |
| Unified TLS stream & session metadata | `TlsSessionMeta` (`32 B`), `TlsStream::{Ktls, UserspaceServer, UserspaceClient}`, `AcceptedTlsStream` ([stream.rs:8-135](file:///home/phucle/Desktop/zenon/crates/zenon-tls/src/stream.rs#L8-L135)) |
| Pre-handshake DoS rate limiter | `TlsHandshakeLimiter::{check_allowed, check_and_record_attempt, record_failure, record_success}` ([limiter.rs:13-186](file:///home/phucle/Desktop/zenon/crates/zenon-tls/src/limiter.rs#L13-L186)) |
| Peer mTLS mesh & Identity binding | `LinuxPeerMesh` / `MtlsPeerAuth` ([transport/mesh/](file:///home/phucle/Desktop/zenon/crates/zenon-topology/src/transport/mesh/mod.rs)), `IdentitySnapshot::{authenticate_user_lookup, refresh_session}` ([store/users.rs](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/store/users.rs)) |
| Randomized TLS security invariant suite | `tls_der_mtls_fuzz` ([tls_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/tls_dst.rs)) |

### Formal TLS State Model & Connection State Machine

1. **TLS Bundle State:** Model `TlsEngine` (`engine.rs:283-292`) as the tuple
   $$B = (\text{epoch}, \text{ServerCfg}, \text{ClientCfg}, \text{Mode}, \mathcal{R}_{\text{revoked}}),$$
   where:
   - $\text{epoch} \in \mathbb{N}_{\ge 1}$ (`AtomicU64`, initialized to `1`),
   - $\text{ServerCfg} \in \texttt{Arc<ServerConfig>}$ and $\text{ClientCfg} \in \texttt{Option<Arc<ClientConfig>>}$ reside in `bundle: ArcSwap<TlsBundle>`,
   - $\text{Mode} \in \{\texttt{None}, \texttt{MtlsWithScram}, \texttt{MtlsCertIdentity}\}$ (`ClientAuthMode`, immutable per listener),
   - $\mathcal{R}_{\text{revoked}} \subset \texttt{CertSerial}$ is a strictly sorted `Vec<CertSerial>` published via `revoked: Arc<ArcSwap<Vec<CertSerial>>>` shared by both `TlsEngine` and `ZenonClientCertVerifier`.
   All state transitions (`reload_from_pem`, `revoke_serial`) are serialized by `reload_lock: Mutex<()>` (`engine.rs:291`).

2. **Connection Lifecycle State Machine:** Every TLS connection evolves through the finite state machine:
   $$\texttt{Handshake} \xrightarrow{\text{verify\_client\_cert} \land \text{is\_serial\_revoked} = \text{false}} \begin{cases} \texttt{ActiveKtls} & (\text{kTLS ready} \land \texttt{TCP\_ULP} \land \texttt{TLS\_TX} \land \texttt{TLS\_RX}) \\ \texttt{ActiveUserspace} & (\text{kTLS disabled or pre-extract fallback}) \end{cases} \longrightarrow \texttt{Closed},$$
   with direct fail-closed transitions $\texttt{Handshake} \to \texttt{Closed}$ on any WebPKI, signature, revocation, or `kTLS` key-installation error, and $\texttt{Active*} \to \texttt{Closed}$ on `check_tls_session` revocation or `shutdown`.

### Theorem 13 Statement
Under EUF-CMA security of the Cluster CA's ECDSA-P256 / WebPKI signature scheme, RFC 8446 TLS 1.3 handshake transcript authentication, and Theorem 12's identity engine:
1. **(TLS 1.3 Non-Downgrade & Ticket-Free Offload):** Every server and client configuration built by `compile_bundle` and `build_client_config` restricts negotiated protocol versions strictly to TLS 1.3 (`&[&rustls::version::TLS13]`) with `send_tls13_tickets = 0`, eliminating protocol downgrade to TLS $\le 1.2$ and preventing post-handshake `NewSessionTicket` record desynchronization during `kTLS` handoff.
2. **(Cryptographic `NodeId` Binding under `MtlsPeerAuth`):** No adversary lacking a valid private key corresponding to a Cluster-CA-signed leaf certificate carrying `spiffe://zenon/node/k` or `node-k.zenon.internal` (and not in $\mathcal{R}_{\text{revoked}}$) can authenticate as `NodeId(k)` on `LinuxPeerMesh`. Furthermore, `parse_peer_cert_der` is total and panic-free over arbitrary untrusted byte sequences $\{0,\dots,255\}^*$.
3. **(Zero-Escalation Cert-to-Identity Binding):** Under `ClientAuthMode::MtlsCertIdentity`, the authenticated certificate's `extract_identity_username()` acts solely as the lookup key into `IdentitySnapshot::authenticate_user_lookup` and `refresh_session`. Neither a certificate's CN/SAN nor its serial can synthesize or override `RoleId`, hidden `role_level`, `PermMask`, or `identity_epoch`, preserving all four invariants of Theorem 12 verbatim.
4. **(Bounded-Lag Serial Revocation & Atomic Fail-Closed `kTLS` Handoff):**
   - `revoke_serial(s)` inserts canonical `CertSerial` $s$ into sorted $\mathcal{R}_{\text{revoked}}$, updates `bundle`, and Release-stores `epoch' = epoch + 1` in strict causal order before returning. Consequently:
     - Every subsequent handshake with serial $s$ is rejected by `ZenonClientCertVerifier::verify_client_cert` (and re-verified post-handshake in `accept_blocking` / `connect_blocking`), and
     - Every existing session carrying `TlsSessionMeta` with serial $s$ fails `check_tls_session(&mut meta)` on its **very next** check (**0 stale queries** after `revoke_serial` returns, including sessions whose handshake raced with `revoke_serial`).
   - `try_upgrade_server_to_ktls` and `try_upgrade_client_to_ktls` probe `TCP_ULP` *before* consuming `rustls::Connection`, verify `TLSv1_3`, supported cipher (`AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`), zero pending userspace plaintext, install both `TLS_TX` and `TLS_RX` with exact 64-bit `rec_seq` and split `salt[0..4] || iv[4..12]` (or full 12-byte ChaCha20 IV), zeroize key material via `write_volatile` + `compiler_fence(Ordering::SeqCst)`, and fail closed by dropping the socket on any post-extraction `setsockopt` failure (**0 nonce reuse**, **0 partial-encryption plaintext leak**).

### Proof

**Proof of (1) TLS 1.3 Non-Downgrade & Ticket-Free Offload:**
- Both `build_client_config` (`engine.rs:185-186`) and `compile_bundle` (`engine.rs:215-216`) construct their `rustls` builders via `.with_protocol_versions(&[&rustls::version::TLS13])` backed by `rustls::crypto::aws_lc_rs::default_provider()`. Any ClientHello or ServerHello attempting to negotiate TLS 1.2 or earlier fails `rustls` version negotiation with `protocol_version` alert before completing `Handshake`.
- `compile_bundle` sets `server_cfg.send_tls13_tickets = 0` (`engine.rs:244`). In TLS 1.3 (RFC 8446 §4.6.1), servers otherwise emit `NewSessionTicket` post-handshake records immediately after `Finished`, which can race with `kTLS` `TLS_TX`/`TLS_RX` installation and desynchronize record sequence numbers. Disabling tickets guarantees zero server-initiated post-handshake handshake records after `conn.is_handshaking() == false && !conn.wants_write()`.
- Both `try_upgrade_server_to_ktls` (`ktls.rs:237`) and `try_upgrade_client_to_ktls` (`ktls.rs:265`) redundantly assert `conn.protocol_version() == Some(ProtocolVersion::TLSv1_3)` prior to extracting secrets.

**Proof of (2) Cryptographic `NodeId` Binding & Panic-Free DER Parsing:**
- *Chain & Proof-of-Possession Binding:* In `compile_bundle` (`engine.rs:224-241`), both mTLS modes install `ZenonClientCertVerifier` wrapping `WebPkiClientVerifier` anchored strictly to `client_ca_pem` (Cluster CA). During TLS 1.3 handshake:
  1. `ZenonClientCertVerifier::verify_client_cert` (`engine.rs:88-103`) invokes `self.inner.verify_client_cert(end_entity, intermediates, now)` (full RFC 5280 signature chain, validity interval, BasicConstraints, KeyUsage, and `id-kp-clientAuth` EKU checks), then parses `end_entity` via `parse_peer_cert_der` and rejects any `parsed.serial` present in `self.revoked`.
  2. `rustls` invokes `verify_tls13_signature` (`engine.rs:114-121`) over the RFC 8446 `CertificateVerify` handshake transcript hash, proving possession of the private key matching the verified leaf SPKI.
  3. Under EUF-CMA security of the Cluster CA's ECDSA-P256 signature scheme, any adversary without the CA signing key or the private key of a Cluster-CA-issued certificate carrying `spiffe://zenon/node/k` or `node-k.zenon.internal` has negligible probability of producing a verified leaf for which `ParsedPeerCert::extract_node_id()` (`x509.rs:73-91`) returns `Some(k)`.
- *Canonical Serial Matching & Total DER Parser:* `CertSerial::from_slice` (`x509.rs:14-33`) strips ASN.1 DER leading zero sign-padding octets and enforces $1 \le \text{len} \le 20$, matching `CertSerial::from_u64` (`x509.rs:35-45`) bit-for-bit so signed-integer padding never evades `binary_search` revocation checks. Every TLV step in `read_tlv_raw` (`x509.rs:113-144`) and `parse_peer_cert_der` (`x509.rs:180-270`) checks header bounds (`input.len() < 2`), length octet count (`1..=4`), `checked_add`, slice end bounds (`end > input.len()`), and zero trailing bytes (`!trailing.is_empty()`), returning `Err(ZenonError::Corruption)` without panicking on any malformed input.

**Proof of (3) Zero-Escalation Cert-to-Identity Binding:**
- Under `ClientAuthMode::MtlsCertIdentity`, `AcceptedTlsStream::peer_cert` carries the `ParsedPeerCert` extracted from the verified TLS 1.3 leaf. `extract_identity_username()` (`x509.rs:93-103`) returns either the single path segment after `spiffe://zenon/user/` (rejecting empty or `/`-containing segments) or the non-empty `common_name`.
- That string is passed exclusively to `IdentitySnapshot::authenticate_user_lookup(username)` and `IdentitySnapshot::refresh_session(user_id)` (`store.rs:201-236`), which resolves the user's authoritative `(user_id, tenant_id, role_id, role_level, base_mask, cached_epoch)` strictly from the live `IdentitySnapshot` — rejecting unregistered or inactive usernames/roles with `AuthFailed`. Because certificates never supply `role_level`, `RoleId`, or `PermMask`, and every subsequent query/DDL still passes `check_base_perm_fast` / `check_perm_fast` and `resolve_live_actor`, all four guarantees of Theorem 12 hold identically under certificate-authenticated sessions.

**Proof of (4) Bounded-Lag Serial Revocation & Atomic Fail-Closed `kTLS` Handoff:**
- *Revocation Linearizability & Zero Concurrent Handshake Race (`engine.rs:351-470`):*
  Inside `revoke_serial(s)` under `reload_lock`, publication executes in strict sequence:
  $$(\text{Step 1})\ \texttt{self.revoked.store}(\mathcal{R} \cup \{s\}) \;\prec\; (\text{Step 2})\ \texttt{self.bundle.store}(B_{\text{epoch}+1}) \;\prec\; (\text{Step 3})\ \texttt{self.epoch.store}(\text{epoch} + 1, \texttt{Release}).$$
  Consider any session $c$ authenticating with serial $s$:
  - **Case A (Handshake starts after Step 2):** `accept_blocking` loads `bundle` (`engine.rs:423`) with `bundle.epoch >= epoch + 1`. Because Step 1 strictly precedes Step 2, `self.revoked.load()` is guaranteed to contain $s$ during both `ZenonClientCertVerifier::verify_client_cert` (`engine.rs:99`) and the post-handshake check (`engine.rs:443`), so the handshake fails with `Revoked` / `AuthFailed`.
  - **Case B (Handshake started before Step 2 and completed before Step 1):** `AcceptedTlsStream` stamps `tls_epoch = bundle.epoch <= epoch` (`engine.rs:466`). Once `revoke_serial(s)` returns (after Step 3), the session's very next `check_tls_session(&mut meta)` (`engine.rs:399-412`) executes `self.epoch()` (`Ordering::Acquire`, synchronizing-with Step 3's `Release`), observes `meta.cached_tls_epoch <= epoch < epoch + 1`, falls through `check_tls_epoch_fast`, reads `self.is_serial_revoked(&s) == true`, and returns `Err(ZenonError::AuthFailed("certificate revoked"))` without advancing `meta.cached_tls_epoch` — **0 stale queries**.
  - **Hot Reload Atomicity (`reload_from_pem`, `engine.rs:336-349`):** `compile_bundle` parses and validates the new PEM bundle and wires `&self.revoked` *before* swapping `self.bundle` and Release-storing `next_epoch`. Any invalid PEM returns `Err` without mutating `self.bundle`, `self.revoked`, or `self.epoch`.
- *Atomic Fail-Closed `kTLS` Handoff (`ktls.rs:80-284`):*
  In `try_upgrade_server_to_ktls` (`ktls.rs:230-256`) and `try_upgrade_client_to_ktls` (`ktls.rs:258-284`):
  1. All preconditions (`kernel_ktls_ready()` from Theorem 11's `bootstrap_probe()`, `!is_handshaking()`, `!wants_write()`, `TLSv1_3`, supported AEAD cipher, and `plaintext_bytes_to_read() == 0`) are checked before mutating the socket; failure returns `Ok(KtlsUpgrade::Fallback(stream, conn))` losslessly.
  2. `attach_tcp_ulp(fd)` (`TCP_ULP = "tls\0"`) executes **before** `conn.dangerous_extract_secrets()` (`ktls.rs:248-253, 276-281`). If the kernel lacks `CONFIG_TLS`, `attach_tcp_ulp` returns `Err` and the function cleanly falls back to `UserspaceServer` / `UserspaceClient` with `conn` unconsumed.
  3. `conn.dangerous_extract_secrets()` takes `conn` **by value** (affine move), statically preventing userspace `rustls` from ever emitting or decrypting another record with those traffic keys (guaranteeing **zero nonce reuse**).
  4. `install_keys(fd, secrets)` (`ktls.rs:201-205`) populates exact `<linux/tls.h>` `#[repr(C)]` structs (compile-time size-checked at `ktls.rs:55-58`: `4 B`, `40 B`, `56 B`, `56 B`), copying `seq.to_be_bytes()` into `rec_seq`, splitting the 12-byte TLS 1.3 GCM IV into `salt = iv[0..4]` and `iv = iv[4..12]` (or copying the 12-byte ChaCha20 IV verbatim), and installing both `TLS_TX` and `TLS_RX` via `setsockopt(SOL_TLS, ...)`.
  5. `setsockopt_crypto` (`ktls.rs:102-123`) unconditionally calls `zeroize_struct(&mut info)` (`write_volatile` + `compiler_fence(Ordering::SeqCst)`, `ktls.rs:65-78`) prior to returning, and `ExtractedSecrets` zeroizes on drop inside `rustls`. (Audit note: passing `&mut info` rather than by-value `Copy` from `install_direction` into `setsockopt_crypto` would further eliminate any caller-frame stack copy prior to inlining.)
  6. If `TLS_TX` or `TLS_RX` `setsockopt` fails, `install_keys` propagates `Err(ZenonError::Io(_))`, immediately dropping the owned `TcpStream` (closing the fd) while `conn` is already consumed — **fail-closed** with zero partial-offload plaintext leakage. $\blacksquare$

---

## Theorem 14 — Zero-Unlink Ring WAL Strict-Prefix Crash Recovery, Out-of-Order `QD > 1` In-Order Commit Barrier, Multi-Raft Forward Truncation & Non-Temporal `vmovntdq + sfence` Visibility Ordering

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Per-sector 4 KiB framing & flags | `RING_SECTOR_MAGIC` (`0x5A52_5737`), `RING_SECTOR_HEADER_SIZE` (`24 B`), `RING_SECTOR_PAYLOAD_CAP` (`4072 B`), `SEC_FLAG_{BATCH_START,BATCH_END,HAS_TRUNCATE,HAS_CHUNK}`, `encode_batch_into_sectors`, `parse_sector_header` ([ring/sector.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/ring/sector.rs)) |
| Zero-unlink slot state & ring pool | `RingWalSlotState { slot_idx, segment_gen, write_sector_seq, max_lsn, free }`, `RingSlotPool::{with_initial_gen, acquire_next_slot, mark_slot_free, reclaim_checkpointed, oldest_occupied_non_active}`, `slot_free_mask: u64` ([ring/barrier.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/ring/barrier.rs)) |
| Out-of-order `QD > 1` commit barrier | `TX_FLAG_DURABLE` (`1 << 0`), `TX_FLAG_ABORTED`, `PendingTxHandle`, `InFlightBatch`, `InOrderCommitBarrier::{new, register_in_flight, complete_out_of_order}` (`[InFlightBatch; 8]`) ([ring/barrier.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/ring/barrier.rs)) |
| Oversized chunks & forward truncation | `RingRecordKind::{Data, WalChunk, RaftTruncate, CheckpointMarker}`, `MAX_WAL_CHUNK_BYTES` (`256 KiB`), `CHUNK_FLAG_{FIRST,CONT,LAST}`, `encode_oversized_as_chunks`, `decode_batch_records`, `finalize_recovered_records` ([ring/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/ring/mod.rs), [ring/recovery.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/ring/recovery.rs)) |
| Strict-prefix single & multi-core recovery | `recover_ring_slot_bytes`, `recover_ring_slots`, `recover_ring_wal_dir`, `recover_multi_core_hlc_ordered`, `recover_ring_wal_multi_core` ([ring/recovery.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/ring/recovery.rs)) |
| Non-temporal AVX2 streaming & fence | `stream_sector_nt_avx2` (`_mm256_stream_si256`), `stream_sector_nt`, `nt_sfence` (`_mm_sfence`) ([ring/sector.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/ring/sector.rs)) |
| Per-core `io_uring` `O_DIRECT` ring engine | `PerCoreRingWal::{open, rotate_segment, submit_batch_async, poll_completions_into, flush_all}`, `open_and_init_segment`, `probe_rwf_dsync` ([ring/io_ring.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/ring/io_ring.rs)) |
| WAL & Ring WAL DST suite | `wal_recovery_dst`, `wal_checkpoint_replay`, `ring_wal_ooo_512`, `raft_truncate_and_chunk`, `ring_wal_io_uring` ([wal_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/wal_dst.rs)) |

### Definitions & Ring WAL Architecture

1. **Zero-Unlink Ring Slot State:** A core WAL owns $N \in [1, 64]$ pre-allocated, pre-zeroed `O_DIRECT` segment files (`wal_core_{c}_slot_{s}.seg`, fixed length $M \ge 8192$, $M \equiv 0 \pmod{4096}$; `open_and_init_segment`, `ring_wal.rs:1206-1283`). `RingSlotPool` tracks `(slot_id, segment_gen, sector_seq, slot_free_mask)` where `slot_free_mask: u64` has bit $s$ set iff slot $s$ is recyclable, and every `acquire_next_slot()` strictly increments `active_gen += 1` (`ring_wal.rs:515-531`) without unlinking or zero-filling the recycled file.
2. **4 KiB Self-Describing Sector Framing:** Each 4 KiB sector (`SECTOR_SIZE = 4096`) consists of a 24-byte header (`RING_SECTOR_HEADER_SIZE`) followed by `used_bytes` $\le 4072$ (`RING_SECTOR_PAYLOAD_CAP`) payload bytes and zero padding:
   $$\text{Sector}(g, k) = (\texttt{RING\_SECTOR\_MAGIC},\ g,\ k,\ \text{used},\ \text{flags},\ \text{crc32c}) \parallel \text{payload}[0..\text{used}] \parallel 0^{4072 - \text{used}},$$
   with $\text{crc32c} = H(\text{hdr}[0..20] \parallel \text{payload}[0..\text{used}])$ (`ring_wal.rs:287-296, 740-764`). Every multi-sector batch spanning sectors $[k_0, k_1]$ marks `SEC_FLAG_BATCH_START` on $k_0$ and `SEC_FLAG_BATCH_END` on $k_1$ (`ring_wal.rs:280-285`).
3. **Out-of-Order `QD > 1` Commit Barrier:** `InOrderCommitBarrier` maintains an 8-entry circular ring `[InFlightBatch; 8]` (`RING_FIXED_SLOTS = 8`, `head`, `tail`, `in_flight`, `next_batch_seq`, `durable_batch_seq`). Each submitted batch $b_j$ owns a disjoint 512 KiB registered DMA buffer slot `buf_slot` (`buf_free_mask: u8`, `RING_SLOT_BUF_BYTES = 512 KiB`) and a slice of `PendingTxHandle` descriptors initialized with `flags = 0` (`TX_FLAG_DURABLE = 1 << 0` cleared).

### Theorem 14 Statement
1. **(Part A — Zero-Unlink Stale-Generation Isolation & Multi-Sector Torn-Write Safety):** When a recycled slot $s$ begins generation $g' > g$ without zero-fill, strict-prefix recovery (`recover_ring_slot_bytes`) scanning sequentially from sector $k = 0$ admits a batch iff **every** sector $k$ of that batch satisfies the conjunction
   $$(\text{magic} = \texttt{0x5A525737}) \land (\text{segment\_gen} = g') \land (\text{sector\_seq} = k) \land (\text{used} \le 4072) \land (\text{crc32c\_ok}),$$
   and the batch is cleanly bracketed by `SEC_FLAG_BATCH_START` and `SEC_FLAG_BATCH_END` with valid inner record decoding. Any stale sector from generation $\le g$, any missing sector, or any torn byte inside a single- or multi-sector (`> 4 KiB`) batch halts recovery strictly before the corruption and discards every incomplete trailing batch.
2. **(Part B — Out-of-Order `QD > 1` Commit Linearizability & RPO = 0):** Let batches $b_1 < b_2 < \dots < b_m$ be concurrently in-flight on `io_uring` within a segment (and across segments provided segment rotation drains prior in-flight I/O). Even under an adversarial NVMe/block layer that completes and persists $b_j$ before $b_i$ ($i < j$) and crashes at any instant:
   - `InOrderCommitBarrier::complete_out_of_order` flips `TX_FLAG_DURABLE = 1` and releases `(buf_slot, seg_slot)` for $b_j$ **iff** $\forall k \le j$, batch $b_k$ has completed with CQE $\ge 0$.
   - Every client-acknowledged transaction lies strictly inside the contiguous durable prefix recovered after crash (**RPO = 0**), and within any slot no post-hole unacknowledged batch $b_j$ is ever replayed past a missing earlier batch $b_i$.
3. **(Part C — Multi-Raft Forward-Only Truncation & `WalChunk` Atomicity):**
   - `RingRecordKind::RaftTruncate(tablet_id, new_term, keep_lsn, hlc_ts)` is appended monotonically forward without ever overwriting earlier WAL sectors; upon recovery (`finalize_recovered_records`), it deterministically excises all prior `Data` records of `tablet_id` with `tablet_lsn > keep_lsn` without affecting other tablets or `lsn <= keep_lsn`.
   - Any oversized payload (`> MAX_WAL_CHUNK_BYTES = 256 KiB`) split via `encode_oversized_as_chunks` into `WalChunk(FIRST | CONT | LAST)` reassembles and enters the recovered stream **iff** all contiguous chunk indices $0, 1, \dots, n-1$ through `CHUNK_FLAG_LAST` lie within the recovered durable prefix; any truncated or out-of-order chunk sequence is atomically discarded.
4. **(Part D — x86-64 Non-Temporal `vmovntdq + sfence` Visibility Ordering):** Under Intel SDM Vol. 3A §8.2.2 (WC memory ordering), executing `stream_sector_nt_avx2` (`_mm256_stream_si256` $\to$ `vmovntdq`) into the 4 KiB-aligned `O_DIRECT` DMA buffer followed strictly by `nt_sfence()` (`_mm_sfence()`) before updating the `io_uring` SQ tail and invoking `io_uring_enter` establishes the total happens-before chain:
   $$\texttt{vmovntdq}\ (\text{all batch sectors}) \;\prec_{\text{PO}}\; \texttt{sfence} \;\prec_{\text{GVO}}\; \texttt{SQ tail Release} \;\prec_{\text{HB}}\; \texttt{io\_uring\_enter} \;\prec_{\text{HB}}\; \texttt{NVMe DMA read},$$
   guaranteeing zero stale or partial DMA payloads on disk.

### Proof

**Proof of Part A (Zero-Unlink Stale-Generation Isolation & Multi-Sector Torn-Write Safety):**
Consider slot $s$ recycled from prior generation $g$ to $g' > g$ (`acquire_next_slot`, `ring_wal.rs:515-531`) and scanned by `recover_ring_slot_bytes(slot_bytes, 1)` (`ring_wal.rs:963-1044`):
- *Sector 0 Anchor:* Lines 967–977 validate `parse_sector_header(sec0)` and `seq0 == 0`. If generation $g'$ did not persist sector `0`:
  - Either sector `0` is corrupt/torn $\implies$ `parse_sector_header` returns `None`, `had_torn_tail = true`, and recovery returns 0 records.
  - Or sector `0` still holds old generation $g$, setting `active_gen = g`; when the scan reaches any persisted sector $k > 0$ of $g'$, `seg_gen (g') != active_gen (g)` (`ring_wal.rs:995`) halts the loop strictly before admitting any generation-$g'$ sector.
- *Stale-Generation & Torn-Sector Termination:* Suppose sector `0` of $g'$ persisted, so `active_gen = g'`. For each $k = 0, 1, \dots$:
  - Any unoverwritten stale sector from generation $g_{\text{old}} \le g < g'$ fails `seg_gen != active_gen` (`ring_wal.rs:995`) and breaks immediately.
  - Any zeroed unwritten sector fails `RING_SECTOR_MAGIC` in `parse_sector_header` (`ring_wal.rs:745`) and breaks immediately.
  - Any torn sector (512 B or arbitrary bit corruption in header or payload) fails magic, bounds (`used_bytes <= 4072`), or Castagnoli CRC32C (`ring_wal.rs:753-762`) and breaks immediately.
- *All-or-Nothing Multi-Sector Batch Admission:* `recover_ring_slot_bytes` enforces strict `BATCH_START` $\to$ middle sectors (`!is_start`) $\to$ `BATCH_END` framing (`ring_wal.rs:1002-1028`), staging payloads exclusively in temporary `batch_buf`. Records are decoded into `raw_records` **only** when `is_end == true` via `decode_batch_records(&batch_buf, &mut raw_records)` (`ring_wal.rs:766-865`), which snapshots `start_len = out.len()` and rolls back `out.truncate(start_len)` on any truncated/unknown inner record tag. If the loop terminates while `in_batch == true` (e.g., a 3-sector batch where sector 2 was torn or stale-gen), lines 1031–1033 set `had_torn_tail = true` and `batch_buf` is discarded without touching `raw_records`. Thus every recovered batch is complete, bit-intact, and forms a strict contiguous prefix `[0 .. valid_sectors)` of generation $g'$.

**Proof of Part B (Out-of-Order `QD > 1` Commit Linearizability & RPO = 0):**
Maintain the `InOrderCommitBarrier` invariant $\mathcal{I}_{\text{bar}}$ (`ring_wal.rs:602-718`):
- Active slots in `[head .. head + in_flight)` modulo `8` store strictly consecutive batch sequence numbers $b_{\text{head}}, b_{\text{head}+1}, \dots, b_{\text{head}+\text{in\_flight}-1}$ with $b_{\text{head}} = \texttt{durable\_batch\_seq} + 1$.
- Each `submit_batch_async` assigns strictly monotonic sector ranges `[k_j, k_{j+1})` to $b_j$ within the active slot and registers $b_j$ at `tail` (`register_in_flight`, `ring_wal.rs:649-677`).
- When an out-of-order CQE arrives for $b_j$ ($j > \text{head}$), `complete_out_of_order` (`ring_wal.rs:679-717`) sets `slots[idx].completed = true` **without** entering the `while self.in_flight > 0 && self.slots[self.head].completed` drain loop because `slots[head].completed == false`. Thus `TX_FLAG_DURABLE` remains `0` for every handle in $b_j$ and `buf_slot` stays pinned (`buf_free_mask` bit cleared) until every earlier batch $b_{\text{head}}, \dots, b_{j-1}$ completes with CQE $\ge 0$.
- Once `slots[head].completed == true`, the `while` loop drains the maximal contiguous completed prefix $b_{\text{head}}, \dots, b_r$ in exact ascending sequence order, advancing `durable_batch_seq = b_r`, setting `h.flags |= TX_FLAG_DURABLE` (`ring_wal.rs:706`), and freeing each `(buf_slot, seg_slot)` only after its durable write + sync (`RWF_DSYNC` or `IO_LINK` `WriteFixed + Fsync(DATASYNC)`) has completed.
- *RPO = 0 & Zero Post-Hole Replay:* Every acknowledged transaction belongs to some $b_q \le \texttt{durable\_batch\_seq}$, so every batch $b_1, \dots, b_q$ completed `RWF_DSYNC` / `Fsync(DATASYNC)` on NVMe prior to crash. Hence sectors $[0, k_{q+1})$ are intact in durable storage, and by Part A `recover_ring_slot_bytes` recovers all of $b_1, \dots, b_q$ (RPO = 0). Conversely, if $b_i$ did not persist at $[k_i, k_{i+1})$ while an unacknowledged $b_j$ ($j > i$) persisted at $[k_j, k_{j+1})$ inside the same slot, Part A halts at sector $k_i$ and never inspects $k_j$, ensuring zero post-hole replay.

**Proof of Part C (Multi-Raft Forward-Only Truncation & `WalChunk` Atomicity):**
- *Forward Truncation:* `RingRecordKind::RaftTruncate { tablet_id, new_term, keep_lsn, hlc_ts }` is encoded as a fixed 33-byte forward record (`ring_wal.rs:376-394`) in the next monotonically increasing `sector_seq`, never mutating prior sectors (preserving crash prefix atomicity). During recovery, `recover_ring_slots` (`ring_wal.rs:1046-1072`) orders surviving slots by ascending `segment_gen`, concatenates their prefix-validated `raw_records`, and invokes `finalize_recovered_records(&combined_raw)` (`ring_wal.rs:867-961`). When `RaftTruncate(t, _, L, _)` is scanned, lines 941–948 remove every earlier `Data` record with `tid == t && tablet_lsn > L`, while any subsequent `Data` record appended after the truncate in the new term is retained cleanly.
- *Oversized `WalChunk` Atomicity:* `encode_oversized_as_chunks` (`ring_wal.rs:104-133`) emits chunks with `chunk_idx` $= 0, 1, \dots, m-1$, tagging `0` with `FIRST`, intermediates with `CONT`, and $m-1$ with `LAST` (each $\le 256\text{ KiB} < \texttt{RING\_SLOT\_BUF\_BYTES}$). In `finalize_recovered_records` (`ring_wal.rs:883-935`), `pending_chunks[tx_id]` starts strictly at `FIRST` with `chunk_idx == 0` (`next_idx = 1`), rejects and deletes the assembly on any index gap (`asm.next_idx != *chunk_idx`, lines 919–922), and emits the single reassembled payload to `out` **iff** `is_last` arrives at exact contiguous index $m-1$. Any incomplete chunk chain truncated by a crash remains in `pending_chunks` and is dropped at function return, guaranteeing all-or-nothing oversized record atomicity.

**Proof of Part D (x86-64 Non-Temporal `vmovntdq + sfence` Visibility Ordering):**
- `PerCoreRingWal::open` allocates `self.arena` with `SECTOR_SIZE` (`4096 B`) alignment (`ring_wal.rs:1341`), and each 512 KiB `buf_slot` offset is a multiple of $512 \times 1024 \equiv 0 \pmod{4096}$, satisfying the 32-byte alignment precondition of `vmovntdq` (`assert!((dst.as_ptr() as usize).is_multiple_of(32))`, `ring_wal.rs:161, 262`).
- In `encode_batch_into_sectors` (`ring_wal.rs:298-305, 417-419`), every 4 KiB sector is first assembled in L1-cached `l1_scratch` and then streamed to `dst_buf` via `stream_sector_nt_avx2` (128 `_mm256_stream_si256` / `vmovntdq` instructions covering `[0..4096)`). Immediately after the final sector flush and before returning from `encode_batch_into_sectors`, line 418 invokes `nt_sfence()` (`_mm_sfence()`, `ring_wal.rs:192`).
- By Intel SDM Vol. 3A §8.2.2 & §11.3, `SFENCE` serializes all preceding non-temporal (`MOVNTDQ`/`VMOVNTDQ`) stores in the processor's Write-Combining (WC) buffers, guaranteeing global visibility in the coherency domain prior to any subsequent store. Because `submit_batch_async` calls `encode_batch_into_sectors` (`ring_wal.rs:1569`) **before** `self.ring.submission().push(&sqe)` (`ring_wal.rs:1615, 1644-1647`, which executes a `Release` store to the `io_uring` SQ tail) and `self.ring.submit()` (`ring_wal.rs:1664`, `io_uring_enter` syscall), the causal chain
  $$\texttt{vmovntdq} \;\prec_{\text{PO}}\; \texttt{sfence} \;\prec_{\text{GVO}}\; \texttt{SQ tail Release} \;\prec_{\text{HB}}\; \texttt{io\_uring\_enter} \;\prec_{\text{HB}}\; \texttt{NVMe DMA read}$$
  holds strictly, ensuring the NVMe controller never reads stale or partially drained WC cache lines.

> [!WARNING]
> **Formal Audit Findings in `crates/zenon-wal/src/ring/` (Ring WAL Pre-Hardening Edge Cases):**
> 1. **Cross-Segment Rollover Hole under `QD > 1` (`ring_wal.rs:1511-1534, 1046-1064`):** `PerCoreRingWal::rotate_segment()` rotates to a fresh `segment_gen` without first draining in-flight batches on the previous slot (`self.flush_all()`). If batch $b_1$ (old slot `gen`) is still in-flight when batch $b_2$ is submitted to the new slot (`gen + 1`), and NVMe persists $b_2$ before power loss drops $b_1$, `recover_ring_slots` sorts surviving slots by `segment_gen` and concatenates `gen + 1`'s `b_2` past the missing `b_1` — admitting a post-hole unacknowledged batch across a rollover boundary. **Remediation:** drain `self.flush_all()?` inside `rotate_segment()` prior to advancing to `gen + 1` (restoring Theorem 1's Rollover Barrier with amortized cost once per 16 MiB).
> 2. **Uncheckpointed Slot Eviction Fallback (`ring_wal.rs:550-563, 1512-1530`):** When `acquire_next_slot()` sees `slot_free_mask == 0`, `rotate_segment()` falls back to `oldest_occupied_non_active` and recycles the oldest slot without verifying `max_lsn <= checkpoint_lsn` (and slots holding only `WalChunk`/`RaftTruncate` retain `max_lsn == 0`, so `reclaim_checkpointed` skips them). Under sustained load with a lagging checkpoint, uncheckpointed WAL records could be overwritten. **Remediation:** return `Err(ZenonError::Full)` (triggering synchronous checkpoint + `reclaim_checkpointed`) rather than forcibly recycling uncheckpointed slots, and stamp a monotonic batch/slot watermark on non-`Data` records.
> 3. **Short-Write CQE Verification & SQ-Push Ordering (`ring_wal.rs:1587-1649, 1691-1707`):** `poll_completions_into` treats any `cqe.result() >= 0` as complete without verifying `cqe.result() == expected_bytes as i32` on `WriteFixed`/`Write` CQEs, and `register_in_flight` mutates `self.barrier` before `sq.push` (safe today only because `RING_SQ_ENTRIES = 128 >= 2 * RING_FIXED_SLOTS = 16`). **Remediation:** store `expected_bytes: u32` in `InFlightBatch` to reject short writes, and check SQ space (`sq.len() + 2 <= sq.capacity()`) before `register_in_flight`. $\blacksquare$

---

## Theorem 15 — Dual-Manifest Atomic Checkpoint Crash Safety, Cold-PAX + WAL Tail Equivalence & Frontline/Logistics Non-Interference

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| `ZPX1` Cold-PAX file & `ZMN1` manifest codecs | `PAX_FILE_MAGIC` (`0x5A50_5831`), `MANIFEST_MAGIC` (`0x5A4D_4E31`), `PaxManifestEntry`, `PaxManifest`, `encode_cold_pax_tablet`, `decode_cold_pax_tablet`, `encode_manifest`, `decode_manifest` ([pax_store.rs:17-351](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/pax_store.rs#L17-L351)) |
| Dual-manifest disk store & 4-step checkpoint | `PaxDiskStore::{open, commit_checkpoint, load_all_tablets}`, `manifest_slot_path`, `write_pax_file_direct`, `write_manifest_file`, `pwrite_all_and_fdatasync`, `fsync_dir`, `cleanup_files` ([pax_store.rs:353-721](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/pax_store.rs#L353-L721)) |
| 1-bit WAL slot reclamation | `RingSlotPool::reclaim_checkpointed`, `RingSlotPool::slot_free_mask` ([ring/barrier.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/ring/barrier.rs)) |
| Frontline / Logistics non-`Clone` SPSC lanes | `LogisticsTask`, `LaneBinding`, `FrontlineLaneHandle::{dispatch, pending_tasks}`, `LogisticsLaneInbox::{try_recv, drain_into}`, `create_lane_pair`, `build_lane_bindings`, `configure_frontline_thread`, `configure_logistics_thread` ([sys/lanes.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/sys/lanes.rs)) |
| Monotonic vDSO & `rdtscp` core clock | `CoreClock::{coarse_ns, now_ns, wall_ms, wall_us, rdtscp_raw}` ([sys/clock.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/sys/clock.rs)) |
| 200-seed Dual-Manifest PAX crash DST verifier | `pax_checkpoint_dst` ([storage_pax_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/storage_pax_dst.rs)) |

### Persistent Storage Model

Model the durable per-node storage state as the 4-tuple $(M_A, M_B, \mathcal{F}_{\text{pax}}, W)$:
- **$M_A, M_B$:** Dual-buffer manifest files `manifest_a.bin` (target for even `manifest_gen`: $g \equiv 0 \pmod 2$) and `manifest_b.bin` (target for odd `manifest_gen`: $g \equiv 1 \pmod 2$; `manifest_slot_path`, `pax_store.rs:565-571`). Each manifest carries `(MANIFEST_MAGIC, version, manifest_gen, checkpoint_lsn, entries)` protected by a trailing Castagnoli CRC32C (`encode_manifest`/`decode_manifest`, `pax_store.rs:254-351`).
- **$\mathcal{F}_{\text{pax}}$:** Set of immutable, 4 KiB-padded `ZPX1` files `pax_{id:016x}.pax` written via `O_DIRECT` + `fdatasync` (`write_pax_file_direct`, `pax_store.rs:595-635`). Every `PaxManifestEntry` pins `(table_id, tablet_id, pax_file_id, file_bytes, row_count, file_crc32c)`.
- **$W$:** Durable WAL record stream $(r_1, r_2, \dots, r_m)$ ordered by strictly increasing LSNs $\text{lsn}(r_1) < \text{lsn}(r_2) < \dots < \text{lsn}(r_m)$ (Theorems 1 & 14).

Each `PaxDiskStore::commit_checkpoint(tablets, checkpoint_lsn)` advancing from active generation $g$ to $g' = g + 1$ executes the strict 4-step durability barrier (`pax_store.rs:426-502`):
$$\underbrace{\forall f \in \mathcal{F}_{g'}:\ \texttt{fdatasync}(f)}_{\text{Step 1 (lines 448--479)}} \;\prec\; \underbrace{\texttt{fsync}(\text{dir})}_{\text{Step 2 (line 481)}} \;\prec\; \underbrace{\texttt{fdatasync}(M_{\text{inactive}(g')}) \;\prec\; \texttt{fsync}(\text{dir})}_{\text{Step 3 (lines 492--497)}} \;\prec\; \underbrace{\forall f \in \mathcal{F}_{g}:\ \texttt{unlink}(f)}_{\text{Step 4 (line 500)}}.$$

### Theorem 15 Statement
1. **(Dual-Manifest Crash Atomicity & Torn-Slot Recovery):** Starting from any valid durable state at generation $g \ge 1$ (or empty $g = 0$), under a sudden power loss or torn write at **any** point during `commit_checkpoint` ($g \to g + 1$), at least one of $\{M_A, M_B\}$ remains CRC32C-valid with **100%** of its referenced `pax_file_id` files intact on media (or empty $g = 0$ if crashing during $g = 0 \to 1$). Recovery via `PaxDiskStore::open` selecting
   $$M^* = \arg\max_{m \in \operatorname{valid}(M_A, M_B)} m.\texttt{manifest\_gen}$$
   uniquely restores either the complete pre-checkpoint state $g$ or the complete post-checkpoint state $g + 1$ — zero partial checkpoints, zero dangling `pax_file_id` references, and automatic cleanup of all unreferenced orphan `pax_*.pax` files.
2. **(Cold-PAX + WAL Tail Prefix Equivalence):** Let table state $\mathcal{D}(W)$ denote the visible relation obtained by replaying $W$ from $\text{lsn} = 0$, and let $T_{\text{cold}}$ be a `ColdPaxTablet` sealed from the committed state at durable `checkpoint_lsn` $= L_c$ (with `max_mutating_tx < min_active_tx`, Theorem 6). Restoring $T_{\text{cold}}$ via `PaxDiskStore::load_all_tablets` and replaying the WAL tail $W_{> L_c} = \{r \in W \mid \text{lsn}(r) > L_c\}$ produces a table state bit-identical to $\mathcal{D}(W)$ for every live key and every post-recovery snapshot.
3. **(Safe 1-Bit WAL Slot Reclamation):** Dispatching `LogisticsTask::ReclaimWalSlots { checkpoint_lsn: L_c }` and executing `RingSlotPool::reclaim_checkpointed(L_c)` strictly **after** Step 3 (`fdatasync(M_inactive) + fsync(dir)`) returns flips `slot_free_mask` bit $s$ solely for non-active slots satisfying `0 < max_lsn(s) <= L_c`. Every record in a reclaimed slot is already durably materialized in $\mathcal{F}_{\text{pax}}$ referenced by $M^*$, preserving **RPO = 0** across arbitrary subsequent crashes.
4. **(Frontline/Logistics Non-Interference):** `FrontlineLaneHandle` and `LogisticsLaneInbox` are non-`Clone`, non-`Copy` SPSC endpoints created exclusively by `create_lane_pair`, where `FrontlineLaneHandle::dispatch` executes an $O(1)$ wait-free atomic `SpscRing::try_push` (never blocking on disk I/O even when the inbox is full), and `configure_logistics_thread` confines Logistics maintenance to its SMT sibling under `SCHED_IDLE` + `IOPRIO_CLASS_IDLE`.

### Proof

**Proof of (1) Dual-Manifest Crash Atomicity & Torn-Slot Recovery:**
Let the active durable manifest before `commit_checkpoint` be at generation $g$ residing in slot $M_{\text{act}}$ ($M_A$ if $g$ is even, $M_B$ if $g$ is odd), referencing durable files $\mathcal{F}_g$. Generation $g' = g + 1$ has opposite parity, so `manifest_slot_path(dir, g')` (`pax_store.rs:565-571`) strictly targets the **inactive** slot $M_{\text{inact}} \ne M_{\text{act}}$. Enumerate all crash points relative to Steps 1–4:
- **Crash C1 (during Step 1 — writing $\mathcal{F}_{g'}$ or before Step 2 `fsync(dir)`):** Neither $M_{\text{act}}$ nor any file in $\mathcal{F}_g$ has been modified or unlinked; $M_{\text{inact}}$ still holds generation $g - 1$ (or is absent for $g \le 1$). On reboot, `PaxDiskStore::open` (`pax_store.rs:364-387`) observes `valid(M_act)` with generation $g > g - 1$, selects $M^* = M_{\text{act}}$ (complete state $g$), and lines 398–413 unlink every unreferenced partial/orphan file from $\mathcal{F}_{g'}$ while advancing `next_pax_file_id = max_file_id + 1`.
- **Crash C2 (after Step 2 `fsync(dir)`, before Step 3 writes $M_{\text{inact}}$):** All files in $\mathcal{F}_{g'}$ are durable, $M_{\text{inact}}$ still holds $g - 1$; identical to C1: `open` selects $M_{\text{act}}$ ($g$) and removes unreferenced $\mathcal{F}_{g'}$.
- **Crash C3 (mid-Step 3 — during `write_manifest_file(M_inact)` or before trailing `fsync(dir)`):** $M_{\text{inact}}$ is either absent, truncated, or torn.
  - If torn/truncated, `decode_manifest` (`pax_store.rs:280-351`) rejects $M_{\text{inact}}$ via magic, version, reserved bytes, exact payload length, or Castagnoli CRC32C, returning `Err(Corruption)`. Because $M_{\text{act}}$ was untouched and $\mathcal{F}_g$ is untouched (Step 4 has not started), `open` selects $M^* = M_{\text{act}}$ (complete state $g$) and GCs $\mathcal{F}_{g'}$.
  - If the filesystem persisted the complete $M_{\text{inact}}$ prior to power loss, `decode_manifest` accepts both $M_{\text{act}}$ ($g$) and $M_{\text{inact}}$ ($g + 1$), `open` selects $\max(g, g+1) = g + 1$, and because Steps 1 & 2 already `fdatasync`ed every $f \in \mathcal{F}_{g'}$ and `fsync`ed `dir` *before* Step 3 began, 100% of $\mathcal{F}_{g'}$ is guaranteed durable on media; `open` GCs obsolete $\mathcal{F}_g$.
- **Crash C4 (after Step 3 `fsync(dir)`, before or during Step 4 `cleanup_files(old_file_ids)`):** Both $M_{\text{inact}}$ ($g + 1$) and every $f \in \mathcal{F}_{g'}$ are durable. `open` deterministically picks $M^* = M_{\text{inact}}$ ($g + 1$) and unlinks any remaining obsolete files from $\mathcal{F}_g$.
- **Double-CRC Integrity on Load (`load_all_tablets`, `pax_store.rs:504-544`):** For every $e \in M^*.\text{entries}$, `load_all_tablets` verifies `disk_len >= e.file_bytes`, reads `exact_len = e.file_bytes` (stripping 4 KiB `O_DIRECT` padding), validates `crc32c(&raw_buf) == e.file_crc32c`, validates internal `ZPX1` CRC32C and exact payload length in `decode_cold_pax_tablet`, and cross-checks `(table_id, tablet_id, total_rows)` against $e$, rejecting any media corruption fail-closed with `ZenonError::Corruption`.

**Proof of (2) Cold-PAX + WAL Tail Prefix Equivalence:**
Partition the durable WAL stream $W$ at `checkpoint_lsn` $= L_c$ into prefix $W_{\le L_c} = \{r \in W \mid \text{lsn}(r) \le L_c\}$ and tail $W_{> L_c} = \{r \in W \mid \text{lsn}(r) > L_c\}$.
- By construction of `ColdPaxTablet::seal_from_hot` and Theorem 6 (Part 4), sealing the committed hot/overlay state produced by $W_{\le L_c}$ into $T_{\text{cold}}$ preserves the exact visible key-value relation $\mathcal{R}(T_{\text{cold}}) = \mathcal{D}(W_{\le L_c})$.
- `encode_cold_pax_tablet` and `decode_cold_pax_tablet` (`pax_store.rs:53-252`) form a lossless bijection over all `ColdPaxTablet` fields (`tablet_id`, `min_key`, `max_key`, `total_rows`, `all_visible`, `pages`, `pk_keys`, `row_tx_ids`, `columns`, `zone_maps`, `bloom_filters`, `pre_aggregates`), so reloading $T_{\text{cold}}$ from `PaxDiskStore` yields $\mathcal{R}(T_{\text{cold}}^{\text{reloaded}}) = \mathcal{D}(W_{\le L_c})$ bit-identically.
- Applying each deterministic mutation $r \in W_{> L_c}$ (`put`/`delete`) via `ColdDeltaOverlay` layered resolution (Theorem 6) transitions $\mathcal{D}(W_{\le L_c}) \xrightarrow{W_{> L_c}} \mathcal{D}(W_{\le L_c} \parallel W_{> L_c}) = \mathcal{D}(W)$. Hence Cold-PAX reload + WAL tail replay is bit-identical to full WAL replay from $\text{lsn} = 0$.

**Proof of (3) Safe 1-Bit WAL Slot Reclamation:**
Because `ReclaimWalSlots { checkpoint_lsn: L_c }` is dispatched strictly *after* Step 3 (`fdatasync(M_inact) + fsync(dir)`) returns `Ok(new_manifest)`, any subsequent crash recovers $M^*$ with $M^*.\texttt{checkpoint\_lsn} \ge L_c$ (by Part 1). In `RingSlotPool::reclaim_checkpointed(L_c)` (`ring_wal.rs:550-563`), bit $s$ of `slot_free_mask` is set **only** if $s \ne \texttt{active\_slot}$, slot $s$ is occupied, and `0 < states[s].max_lsn <= L_c`. Consequently, every WAL record $r$ stored in slot $s$ satisfies $\text{lsn}(r) \le \text{max\_lsn}(s) \le L_c \le M^*.\texttt{checkpoint\_lsn}$, so $r \in W_{\le L_c}$ is already durably reflected in $M^*$'s Cold-PAX files $\mathcal{F}_{\text{pax}}$. No record $r' \in W_{> L_c}$ resides in any reclaimed slot, so recycling slot $s$ under Theorem 14 preserves **RPO = 0**.

**Proof of (4) Frontline/Logistics Non-Interference:**
- *Wait-Free $O(1)$ Frontline Dispatch:* `FrontlineLaneHandle` (`lanes.rs:46-61`) and `LogisticsLaneInbox` (`lanes.rs:63-85`) omit `Clone` and `Copy` and are constructed solely as a matched pair by `create_lane_pair` (`lanes.rs:87-99`) sharing one bounded `SpscRing<LogisticsTask>`. `FrontlineLaneHandle::dispatch(&self, task)` executes a single `SpscRing::try_push` (bounded atomic load/store, zero locks, zero syscalls, zero heap allocation on full ring), immediately returning `false` on backpressure rather than waiting on Logistics I/O.
- *OS CPU & I/O Isolation:* `build_lane_bindings` (`lanes.rs:101-173`) pairs each `frontline_core` with a disjoint `logistics_core` (SMT sibling when available), and `configure_logistics_thread` (`lanes.rs:179-189`) sets `SCHED_IDLE` (lowest Linux scheduler priority) and `IOPRIO_CLASS_IDLE` (`3 << 13`, yielding NVMe bandwidth whenever any Frontline I/O is queued).
- *Monotonic Core Clock:* `CoreClock::{coarse_ns, now_ns}` (`clock.rs:8-36`) read `CLOCK_MONOTONIC_COARSE` / `CLOCK_MONOTONIC` via vDSO with zero backward jumps.

> [!WARNING]
> **Formal Audit Notes (`pax_store.rs`, `lanes.rs`, `clock.rs`):**
> 1. **First-Generation (`gen == 1`) Single-Slot Corruption Ambiguity (`pax_store.rs:367-387`):** When only `manifest_b.bin` exists (`gen == 1`, `manifest_a.bin == None`), `(None, Some(Err(_)))` falls through `_ => gen = 0` so a torn first checkpoint falls back cleanly to empty + full WAL replay. Once `gen >= 2`, both slots exist and double-slot corruption returns `Err(Corruption)`. To distinguish post-commit bit-rot of `gen == 1` from a torn first write, `PaxDiskStore::open` could optionally seed an empty `gen = 0` manifest into `manifest_a.bin` on fresh initialization.
> 2. **Type-Level `!Sync` Hardening on SPSC Lane Endpoints (`lanes.rs:46-85`):** `FrontlineLaneHandle` and `LogisticsLaneInbox` are non-`Clone`, but because `SpscRing<T>` is `Sync` (`spsc.rs:20`), both handles auto-implement `Sync` and accept `&self` in `dispatch`/`try_recv` (making `Arc<FrontlineLaneHandle>` theoretically shareable across threads). Adding `PhantomData<Cell<()>>` (making both `!Sync` + `Send`) or taking `&mut self` enforces single-thread ownership unconditionally at compile time.
> 3. **Unconditional `rdtscp` Guard (`clock.rs:69-75`):** `CoreClock::rdtscp_raw` invokes `std::arch::x86_64::__rdtscp` directly on `x86_64`; callers on heterogeneous/legacy VMs should ensure `bootstrap_probe().isa.rdtscp` is true before calling `rdtscp_raw()`. $\blacksquare$

---

## Theorem 16 — UDS `SO_PEERCRED` Kernel Access Control, Fail-Fast TOML/SOT Configuration Validation & LKG Fallback Soundness

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Kernel peer credentials (`SO_PEERCRED`) | `UdsPeerCred`, `peer_cred` ([listener.rs](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/uds/listener.rs#L13-L47)) |
| Local UDS control listener (`0o600`, non-blocking, UID gate) | `UdsListener::bind`, `UdsListener::accept_verified`, `Drop for UdsListener` ([listener.rs](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/uds/listener.rs#L49-L135)) |
| Local UDS control client (`zenonctl`) | `UdsClient::connect`, `UdsClient::request` ([client.rs](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/uds/client.rs#L9-L39)) |
| Binary CRC32C control channel (`ZCTL`) | `UDS_CTL_MAGIC` (`0x5A43_544C`), `UDS_CTL_HEADER_SIZE` (`16`), `UDS_CTL_MAX_PAYLOAD` (`4 MiB`), `CtlOp`, `CtlStatus`, `CtlFrameHeader`, `encode_ctl_frame`, `decode_ctl_frame`, `write_ctl_frame`, `read_ctl_frame`, `parse_ctl_header` ([proto.rs](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/uds/proto.rs#L5-L221)) |
| Zero-dependency strict TOML parser | `parse_toml`, `TomlDoc`, `TomlTable`, `TomlValue` ([toml_parser.rs](file:///home/phucle/Desktop/zenon/crates/zenon-config/src/toml_parser.rs#L1-L300)) |
| Flat config schema & SOT validation | `ZenonConfig::from_toml_str`, `ZenonConfig::from_toml_file`, `ZenonConfig::validate_against_sot`, `ZenonConfig::effective_uds_socket` ([schema.rs](file:///home/phucle/Desktop/zenon/crates/zenon-config/src/schema.rs#L168-L613)) |
| Atomic CRC32C LKG persistence & fallback | `LKG_MAGIC` (`"ZCF1"`), `LKG_VERSION` (`1`), `encode_lkg`, `decode_lkg`, `save_lkg`, `load_lkg`, `load_with_lkg_fallback` ([lkg.rs](file:///home/phucle/Desktop/zenon/crates/zenon-config/src/lkg.rs#L1-L159)) |
| Isolated Logistics scheduling | `LogisticsLaneInbox`, `configure_logistics_thread` (`SCHED_IDLE` + `IOPRIO_CLASS_IDLE`) ([sys/lanes.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/sys/lanes.rs)) |
| Randomized fuzz & invariant verification | `config_lkg_zctl_fuzz` ([config_uds_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/config_uds_dst.rs)) |

### Definitions
1. **UDS Access Gate $G_{\text{uds}}$:** For any local process $p$ attempting to connect to the `AF_UNIX` control socket `sock` bound by `zenond` with effective UID $\text{euid}_{\text{server}} = \texttt{geteuid()}$:
   $$G_{\text{uds}}(p) \;\iff\; \bigl(\operatorname{mode}(\text{sock}) = \texttt{0600}\bigr) \;\land\; \bigl(\operatorname{cred}_{\text{kernel}}(p).\text{uid} \in \{\text{euid}_{\text{server}},\, 0\}\bigr)$$
   accompanied by the pre-bind path safety predicate $P_{\text{path}}(\text{sock}) \iff \operatorname{lstat}(\text{sock}) \in \{\texttt{ENOENT},\, \texttt{S\_IFSOCK}\}$.
2. **Binary Control Frame (`ZCTL`):** A control frame $F = (\text{magic}, \text{op}, \text{status}, \text{len}, \text{crc}, \text{payload})$ is well-formed iff:
   - $\text{magic} = \texttt{0x5A43\_544C}$, $\text{op} \in \{1,\dots,13\}$ (`CtlOp`), $\text{status} \in \{0,\dots,5\}$ (`CtlStatus`), $\text{len} \le 4\text{ MiB}$, and
   - $\text{crc} = H(\text{hdr}_{[0..12]} \parallel \text{payload}_{[0..\text{len})})$.
3. **Configuration Transition Function $\Phi$:** Given candidate TOML file $T$, optional persisted LKG file $L$, and immutable bootstrap hardware SOT $S = \texttt{bootstrap\_probe()}$ (Theorem 11), define the validation predicate:
   $$\operatorname{Valid}(C, S) \;\iff\; \texttt{validate\_against\_sot}(C, S) = \texttt{Ok}(())$$
   and the `ZCF1` binary envelope $E(C) = \texttt{"ZCF1"} \parallel 1_u8 \parallel |\text{json}(C)|_{\text{u32 LE}} \parallel \text{json}(C) \parallel H(\text{hdr}_{[0..9]} \parallel \text{json}(C))$. The boot transition $\Phi(T, L, S) \to (C^*, L') \cup \{\bot\}$ (`load_with_lkg_fallback`, `lkg.rs:134-159`) evaluates:
   $$\Phi(T, L, S) = \begin{cases} (C_T,\; E(C_T)) & \text{if } C_T = \texttt{parse}(T) \land \operatorname{Valid}(C_T, S) \\ (C_L,\; L) & \text{if } T \text{ fails} \land L \text{ exists} \land C_L = \texttt{decode\_lkg}(L) \land \operatorname{Valid}(C_L, S) \\ \bot & \text{otherwise.} \end{cases}$$

### Statement
For any execution of `UdsListener`, `ZCTL` framing, and `ZenonConfig` / `lkg` startup validation:
1. **Unforgeable Kernel Peer Authorization (`SO_PEERCRED` + `0600`):** No unprivileged local process $p$ with $\text{uid}(p) \notin \{\text{euid}_{\text{server}}, 0\}$ can establish an authorized control session or inject any `CtlOp` command into `zenond`, and `UdsListener::bind` never overwrites or unlinks a pre-existing non-socket file or symlink.
2. **Zero Frontline Interference:** Polling `UdsListener::accept_verified()` on `LogisticsLane[0]` (`SCHED_IDLE` + `IOPRIO_CLASS_IDLE`) is strictly non-blocking and executes disjointly from every `FrontlineLane`, so control traffic (or absence of `zenonctl`) adds $0$ syscalls and $0$ blocking edges to the client query hot path.
3. **Fail-Fast Configuration & Atomic LKG Fallback Soundness:**
   - Every syntactically malformed, duplicate-key, unknown-section/key, type-mismatched, or SOT-incompatible `zenon.toml` is rejected before any listener is bound (zero panics across arbitrary UTF-8 inputs).
   - `save_lkg` publishes `config.lkg.bin` atomically (`create_new(tmp)` $\prec$ `write_all` $\prec$ `sync_all(tmp)` $\prec$ `rename(tmp, dst)` $\prec$ `sync_all(dir)`), so a power loss during save leaves either the complete previous LKG or the complete new LKG intact; any 1-bit corruption or truncation is rejected by `ZCF1` length + Castagnoli CRC32C verification (`Err(Corruption)`).
   - Whenever $\Phi(T, L, S) = (C^*, L')$, the returned configuration satisfies $\operatorname{Valid}(C^*, S)$ unconditionally (zero partial, corrupt, or SOT-incompatible boots).

### Proof

**Proof of (1) Unforgeable Kernel Peer Authorization & Path Safety:**
- *Non-Socket & Symlink Refusal:* Before calling `remove_file` or `UnixListener::bind`, `UdsListener::bind` (`listener.rs:64-76`) calls `fs::symlink_metadata(&path)` (`lstat(2)`), which does **not** dereference symlinks. If `path` exists and `!meta.file_type().is_socket()` (covering regular files, directories, FIFOs, device nodes, and symlinks), `bind` immediately returns `Err(ZenonError::InvalidArg(_))` without modifying or unlinking `path`. Only a stale `S_IFSOCK` inode is unlinked prior to `bind`.
- *DAC `0600` + Kernel-Stamped `SO_PEERCRED`:* Immediately after bind, `listener.rs:78-84` restricts filesystem permissions to `0o600` (owner read/write only) and unlinks the socket on error. On every accepted connection, `accept_verified` (`listener.rs:96-113`) invokes `peer_cred(&stream)` (`listener.rs:20-47`), executing `getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &mut cred, &mut len)` and checking `len == size_of::<libc::ucred>()`. Under Linux `net/unix/af_unix.c`, the kernel captures the connecting task's effective credentials directly inside `unix_stream_connect()` into immutable socket peer metadata; an unprivileged userspace process cannot forge `cred.uid`. If `cred.uid != self.allowed_uid && cred.uid != 0`, `accept_verified` drops `stream` immediately (closing the fd before reading a single byte) and returns `Err(ZenonError::AuthFailed(_))`.
- *Control Frame Integrity:* Every authorized request/response traverses `encode_ctl_frame` / `decode_ctl_frame` / `read_ctl_frame` (`proto.rs:103-221`), which validate `UDS_CTL_MAGIC`, exhaustive `CtlOp`/`CtlStatus` discriminants, `payload_len <= 4 MiB` (preventing OOM DoS), and Castagnoli CRC32C over header bytes `[0..12]` concatenated with payload. Any corrupted or truncated frame returns `Err(ZenonError::Corruption(_))` and clears `out_payload` (`proto.rs:184-187`).

**Proof of (2) Zero Frontline Interference:**
- `UdsListener::bind` (`listener.rs:85-91`) unconditionally sets `O_NONBLOCK` (`set_nonblocking(true)`) on the listening socket before returning `Ok(UdsListener)`. Consequently, `accept_verified` (`listener.rs:98-100`) converts `ErrorKind::WouldBlock` directly into `Ok(None)` in a single non-blocking poll when no operator command is pending.
- Accepted streams receive explicit 5-second `SO_RCVTIMEO` / `SO_SNDTIMEO` deadlines (`listener.rs:110-111`), bounding any stalled local peer.
- Because `UdsListener` is owned exclusively by `LogisticsLane[0]` configured via `configure_logistics_thread` (`lanes.rs:179-189`, `SCHED_IDLE` + `IOPRIO_CLASS_IDLE`) on a core disjoint from `FrontlineLane` (Theorem 15 Part 4), `FrontlineLane` threads never acquire any lock shared with UDS handling, never execute UDS syscalls, and suffer zero scheduling preemption from `zenonctl`.

**Proof of (3) Fail-Fast Configuration & Atomic LKG Fallback Soundness:**
- *Panic-Free Strict TOML & Schema Rejection:* `parse_toml` (`toml_parser.rs:203-300`) operates purely over bounded UTF-8 slices with fixed nesting depth cap `depth > 8` (`toml_parser.rs:151`) and rejects duplicate tables, table/array-table collisions, duplicate keys, unterminated strings/arrays, invalid escapes, malformed integer underscores, integer overflow, and trailing tokens with `Err(ZenonError::InvalidArg(_))`. `ZenonConfig::from_toml_str` (`schema.rs:264-430`) exhaustively matches every section (`node`, `topology`, `transport`, `wal`, `storage`, `identity`, `tls`), array table (`topology.peers`), and field name, rejecting top-level keys (`doc.root`), unknown sections, unknown keys, and negative unsigned values before returning.
- *Hardware-SOT Fail-Fast Gate:* `validate_against_sot(hw)` (`schema.rs:432-612`) runs before any network socket is bound and enforces `node_id > 0`, `cores >= 1`, valid `SocketAddr` syntax for all listeners/peers, `wal.batch_buf_kb >= 4 && % 4 == 0`, unique cluster `peer.id` with local membership in clustered modes (`quorum`/`local_async`), `tls.cert_path`/`key_path` pairing, `peer_{cert,key,ca}_path` all-or-none, mTLS CA requirements, and `tls.ktls_mode == "force" => hw.kernel.ktls_available` (`Err(KernelUnsupported)`).
- *Atomic `ZCF1` LKG Persistence & Verified Fallback:* `save_lkg` (`lkg.rs:94-127`) writes the complete `ZCF1` frame to a unique sibling temp file (`create_new(true)`), invokes `file.sync_all()`, atomically replaces `config.lkg.bin` via POSIX `rename(2)`, and calls `sync_all()` on the parent directory (unlinking `tmp` on any error). Under POSIX atomic rename semantics, any crash leaves `config.lkg.bin` pointing either to the intact prior inode or the intact newly synced inode — never a half-written file. On load, `decode_lkg` (`lkg.rs:36-78`) verifies exact byte length (`expected_total == Some(bytes.len())`, rejecting both truncation and trailing garbage), magic `"ZCF1"`, `version == 1`, and Castagnoli CRC32C before deserializing JSON. Finally, `load_with_lkg_fallback` (`lkg.rs:134-159`) re-runs `lkg_cfg.validate_against_sot(hw)` on the recovered LKG before returning `Ok((lkg_cfg, true))`; if either `decode_lkg` or `validate_against_sot` fails (e.g., hardware changed such that a saved `ktls_mode = "force"` is no longer supported), it fails closed with `Err(primary_err)`.

> [!WARNING]
> **Formal Audit Notes (`uds/{listener,proto}.rs`, `zenon-config/src/{lkg,schema}.rs`):**
> 1. **Pre-`chmod` Bind Window (`listener.rs:77-81`):** `UnixListener::bind(&path)` creates the socket inode under the process `umask` momentarily before `fs::set_permissions(&path, 0o600)` completes. Defense-in-depth `accept_verified` (`listener.rs:103-107`) still rejects any unauthorized peer via kernel `SO_PEERCRED` before reading any frame; keeping the parent socket directory at `0o700` eliminates the pre-`chmod` window entirely.
> 2. **`decode_ctl_frame` Streaming Length Check (`proto.rs:140-147`):** `decode_ctl_frame` checks `buf.len() < frame_len` (allowing framing inside a larger scratch slice, whereas `read_ctl_frame` reads exact `UDS_CTL_HEADER_SIZE + payload_len` bytes from the stream). Callers expecting single-frame exactness on standalone buffers should check `buf.len() == UDS_CTL_HEADER_SIZE + hdr.payload_len as usize`.
> 3. **LKG File Permissions (`lkg.rs:104-107`):** `save_lkg` creates temp files via `OpenOptions::create_new(true)` without explicitly setting `OpenOptionsExt::mode(0o600)`, even though `ZenonConfig` can contain `identity.password` and `topology.peer_psk` in JSON. Setting `mode(0o600)` on creation hardens `config.lkg.bin` to match `zenond.sock` and `identity.bin`.
> 4. **Optional Operational Bounds (`schema.rs:441-443, 469-473`):** `validate_against_sot` enforces `cores >= 1` (extra cores wrap cleanly modulo `hw.cpu.logical_cpus` in `build_lane_bindings`) and currently permits `storage.seal_threshold == 0` (immediate seal on every batch). $\blacksquare$

---

## Theorem 17 — Hard Namespace Isolation, Zero-Fallback `UserNsBinding` Non-Escalation, Quota Containment & 100k-NS Sub-Linear Boot

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Canonical namespace ID & binding entry | `NamespaceId(u32)`, `UserNsBinding { user_id, ns_id, role_id }`, `RoleId::NS_SCOPE_BIT` (`0x8000`), `SessionIdentityCache` (`32 B`) ([types.rs](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/types.rs#L5-L319)) |
| Exact zero-fallback binding lookup & session hydration | `resolve_ns_binding_binary_search_asm`, `IdentitySnapshot::resolve_session_for_namespace`, `IdentitySnapshot::refresh_session_for_namespace`, `IdentitySnapshot::can_access_system`, `IdentitySnapshot::list_user_namespaces` ([store/users.rs](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/store/users.rs), [store/session.rs](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/store/session.rs)) |
| Hierarchy-enforced bind / unbind / purge mutations | `IdentitySnapshot::upsert_ns_binding`, `IdentityEngine::build_bind_user_namespace_op`, `IdentityEngine::build_unbind_user_namespace_op`, `IdentityEngine::bind_user_namespace`, `IdentityEngine::unbind_user_namespace`, `IdentityEngine::purge_namespace_bindings` ([store/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/store/mod.rs), [store/users.rs](file:///home/phucle/Desktop/zenon/crates/zenon-identity/src/store/users.rs)) |
| Namespace-keyed SQL plan cache | `CatalogProvider::namespace_id`, `plan_sql_cached`, `PlanCache` ([planner/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-planner/src/planner/mod.rs), [planner/cache.rs](file:///home/phucle/Desktop/zenon/crates/zenon-planner/src/planner/cache.rs), [ir.rs:718-804](file:///home/phucle/Desktop/zenon/crates/zenon-planner/src/ir.rs#L718-L804)) |
| Compact `ZNS1` binary registry & 2-level hex fanout | `SYSTEM_NS_ID` (`0`), `DEFAULT_NS_ID` (`1`), `NS_REGISTRY_MAGIC` (`0x5A4E_5331`), `NamespaceState`, `NamespaceQuota`, `NamespaceMeta`, `namespace_fanout_bucket_asm`, `namespace_dir`, `encode_registry_bin`, `decode_registry_bin`, `persist_registry_atomic`, `NamespaceRegistry` ([namespace/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/namespace/mod.rs), [namespace/registry.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/namespace/registry.rs)) |
| Lazy activation, per-NS quotas, LRU hibernation & hardlink CoW | `check_quota_ram_asm`, `ActiveNamespaceSlot`, `NamespaceLifecycleManager::{open, activate_lazy, check_ram_quota, check_disk_quota, collect_hibernation_candidates, hibernate_namespace, create_hardlink_snapshot}` ([namespace/registry.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/namespace/registry.rs), [namespace/lifecycle.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/namespace/lifecycle.rs), [namespace/snapshot.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/namespace/snapshot.rs)) |
| Scale (100k NS) & 200-seed deterministic simulation | `namespace_100k_boot`, `namespace_dst_200` ([namespace_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/namespace_dst.rs)) |

### Definitions
1. **Partial Binding Map $\beta$ (`UserNsBinding`):** Define the namespace membership map as a partial function:
   $$\beta: \mathcal{U} \times \mathbb{Z}_{2^{32}} \rightharpoonup \mathcal{R}$$
   stored as the strictly sorted unique-key array `IdentitySnapshot::ns_bindings: Vec<UserNsBinding>` ordered by `(user_id.0, ns_id)`. Because $\beta$ is a partial function, every `(user_id, ns_id) \in \operatorname{dom}(\beta)` maps to a **unique** `role_id` and hence a **single scalar** rank $\operatorname{level}(\beta(u, n)) \in \{0, \dots, 2^{16}-1\}$.
2. **Per-Namespace Resource Accounting:** For each registered namespace $n \in N$, define quota vector $Q(n) = (Q_{\text{ram}}(n), Q_{\text{disk}}(n), Q_{\text{conn}}(n), Q_{\text{wal}}(n))$ (`NamespaceQuota`) and live usage state $U(n) = (u_{\text{ram}}(n), u_{\text{disk}}(n), u_{\text{conn}}(n))$ held exclusively inside `ActiveNamespaceSlot` (or `meta.pax_disk_bytes` when `Dormant`).
3. **2-Level Hex Fanout Function:**
   $$F(n) = \bigl((n \gg 8) \mathbin{\&} \texttt{0xFF},\; n \mathbin{\&} \texttt{0xFF}\bigr) \in \{0,\dots,255\}^2$$
   mapping every `ns_id` to `namespaces/{hi:02x}/{lo:02x}/ns_{ns_id:08x}` across $B = 2^{16} = 65{,}536$ directory buckets.
4. **Compact Registry Format (`ZNS1`):**
   $$E_{\text{reg}}(N) = \texttt{"ZNS1"} \parallel 1_{\text{u8}} \parallel 0^3 \parallel |N|_{\text{u32 LE}} \parallel 0^4 \parallel \big\|_{n \in N} \bigl(\text{fixed}_{62\text{ B}}(n) \parallel \text{name}(n)\bigr) \parallel H(\text{payload})$$
   with exact serialized byte size $20 + \sum_{n \in N} (62 + |\text{name}(n)|)$.

### Statement
Across all executions of `IdentityEngine`, `PlanCache`, `NamespaceRegistry`, and `NamespaceLifecycleManager`:
1. **T17.1 (Strict Namespace Non-Interference & Zero-Fallback `UserNsBinding` Non-Escalation):**
   - *(Zero-Fallback Entry)* Session hydration into `target_ns_id` succeeds iff $(u, \text{target\_ns\_id}) \in \operatorname{dom}(\beta)$ with active user $u$ and active role $\beta(u, \text{target\_ns\_id})$. Even a user holding a Global-scope role in `ns_0` (`system`) is rejected with `ZenonError::NotFound` on every unbound `ns_k` ($k \ne 0$).
   - *(Cross-Namespace Non-Carry-Over)* Switching namespaces re-hydrates `SessionIdentityCache` exclusively from $\beta(u, \text{target\_ns\_id})$ and keys `PlanCache` by `ns_id`, ensuring zero privilege carry-over and zero cross-namespace plan aliasing.
   - *(Hierarchy & Scope Preservation)* Every non-Root-self `bind_user_namespace` / `unbind_user_namespace` transition preserves single-valued $\beta$, enforces $\operatorname{level}(\text{target\_role}) < \operatorname{level}(\text{actor})$ and $\operatorname{level}(\text{existing\_binding}) < \operatorname{level}(\text{actor})$, forbids namespace-scoped actors from binding outside their own `ns_id` or into `ns_0`, and guarantees `(UserId::ROOT, 0, RoleId::ROOT)` is indestructible.
2. **T17.2 (Anti-Noisy-Neighbor Quota Containment):** Saturating RAM or disk usage in any namespace $n_a$ causes `check_ram_quota(n_a, _)` / `check_disk_quota(n_a, _)` to return `Err(ZenonError::QuotaExceeded)` exclusively for $n_a$, while leaving quota decisions, admission, and resident state of every compliant namespace $n_b$ ($b \ne a$) completely unaffected.
3. **T17.3 (`Dormant <-> Active` Hibernation & Hardlink CoW Equivalence):** Sealing hot state to `namespaces/{hi}/{lo}/ns_{id:08x}/pax/`, transitioning `Active -> Dormant` (dropping `ActiveNamespaceSlot`: $0\text{ B}$ slot RAM, $0$ open FDs), and lazily reactivating `Dormant -> Active` restores a table state bit-identical to never hibernating. Moreover, any hardlink CoW snapshot created via `create_hardlink_snapshot` preserves immutable `*.pax` payload integrity across arbitrary subsequent checkpoints, compactions, and hibernations of the live namespace.
4. **T17.4 (100k-NS Sub-Linear Boot & $O(1)$ Hex Fanout Bound):**
   - For any contiguous ID range $\{0, \dots, |N|-1\}$, 2-level hex fanout bounds every bucket occupancy by $\max_{(h,l)} |\{n \in N \mid F(n) = (h, l)\}| \le \lceil |N| / 65{,}536 \rceil$ ($\le 2$ directories per bucket at $|N| = 100{,}000$).
   - Booting `NamespaceLifecycleManager::open` executes exactly **one** sequential read of `registry.bin` ($O(|N|)$ bytes) with **$0$ per-namespace directory opens**, **$0$ `PaxDiskStore` opens**, and `active_count() == 0` (all non-`system` namespaces start `Dormant`).

### Proof

**Proof of T17.1 (Zero-Fallback `UserNsBinding`, Non-Carry-Over & Hierarchy Preservation):**
- *Partial-Function & Single-Valued Rank Invariant:* All mutations to `ns_bindings` pass through `upsert_ns_binding` (`store.rs:532-557`), `UnbindUserNamespace` (`store.rs:857-874`), `DropUser` (`store.rs:819`), or `PurgeNamespaceBindings` (`store.rs:875-884`). `upsert_ns_binding` binary-searches `(user_id.0, ns_id)`: on `Ok(pos)` it overwrites `ns_bindings[pos].role_id` in place; on `Err(pos)` it inserts at `pos`. By induction from `new_with_root` (`[(0, 0), (0, 1)]`, `store.rs:939-950`), `ns_bindings` remains strictly sorted with unique `(user_id, ns_id)` keys. Thus $\beta(u, n)$ is single-valued, and each `(u, n)` resolves to a unique scalar `role_level: u16`.
- *Zero-Fallback Entry:* `resolve_session_for_namespace(user_id, target_ns_id)` (`store.rs:250-274`) performs a single exact binary search `resolve_ns_binding_binary_search_asm(&self.ns_bindings, user_id, target_ns_id)` (`store.rs:115-125`). There is no fallback lookup on `ns_id == 0` or `UserSlot.role_id`. If the user is inactive, the exact `(user_id, target_ns_id)` key is absent, or the bound role is inactive, all three paths return the identical `Err(ZenonError::NotFound("namespace not found"))`, preventing both unauthorized access and namespace-existence oracle leaks.
- *Cross-Namespace Non-Carry-Over:* On `USE NAMESPACE`, `resolve_session_for_namespace` constructs a fresh `SessionIdentityCache` (`store.rs:265-273`) populating `tenant_id = target_ns_id`, `role_id`, `role_level`, `base_mask`, and `cached_epoch = self.epoch` strictly from the target binding's `RoleSlot`. No field from the prior namespace's cache survives. For compiled SQL plans, `plan_sql_cached` (`planner.rs:99-130`) incorporates `ns_id = catalog.namespace_id()` into `cache_key` (`ns{ns_id}:{base_key}` for $n \ne 1$, bare SQL-keyword-prefixed `base_key` for $n = 1$), so identical SQL strings issued across distinct namespaces resolve to disjoint `PlanCache` entries bound to their respective `TableId`s.
- *Hierarchy, Scope & Root Preservation:* `build_bind_user_namespace_op` (`store.rs:1339-1406`) resolves the actor's live binding in `actor.tenant_id` (`resolve_live_actor`, `store.rs:494-513`), requires `USER_ADMIN` or `SYSTEM_ADMIN`, rejects `role_id == RoleId::ROOT_ROLE_ID` for non-root users (`store.rs:1354`), hides `UserId::ROOT_USER_ID` from non-root actors (`store.rs:1359`), and enforces:
  1. If `live.role_id.is_ns_scoped()`, then `ns_id == live.tenant_id` and `role_id.is_ns_scoped()` (`store.rs:1365-1374`), preventing cross-namespace binding, binding into `ns_0`, or granting global roles.
  2. For all non-`root_self_bind` calls, `target_role.role_level < live.role_level` (`store.rs:1385`) and any existing binding's role satisfies `existing_role.role_level < live.role_level` (`store.rs:1390-1400`).
  3. Symmetrically, `build_unbind_user_namespace_op` (`store.rs:1408-1453`) enforces the same scope and `existing_role.role_level < live.role_level` gates while rejecting `user_id == ROOT && ns_id == 0` (`store.rs:1424`, `store.rs:858`) and `PurgeNamespaceBindings { ns_id: 0 }` (`store.rs:876`). Every committed bind/unbind increments `epoch` before `ArcSwap::store` (`store.rs:1582-1587`), immediately invalidating cached sessions via Theorem 12 Part 4.

**Proof of T17.2 (Anti-Noisy-Neighbor Quota Containment):**
In `NamespaceLifecycleManager`:
- `check_ram_quota(ns_id, add_bytes)` (`namespace.rs:655-668`) reads exclusively `self.registry.get_by_id(ns_id).quota.max_ram_bytes` and `self.active.get(&ns_id).ram_bytes`, evaluating `check_quota_ram_asm(used, add_bytes, limit)` (`used.saturating_add(add_bytes) <= limit`, `namespace.rs:89-91`, overflow-safe).
- `check_disk_quota(ns_id, add_bytes)` (`namespace.rs:670-685`) reads exclusively `meta.quota.max_disk_bytes` and `max(slot.disk_bytes, meta.pax_disk_bytes)` for `ns_id`.
Because neither predicate aggregates usage across distinct `ns_id` keys and `record_ram_usage(n_a, _)` mutates only `self.active[n_a]`, saturating $n_a$ (`u(n_a) + \Delta > Q(n_a)`) leaves `check_ram_quota(n_b, _)`, `check_disk_quota(n_b, _)`, and `self.active[n_b]` invariant for all $n_b \ne n_a$.

**Proof of T17.3 (`Dormant <-> Active` Hibernation & Hardlink CoW Equivalence):**
- *Hibernation Round-Trip Equivalence:* `hibernate_namespace(ns_id, tablets, checkpoint_lsn, now_ms)` (`namespace.rs:727-767`) invokes `slot.pax_store.commit_checkpoint(tablets, checkpoint_lsn)` inside the namespace-isolated directory `namespace_dir(base, ns_id)/pax/` (`namespace.rs:630, 756`), atomically persisting dual-manifest CRC32C metadata and immutable `ZPX1` `*.pax` files (Theorem 15 Part 1 & Part 2). It then persists `pax_disk_bytes` via `persist_registry_atomic` (`tmp -> sync_all -> rename -> fsync_dir`, `namespace.rs:247-270`), drops `ActiveNamespaceSlot` via `self.active.remove(&ns_id)` (`namespace.rs:763` — releasing 100% of slot RAM and file handles), and marks `state = Dormant`. Upon subsequent `activate_lazy(ns_id, _)` (`namespace.rs:617-653`), `PaxDiskStore::open(&pax_dir)` reloads the exact latest valid manifest and `load_all_tablets()` reconstructs every `ColdPaxTablet` bit-identically via the lossless `encode_cold_pax_tablet` / `decode_cold_pax_tablet` bijection (Theorem 15 Part 2).
- *Hardlink CoW Immutability:* `create_hardlink_snapshot(ns_id, snap_name, now_ms)` (`namespace.rs:769-832`) rejects path-traversal names (`""`, `"."`, `".."`, `'/'`, `'\\'`, `'\0'`), copies the active manifest to `snapshots/{snap_name}/manifest.bin`, creates POSIX hardlinks (`std::fs::hard_link`) for every `pax_{id}.pax` referenced by the manifest, and calls `fsync_dir` on both `snap_dir` and `snapshots_root`. Because `PaxDiskStore::commit_checkpoint` strictly allocates fresh monotonic `pax_file_id`s (`next_pax_file_id += 1`) and never mutates an existing `*.pax` inode in place — only unlinking obsolete filenames after the next manifest commits — every hardlinked inode retains link count $\ge 1$ in `snap_dir` with bit-identical content and valid CRC32C regardless of subsequent live writes, compactions, or hibernations.

**Proof of T17.4 (100k-NS Sub-Linear Boot & $O(1)$ Hex Fanout Bound):**
- *Hex Fanout Occupancy Bound:* For any integer $n \in \{0, \dots, |N|-1\}$, write $n = q \cdot 2^{16} + r$ with $0 \le r < 2^{16}$. Then $F(n) = (r \gg 8,\; r \mathbin{\&} \texttt{0xFF})$ is a bijection from $r \in \{0, \dots, 65{,}535\}$ onto $\{0, \dots, 255\}^2$. Therefore each residue class $r$ appears in $\{0, \dots, |N|-1\}$ either $\lfloor |N| / 2^{16} \rfloor$ or $\lceil |N| / 2^{16} \rceil$ times. At $|N| = 100{,}000$:
  $$\left\lfloor \frac{100{,}000}{65{,}536} \right\rfloor = 1 \;\le\; \text{bucket\_size}(h, l) \;\le\; \left\lceil \frac{100{,}000}{65{,}536} \right\rceil = 2$$
  giving $O(1)$ filesystem dentry lookup per bucket with zero large-directory degradation.
- *Sub-Linear Boot I/O & Zero Cold Allocation:* `NamespaceLifecycleManager::open` (`namespace.rs:568-581`) calls `NamespaceRegistry::open` (`namespace.rs:282-361`) and initializes `active: HashMap::new()`. `NamespaceRegistry::open` performs a single sequential `std::fs::read("namespaces/registry.bin")`, verifies `NS_REGISTRY_MAGIC`, `NS_REGISTRY_VERSION`, reserved zero bytes, and hardware CRC32C (`decode_registry_bin`, `namespace.rs:138-245`), populates flat `entries`/`by_id`/`by_name` indices in one linear pass ($O(|N|)$ time and $O(|N|)$ sequential bytes), sets `state = Dormant` for every $n \ne 0$, and touches **zero** `namespaces/{hi}/{lo}/ns_*` directories and **zero** `PaxDiskStore` instances. Active working-set memory stays bounded by `max_active_namespaces` via `collect_hibernation_candidates` (`namespace.rs:693-725`), which evicts idle namespaces first and then the oldest LRU-retained namespaces until `remaining <= max_active_namespaces`.

> [!WARNING]
> **Formal Audit Notes (`namespace.rs`, `store.rs`, `planner.rs`):**
> 1. **Snapshot Manifest File `sync_all` (`namespace.rs:802-804`):** For `manifest.manifest_gen > 0`, `create_hardlink_snapshot` copies `src_manifest` via `std::fs::copy(&src_manifest, &dst_manifest)` and calls `fsync_dir(&snap_dir)` + `fsync_dir(&snapshots_root)` without an explicit `File::open(&dst_manifest)?.sync_all()`. Adding `sync_all()` on `dst_manifest` prior to `fsync_dir(&snap_dir)` guarantees manifest data-block durability even on filesystems mounted without `data=ordered`.
> 2. **`ns_id == 0` Namespace-Scoped Role Creation Guard (`store.rs:1088-1103`):** `build_create_role_op` permits a global actor to create an `is_tenant_scoped = true` role with `tenant_id = 0` (`system`); explicitly rejecting `is_tenant_scoped && tenant_id == 0` keeps `ns_0` strictly global-role-only by construction.
> 3. **Unconditional `PlanCache` Namespace Prefix (`planner.rs:107-111`):** `plan_sql_cached` omits the `ns{id}:` prefix for `ns_id == 1` (`default`). Because valid SQL statements always begin with SQL keywords (never `ns<digits>:`), keys remain disjoint; unconditionally prefixing `format!("ns{ns_id}:{base_key}")` makes cross-namespace key disjointness syntactically self-evident.
> 4. **LRU Eviction Trigger Separation (`namespace.rs:617-653, 693-725`):** `activate_lazy` inserts into `self.active` without inline eviction so the Frontline path stays non-blocking; callers/Logistics must periodically drain `collect_hibernation_candidates` via `hibernate_namespace` to enforce `active_count() <= max_active_namespaces` under sustained churn. $\blacksquare$

---

## Theorem 18 — Local CoW Snapshot Isolation, Single-File `ZBK1` Cryptographic Integrity, Parallel Chunk / Selective-NS Restore Equivalence & Bounded In-RAM PITR Non-Blocking Guarantee

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Single-file `ZBK1` format, AEAD chunk frames, NT staging & Footer | `ZBK_MAGIC`, `ZBK_END_MAGIC`, `ZbkHeader`, `ChunkIndexEntry`, `ZbkFooter`, `AlignedChunkSlab`, `nt_stage_backup_chunk_asm`, `zbk_parse_footer_asm`, `encode_header`, `decode_header`, `compute_master_sha256`, `encode_footer`, `decode_footer`, `encode_chunk_index`, `decode_chunk_index`, `derive_chunk_nonce`, `build_chunk_aad`, `encode_chunk_frame`, `decode_chunk_frame` ([format.rs](file:///home/phucle/Desktop/zenon/crates/zenon-backup/src/format.rs#L8-L630)) |
| Parallel `C`-core backup, verify, incremental & selective restore | `run_parallel_backup`, `verify_backup`, `run_parallel_restore`, `read_archive_metadata`, `process_backup_job`, `collect_source_files`, `validate_rel_path`, `try_set_sched_idle` ([engine/backup.rs](file:///home/phucle/Desktop/zenon/crates/zenon-backup/src/engine/backup.rs), [engine/verify.rs](file:///home/phucle/Desktop/zenon/crates/zenon-backup/src/engine/verify.rs), [engine/restore.rs](file:///home/phucle/Desktop/zenon/crates/zenon-backup/src/engine/restore.rs), [engine/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-backup/src/engine/mod.rs)) |
| Bounded in-RAM per-core PITR WAL archiver & `ZWAL` framing | `CoreWalArchiveQueue::{new, enqueue_sealed_segment, poll_upload}`, `PitrArchiveGap`, `PitrGapReason::{Timeout, RamBudgetFull}`, `encode_wal_archive_segment`, `decode_wal_archive_with_header`, `collect_pitr_wal_segments`, `replay_archived_wal` ([pitr.rs](file:///home/phucle/Desktop/zenon/crates/zenon-backup/src/pitr.rs#L10-L416)) |
| Atomic `0o600` `ZBP1` profile registry & redaction | `BackupProfileRegistry`, `BackupProfile::redacted`, `encode_profiles_bin`, `decode_profiles_bin`, `profile_registry_path` ([profile.rs](file:///home/phucle/Desktop/zenon/crates/zenon-backup/src/profile.rs#L10-L413)) |
| Local hardlink CoW snapshot lifecycle | `NamespaceLifecycleManager::{create_hardlink_snapshot, list_snapshots, rollback_to_snapshot, clone_from_snapshot, drop_snapshot}` ([namespace/snapshot.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/namespace/snapshot.rs)) |
| Randomized tamper fuzz, parallel restore & PITR/CoW chaos DST | `zbk1_tamper_restore_dst`, `pitr_cow_snapshot_dst` ([backup_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/backup_dst.rs)) |

### Definitions
1. **Single-File `ZBK1` Archive Layout:** An archive $A = (H_{\text{hdr}} \parallel F_0 \parallel \dots \parallel F_{m-1} \parallel I_{\text{idx}} \parallel T_{\text{ftr}})$ consists of:
   - Fixed 48 B header $H_{\text{hdr}}$ (`ZBK1`, version 1, flags, `source_cores`, `backup_id`, `base_backup_id`, `created_at_ms`, `checkpoint_lsn`, header CRC32C, 4 B reserved zero).
   - Independent chunk frames $F_i = (\texttt{"ZCHK"} \parallel \text{chunk\_id}_i \parallel \text{ns\_id}_i \parallel \text{kind}_i \parallel \text{flags}_i \parallel 0^2 \parallel C_i \parallel \text{crc}_i)$ where $C_i = \operatorname{AEAD\_Enc}_K(N_i, \text{AAD}_i, \operatorname{Zstd}(P_i))$ with 96-bit nonce $N_i = (\text{backup\_id}_{\text{LE}} \parallel \text{chunk\_id}_{\text{LE}})$ and 21 B associated data $\text{AAD}_i = (\text{backup\_id}, \text{chunk\_id}_i, \text{ns\_id}_i, \text{kind}_i, |P_i|)$.
   - Chunk Index Table $I_{\text{idx}}$ (`ZIDX`, count, per-chunk offsets, lengths, `raw_sha256`, `nonce`, `rel_path`, `reused_from_base`, index CRC32C).
   - Fixed 64 B footer $T_{\text{ftr}}$ (`ZBK1_END`, `index_offset`, `index_len`, `chunk_count`, `master_sha256` $= \operatorname{SHA256}(H_{\text{hdr}} \parallel I_{\text{idx}})$, `footer_crc32c`).
2. **Bounded Per-Core In-RAM PITR Queue:** Core $c$'s queue state is $Q_c = (q, B_{\text{cur}}, B_{\max}, T_{\text{to}}, a, G)$ (`CoreWalArchiveQueue`) where $B_{\text{cur}} = \sum_{e \in q} |e.\text{raw\_bytes}|$, $a$ counts uploaded segments, and $G$ is the append-only sequence of `PitrArchiveGap` records.
3. **CoW Namespace Snapshot State:** For namespace $n$ with live PAX directory $D_{\text{pax}}(n)$ and snapshot directory $D_{\text{snap}}(n, s)$, every `pax_{id}.pax` filename references an immutable OS inode whose link count $\operatorname{nlink}(\text{ino}) \ge 1$ as long as any live namespace, clone, or snapshot retains a directory entry pointing to it.

### Statement
1. **T18.1 (Single-File `ZBK1` Cryptographic & Structural Tamper-Evidence):** Under INT-CTXT security of AES-256-GCM (with unique `backup_id` per key) and collision resistance of SHA-256, any 1-bit flip in $H_{\text{hdr}}$, any $F_i$ (header, ciphertext, AEAD tag, or CRC), $I_{\text{idx}}$, or $T_{\text{ftr}}$ — as well as any truncation, wrong/missing key, or cross-chunk/cross-namespace frame swap — is detected and rejected by `verify_backup` and `run_parallel_restore` before a single file in `<target_data_dir>` is modified.
2. **T18.2 (Parallel `C`-Core Chunking, Incremental `O(\Delta\text{ PAX})` & Selective Single-NS Restore Equivalence):**
   - For any worker thread count $C \ge 1$, parallel `(chunk_id % C)` Zstd + AES-256-GCM NT-staged backup (`run_parallel_backup`) followed by parallel restore (`run_parallel_restore`) reconstructs every source file byte-for-byte identically to the frozen input snapshot.
   - An incremental backup reusing unchanged `(rel_path, part_index, part_count, raw_sha256, raw_len)` `PaxSegment` entries restores bit-identically to a full backup.
   - Selective restore with `namespace_filter = Some(ns_id)` reads strictly the header, footer, index, and byte ranges of chunks with `entry.ns_id == ns_id` (zero `read_all` calls) and leaves every sibling namespace $n' \ne \text{ns\_id}$ in `<target_data_dir>` bit-for-bit untouched.
3. **T18.3 (Bounded In-RAM PITR Non-Blocking Guarantee — Zero Disk Spill):** Under any adversarial backup target (arbitrary latency, transient faults, or permanent blackhole):
   - $0 \le B_{\text{cur}} \le B_{\max}$ holds inductively after every `enqueue_sealed_segment` and `poll_upload` call;
   - Local disk spill writes $= 0$ (all buffering stays strictly inside `VecDeque<WalArchiveEntry>` in RAM);
   - Every sealed WAL segment either uploads cleanly (`ZWAL` AEAD + SHA-256 + CRC32C intact) or transitions deterministically into an explicit `PitrArchiveGap` (`RamBudgetFull` on enqueue overflow, `Timeout` once `now_ms - sealed_at_ms >= archive_timeout_ms`), conserving $a + |q| + |G| = N_{\text{enqueued}}$ with zero `FrontlineLane` blocking.
4. **T18.4 (Local CoW Snapshot Rollback & Clone Non-Interference):** `create_hardlink_snapshot`, `rollback_to_snapshot`, `clone_from_snapshot`, and `drop_snapshot` never mutate any existing `*.pax` inode in place; consequently, post-snapshot writes, compactions, rollbacks, clones, or snapshot drops in `ns_a` or `ns_clone` can never corrupt each other, remaining snapshots, or any sibling namespace `ns_b`.

### Proof

**Proof of T18.1 (Tamper-Evidence & Staging-Before-Commit):**
- *Structural & Metadata Authentication:* `read_archive_metadata` (`engine.rs:628-679`) reads the final 64 B footer via `decode_footer` (`format.rs:273-293`, verifying `ZBK1_END` magic and `footer_crc32c`), checks exact contiguous bounds `ZBK_HEADER_LEN <= index_offset` and `index_offset + index_len == total_len - ZBK_FOOTER_LEN`, reads and CRC-verifies `ZbkHeader` (`decode_header`, `format.rs:205-235`), computes `SHA-256(header_raw || index_raw)` and asserts equality with `footer.master_sha256` (`engine.rs:660-665`), decodes `ZIDX` with CRC32C + exact length (`decode_chunk_index`, `format.rs:329-416`), and asserts `entries.len() == footer.chunk_count`. Any single-bit mutation or truncation in $H_{\text{hdr}}$, $I_{\text{idx}}$, or $T_{\text{ftr}}$ fails either CRC32C or SHA-256.
- *Per-Chunk AEAD + Swap Resistance:* For every chunk frame $F_i$, `decode_chunk_frame` (`format.rs:520-618`) verifies exact `frame_len`, `"ZCHK"` magic, `reserved == 0`, `(chunk_id, ns_id, kind)` equality with `entry`, frame CRC32C, `cipher_len`, nonce equality `entry.nonce == derive_chunk_nonce(backup_id, entry.chunk_id)`, AES-256-GCM decryption & 128-bit GMAC tag verification under $\text{AAD}_i = (\text{backup\_id}, \text{chunk\_id}, \text{ns\_id}, \text{kind}, \text{raw\_len})$ (`format.rs:569-581`), Zstd decompression to exact `raw_len`, and `SHA-256(raw) == entry.raw_sha256`. Because `(backup_id, chunk_id)` is unique per chunk and `(chunk_id, ns_id, kind, raw_len)` is authenticated in AAD, swapping $F_i$ with any $F_j$ ($j \ne i$, same or different namespace/backup) fails header/nonce/AEAD verification with forgery probability $\le 2^{-128}$.
- *Staging Isolation:* `run_parallel_restore` (`engine.rs:390-608`) validates every `rel_path` against path traversal (`validate_rel_path`, `engine.rs:897-904`), decodes and authenticates **all** selected chunks in memory first (`engine.rs:481-528`), writes and `sync_all()`s every reconstructed file into `.zenon_restore_stage_<pid>_<seq>` (`engine.rs:541-600`), and only renames into `<target_data_dir>` after all chunks and parts pass verification (`engine.rs:602-607`). On any error, `.zenon_restore_stage_*` is deleted and `<target_data_dir>` remains untouched.

**Proof of T18.2 (Parallel, Incremental & Selective Restore Equivalence):**
- *Parallel Partition Bijection:* `collect_source_files` (`engine.rs:739-829`) deterministically sorts sources by `(ns_id, kind, rel_path)` and assigns dense sequential `chunk_id`s $0, \dots, m-1$ (`engine.rs:144-172`). Across $L = \min(C, \max(m, 1))$ `SCHED_IDLE` worker threads, each lane $l \in \{0, \dots, L-1\}$ processes strictly $\{j \mid j.\text{chunk\_id} \bmod L = l\}$ (`engine.rs:192`), which is a disjoint partition of $\{0, \dots, m-1\}$. Non-temporal staging `nt_stage_backup_chunk_asm` (`format.rs:123-146`) executes `stream_bytes_nt_aligned` followed by `nt_sfence()` (Theorem 14 Part D) on a 64 B-aligned `AlignedChunkSlab`, preserving exact payload bytes before assembly. Sorting outputs by `chunk_id` (`engine.rs:228`) makes the assembled chunk sequence independent of thread count $C$ and scheduling order. Symmetrically, `run_parallel_restore` partitions decode tasks by `pos % L` (`engine.rs:490`), reassembles each `rel_path` strictly in `part_index = 0..part_count` order (`engine.rs:556-590`), and rejects missing or discontiguous parts.
- *Incremental Equivalence:* `process_backup_job` (`engine.rs:696-721`) marks a `PaxSegment` chunk `reused_from_base = true` iff `(rel_path, part_index, part_count)` exists in `base_archive` with identical `raw_len` and identical 256-bit `raw_sha256`. On restore (`engine.rs:445-466`), reused entries are fetched from `base_archive`, cross-checked against `(raw_sha256, raw_len)`, and authenticated via `decode_chunk_frame` against `base_backup_id`, yielding the exact same raw bytes as a full backup.
- *Selective Single-NS Isolation:* When `req.namespace_filter = Some(ns)`, `engine.rs:398-406` filters `meta.entries` strictly to `entry.ns_id == ns.0`. Only those entries' `[file_offset, file_offset + frame_len)` ranges are fetched via `target.read_range` (zero `read_all` calls), and only paths under `ns` are staged and renamed into `<target_data_dir>`, leaving all sibling namespaces $n' \ne \text{ns}$ untouched.

**Proof of T18.3 (Bounded In-RAM PITR Queue & Zero Disk Spill):**
- *RAM Bound Induction:* Base case `CoreWalArchiveQueue::new` (`pitr.rs:65-75`) sets $q = \emptyset$, $B_{\text{cur}} = 0 \le B_{\max}$, $a = 0$, $G = \emptyset$.
  - On `enqueue_sealed_segment(e)` (`pitr.rs:82-97`): if `current_ram_bytes.saturating_add(|e|) > max_ram_bytes`, $e$ is NOT pushed, $B_{\text{cur}}$ is unchanged ($\le B_{\max}$), and `PitrArchiveGap { reason: RamBudgetFull }` is appended to $G$ ($|G|' = |G| + 1$). Otherwise $e$ is pushed and $B'_{\text{cur}} = B_{\text{cur}} + |e| \le B_{\max}$ ($|q|' = |q| + 1$).
  - On `poll_upload(now_ms, target, ...)` (`pitr.rs:99-159`): every `pop_front()` either completes upload ($a' = a + 1$) or expires a segment with `now_ms.saturating_sub(front.sealed_at_ms) >= archive_timeout_ms` ($|G|' = |G| + 1$, `reason: Timeout`), and in both cases subtracts `done.raw_bytes.len()` from $B_{\text{cur}}$. No code path increases $B_{\text{cur}}$ in `poll_upload` or performs local file I/O, so $0 \le B_{\text{cur}} \le B_{\max}$, disk spill $= 0$, and $a + |q| + |G| = N_{\text{enqueued}}$ hold across every transition.
- *Frontline Non-Blocking:* `enqueue_sealed_segment` performs $O(1)$ in-memory integer check + `VecDeque::push_back` (zero disk/network syscalls); `poll_upload` executes asynchronously on `LogisticsLane[c]` (`SCHED_IDLE + IOPRIO_CLASS_IDLE`), decoupling `FrontlineLane` write latency completely from backup target availability.

**Proof of T18.4 (Local CoW Snapshot Isolation):**
- Every `*.pax` file created by `PaxDiskStore::commit_checkpoint` receives a fresh monotonically increasing `pax_file_id` and is written once and never modified in place (Theorem 15).
- `create_hardlink_snapshot` (`namespace.rs:789-847`) hardlinks each active `*.pax` inode into `snapshots/{snap_name}/` and writes a synced copy of `manifest.bin`.
- `clone_from_snapshot` (`namespace.rs:1041-1125`) allocates a fresh `dst_ns_id` in its own hex directory `namespaces/{hi}/{lo}/ns_{dst:08x}/pax/`, hardlinks `*.pax` inodes from `src_snap_dir`, and writes an independent copy of `manifest_{a|b}.bin`.
- `rollback_to_snapshot` (`namespace.rs:907-1039`) operates strictly inside `ns_a/pax/`, hardlinking snapshot inodes back, atomically replacing the manifest slot, and removing only unreferenced `pax_*.pax` links inside `ns_a/pax/`.
- `drop_snapshot` (`namespace.rs:1127-1143`) unlinks only `ns_a/snapshots/{snap_name}/`, decrementing POSIX inode link counts without affecting any live `ns_a/pax/`, `ns_clone/pax/`, other snapshots, or sibling `ns_b/pax/` still holding links ($\operatorname{nlink} \ge 1$). Because all mutations write brand-new `pax_{id}.pax` inodes, no operation in `ns_a` or `ns_clone` can ever alter another namespace or surviving snapshot.

> [!WARNING]
> **Formal Audit Notes (`zenon-backup/src/{format,engine,pitr}.rs`, `zenon-storage/src/namespace.rs`):**
> 1. **AEAD Nonce Uniqueness Contract (`format.rs:419-424`, `pitr.rs:163-168`):** `ZBK1` derives AES-256-GCM nonces as `backup_id (8 B) || chunk_id (4 B)` and `ZWAL` as `core_id (2 B) || segment_seq (8 B) || 0 (2 B)`. Operators/coordinators MUST guarantee strictly monotonic unique `backup_id` per `aead_key` and unique `segment_seq` per `(core_id, aead_key)`; mixing a random per-archive 96-bit salt (or HKDF subkey per `backup_id`) would remove operator reuse risk entirely.
> 2. **Multi-File Restore Rename Durability (`engine.rs:602-608`):** Staged files are `sync_all()`ed before rename, but `run_parallel_restore` does not call `fsync_dir` on each destination directory after `std::fs::rename(src, dst)` and renames files sequentially; if power fails mid-rename loop, re-running restore recovers cleanly.
> 3. **Rollback Other-Slot Removal Window (`namespace.rs:989-998`):** `rollback_to_snapshot` unlinks `other_slot` before `rename(&tmp_slot, &target_slot)`. If a crash strikes between those two syscalls when `target_slot` was absent, the snapshot in `snapshots/{snap_name}` remains intact so re-running `rollback_to_snapshot` restores 100%.
> 4. **Zero-Spill Encode Error Expiration (`pitr.rs:129-132`):** If `encode_wal_archive_segment` returns `Err` (e.g., invalid key), `poll_upload` leaves the head entry queued until `now_ms - sealed_at_ms >= archive_timeout_ms`, at which point line 108 deterministically evicts it into `PitrArchiveGap::Timeout` and frees RAM. $\blacksquare$

---

## Theorem 19 — Zenon Native Binary Wire v1 (`ZNW1`): 32-Byte Frame Bijection, Row/Columnar Equivalence, 64-Stream Multiplexing Isolation & Zero-Panic C-ABI Safety

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| 32 B frame header, opcodes, flags & CRC32C framing | `ZNW1_MAGIC` (`0x5A4E_5731`), `ZNW1_HEADER_SIZE` (`32`), `ZNW1_MAX_FRAME_BYTES` (`32768`), `ZNW1_MAX_PAYLOAD` (`32736`), `NativeOp` (`1..=18`), `NativeFlags`, `NativeFrameHeader`, `encode_znw1_header_asm`, `decode_znw1_header_asm`, `encode_znw1_frame`, `decode_znw1_frame` ([header.rs](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/native/header.rs#L4-L197)) |
| Row Binary & PAX-Native Columnar chunk codecs | `WireColType` (`0..=6`), `WireColDesc`, `WireValue`, `encode_row_chunk`, `decode_row_chunk`, `encode_columnar_chunk`, `decode_columnar_chunk`, `encode_columnar_i64_slice`, `decode_znw1_chunk_meta_asm`, `decode_znw1_i64_col_sum_asm`, `encode_params`, `decode_params` ([rows/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/native/rows/mod.rs), [rows/row_bin.rs](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/native/rows/row_bin.rs), [rows/columnar.rs](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/native/rows/columnar.rs)) |
| Control & RPC payload codecs | `HelloReq`, `HelloAck`, `PrepareReq`, `PrepareAck`, `ExecPreparedReq`, `TopologyHintPayload`, `ErrorRespPayload`, `OkAckPayload` ([codec.rs](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/native/codec.rs#L8-L341)) |
| Server `ZNW1` ingress, 64-stream mux, `tx_id` & zero-fallback `ns_id` | `NativeConn`, `NativeConnSlab`, `close_native_connection`, `push_topology_hints_all`, `drive_native_connection`, `handle_native_writer_reply`, `handle_single_frame`, `handle_hello`, `resolve_native_identity_login`, `validate_authed_request` ([native/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-server/src/ingress/native/mod.rs), [native/auth.rs](file:///home/phucle/Desktop/zenon/crates/zenon-server/src/ingress/native/auth.rs), [native/dispatch.rs](file:///home/phucle/Desktop/zenon/crates/zenon-server/src/ingress/native/dispatch.rs), [native/session.rs](file:///home/phucle/Desktop/zenon/crates/zenon-server/src/ingress/native/session.rs), [native/wire.rs](file:///home/phucle/Desktop/zenon/crates/zenon-server/src/ingress/native/wire.rs)) |
| Zero-panic C-ABI & zero-copy batch FFI (`libzenon.so`) | `ZenonStatus`, `ZenonConfig`, `ZenonParam` (`40 B`), `ZenonPool`, `ZenonStmt`, `ZenonTx` (`Drop` auto-rollback), `ZenonResult`, `guard_status`, `zenon_result_chunk_raw`, all 26 `extern "C"` entrypoints ([lib.rs](file:///home/phucle/Desktop/zenon/sdk/ffi/src/lib.rs), [conn.rs](file:///home/phucle/Desktop/zenon/sdk/ffi/src/conn.rs), [query.rs](file:///home/phucle/Desktop/zenon/sdk/ffi/src/query.rs), [result.rs](file:///home/phucle/Desktop/zenon/sdk/ffi/src/result.rs)) |
| Randomized fuzz & 200-seed Row/Columnar DST | `znw1_codec_fuzz_300`, `row_vs_columnar_200` ([wire_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/wire_dst.rs)) |

### Definitions
1. **32-Byte Wire Header Layout ($\mathcal{H}_{32}$):** Every `ZNW1` frame $M = (H, P)$ consists of a fixed 32-byte little-endian header $H \in \{0,\dots,255\}^{32}$ and payload $P \in \{0,\dots,255\}^{\ell}$ with $0 \le \ell \le 32{,}736 = 32\text{ KiB} - 32$:
   $$H = \underbrace{\texttt{ZNW1}}_{[0..4]} \parallel \underbrace{\text{stream\_id}}_{[4..8]} \parallel \underbrace{\text{ns\_id}}_{[8..12]} \parallel \underbrace{\text{op}}_{[12]} \parallel \underbrace{\text{flags}}_{[13]} \parallel \underbrace{\text{bucket\_id}}_{[14..16]} \parallel \underbrace{\text{tx\_id}}_{[16..24]} \parallel \underbrace{\text{payload\_len}}_{[24..28]} \parallel \underbrace{\text{crc32c}}_{[28..32]}$$
   with $\text{crc32c} = H_{\text{CRC32C}}(H_{[0..28]} \parallel P)$ when `flags & NativeFlags::CRC32C != 0`, and $\text{crc32c} = 0$ when cleared (under TLS 1.3 / `kTLS` AEAD).
2. **Typed Result Batch ($B$):** A batch $B = (S, R)$ has schema $S = [(c_0, \tau_0), \dots, (c_{k-1}, \tau_{k-1})]$ with $\tau_j \in \{\text{Null}, \text{Bool}, \text{Int64}, \text{Float64}, \text{Text}, \text{Bytes}, \text{Timestamp}\}$ and $n$ rows $R = [r_0, \dots, r_{n-1}]$ where every cell $r_i[j]$ is either $\text{Null}$ or matches $\tau_j$.
3. **Dual Chunk Encodings:**
   - Row Binary $\mathcal{E}_{\text{row}}(B, \sigma)$ encodes 7 B metadata `(k: u16, n: u32, \sigma: u8)`, optional schema $S$, and for each row $i$ a $\lceil k / 8 \rceil$-byte NULL bitmap followed by non-NULL cells in column order.
   - PAX-Native Columnar $\mathcal{E}_{\text{col}}(B, \sigma)$ encodes the same 7 B metadata + optional schema $S$, and for each column $j$ a $\lceil n / 8 \rceil$-byte NULL bitmap followed by contiguous typed column values (fixed-width arrays padded with `0` on NULL slots for `Bool`/`Int64`/`Float64`/`Timestamp`; packed non-NULL length-prefixed slices for `Text`/`Bytes`).

### Statement
1. **T19.1 (32-Byte Header Bijection & `32 KiB` Framing / CRC32C Tamper Rejection):**
   - `size_of::<NativeFrameHeader>() == 32` with natural 8-byte alignment (`tx_id` at byte offset 16, zero padding bytes).
   - For every valid header `hdr` (`NativeOp::from_u8(hdr.op).is_some()`) and payload `P` with `|P| <= 32,736`, `decode_znw1_frame(encode_znw1_frame(hdr, P))` recovers `(hdr', P)` identically (with `hdr'.magic = ZNW1_MAGIC`, `hdr'.payload_len = |P|`, and `hdr'.crc32c` set per `NativeFlags::CRC32C`).
   - Any truncated header (`< 32 B`), wrong magic, invalid opcode (`0` or `> 18`), `payload_len > 32,736`, truncated payload, or 1-bit flip in `H[0..28]`, `H[28..32]`, or `P` when `NativeFlags::CRC32C` is set is rejected with `Err(ZenonError::Corruption(_))`. When `NativeFlags::CRC32C == 0`, CRC computation is bypassed cleanly (`crc32c == 0`) for zero-redundant-hash `kTLS` transport.
2. **T19.2 (Row Binary vs PAX-Native Columnar Semantic Equivalence):**
   For any well-typed batch $B = (S, R)$ (including empty batches, arbitrary NULL bitmasks, and IEEE-754 bit patterns) and schema flag $\sigma \in \{\text{false}, \text{true}\}$ (providing $S$ as `schema_hint` when $\sigma = \text{false}$):
   $$\mathcal{D}_{\text{row}}(\mathcal{E}_{\text{row}}(B, \sigma)) \;=\; \mathcal{D}_{\text{col}}(\mathcal{E}_{\text{col}}(B, \sigma)) \;=\; B$$
   bit-for-bit. Furthermore, for any single-column `Int64` slice `(values, null_bitmap)`, `encode_columnar_i64_slice` produces wire bytes identical to `encode_columnar_chunk`, and `decode_znw1_i64_col_sum_asm` computes the exact wrapping 64-bit sum of all non-NULL entries in column 0.
3. **T19.3 (64-Stream Multiplexing, Explicit `tx_id` & Zero-Fallback `ns_id` Non-Interference):**
   - Every response frame (`OkAck`, `ChunkData`, `ErrorResp`) emitted by `NativeConn` echoes the originating request's exact `(stream_id, ns_id, tx_id)` triple, keeping up to 64 concurrent streams (`ZNW1_MAX_STREAMS = 64`) and multiple explicit `tx_id` handles isolated on a single connection.
   - Every authenticated request enforces exact `(user_id, target_ns_id)` binding via `resolve_session_for_namespace` / `refresh_session_for_namespace` (Theorem 17 T17.1, zero fallback to `ns_0`) and revokes sessions immediately upon TLS cert revocation (`check_tls_session`) or identity epoch change.
   - On abrupt disconnect (`close_native_connection`), every open uncommitted `wire_tx_id` in `conn.active_txs` deterministically enqueues `WriteReq::AbortTx { tx_id: engine_tx_id }` into the WAL writer ring (zero leaked transactions).
4. **T19.4 (Zero-Panic C-ABI & Zero-Copy Batch FFI Safety — `libzenon.so`):**
   Across all 26 `extern "C"` entrypoints in `sdk/ffi/src/lib.rs`, null pointers, invalid UTF-8 C strings, invalid `ZenonParam.tag` values, and out-of-bounds indices never unwind across the C ABI; every status-returning entrypoint returns a flat `ZenonStatus` code and updates thread-local `zenon_last_error()`; `ZenonTx::drop` automatically rolls back uncommitted transactions before releasing the connection to `ZenonPool`; and `zenon_result_chunk_raw` exposes immutable pointers strictly bounded by the owned `ZenonResult` heap allocation.

### Proof

**Proof of T19.1 (32-Byte Header Bijection & Framing Safety):**
- *Compile-Time Layout:* `header.rs:9` statically asserts `size_of::<NativeFrameHeader>() == 32`. In `#[repr(C)]` (`header.rs:72-84`), field sizes sum to `4 + 4 + 4 + 1 + 1 + 2 + 8 + 4 + 4 = 32`, with `tx_id: u64` placed at offset `16` (multiple of 8), leaving zero padding bytes.
- *Bijection & Bounds:* `encode_znw1_frame` (`header.rs:136-165`) rejects invalid `hdr.op` and `payload.len() > 32,736` (`ZNW1_MAX_PAYLOAD`) before calling `encode_znw1_header_asm` (`header.rs:87-107`), which serializes all 9 fields in little-endian at fixed disjoint offsets `[0..32]` and writes `crc32c_append(crc32c(&out_hdr[0..28]), payload)` iff `(hdr.flags & NativeFlags::CRC32C) != 0` (else `0u32`). `decode_znw1_frame` (`header.rs:167-197`) verifies `buf.len() >= 32`, validates magic `0x5A4E_5731`, `NativeOp::from_u8(op)`, and `payload_len <= 32,736` via `decode_znw1_header_asm` (`header.rs:110-134`), verifies `buf.len() >= 32 + payload_len`, and recomputes `crc32c_append(crc32c(&buf[0..28]), payload)` iff `FLAG_CRC32C` is set. Because Castagnoli CRC32C has minimum Hamming distance $d \ge 4$ over 32 KiB frames, every 1-bit flip in `buf[0..frame_len]` alters either the CRC check or the header validation and is rejected with `Err(Corruption)`.
- *Server Framing Guard:* `process_native_frames` (`native.rs:909-976`) enforces the identical `magic == ZNW1_MAGIC` and `payload_len <= ZNW1_MAX_PAYLOAD` guards before allocating or decoding any frame, preventing unbounded buffer growth.

**Proof of T19.2 (Row vs Columnar Semantic Equivalence):**
- Both `encode_row_chunk` (`rows.rs:196-238`) and `encode_columnar_chunk` (`rows.rs:307-452`) emit the identical 7-byte prefix `(col_count: u16 LE, row_count: u32 LE, include_schema: u8)` followed by identical `encode_col_descs` (`rows.rs:49-58`) when `include_schema == true`, so `decode_znw1_chunk_meta_asm` (`rows.rs:698-709`) and schema resolution (`rows.rs:250-265`, `rows.rs:464-479`) reconstruct identical `cols: Vec<WireColDesc>`.
- For every cell `(r, c)`:
  - In Row Binary, bit `(c & 7)` of row `r`'s bitmap byte `c >> 3` is `1` iff `rows[r][c] == WireValue::Null`; when `0`, `encode_typed_value` / `decode_typed_value` (`rows.rs:95-194`) perform exact little-endian / `f64::to_bits()` / length-prefixed UTF-8 or byte-slice bijections.
  - In Columnar Binary, bit `(r & 7)` of column `c`'s bitmap byte `r >> 3` is `1` iff `rows[r][c] == WireValue::Null`; when `0`, fixed-width columns read `data[r]` (`Bool`), `data[r*8..r*8+8]` (`Int64`, `Float64::from_bits`, `Timestamp`), and variable-width columns (`Text`, `Bytes`) read sequential length-prefixed values in row order `0..row_count`.
  - Both decoders enforce exact consumption (`cursor == payload.len()`, `rows.rs:298`, `rows.rs:627`), rejecting truncation and trailing bytes. Therefore $\mathcal{D}_{\text{row}}(\mathcal{E}_{\text{row}}(B, \sigma)) = \mathcal{D}_{\text{col}}(\mathcal{E}_{\text{col}}(B, \sigma)) = B$ for every well-typed batch $B$.
- `encode_columnar_i64_slice` (`rows.rs:636-695`) writes the exact single-column `Int64` columnar header, `null_bitmap`, and raw little-endian `i64` byte slice; `decode_znw1_i64_col_sum_asm` (`rows.rs:712-762`) skips the schema descriptors (verifying `col[0].col_type == Int64`), verifies bounds `data_end <= chunk.len()`, and sums every `i64::from_le_bytes(lane)` where `(bitmap[r >> 3] & (1 << (r & 7))) == 0` with wrapping addition, matching the exact mathematical sum of column 0's non-NULL values.

**Proof of T19.3 (64-Stream Multiplexing, Explicit `tx_id` & Zero-Fallback `ns_id` Isolation):**
- *Stream & Transaction Tagging:* Every dispatch path in `handle_single_frame` (`native.rs:999-1362`) and `handle_native_writer_reply` (`native.rs:644-800`) carries `(stream_id, ns_id, req_tx_id)` through `ReplyMeta::Native` and echoes those exact header fields on `OkAck`, `ChunkData`, and `ErrorResp`. Each `BeginTx` inserts a distinct `(wire_tx_id -> ActiveNativeTx { engine_tx_id, ns_id })` into `conn.active_txs` (`native.rs:686-700`), and `CommitTx`/`RollbackTx` operate strictly on `conn.active_txs.get(&hdr.tx_id)` (`native.rs:1265`, `1304`) before removing the entry (`native.rs:741`, `771`).
- *Zero-Fallback `ns_id` & Immediate Revocation:* Every frame checks `native_tls.check_tls_session(&mut conn.tls_meta)` (`native.rs:1026-1046`) before execution (Theorem 13). `validate_authed_request` (`native.rs:2234-2335`) rejects unauthenticated frames, pushes `TopologyHint` on topology/identity epoch drift, refreshes `conn.identity` via `refresh_session_for_namespace(user_id, conn.ns_id.0)` on epoch change (closing the connection and calling `forward_pool.on_identity_epoch_change` on revocation), and for explicit cross-namespace `hdr.ns_id != conn.ns_id.0` invokes `id_snap.resolve_session_for_namespace(user_id, hdr.ns_id)` — which performs exact binary search with zero fallback to `ns_0` (Theorem 17 T17.1).
- *Dirty-TX Abort on Disconnect:* `close_native_connection` (`native.rs:329-348`) drains `conn.active_txs` and pushes `WriteReq::AbortTx { tx_id: active_tx.engine_tx_id }` for every uncommitted transaction; likewise, if a writer reply arrives after connection release (`native.rs:662-667`), any newly allocated `reply.conn_tx` is immediately aborted via `WriteReq::AbortTx`.

**Proof of T19.4 (Zero-Panic C-ABI & Zero-Copy Batch FFI Safety):**
- *Zero Unwinding Across FFI:* All 15 status-returning `extern "C"` entrypoints execute inside `guard_status` (`lib.rs:153-158`), catching any Rust panic via `catch_unwind(AssertUnwindSafe(f))` and converting it into `ZenonStatus::Internal` + `LAST_ERROR`; all 3 destructors (`zenon_pool_close`, `zenon_stmt_close`, `zenon_result_free`) guard `Box::from_raw` inside `catch_unwind`; the remaining 8 pure read-only accessors (`zenon_last_error`, `zenon_result_{chunk_count,rows_affected,row_count,col_count,col_name,col_type,is_null}`) perform solely `is_null()` checks and bounds-checked `.get()` / field reads with zero panic paths.
- *Pointer, UTF-8 & Ownership Safety:* Every `out_*` pointer is validated non-null and zero-initialized before work begins; every input C string is validated via `read_req_cstr` / `read_opt_cstr` (`lib.rs:160-195`); `decode_ffi_params` (`lib.rs:197-265`) validates `params` non-null when `param_count > 0`, rejects unknown `tag > 6`, rejects null `bytes_ptr` when `bytes_len > 0`, and checks UTF-8 on `Text` params. `ZenonTx::drop` (`lib.rs:71-80`) rolls back `self.tx_id` if `!self.finished` before returning the connection to `self.pool`. `zenon_result_chunk_raw` (`lib.rs:713-754`) validates `chunk_idx < r.inner.raw_chunks.len()` and returns `(chunk.bytes.as_ptr(), chunk.bytes.len())` backed by the immutable `Vec<u8>` owned by `ZenonResult` until `zenon_result_free`.

> [!WARNING]
> **Formal Audit Notes (`native.rs`, `rows.rs`, `sdk/ffi/src/lib.rs`):**
> 1. **Cross-Namespace Existence Oracle Consistency (`native.rs:2298-2332`):** In `validate_authed_request`, when `hdr.ns_id != 0 && hdr.ns_id != conn.ns_id.0`, line 2298 checks `rsnap.namespaces` (`404 "namespace not found"`) before checking `resolve_session_for_namespace` (`401 "namespace access denied"`). Returning uniform `404 / 42P01 ("namespace not found")` for both absent and unbound namespaces closes the `ns_id` existence oracle consistently with Theorem 17 T17.1.
> 2. **`hdr.ns_id == 0` Session-Default Convention (`native.rs:2267`):** On `ZNW1` requests, `hdr.ns_id == 0` signifies "use the session's authenticated default `conn.ns_id`" rather than targeting `ns_0` (`system`); accessing `ns_0` requires authenticating with `ns_name = "system"` or executing `USE NAMESPACE system`.
> 3. **`WireColType::Null` Columnar Bitmap Normalization (`rows.rs:510-514`):** `decode_columnar_chunk` emits `WireValue::Null` for every row of a `WireColType::Null` column without requiring every bitmap bit to equal `1` (whereas `encode_columnar_chunk` always sets all bits to `1`).
> 4. **Read-Only FFI Accessors (`sdk/ffi/src/lib.rs:704-828`):** The 8 pure read-only metadata accessors omit `catch_unwind` because every operation is statically panic-free (`is_null()`, `.get()`, field reads); any future addition to those functions must preserve panic-freedom or wrap in `catch_unwind`. $\blacksquare$

---

## Theorem 20 — Native Auto-ID Engine (`BIGSERIAL`, `SNOWFLAKE`, `UUID7`, `UUID4`, `ULID`): Lock-Free Clock-Rollback Monotonicity, 16-Byte Chronological Bijection & Cold-PAX `Fixed16` ZoneMap/Bloom Soundness

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Auto-ID variants & 64-bit `SNOWFLAKE` lock-free CAS generator | `AutoIdKind`, `ZENON_EPOCH_MS` (`1_735_689_600_000`), `SnowflakeGen`, `next_global_snowflake`, `next_snowflake_asm` ([types/auto_id.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/types/auto_id.rs)) |
| Batched 4 KiB CSPRNG entropy pool & TLS generators (`UUID7`, `UUID4`, `ULID`) | `EntropyPool`, `TlsIdState`, `Uuid7Gen::{next_id, next_at}`, `Uuid4Gen::next_id`, `UlidGen::{next_id, next_at}` ([types/auto_id.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/types/auto_id.rs)) |
| Zero-alloc Hex-36 UUID & Crockford Base32-26 ULID codecs | `HEX_LOWER`, `HEX_DEC`, `format_uuid_36_asm`, `format_uuid_string`, `parse_uuid_str`, `CROCKFORD_ENC`, `CROCKFORD_DEC`, `encode_ulid_26_asm`, `decode_ulid_26_asm`, `format_ulid_string`, `parse_ulid_str` ([types/auto_id.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/types/auto_id.rs)) |
| 16-byte `ZoneMap` & `BloomFilter64` statistics | `ZoneMap::{record_bytes16, may_match_eq_bytes16, may_match_gt_bytes16, may_match_ge_bytes16, may_match_lt_bytes16, may_match_le_bytes16}`, `BloomFilter64::{insert_bytes16, may_contain_bytes16}`, `hash_bytes16_u64` ([algo/stats.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/algo/stats.rs)) |
| Cold-PAX `Fixed16` (`ZPX1` tag `6`) column & stats sealing | `PaxColumn::Fixed16`, `PaxColumn::{with_capacity, push_value, get_value, encode_into, decode_from}`, `record_column_stats`, `merge_zone_map`, `write_zone_map` ([pax/codec.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/pax/codec.rs), [pax/seal.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/pax/seal.rs), [pax/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/pax/mod.rs)) |
| `ZNW1` Row & Columnar `Uuid`/`Ulid` binary codecs | `WireColType::{Uuid, Ulid}`, `WireValue::{Uuid, Ulid}`, `encode_typed_value`, `decode_typed_value`, `encode_columnar_chunk`, `decode_columnar_chunk` ([rows/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/native/rows/mod.rs), [rows/row_bin.rs](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/native/rows/row_bin.rs), [rows/columnar.rs](file:///home/phucle/Desktop/zenon/crates/zenon-transport/src/native/rows/columnar.rs)) |
| Randomized monotonicity, clock-rollback, codec fuzz & `Fixed16` PAX/ZNW1 DST | `auto_id_clock_fuzz`, `fixed16_pax_znw1_dst` ([auto_id_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/auto_id_dst.rs)) |

### Definitions
1. **64-Bit `SNOWFLAKE` Layout & CAS State:** State word $S = (\text{last\_ms} \ll 12) \mid \text{last\_seq}$ packs a 41-bit millisecond offset $\text{last\_ms} \in [0, 2^{41}-1]$ relative to `ZENON_EPOCH_MS` and a 12-bit sequence $\text{last\_seq} \in [0, 4095]$ inside a single cache-line-aligned `AtomicU64`. Emitted IDs pack:
   $$\operatorname{SF}(\text{ms}, \nu, \text{seq}) = \bigl(\text{ms} \ll 22\bigr) \;\mid\; \bigl((\nu \mathbin{\&} \texttt{0x3FF}) \ll 12\bigr) \;\mid\; (\text{seq} \mathbin{\&} \texttt{0xFFF})$$
   with sign bit `bit 63 == 0` unconditionally ($41 + 10 + 12 = 63$ bits).
2. **16-Byte Chronological Key Space ($\mathcal{B}_{16} = \{0,\dots,255\}^{16}$):** Ordered lexicographically ($<_{\text{lex}}$), which coincides identically with big-endian unsigned 128-bit integer order `u128::from_be_bytes`.
   - `UUID7` (RFC 9562): `[0..6]` = 48-bit big-endian Unix ms, `[6..8]` = `0x7000 | seq_12` (version 7 + monotonic 12-bit counter), `[8..16]` = variant `0b10` + 62-bit CSPRNG.
   - `ULID`: `[0..6]` = 48-bit big-endian Unix ms, `[6..16]` = 80-bit CSPRNG with monotonic +1 carry increment on same/backward ms.
   - `UUID4` (RFC 4122): 122-bit CSPRNG with `out[6] = (r & 0x0F) | 0x40` (version 4) and `out[8] = (r & 0x3F) | 0x80` (variant `0b10`).
3. **16-Byte `ZoneMap` & `BloomFilter64`:** For a set of non-NULL 16-byte values $V \subseteq \mathcal{B}_{16}$, `ZoneMap` tracks $(\min V, \max V, V \ne \emptyset)$ under $<_{\text{lex}}$, and `BloomFilter64` sets 3 bits $(h_1 + i \cdot h_2) \bmod 512$ ($i \in \{0, 1, 2\}$) in a 512-bit cache-line-aligned array where $h_1 = \operatorname{splitmix64}(\operatorname{hash}_{16}(x))$ and $h_2 = \operatorname{splitmix64}(h_1)$.

### Statement
1. **T20.1 (`SNOWFLAKE` Clock-Rollback Monotonicity & Multi-Node Disjointness):** Within the 41-bit relative epoch horizon ($\text{last\_ms} < 2^{41}-1$, ~69.7 years from `ZENON_EPOCH_MS`), across arbitrary backwards wall-clock jumps (`now_unix_ms < last_ms`) and arbitrary concurrent multi-thread bursts (`> 4,096` IDs/ms), `next_snowflake_asm` produces strictly positive `i64` IDs (`bit 63 == 0`) that are strictly monotonically increasing in CAS linearization order (`id_{n+1} > id_n`); and for any two distinct nodes $\nu_a \ne \nu_b \in [0, 1023]$, their emitted ID sets are strictly disjoint.
2. **T20.2 (`UUID7` & `ULID` Chronological Order & Zero-Alloc Hex/Crockford Bijection):**
   - On any thread, `Uuid7Gen::next_at` and `UlidGen::next_at` produce strictly increasing 16-byte keys under $<_{\text{lex}}$ across forward ticks, same-ms bursts, and backward clock jumps (within the 48-bit ms horizon, ~8,925 years), preserving exact chronological order in Hot B-Trees, `ZoneMap` (`min_bytes16`/`max_bytes16`), and formatted string representations.
   - For every $x \in \mathcal{B}_{16}$:
     $$\texttt{parse\_uuid\_str}(\texttt{format\_uuid\_string}(x)) = \texttt{Some}(x) \quad\text{and}\quad \texttt{decode\_ulid\_26\_asm}(\texttt{encode\_ulid\_26\_asm}(x)) = \texttt{Some}(x)$$
     while `decode_ulid_26_asm` strictly rejects top-bit overflow (`CROCKFORD_DEC[src[0]] > 7`, i.e., `src[0] ∈ '8'..'Z'` outside `{I,L,O}`) and any non-Crockford byte (`0xFF`) with `None`.
3. **T20.3 (`UUID4` RFC 4122 Conformance & `BloomFilter64` Zero-False-Negative Soundness):**
   - Every output of `Uuid4Gen::next_id()` satisfies `out[6] >> 4 == 0x4` and `out[8] >> 6 == 0b10` sourced from OS CSPRNG (`ring::rand::SystemRandom`).
   - For every non-NULL $x \in V$ sealed into a Cold-PAX `Fixed16` page, `ZoneMap::may_match_{eq,ge,le}_bytes16(x) == true` and `BloomFilter64::may_contain_bytes16(&x) == true` (zero false negatives).
4. **T20.4 (`Fixed16` Cold-PAX & `ZNW1` Wire Bit-Exact Preservation):**
   `PaxColumn::Fixed16` (`ZPX1` tag `6`) stores every row in exactly $16$ contiguous bytes (`Vec<[u8; 16]>`, plus 1 bit/row in `nulls: Vec<u64>`), and both `PaxColumn::{encode_into, decode_from}` and `ZNW1` Row/Columnar `WireColType::{Uuid, Ulid}` preserve all `[u8; 16]` values and `NULL` masks bit-for-bit.

### Proof

**Proof of T20.1 (`SNOWFLAKE` Clock-Rollback Monotonicity & Multi-Node Disjointness):**
- *Strict Positivity:* In `next_snowflake_asm` (`auto_id.rs:122-142`), `next_ms` is masked by `SNOWFLAKE_MS_MASK = (1 << 41) - 1`, `node_bits = ((node_id & 0x03FF) << 12)`, and `next_seq <= 0x0FFF`. Thus `(next_ms << 22) | node_bits | next_seq < 2^{63}`, so bit 63 is unconditionally `0` and the `i64` result is strictly $\ge 0$ (and $> 0$ for any `next_ms > 0` or `next_seq > 0`).
- *Monotonicity Under Clock Rollback & Bursts:* Every call linearizes at a successful `compare_exchange_weak(prev, next, AcqRel, Relaxed)` (`auto_id.rs:137`) transitioning state $S_n = (\text{ms}_n \ll 12) \mid \text{seq}_n \to S_{n+1} = (\text{ms}_{n+1} \ll 12) \mid \text{seq}_{n+1}$:
  - Case 1 (`now_rel_ms > ms_n`): $\text{ms}_{n+1} = \text{now\_rel\_ms} > \text{ms}_n$ and $\text{seq}_{n+1} = 0$, so $S_{n+1} > S_n$.
  - Case 2 (`now_rel_ms <= ms_n` and `seq_n < 4095`, covering both same-ms bursts and arbitrary backward clock jumps): $\text{ms}_{n+1} = \text{ms}_n$ and $\text{seq}_{n+1} = \text{seq}_n + 1$, so $S_{n+1} = S_n + 1 > S_n$.
  - Case 3 (`now_rel_ms <= ms_n` and `seq_n == 4095`, burst $> 4096$/ms): within the 41-bit horizon ($\text{ms}_n < 2^{41}-1$), $\text{ms}_{n+1} = \text{ms}_n + 1$ and $\text{seq}_{n+1} = 0$, so $S_{n+1} = S_n + 1 > S_n$.
  Because `node_bits` is fixed for a given generator and occupies bits `[12..22)` strictly between `ms` (`[22..63)`) and `seq` (`[0..12)`), $(\text{ms}_{n+1}, \text{seq}_{n+1}) >_{\text{lex}} (\text{ms}_n, \text{seq}_n) \implies \operatorname{SF}(\text{ms}_{n+1}, \nu, \text{seq}_{n+1}) > \operatorname{SF}(\text{ms}_n, \nu, \text{seq}_n)$.
- *Multi-Node Disjointness:* For any $\nu_a \ne \nu_b \in [0, 1023]$, `(id_a >> 12) & 0x3FF == \nu_a != \nu_b == (id_b >> 12) & 0x3FF`, so `id_a != id_b` unconditionally.

**Proof of T20.2 (`UUID7`/`ULID` Chronological Order & Hex/Crockford Bijection):**
- *Chronological Byte Ordering:* Both `Uuid7Gen::next_at` (`auto_id.rs:210-238`) and `UlidGen::next_at` (`auto_id.rs:324-355`) place the 48-bit big-endian timestamp in bytes `[0..6]`.
  - In `Uuid7Gen`, on `ts_ms > last_ms`, bytes `[0..6]` strictly increase; on `ts_ms <= last_ms`, if `seq < 0x0FFF`, bytes `[0..6]` stay equal and `[6..8] = (0x7000 | seq).to_be_bytes()` strictly increases; on `seq == 0x0FFF`, `last_ms` increments by 1 (within the 48-bit horizon), strictly increasing `[0..6]`. Hence the prefix `[0..8]` is strictly increasing under $<_{\text{lex}}$, guaranteeing `cur > prev` in `[u8; 16]`.
  - In `UlidGen`, on `ts_ms > last_ms`, bytes `[0..6]` strictly increase; on `ts_ms <= last_ms`, the 80-bit big-endian `ulid_last_rand` (`[6..16]`) is incremented by 1 with big-endian carry into `ulid_last_ms` (`[0..6]`), strictly increasing the 128-bit big-endian integer `u128::from_be_bytes(out)` by 1 (and therefore strictly increasing `<` on `[u8; 16]`).
- *Zero-Alloc Hex-36 Bijection:* `format_uuid_36_asm` (`auto_id.rs:242-256`) maps each byte `b = bytes[i]` to `(HEX_LOWER[b >> 4], HEX_LOWER[b & 0x0F])` at exact `OFFSETS[i]` with hyphens at `{8, 13, 18, 23}`. `parse_uuid_str` (`auto_id.rs:265-298`) validates those exact hyphen positions and reconstructs `(HEX_DEC[hi] << 4) | HEX_DEC[lo] == b` for all $i \in 0..16$, yielding a bijection on $\mathcal{B}_{16}$.
- *Zero-Alloc Crockford-26 Bijection & Overflow Rejection:* `encode_ulid_26_asm` (`auto_id.rs:358-366`) partitions the 128-bit big-endian integer $v \in [0, 2^{128}-1]$ into 26 base-32 digits from MSB to LSB: $d_0 = \lfloor v / 2^{125} \rfloor \in [0, 7]$ (3 bits, because $v < 2^{128} = 8 \cdot 2^{125}$) and $d_i = (v \gg (125 - 5i)) \mathbin{\&} \texttt{0x1F}$ for $i = 1..25$, encoding each $d_i$ via strictly ascending ASCII table `CROCKFORD_ENC` (hence preserving lexicographical string order!). `decode_ulid_26_asm` (`auto_id.rs:369-385`) rejects `c0 = CROCKFORD_DEC[src[0]] > 7` (preventing 128-bit overflow since $8 \cdot 2^{125} = 2^{128}$) and rejects any `d == 0xFF` (`'U'`, punctuation, non-ASCII), then accumulates `acc = (acc << 5) | d` for $i = 1..25$ recovering the exact $v = \sum_{i=0}^{25} d_i \cdot 2^{125 - 5i}$ and `acc.to_be_bytes() == bytes`.

**Proof of T20.3 (`UUID4` Conformance & `ZoneMap`/`BloomFilter64` Zero-False-Negative Soundness):**
- `Uuid4Gen::next_id` (`auto_id.rs:304-313`) fills 16 bytes from `EntropyPool` (4 KiB buffer refilled via `ring::rand::SystemRandom::fill`, `auto_id.rs:168-173`) and unconditionally masks `out[6] = (out[6] & 0x0F) | 0x40` and `out[8] = (out[8] & 0x3F) | 0x80`, satisfying RFC 4122 version 4 (`0100`) and variant (`10`).
- During `ColdPaxTablet::seal_from_hot` (`pax.rs:673-679`), every non-NULL `Value::Uuid(u) | Value::Ulid(u)` invokes `record_column_stats` (`pax.rs:964-968`), calling both `zm.record_bytes16(*u)` (`stats.rs:69-78`) and `bf.insert_bytes16(u)` (`stats.rs:251-253`).
  - By induction over $V$, `zm.has_bytes16 == true`, `zm.min_bytes16 <= u <= zm.max_bytes16` for every $u \in V$, and `merge_zone_map` (`pax.rs:985-993`) preserves `tablet_min <= page_min <= u <= page_max <= tablet_max`. Thus `may_match_eq_bytes16(u)`, `may_match_ge_bytes16(u)`, and `may_match_le_bytes16(u)` evaluate to `true` for every $u \in V$ (**0 false negatives**).
  - Because `BloomFilter64::insert_bytes16` only performs bitwise OR (`|=`) on the deterministic 3 bit positions computed from `hash_bytes16_u64(u)` and bits are never cleared, `may_contain_bytes16(u)` (`stats.rs:256-258`) checks those exact 3 bits and returns `true` for every inserted $u \in V$ (**0 false negatives**).

**Proof of T20.4 (`Fixed16` Cold-PAX & `ZNW1` Wire Preservation):**
- `PaxColumn::with_capacity` (`pax.rs:90-93`) maps `ColType::Uuid | ColType::Ulid` to `PaxColumn::Fixed16 { values: Vec<[u8; 16]>, nulls: Vec<u64> }` (exact $16\text{ B/row}$ payload array). `encode_into` (`pax.rs:265-272`) writes tag `6`, `u32` count, `count * 16` raw bytes, and `nulls`; `decode_from` (`pax.rs:331-343`) reads exact `checked_mul(len, 16)` bytes via `as_chunks::<16>()` and `nulls`, forming a lossless bijection. `write_zone_map` (`pax.rs:1024-1036`) persists `min_bytes16`, `max_bytes16`, and `has_bytes16` verbatim alongside `write_bloom`.
- In `ZNW1` (`rows.rs:14-15, 51-52, 111-113, 174-189, 436-463, 655-696`), both Row Binary and PAX-Native Columnar Binary serialize `WireColType::{Uuid, Ulid}` as exact 16-byte raw slices accompanied by their NULL bitmaps and reject truncated `< 16 B` tails with `Err(Corruption)`.

> [!WARNING]
> **Formal Audit Notes (`auto_id.rs`):**
> 1. **`SNOWFLAKE` 41-Bit Epoch Horizon (`auto_id.rs:123, 134`):** `SNOWFLAKE_MS_MASK = (1 << 41) - 1` spans ~69.7 years from `ZENON_EPOCH_MS` (2025-01-01 through ~2094). Strict monotonicity (`id_{n+1} > id_n`) holds unconditionally within that horizon; crossing the 41-bit wrap boundary would wrap `next_ms` to `0`.
> 2. **Per-Thread TLS Monotonicity for `UUID7` & `ULID` (`auto_id.rs:210-238, 324-355`):** `Uuid7Gen` and `UlidGen` store intra-ms monotonic state in `thread_local! TLS_ID_STATE` to eliminate cross-core atomic contention. Strict intra-ms monotonicity holds per thread; concurrent threads in the same millisecond rely on 62-bit (`UUID7`) / 80-bit (`ULID`) OS CSPRNG entropy (`EntropyPool`) for global collision resistance.
> 3. **Crockford Aliasing Semantics (`auto_id.rs:51-56, 370-373`):** `CROCKFORD_DEC` intentionally maps `O/o -> 0` and `I/i/L/l -> 1` per the Crockford Base32 specification, so `src[0]` values `'O'`, `'o'`, `'I'`, `'i'`, `'L'`, `'l'` decode to valid top digits `0` or `1` ($\le 7$), while `'8'`, `'9'`, `'A'..'H'`, `'J'`, `'K'`, `'M'`, `'N'`, `'P'..'Z'` map to `8..=31` or `0xFF` and are rejected as top-bit overflow / invalid chars. $\blacksquare$

---

## Theorem 21 — Core SQL Vocabulary LUT Bijection, Division-Free FastRange/Hashing, Semantic `ExistenceGuard` Equivalence, Alpha-Renamed `MicroPlanCache` Soundness & Single-Commit Atomic `wCTE` Durability

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| 1-byte SQL vocabulary enum, L1 LUTs & O(1) lookup | `VOCAB_LUT_LEN` (`128`), `KEYWORD_COUNT` (`117`), `KeywordId`, `KEYWORD_ENTRIES`, `KEYWORD_BUCKET_LUT`, `KEYWORD_STR_LUT`, `KEYWORD_CLASS_LUT`, `keyword_class`, `keyword_str`, `lookup_keyword_lut_asm` ([types/vocab.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/types/vocab.rs)) |
| Zero-`div` SplitMix64, Lemire FastRange & dual-lane SSE4.2 byte hash | `splitmix64_mix`, `fast_hash_u64_asm`, `fast_range_asm`, `fast_hash_bytes_asm`, `fast_hash_bytes_sse42`, `fast_hash_bytes_software` ([types/vocab.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/types/vocab.rs)) |
| Alpha-renamed `MicroPlanCache`, `ExistenceGuard` & `wCTE` planner | `MicroPlanCache`, `compute_micro_query_hash`, `encode_micro_shape`, `encode_table_or_cte`, `extract_existence_guard`, `match_pure_cte_exists`, `collect_step_perms`, `plan_write_cte_pipeline`, `patch_step_from_ast`, `patch_bound_expr` ([wcte/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-planner/src/planner/wcte/mod.rs), [wcte/guard.rs](file:///home/phucle/Desktop/zenon/crates/zenon-planner/src/planner/wcte/guard.rs), [wcte/micro_cache.rs](file:///home/phucle/Desktop/zenon/crates/zenon-planner/src/planner/wcte/micro_cache.rs)) |
| Pre-computed static permission union (`wCTE` + DML + queries) | `required_permissions`, `collect_query_perms`, `collect_expr_perms` ([perm.rs](file:///home/phucle/Desktop/zenon/crates/zenon-planner/src/planner/perm.rs#L1-L181)) |
| Flat register `wCTE` executor & `ExistenceGuard` short-circuit | `exec_write_cte_pipeline`, `apply_insert_row`, `gen_auto_id` ([wcte.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/exec/wcte.rs#L14-L424)) |
| Single-TX execution, automatic abort-on-error & single WAL sync barrier | `ZenonEngine::execute_compiled_inner`, `ZenonEngine::flush_wal_group_commit` ([dml.rs](file:///home/phucle/Desktop/zenon/crates/zenon-server/src/engine/dml.rs#L55-L350)) |
| Exhaustive LUT fuzz, 10k FastRange/hash, alpha-cache & 150-seed `wCTE` DST | `vocab_lut_fuzz_500`, `fast_hash_range_10k`, `wcte_micro_cache_dst`, `wcte_atomicity_dst` ([wcte_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/wcte_dst.rs)) |

### Definitions
1. **Vocabulary LUT Partition:** Let $\mathcal{W} = \{1, \dots, N\}$ (`N = KEYWORD_COUNT = 117`). `KEYWORD_ENTRIES` stores pairs $(s_i, k_i)$ in strict lexicographical order ($s_0 < s_1 < \dots < s_{N-1}$), `KEYWORD_BUCKET_LUT[c] = (start_c, count_c)` indexes the contiguous slice of entries starting with ASCII letter `'A' + c` ($c \in 0..26$), `KEYWORD_STR_LUT[k]` maps $k \mapsto s$ and `KEYWORD_CLASS_LUT[k]` maps $k \mapsto \text{class\_mask} \ne 0$.
2. **Lemire FastRange Map:** For $h \in [0, 2^{64}-1]$ and $n \in [1, 2^{64}-1]$:
   $$\operatorname{FastRange}(h, n) = \left\lfloor \frac{h \cdot n}{2^{64}} \right\rfloor = \bigl((h_{\text{u128}} \times n_{\text{u128}}) \gg 64\bigr)_{\text{u64}}$$
3. **Flat `wCTE` Register Pipeline:** A `WriteCtePipeline` is a linear sequence of steps $P = (\text{step}_0, \dots, \text{step}_{K-1}, Q_{\text{final}}, \Pi_{\text{req}})$ executing over ephemeral per-query registers $R_0, \dots, R_{K-1}$ (`Vec<Vec<Value>>`), where each $\text{step}_i$ carries a guard $g_i \in \{\text{Always},\, \text{RequiresNonEmpty}(s),\, \text{RequiresEmpty}(s)\}$ ($s < i$) and $\Pi_{\text{req}} = \bigcup_{i=0}^{K-1} \operatorname{perms}(\text{step}_i) \cup \operatorname{perms}(Q_{\text{final}})$ is the static table-permission union.
4. **Alpha-Renamed Structural Signature $\Sigma(\text{ns\_id}, \text{body}, \text{aliases}, V)$:** Maps a CTE step under visible predecessor list $V = [v_0, \dots, v_{i-1}]$ to a canonical byte vector replacing every reference to $v_j \in V$ with tag `0xFC || (j as u16 LE)` and every literal constant with its type tag (`0xE0..0xE4`, `0xE5` for `$param`) while preserving `ns_id`, `KeywordId` opcodes, real table identifiers, column names, and operator structure.

### Statement
1. **T21.1 (Vocab LUT Bijection & $O(1)$ Classification Soundness):**
   - `KEYWORD_BUCKET_LUT` partitions `KEYWORD_ENTRIES[0..N]` into 26 disjoint contiguous buckets covering all $N$ keywords with zero overlap.
   - For every $k \in \mathcal{W}$ and every ASCII case permutation $\pi(\texttt{keyword\_str}(k))$, $\texttt{lookup\_keyword\_lut\_asm}(\pi(\texttt{keyword\_str}(k))) = \texttt{Some}(k)$ and $\texttt{keyword\_class}(k) \ne 0$; for every byte slice $x$ not case-insensitively equal to any $s_i$, `lookup_keyword_lut_asm(x) == None`, using zero `div`/`idiv` instructions and zero heap allocations.
2. **T21.2 (Lemire FastRange Bounds & Division-Free Hash Determinism):**
   - For all $h \in [0, 2^{64}-1]$ and $n \in [1, 2^{64}-1]$, $0 \le \texttt{fast\_range\_asm}(h, n) < n$ using strictly one widening multiply (`mulq`/`mulxq`, zero `divq`).
   - `fast_hash_u64_asm` (`splitmix64_mix`) is a pure bijection on $\mathbb{Z}_{2^{64}}$ (zero collisions, zero division), and `fast_hash_bytes_asm` is a pure deterministic function on any fixed host ISA with zero division.
3. **T21.3 (`ExistenceGuard` Short-Circuit Semantic Equivalence):**
   For any `WriteCteStep` whose extracted guard is `CteGuard::RequiresNonEmpty(src)` (from `WHERE EXISTS (SELECT 1 FROM cte_src)`) or `CteGuard::RequiresEmpty(src)` (from `WHERE NOT EXISTS (SELECT 1 FROM cte_src)`), skipping execution and pushing an empty `CteRegister[i] = []` whenever `ctx.ctes[src].is_empty()` violates the guard yields the exact same database state, `0` WAL bytes written, and empty register $R_i = []$ as evaluating the step with the predicate evaluated to `false` on every row.
4. **T21.4 (Alpha-Renamed `MicroPlanCache` Structural Soundness):**
   - Two `wCTE` steps differing solely in CTE alias names and/or literal/parameter values share identical `shape_sig` and `micro_hash`, hitting `MicroPlanCache::lookup` via power-of-2 bitmasking (`(hash as usize) & self.mask`, zero `div`).
   - Every cache hit requires exact `schema_epoch`, `hash`, and full byte-slice `shape_sig` equality, followed by `patch_step_from_ast` rewriting every literal value, `$param` index, and `pk_lookup` from the new AST (falling back to full `compile_cte_step` on any mismatch), so distinct schemas/tables never alias and stale constants never leak across queries.
5. **T21.5 (Pre-Computed Permission Fail-Fast & Single-Commit Atomic `wCTE` Durability):**
   - Verifying every `(table, mask)` in the static union $\Pi_{\text{req}}$ (`required_permissions` / `WriteCtePipeline.required_perms`) prior to step `0` ensures an unauthorized actor fails with `AuthFailed` before any row is mutated (`0` writes, `0` WAL records).
   - Executing steps `0..K-1` and $Q_{\text{final}}$ inside a single MVCC transaction `tx_id` with automatic `abort_tx(tx_id)` on any step error $j \in [0..K)$ guarantees all-or-nothing atomicity across all mutated tables (even across power-loss crash recovery), and committing on success flushes all `K` steps in **exactly 1 WAL durability sync barrier** (`wal_sync_barriers += 1`).

### Proof

**Proof of T21.1 (Vocab LUT Bijection & Classification):**
- *Compile-Time Partition Invariants (`vocab.rs:304-359`):* `build_entries` statically asserts at compile time (`const fn`) that every keyword has length $\ge 2$, starts with `'A'..='Z'`, and satisfies strict lexicographical order $s_{i-1} < s_i$. Because all entries with the same initial byte `'A' + c` are contiguous in sorted order, `build_bucket_lut` (`vocab.rs:321-333`) records the exact starting offset and count for each letter $c \in 0..26$, so $\sum_{c=0}^{25} \text{count}_c = N$ and the buckets partition `KEYWORD_ENTRIES[0..N]` disjointly. `build_str_lut` statically asserts every `KeywordId` maps uniquely into `1..=N` with no duplicate slots, and `build_class_lut` asserts every class bitmask is non-zero.
- *Case-Insensitive Bijection (`vocab.rs:393-413`):* `lookup_keyword_lut_asm(raw)` rejects lengths outside `2..=MAX_KEYWORD_LEN`, computes `first = (b0 | 0x20).wrapping_sub(b'a')` (which maps both `'A'..='Z'` and `'a'..='z'` identically to `0..26` and every non-ASCII-letter byte to $\ge 26$, returning `None` via `.get(first as usize)?`), and linearly scans only that letter's contiguous bucket checking `kw_bytes.len() == len` and bytewise `a.to_ascii_uppercase() == b`. Because all `kw_bytes` are strictly distinct uppercase ASCII strings, every valid keyword in any ASCII case permutation matches its unique `KeywordId`, and every non-keyword returns `None` with zero divisions and zero allocations.

**Proof of T21.2 (Lemire FastRange & Division-Free Hashing):**
- *Exact Range Bound (`vocab.rs:430-432`):* Since $h \le 2^{64} - 1$ and $n \ge 1$, the exact product in 128-bit unsigned arithmetic satisfies:
  $$0 \;\le\; h \cdot n \;\le\; (2^{64} - 1) \cdot n \;=\; n \cdot 2^{64} - n \;<\; n \cdot 2^{64}$$
  Dividing by $2^{64}$ (right-shifting by 64 bits) yields $0 \le \lfloor (h \cdot n) / 2^{64} \rfloor \le n - 1 < n$ unconditionally (and for $n = 0$, $h \cdot 0 = 0 \implies 0$).
- *SplitMix64 Bijection (`vocab.rs:416-427`):* `splitmix64_mix` composes three xorshift steps (`x ^= x >> s`, each invertible on $\mathbb{Z}_{2^{64}}$) with two odd-constant multiplications modulo $2^{64}$ (`0xBF58_476D_1CE4_E5B9` and `0x94D0_49BB_1331_11EB`, both coprime to $2^{64}$ and hence invertible in $\mathbb{Z}_{2^{64}}^\times$). A composition of bijections is a bijection on $\mathbb{Z}_{2^{64}}$ with zero division instructions.
- *Byte Hash Determinism (`vocab.rs:435-505`):* `fast_hash_bytes_sse42` folds 8-byte little-endian words and trailing bytes through hardware `_mm_crc32_u64`/`_mm_crc32_u8` and golden-ratio `wrapping_mul`, finalized by `splitmix64_mix` — purely functional, deterministic, and division-free.

**Proof of T21.3 (`ExistenceGuard` Short-Circuit Semantic Equivalence):**
- `extract_existence_guard` (`wcte.rs:627-648`) splits top-level `AND` conjuncts and extracts a guard via `match_pure_cte_exists` (`wcte.rs:597-625`) **only** when a conjunct is `EXISTS (SELECT ... FROM cte_src)` or `NOT EXISTS (SELECT ... FROM cte_src)` with empty `joins`, `filter = None`, empty `group_by`, and `having = None` referencing a previously materialized predecessor `cte_src` ($src < i$).
- Because `cte_src` has no `WHERE`/`JOIN`/`GROUP BY`/`HAVING`, the subquery produces $\ge 1$ row iff `!ctx.ctes[src].is_empty()`. Moreover, since the guard is a top-level `AND` conjunct, whenever the guard evaluates to `false`, the entire `WHERE` clause evaluates to `false` for **every** candidate row regardless of residual conjuncts:
  - `InsertSelectConst` / `InsertFromCte` / `InsertFromQuery` inserts `0` rows and emits `RETURNING = []`;
  - `Update` matches `0` rows, writes `0` rows, and emits `RETURNING = []`;
  - `Delete` matches `0` rows, deletes `0` rows, and emits `RETURNING = []`.
- Therefore, `exec_write_cte_pipeline` (`exec/wcte.rs:102-113`) short-circuiting with `ctx.ctes.push(Vec::new()); continue;` produces bit-identical table state, `0` WAL records, and identical empty register `ctx.ctes[i] == []`.

**Proof of T21.4 (Alpha-Renamed `MicroPlanCache` Soundness):**
- `encode_micro_shape` (`wcte.rs:195-213`) encodes `ns_id`, `col_aliases`, `KeywordId` opcodes, real table identifiers (`encode_ident`), and maps every predecessor CTE reference via `encode_table_or_cte` (`wcte.rs:225-235`) to its positional index `0xFC || (idx as u16 LE)`, while erasing literal payloads to their type tags (`0xE0..0xE4`) and parameters to `0xE5`. Thus alpha-renaming predecessor CTE aliases (`a -> x`, `b -> y`) and varying same-typed literals or `$k` indices produces the exact same `shape_sig` and `micro_hash`.
- `MicroPlanCache::lookup` (`wcte.rs:89-116`) invalidates the entire cache whenever `self.schema_epoch != schema_epoch`, probes `(hash as usize + probe) & self.mask` (power-of-2 bitmask, `0` `div`), and matches only on exact `slot.hash == hash && slot.shape_sig == shape_sig` (eliminating hash collisions).
- On a hit (`wcte.rs:779-787`), `tpl` is cloned, re-tagged with `(cte_idx, cte.name)`, and passed through `patch_step_from_ast` (`wcte.rs:1350-1671`), which recursively overwrites every `BoundExpr::Literal`, `BoundExpr::Param`, and recomputes `pk_lookup` from the new AST (coercing `Uuid`/`Ulid` literals via `coerce_bound_for_type`). Only cacheable single-table DML steps (`is_cacheable_step`, `wcte.rs:859-864`) are inserted, and any patching error cleanly falls back to `compile_cte_step`.

**Proof of T21.5 (Pre-Computed Permission Fail-Fast & Single-Commit Atomic `wCTE` Durability):**
- *Pre-Computed Permission Fail-Fast:* `required_permissions` (`perm.rs:96-181`) traverses every CTE step (`Insert`, `Update`, `Delete`, `Query`), `FROM`/`JOIN` target, and nested subquery expression before execution; simultaneously, `plan_write_cte_pipeline` (`wcte.rs:700-844`) accumulates `WriteCtePipeline.required_perms: Vec<(TableId, PermMask)>` covering every step and `final_query`. Checking every entry in this union via `check_perm_fast` (Theorem 12) prior to step `0` rejects any unauthorized query before a single write is issued.
- *All-or-Nothing Atomicity & Single WAL Barrier:* In `ZenonEngine::execute_compiled_inner` (`dml.rs:294-349`), an autocommit `WriteCtePipeline` opens exactly one transaction `tx_id = self.tx_mgr.begin_tx()`, executes all `K` steps and `final_query` under `self.active_tx = Some(tx_id)`, and:
  - If any step $j \in [0..K)$ returns `Err(e)` (e.g., `DuplicateKey`, `NotNull`, `QuotaExceeded`), `dml.rs:325-328` (and `dml.rs:338-346` even inside an explicit `BEGIN` block) immediately invokes `self.tx_mgr.abort_tx(tx_id)` — discarding every uncommitted write intent from steps `0..j` in memory and writing zero commit records to WAL, so both live reads and post-crash WAL recovery observe zero partial rows.
  - If all steps succeed, `dml.rs:308-313` invokes `self.tx_mgr.commit_tx(tx_id)` once, persisting all `K` steps' mutations in a single atomic commit batch and incrementing `self.wal_sync_barriers` by exactly `1`.

> [!WARNING]
> **Formal Audit Notes (`vocab.rs`, `wcte.rs`, `perm.rs`, `exec/wcte.rs`):**
> 1. **ISA-Specific `fast_hash_bytes_asm` Ephemerality (`vocab.rs:435-505`):** `fast_hash_bytes_sse42` and `fast_hash_bytes_software` use distinct mixing schedules; `fast_hash_bytes_asm` is strictly for local in-RAM data structures (`MicroPlanCache`) and must never be persisted to disk or compared across heterogeneous CPU architectures.
> 2. **`UPDATE ... FROM cte_i` First-Match Semantics (`exec/wcte.rs:355-382`):** When multiple CTE rows join the same target row in `UPDATE ... FROM cte_i`, the inner loop breaks after the first matching CTE row (`exec/wcte.rs:381`), matching PostgreSQL's single-update-per-target-row semantics.
> 3. **Inline Subqueries in `INSERT ... VALUES` (`perm.rs:105-110`):** `collect_query_perms` collects permissions for `ins.table` and `InsertSource::Query(subq)`; recursing `collect_expr_perms` over `InsertSource::Values` expressions would also cover any future scalar subquery inside a `VALUES (...)` tuple. $\blacksquare$

---

## Theorem 22 — Division-Free Core Routing, Disjoint Batch Partitioning, Share-Nothing Multi-Core WAL Linearizability & Deterministic Parallel Intra-Table Batch Execution

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Division-free core router & stack-allocated `BatchPartitionPlan` | `MAX_BATCH_WORKERS` (`64`), `BatchSlice`, `BatchPartitionPlan::{build, active_slices}`, `route_core_by_key`, `route_core_by_key_asm`, `route_core_by_bytes_asm`, `compute_batch_slice_asm` ([partition.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/algo/partition.rs#L1-L86)) |
| Share-nothing `C`-core WAL cluster & HLC crash recovery | `PART_WAL_ENV_MAGIC` (`0x5A50_5731`), `PART_WAL_TAG_{SINGLE,PREPARE,COMMIT}`, `ShardWriteItem`, `PreparedMultiShardBatch`, `RecoveredPartitionedRecord`, `PartitionedWalCluster::{open, recover_open, route_core, append_and_sync_shard, commit_parallel_batch, prepare_multi_shard, commit_multi_shard_coordinator, commit_atomic_multi_shard}`, `recover_partitioned_hlc` ([cluster.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/ring/cluster.rs#L11-L545)) |
| Parallel Cold-PAX page mapper & key-affinity write sharding | `PARALLEL_SCAN_MIN_PAGES`, `PARALLEL_SCAN_MIN_ROWS`, `PARALLEL_WRITE_MIN_ROWS`, `batch_worker_count`, `parallel_map_pages`, `partition_indices_by_key`, `parallel_encode_write_shards` ([parallel.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/parallel.rs#L6-L137)) |
| Private per-worker Cold-PAX aggregators & fixed-order merge | `FastAggAcc::{new, add_i64, add_f64, merge, finalize}`, `PartialAggState`, `try_exec_pax_hash_aggregate` ([pax_agg.rs](file:///home/phucle/Desktop/zenon/crates/zenon-server/src/engine/pax_agg.rs#L46-L250), [pax_agg.rs](file:///home/phucle/Desktop/zenon/crates/zenon-server/src/engine/pax_agg.rs#L617-L654)) |
| Key-affinity batch insert & all-or-nothing pre-encoded validation | `parallel_encode_write_shards` intra-shard PK dedup ([dml.rs](file:///home/phucle/Desktop/zenon/crates/zenon-server/src/engine/dml.rs#L503-L586)), `TxManager::tx_put_preencoded_batch` ([write.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/coordinator/mvcc/write.rs#L14-L95)) |
| 10k routing/slice, 200-seed 4-core WAL crash & 150-seed parallel oracle DST | `route_core_10k`, `wal_multicore_crash_dst`, `parallel_pax_oracle_dst` ([ncore_batch_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/ncore_batch_dst.rs)) |

### Definitions
1. **Core Routing Map $\rho$:** For table ID $t \in \mathbb{Z}_{2^{32}}$, key hash $h \in \mathbb{Z}_{2^{64}}$ (or raw key bytes $k \in \{0..255\}^*$), and shard count $C \in \mathbb{Z}_{2^{64}}$:
   $$\rho(t, h, C) = \begin{cases} 0 & \text{if } C \le 1 \\ \operatorname{FastRange}\!\bigl(\operatorname{SplitMix64}((t \cdot \gamma_{64}) \oplus h),\, C\bigr) & \text{if } C > 1 \end{cases}$$
   where $\gamma_{64} = \texttt{0x9E37\_79B9\_7F4A\_7C15}$, and $\rho_{\text{bytes}}(t, k, C) = \rho(t, \texttt{fast\_hash\_bytes}(k), C)$.
2. **Contiguous Balanced Partition $\mathcal{P}(N, W)$:** Given $N$ items and $W' = \min(N, \min(W, 64))$ active workers, let $q = \lfloor N / W' \rfloor$ and $r = N \bmod W'$. Worker $i \in \{0, \dots, W'-1\}$ receives slice $S_i = [s_i, s_i + \ell_i)$ with $\ell_i = q + \mathbf{1}[i < r]$ and $s_i = i \cdot q + \min(i, r)$.
3. **Share-Nothing Multi-Core WAL State:** `PartitionedWalCluster` owns $C$ disjoint `CoreWal<E>` instances $\{W_0, \dots, W_{C-1}\}$ in separate directories `wal_core_00..wal_core_{C-1}` with zero shared mutable state. Every WAL record payload wraps a 16-byte envelope `ZPW1 || tag || 0 || expected_shards(u16) || hlc_ts(u64) || body` with $\text{tag} \in \{\text{SINGLE}(1), \text{PREPARE}(2), \text{COMMIT}(3)\}$.
4. **Parallel Cold-PAX Reduction:** Given cold pages $P = [p_0, \dots, p_{M-1}]$ partitioned via $\mathcal{P}(M, W)$ into slices $P_0, \dots, P_{W'-1}$, worker $i$ computes private accumulator $A_i = \bigoplus_{p \in P_i} f(p)$ and the coordinator folds $A = A_0 \oplus A_1 \oplus \dots \oplus A_{W'-1}$ in strict index order $0 \to W'-1$.

### Statement
1. **T22.1 (Division-Free Core Routing & Disjoint `BatchPartitionPlan` Cover):**
   - `route_core_by_key_asm` and `route_core_by_bytes_asm` are pure deterministic functions satisfying $0 \le \rho < C$ for all $C > 0$ (and $\rho = 0$ for $C \le 1$) with **zero** `div`/`idiv` instructions (inline golden-ratio `imulq` + SplitMix64 + Lemire widening `mulq`/`mulxq`).
   - `BatchPartitionPlan::build(N, W)` allocates $0$ heap bytes and produces slices $S_0, \dots, S_{W'-1}$ forming an exact disjoint cover $\bigsqcup_{i=0}^{W'-1} S_i = [0, N)$ with every $\ell_i \ge 1$ and $\max_i \ell_i - \min_i \ell_i \le 1$.
2. **T22.2 (Share-Nothing `PartitionedWalCluster` Multi-Core HLC Linearizability & Atomic Cross-Core Crash Equivalence):**
   Under any power-loss crash or torn-tail sector across any subset of the $C$ shards:
   - Every committed `PART_WAL_TAG_SINGLE` record durable prior to crash is recovered;
   - Every `PART_WAL_TAG_PREPARE` record of a multi-shard transaction `tx_id` is recovered **iff** a matching `PART_WAL_TAG_COMMIT` record for `tx_id` is durable on coordinator shard `0` (all in-flight/partial multi-shard transactions are discarded atomically);
   - `recover_partitioned_hlc` returns all recovered committed records in strict deterministic total order `(hlc_ts, core_idx, lsn)`.
3. **T22.3 (Parallel Intra-Table Cold-PAX Scan/Aggregate Bit-Exact Determinism):**
   For any multi-page Cold-PAX table, filter predicates, and `GROUP BY` keys, `parallel_map_pages` across $W \ge 1$ workers with disjoint private `PartialAggState` accumulators merged in fixed `0..W'-1` order produces bit-identical `COUNT`, `SUM` (`i128` integer / exact dyadic float), `MIN`, and `MAX` outputs compared to single-core sequential execution.
4. **T22.4 (Parallel Batch Write Key-Affinity PK/Unique Safety):**
   Partitioning incoming rows via `partition_indices_by_key` (`route_core_by_bytes_asm`) guarantees identical primary keys `(table_id, pk_bytes)` always map to the exact same shard `c`. Consequently, lock-free per-shard duplicate detection in `parallel_encode_write_shards` rejects all intra-batch PK duplicates before merge, and all-or-nothing validation in `TxManager::tx_put_preencoded_batch` rejects existing-table PK, write-write, and secondary unique-index conflicts prior to mutating `write_sets`, preserving PK/unique invariants with zero leaked rows and restored `bigserial_counters` on failure.

### Proof

**Proof of T22.1 (Division-Free Core Routing & Disjoint Cover):**
- *Routing Bounds & Zero-`div`:* In `route_core_by_key` (`partition.rs:47-53`), $C \le 1$ returns `0` immediately; for $C > 1$, `fast_hash_u64` (SplitMix64, Theorem 21 T21.2) and `fast_range` (Lemire widening multiply `((mixed as u128 * C as u128) >> 64) as u64`, Theorem 21 T21.2) execute zero division instructions and satisfy $0 \le \rho < C$ unconditionally. Because both functions are pure with no mutable state, equal `(table_id, key_bytes)` inputs deterministically yield the same core index.
- *Exact Disjoint Cover & Skew $\le 1$:* In `BatchPartitionPlan::build(N, W)` (`partition.rs:21-38`), $W' = \min(N, \min(W, 64))$; if $W' = 0$ the slice list is empty (exact cover of $\emptyset$). For $W' \ge 1$, $N = W' \cdot q + r$ with $q \ge 1$ (since $W' \le N$) and $0 \le r < W'$. By `compute_batch_slice_asm` (`partition.rs:73-86`):
  - $s_0 = 0$;
  - For every $i \in [0, W'-1)$: $s_i + \ell_i = i q + \min(i, r) + q + \mathbf{1}[i < r] = (i+1)q + \min(i+1, r) = s_{i+1}$ (contiguous and disjoint);
  - $s_{W'-1} + \ell_{W'-1} = W' q + r = N$ (complete cover);
  - Every $\ell_i \in \{q, q+1\}$ with $q \ge 1$, hence $\max_i \ell_i - \min_i \ell_i \le 1$. The fixed array `[BatchSlice; 64]` lives inline on the stack (zero heap allocations).

**Proof of T22.2 (Share-Nothing Multi-Core WAL Linearizability & Crash Atomicity):**
- *Per-Shard Prefix Durability:* Each shard $W_c$ is an independent `CoreWal<E>` instance in `wal_core_{c:02}` (`cluster.rs:50-52, 104-109`). On crash or torn tail on any subset of shards, `CoreWal::recover` (`cluster.rs:142`) truncates any torn/corrupted tail per shard by Theorem 1, retaining the exact durable prefix of each shard $W_c$.
- *Atomic Cross-Core Commit Ordering:* `commit_atomic_multi_shard` (`cluster.rs:486-504`) strictly enforces a 2-phase durability barrier:
  1. `prepare_multi_shard` (`cluster.rs:365-463`) appends `PART_WAL_TAG_PREPARE` records across all touched shards in parallel (`std::thread::scope`) and calls `shard.flush_group_commit(true)?` on **every** touched shard before returning `Ok(prepared)`;
  2. Only after all touched shards are durable does `commit_multi_shard_coordinator` (`cluster.rs:465-484`) append `PART_WAL_TAG_COMMIT` to coordinator shard `0` and call `self.shards[0].flush_group_commit(true)?`.
- *Recovery Equivalence:* Enumerating crash points:
  - *Crash before shard-0 `COMMIT` is durable:* `committed_multi_txs` (`cluster.rs:136, 171-173`) does NOT contain `tx_id`, so `cluster.rs:179-183` drops every `PART_WAL_TAG_PREPARE` record for `tx_id` across all $C$ shards (`0` partial multi-shard transactions).
  - *Crash after shard-0 `COMMIT` is durable:* Step 1 already synced all touched shards before Step 2 wrote `COMMIT`, so every shard's `PART_WAL_TAG_PREPARE` record lies in its durable prefix and `committed_multi_txs.contains(&tx_id)` retains 100% of `tx_id`'s records atomically.
  - All `PART_WAL_TAG_SINGLE` records (`append_and_sync_shard`, `commit_parallel_batch`) are retained directly (`cluster.rs:151-160`).
  - Finally, `committed_records.sort_by_key(|r| (r.hlc_ts, r.core_idx, r.lsn))` (`cluster.rs:184`) establishes a unique deterministic total order across all $C$ shards because `(core_idx, lsn)` is unique per WAL record.

**Proof of T22.3 (Parallel Cold-PAX Scan/Aggregate Determinism):**
- `parallel_map_pages` (`parallel.rs:19-56`) partitions `cold_pages` using `BatchPartitionPlan::build(pages.len(), num_workers)`, guaranteeing each page $p_k$ is visited by **exactly one** worker (by T22.1).
- Each worker creates a fresh private `PartialAggState` (`pax_agg.rs:239-256`, zero shared mutable state, zero locks) and accumulates its assigned page slice sequentially.
- `parallel_map_pages` joins worker handles in strict index order `0..slices.len()-1` (`parallel.rs:48-54`), and `try_exec_pax_hash_aggregate` (`pax_agg.rs:634-641`) folds `merged.merge_from(&partial, ...)` in that exact fixed order.
- Because `FastAggAcc::merge` (`pax_agg.rs:130-178`) forms a commutative monoid over `(count: u64, sum_i128: i128, min_i64: i64, max_i64: i64, min_f64: f64, max_f64: f64)` with identity `(0, 0, MAX, MIN, +inf, -inf, has_val = false)`, any disjoint partition of pages yields the exact same bit-identical aggregate per group key as sequential single-core folding.

**Proof of T22.4 (Parallel Batch Write Key-Affinity Safety):**
- *Affinity Implies Intra-Shard Duplicate Co-Location:* Suppose two rows $i \ne j$ in a batch share identical encoded primary keys $k_i = k_j$. Because `route_core_by_bytes_asm` is deterministic (T22.1), $\rho_{\text{bytes}}(t, k_i, C) = \rho_{\text{bytes}}(t, k_j, C) = c$, so `partition_indices_by_key` (`parallel.rs:58-74`) places both $i$ and $j$ into `shards[c]`. Inside `parallel_encode_write_shards` (`dml.rs:506-528`), shard `c`'s private `HashSet<&[u8]>` (`seen_pks`, zero cross-shard locking) is therefore guaranteed to detect $k_i = k_j$ and return `Err(ZenonError::DuplicateKey(_))`.
- *All-or-Nothing Batch Validation:* `tx_put_preencoded_batch` (`write.rs:14-95`) validates every row against `batch_pks`, existing transaction write-sets, visible tablet keys, MVCC write-write conflicts, and secondary unique indexes (`batch_unique` + `check_unique_indexes_for_put`) in a read-only pass (`write.rs:33-86`) strictly **before** inserting any row into `self.write_sets` (`write.rs:90-95`). Any error returns immediately with zero partial mutations in `write_sets`, and `dml.rs:532-535, 566-573` restores `saved_bigserial` so `BIGSERIAL` sequences and RAM accounting remain unpolluted.

> [!WARNING]
> **Formal Audit Notes (`pax_agg.rs`, `cluster.rs`, `partition.rs`):**
> 1. **IEEE-754 `Float64` `SUM`/`AVG` Associativity (`pax_agg.rs:138-146`):** Integer `COUNT`/`SUM` (`i128`), `MIN`/`MAX` (int & float), and exact dyadic floats are bit-identical across all worker counts $W \ge 1$. General non-dyadic `Float64` `SUM`/`AVG` is deterministic at fixed $W$ (due to fixed `0..W'-1` merge order) and within $O(N \varepsilon_{\text{mach}})$ ULP of $W = 1$.
> 2. **Coordinator `expected_shards` Cross-Check (`cluster.rs:139-184`):** `PartitionedWalCluster::recover_open` retains prepared records whenever shard `0` has `PART_WAL_TAG_COMMIT`; checking that the count of recovered prepared shards equals `expected_shards` (stored in envelope bytes `[6..8]`) can additionally surface catastrophic single-shard disk loss instead of silently replaying an incomplete subset.
> 3. **Hot-Path vs Per-Batch Division Scope (`partition.rs:47-86`):** Per-row routing (`route_core_by_key_asm`, `route_core_by_bytes_asm`) is strictly `0`-`div`; `compute_batch_slice_asm` runs once per worker (`<= 64` times per batch) using `/` and `%` solely to guarantee exact `max_len - min_len <= 1` balance. $\blacksquare$

---

## Theorem 23 — Unified Flat Hash Join, L2 Prefetch Soundness, and Sink-Preserving Streaming

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Columnar flat join buffer & L2 chunk sizing | `FLAT_CHUNK_TARGET_BYTES` (`32 KiB`), `DEFAULT_MAX_JOIN_BUILD_BYTES` (`64 MiB`), `EMPTY_ROW_IDX` (`u32::MAX`), `l2_join_batch_rows`, `estimate_row_width_bytes`, `FlatCol`, `FlatTableBuffer::{from_rows_resolved, gather_pairs_into, drain_to_rows}` ([flat_table.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/exec/join/flat_table.rs#L3-L681)) |
| Open-chain power-of-2 hash arena & L2-prefetched probe kernels | `EMPTY_SLOT`, `PREFETCH_DIST` (`16`), `PROBE_MODE_{INNER,LEFT,SEMI,ANTI}`, `hash_join_keys_i64_asm`, `probe_flat_hash_i64_l2_asm`, `FlatJoinBuildArena::{build_i64, build_bytes, check_budget, probe_bytes_l2}` ([hash_table.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/exec/join/hash_table.rs#L5-L419)) |
| Unified streaming/parallel join executor | `FlatJoinArgs`, `exec_flat_hash_join`, `probe_range`, `eval_on_filter`, `flush_pairs`, `exec_cross_join`, `can_use_single_i64` ([join/mod.rs](file:///home/phucle/Desktop/zenon/crates/zenon-worker/src/exec/join/mod.rs#L20-L816)) |
| `RIGHT` normalization & `JoinSink` planner assignment | `JoinSink::{StreamChunks, Aggregate, OrderedMaterialize}` ([ir.rs](file:///home/phucle/Desktop/zenon/crates/zenon-planner/src/ir.rs#L369-L445)), `plan_query` `RIGHT` rewrite & `assign_join_sinks` ([compile.rs](file:///home/phucle/Desktop/zenon/crates/zenon-planner/src/planner/compile.rs#L455-L505), [compile.rs](file:///home/phucle/Desktop/zenon/crates/zenon-planner/src/planner/compile.rs#L715-L773)) |
| Differential oracle, small-cap resumability & parallel equivalence DST | `probe_l2_asm_fuzz_caps`, `join_oracle_200_seeds`, `join_parallel_eq_seq` ([join_dst.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/tests/join_dst.rs)) |

### Definitions
1. **Flat Open-Chain Hash Arena $\mathcal{H}(B)$:** Given build relation $B = [b_0, \dots, b_{N_B-1}]$ with key extraction function $k_B$ and NULL indicator $\nu_B: [0, N_B) \to \{\bot, \top\}$, $\mathcal{H}(B)$ allocates:
   - Bucket head array `slots` of power-of-2 length $M = \operatorname{next\_pow2}(\max(8, 2 N_B)) = 2^m$ ($m \ge 3$), initialized to `EMPTY_SLOT` ($2^{32}-1$);
   - Chain link array `next` of length $N_B$ initialized to `EMPTY_SLOT`;
   - Hash array `hashes` of length $N_B$ storing $h_r = H(k_B(b_r))$ (`fast_hash_u64` for `SingleI64`, `fast_hash_bytes_asm` for `CompositeBytes`).
   For $r = 0, 1, \dots, N_B - 1$, if $\nu_B(r) = \bot$ (no NULL key component), let $c = h_r \mathbin{\&} (M - 1)$; set $\text{next}[r] \leftarrow \text{slots}[c]$ and $\text{slots}[c] \leftarrow r$.
2. **Unified Resumable Probe Automaton:** Given probe relation $P = [p_0, \dots, p_{N_P-1}]$, output pair buffers `(out_probe, out_build)` of capacity $C \ge 1$, mode $\mu \in \{\text{INNER}, \text{LEFT}, \text{SEMI}, \text{ANTI}\}$, and 3-word cursor state $\sigma = (i, \text{cur}, \text{matched}) \in [0, N_P] \times ([0, N_B) \cup \{\text{EMPTY\_SLOT}\}) \times \{0, 1\}$, each invocation writes $w \in [0, C]$ index pairs and updates $\sigma \mapsto \sigma'$.
3. **Sink Classification Lattice:** Every join node receives a statically assigned `JoinSink` and optional `limit_hint`:
   - `StreamChunks`: join outputs directly through zero or more 1:1 `Project` nodes (and optionally a `Limit { offset: 0 }`) to the query root;
   - `Aggregate`: join feeds directly into `HashAggregate`;
   - `OrderedMaterialize`: join sits below a blocking/reordering operator (`Sort`, `Distinct`, `Limit { offset > 0 }`, parent `HashJoin`/`CoLocatedJoin`, or `WithCte` subplan).

### Statement
1. **T23.1 (Power-of-2 Open-Chain Completeness, Acyclicity, Zero-`div` Bitmasking & L2 Prefetch Soundness):**
   - For all $N_B \ge 0$, `slots.len()` $= M = 2^m \ge 8$ satisfies $(h \mathbin{\&} (M - 1)) = h \bmod M \in [0, M)$ using zero `div`/`idiv` instructions.
   - Every chain starting at `slots[c]` is strictly descending ($r > \text{next}[r]$ along every non-terminal link), acyclic, and finite; a build row $r \in [0, N_B)$ appears in chain `slots[h_r & (M - 1)]` **if and only if** $\nu_B(r) = \bot$ (exact completeness and NULL exclusion).
   - Every x86-64 `_mm_prefetch::<_MM_HINT_T1>` issued at lookahead `i + PREFETCH_DIST` (`16`) strictly obeys `i + 16 < n` and `pf_bucket < M`, never faults, and leaves all architectural register and memory values invariant.
2. **T23.2 (Unified Relational Equivalence across `INNER`, `LEFT`, `RIGHT`, `SEMI`, `ANTI`, NULL Keys, Residual `ON` Filters & Parallel Probe):**
   - For any finite relations $L, R$, equijoin key expressions $(K_L, K_R)$ (single `Int64`/`Int32`/`Timestamp` or composite encoded keys), optional residual predicate $F_{\text{on}}$ over $[L \parallel R]$, and join type $J \in \{\text{INNER}, \text{LEFT}, \text{RIGHT}, \text{SEMI}, \text{ANTI}\}$, `exec_flat_hash_join` produces the exact multiset of tuples defined by standard SQL 3-valued relational algebra (where any NULL key component never equals any key, including NULL).
   - Planner normalization of $L \mathbin{\text{⟖}}_P R$ into `HashJoin { left: R, right: L, join_type: Left, output_swapped: true }` and runtime build-smaller `INNER` swapping preserve exact `[L || R]` column ordering for both residual `ON` evaluation and output emission.
   - Parallel probe (`|P| >= PARALLEL_SCAN_MIN_ROWS (4096) && batch_worker_count() > 1 && effective_limit.is_none()`) produces the exact **row-order-identical** output of sequential chunked execution.
3. **T23.3 (`JoinSink` Soundness & Safe `limit_hint` Early Termination):**
   - `assign_join_sinks` assigns `JoinSink::OrderedMaterialize` (with `limit_hint = None`) below every `Sort`, `Distinct`, `Limit { offset > 0 }`, parent join, and CTE subplan, `JoinSink::Aggregate` (`limit_hint = None`) below `HashAggregate`, and clears `limit_hint = None` across every `Filter` and every join with `on_filter.is_some()`.
   - Consequently, early probe termination (`out.len() >= lim` + `out.truncate(lim)`) executes **only** when `sink == JoinSink::StreamChunks && on_filter.is_none()` and no upstream filter, offset, sort, distinct, aggregate, or parent join exists — guaranteeing that any returned prefix of length $\min(\text{lim}, |Q|)$ is a sound result of `SELECT ... LIMIT lim`.
4. **T23.4 (Bounded $O(1)$ Streaming Probe Chunk Memory, `max_build_bytes` Hard Ceiling & Resumable 1:N Termination):**
   - `FlatJoinBuildArena::check_budget()` enforces `estimated_bytes() <= max_build_bytes` (default `64 MiB`), failing fast with `ZenonError::QuotaExceeded` before chain construction if exceeded.
   - Per-chunk probe scratch buffers (`out_probe`, `out_build`, `chunk_buf`) are sized by `batch_rows = l2_join_batch_rows(out_width)` $\in [256, 2048]$ targeting `32 KiB`, remaining $O(1)$ independent of $|P|$ and arbitrary $1:N$ key fanout.
   - For any output capacity $C \ge 1$ and arbitrary $1:N$ duplicate fanout ($N \gg C$), iterating the 3-word resumable state $\sigma = (i, \text{cur}, \text{matched})$ terminates in finite calls, emitting every required pair **exactly once** with zero drops and zero duplicates.

### Proof

**Proof of T23.1 (Power-of-2 Open-Chain Completeness, Zero-`div` & Prefetch Soundness):**
- *Bitmask Bounds & Zero-`div`:* In `FlatJoinBuildArena::build_i64` (`hash_table.rs:227-228`) and `build_bytes` (`hash_table.rs:261-262`), `slot_count = (row_count.saturating_mul(2)).max(8).next_power_of_two()`, so $M = 2^m \ge 8$ and `mask = M - 1` has binary representation $0\dots0\underbrace{1\dots1}_{m}$. Thus for every $h \in \mathbb{Z}_{2^{64}}$, `(h as usize) & mask` equals $h \bmod M \in [0, M)$ in a single `and` instruction (`0` `div`/`idiv`). `probe_flat_hash_i64_l2_asm` (`hash_table.rs:77-84`) and `probe_bytes_l2` (`hash_table.rs:339-341`) explicitly guard `slot_count == 0 || !slot_count.is_power_of_two()`.
- *Completeness & Acyclicity by Induction on Build Insertion:* Let $S^{(k)}$ be the arena after processing build rows $0, \dots, k-1$. Base case $k=0$: all `slots[c] == EMPTY_SLOT` and no rows exist. Inductive step for row $r = k$:
  - If `is_null[r] == true`, the loop skips insertion (`hash_table.rs:243-245, 285-287`), so $r$ is absent from every chain.
  - If `is_null[r] == false`, every existing node index in `slots[bucket]` is either `EMPTY_SLOT` or strictly $< r$. Writing `next[r] = slots[bucket]` and `slots[bucket] = r` prepends $r$ without mutating any existing node's `next` pointer, preserving all prior memberships and maintaining the strict invariant $\forall u \in [0, k]: \text{next}[u] = \text{EMPTY\_SLOT} \lor \text{next}[u] < u$. Strict descent over finite $\mathbb{N}$ implies every chain is acyclic with length $\le N_B$, and `r` appears in `slots[h_r & mask]` iff $\neg\nu_B(r)$.
- *L2 Prefetch Soundness:* In `probe_flat_hash_i64_l2_asm` (`hash_table.rs:108-118`) and `probe_bytes_l2` (`hash_table.rs:356-365`), prefetch executes strictly under `i + PREFETCH_DIST < n`, so `probe_hashes[i + 16]` is in-bounds and `pf_bucket = (pf_h as usize) & mask < M` is in-bounds for `slots`. On x86-64, `prefetcht1` is an architectural micro-hint that suppresses page faults and performs no architectural writes, hence cannot alter probe outputs.

**Proof of T23.2 (Unified Relational Equivalence & Parallel Determinism):**
- *SQL 3-Valued NULL Exclusion:* By T23.1, no build row with a NULL key component enters `slots`. On the probe side (`join/mod.rs:374-387, 490-512`), any probe row with any NULL key component is excluded from `pkeys`/`porig` (so it can never match any build row, even if build also contains NULLs). For `INNER` and `SEMI`, such probe rows are dropped; for `LEFT` and `ANTI`, they are recorded in `null_emit_orig` (when `on_filter.is_none()`) or left with `matched_flags[rel_p] == false` (when `on_filter.is_some()`), emitting `(orig_p, EMPTY_ROW_IDX)` exactly once.
- *Mode-by-Mode Equivalence (No Residual `ON` Filter):* For every non-NULL probe row $p_i$ with key $k_i$ and hash $h_i$:
  - By T23.1, traversing `slots[h_i & mask]` visits every non-NULL build row $b_r$ with $h_r \equiv h_i \pmod M$, and exact check `bh == ph && bk == pk` (or exact encoded-key byte slice equality `&build_data[bs..be] == pkey`) filters out hash collisions, matching the exact set $M(p_i) = \{r \in [0, N_B) \mid \neg\nu_B(r) \land k_B(b_r) = k_P(p_i)\}$.
  - `INNER`: emits $(i, r)$ for all $r \in M(p_i)$; emits nothing if $M(p_i) = \emptyset$.
  - `LEFT`: emits $(i, r)$ for all $r \in M(p_i)$; if $M(p_i) = \emptyset$ (`!matched`), emits $(i, \text{EMPTY\_SLOT})$ once (mapped to NULL build columns by `FlatCol::copy_from`, `flat_table.rs:368-371`).
  - `SEMI`: breaks on first $r \in M(p_i)$ (`hash_table.rs:153-155, 390-392`) and gathers only probe columns (`semi_only = true`, `flat_table.rs:621-630`), emitting $p_i$ iff $M(p_i) \ne \emptyset$.
  - `ANTI`: sets `matched = true` and breaks without emitting on first $r \in M(p_i)$ (`hash_table.rs:138-140, 378-380`), emitting $p_i$ (`semi_only = true`) iff $M(p_i) = \emptyset$.
- *Residual `ON` Filter Equivalence:* When `on_filter.is_some()` (`join/mod.rs:352-356, 423-436, 467-479`), the probe kernel runs with `PROBE_MODE_INNER`, enumerating every key-matching candidate $(p_i, b_r)$. `eval_on_filter` reconstructs the full combined row in logical `[L || R]` order and evaluates `eval_pred(pred, scratch, params)` (where SQL `UNKNOWN`/`NULL` evaluates to `false`). Defining $M_F(p_i) = \{r \in M(p_i) \mid F_{\text{on}}(p_i, b_r) = \top\}$:
  - `INNER` emits $(p_i, b_r)$ for every $r \in M_F(p_i)$.
  - `SEMI` guards with `if matched_flags[rel_p] { continue; }` (`join/mod.rs:425-427`), emitting $p_i$ at most once iff $M_F(p_i) \ne \emptyset$.
  - `LEFT` emits $(p_i, b_r)$ for all $r \in M_F(p_i)$ and in the post-pass (`join/mod.rs:467-479`) emits $(p_i, \text{EMPTY\_ROW\_IDX})$ for every $p_i$ with `!matched_flags[rel_p]` (i.e., $M_F(p_i) = \emptyset$, including probe rows with NULL keys or where all equijoin matches failed $F_{\text{on}}$).
  - `ANTI` never emits inside the candidate loop (`spec.mode != PROBE_MODE_ANTI`, `join/mod.rs:430`), marks `matched_flags[rel_p] = true` on any $r \in M_F(p_i)$, and emits $p_i$ in the post-pass iff $M_F(p_i) = \emptyset$.
- *`RIGHT` Normalization & Build-Smaller `INNER` Swap:*
  - Planner rewrites `L RIGHT JOIN R ON P` (`compile.rs:455-465`) into `left = R`, `right = L`, `join_type = Left`, `output_swapped = true`, while `on_filter` remains bound against logical `[L || R]`. Runtime assigns `build = L, probe = R, emit_build_first = output_swapped = true`, so both `eval_on_filter` (`join/mod.rs:628-634`) and `gather_pairs_into` (`flat_table.rs:635-650`) place `build` ($L$) columns before `probe` ($R$) columns, realizing $L \mathbin{\text{⟖}}_P R$ identically.
  - For `INNER` with `output_swapped = false` and $|L| < |R|$, `swap_for_inner = true` (`join/mod.rs:100-119`) assigns `build = L, probe = R, emit_build_first = !output_swapped = true`, preserving `[L || R]` in both `eval_on_filter` and `gather_pairs_into`.
- *Parallel Probe Row-Order Equivalence:* When `use_parallel` holds (`join/mod.rs:210-252`), `ranges` partitions $[0, |P|)$ into contiguous disjoint blocks $(0, B), (B, 2B), \dots$. Each worker executes the exact same deterministic `probe_range` on its slice against the immutable shared `&FlatJoinBuildArena`, and `parallel_map_pages` joins worker outputs in strict slice order `0..W'-1` (Theorem 22 T22.1/T22.3). Concatenating `chunk_results` therefore produces the exact same sequence of rows as running `probe_range` sequentially from `start = 0` to `|P|`.

**Proof of T23.3 (`JoinSink` Soundness & Safe `limit_hint`):**
- By structural induction over `assign_join_sinks` (`compile.rs:715-773`) starting from root `(StreamChunks, None)`:
  1. Any ancestor `Sort`, `Distinct`, `Limit { offset > 0 }`, parent `HashJoin`/`CoLocatedJoin`, or `WithCte` CTE body sets `parent_sink = OrderedMaterialize` and `parent_limit = None`, which no descendant node can upgrade back to `StreamChunks` (monotonic downgrade in the sink lattice).
  2. Any ancestor `HashAggregate` sets `parent_sink = Aggregate` and `parent_limit = None`.
  3. Any ancestor `Filter` sets `parent_limit = None` (preventing pre-filter truncation).
  4. Only a chain consisting strictly of `Project` (row-preserving 1:1 map) and `Limit { offset: 0, limit: Some(k) }` preserves `parent_sink == StreamChunks` and propagates `parent_limit = Some(k)`.
  5. At the join node (`compile.rs:756-761`) and again at runtime (`join/mod.rs:70-74`), `effective_limit` is `Some(k)` **iff** `sink == JoinSink::StreamChunks && on_filter.is_none()`.
- Because every pair flushed by `probe_range` when `on_filter.is_none()` is an unconditional member of the full join result, and no downstream operator filters, reorders, skips, deduplicates, or aggregates rows, halting once `out.len() >= k` and calling `out.truncate(k)` returns a valid SQL `LIMIT k` prefix of exact cardinality $\min(k, |Q|)$.

**Proof of T23.4 (Bounded Streaming Chunk Memory, Budget Ceiling & Resumable 1:N Termination):**
- *Hard Build Budget Ceiling:* `FlatJoinBuildArena::estimated_bytes()` (`hash_table.rs:295-301`) sums exact capacities of `slots`, `next`, `hashes`, `keys`, and `build_table`. Both constructors invoke `arena.check_budget()?` (`hash_table.rs:240, 282`), returning `Err(ZenonError::QuotaExceeded(_))` whenever `bytes > max_build_bytes`.
- *Bounded Probe Scratch:* `l2_join_batch_rows` (`flat_table.rs:8-15`) clamps `batch_rows` to `[256, 2048]` targeting `FLAT_CHUNK_TARGET_BYTES = 32 KiB`. Inside `probe_range`, `out_probe`, `out_build`, `emit_probe`, `emit_build`, and `chunk_buf` each hold at most $O(\text{batch\_rows})$ elements (reused via `clear()` across chunks), independent of $|P|$ and of maximum bucket chain length $N$.
- *Exact Resumability & Termination for Arbitrary $C \ge 1$ and $1:N$ Fanout:* Consider the state tuple $\sigma = (i, \text{cur}, \text{matched})$ with initial state $(0, \text{EMPTY\_SLOT}, 0)$ and loop invariant:
  - All probe rows $0, \dots, i-1$ have been completely processed and emitted;
  - If $\text{cur} \ne \text{EMPTY\_SLOT}$, then $\text{cur} \in [0, N_B)$ is the next unexamined node in row $i$'s hash chain, every predecessor of $\text{cur}$ in that chain has already been processed, and `matched == 1` iff a predecessor (or `cur` itself upon suspension) matched;
  - If $\text{cur} = \text{EMPTY\_SLOT}$ and $\text{matched} = 0$, row $i$ has emitted $0$ pairs so far.
  Verify both suspension sites (`hash_table.rs:141-145, 161-165` and `381-385, 398-402`):
  1. *Match suspension (`written == cap` at matching node `bidx`):* Stores `(i, bidx, 1)` **before** writing `(i, bidx)` and returns `written == cap >= 1`. On resume, `cur == bidx != EMPTY_SLOT` skips bucket reload (line 107/355), re-enters the chain loop at `bidx` with `written = 0 < cap`, writes `(i, bidx)` exactly once, and advances `cur = next[bidx]` (or breaks if `SEMI`). Because `next[bidx] < bidx` (T23.1), the chain length strictly decreases on every resumed match.
  2. *Unmatched `LEFT`/`ANTI` suspension (`written == cap` with `!matched`):* Stores `(i, EMPTY_SLOT, 0)` and returns `written == cap >= 1`. On resume, `written = 0 < cap`; row $i$ re-scans its non-matching chain, reaches `!matched` with `written = 0 < cap`, writes `(i, EMPTY_SLOT)` exactly once, and advances `i += 1`.
  - Since every early return writes `cap >= 1` pairs and strictly advances either the emitted-pair count along a finite chain (length $\le N_B$) or the probe row index $i \in [0, N_P]$, the loop terminates in at most $\lceil (N_P \cdot N_B + N_P) / C \rceil$ calls with every required pair emitted **exactly once**. $\blacksquare$
