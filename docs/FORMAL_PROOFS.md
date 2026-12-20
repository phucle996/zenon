# Zenon — Formal Mathematical Proofs of Core Invariants

This document establishes formal correctness proofs for the six foundational safety, durability, concurrency, partitioning, and analytical-storage invariants of **Zenon** (Phase 1 single-node core and Phase 2 Raft-ready primitives). Every definition, transition relation, and inductive invariant is mapped directly to its exact Rust symbols in the workspace.

---

## Notation & Preliminaries

- **Bytes & Key Space:** $\mathcal{K} = \{0, \dots, 255\}^*$ ordered lexicographically ($<$), with bottom sentinel $\bot \equiv []$ (empty byte slice, $\forall k \in \mathcal{K}: \bot \le k$) and top sentinel $\top \equiv +\infty$ (represented by empty `max_key: Vec<u8>`).
- **Transaction Timestamps:** $\mathcal{T} = \{0, \dots, 2^{64}-1\}$ (`zenon_core::TxId`), with sentinel `TX_ID_NONE` $= 0$.
- **Sector Alignment:** $S = 4096$ bytes (`zenon_core::SECTOR_SIZE`), $\operatorname{align}_S(n) = \lceil n / S \rceil \cdot S$ (`zenon_core::align_up`).
- **Checksum:** Hardware/software Castagnoli CRC32C $H: \{0,\dots,255\}^* \to \{0,\dots,2^{32}-1\}$ (`zenon_core::crc32c`, `crc32c_append`). Proofs treat CRC32C collision probability under accidental sector tears as negligible ($\le 2^{-32}$ per corrupted frame, with burst-error detection guaranteed for all bursts $\le 32$ bits and Hamming distance $d \ge 4$ over 4 KB sectors).

---

## Theorem 1 — WAL Durability & Torn-Tail Prefix Recovery

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Batch frame header (32 B) | `BatchHeader`, `BATCH_HEADER_SIZE`, `WAL_BATCH_MAGIC` (`0x5A424154`), `finalize_batch`, `check_batch` ([format.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/format.rs)) |
| Record frame (48 B + aligned payload) | `WalRecord`, `RECORD_HEADER_SIZE`, `WAL_RECORD_MAGIC` (`0x5A57414C`), `encode_record_into`, `decode_record` ([format.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/format.rs)) |
| Per-core segmented WAL | `CoreWal::append_record`, `CoreWal::flush_group_commit`, `CoreWal::rollover_segment`, `CoreWal::recover`, `CoreWal::gc_before` ([wal.rs](file:///home/phucle/Desktop/zenon/crates/zenon-wal/src/wal.rs)) |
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
| Bit-packed 64-bit HLC | `HLC_LOGICAL_BITS = 16`, `HLC_LOGICAL_MASK = 0xFFFF`, `HLC_PHYSICAL_MASK = (1 << 48) - 1`, `pack_hlc`, `hlc_physical_us`, `hlc_logical` ([hlc.rs](file:///home/phucle/Desktop/zenon/crates/zenon-tx/src/hlc.rs)) |
| Lock-free CAS clock | `HlcClock::next_ts`, `HlcClock::observe_remote`, `HlcClock::advance_to` ([hlc.rs](file:///home/phucle/Desktop/zenon/crates/zenon-tx/src/hlc.rs)) |
| Wall-clock source | `LinuxCoreRing::wall_unix_us` ([linux.rs](file:///home/phucle/Desktop/zenon/crates/zenon-env/src/linux.rs)), `SimulatedEnv::wall_unix_us` ([env.rs](file:///home/phucle/Desktop/zenon/crates/zenon-sim/src/env.rs)) |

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
> **Formal Audit Finding (HLC Unit / Bit-Width Mismatch):** In the current Phase 1 implementation, `LinuxCoreRing::wall_unix_us()` ([linux.rs:681](file:///home/phucle/Desktop/zenon/crates/zenon-env/src/linux.rs#L681-L686)) feeds Unix-epoch microseconds ($\approx 1.77 \times 10^{15}\ \mu\text{s}$ in 2026, requiring 51 bits) into `HlcClock` which masks to 48 bits (`HLC_PHYSICAL_MASK = (1 << 48) - 1`, [hlc.rs:7](file:///home/phucle/Desktop/zenon/crates/zenon-tx/src/hlc.rs#L7)). Thus the physical field already wraps modulo $2^{48}\ \mu\text{s} \approx 8.92\text{ years}$ (not 8,925 years!). If `wall_us & HLC_PHYSICAL_MASK` crosses a $2^{48}\ \mu\text{s}$ boundary, `wall` jumps from $2^{48}-1$ back to $0$, freezing physical tracking or triggering `wrapping_add(1) & HLC_PHYSICAL_MASK` to $0$ (violating strict monotonicity!). **Remediation:** either switch the 48-bit physical field to **milliseconds** (yielding the full $\approx 8{,}920\text{-year}$ horizon with 65,536 logical ticks/ms = 65.5M tx/s per clock), or widen to 54-bit microseconds from a custom 2025 epoch + 10-bit logical (570.9 years), or adopt a 128-bit HLC. $\blacksquare$

---

## Theorem 3 — Snapshot Isolation & Absence of Adya Anomalies

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| 64-bit Undo MVCC chain | `RowVersionMeta`, `UndoRecord`, `UndoLog`, `HotBTree::put_version`, `resolve_entry_visible` ([undo.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/undo.rs), [btree.rs](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/btree.rs)) |
| Snapshot visibility predicate | `Snapshot { read_ts, active_txs }`, `Snapshot::is_visible` ([undo.rs:99-120](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/undo.rs#L99-L120)), `TxTable::begin`, `TxTable::is_committed_ts` ([tx_table.rs](file:///home/phucle/Desktop/zenon/crates/zenon-tx/src/tx_table.rs)) |
| Deferred write buffering & FCW | `TxWriteSet`, `TxManager::tx_put`, `TxManager::tx_delete`, `TxManager::validate_and_plan_commit`, `TxManager::check_write_conflict` ([coordinator.rs](file:///home/phucle/Desktop/zenon/crates/zenon-tx/src/coordinator.rs)) |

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
- **Characterization of `G2-item` (Write Skew Boundary):** Let initial state be $x = 1, y = 1$ with application invariant $x + y \ge 1$. Transactions $T_1, T_2$ start concurrently ($s_1, s_2 > c_0$), both read $(x=1, y=1)$; $T_1$ writes $W(T_1) = \{x \mapsto 0\}$, $T_2$ writes $W(T_2) = \{y \mapsto 0\}$. Because $W(T_1) \cap W(T_2) = \emptyset$, FCW checks pass for both, yielding $s_1 < c_2$ and $s_2 < c_1$ with two anti-dependency edges $T_1 \xrightarrow{rw(y)} T_2 \xrightarrow{rw(x)} T_1$ and final state $x + y = 0$. Preventing `G2-item` requires tracking SIREAD locks / dangerous structures (SSI), which is explicitly outside SI and validated in `pg_isolation_hermitage_sql`. $\blacksquare$

---

## Theorem 4 — Parallel Commits 2PC Atomicity & 1-RTT Recovery Safety

### Code Symbol Mapping
| Formal Object | Rust Symbol & Location |
| :--- | :--- |
| Staging TX record | `TxState::Staging { commit_ts, participants }`, `ParticipantKey`, `TxTable::stage`, `TxTable::status_for_intent` ([tx_table.rs](file:///home/phucle/Desktop/zenon/crates/zenon-tx/src/tx_table.rs)) |
| 1-RTT staging & WAL batch | `TxManager::stage_tx`, `TxManager::execute_stage_2pc`, `TxManager::resolve_staged_tx` ([coordinator.rs:1082-1413](file:///home/phucle/Desktop/zenon/crates/zenon-tx/src/coordinator.rs#L1082-L1413)) |
| Reader intent resolution | `TxManager::resolve_raw_entry`, `TxManager::all_participants_staged` ([coordinator.rs:1979-2072](file:///home/phucle/Desktop/zenon/crates/zenon-tx/src/coordinator.rs#L1979-L2072)) |
| Crash recovery decision | `TxManager::recover` ([coordinator.rs:147-319](file:///home/phucle/Desktop/zenon/crates/zenon-tx/src/coordinator.rs#L147-L319)) |
| Intent storage primitives | `HotBTree::write_intent`, `HotBTree::resolve_intent_commit`, `HotBTree::resolve_intent_abort` ([btree.rs:219-333](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/btree.rs#L219-L333)) |

### Protocol & Commit Decision Predicate
For a cross-tablet or global-secondary-index transaction $T$ with participant set $P = \{p_1, \dots, p_k\}$ and commit timestamp $c_T = \operatorname{HLC}(\text{stage}(T))$:
1. **Intent Dispatch:** `execute_stage_2pc` writes provisional intents $(T, c_T, v_p)$ into every participant tablet $p \in P$ via lock-free SPSC rings (`intent_channels`). If any participant returns `TxConflict`, all applied intents are rolled back (`rollback_applied_intents`) and $T$ aborts before staging.
2. **Parallel 1-RTT Durable Commit:** `tx_table.stage(T, c_T, P)` transitions $T$ to `Staging(c_T, P)`, appends `TxPrepare(T, c_T, p)` for every $p \in P$ and `TxStage(T, c_T, P)` to the WAL, and executes **exactly one** `flush_group_commit(true)` (1 `fdatasync` in Phase 1; generalizes to 1 parallel Raft RTT across participant groups + coordinator group in Phase 2).
3. **Asynchronous Resolution:** `resolve_staged_tx(T)` flips $T \to \text{Committed}(c_T)$ and clears `intent_tx = TX_ID_NONE` on every $p \in P$.

Define the canonical boolean commit predicate for any transaction $T$ with staging record $\text{TxStage}(T, c_T, P)$:
$$\operatorname{IsCommitted}(T) \iff \neg\operatorname{Aborted}(T) \land \operatorname{Durable}(\text{TxStage}(T, c_T, P)) \land \forall p \in P,\ \operatorname{Durable}(\text{Intent}(T, c_T, p)).$$

### Theorem 4 Statement
1. **(All-or-Nothing Atomicity & 1-RTT Durability):** For every cross-tablet transaction $T$, across all crash points (before staging, mid-intent write, mid-WAL write/torn tail, after `flush_group_commit(true)` before `resolve_staged_tx`, or after resolution), either **all** writes $\{p \in P\}$ take effect at $c_T$, or **none** do, and committing requires exactly 1 durable sync round-trip.
2. **(Reader / Recovery Decision Agreement):** For every transaction $T$ and every state reachable under the protocol, live Reader Intent Resolution (`resolve_raw_entry` + `all_participants_staged`) and post-crash WAL Recovery (`TxManager::recover`) evaluate the **exact same boolean commit decision** $\operatorname{IsCommitted}(T)$.

### Proof
**Proof of (1) Atomicity & 1-RTT Safety:**
Enumerate all crash points relative to the single `flush_group_commit(true)` call at `coordinator.rs:1395`:
- **Crash Point C1 (before `flush_group_commit(true)` completes):** By Theorem 1, the WAL batch containing `{TxPrepare(p) : p ∈ P} ∪ {TxStage}` is either absent or discarded as a torn tail. Upon recovery, `stages_by_tx` does not contain $T$, so `committed_2pc` excludes $T$ and zero writes of $T$ are replayed. (Even under multi-log Phase 2 Raft where `TxStage` and `TxPrepare` replicate in parallel on separate Raft groups, if any $p \in P$ or `TxStage` fails to replicate before crash, the conjunction $\operatorname{Durable}(\text{TxStage}) \land \forall p \in P, \operatorname{Durable}(\text{Intent}_p)$ evaluates to `false`, so recovery leaves $T$ aborted and zero participants commit.)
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
| Hash-prefix bucket map | `TableStore::bucket_for_partition_key`, `hash_partition_bucket` ([tablet.rs:378-384](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet.rs#L378-L384), [schema.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/schema.rs)) |
| Bucket range routing table | `RangeEntry`, `BucketRangeTable::route_pk`, `TableStore::route_tablet`, `TableStore::routing_snapshot` ([tablet.rs:274-294, 368-390](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet.rs#L274-L294)) |
| Auto-split transition | `Tablet::needs_pre_split`, `HotBTree::split_at_mid`, `TableStore::check_and_split` ([tablet.rs:456-617](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet.rs#L456-L617), [btree.rs:386-405](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/btree.rs#L386-L405)) |
| Adjacent coalesce transition | `TableStore::coalesce_adjacent`, `HotBTree::merge_from` ([tablet.rs:652-743](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet.rs#L652-L743), [btree.rs:407-410](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/btree.rs#L407-L410)) |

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
| ZoneMap & BloomFilter64 | `ZoneMap`, `BloomFilter64::{insert_u64, may_contain_u64}`, `PreAggregates::{add_i64, add_f64, add_null, merge}` ([stats.rs](file:///home/phucle/Desktop/zenon/crates/zenon-core/src/stats.rs)) |
| ZoneMap pruning predicate | `EvaluatedZonePred::may_match` ([exec.rs:34-66](file:///home/phucle/Desktop/zenon/crates/zenon-sql/src/exec.rs#L34-L66)), `ZenonEngine::open_scan` ([backend.rs:777-808](file:///home/phucle/Desktop/zenon/crates/zenon-server/src/backend.rs#L777-L808)) |
| Cold-PAX sealing & `all_visible` | `ColdPaxTablet::seal_from_hot`, `ColdPaxPage::find_key`, `record_column_stats`, `merge_zone_map` ([pax.rs:340-351, 585-698, 887-961](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/pax.rs#L585-L698)) |
| O(1) Pre-Aggregate shortcut | `TxManager::tx_pre_aggregates` ([coordinator.rs:936-972](file:///home/phucle/Desktop/zenon/crates/zenon-tx/src/coordinator.rs#L936-L972)) |
| Delete Overlay & Local Repack | `ColdDeltaOverlay::{mark_deleted, is_deleted, repack_local}` ([pax.rs:753-880](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/pax.rs#L753-L880)), `Tablet::{put, delete, repack_cold}` ([tablet.rs:104-216](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet.rs#L104-L216)), `TxManager::{resolve_tablet_key, scan_store_raw_visible}` ([coordinator.rs:2074-2168](file:///home/phucle/Desktop/zenon/crates/zenon-tx/src/coordinator.rs#L2074-L2168)) |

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
> **Formal Audit Finding (Missing Active-Snapshot Guard in `repack_cold` / `seal_tablet`):** In the current Phase 1 implementation, `Tablet::repack_cold` ([tablet.rs:200-216](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet.rs#L200-L216)) and `ColdDeltaOverlay::repack_local` ([pax.rs:817-879](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/pax.rs#L817-L879)) drop `deleted_bits` cold rows and overlay tombstones without verifying $\forall r \in \text{delta.overlay},\ t_r < \text{min\_active\_tx}$. Likewise, `TableStore::seal_tablet` ([tablet.rs:619-650](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet.rs#L619-L650)) calls `collect_live_rows` and clears `tablet.hot`, dropping undo chains for rows updated at $t_r \ge \text{min\_active\_tx}$. While safe whenever maintenance/sealing runs quiescently (no active snapshot older than the mutated versions), running `run_shadow_maintenance` or `seal_cold_tablets` concurrently with a long-running snapshot older than a recent `UPDATE`/`DELETE` can cause that snapshot to lose its historical pre-image. **Remediation:** guard `repack_cold` and `seal_tablet` (and cold `coalesce_adjacent`) with `max_tx_id < min_active_tx`, deferring repack/seal for any tablet whose hot/overlay mutations are still newer than `min_active_tx`. $\blacksquare$

---

## Post-Proof Audit Fixes Resolved & Verified

All 3 soundness gaps uncovered during formal verification were fixed natively and re-verified across all 45 workspace tests (`cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`):

1. **Theorem 2 (HLC Wraparound Horizon — RESOLVED):** Switched 48-bit physical field in `zenon-tx/src/hlc.rs` (`pack_hlc`, `hlc_physical_ms`, `HlcClock`) and `zenon-tx/src/coordinator.rs` (`wall_unix_us() / 1_000`) to **millisecond resolution**, restoring the exact wraparound bound of $2^{48}\text{ ms} \approx \mathbf{8{,}919.6\text{ years}}$ (zero truncation of 2026 Unix timestamps) with 65,536 logical ticks/ms ($65.5\text{M tx/s}$).
2. **Theorem 6 (Active-Snapshot Guard on `repack_cold` / `seal_tablet` — RESOLVED):** Added `HotBTree::max_tx_id()` (`zenon-storage/src/btree.rs`) and `Tablet::max_mutating_tx()` (`zenon-storage/src/tablet.rs`), guarding both `Tablet::repack_cold` and `TxManager::seal_cold_tablets` with `max_mutating_tx < min_active_tx` so open historical snapshots never lose pre-mutation visibility.
3. **Theorem 4 (Staged Abort Durability — RESOLVED):** `TxManager::abort_tx` now synchronously flushes `WalRecordKind::TxAbort` via `flush_group_commit(true)` for staged transactions, closing the crash window between explicit `stage_tx` + `abort_tx`.
