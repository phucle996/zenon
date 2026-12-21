# Phase 14 RFC — Core SQL Vocabulary LUT (`00..99`), Zero-`div` Fast Hashing & Semantic Micro-Query `wCTE`

Architectural specification for **Phase 14**, moving Zenon's canonical SQL keyword vocabulary into a 1-byte L1-resident LUT in `zenon-core`, enforcing zero-`div` hot-path hashing (`crc32q`/`imul` + power-of-2 mask / Lemire `mulq` FastRange), and implementing **Data-Modifying CTEs (`wCTE`)** via semantic micro-query decomposition, `MicroPlanCache`, `ExistenceGuard` short-circuiting, and **single-`RWF_DSYNC` atomic execution**.

---

## 1. Core 2-Digit SQL Vocabulary LUT (`crates/zenon-core/src/vocab.rs`)

- **`#[repr(u8)] pub enum KeywordId`** (`01..=99`): Every Zenon SQL keyword maps to a dense 1-byte 2-digit code (`01=SELECT`, `02=FROM`, `03=WHERE`, `04=INSERT`, `05=INTO`, `06=VALUES`, `07=UPDATE`, `08=SET`, `09=DELETE`, `10=WITH`, `11=AS`, `12=RETURNING`, ..., `59=BIGSERIAL`, `60=SNOWFLAKE`, `61=UUID7`, `62=UUID4`, `63=ULID`, ...).
- **3 L1-Resident LUTs (`< 1 KiB` total):**
  1. `KEYWORD_BUCKET_LUT: [(u8, u8); 26]` indexed by `(first_byte | 0x20) - b'a'` -> exact `(start, count)` slice in sorted contiguous `KEYWORD_ENTRIES` (`lookup_keyword_lut_asm`: O(1), `0` hash, `0` `div`, `0` heap alloc).
  2. `KEYWORD_CLASS_LUT: [u8; 100]` bitmask (`KW_CLASS_DML | KW_CLASS_DDL | KW_CLASS_TYPE | KW_CLASS_AUTO_ID | KW_CLASS_TX | KW_CLASS_CLAUSE | KW_CLASS_AGG`) — 1-instruction `movzbl` classification.
  3. `KEYWORD_STR_LUT: [&'static str; 100]` O(1) reverse display lookup.
- **Zero-`div` Fast Hashing:**
  - `fast_hash_u64_asm`: hardware SSE4.2 `crc32q` / `imul`-mix (`0` `div`/`idiv`).
  - `fast_range_asm(hash, n)`: Lemire `((hash as u128 * n as u128) >> 64) as u64` — **1 `mulq`, 0 `divq`** for arbitrary non-power-of-2 bucket/core counts!

---

## 2. Semantic Micro-Query `wCTE` Architecture (`zenon-planner` → `zenon-worker` → `zenon-server`)

1. **Flat Register Pipeline (Zero Pointer-Chasing Trees):**
   - `WITH cte_0 AS (...), cte_1 AS (...), ... SELECT ...` compiles into a flat linear slice `steps: Vec<WriteCteStep>` indexed `0..K-1` + `final_query`, with ephemeral in-RAM `CteRegister[0..K-1]` accessed in O(1) by `cte_idx: u16`.
   - Supports `INSERT INTO t (...) SELECT ... FROM cte_i`, `UPDATE ... RETURNING ...`, `DELETE ... RETURNING ...`, `WHERE EXISTS (SELECT 1 FROM cte_i)`, `WHERE NOT EXISTS (SELECT 1 FROM cte_i)`, and scalar subqueries `(SELECT COUNT(*) FROM cte_i)` / `EXISTS (SELECT 1 FROM cte_i)` in `SELECT`.
2. **Pre-Computed Permission Union (Fail-Fast O(1)):**
   - Planner computes the full static `Vec<(TableId, PermMask)>` across all CTE steps + `final_query` at compile time and verifies all permissions BEFORE executing step `0`.
3. **Semantic `ExistenceGuard` Short-Circuiting:**
   - Detects `WHERE EXISTS (SELECT 1 FROM cte_i)` (`CteGuard::RequiresNonEmpty(i)`) and `WHERE NOT EXISTS (SELECT 1 FROM cte_i)` (`CteGuard::RequiresEmpty(i)`).
   - If the guard is false at runtime, the micro-query is **skipped in 1 branch (`0` B-Tree ops, `0` WAL bytes)**!
4. **Alpha-Renamed Structural Fingerprint & Zero-`div` `MicroPlanCache`:**
   - Normalizes CTE aliases (`ins -> $c0`) and literal constants into canonical `KeywordId(u8)` token streams, hashed via `fast_hash_u64_asm` into a power-of-2 bitmasked `MicroPlanCache` (`h & (cap - 1)`, `0` `div`) so individual micro-queries are cached and shared across different CTE compositions!
5. **Single Atomic TX + Single `RWF_DSYNC`:**
   - All writes from steps `0..K-1` execute under 1 `tx_id` + 1 MVCC `snapshot_ts`, roll back atomically if any step fails (unique constraint, quota, error), and flush durably in **EXACTLY ONE WAL batch + ONE `RWF_DSYNC` SQE**!

---

## 3. Formal Verification Target (Theorem 21)

Prove in `docs/FORMAL_PROOFS.md`:
1. **Vocab LUT Bijection & Zero-`div` Hash/FastRange Soundness:** Every `KeywordId(1..=N)` round-trips `lookup_keyword_lut_asm(KEYWORD_STR_LUT[id]) == Some(id)` (case-insensitive) with `0` `div`, and `fast_range_asm(h, n) < n` for all `h: u64, n > 0` with `0` `divq`.
2. **`wCTE` All-or-Nothing Atomicity & Single-Commit Durability:** Failure at any step `j ∈ [0..K)` rolls back all mutations from `0..j`, leaving zero partial state across tables; successful completion commits all `K` steps in 1 WAL durability barrier.
3. **`ExistenceGuard` Short-Circuit Equivalence:** Skipping a guarded step when `CteRegister[src]` violates `RequiresNonEmpty`/`RequiresEmpty` is semantically identical to executing the step with an empty input relation.
4. **Pre-Computed Permission Fail-Fast:** An actor lacking `PermMask` on step `j` fails before step `0` mutates any row.
