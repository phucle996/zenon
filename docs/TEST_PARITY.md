# Zenon Phase 1 — Test Parity & Compatibility Report

This report records strictly measured test execution results across the **Zenon** workspace and provides an honest, side-by-side compatibility matrix comparing **Zenon Phase 1**, **PostgreSQL 18 (`regress` / `isolation`)**, and **`pgrust`**.

---

## 1. Measured Workspace Verification Results

All measurements below were captured directly from `cargo test`, `cargo clippy -p zenon-sim --no-deps --all-targets -- -D warnings`, and `cargo fmt -p zenon-sim -- --check` on Linux 6.x with `io_uring` (`SINGLE_ISSUER | DEFER_TASKRUN | COOP_TASKRUN`) and `O_DIRECT` active.

### 1.1 Per-Crate Cargo Test Summary

| Crate | Target | Tests Passed | Failed | Ignored | Measured Wall Time | Key Coverage |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| `zenon-core` | unit (`lib`) | 5 | 0 | 0 | 0.00 s | CRC32C (SSE4.2/SW), AlignedBuf/Arena, SPSC ring, order-preserving keys/tuples, ZoneMap/Bloom/PreAgg |
| `zenon-env` | unit (`lib`) | 1 | 0 | 0 | 0.01 s | Real Linux `io_uring` capability probe, `HugeSlab`, `O_DIRECT` + `FALLOC_FL_KEEP_SIZE` + `fdatasync` |
| `zenon-wal` | unit (`lib`) | 3 | 0 | 0 | 0.01 s | Record/batch codec, segment rollover & GC, real `LinuxKernelEnv` direct WAL |
| `zenon-wal` | `tests/dst.rs` | 1 | 0 | 0 | 2.38 s | **128 deterministic crash & torn-sector seeds** (`1000..1128`, 140 steps/seed) |
| `zenon-storage` | unit (`lib`) | 8 | 0 | 0 | 0.00 s | 64-bit Undo MVCC, intents, buffer pool runway, page CRC32C, auto-split, Cold-PAX, delete bitmap & repack, coalesce <15%, CoW snapshot |
| `zenon-tx` | unit (`lib`) | 7 | 0 | 0 | 0.18 s | HLC monotonicity, single-tablet fast path, Parallel Commits 2PC, Hermitage SI, Global/Local unique indexes, Shadow IVM rollups, **24-seed 2PC crash DST** |
| `zenon-sql` | unit (`lib`) | 4 | 0 | 0 | 0.00 s | SQL lexer/parser, planner shortcuts & plan cache, AVX2/scalar SIMD equivalence, end-to-end executor |
| `zenon-wire` | unit (`lib`) | 7 | 0 | 0 | 0.02 s | PGv3 Simple/Extended wire codec, pre-baked `RowDescription`, StartTLS/startup, SCRAM-SHA-256, slab mux & tenant quotas |
| `zenon-server` | `tests/e2e_pgwire.rs` | 2 | 0 | 0 | 0.14 s | Live TCP PGv3 (`SCRAM-SHA-256`, Simple + Extended Binary/Text, concurrent TX, admission control, HTTP `/health` `/metrics` `/seal` `/snapshot`, restart durability) |
| `zenon-sim` | unit (`lib`) | 2 | 0 | 0 | 1.88 s | `SimulatedEnv` durability/torn-sector engine + **128 WAL DST seeds** |
| `zenon-sim` | `tests/pg_compat_suite.rs` | 5 | 0 | 0 | 5.46 s | Curated PG `regress` / `sqllogictest` / `pgrust` SQL suite, `LinuxKernelEnv` E2E, SQL Hermitage `isolation`, 3,200-row Hot-vs-Cold PAX differential oracle (360 comparisons), formal invariant property checks |
| **Total** | **9 workspace crates** | **45** | **0** | **0** | **10.08 s** | **0 failures, 0 ignored; 280 total DST crash seeds** |

### 1.2 `pg_compat_suite.rs` Granular Execution Metrics

| Test Function | Engine / Env | Scope & Strictly Measured Counts | Result |
| :--- | :--- | :--- | :--- |
| `pg_regress_sql_compat_simulated` | `ZenonEngine<SimulatedEnv>` | Curated PG `regress` + `sqllogictest` + `pgrust` SQL core: **56 distinct SQL statements**, **48+ result assertions** covering `INT4`/`INT8`/`FLOAT8`/`BOOL`/`TEXT`/`JSONB`/`NULL`, 3-valued logic, `WHERE`, `IN`/`NOT IN`, `BETWEEN`/`NOT BETWEEN`, `LIKE`/`NOT LIKE`, searched & simple `CASE`, `CAST`/`::`, `COALESCE`/`ABS`/`LOWER`/`UPPER`/`LENGTH`/`||`, `INNER`/`LEFT JOIN`, `GROUP BY`, `HAVING`, `COUNT(DISTINCT)`, `ORDER BY ASC/DESC NULLS FIRST/LAST`, `LIMIT/OFFSET`, `DISTINCT`, `WITH` CTE, `INSERT ... ON CONFLICT DO NOTHING / DO UPDATE ... RETURNING`, `UPDATE`/`DELETE ... RETURNING`, `EXPLAIN`/`EXPLAIN ANALYZE`, `CREATE UNIQUE/LOCAL INDEX`, `CREATE MATERIALIZED ROLLUP`, `CREATE SNAPSHOT`, `SET`/`SHOW`, probe functions | PASS |
| `pg_compat_linux_kernel_env` | `ZenonEngine<LinuxKernelEnv>` | Real Linux `io_uring` + `O_DIRECT` end-to-end: 64-row hash-partitioned table, Global `UNIQUE` + `LOCAL` index, `UPDATE`/`DELETE`, Cold-PAX sealing (`pre_agg_hits >= 4`), `CREATE SNAPSHOT`, clean close + WAL/catalog restart recovery | PASS |
| `pg_isolation_hermitage_sql` | `ZenonEngine<SimulatedEnv>` | SQL-level multi-session (`BEGIN`/`COMMIT`/`ROLLBACK`) Hermitage / PG `isolation` suite: proves prevention of **`G0`**, **`G1a`**, **`G1b`**, **`G1c`**, **`P4`**, **Non-Repeatable Read**, **`G-single`**, and verifies **`G2-item` (Write Skew)** as the exact SI boundary | PASS |
| `hot_vs_cold_pax_differential_oracle` | Dual `ZenonEngine<SimulatedEnv>` | **3,200 deterministic rows** (+ 8-row dimension table) + **400 random `UPDATE`s** + **850 random `DELETE`s** (>25% dead ratio) + **60 post-seal `INSERT`s**; **120 randomized queries** executed across **3 phases** (Sealed Cold-PAX, Cold-PAX + `ColdDeltaOverlay`, post-`repack_local` Cold-PAX) = **360 Hot-vs-Cold bit-for-bit comparisons** (`pre_agg_hits > 0`, `pages_pruned > 0`, `repacked_tablets >= 1`) | PASS |
| `formal_invariants_property_checks` | Direct crate APIs | Direct property checks for Theorems 1–6: WAL torn-tail prefix recovery, HLC monotonicity + exact $2^{48}$ arithmetic, `TableStore` disjoint range partition invariant across 250 inserts + splits + coalesces, `ZoneMap`/`BloomFilter64` zero false negatives + `PreAggregates` homomorphism, 2PC live-reader vs crash-recovery agreement | PASS |

---

## 2. Parity Matrix: Zenon Phase 1 vs PostgreSQL 18 vs `pgrust`

Legend: **Full** = implemented & verified; **Core / Subset** = core OLTP/HTAP subset implemented & verified; **Intentional Divergence** = deliberately omitted/replaced by architecture; **Planned** = roadmap item (Phase 1.x / Phase 2).

| Category | Feature / Test Family | PostgreSQL 18 (`regress` / `isolation`) | `pgrust` (Rust PG-compatible OLTP) | Zenon Phase 1 | Verification Reference |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Wire Protocol** | PGv3 Simple Query (`Q`) & Extended Query (`Parse`/`Bind`/`Describe`/`Execute`/`Sync`) | Full | Full | **Full** (Text + Binary formats, pre-baked `RowDescription`) | `zenon-wire`, `e2e_pgwire.rs` |
| **Wire Protocol** | `SCRAM-SHA-256` + `StartTLS` + `COPY` protocol framing | Full | Partial / Core | **Full** (`SCRAM-SHA-256`, `rustls` StartTLS, `COPY` AST/wire) | `zenon-wire/src/auth.rs`, `e2e_pgwire.rs` |
| **Core Data Types** | `INT4`, `INT8`, `FLOAT8`, `BOOL`, `TEXT`, `BYTEA`, `TIMESTAMP`, `UUID`, `JSONB`, `NULL` | Full (+ 100+ legacy/domain/range/geo types) | Core SQL types | **Core** (10 canonical OLTP types; zero legacy bloat) | `pg_regress_sql_compat_simulated` |
| **SQL 3-Valued Logic** | `AND`/`OR`/`NOT` with `NULL`, `IS [NOT] NULL`, `[NOT] IN (..., NULL)`, `[NOT] BETWEEN`, `COALESCE` | Full | Full | **Full** (SQL-standard Kleene 3VL verified) | `pg_regress_sql_compat_simulated` |
| **Expressions & Casts** | Arithmetic, `||`, `LIKE`/`NOT LIKE`, searched & simple `CASE`, `CAST`/`::`, `ABS`/`LOWER`/`UPPER`/`LENGTH` | Full (+ regex, rich builtin catalog) | Core expressions | **Core** (Expression IR + SIMD filter acceleration) | `pg_regress_sql_compat_simulated`, `zenon-sql` |
| **Joins & Subplans** | `INNER JOIN`, `LEFT JOIN`, `WITH` CTEs, Co-Located Join, Hash Join | Full (+ `RIGHT`/`FULL`/`LATERAL`, correlated subqueries, recursive CTE) | Core joins + CTEs | **Core** (`INNER`/`LEFT` Hash & Co-Located Join, non-recursive `WITH` CTE) | `pg_regress_sql_compat_simulated`, `hot_vs_cold_pax_differential_oracle` |
| **Aggregation & Sorting** | `GROUP BY`, `HAVING`, `COUNT(*)`/`COUNT(col)`/`COUNT(DISTINCT)`, `SUM`/`AVG`/`MIN`/`MAX`, `ORDER BY ASC/DESC NULLS FIRST/LAST`, `LIMIT`/`OFFSET`, `DISTINCT` | Full (+ window functions, `GROUPING SETS`, `ROLLUP`/`CUBE`) | Core agg/sort | **Core** + **O(1) Cold-PAX Pre-Aggregate Shortcut** | `pg_regress_sql_compat_simulated`, `hot_vs_cold_pax_differential_oracle` |
| **DML & Upsert** | Multi-row `INSERT`, `ON CONFLICT DO NOTHING / DO UPDATE` (`EXCLUDED`), `UPDATE`, `DELETE`, `RETURNING` | Full (+ `MERGE`, `INSERT ... SELECT`) | Core DML + upsert | **Full** for core OLTP DML & upsert | `pg_regress_sql_compat_simulated`, `e2e_pgwire.rs` |
| **Indexes** | Primary Key, `UNIQUE`, Global Secondary Index, `LOCAL INDEX` (partition-scoped) | B-Tree/GIN/GiST/BRIN (single-node heap) | B-Tree / Secondary | **Hybrid** (Global Partitioned 2PC + zero-hop `LOCAL INDEX`) | `pg_regress_sql_compat_simulated`, `zenon-tx` |
| **Isolation (Hermitage)** | `G0`, `G1a`, `G1b`, `G1c`, `P4`, Non-Repeatable Read, `G-single` | Full (`REPEATABLE READ` / SI) | Snapshot Isolation | **Full** (64-bit Undo MVCC + FCW; verified via SQL & `TxManager`) | `pg_isolation_hermitage_sql`, `zenon-tx` |
| **Isolation (SSI)** | `G2-item` (Write Skew) / `G2` (Anti-dependency cycles) | Full (`SERIALIZABLE` SSI) | Not implemented (SI) | **Planned** (SI boundary explicitly proved & tested) | `FORMAL_PROOFS.md` Thm 3, `pg_isolation_hermitage_sql` |
| **Planner / Introspection** | `EXPLAIN`, `EXPLAIN ANALYZE`, `SET`/`SHOW`, `version()`/`current_database()`/`current_schema()` | Full + full `pg_catalog` / `information_schema` | Core `EXPLAIN` + minimal `pg_catalog` | **Core** (`EXPLAIN [ANALYZE]`, Plan Cache, session GUC probes) | `pg_regress_sql_compat_simulated`, `e2e_pgwire.rs` |
| **Legacy PG Surface** | `VACUUM` / `AUTOVACUUM`, 32-bit XID wraparound, `INHERITS`, `CREATE RULE`, `PL/pgSQL`, deep `pg_catalog` OIDs | Full (multi-decade legacy) | Partial / Omitted | **Intentional Divergence** (eliminated by design) | Section 3 below |
| **Beyond PG / `pgrust`** | Compile-time Deterministic Simulation Testing (DST) with torn-sector crash injection | None | None / Limited | **Full** (**256 WAL seeds + 24 2PC seeds**; 0 ns prod overhead via static dispatch) | `zenon-sim`, `zenon-wal/tests/dst.rs`, `zenon-tx` |
| **Beyond PG / `pgrust`** | Parallel Commits 2PC (1-RTT atomic cross-tablet / global-index commit) | 2-phase `PREPARE TRANSACTION` (2 RTTs) | Single-node only | **Full** (1 `fdatasync` Phase 1 / 1 Raft RTT Phase 2 + reader intent resolution) | `FORMAL_PROOFS.md` Thm 4, `zenon-tx` |
| **Beyond PG / `pgrust`** | Hot-Row / Cold-Sealed-PAX + Zone Maps + Bloom + O(1) Pre-Aggregates + Differential Oracle | Heap-only (no native PAX/pre-agg) | Row-only | **Full** (verified across 360 bit-identical Hot-vs-Cold queries + `repack_local`) | `hot_vs_cold_pax_differential_oracle` |
| **Beyond PG / `pgrust`** | Native Multi-Tenant Quotas, Built-in Slab Multiplexer, Instant CoW Snapshots, Incremental Materialized Rollups (Shadow IVM), Linux 6.1+ `io_uring` `O_DIRECT` | External extensions (`PgBouncer`, `pg_ivm`, filesystem CoW) | Basic / External | **Full** (built-in engine primitives) | `e2e_pgwire.rs`, `pg_compat_linux_kernel_env` |

---

## 3. Intentional Architectural Divergences

Zenon targets a clean, modern OLTP+HTAP SQL core for edge workloads (`velda-etp`, `pgx`, `tokio-postgres`, `psql`) rather than bug-for-bug emulation of 35 years of PostgreSQL internals:

1. **No `VACUUM` / `AUTOVACUUM` or 32-bit XID Wraparound:** Zenon uses 64-bit Undo MVCC (in-place updates in Hot-Row B-Tree + versioned `UndoLog`) paired with `SCHED_IDLE` local repack (`ColdDeltaOverlay::repack_local` above 20% dead ratio) and adjacent tablet coalesce (below 15% fill). There is no heap bloat or freeze-XID stop-the-world maintenance.
2. **No `INHERITS`, `CREATE RULE`, or `PL/pgSQL`:** Table inheritance and rewrite rules add unbounded planner complexity and are superseded by explicit `PARTITION BY HASH / RANGE` declarations. Stored procedure logic belongs in stateless edge compute (`velda-container`) rather than inside the storage engine's hot path.
3. **Minimal `pg_catalog` Surface:** Zenon exposes standard driver handshake probes (`version()`, `current_database()`, `current_schema()`, `current_user`, `pg_backend_pid()`, `txid_current()`, `SET`/`SHOW`, canonical PostgreSQL type OIDs) without emulating hundreds of internal `pg_class`/`pg_proc`/`pg_rewrite` catalog OIDs.
4. **Linux 6.1+ Kernel-Native Zero-Fallback I/O:** Production `zenond` monomorphizes directly on `LinuxKernelEnv` (`io_uring` `SINGLE_ISSUER | DEFER_TASKRUN | COOP_TASKRUN`, `O_DIRECT`, registered fixed files/buffers, `FALLOC_FL_KEEP_SIZE`, `SEND_ZC`) with zero POSIX/Tokio fallback toggles, while all deterministic fault testing monomorphizes on `SimulatedEnv` strictly in test/sim binaries.

---

## 4. Known Gaps & Formal Audit Findings Tracked for Remediation

Testing and formal verification surfaced four concrete gaps documented transparently here (and reported with exact file/line locations):

1. **HLC 48-bit Microsecond Wraparound Unit Mismatch (Critical):** `HlcClock` ([hlc.rs:7](file:///home/phucle/Desktop/zenon/crates/zenon-tx/src/hlc.rs#L7)) packs 48 physical bits + 16 logical bits, while `wall_unix_us()` supplies Unix-epoch microseconds ($\approx 1.77 \times 10^{15}\ \mu\text{s} > 2^{48}$). $2^{48}\ \mu\text{s}$ spans **8.92 years** (not 8,925 years, which requires **millisecond** ticks: $2^{48}\text{ ms} \approx 8{,}919.6\text{ years}$). See `FORMAL_PROOFS.md` Theorem 2.
2. **Active-Snapshot Guard Missing in `repack_cold` / `seal_tablet` (High):** `ColdDeltaOverlay::repack_local` ([pax.rs:817-879](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/pax.rs#L817-L879)) and `TableStore::seal_tablet` ([tablet.rs:619-650](file:///home/phucle/Desktop/zenon/crates/zenon-storage/src/tablet.rs#L619-L650)) do not yet defer repacking/sealing when an active snapshot is older than recent overlay/hot mutations (`max_tx_id >= min_active_tx`). See `FORMAL_PROOFS.md` Theorem 6.
3. **Planner `ORDER BY` Qualifier Loss After `HashAggregate` (Minor SQL Compat):** In [planner.rs:1460-1504](file:///home/phucle/Desktop/zenon/crates/zenon-sql/src/planner.rs#L1460-L1504), `ORDER BY v.vname` after `GROUP BY v.vname` fails because `out_scope` stores unqualified output names (`vname`), whereas `ORDER BY vname` succeeds.
4. **Planner `GROUP BY` SELECT-List Alias Resolution (Minor SQL Compat):** `GROUP BY <select_alias>` (a PostgreSQL extension to standard SQL) is not yet resolved in `planner.rs`; grouping by base columns works as expected.

---

## Phase 2 Verification Addendum (`zenon-topology` + 500-Seed Multi-Node Chaos DST)

| Suite | Tests | Seeds / Checks | Status |
| :--- | ---: | ---: | :--- |
| **`zenon-topology` unit tests** | `8` | Standalone 0-RTT, 3-node Quorum, Hot-Standby failover, Pre-Vote, Coalesced Heartbeats, Quiescent Raft, Leader Lease Read, Joint Consensus, Cold-PAX Snapshot, `LinuxPeerMesh` + `PreSharedKeyAuth` | **8/8 PASS** |
| **`zenon-server` E2E (`e2e_pgwire` + `e2e_topology`)** | `6` | 4-core Group Commit + Zero-Copy PAX, 3-Node Quorum replication + Follower forwarding + `POST /transfer-leader` + Leader-kill failover, `LocalAsync` Primary + Edge Learner | **6/6 PASS** (5/5 consecutive runs zero flakiness) |
| **`zenon-sim` Multi-Node Network DST (`topology_dst`)** | `3` | **500/500** seeded Quorum chaos runs (asymmetric partitions, 3.5% drops, ±50ms clock skew, node power-loss + WAL recovery, Hot-Standby kills) + Meta-Raft rebalance + `LocalAsync` + Elle SI cycle checker | **3/3 PASS** (`2.88s`, **0 violations**) |
| **Workspace Total (10 Crates)** | **`59`** | **780 total DST crash/chaos seeds** (256 WAL + 24 2PC + 500 Multi-Node Quorum) + 360 Hot-vs-Cold oracle checks | **59/59 PASS**, **0 warnings** |

---

## Phase 3 Verification Addendum (`zenon-pool` + `zenon-planner` + `zenon-worker`, Retiring `zenon-sql` & `zenon-tx`)

| Suite | Tests | Highlights | Status |
| :--- | ---: | :--- | :--- |
| **`zenon-pool` unit tests** | `5` | 24B `ZenonPoolKey` (3-word branchless eq/hash), `PageAlignedSlab`, `CoreLane` `tzcnt` `< 10 ns`, `MuxBitmap` 64B, Dirty-TX drop guard, `TopologyWatch` proactive failover drain, per-tenant quotas | **5/5 PASS** |
| **`zenon-planner` unit tests** | `4` | Full SQL parser, Pre-Bound planner & `PlanCache`, `CompiledProgram` Flat Op-Tape + TX Fast-Path/2PC classification, `TopologySnapshot` Scatter & Partial-Agg Gather | **4/4 PASS** |
| **`zenon-worker` unit tests** | `11` | MMU Guard-Page `IsolatedWorkerArena`, Uniform `32 KiB` Chunk codec (77 insns, inline `crc32q`), `WorkerPool` SPSC triad + Credit Backpressure + DRR OLTP preemption + `LIMIT` early cancel, AVX2 SIMD, HLC, Hermitage SI, Parallel Commits 2PC DST | **11/11 PASS** |
| **`zenon-sim` Theorem 10 (`phase3_invariants`)** | `2` | 100 randomized interleaved OLTP/Heavy `32 KiB` chunk streams (bounded credit, linear `slot_id` conservation, 1-quantum OLTP preemption) + 240 randomized pool/dirty-TX/failover events (0 leaks) | **2/2 PASS** (20/20 consecutive runs) |
| **Workspace Total (11 Crates)** | **`70`** | `zenon-sql` & `zenon-tx` retired; **780 DST seeds** + **360 Hot-vs-Cold checks** + **10 Formal Theorems** | **70/70 PASS**, **0 warnings** |

---

## Phase 4 Verification Addendum (`zenon-core/probe` SOT + `zenon-transport`, Retiring `zenon-env`)

| Suite | Tests | Highlights | Status |
| :--- | ---: | :--- | :--- |
| **`zenon-core` unit tests (`probe/` + `linux_io`)** | `7` | `bootstrap_probe()` SOT (`Linux 6.1..7.0+`, CPU ISA/SMT/NUMA/Frontline+Shadow core plan, RDMA/XDP NICs), `HugeSlab`, `LinuxKernelEnv` `io_uring` `O_DIRECT` + `FALLOC_FL_KEEP_SIZE` + `fdatasync` | **7/7 PASS** |
| **`zenon-transport` unit tests (`proto`/`sock`/`rdma`/`xdp`)** | `4` | 24B `L4ReqHeader` SSE4.2 `crc32q` codec (97 insns, 0 alloc), `SockListener` + `SockChunkLink` (`SO_REUSEPORT`/`TCP_NODELAY`/`QUICKACK`/conditional `BBR`/`PoolableResource`), `RdmaMemoryRegion` + `RdmaQueuePair` + fail-fast device probe, `XdpUmemArena` `8 × 4 KiB` + `XdpBucketSteerer` (31 insns, 0 alloc) | **4/4 PASS** |
| **`zenon-server` E2E (`e2e_l4_transport`)** | `1` | Live `GET /hardware` Bootstrap SOT verification + `--l4-listen` Uniform `32 KiB` Binary Chunk Server (`Ping`, `PointLookupI64`, `AggFull`, `AggFilteredGtI64`, `UpdateI64`, `SqlQuery`) | **1/1 PASS** |
| **Workspace Total (11 Crates)** | **`77`** | `zenon-env` retired; **780 DST seeds** + **360 Hot-vs-Cold checks** + **11 Formal Theorems** | **77/77 PASS**, **0 warnings** |

---

## Phase 5 Verification Addendum (`zenon-identity` Flat Strict-Hierarchy RBAC & SCRAM-SHA-256)

| Suite | Tests | Highlights | Status |
| :--- | ---: | :--- | :--- |
| **`zenon-identity` unit tests** | `8` | Bit-packed `RoleId(u16)` Global/Tenant (`bit 15`), strict peer invisibility (`NotFound`), strict `<` subordinate create/mutate & Root indestructibility, 2-tier 64-bit `PermMask` (`andnq` subset conservation), SCRAM-SHA-256 + preemptive `AuthRateLimiter`, binary `ZID1` CRC32C persistence (zero plaintext), `identity_epoch` live revocation | **8/8 PASS** |
| **`zenon-topology` / `zenon-pool` / `zenon-planner` / `zenon-transport` Phase 5 hooks** | `+5` | `MetaCommand::IdentityOp` Meta-Raft Tablet `0` replication, `ZenonPoolManager::on_identity_epoch_change` idle connection poisoning, 9 RBAC DDL parser forms + `required_permission` O(1) classifier, `L4ReqOp::AuthPassword` payload codec | **5/5 PASS** |
| **`zenon-server` E2E (`e2e_identity`)** | `3` | Live PGv3 SCRAM-SHA-256 + negative security suite (peer invisibility, equal-rank & bitmask escalation blocked, table-level `GRANT`/`REVOKE`, live `DROP USER` kick, brute-force backoff, zero-plaintext `identity.bin` restart), L4 binary auth + live revocation, **3-Node Quorum Cluster Meta-Raft Tablet `0` replication & live Follower session kick** (5/5 consecutive runs zero flakiness) | **3/3 PASS** |
| **`zenon-sim` Theorem 12 (`phase5_identity_invariants`)** | `1` | **220 deterministic randomized multi-tenant & global security seeds** verifying zero rank/bitmask escalation, zero peer visibility leaks, Root indestructibility, binary tamper detection, zero plaintext leakage, and `ZenonPoolManager` epoch poisoning | **1/1 PASS** |
| **Workspace Total (12 Crates)** | **`94`** | **1,000 total DST/security seeds** (256 WAL + 24 2PC + 500 Quorum Raft + 220 RBAC security) + **360 Hot-vs-Cold checks** + **12 Formal Theorems** | **94/94 PASS**, **0 warnings** |

---

## Phase 6 Verification Addendum (`zenon-tls` TLS 1.3 / mTLS, Linux `kTLS` Offload & Cluster `MtlsPeerAuth`)

| Suite | Tests | Highlights | Status |
| :--- | ---: | :--- | :--- |
| **`zenon-tls` unit tests** | `5` | Pure-Rust ECDSA-P256 X.509 v3 PKI gen & zero-dep DER parser (`CertSerial`, `CN`, `SAN` `NodeId`/`username`), TLS 1.3-only + ALPN + mTLS untrusted-CA rejection, zero-downtime `reload_from_pem`, live `revoke_serial` + 6-insn `check_tls_epoch_asm`, `TlsHandshakeLimiter`, Linux `<linux/tls.h>` kTLS ABI & loopback test | **5/5 PASS** |
| **`zenon-topology` mTLS Peer Mesh (`peer_mesh_mtls_spoofing_and_revocation`)** | `+1` | Non-blocking Mutual TLS 1.3 + kTLS peer links, cryptographic `NodeId` SAN binding rejecting spoofed `NodeId`s, live peer cert serial revocation | **1/1 PASS** |
| **`zenon-server` E2E (`e2e_tls`)** | `3` | L4 Direct TLS 1.3 mTLS `Cert-Identity` + RBAC `PermMask` + zero-downtime hot cert reload + live serial revocation kick; L4 2-factor `MtlsWithScram` + PGv3 StartTLS mTLS; **3-Node Quorum Cluster mTLS Peer Mesh + rogue `NodeId` & revocation rejection** (5/5 runs zero flakiness) | **3/3 PASS** |
| **`zenon-sim` Theorem 13 (`phase6_tls_invariants`)** | `1` | **300+ randomized malformed/truncated ASN.1 DER fuzz inputs** (0 panics), `NodeId` SAN spoofing rejection, `MtlsCertIdentity` + `IdentityEngine` zero-escalation checks, 54+ random serial revocations, 64-IP `TlsHandshakeLimiter` determinism | **1/1 PASS** |
| **Workspace Total (13 Crates)** | **`104`** | **1,300+ DST/security/DER fuzz cases** + **360 Hot-vs-Cold checks** + **13 Formal Theorems** | **104/104 PASS**, **0 warnings** |

---

## Phase 7 Verification Addendum (Zero-Unlink Ring WAL, `RWF_DSYNC` & AVX2 `vmovntdq`)

| Suite | Tests | Highlights | Status |
| :--- | ---: | :--- | :--- |
| **`zenon-core` (`nt_copy` + `linux_io`)** | `+1` | Single-source AVX2 `vmovntdq` (`stream_sector_nt` 21 insns / `stream_bytes_nt_aligned` 81 insns, `0` alloc, `0` spill) + pre-converted written extents + single-SQE `WriteFixed(RWF_DSYNC)` | **8/8 PASS** |
| **`zenon-wal` unit (`zero_unlink_recycle_and_prezero_recovery`)** | `+1` | Pre-zeroed fixed-size segment recovery at offset 0 and Zero-Unlink recycled slot overwriting an older full segment with zero stale-tail replay | **4/4 PASS** |
| **`zenon-wal` DST (`tests/ring_wal_dst.rs`)** | `+4` | **512 deterministic seeds** of out-of-order `QD=8` NVMe sector drops, hole injection, multi-sector torn writes (`> 4 KiB`), stale-generation wraparound, Multi-Raft `RaftTruncate`, `1.2 MiB` oversized `WalChunk` reassembly, 4-core HLC replay, and live Linux `io_uring` `RWF_DSYNC` + `vmovntdq` test | **4/4 PASS** (`0.38s`) |
| **Workspace Total (13 Crates)** | **`110`** | **1,800+ DST/security/DER fuzz cases** + **360 Hot-vs-Cold checks** + **14 Formal Theorems** | **110/110 PASS**, **0 warnings** |

---

## Phase 8 Verification Addendum (`CoreClock`, `FrontlineLane`/`LogisticsLane` & `PaxDiskStore` Instant Recovery)

| Suite | Tests | Highlights | Status |
| :--- | ---: | :--- | :--- |
| **`zenon-core` (`clock` + `lanes`)** | `+3` | `CoreClock` monotonicity (4-insn `rdtscp`, 26-insn vDSO `CLOCK_MONOTONIC_COARSE`), 1-to-1 `build_lane_bindings`, `!Sync` SPSC `FrontlineLaneHandle -> LogisticsLaneInbox` dispatch (18-insn fast path, `0` lock) | **11/11 PASS** |
| **`zenon-storage` (`pax_store`)** | `+4` | `ZPX1` Cold-PAX full bit-for-bit codec + CRC32C tamper rejection, `ZMN1` dual-manifest `manifest_a/b.bin` multi-gen & orphan GC, torn-manifest fallback, 20,000-row instant boot `< 20 ms` | **12/12 PASS** |
| **`zenon-server` E2E (`e2e_logistics_pax`)** | `+3` | 20,000-row Cold-PAX checkpoint + instant restart + post-checkpoint WAL tail bit-exact recovery, torn `manifest_a`/`manifest_b` fallback with 0 data loss, 2-core `(FrontlineLane, LogisticsLane)` async WAL pre-conversion & `SIGHUP` reload (5/5 consecutive runs zero flakiness) | **3/3 PASS** |
| **`zenon-sim` Theorem 15 (`phase8_pax_checkpoint_dst`)** | `+1` | **200 deterministic seeds × 6 generations (1,200 real `PaxDiskStore` checkpoints)** verifying torn-manifest fallback, orphan GC, Cold-PAX + WAL-tail vs full-WAL oracle equivalence, 1-bit WAL reclaim watermark, `CoreClock`, and SPSC backpressure | **1/1 PASS** (`0.37s`) |
| **Workspace Total (13 Crates)** | **`121`** | **2,000+ DST/security/DER/manifest crash cases** + **360 Hot-vs-Cold checks** + **15 Formal Theorems** | **121/121 PASS**, **0 warnings** |

---

## Phase 9 Verification Addendum (`zenon.toml` + `zenon-transport/uds` + Standalone `zenonctl` Debugger CLI)

| Suite | Tests | Highlights | Status |
| :--- | ---: | :--- | :--- |
| **`zenon-transport` (`uds/`)** | `+2` | `ZCTL` binary CRC32C frame codec (`decode_ctl_frame` 107 insns, `0` alloc, inline `crc32q`), `UdsListener` (`0o600` + kernel `SO_PEERCRED` UID enforcement + stale-socket safety + `Drop` cleanup) & `UdsClient` | **7/7 PASS** |
| **`zenon-config`** | `+5` | Zero-dep strict line-numbered `zenon.toml` parser (`docs/zenon.example.toml`), SOT fail-fast validation (`ktls_mode="force"`, quorum peers, TLS pairs), `0o600` atomic `config.lkg.bin` (`ZCF1` CRC32C) & `load_with_lkg_fallback` | **5/5 PASS** |
| **`zenon-ctl` (`tests/cli_e2e.rs`)** | `+2` | Standalone `672 KiB` `zenonctl` binary (`config validate`, one-shot commands, non-Ok exit codes, multi-command interactive REPL `attach`) | **2/2 PASS** |
| **`zenon-server` E2E (`e2e_config_uds_ctl`)** | `+3` | Boot from `zenon.toml` without `zenonctl`, LKG fallback on corrupt TOML, `UdsListener` on `LogisticsLane[0]` (`0o600` + `SO_PEERCRED`) serving all 13 `CtlOp`s including live `TlsReload` epoch bump, live `TlsRevoke` kicking open mTLS L4 session, and graceful `Shutdown` (5/5 runs zero flakiness) | **3/3 PASS** |
| **`zenon-sim` Theorem 16 (`phase9_config_uds_invariants`)** | `+1` | **570 randomized fuzz checks** (300 malformed TOML + 120 `ZCF1` LKG + 150 `ZCTL` UDS frames, `0` panics), 5-gen LKG fallback recovery, `UdsListener` regular-file/symlink refusal & `SO_PEERCRED` check | **1/1 PASS** (`0.00s`) |
| **Workspace Total (15 Crates)** | **`134`** | **2,570+ DST/security/DER/manifest/TOML fuzz cases** + **360 Hot-vs-Cold checks** + **16 Formal Theorems** | **134/134 PASS**, **0 warnings** |

---

## Phase 10 Verification Addendum (Hard Namespace Isolation, Zero-Fallback `UserNsBinding` & 100k-NS Hibernation)

| Suite | Tests | Highlights | Status |
| :--- | ---: | :--- | :--- |
| **`zenon-identity` (`UserNsBinding` + `ZID1` v2)** | `+3` | Uniform multi-namespace `UserNsBinding(user_id, ns_id) -> role_id`, strict **zero-fallback** exact `(user_id, target_ns_id)` binary search (`52 insns`, `0` alloc), single-valued `role_level` per namespace, `ZID1` v2 CRC32C roundtrip | **11/11 PASS** |
| **`zenon-storage` (`namespace.rs`)** | `+4` | 2-level hex fanout (`4 insns`, `0 div`), `ZNS1` `registry.bin` CRC32C codec, `NamespaceLifecycleManager` lazy mount / `Dormant` auto-hibernate / `<1ms` hardlink CoW snapshots, branchless RAM quota (`6 insns`), **100,000-NS registry boot (`0` per-NS FDs)** | **16/16 PASS** |
| **`zenon-planner` (`Namespace DDL` + `PlanCache`)** | `+1` | `CREATE/DROP/SHOW/USE NAMESPACE`, `GRANT/REVOKE NAMESPACE ... TO/FROM USER ...`, `system.*` schema-qualified table refs, `ns_id`-prefixed `PlanCache` keys | **7/7 PASS** |
| **`zenon-server` E2E (`e2e_namespaces`)** | `+3` | Hard table/PAX/hex-dir/quota isolation (`ns_alpha.orders` vs `ns_beta.orders`), multi-namespace `alice` + zero-fallback rejection (`SQLSTATE 28P01`/`42P01`) despite `system` binding, `ns_0`-gated `system.*` views, `Dormant ↔ Active` hibernation + `<1ms` hardlink CoW + `DROP NAMESPACE` cleanup + `zenonctl namespaces` UDS | **3/3 PASS** |
| **`zenon-sim` Theorem 17 (`phase10_namespace_scale_dst`)** | `+2` | **100,000-NS release boot in `13.99 ms`** (`6.77 MiB` `registry.bin`, `0` active PAX slots, hex bucket depth `min=1, max=2`) + **200-seed DST** (`2,400` zero-fallback binding checks, `800` quota checks, `200` hibernation + CoW snapshot cycles, `0.89s` release) | **2/2 PASS** |
| **Workspace Total (15 Crates)** | **`147`** | **2,770+ DST/security/DER/manifest/TOML/namespace cases** + **360 Hot-vs-Cold checks** + **17 Formal Theorems** | **147/147 PASS**, **0 warnings** |

---

## Phase 11 Verification Addendum (Local CoW Snapshot vs Off-Node NT-Chunk `ZBK1` Backup, S3 Multipart & In-RAM PITR)

| Suite | Tests | Highlights | Status |
| :--- | ---: | :--- | :--- |
| **`zenon-backup`** | `+4` | `ZBP1` `ns_0` profile registry (`0o600` + redaction), multi-core NT-chunk (`vmovntdq`) Zstd + AES-256-GCM `ZBK1` single-file archive + incremental `O(Δ PAX)` + selective `Range` restore, zero-SDK AWS SigV4 S3 Multipart (`CreateMultipartUpload`/`UploadPart`/`CompleteMultipartUpload`), per-core bounded in-RAM `CoreWalArchiveQueue` PITR (`0` disk spill, retry & `PitrArchiveGap` timeout) | **4/4 PASS** (`0.03s`) |
| **`zenon-storage` (`namespace.rs`)** | `+1` | First-class local CoW hardlink snapshots (`list_snapshots`, `<5 ms` `rollback_to_snapshot`, `<1 ms` `clone_from_snapshot`, `drop_snapshot`) | **17/17 PASS** |
| **`zenon-planner` (`Backup/Snapshot DDL`)** | `+1` | `SNAPSHOT/ROLLBACK/CLONE/DROP SNAPSHOT`, `SHOW SNAPSHOTS`, `CREATE/DROP BACKUP PROFILE`, `PermMask::BACKUP_ADMIN` | **8/8 PASS** |
| **`zenon-server` E2E (`e2e_backup_snapshot`)** | `+3` | Local CoW snapshot/rollback/clone isolation; `ns_0` `BACKUP_ADMIN` profile + redacted `system.backup_profiles` + 4-core `ZBK1` backup/verify/tamper-reject + total-wipe bare-metal offline DR restore; zero-SDK S3 Multipart backup + online selective single-NS `Range` restore with zero disruption to sibling namespace | **3/3 PASS** |
| **`zenon-sim` Theorem 18 (`phase11_backup_snapshot_dst`)** | `+2` | **260 tamper/swap/wrong-key fuzz cases** (`200` `ZBK1` + `60` `ZBP1`, `0` panics, 100% rejection, live target dir untouched), incremental `13`-chunk reuse & selective `Range` (`4,468/8,394 B`, `0` full reads), **150-seed In-RAM PITR chaos + CoW snapshot DST** (`450` WAL archives, `672` timeout + `1,728` RAM-cap `PitrArchiveGap`s, `0` disk spill) | **2/2 PASS** (`0.16s`) |
| **Workspace Total (16 Crates)** | **`158`** | **3,180+ DST/security/DER/manifest/TOML/namespace/backup fuzz cases** + **360 Hot-vs-Cold checks** + **18 Formal Theorems** | **158/158 PASS**, **0 warnings** |

---

## Phase 12 Verification Addendum (Unified `ZNW1` Native Binary Wire v1, PGv3 Retirement & Standalone `/sdk` Polyglot FFI)

| Suite | Tests | Highlights | Status |
| :--- | ---: | :--- | :--- |
| **`zenon-transport` (`native/`)** | `+3` | 32B zero-padding `NativeFrameHeader` (`encode_znw1_header_asm` 19 insns on kTLS fast path / inline `crc32q`, `decode_znw1_header_asm` 29 insns), Row Binary vs PAX-native `FLAG_COLUMNAR` (`decode_znw1_i64_col_sum_asm` dual-acc AVX2 `2x vpaddq`, 0 bounds), all 18 `NativeOp` control codecs | **10/10 PASS** |
| **`zenon-identity` (`scram.rs`)** | `+1` | Protocol-agnostic RFC 5802 SCRAM-SHA-256 (`ScramServer` / `ScramClient`) moved out of retired `zenon-wire` | **12/12 PASS** |
| **`zenon-server` Pure-`ZNW1` E2E (8 suites)** | `20` | Retired `crates/zenon-wire/`, `pgwire.rs`, `l4.rs`; unified `zenond` onto single `ZNW1` port (`listen`) & `ALPN = "zenon-native/1"`; migrated all 8 E2E suites (`e2e_native_wire`, `e2e_identity`, `e2e_tls`, `e2e_topology`, `e2e_logistics_pax`, `e2e_config_uds_ctl`, `e2e_namespaces`, `e2e_backup_snapshot`) | **20/20 PASS** |
| **`zenon-sim` Theorem 19 (`phase12_native_wire_dst`)** | `+2` | **300 `ZNW1` header/frame/codec tamper & truncation fuzz cases** (`0` panics, 100% rejection) + **200-seed Row-vs-Columnar DST** (`6,297` rows, `23,831` cells bit-identical) | **2/2 PASS** (`0.02s`) |
| **Standalone `/sdk` Workspace (`sdk/Cargo.toml`)** | `+2` + **3 live lang E2E** | `sdk/rust` (`zenon-client` w/ `zenon-pool` + `kTLS`), `sdk/ffi` (`libzenon.so` `4.5 MiB`, 26 `zenon_*` C-ABI symbols, zero-copy `32 KiB` batch pointer), plus **live E2E verified against `zenond`** in **C11 (`gcc -Werror`)**, **Python 3 (`ctypes`)**, and **Go (`cgo`)** | **100% PASS** |
| **Combined Total (15 Server Crates + 2 SDK Crates)** | **`158`** | **3,680+ DST/security/fuzz cases** + **360 Hot-vs-Cold checks** + **19 Formal Theorems** + **PGv3 Retired** | **158/158 PASS**, **0 warnings** |

---

## Phase 13 Verification Addendum (Native Auto-ID Engine: `BIGSERIAL`, `SNOWFLAKE`, `UUID7`, `UUID4`, `ULID`)

| Suite | Tests | Highlights | Status |
| :--- | ---: | :--- | :--- |
| **`zenon-core` (`auto_id.rs`)** | `+4` | Lock-free `SnowflakeGen` (`35`-insn BMI2 `bzhiq` + single `lock cmpxchgq`), sub-ms monotonic `Uuid7Gen` + branchless `format_uuid_36_asm` (`0B` stack), batched 4 KiB CSPRNG `Uuid4Gen`, monotonic 80-bit `UlidGen` + branchless `encode_ulid_26_asm` (`2x movbeq`, `0B` stack) & 1-branch `decode_ulid_26_asm` | **14/14 PASS** |
| **`zenon-storage` + `zenon-worker` + `zenon-planner` + `zenon-transport`** | `+4` | Fixed 16-byte `PaxColumn::Fixed16` (`ZPX1` tag `6`, `0` offset array) + `ZoneMap` `[u8; 16]` + `BloomFilter64`, SQL uppercase types `BIGSERIAL`/`SNOWFLAKE`/`UUID7`/`UUID4`/`ULID` + 0-arg scalar fns, `ZNW1` 16B `WireColType::{Uuid, Ulid}` | **50/50 PASS** |
| **`zenon-server` E2E (`e2e_auto_ids`)** | `+3` | All 5 types + `INSERT ... RETURNING` + `SELECT SNOWFLAKE()/UUID7()/UUID4()/ULID()`, **16-thread × 20 concurrent inserts = 320 unique rows (`0` collisions)**, explicit `5000 -> 5001` sync + Cold-PAX `Fixed16` restart recovery -> `5002` | **3/3 PASS** (`0.09s`) |
| **`zenon-sim` Theorem 20 (`phase13_auto_id_dst`)** | `+2` | **200-seed clock-rollback & multi-thread DST** (`49,497` Snowflakes, `7,700` UUID7, `3,200` UUID4, `3,200` ULID), **500 UUID/ULID codec fuzz cases** (`0` panics), **100-seed `Fixed16` Cold-PAX ZoneMap & BloomFilter64 DST** (`9,423` probes, **`0` false negatives**) | **2/2 PASS** (`0.04s`) |
| **Standalone `/sdk` (`sdk/rust`, `sdk/ffi`, `sdk/go`, `sdk/python`)** | `+2` | `ZENON_TYPE_UUID = 7` / `ZENON_TYPE_ULID = 8`, zero-copy 16B raw chunks + cached canonical 36B/26B string getters across C/Go/Python/Rust | **4/4 PASS** |
| **Combined Total (15 Server Crates + 2 SDK Crates)** | **`173`** | **4,480+ DST/security/fuzz cases** + **360 Hot-vs-Cold checks** + **20 Formal Theorems** | **173/173 PASS**, **0 warnings** |

---

## Phase 14 Verification Addendum (Core SQL Vocab LUT, Zero-`div` Fast Hashing & Semantic Micro-Query `wCTE`)

| Suite | Tests | Highlights | Status |
| :--- | ---: | :--- | :--- |
| **`zenon-core` (`vocab.rs`)** | `+2` | 1-byte `KeywordId(u8)` (`117` keywords, `128 B` L1 LUTs), `lookup_keyword_lut_asm` (**`47` insns, `0 B` stack, `0` GOT, `0` panic, `0` `div`**), `fast_range_asm` (**`3` insns BMI2 `mulxq`, `0` `divq`**), `fast_hash_u64_asm` (`14` insns), `fast_hash_bytes_asm` (`54` insns dual-lane SSE4.2 `crc32q`) | **16/16 PASS** |
| **`zenon-planner` (`vocab` lexer + `wcte.rs` + `MicroPlanCache`)** | `+2` | Unified `Keyword = KeywordId` (-209 LOC), flat linear `WriteCtePipeline`, semantic `ExistenceGuard` (`RequiresNonEmpty`/`RequiresEmpty`), alpha-renaming power-of-2 bitmasked `MicroPlanCache` (`0` `div`), pre-computed `required_perms` union | **11/11 PASS** |
| **`zenon-server` E2E (`e2e_wcte`)** | `+5` | Real Pulse 3-table atomic `InsertPost` wCTE (`BIGSERIAL` + verified `wal_sync_barriers` delta `== 1`), `ToggleLike` `ExistenceGuard` short-circuit (`liked = true -> false -> true`, `0` wasted writes), step-2 PK conflict rollback + fail-fast `42501` RBAC before step 0, cross-alias `MicroPlanCache` hits, `UPDATE ... FROM cte` + scalar subqueries | **5/5 PASS** (`0.06s`) |
| **`zenon-sim` Theorem 21 (`phase14_vocab_wcte_dst`)** | `+4` | `117`-keyword case-permutation bijection + `500` fuzz probes (`0` panics), `10,000` Lemire `fast_range_asm` & hash uniformity/sensitivity checks, `150`-seed cross-alias `MicroPlanCache` DST (`hits=1195`, `0` schema/constant leaks), `150`-seed `wCTE` atomicity/short-circuit/rollback/power-loss crash recovery (`6` crashes, `0` leaked rows) & fail-fast RBAC DST | **4/4 PASS** (`0.18s`) |
| **Combined Total (15 Server Crates + 2 SDK Crates)** | **`186`** | **15,280+ DST/security/fuzz/FastRange cases** + **360 Hot-vs-Cold checks** + **21 Formal Theorems** | **186/186 PASS**, **0 warnings** |

---

## Phase 15 Verification Addendum (N-Core Share-Nothing `PartitionedWalCluster` & Parallel Intra-Table Batch Scan/Write)

| Suite | Tests | Highlights | Status |
| :--- | ---: | :--- | :--- |
| **`zenon-core` (`algo/partition.rs`)** | `+2` | `route_core_by_key_asm` (**`24` insns, `0 B` stack, `0` GOT, `0` `div`**), `route_core_by_bytes_asm` (**`78` insns, `0` GOT, `0` `div`**, `2× crc32q` + BMI2 `mulxq`), `compute_batch_slice_asm` (`30` insns, `0 B` stack, `0` GOT, `0` panic), `BatchPartitionPlan` stack-resident disjoint cover (`skew <= 1`) | **18/18 PASS** |
| **`zenon-wal` (`ring/cluster.rs`)** | `+2` | `PartitionedWalCluster` share-nothing `C`-core shards (`std::thread::scope`, zero locks), `PART_WAL_TAG_{SINGLE,PREPARE,COMMIT}` atomic multi-shard commit, deterministic `(hlc_ts, core_idx, lsn)` crash recovery on both `SimulatedEnv` and live Linux `io_uring` | **13/13 PASS** |
| **`zenon-worker` (`parallel.rs`)** | `+2` | `parallel_map_pages` deterministic `0..W-1` reduction (inline on small tables), `partition_indices_by_key` (`route_core_by_bytes_asm`), `parallel_encode_write_shards`, `tx_put_preencoded_batch`, `commit_tx_partitioned` | **14/14 PASS** |
| **`zenon-server` E2E (`e2e_phase15_ncore`)** | `+3` | `6,144`-row filtered Cold-PAX `GROUP BY`/`COUNT`/`SUM`/`MIN`/`MAX` bit-exact equivalence (`wal_cores == 4`, `parallel_batch_scans >= 2`), `256`-row `BIGSERIAL` batch insert + mid-batch PK collision rollback (`0` leaked rows) + restart `id = 257`, `128`-row batch + atomic multi-table `wCTE` + `wal_shards/wal_core_00..03` crash recovery | **3/3 PASS** (`0.21s`) |
| **`zenon-sim` Theorem 22 (`phase15_ncore_batch_dst`)** | `+3` | `10,000` core-routing bounds/affinity probes + `1,474` `BatchPartitionPlan` checks, `200`-seed 4-core WAL crash DST (`3,363` recovered commits, `388` uncommitted prepares discarded, `395` torn tails survived), `150`-seed Cold-PAX parallel agg oracle (`1,179` pages, `8,012` batch rows, `150` duplicate/conflict rollbacks) | **3/3 PASS** (`0.23s`) |
| **Combined Total (15 Server Crates + 2 SDK Crates)** | **`200`** | **27,100+ DST/security/fuzz/routing/crash cases** + **360 Hot-vs-Cold checks** + **22 Formal Theorems** | **200/200 PASS**, **0 warnings** |

---

## Polyglot SDK `v0.3.0` Verification Addendum (8 Languages Live Against `zenond` Phase 15)

Unified runner: [`sdk/run_polyglot_e2e.sh`](../sdk/run_polyglot_e2e.sh) against live `zenond` (`--auth identity`, isolated `sdk_e2e` namespace, RW + RO roles). All **8 languages** verified **zero `velda` dependencies**, **29/29** C-ABI symbols (`libzenon.so`), and **9/9 conformance checks** (incl. all 5 Auto-IDs, cached `query_params`, atomic `wCTE` + `ExistenceGuard`, `BEGIN`/`COMMIT`/`ROLLBACK`, zero-copy `raw_chunk`, RBAC `42501`, concurrency, and **Check #9 SQLi/tautology/stacked-query immunity**).

| Language | Binding | Build Flags | Live E2E Status |
| :--- | :--- | :--- | :--- |
| **Rust** | `sdk/rust` (`zenon-client`) | `cargo test -p zenon-client --test live_e2e` | **PASS** (9/9, `0.04s`) |
| **C11** | `sdk/c` (`zenon.h` + `libzenon.so`) | `gcc -std=c11 -O2 -Wall -Wextra -Werror` | **PASS** (9/9) |
| **C++20** | `sdk/cpp` (RAII `zenon.hpp`) | `g++ -std=c++20 -O2 -Wall -Wextra -Werror` | **PASS** (9/9) |
| **Go 1.27** | `sdk/go` (`sdk/go/v0.3.0` cgo) | `go vet ./... && go test -v ./...` | **PASS** (9/9, `0.011s`) |
| **Python 3.14** | `sdk/python` (zero-dep `ctypes`) | `python3 -m unittest discover -s tests -v` | **PASS** (9/9, `0.009s`) |
| **Node.js 24 / TS** | `sdk/node` (N-API C addon + `index.d.ts`) | `gcc -shared -fPIC -O2 -Wall -Wextra -Werror` | **PASS** (9/9) |
| **Java 21 LTS** | `sdk/java` (JNI + `AutoCloseable`) | `javac --release 21 -Xlint:all -Werror` | **PASS** (9/9) |
| **Zig 0.17.1** | `sdk/zig` (direct `extern "c"`, `comptime` asserts) | `zig build-exe -O safe` | **PASS** (9/9) |
