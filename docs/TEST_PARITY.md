# Zenon — Test Parity & 4-Tier Verification Report

This report documents Zenon's current **4-tier verification harness** ([`scripts/test_harness.sh`](../scripts/test_harness.sh)) and provides an honest compatibility matrix comparing **Zenon**, **PostgreSQL 18 (`regress` / `isolation`)**, and **`pgrust`**.

> Exact per-tier test totals are re-verified dynamically whenever `./scripts/test_harness.sh` runs (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, zero `allow(clippy::...)` suppressions, and Tiers 1–4). The snapshot below includes **15 domain DST & fuzz suites**, **12 live server E2E suites**, and **23 formal theorems**.

---

## 1. Current 4-Tier Testing Harness (`./scripts/test_harness.sh`)

```bash
./scripts/test_harness.sh --all    # Lint/format + Tiers 1–4
./scripts/test_harness.sh --unit   # Tier 1 only
./scripts/test_harness.sh --dst    # Tier 2 only
./scripts/test_harness.sh --e2e    # Tier 3 only
./scripts/test_harness.sh --sdk    # Tier 4 only
```

### Tier 1 — Crate Unit Tests (`crates/*/src/`)

Executed via `cargo test --workspace --lib --exclude zenon-sim` across all 14 engine library crates:

| Crate | Key Unit Coverage |
| :--- | :--- |
| `zenon-core` | `bootstrap_probe()` SOT (`kernel`/`cpu`/`net`), `CoreClock` (`rdtscp` / vDSO), `FrontlineLane`/`LogisticsLane` SPSC, `HugeSlab`, SSE4.2 CRC32C, `SpscRing`, `vocab.rs` 118-keyword LUT (`KeywordId::Right`, `47` insns, `0` `div`), `fast_range_asm` (BMI2 `mulxq`), `fast_hash_bytes_asm`, `auto_id.rs` (`SNOWFLAKE`/`UUID7`/`UUID4`/`ULID`), `algo/partition.rs` (`route_core_by_key_asm`, `route_core_by_bytes_asm`, `BatchPartitionPlan`) |
| `zenon-config` | Strict line-numbered `zenon.toml` parser, SOT fail-fast validation, atomic `0600` `config.lkg.bin` (`ZCF1` CRC32C) fallback |
| `zenon-identity` | Bit-packed `RoleId(u16)`, hidden `role_level`, peer invisibility, 2-tier 64-bit `PermMask` (`andnq`), uniform multi-namespace `UserNsBinding` (zero-fallback `52`-insn binary search), RFC 5802 SCRAM-SHA-256 + `AuthRateLimiter`, `ZID1` v2 CRC32C, `identity_epoch` live revocation |
| `zenon-tls` | ECDSA-P256 PKI test gen, zero-dep ASN.1 DER X.509 v3 parser, TLS 1.3-only mTLS, `SOL_TLS` `kTLS` ABI/loopback, `reload_from_pem`, `revoke_serial` + `check_tls_epoch_asm`, `TlsHandshakeLimiter` |
| `zenon-wal` | Record/batch codecs, `CoreWal` rollover & GC, `LinuxIoUringEnv` direct WAL, zero-unlink slot recycling & pre-zeroed recovery, `PartitionedWalCluster` share-nothing shards |
| `zenon-topology` | `Standalone` 0-RTT, 3-node `Quorum`, Hot-Standby failover, Pre-Vote, Coalesced Heartbeats, Quiescent Raft, Leader Lease Read, Joint Consensus, Cold-PAX snapshot, `MetaCommand::IdentityOp`, `LinuxPeerMesh` (`PeerIoRing` + mTLS `NodeId` SAN spoofing & revocation) |
| `zenon-pool` | 24B `ZenonPoolKey`, `PageAlignedSlab`, per-core `CoreLane` (`tzcnt`), 64B `MuxBitmap`, Dirty-TX drop guard, `TopologyWatch` proactive failover drain, `on_identity_epoch_change` poisoning |
| `zenon-planner` | SQL lexer/parser (`KeywordId`), Pre-Bound Planner, `RIGHT [OUTER] JOIN` normalization (`JoinType::Left` + `output_swapped`), static `JoinSink` classification (`StreamChunks`/`Aggregate`/`OrderedMaterialize`), `PlanCache` & alpha-renaming `MicroPlanCache`, `WriteCtePipeline` + `ExistenceGuard`, `CompiledProgram` Flat Op-Tape, RBAC/Namespace/Snapshot/Backup DDL, `required_permission` O(1) classifier, Scatter & Gather |
| `zenon-worker` | MMU Guard-Page `IsolatedWorkerArena`, 32 KiB chunk codec, SPSC triad + Credit Backpressure + DRR OLTP preemption, AVX2 SIMD equivalence, HLC, Hermitage SI, Parallel Commits 2PC, `parallel.rs` deterministic Cold-PAX parallel agg & key-affinity batch encoding, unified `exec/join/` (`FlatTableBuffer` SoA, `FlatJoinBuildArena`, `hash_join_keys_i64_asm`, L2-prefetched `probe_flat_hash_i64_l2_asm` with `0` `div` / `prefetcht1`) |
| `zenon-transport` | `ZNW1` 32B `NativeFrameHeader` (`encode`/`decode`), Row Binary + `FLAG_COLUMNAR` dual-acc AVX2 `2× vpaddq`, 18 `NativeOp` codecs, `SockListener` + `SockZcEngine` (`SO_REUSEPORT`, `SEND_ZC`), `RdmaMemoryRegion`/`RdmaQueuePair`, `XdpUmemArena`/`XdpBucketSteerer`, `UdsListener` (`0600` + `SO_PEERCRED` + `ZCTL`) |
| `zenon-storage` | Buffer pool runway, Hot-Row B-Tree, 64-bit Undo MVCC, auto-split/coalesce, Cold-PAX (`Fixed16`) + Delete Overlay + active-snapshot-guarded `repack_local`, `PaxDiskStore` (`ZPX1`/`ZMN1`), `NamespaceRegistry` (`ZNS1` 100k-NS, 2-level hex fanout, hibernation, quota), local CoW snapshots |
| `zenon-backup` | `ZBP1` `ns_0` profile registry (`0600` + redaction), multi-core NT-chunk Zstd + AES-256-GCM `ZBK1`, incremental `O(Δ PAX)` & selective single-NS `Range` restore, zero-SDK AWS SigV4 S3 Multipart, bounded in-RAM `CoreWalArchiveQueue` PITR |
| `zenon-server` | Server-side composition helpers (core integration covered by Tier 3 E2E) |
| `zenon-ctl` | CLI argument & formatter unit checks (full binary covered by Tier 3 `cli_e2e.rs`) |

### Tier 2 — Deterministic Simulation & Fuzz Suite (`crates/zenon-sim/tests/`)

Executed via `cargo test -p zenon-sim` across all **15 canonical domain DST & fuzz files**:

| DST File | Domain & Invariant Coverage |
| :--- | :--- |
| `wal_dst.rs` | `CoreWal` crash & torn-sector seeds (`256` seeds), plus Zero-Unlink Ring WAL out-of-order `QD=8` NVMe sector drops, hole injection, multi-sector torn writes, wraparound, `RaftTruncate`, oversized `WalChunk` reassembly, and 4-core HLC replay (`512` seeds) |
| `storage_pax_dst.rs` | `PaxDiskStore` dual-manifest crash recovery (`200` seeds × `6` generations = `1,200` checkpoints), torn-manifest fallback, orphan GC, Cold-PAX + WAL-tail vs full-WAL oracle, `CoreClock`, and SPSC backpressure |
| `sql_oracle_dst.rs` | Curated SQL compat suite (`56` statements, `48+` assertions), `LinuxKernelEnv` E2E, SQL-level Hermitage SI (`G0`, `G1a`, `G1b`, `G1c`, `P4`, NRR, `G-single`, `G2-item` boundary), `3,200`-row Hot-vs-Cold PAX differential oracle (`360` bit-identical comparisons), and core property checks |
| `topology_dst.rs` | `500` seeded Multi-Raft Quorum chaos runs (asymmetric partitions, 3.5% drops, ±50 ms clock skew, power-loss recovery, Hot-Standby kills), Meta-Raft rebalance, `LocalAsync`, and Elle SI cycle checker |
| `execution_dst.rs` | Interleaved OLTP/Heavy `32 KiB` chunk streams (bounded credit, linear `slot_id` conservation, 1-quantum OLTP preemption) and randomized pool/dirty-TX/failover leak checks |
| `identity_dst.rs` | `220` randomized multi-tenant & global RBAC security seeds (zero rank/bitmask escalation, peer invisibility, Root indestructibility, binary tamper rejection, zero plaintext leakage, pool epoch poisoning) |
| `tls_dst.rs` | `300+` malformed/truncated ASN.1 DER fuzz inputs (`0` panics), `NodeId` SAN spoofing rejection, `MtlsCertIdentity` escalation checks, random serial revocations, and `TlsHandshakeLimiter` determinism |
| `config_uds_dst.rs` | `570` fuzz checks (`300` malformed TOML + `120` `ZCF1` LKG + `150` `ZCTL` UDS frames, `0` panics), multi-gen LKG fallback, symlink/regular-file refusal & `SO_PEERCRED` check |
| `namespace_dst.rs` | `100,000`-NS release boot (`13.99 ms`, `6.77 MiB` `registry.bin`, `0` active PAX slots, hex depth `min=1, max=2`) + `200`-seed DST (`2,400` zero-fallback binding checks, `800` quota checks, `200` hibernation + CoW cycles) |
| `backup_dst.rs` | `260` tamper/swap/wrong-key fuzz cases (`200` `ZBK1` + `60` `ZBP1`), incremental chunk reuse & selective `Range` restore (`4,468/8,394 B`), and `150`-seed In-RAM PITR chaos + CoW snapshot DST (`0` disk spill) |
| `wire_dst.rs` | `300` `ZNW1` header/frame/codec tamper & truncation fuzz cases (`0` panics) + `200`-seed Row-vs-Columnar DST (`6,297` rows, `23,831` cells bit-identical) |
| `auto_id_dst.rs` | `200`-seed clock-rollback & multi-thread DST (`49,497` Snowflakes, `7,700` UUID7, `3,200` UUID4, `3,200` ULID), `500` codec fuzz cases, and `100`-seed `Fixed16` `ZoneMap`/`BloomFilter64` DST (`9,423` probes, `0` false negatives) |
| `wcte_dst.rs` | `117`-keyword case-permutation bijection + `500` fuzz probes, `10,000` `fast_range_asm` & hash checks, `150`-seed cross-alias `MicroPlanCache` DST (`0` leaks), and `150`-seed `wCTE` atomicity/short-circuit/rollback/crash recovery & fail-fast RBAC DST |
| `ncore_batch_dst.rs` | `10,000` core-routing bounds/affinity probes + `1,474` `BatchPartitionPlan` checks, `200`-seed 4-core WAL crash DST (`3,363` commits, `388` uncommitted prepares discarded, `395` torn tails survived), and `150`-seed Cold-PAX parallel agg oracle |
| `join_dst.rs` | `200`-seed differential oracle (`4,798` queries across `INNER`/`LEFT`/`RIGHT`/`SEMI`/`ANTI`, duplicates, NULLs, composite keys, residual `ON` filters, `LIMIT`, `ORDER BY + OFFSET`, 3-table chains), `43,174` `probe_flat_hash_i64_l2_asm` + `10,727` `probe_bytes_l2` tiny-cap fuzz calls, `max_build_bytes` guard, and `4,600`-row parallel-vs-sequential exact equality |

### Tier 3 — Live Server & CLI E2E Suite

Executed via `cargo test -p zenon-server --tests && cargo test -p zenon-ctl --tests` across **12 live `zenond` domain suites + 1 CLI suite**:

- `crates/zenon-server/tests/`:
  1. `e2e_native_wire.rs` — Unified `ZNW1` Row Binary, `FLAG_COLUMNAR`, `Prepare`/`ExecPrepared`, explicit transactions, disconnect auto-rollback, `TopologyHint`
  2. `e2e_auto_ids.rs` — All 5 Auto-ID types, `RETURNING`, 16-thread × 20 concurrent inserts (`320` unique rows, `0` collisions), `Fixed16` Cold-PAX restart recovery
  3. `e2e_wcte.rs` — Atomic 3-table `InsertPost` wCTE (single `wal_sync_barriers` delta), `ToggleLike` `ExistenceGuard` short-circuit, PK conflict rollback, fail-fast `42501` RBAC, cross-alias `MicroPlanCache` hits, `UPDATE ... FROM cte`
  4. `e2e_ncore_batch.rs` — `6,144`-row filtered Cold-PAX parallel agg (`wal_cores == 4`), `256`-row `BIGSERIAL` batch insert + mid-batch collision rollback + restart recovery, atomic multi-table `wCTE` + `wal_shards/wal_core_00..03` crash recovery
  5. `e2e_identity.rs` — SCRAM-SHA-256, peer invisibility, rank/bitmask escalation rejection, table-level `GRANT`/`REVOKE`, live `DROP USER` kick, brute-force backoff, zero-plaintext `identity.bin`, 3-node Meta-Raft Tablet `0` replication
  6. `e2e_tls.rs` — Direct TLS 1.3 mTLS `Cert-Identity` + RBAC, hot cert reload, live serial revocation kick, 2-factor `MtlsWithScram`, 3-node mTLS Peer Mesh + rogue `NodeId` rejection
  7. `e2e_topology.rs` — 4-core Group Commit + Zero-Copy PAX, 3-node Quorum replication + Follower forwarding + leader transfer + Leader-kill failover, `LocalAsync` Primary + Edge Learner
  8. `e2e_logistics_pax.rs` — 20,000-row Cold-PAX checkpoint + instant restart + WAL tail recovery, torn `manifest_a`/`manifest_b` fallback, 2-core `(FrontlineLane, LogisticsLane)` async WAL pre-conversion & `SIGHUP` reload
  9. `e2e_config_uds_ctl.rs` — `zenon.toml` boot, LKG fallback on corrupt TOML, `0600` + `SO_PEERCRED` `UdsListener` on `LogisticsLane[0]` serving all control ops incl. live `TlsReload`, `TlsRevoke`, and graceful `Shutdown`
  10. `e2e_namespaces.rs` — Hard table/PAX/hex-dir/quota isolation, multi-namespace `UserNsBinding` zero-fallback rejection (`28P01`/`42P01`), `ns_0`-gated `system.*` views, `Dormant ↔ Active` hibernation, `< 1 ms` hardlink CoW, `DROP NAMESPACE` cleanup
  11. `e2e_backup_snapshot.rs` — Local CoW snapshot/rollback/clone, `ns_0` `BACKUP_ADMIN` profile & redaction, 4-core `ZBK1` backup/verify/tamper-reject + total-wipe bare-metal DR restore, zero-SDK S3 Multipart backup + online selective single-NS `Range` restore
  12. `e2e_join.rs` — Pure `ZNW1` `INNER`/`LEFT`/`RIGHT` (column order + NULL padding), chained multi-table joins, `ORDER BY + OFFSET + LIMIT` (`OrderedMaterialize`), `LIMIT` early stop (`StreamChunks`), `GROUP BY` agg (`Aggregate`), NULL key semantics, composite + residual `ON` filters, `5,000`-row parallel join, and `EXPLAIN` output
- `crates/zenon-ctl/tests/cli_e2e.rs` — Standalone `zenonctl` binary (`config validate`, one-shot commands, non-Ok exit codes, interactive `attach` REPL)

### Tier 4 — Polyglot SDK `v0.3.0` (8 Languages Live Against `zenond`)

Unified runner: [`sdk/run_polyglot_e2e.sh`](../sdk/run_polyglot_e2e.sh) against live `zenond` (`--auth identity`, isolated `sdk_e2e` namespace, RW + RO roles). All **8 languages** have **zero `velda` dependencies**, **29/29** C-ABI symbols (`libzenon.so`), and pass **9/9 conformance checks** (incl. all 5 Auto-IDs, cached `query_params`, atomic `wCTE` + `ExistenceGuard`, `BEGIN`/`COMMIT`/`ROLLBACK`, zero-copy `raw_chunk`, RBAC `42501`, concurrency, and **Check #9 SQLi/tautology/stacked-query immunity**):

| Language | Binding | Build / Test Command | Conformance |
| :--- | :--- | :--- | :--- |
| **Rust** | `sdk/rust` (`zenon-client`) | `cargo test -p zenon-client --test live_e2e` | **PASS** (9/9, `0.04s`) |
| **C11** | `sdk/c` (`zenon.h` + `libzenon.so`) | `gcc -std=c11 -O2 -Wall -Wextra -Werror` | **PASS** (9/9) |
| **C++20** | `sdk/cpp` (RAII `zenon.hpp`) | `g++ -std=c++20 -O2 -Wall -Wextra -Werror` | **PASS** (9/9) |
| **Go 1.27** | `sdk/go` (`sdk/go/v0.3.0` cgo) | `go vet ./... && go test -v ./...` | **PASS** (9/9, `0.011s`) |
| **Python 3.14** | `sdk/python` (zero-dep `ctypes`) | `python3 -m unittest discover -s tests -v` | **PASS** (9/9, `0.009s`) |
| **Node.js 24 / TS** | `sdk/node` (N-API C addon + `index.d.ts`) | `gcc -shared -fPIC -O2 -Wall -Wextra -Werror` | **PASS** (9/9) |
| **Java 21 LTS** | `sdk/java` (JNI + `AutoCloseable`) | `javac --release 21 -Xlint:all -Werror` | **PASS** (9/9) |
| **Zig 0.17.1** | `sdk/zig` (direct `extern "c"`, `comptime` asserts) | `zig build-exe -O safe` | **PASS** (9/9) |

---

## 2. Parity Matrix: Zenon vs PostgreSQL 18 vs `pgrust`

Legend: **Full** = implemented & verified; **Core** = core OLTP/HTAP subset implemented & verified; **Intentional Divergence** = deliberately omitted or replaced by architecture; **Planned** = future item.

| Category | Feature / Test Family | PostgreSQL 18 (`regress` / `isolation`) | `pgrust` | Zenon (Current) | Verification Reference |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Wire Protocol** | Wire framing, mux, prepared exec, auth, TLS | PGv3 Text/Binary, StartTLS, SCRAM-SHA-256 | PGv3 Core | **Intentional Divergence:** Exclusive **`ZNW1`** 32B native binary (`ALPN = "zenon-native/1"`, 64-stream mux, `FLAG_COLUMNAR`), TLS 1.3 mTLS/`kTLS`, SCRAM-SHA-256, `/sdk` `v0.3.0` (8 langs) | `zenon-transport`, `wire_dst.rs`, `e2e_native_wire.rs`, `sdk/run_polyglot_e2e.sh` |
| **Core Data Types** | `INT4`, `INT8`, `FLOAT8`, `BOOL`, `TEXT`, `BYTEA`, `TIMESTAMP`, `UUID`/`UUID7`/`UUID4`, `ULID`, `BIGSERIAL`, `SNOWFLAKE`, `JSONB`, `NULL` | Full (+ 100+ legacy/domain/range/geo types) | Core SQL types | **Core** (incl. fixed 16B binary `UUID7`/`UUID4`/`ULID` & lock-free `BIGSERIAL`/`SNOWFLAKE`) | `sql_oracle_dst.rs`, `auto_id_dst.rs`, `e2e_auto_ids.rs` |
| **SQL 3-Valued Logic** | `AND`/`OR`/`NOT` with `NULL`, `IS [NOT] NULL`, `[NOT] IN`, `[NOT] BETWEEN`, `COALESCE` | Full | Full | **Full** (SQL-standard Kleene 3VL verified) | `sql_oracle_dst.rs` |
| **Expressions & Casts** | Arithmetic, `||`, `LIKE`/`NOT LIKE`, searched & simple `CASE`, `CAST`/`::`, `ABS`/`LOWER`/`UPPER`/`LENGTH` | Full (+ regex, rich catalog) | Core expressions | **Core** (Expression IR + AVX2 SIMD filter acceleration) | `sql_oracle_dst.rs`, `zenon-worker` |
| **Joins & Subplans** | `INNER JOIN`, `LEFT JOIN`, `RIGHT JOIN`, `WITH` CTEs, atomic `wCTE` + `ExistenceGuard`, Unified `FlatHashJoin` (L2 SoA `FlatTableBuffer`, `JoinSink`) | Full (+ `FULL`/`LATERAL`, recursive CTE) | Core joins + CTEs | **Core** + **unified L2-prefetched `FlatHashJoin` (`INNER`/`LEFT`/`RIGHT`/`SEMI`/`ANTI`), `JoinSink`, single-`RWF_DSYNC` atomic `wCTE` & `MicroPlanCache`** | `sql_oracle_dst.rs`, `join_dst.rs`, `e2e_join.rs`, `wcte_dst.rs`, `e2e_wcte.rs` |
| **Aggregation & Sorting** | `GROUP BY`, `HAVING`, `COUNT(*)`/`COUNT(col)`/`COUNT(DISTINCT)`, `SUM`/`AVG`/`MIN`/`MAX`, `ORDER BY ASC/DESC NULLS FIRST/LAST`, `LIMIT`/`OFFSET`, `DISTINCT` | Full (+ window functions, `ROLLUP`/`CUBE`) | Core agg/sort | **Core** + **O(1) Cold-PAX Pre-Aggregate Shortcut** + **parallel intra-table Cold-PAX agg** | `sql_oracle_dst.rs`, `ncore_batch_dst.rs`, `e2e_ncore_batch.rs` |
| **DML & Upsert** | Multi-row `INSERT`, `ON CONFLICT DO NOTHING / DO UPDATE` (`EXCLUDED`), `UPDATE`, `DELETE`, `RETURNING` | Full (+ `MERGE`, `INSERT ... SELECT`) | Core DML + upsert | **Full** for core OLTP DML, upsert & `RETURNING` | `sql_oracle_dst.rs`, `e2e_native_wire.rs` |
| **Indexes** | Primary Key, `UNIQUE`, Global Secondary Index, `LOCAL INDEX` (partition-scoped) | B-Tree/GIN/GiST/BRIN (single-node heap) | B-Tree / Secondary | **Hybrid** (Global Partitioned 2PC + zero-hop `LOCAL INDEX`) | `sql_oracle_dst.rs`, `zenon-worker` |
| **Isolation (Hermitage)** | `G0`, `G1a`, `G1b`, `G1c`, `P4`, Non-Repeatable Read, `G-single` | Full (`REPEATABLE READ` / SI) | Snapshot Isolation | **Full** (64-bit Undo MVCC + FCW; active-snapshot guard on repack/seal) | `sql_oracle_dst.rs`, `zenon-worker` |
| **Isolation (SSI)** | `G2-item` (Write Skew) / `G2` (Anti-dependency cycles) | Full (`SERIALIZABLE` SSI) | Not implemented (SI) | **Planned** (SI boundary explicitly proved & tested) | `FORMAL_PROOFS.md`, `sql_oracle_dst.rs` |
| **Legacy PG Surface** | `VACUUM`/`AUTOVACUUM`, 32-bit XID wraparound, `INHERITS`, `CREATE RULE`, `PL/pgSQL`, deep `pg_catalog` OIDs | Full | Partial / Omitted | **Intentional Divergence** (eliminated by design) | Section 3 below |
| **Beyond PG / `pgrust`** | Compile-time DST & fuzz (15 domain suites, zero runtime overhead) | None | None / Limited | **Full** | `crates/zenon-sim/tests/` |
| **Beyond PG / `pgrust`** | Parallel Commits 2PC (1 `RWF_DSYNC` / 1 Raft RTT) & Per-Tablet Multi-Raft (`Quorum`/`LocalAsync`) | 2-phase `PREPARE TRANSACTION` (2 RTTs), no built-in Raft | Single-node only | **Full** (`140.77 ms` live `kill -9` failover on KVM) | `topology_dst.rs`, `e2e_topology.rs` |
| **Beyond PG / `pgrust`** | Hot-Row / Cold-Sealed-PAX (`Fixed16`) + `ZoneMap` + `BloomFilter64` + O(1) Pre-Aggregates + Instant Boot | Heap-only | Row-only | **Full** (`65 ms` cold restart on KVM, `360` bit-identical oracle checks) | `storage_pax_dst.rs`, `e2e_logistics_pax.rs` |
| **Beyond PG / `pgrust`** | Hard 100k-NS isolation + `UserNsBinding` zero-fallback RBAC + `kTLS` offload + Local CoW Snapshots + `ZBK1`/S3/in-RAM PITR | External extensions / tools | Basic / External | **Full** (built-in engine primitives) | `namespace_dst.rs`, `identity_dst.rs`, `tls_dst.rs`, `backup_dst.rs` |

---

## 3. Intentional Architectural Divergences

1. **Exclusive `ZNW1` Wire Instead of PGv3:** PGv3 text/extended framing and compatibility shims are retired. Clients connect through the native `ZNW1` binary protocol and standalone `/sdk` (`v0.3.0`, 8 languages) with strict command/parameter separation.
2. **No `VACUUM` / `AUTOVACUUM` or 32-bit XID Wraparound:** Zenon uses 64-bit Undo MVCC paired with `SCHED_IDLE` local repack (`ColdDeltaOverlay::repack_local` above 20% dead ratio, guarded against active snapshots in `tablet/mod.rs`) and adjacent tablet coalesce (below 15% fill).
3. **No `INHERITS`, `CREATE RULE`, or `PL/pgSQL`:** Superseded by explicit `PARTITION BY HASH / RANGE` declarations and stateless edge compute (`velda-container`).
4. **Boot-Probed Kernel Acceleration (`io_uring` + `LinuxPosixEnv` Downgrade):** `zenon-core` depends strictly on `libc` + `serde`. Concrete I/O engines (`LinuxIoUringEnv` / `LinuxPosixEnv`, `SockZcEngine`, `PeerIoRing`) are chosen once at boot from `bootstrap_probe()` with zero hot-path fallback toggles.

---

## 4. Minor Tracked SQL Compatibility Gaps

1. **Planner `ORDER BY` Qualifier After `HashAggregate`:** `ORDER BY v.vname` after `GROUP BY v.vname` fails when `out_scope` stores unqualified output names (`vname`); `ORDER BY vname` succeeds.
2. **Planner `GROUP BY` SELECT-List Alias Resolution:** `GROUP BY <select_alias>` (a PostgreSQL extension to standard SQL) is not yet resolved; grouping by base columns works as expected.

*(Previously tracked HLC microsecond wraparound and missing active-snapshot repack guard items are resolved in the current codebase: `pack_hlc` in `crates/zenon-worker/src/hlc.rs` packs 48-bit milliseconds spanning ~8,919.6 years, and `crates/zenon-storage/src/tablet/mod.rs` guards `repack_local` against active snapshots via `self.max_mutating_tx().0 >= min_active_tx.0`.)*
