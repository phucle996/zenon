# `zenon-lock`

Contiguous-memory row lock and advisory lock manager for Zenon, partitioned per active namespace with zero `HashMap` or pointer-chasing structures on the hot path.

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — Memory layout, 64-byte slot alignment, dense open-addressed LUT design, and `RowMetaFlags` fast-path gate.
- [`THREAD_MODEL.md`](THREAD_MODEL.md) — Single-writer ownership, lock ordering, active/hibernate namespace lifecycle, deadlock detection invariants, and fault recovery.

## Responsibilities

- **Row Locks (`SELECT ... FOR UPDATE / FOR SHARE`, `NOWAIT`, `SKIP LOCKED`):** Keyed by `(ns_id, table_id, pk)` with inline 128-bit primary keys (`INT64`, `UUID`, `ULID`) stored directly in 64-byte slots without heap allocation.
- **Advisory Locks (`zenon_advisory_lock` / `pg_advisory_lock`):** Keyed directly by `u64` integer keys without string hashing or heap allocations.
- **Deadlock Detection:** Non-recursive wait-for cycle detection across contending transactions.
- **Active-Namespace RAM Lifecycle:** Lock slabs are allocated strictly for `Active` namespaces and released immediately when a namespace enters `Hibernate`.

## Module Layout

```text
crates/zenon-lock/src/
├── lib.rs           # LockManager top-level orchestrator & public surface
├── slab/            # Contiguous arena + dense open-addressed LUT (zero hashbrown)
├── row/             # RowLockTable (64B RowSlot, inline u128 PK)
├── advisory/        # AdvisoryLockTable (64B AdvisorySlot, direct u64 key)
└── deadlock/        # Iterative wait-for graph cycle detector
```

## Verification

```bash
cargo test -p zenon-lock
cargo test -p zenon-server --test e2e_lock
```
