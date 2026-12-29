# `zenon-planner`

Unified SQL compiler, optimizer, backup task planner, and ISA-gated multi-architecture W^X Micro-JIT for Zenon. Designed strictly for single-namespace local multi-core execution with zero distributed multi-shard scatter/gather bloat and zero `zenon-topology` dependency.

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — Three-stage compiler pipeline (`sql/` → `plan/` → `jit/`), unified `CompiledPlan` & `BackupPlan`, `PlanCache` raw-SQL index, and multi-arch Micro-JIT ABI.
- [`THREAD_MODEL.md`](THREAD_MODEL.md) — Per-worker `PlanCache` isolation, immutable shared `Arc<CompiledPlan>` / `Arc<CompiledFilterJit>` execution, W^X executable memory discipline, and SQL semantic invariants.

## Module Layout

```text
crates/zenon-planner/src/
├── lib.rs                 # Minimal re-export surface
├── sql/                   # Stage 1 — Frontend (SQL text -> AST)
│   ├── mod.rs             # 119-keyword LUT lexer + parse_sql / parse_multi
│   ├── ast.rs             # AST definitions
│   ├── query.rs           # SELECT / DML / CTE / expression parser
│   └── ddl.rs             # Table, RBAC, Namespace, Snapshot/Backup & Box DDL parser
├── plan/                  # Stage 2 — Bind, Optimize, Plan & Cache
│   ├── mod.rs             # CatalogProvider, compile_sql, compile_plan, RBAC perm
│   ├── ir.rs              # BoundExpr, PhysicalPlan, unified CompiledPlan
│   ├── explain.rs         # EXPLAIN / EXPLAIN ANALYZE formatter
│   ├── bind.rs            # Semantic query & expression binder
│   ├── subquery.rs        # Correlated / EXISTS / scalar subquery binding
│   ├── dml.rs             # DML planning + CHECK / DEFAULT / partial-index compile
│   ├── optimize.rs        # Filter pushdown, cost model & ordered index selection
│   ├── wcte.rs            # Write-CTE pipeline, existence guards & MicroPlanCache
│   ├── pipeline.rs        # BatchPipelinePlan (HashJoin / GroupAgg / TopK)
│   ├── backup.rs          # BackupPlanner (plan_backup -> SubTaskDesc[]) & SQL priority
│   └── cache.rs           # PlanCache (16B RawIdxSlot) + SQL fingerprinting
├── jit/                   # Stage 3 — Native Codegen Backend (isolated unsafe W^X)
│   ├── mod.rs             # CompiledFilterJit, AST eligibility & CpuIsa dispatch
│   ├── x86_64.rs          # System V AMD64 encoder (X86_64V1..V4 gated)
│   └── aarch64.rs         # AAPCS64 encoder (Linux ARM64 + macOS Apple Silicon MAP_JIT)
└── tests.rs               # Contract test suite
```

## Verification

```bash
cargo test -p zenon-planner
cargo test -p zenon-worker tests::jit_filter_and_overflow
```
