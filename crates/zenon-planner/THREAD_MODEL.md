# `zenon-planner` Thread, Memory & Safety Model

## 1. Concurrency & Ownership

- **Thread-Local `PlanCache`:** Each frontline worker core owns an independent `PlanCache` instance with zero shared mutexes or cross-core atomic contention.
- **Immutable Shared Artifacts (`Arc<CompiledPlan>` / `Arc<CompiledFilterJit>`):**
  - Once constructed, `CompiledPlan` and `CompiledFilterJit` are strictly immutable (`Send + Sync`).
  - `JitCodePage` owns its executable mapping exclusively and calls `libc::munmap` in `Drop` when the last `Arc` reference is released (e.g., on schema epoch invalidation or LRU eviction).
- **Epoch & Stats Invalidation:**
  - `PlanCache` checks `schema_epoch` (O(1) equality) and per-table `stats_epoch` before returning cached plans, ensuring stale schemas or skewed table statistics never execute outdated plans.

## 2. W^X Executable Memory & Platform Safety

- **x86_64 Linux:** Allocates a private anonymous 4 KiB page with `PROT_READ | PROT_WRITE`, copies finalized machine bytes, then transitions to `PROT_READ | PROT_EXEC` via `mprotect`. Memory is never simultaneously writable and executable.
- **AArch64 Linux:** Follows strict `RW -> RX` `mprotect` transition followed by explicit architectural cache maintenance (`dc cvau`, `dsb ish`, `ic ivau`, `dsb ish`, `isb`) before the page can be executed.
- **AArch64 macOS (Apple Silicon):** Allocates via `MAP_JIT`, toggles write protection around the copy with `pthread_jit_write_protect_np(0/1)`, and flushes instruction caches with `sys_icache_invalidate`.
- **Unsupported Architectures (`CpuArch::Unknown` / `CpuIsaLevel::Generic`):** `compile_filter_jit_for_isa` returns `None`, falling back transparently to the portable Rust executor.

## 3. SQL Correctness Invariants

1. **Checked Signed Overflow:** Every arithmetic instruction checks hardware signed overflow (`jo` on x86_64; `adds`/`subs`/`negs` `b.vs` and `mul`/`smulh` high-word check on AArch64). On overflow, the JIT returns `usize::MAX`, causing `zenon-worker` to fall back to `eval_pred` which surfaces the exact `ZenonError::NumericOverflow`.
2. **Exact SQL 3-Valued Logic:**
   - Pure null-rejecting predicates (no `OR`, `NOT`, or negated `BETWEEN`/`IN`) safely reject any row where a referenced column's null bit is set.
   - Predicates containing `OR`/`NOT`/negated ranges set `requires_non_null_for_tribool = true`; `zenon-worker` executes the JIT only when all referenced columns in the current `VectorBatch` have `null_count == 0`, otherwise delegating to 3-valued `eval_pred`.
3. **Strict Bounds:** `MAX_JIT_COLS = 16`, `MAX_JIT_PARAMS = 16`, `MAX_JIT_DEPTH = 14`, and page byte-length checks reject oversized ASTs at compile time (returning `None` cleanly).
