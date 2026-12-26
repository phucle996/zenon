---
trigger: always_on
---

# Closed-Loop Systems Engineering Workflow

Execute engineering work as a closed-loop pipeline with explicit quality gates. When any downstream gate detects a defect, trap, or invariant violation, **loop back to Gate 1/2 to eliminate it natively at the root cause** (preferring architectural/type-level avoidance over downstream patches) and re-run the failed gate before advancing.

## Scope Tiering
- **Standard changes** (config, CLI flags, SDK wrappers, minor refactors, non-hot-path fixes): execute **Gates 1 → 2 → 5**.
- **Systems / Hot-Path changes** (changes touching hot paths, `zenon-core` primitives, `zenon-engine`, `zenon-storage`, `zenon-wal`, `zenon-topology`/Raft, `zenon-transport`/wire, `zenon-stream`/locks/box, `zenon-server` runtime/cluster, or performance optimizations): execute the **full 6-gate closed loop (Gates 1 → 2 → 3 → 4 → 5 → 6)**.

---

## Gate 1 — Architecture & Hardware Contention Review
- Analyze the root problem, ownership boundaries, and memory layout before writing code:
  - Cache hierarchy placement (L1d hot structs vs. L2/L3 cold fields), struct packing, 64-byte cache-line isolation for independently mutated fields (zero false sharing), and contiguous allocation/precomputation.
  - Multi-core contention: eliminate shared mutexes/atomics on single-owner or pinned-core paths; prefer per-core state, SPSC rings, and read-mostly snapshots.
  - Explicit client/user control boundaries (e.g., never silently auto-generate security or identity primitives like `producer_id`).
- **Architectural bug avoidance:** For bugs or subtle concurrency races, first ask whether the failure mode can be made unrepresentable by changing the data structure, state machine, or protocol contract instead of adding runtime guards.
- **Approval stop rule:**
  - For **new features, architectural changes, protocol/wire changes, or non-trivial design trade-offs**: present the concise design and hardware-contention analysis and **wait for user confirmation before writing code**.
  - For **small, unambiguous, well-scoped tasks**: proceed directly through the closed loop without pausing.

## Gate 2 — Systems Implementation
- Implement strictly following `AGENTS.md` (Linux kernel / NGINX discipline: data-oriented contiguous layouts, zero OOP, private by default, flat control flow, zero-alloc hot paths, single-source pure primitives, fail-fast validation, zero narrative comments, zero `#[allow(...)]`).
- If an external constraint forces a temporary workaround, mark it with `HOTFIX:` stating why a native fix is deferred and the exact removal condition.

## Gate 3 — Release Assembly, Memory Alignment & Hot/Cold Audit (Systems / Hot-Path Tier)
- Emit release x86_64 Intel assembly for every new or modified hot-path function (write temporary `.s` dumps under the scratch directory, never into the workspace repo).
- **3a. Instruction & Hidden-Trap Audit:**
  1. **Arithmetic overflow & integer division** (`div`/`idiv` in hot loops; replace with shifts, masks, or Lemire FastRange where bounded).
  2. **Hidden panic/bounds traps** (`panic_bounds_check`, `slice_index_fail`, `unwrap_failed`, `capacity_overflow`).
  3. **Excessive stack spills / register pressure** (`rsp`-relative spills in inner loops).
  4. **Hidden heap allocations, unexpected indirect calls, or poor branch layout** on the hot path.
- **3b. Post-ASM Memory Alignment & Hot/Cold Separation Audit:**
  1. **Memory layout & alignment verification:** Inspect actual struct field offsets, sizes, and memory load/store strides emitted in the ASM. Enforce tight packing (descending alignment / minimal padding), `#[repr(C)]` where layout matters, `#[repr(align(64))]` isolation for independently mutated cross-core hot fields (zero false sharing), and compile-time `const _: () = assert!(size_of::<...>() <= ...)` / `align_of` guards on L1d-critical structs.
  2. **Hot/Cold data separation (L1d hygiene):** Verify hot structs accessed per-request/per-tick do not carry rarely touched fields (diagnostics, auth/TLS handshakes, error metadata, cold strings/maps); split cold fields into an out-of-line cold struct (`Box<...Cold>` or parallel cold slab/array) so L1d cache lines hold only hot working state.
  3. **Hot/Cold code separation (L1i hygiene):** Verify in the emitted ASM that cold paths (errors, retries, failover, reconnect, slow-path refills, formatting) are outlined with `#[cold] #[inline(never)]` so the hot path stays compact with straight-line fallthrough and zero cold-code bloat in L1i.
- If any trap, misalignment, false sharing, or hot/cold leakage is found → **loop back to Gate 1/2**, fix natively, and re-emit ASM until both instructions and memory/cache layout are verified clean.

## Gate 4 — Formal / Mathematical Invariant Proof (Systems / Hot-Path Tier)
- Before declaring a systems change complete, write a concise proof (or invariant verification) covering the properties relevant to the change:
  - **Bounds & Overflow Safety:** Prove arithmetic and index operations cannot overflow or violate slice/slab bounds.
  - **Concurrency & Memory Ordering:** Prove lock-free/SPSC/atomic protocols have no Dekker lost-wakeup, ABA, or torn-read races.
  - **Distributed / Durability Guarantees:** Prove safety/liveness invariants (quorum intersection, idempotency `(producer_id, req_seq)`, WAL durability/recovery, failover consistency, namespace/tenant isolation).
- If a proof gap or edge case appears → **loop back to Gate 1/2** and close it natively.

## Gate 5 — Static Analysis & Lean Contract Verification
- Run `cargo clippy --workspace --all-targets -- -D warnings` (and `cargo clippy --manifest-path sdk/Cargo.toml --all-targets -- -D warnings` when touching SDK/FFI); require **0 warnings** and **0 `#[allow(...)]`**.
- Run targeted unit & E2E tests covering all affected crates and SDKs (including Go SDK `go test ./...` when wire/routing/client contracts change).
- Keep tests lean and contract-focused per `AGENTS.md` Rule 10; delete temporary bug-reproduction tests once the native fix is confirmed.
- Verify no stray debug/temporary files remain in the workspace.

## Gate 6 — Live KVM Runtime Verification & Measurement (Systems / Hot-Path Tier)
- Build release binaries and deploy to the KVM test environment (e.g., `velda-gw` / configured test VM) to validate real OS/kernel behavior beyond unit tests:
  - Exercise end-to-end client/CLI/SDK DX, real network/cluster traffic, and fault injection (`kill -9` leader failover, recovery, reconnect) when touching runtime, wire, or cluster layers.
  - Run controlled **A/B benchmarks** (before vs. after) when claiming hot-path or latency/throughput optimizations; if regression appears, **loop back to Gate 1/2**.
- A systems task is **done** only when all applicable gates pass end-to-end and are reported concisely with exact verification evidence.
