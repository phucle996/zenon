# `zenon-worker` Thread & Concurrency Model

## 1. Threading & Pinning Discipline

- **Single-Owner `FuelScheduler`:** Every `FuelScheduler` instance is strictly owned by a single pinned thread (a `WorkerPool` lane, a backup worker lane, or a scan executor). It contains **zero atomics and zero mutexes**, eliminating all cross-core synchronization overhead on task transitions.
- **Lock-Free SPSC Rings (`WorkerPool`):** Communication between the coordinator and each pinned worker thread uses bounded single-producer/single-consumer rings (`req_ring`, `resp_ring`, `free_ring`) plus `IsolatedWorkerArena` chunk slots guarded by MMU guard pages.
- **Explicit Core Re-Pinning on Scoped Parallelism (`parallel.rs`):** Child threads spawned in `std::thread::scope` inherit the parent thread's single-core affinity mask on Linux; `parallel.rs` explicitly re-pins child workers across boot-probed `logical_cpus` to guarantee true N-core parallelism.

## 2. Fairness & Scheduling Invariants

1. **OLTP Preemption:** High-priority tasks (`TASK_FLAG_HIGH_PRIORITY = 1`) always preempt background/batch tasks (`flags & 1 == 0`) while `high_streak < anti_starve_limit`.
2. **Anti-Starvation Guarantee:** Once `high_streak >= anti_starve_limit` (default `16`) and at least one low-priority task is ready, the scheduler deterministically dispatches one low-priority quantum and resets `high_streak = 0`.
3. **Zero Head-of-Line Blocking in `WorkerPool`:** If a queued job is paused due to exhausted downstream credits (`try_dec_credit == false`), `worker_loop` yields it and steps up to `sched.len()` remaining jobs in the same cycle before parking.
4. **Bounds & Memory Safety:**
   - All `FuelScheduler` slot lookups use checked `.get()`/`.get_mut()` returning gracefully without panicking.
   - `try_jit_filter` verifies every column slice length (`>= batch.row_count`), every non-null `NullMask` word capacity (`words.len() * 64 >= batch.row_count`), and `sel_scratch.len() >= count` before invoking the `unsafe extern "C"` JIT entry point.
   - `IsolatedWorkerArena` places `PROT_NONE` guard pages around scratch/chunk buffers to turn any stray overrun into an immediate deterministic fault.
