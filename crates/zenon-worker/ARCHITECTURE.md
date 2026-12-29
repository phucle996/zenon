# `zenon-worker` Architecture

## 1. Cooperative `FuelScheduler` & 3-Tier Cache Prefetch Architecture

```mermaid
flowchart TD
    Enq["enqueue(plan_slot, sub_idx, &SubTaskDesc)"]
    Prio{"flags & 1"}
    R1["ring[1]: High Priority\n(OLTP Point Lookup / Index / DML)"]
    R0["ring[0]: Low Priority\n(Heavy Scan / Join / Backup)"]
    Pick["pick_prio() — Branchless ASM\n(anti_starve_limit = 16)"]
    Peek["peek_next_ready()"]
    PF1["prefetcht0 -> L1d\nnext FuelTaskSlot & SubTaskDesc"]
    PF3["prefetcht2 -> L3 / LLC\nnext yielded work_ptr"]
    Step["Execute Slot (quantum fuel)"]
    Done["Completed -> free_head"]
    Yield["Yielded -> save cursor & work_ptr\nre-push ring[flags & 1]"]

    Enq --> Prio
    Prio -->|1| R1
    Prio -->|0| R0
    R1 --> Pick
    R0 --> Pick
    Pick --> Peek
    Peek --> PF1
    Peek --> PF3
    Pick --> Step
    Step -->|Completed| Done
    Step -->|Yielded| Yield
    Yield --> Prio
```

## 2. Exact 64-Byte Cache-Line Layouts (ASCII)

```text
FuelScheduler (64 bytes = 1 exact cache line, #[repr(C)])
 0                   24         32         40        48        52        56        60      64
+-------------------+----------+----------+---------+---------+---------+---------+-------+
| slots: Vec<Slot>  |ring_head |ring_tail |ring_len |free_head|quantum  |anti_stv |hi_strk|
| (ptr, cap, len)   | [u32; 2] | [u32; 2] | [u32;2] | (u32)   | (u32)   | (u32)   | (u32) |
+-------------------+----------+----------+---------+---------+---------+---------+-------+

FuelTaskSlot (64 bytes = 1 exact cache line, #[repr(C, align(64))])
 0        8        16         24         32        36       40        44        48      52    55   64
+--------+--------+----------+----------+---------+--------+---------+---------+-------+-----+----+
|task_id | cursor |target_len| work_ptr |plan_slot|sub_idx |fuel_rem |fuel_spnt|next_in|k/f/s|pad |
| (u64)  | (u64)  |  (u64)   | (usize)  | (u32)   | (u32)  | (u32)   | (u32)   | ring  |3x u8| 9B |
+--------+--------+----------+----------+---------+--------+---------+---------+-------+-----+----+

3-Tier Cache Placement Policy (Owned Locally by Execution Loop)
  [ L1d (32-48 KiB) ] ◄── prefetcht0: next FuelTaskSlot (64B) + SubTaskDesc (64B) + hot LUTs
  [ L2  (256K-1MiB) ] ◄── L1 miss buffer + FuelScheduler state + flat hash/agg slabs
  [ L3 / LLC        ] ◄── prefetcht2: next yielded task's work_ptr (chunk / scan cursor state)
```

## 3. SQL Vectorized Filter & `WorkerPool` Pipeline

```mermaid
flowchart LR
    Plan["CompiledPlan\n(plan + jit_filter)"]
    Scan["exec_parallel_table_scan\n(Single or FuelScheduler Partition Cursors)"]
    Batch["VectorBatch\n(ColumnVector + NullMask)"]
    JIT{"jit_filter\neligible?"}
    Native["try_jit_filter\n(1 native x86_64/arm64 call)"]
    SIMD["try_simd_i64_filter\n(AVX2 / scalar)"]
    Eval["eval_pred\n(SQL 3-valued / overflow fallback)"]
    Proj["project_batch_into\n(output rows)"]

    Plan --> Scan --> Batch --> JIT
    JIT -->|Yes| Native
    Native -->|count != usize::MAX| Proj
    Native -->|Overflow / bailout| Eval
    JIT -->|No| SIMD
    SIMD -->|Matched| Proj
    SIMD -->|Compound| Eval --> Proj
```

- **Release ASM Audit (Gate 3):** Verified `shl reg, 6` 64-byte slot strides, `prefetcht0` + `prefetcht2` emission across `backup`/`restore`/`verify`/`worker_loop`, branchless priority selection, **0 `div`/`idiv`**, and **0 `panic_bounds_check`** in `FuelScheduler`.
- **`WorkerPool` (`runtime.rs`):** Unified on `FuelScheduler` + lean `WorkerTask` (dropped legacy `ScatterTask`), driving `IsolatedWorkerArena` (MMU `PROT_NONE` guard pages) and 32 KiB credit-controlled DRR chunks.
