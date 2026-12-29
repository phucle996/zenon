# `zenon-planner` Architecture

## 1. Three-Stage Compiler Pipeline

```mermaid
flowchart TD
    Raw["SQL Text / BackupTaskInput"]
    Cache{"PlanCache\n(16B RawIdxSlot Hash Table)"}

    subgraph Stage1["Stage 1: sql/ (Frontend)"]
        Lex["Lexer\n(119-Keyword LUT)"]
        Parse["Recursive-Descent Parser\n(query.rs + ddl.rs)"]
    end

    subgraph Stage2["Stage 2: plan/ (Planner & Optimizer)"]
        Bind["Semantic Bind\n(bind.rs + subquery.rs + dml.rs)"]
        Opt["Logical & Physical Optimizer\n(optimize.rs + wcte.rs)"]
        Pipe["Lowering\n(pipeline.rs + backup.rs -> SubTaskDesc)"]
    end

    subgraph Stage3["Stage 3: jit/ (Native Codegen Backend)"]
        ISA["zenon_core::cached_cpu_isa()\n(CpuArch + CpuIsaLevel)"]
        X64["jit/x86_64.rs\n(System V AMD64, V1..V4)"]
        A64["jit/aarch64.rs\n(AAPCS64 Linux / macOS MAP_JIT)"]
    end

    Out["Arc<CompiledPlan>\n(plan + batch_pipeline + jit_filter + sub_task)"]

    Raw --> Cache
    Cache -->|Raw / Canon Hit| Out
    Cache -->|Miss| Lex --> Parse --> Bind --> Opt --> Pipe --> ISA
    ISA -->|X86_64| X64 --> Out
    ISA -->|Aarch64| A64 --> Out
    ISA -->|Generic/Unknown| Out
```

## 2. Unified Plan & Cache Memory Layout (ASCII)

```text
PlanCache Raw SQL Lookup (Zero-Alloc Fast Path)
  raw_idx_table: Vec<RawIdxSlot> (16 bytes, #[repr(C, align(16))])
   0        4        8         12       14       16
  +--------+--------+---------+--------+--------+
  | hash   | ns_id  | sql_off | sql_len|slot_idx| ──► raw_sql_blob[off..off+len]
  | (u32)  | (u32)  | (u32)   | (u16)  | (u16)  |     ──► slots[slot_idx] -> Arc<CompiledPlan>
  +--------+--------+---------+--------+--------+

CompiledPlan (Single Unified Output Type)
  +-------------------------------------------------------------------+
  | fingerprint: String        | schema_epoch: u64 | can_stream: bool |
  | plan: PhysicalPlan         | output_cols: Vec<OutputCol>          |
  | batch_pipeline: Option<BatchPipelinePlan>                         |
  | jit_filter: Option<Arc<CompiledFilterJit>>  (W^X native code)     |
  | sub_task: SubTaskDesc (64B, align 64; flags bit 0 = OLTP prio)    |
  +-------------------------------------------------------------------+

SubTaskDesc (64 bytes = 1 cache line, shared across SQL & Backup)
   0         8         16        24        32      36      40        44          56    60   64
  +---------+---------+---------+---------+-------+-------+---------+-----------+-----+----+
  | task_id | offset  | arg0    | arg1    |sub_id | ns_id |fuel_cost|payload/src|part |flg |
  +---------+---------+---------+---------+-------+-------+---------+-----------+-----+----+
                                                                              bit0=High/Low
```

## 3. Multi-Architecture Micro-JIT Pipeline (`jit/`)

```text
VectorBatch (up to 4,096 rows) ──► 1 Native Call: JitFilterFn(...)
  Registers:
    x86_64: rdi=col_ptrs, rsi=null_ptrs, rdx=row_count, rcx=in_sel, r8=out_sel, r9=params
    arm64:  x0=col_ptrs,  x1=null_ptrs,  x2=row_count,  x3=in_sel,  x4=out_sel, x5=params

  Fixed Stack Temp Frame (16 x i64 = 128B, SP invariant across loop):
    [sp + 0] .. [sp + 120]  (no dynamic push/pop -> overflow bailout always clean)

  Per-Row Loop:
    1. row_idx = in_sel ? in_sel[i] : i
    2. Null-rejecting check: if null_ptrs[slot] != NULL -> bt/tbnz bit(row_idx) -> skip
    3. Evaluate AST directly in registers (add/sub/imul/neg + hardware JO / B.VS overflow)
    4. Pass -> out_sel[out_count++] = row_idx
    5. Return rax/x0 = out_count  (or usize::MAX on hardware signed overflow -> eval_pred)
```

## 4. ISA-Gated Dispatch (`zenon-core::CpuIsaLevel`)

| `CpuIsaLevel` | Target Hardware | Permitted Codegen |
| :--- | :--- | :--- |
| `X86_64V1` .. `X86_64V4` | x86-64 CPUs (baseline through AVX-512) | `jit/x86_64.rs` (baseline V1 core ops, higher ops gated by `isa.level`) |
| `Arm64V8`, `Arm64V82` | Linux ARM64 (Graviton) & macOS Apple Silicon (M1–M4) | `jit/aarch64.rs` (32-bit AAPCS64, Linux `mprotect`+icache / macOS `MAP_JIT`) |
| `Generic` / `Unknown` | Other architectures | Returns `None` → transparent portable fallback in `zenon-worker` |
