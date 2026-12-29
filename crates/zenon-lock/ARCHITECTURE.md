# `zenon-lock` Architecture

## 1. Design Principles

- **Zero `HashMap` / Zero Heap-Hopping:** Every lock table is backed by a contiguous slab array and a flat open-addressed LUT indexed by `u32` slot offsets.
- **64-Byte Cache-Line Discipline:** Hot lock slots (`RowSlot`, `AdvisorySlot`) are `#[repr(C, align(64))]` (`size_of == 64`), ensuring a single lock acquisition touches at most one cache line for slot state and avoids false sharing.
- **Fast-Path Metadata Gate (`RowMetaFlags`):** Each table row header carries lock-state bits (`ROW_FLAG_LOCK_EX`, `ROW_FLAG_LOCK_SH`, `ROW_FLAG_HAS_WAITERS`) in `zenon-core`. Uncontended reads/writes inspect the row bit and bypass `zenon-lock` completely.

## 2. System & Contention Architecture

```mermaid
flowchart TD
    Req["SQL / DML / RowLock Request"]
    Gate{"RowMetaFlags\nlock bits == 0?"}
    Fast["Zero-Lock Fast Path\n(0 table lookups)"]
    Mgr["LockManager\n(Active Namespace Registry)"]
    RowTbl["RowLockTable\n(Contiguous LUT + 64B RowSlot Slab)"]
    AdvTbl["AdvisoryLockTable\n(Contiguous LUT + 64B AdvisorySlot Slab)"]
    Conflict{"Lock Conflict?"}
    Grant["Grant & Set RowMetaFlags"]
    Policy{"Lock Policy"}
    NoWait["Return LockConflict"]
    Skip["Skip Row"]
    WFG["WaitForGraph\n(Iterative DFS Cycle Check)"]
    Queue["Enqueue FIFO Waiter"]
    Deadlock["Reject: ZenonError::Deadlock"]

    Req --> Gate
    Gate -->|Yes & uncontended| Fast
    Gate -->|No or FOR UPDATE/SHARE| Mgr
    Mgr --> RowTbl
    Mgr --> AdvTbl
    RowTbl --> Conflict
    AdvTbl --> Conflict
    Conflict -->|No| Grant
    Conflict -->|Yes| Policy
    Policy -->|NOWAIT| NoWait
    Policy -->|SKIP LOCKED| Skip
    Policy -->|WAIT| WFG
    WFG -->|Acyclic| Queue
    WFG -->|Cycle| Deadlock
```

## 3. Silicon Memory & Cache-Line Layout (ASCII)

```text
LockManager
 └── active_ns[ns_id] ──► NsLockArena (allocated ONLY while Active; freed on Hibernate)
       ├── Open-Addressed LUT (contiguous u32 slot indices, linear probe in L1d/L2)
       │    [ slot_idx | slot_idx | EMPTY | slot_idx | ... ]
       │
       ├── RowSlot Slab (64 bytes = 1 exact cache line, align(64))
       │    0                   16        24        32        40        48        64
       │    +-------------------+---------+---------+---------+---------+---------+
       │    | pk_inline: u128   | tbl/hash| owner   | waiter  | mode/   | pad/aux |
       │    | (INT64/UUID/ULID) |  (u64)  | TxId    | head    | refcnt  |         |
       │    +-------------------+---------+---------+---------+---------+---------+
       │
       └── AdvisorySlot Slab (64 bytes = 1 exact cache line, align(64))
            0         8         16        24        32        40                  64
            +---------+---------+---------+---------+---------+-------------------+
            | key:u64 | owner   | waiter  | mode/   | next    | padding           |
            | direct  | TxId    | head    | refcnt  | free    |                   |
            +---------+---------+---------+---------+---------+-------------------+
```

## 4. Cache Hierarchy Placement

| Tier | Structure | Size / Alignment | Purpose |
| :--- | :--- | :--- | :--- |
| **L1d** | Dense LUT probe bucket & `RowMetaFlags` | 64B line | Fast conflict probe & uncontended fast-path bypass |
| **L2** | `RowSlot` (`pk_inline: u128`, `table_id`, `owner`, `mode`, `waiter_head`) | 64B (`align(64)`) | Contiguous per-row lock state without heap PK copies |
| **L2** | `AdvisorySlot` (`key: u64`, `owner`, `mode`, `refcount`) | 64B (`align(64)`) | Direct integer-keyed advisory lock state |
| **L2/L3** | `NsLockArena` (allocated only for `Active` namespaces) | Dynamic per NS | Freed completely on namespace hibernation |

## 5. Measured Performance (KVM Release)

- `row_int64` acquire + release: **~62.3 ns/op**
- `row_uuid16` acquire + release: **~60.3 ns/op**
- `adv_u64` acquire + release: **~46.4 ns/op**
