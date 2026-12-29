# zenon-core — Architecture

## 1. Boundary & Layering Philosophy

`zenon-core` sits at the base of the 20-crate DAG with **only two dependencies (`libc`, `serde`)**. Subsystem-owned data structures live strictly in their owning crates to prevent a "god context":

```mermaid
flowchart TD
    Core["zenon-core (libc + serde)<br/>ids · error · lock · task · datum/ · record/ · algo/ · mem/ · sys/"]

    Core --> Storage["zenon-storage<br/>(owns HugeSlab, ZoneMap, PreAggregates, BloomFilter64)"]
    Core --> Planner["zenon-planner<br/>(owns sql/vocab.rs 119-keyword LUT)"]
    Core --> Box["zenon-box<br/>(owns BoxSchema, BoxRuleDef, BoxOpKind)"]
    Core --> Wal["zenon-wal<br/>(implements BlockIo: LinuxIoUringEnv / LinuxPosixEnv)"]
    Core --> Server["zenon-server<br/>(owns LogisticsTask, FrontlineLaneHandle, CoreTopologyPlan)"]
    Core --> Sim["zenon-sim<br/>(implements StorageEnv: SimulatedEnv)"]
```

---

## 2. Key Cache-Line & Memory Layouts

### 2.1 `SpscRing<T>` (Cached Head/Tail — Zero Cross-Core Ping-Pong)

```text
SpscRing<T>:
  +---------------------------------------------------------------+
  | mask: usize | buf: Box<[UnsafeCell<MaybeUninit<T>>]>          |  read-mostly
  +---------------------------------------------------------------+
  | ProducerLine (#[repr(C, align(64))], 64 bytes — producer L1d) |
  |   tail: AtomicUsize (8B) | cached_head: AtomicUsize (8B)      |
  +---------------------------------------------------------------+
  | ConsumerLine (#[repr(C, align(64))], 64 bytes — consumer L1d) |
  |   head: AtomicUsize (8B) | cached_tail: AtomicUsize (8B)      |
  +---------------------------------------------------------------+

Fast path (99%+ under batch load):
  - try_push() checks `tail - prod.cached_head < cap` -> 0 loads from ConsumerLine!
  - try_pop()  checks `head != cons.cached_tail`      -> 0 loads from ProducerLine!
  - Only when the local cached window empties/fills does either side execute one
    `Acquire` load from the peer cache line and refresh its local cached copy.
```

### 2.2 `SubTaskDesc` (64B) & `ShardLaneLut` (64B)

- `SubTaskDesc` (`src/task.rs`): exactly 64 bytes (`align(64)`) carrying the unified task descriptor handed from `zenon-planner` / `zenon-backup` into `zenon-worker`'s `FuelScheduler`.
- `ShardLaneLut` (`src/algo/hash.rs`): 64-byte aligned lookup table mapping up to `MAX_NAMESPACE_SHARDS` (64) shards to writer lanes with zero integer division (`map[shard & 63]`).

### 2.3 Boot-Probed Hardware SOT (`src/sys/probe/`)

- `bootstrap_probe()` runs **once** at process startup via `OnceLock`, probing:
  1. Linux kernel version & `io_uring` / `RWF_DSYNC` / `SEND_ZC` / `kTLS` capabilities (`kernel.rs`).
  2. CPU architecture (`CpuArch`), ISA tier (`CpuIsaLevel`), cache sizes, NUMA/SMT topology (`cpu.rs`).
  3. NIC / RDMA / XDP interfaces (`net.rs`).
- Consumers (`zenon-wal`, `zenon-server`, `zenon-planner/jit`) dispatch once on the immutable SOT and monomorphize (`StorageEnv`) for zero hot-path branching.

### 2.4 Single-Source Namespace Fanout (`src/sys/fs.rs`)

`namespace_fanout_bucket_asm(ns_id)` and `namespace_dir(base_dir, ns_id)` provide the single canonical 2-level hex directory layout shared by `zenon-storage`, `zenon-box`, and `zenon-backup`:

```text
<data_dir>/namespaces/{(ns_id >> 8) & 0xff:02x}/{ns_id & 0xff:02x}/ns_{ns_id:08x}/
```
