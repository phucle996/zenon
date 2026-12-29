# zenon-core — Threading & Concurrency Model

## 1. Lock-Free Primitives & Memory Ordering Proofs

### 1.1 `SpscRing<T>` (`src/mem/spsc.rs`)

- **Ownership Contract:** Exactly one producer thread calls `try_push(&self)` and exactly one consumer thread calls `try_pop(&self)`.
- **Producer Invariant:**
  - `prod.cached_head` is monotonically non-decreasing and satisfies `prod.cached_head <= cons.head` (modulo `usize::MAX + 1`).
  - If `tail.wrapping_sub(prod.cached_head) < cap`, then `tail.wrapping_sub(cons.head) < cap` holds strictly; the slot `tail & mask` is guaranteed free.
  - Otherwise, `try_push` refreshes `prod.cached_head` via `cons.head.load(Ordering::Acquire)` (synchronizing with the consumer's `Release` after `assume_init_read`).
  - Writing `(*slot.get()).write(val)` happens strictly before `prod.tail.store(tail + 1, Ordering::Release)`.
- **Consumer Invariant:**
  - `cons.cached_tail <= prod.tail` holds strictly and was obtained via `prod.tail.load(Ordering::Acquire)`, so every slot in `[head, cons.cached_tail)` already happened-before the consumer.
  - Only when `head == cons.cached_tail` does `try_pop` execute `prod.tail.load(Ordering::Acquire)` to pull a fresh batch window.
  - Reading `assume_init_read()` happens strictly before `cons.head.store(head + 1, Ordering::Release)`.
- **No False Sharing:** `ProducerLine` and `ConsumerLine` are each `#[repr(C, align(64))]` (verified by compile-time `assert!(size_of == 64)`), isolating producer and consumer writes onto disjoint cache lines.

### 1.2 `SnowflakeGen` (`src/datum/auto_id.rs`)

- Lock-free single-`AtomicU64` CAS loop (`compare_exchange_weak` with `AcqRel`/`Relaxed`) packing `(timestamp_ms << 22) | (node_id << 12) | seq`.
- Immune to wall-clock rollback: if `now_ms < last_ts`, `SnowflakeGen` stays pinned at `last_ts` and increments `seq` (advancing `last_ts + 1` on 4096-sequence overflow), guaranteeing strict monotonic uniqueness across all threads.

### 1.3 One-Shot Hardware SOT (`src/sys/probe/`)

- `bootstrap_probe()` and `cached_cpu_isa()` initialize via `std::sync::OnceLock` once at boot; all subsequent reads are lock-free immutable borrows with zero runtime mutation.

---

## 2. Static-Dispatch I/O Contract (`src/sys/io_traits.rs`)

`BlockIo`, `Clock`, `Rng`, and `StorageEnv` use **compile-time generic monomorphization (`<E: StorageEnv>`)** rather than `dyn` trait objects:

- `zenond` selects `LinuxIoUringEnv` vs. `LinuxPosixEnv` once at writer-core startup (`run_writer_core`) and enters `run_writer_core_typed::<E>`.
- All hot-path WAL/storage I/O calls compile to direct static calls with zero vtable indirection and zero per-write `if io_uring` branches.
- `zenon-sim` plugs in `SimulatedEnv` at compile time for deterministic single-seed fault injection.

---

## 3. Thread Pinning & Priority (`src/sys/thread.rs`)

- `configure_frontline_thread(core)`: pins the calling thread via `libc::sched_setaffinity`.
- `configure_logistics_thread(core)`: pins the calling thread and applies `SCHED_IDLE` + `IOPRIO_CLASS_IDLE` so background maintenance never starves frontline OLTP threads.
