# Phase 3 RFC — `zenon-pool` & Uniform 32 KiB L4 Chunked Execution

Architectural blueprint for **Phase 3 (`zenon-pool`)**, modeled directly on the hardware-mechanical design of `velda-connection-pool` and unified with Zenon's isolated per-core worker & chunked L4 transport strategy. *(Config file parsing and Native Binary Wire for `velda-pack` remain deferred to subsequent phases.)*

---

## 1. Core Mechanics Adapted from `velda-connection-pool`

1. **Compact 24-Byte POD Key (`ZenonPoolKey`, `#[repr(C)]`, align 8, 0 `String` allocs):**
   ```rust
   #[repr(C)]
   pub struct ZenonPoolKey {
       pub node_id: u32,
       pub core_id: u16,
       pub role: u8,       // Leader / Voter / Learner
       pub pool_mode: u8,  // Transaction / Session / Statement
       pub tenant_id: u32,
       pub db_id: u32,
       pub topology_epoch: u64,
   }
   ```
2. **Contiguous `PageAlignedSlab<T>`** (4096B / HugePage-backed) eliminating pointer chasing.
3. **Per-Core `CoreLane` / `CorePool` with `ready_mask: u64`:** Frontline `acquire()` executes in `< 10 ns` via single `tzcnt` (`ready_mask.trailing_zeros()`), with `#[repr(align(64))]` `LaneMetrics` and zero coordination / zero task spawning on hot paths. Shadow `SCHED_IDLE` worker owns prewarm, idle eviction, `max_lifetime` rotation, and health sweeps.
4. **64-Byte Aligned `MuxBitmap`** (`conn_avail_mask`, `conn_present_mask`, `conn_goaway_mask`, `stream_free_masks[64]`) for multiplexed inter-node peer connections (`zenon-topology`) and future Native Binary Wire.
5. **Transaction-Safe RAII Leases (`TxLease`, `SessionLease`, `PeerStreamLease`):** If a client disconnects mid-transaction (`InTx`), `Drop` marks the backend slot poisoned/draining so dirty transaction state is never returned to `ready_mask` or leaked across tenants.
6. **Topology-Aware Proactive Draining:** Subscribes to `zenon_topology::TopologyWatch` — on Leader failover or `TransferLeader`, immediately sets `conn_goaway_mask` on stale-node slots and triggers shadow prewarm to the new Leader.

---

## 2. Isolated Per-Core Workers & Uniform 32 KiB L4 Chunked Streaming

1. **Pre-Warmed Isolated Worker Slabs:** Each CPU core owns an isolated memory arena (with guard-page separation), preventing cross-worker / cross-tenant memory leaks and eliminating shared-heap contention.
2. **Planner Scatter / SPSC Ring / Gather:** Planner splits queries into compact descriptors pushed into per-core `req_ring[core_id]` (SPSC); workers execute strictly inside their isolated slabs and return chunk slot descriptors via `resp_ring[core_id]`.
3. **Uniform 32 KiB Fixed Chunk Protocol (Single Branchless Path):**
   - Every response (from a 1-row OLTP lookup to a 1M-row scan) uses ONE uniform **32 KiB max chunk frame** (`16B` header: `magic | req_id | chunk_seq | flags | payload_len | crc32c`), terminated cleanly by `EOS_OK` or `EOS_ABORT` trailer signal (no `< 4 KiB` vs `4–64 KiB` protocol split).
4. **`SEND_ZC` Slot Ownership Transfer:** Chunks live in fixed `32 KiB` registered `io_uring` buffer slots; ownership transfers Worker → `resp_ring` → `IORING_OP_SEND_ZC` → recycled to Worker's `free_ring` **only after `IORING_CQE_F_NOTIF`**.
5. **Credit-Based Backpressure & Anti-HoL Scheduling:**
   - Bounded `K = 4..8` in-flight chunk credits per `req_id` prevent OOM under slow clients (worker parks when credits reach 0).
   - **Priority Lane + Deficit Round-Robin (DRR)** lets single-chunk OLTP responses preempt heavy chunk streams within 1 chunk (`32 KiB`), preventing Head-of-Line blocking, while `LIMIT N` triggers an atomic `cancel_flag` to stop all workers immediately.
