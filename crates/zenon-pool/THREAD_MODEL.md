# `zenon-pool` Thread, Contention & Lifecycle Model

## 1. Per-Core Isolation & Contention Avoidance

- **Single-Owner `ConnBitmask`:** Owned exclusively by one frontline worker core (`NativeConnSlab`) with zero locks and zero atomics.
- **Zero False Sharing (`CoreLoadBalancer`):** Each core's active connection count occupies its own 64-byte `CoreLoadSlot` (`#[repr(align(64))]`) updated with `Ordering::Relaxed`, preventing cache-line ping-pong across cores during connection bursts.
- **Per-Lane `CorePool` & `MultiplexedPool`:** Partitioned by `lane_id` (`current_thread_lane()` or `select_least_loaded_lane()`) so normal acquire/release stays strictly core-local.
- **Lock-Free Stream Multiplexing (`MuxBitmap`):** Stream slot acquisition and release use `fetch_and` / `fetch_or` (`AcqRel`) on `stream_free_masks[conn_idx]`. Draining connections (`conn_goaway_mask`) are reclaimed only when all 64 stream bits return to free, preventing use-after-free while live `PeerStreamLease` guards exist.

## 2. Lifecycle, Failover & Zombie Invariants

1. **Cluster Slot Protection (Bit 0):** `alloc_ingress_slot()` masks bit 0 as occupied (`words[0] | 1`) and `free_ingress_slot(0)` unconditionally returns `false`. No client churn or zombie sweep can ever evict or overwrite a core's cluster slot.
2. **15-Second Zombie Idle Timeout (`DEFAULT_CONN_IDLE_TIMEOUT_MS = 15_000`):**
   - `zenon-pool` (`PoolConfig::default()`), `zenon-server` (`ServerConfig::default()`), and `sdk/rust` (`IDLE_TIMEOUT_MS`) all enforce a uniform 15-second idle timeout.
   - In `zenon-server`, `last_io_ds[slot]` advances **only when `> 0` bytes are actually sent or received** on the socket (query, reply, or `NativeOp::Ping`).
   - Any ingress connection transferring 0 bytes for `>= 15s` is automatically closed by the core's bitmask reaper, releasing its slot in $O(1)$, detaching `StreamHub`, and aborting any dangling transactions. Clients wishing to keep idle connections alive must send at least one keepalive frame (`NativeOp::Ping`) within 15 seconds.
3. **Dirty/Poisoned Lease Guard (`TxLease` / `PeerStreamLease`):**
   - Dropping a `TxLease` while `in_tx`, `poisoned`, `draining`, `!is_healthy()`, `!is_tx_clean()`, or `!reset_session()` immediately closes the underlying resource instead of returning it to the idle pool.
4. **Proactive Failover & Identity Drain:**
   - `sync_topology(&TopologyWatch)` proactively drains all idle and multiplexed connections targeting dead nodes or demoted leaders on topology epoch advance.
   - `on_identity_epoch_change` immediately poisons idle connections for affected namespaces (or globally) upon RBAC/credential revocation.
