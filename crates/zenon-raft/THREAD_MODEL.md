# `zenon-raft` Thread Model

## Ownership & Concurrency Model

`zenon-raft` is strictly single-owner on the consensus core with lock-free read-only snapshot publication to data-plane query cores:

```text
+--------------------------------------------+        ArcSwap::store()        +-----------------------------+
|         Raft / Cluster Control Core        | -----------------------------> |  TopologyWatch (ArcSwap)    |
|  - MultiRaftCore (no locks / no atomics)   |                                +--------------+--------------+
|  - MetaState + PlacementDriver             |                                               | lock-free load()
|  - LiveSyncSender / LiveSyncReceiver       |                                               v
|  - PeerHealthTable + AutoHealDriver        |                                +-----------------------------+
+--------------------------------------------+                                | Worker / Ingress Cores 0..N |
          ^                                                                   |  - TopologySnapshot::       |
          | ZCLU frames (sans-I/O)                                            |    route_key() (read-only)  |
          v                                                                   +-----------------------------+
+--------------------------------------------+
|   zenon-transport::peer (CorePeerMesh)     |
+--------------------------------------------+
```

### 1. Control-Loop Ownership (Zero Locks, Zero Atomics)

- **`MultiRaftCore` & `TabletSlab`:** Driven synchronously by `tick(now_ns)`, `step(now_ns, from, msg)`, `propose*()`, `persist_ready_entries(wal, sync)`, and `drain_committed(tablet_id)`.
- **`MetaState`:** Mutated solely when draining committed `META_TABLET_ID` entries.
- **`LiveSyncSender`, `LiveSyncReceiver`, `PeerHealthTable`, `AutoHealDriver`:** Driven synchronously from the same loop as peer frames arrive and timers advance.

### 2. Data-Plane Query Cores (Wait-Free Read-Only Snapshots)

- **`TopologyWatch`:** Wraps `ArcSwap<TopologySnapshot>`. Publishing a new epoch is an atomic pointer swap performed at most once per `apply_committed_meta_raft` batch.
- **`TopologySnapshot`:** Immutable once built. Worker cores acquire a guard via `watch.load()` and perform zero-allocation binary searches (`route_key`, `route_namespace_shard`) entirely from L1/L2 cache with zero cross-core lock contention.

### 3. Crash-Safe WAL Persistence Ordering

- `persist_ready_entries` buffers WAL log records and v2 hard-state records, executes a single `wal.flush_group_commit(sync)`, and updates `persisted_index`/`persisted_term`/`persisted_voted_for`/`persisted_snapshot_*` only after the flush succeeds (discarding pending WAL records on error).
