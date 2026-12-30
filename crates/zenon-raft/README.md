# `zenon-raft`

Pure sans-I/O Multi-Raft consensus, cluster metadata state machine, shard placement, and pipelined live replica synchronization for Zenon.

> All network sockets, mTLS/`kTLS` peering (`CorePeerMesh`), `ZCLU` wire framing, and RoCE/RDMA offload live in [`zenon-transport::peer`](../zenon-transport/README.md), keeping `zenon-raft` free of OS socket, TLS, and `libc` dependencies.

## Scope & Responsibilities

- **Topology & Routing (`mode.rs`, `snapshot.rs`):** Defines `TopologyMode` (`Standalone`, `LocalAsync`, `Quorum`), `FailureDomain`, `NodeInfo`, `TabletTopology`, `NamespaceTopology`, lock-free `ArcSwap`-backed `TopologyWatch`, and zero-allocation binary-searched `TopologySnapshot::route_key`.
- **Multi-Raft Consensus (`raft/`):** Single-core `MultiRaftCore` managing per-tablet Raft groups inside a dense `TabletSlab` with a 64-bit active-tablet bitmap (`Quiescent Raft`), Pre-Vote, Hot-Standby fast failover, Joint Consensus membership changes, Leader Lease / ReadIndex, Cold-PAX `InstallSnapshot`, zero-JSON L4 binary Raft/ConfChange wire codec (`wire.rs`), and v2 WAL hard-state persistence (`snapshot_index`, `snapshot_term`, `current_term`, `voted_for`, `last_log_index`, `WAL_TAG_CONF_BIN = 6`).
- **Meta-Raft & Placement (`placement/`):** Replicated cluster catalog state machine (`MetaState` on `META_TABLET_ID = TabletId(0)`) with L4 binary `MetaCommand` codec (`codec.rs`) and batch-atomic snapshot compilation, plus failure-domain-aware `PlacementDriver` for namespace shard allocation, Hot-Standby election, and multi-step rebalancing plans.
- **Live Sync & Auto-Heal (`sync/`):** 3-phase pipelined replica catch-up (`ColdPax` → `HotSnapshot` → `WalDelta` → `CutoverReady`) over a 64B cache-aligned `SyncWindow` with wrapping `u32` credit flow control, bounded receiver buffers, monotonic phase enforcement, `PeerHealthTable`, and `AutoHealDriver`.

## Crate Layout

```text
crates/zenon-raft/src/
├── lib.rs                 # Public facade and re-exports
├── mode.rs                # FailureDomain, TopologyMode, ReplicaDesc, TabletTopology (re-exports NodeId)
├── snapshot.rs            # TopologySnapshot (dense route table) & ArcSwap TopologyWatch
├── placement/
│   ├── mod.rs
│   ├── codec.rs           # L4 binary MetaCommand codec (OOM-guarded, zero JSON)
│   ├── meta_state.rs      # MetaCommand, MetaState, batch-atomic apply_committed_meta_raft
│   └── driver.rs          # PlacementDriver, RebalancePlan, RebalanceStep
├── raft/
│   ├── mod.rs             # MultiRaftCore orchestration, register/tick/step
│   ├── wire.rs            # L4 binary RaftMessage & ConfChange codec (13 opcodes, OOM-guarded)
│   ├── state.rs           # RaftConfig, RaftMessage, TabletRaftGroup, PeerProgress
│   ├── slab.rs            # Dense TabletSlab + 64-bit active_bits bitmap
│   ├── election.rs        # Pre-Vote, Vote, Lease validation, Leader Transfer
│   ├── replication.rs     # Propose, AppendEntries, CoalescedHeartbeat, conflict rollback
│   ├── read_index.rs      # Lease fast-path & quorum ReadIndex probes
│   ├── snapshot.rs        # Cold-PAX InstallSnapshot & page packing
│   ├── meta_tablet.rs     # Joint consensus membership transitions & stack quorum_value
│   └── wal_io.rs          # Hard-state v1/v2 WAL persistence & contiguous recovery
└── sync/
    ├── mod.rs
    ├── protocol.rs        # 48B SyncChunkHeader, 24B SyncCreditPayload, verified CRC32C
    ├── ring.rs            # 64B cache-aligned SyncWindow (wrapping u32 flow control)
    ├── engine.rs          # LiveSyncSender & bounded LiveSyncReceiver state machines
    └── heal.rs            # 32B PeerHealthEntry, PeerHealthTable, AutoHealDriver
```

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Sans-I/O state-machine architecture, memory layouts, and safety invariants.
- [THREAD_MODEL.md](THREAD_MODEL.md) — Single-owner consensus loop and wait-free `ArcSwap` snapshot publication.
