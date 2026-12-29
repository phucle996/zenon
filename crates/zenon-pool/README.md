# `zenon-pool`

Two-category connection management library strictly separated into **Cluster** (`cluster/`) and **Ingress** (`ingress/`) connections, featuring an L1d-resident multi-`u64` connection bitmask (`ConnBitmask`) with bit 0 permanently reserved for each core's cluster connection, per-core load balancing (`CoreLoadBalancer`), and a 15-second zombie idle timeout default.

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — `ConnBitmask` L1d layout (bit 0 = Cluster), 3-tier SoA separation in `zenon-server`, 24B `ZenonPoolKey` (zero `PoolMode`/`db_id`), and `MuxBitmap` lock-free multiplexing.
- [`THREAD_MODEL.md`](THREAD_MODEL.md) — Per-core lane ownership, 64B-isolated `CoreLoadBalancer`, RAII poisoned-drop guards, TopologyWatch failover draining, and the 15s zombie reaper invariants.

## Scope & Boundaries

- **Two Connection Types Only:** `cluster/` (node-to-node forwarding, replication, peer streams) and `ingress/` (client-to-core pools and leases).
- **Zero PgBouncer Legacy:** `PoolMode` (`Transaction`/`Session`/`Statement`), `db_id`, and `SessionLease` are permanently removed.

## Module Layout

```text
crates/zenon-pool/src/
├── lib.rs                 # Minimal public exports & 7 contract tests
├── bitmask.rs             # ConnBitmask (L1d multi-u64, bit 0 = Cluster) + CoreLoadBalancer
├── resource.rs            # PoolableResource trait
├── slab.rs                # 4 KiB PageAlignedSlab
├── cluster/               # [1] Intra-cluster connections (node <-> node)
│   ├── mod.rs             # ZenonPoolKey (24B), PoolConfig (15s idle), ZenonPoolManager
│   └── mux.rs             # MultiplexedPool & 64B-aligned MuxBitmap (64 conn x 64 stream)
└── ingress/               # [2] Client ingress connections (client <-> core)
    ├── mod.rs             # CorePool / CoreLane (tzcnt acquire, idle sweep)
    └── lease.rs           # TxLease & PeerStreamLease (RAII drop guards)
```

## Verification

```bash
cargo test -p zenon-pool
cargo test -p zenon-sim --test execution_dst
cargo test -p zenon-server --test e2e_native_wire
```
