# `zenon-pool` Architecture

## 1. Two-Category Separation & 3-Tier SoA Connection Architecture

```mermaid
flowchart TD
    subgraph PoolCrate["zenon-pool (2 Connection Categories Only)"]
        BM["bitmask.rs\nConnBitmask (L1d multi-u64, bit 0 = Cluster)\nCoreLoadBalancer (64B-isolated per-core counts)"]
        Cluster["cluster/\nZenonPoolKey (24B) + ZenonPoolManager\nMultiplexedPool (MuxBitmap 64x64)"]
        Ingress["ingress/\nCorePool / CoreLane (tzcnt)\nTxLease & PeerStreamLease"]
    end

    subgraph ServerCore["Frontline Core (zenon-server / NativeConnSlab)"]
        L1["L1d (Permanent Hot)\nConnBitmask: 128 B / 1,024 conns"]
        Handle["4B ConnHandle\n(index: u16 + generation: u16)"]
        L2["L2 (Event-Driven Only)\nPollMeta: 16 B / conn"]
        Cold1Hz["L2/L3 (Cold 1Hz Zombie Sweep)\nlast_io_ds: Vec<u32> (4 B / conn)"]
        Session["L3 / RAM (Active I/O)\nNativeConn (192 B) + Box<NativeConnCold>"]
    end

    BM --> L1
    L1 --> Handle --> L2 --> Session
    L1 --> Cold1Hz
    Cluster -.->|Outbound node-to-node| ServerCore
    Ingress -.->|Outbound client pool| ServerCore
```

## 2. Silicon Bitmask, Handle & Cache-Line Layouts (ASCII)

```text
ConnBitmask on Each Frontline Core (#[repr(C, align(64))])
  Default: 1,024 conns = 16 x u64 = 128 bytes (2 L1d cache lines, < 0.4% L1d)
  Hard cap: 4,096 conns = 64 x u64 = 512 bytes (8 L1d cache lines)

  words[0]:  bit 63 ... bit 3  bit 2  bit 1  [ bit 0 ]
            +----------+------+------+------+---------+
            | Ingress  | Ing  | Ing  | Ing  | CLUSTER | ◄── Permanently reserved!
            | slots    | #3   | #2   | #1   | slot 0  |     alloc_ingress_slot() skips bit 0
            +----------+------+------+------+---------+
  words[1..W-1]: bits 64..max_slots-1 (all Ingress client slots; alloc via tzcnt)

ConnHandle (4 bytes = 32 bits, #[repr(C)])
  +------------------+------------------+
  | index: u16 (2B)  | gen: u16 (2B)    | ──► embedded in epoll/io_uring 64-bit user_data
  +------------------+------------------+

ZenonPoolKey (24 bytes = 3 x u64, #[repr(C)] — NO PoolMode, NO db_id)
   0         4         8              12        14     15    16                  24
  +---------+---------+--------------+---------+------+-----+-------------------+
  | node_id | ns_id   |identity_epoch| core_id | role | pad | topology_epoch    |
  | (u32)   | (u32)   |    (u32)     |  (u16)  | (u8) |(u8) |      (u64)        |
  +---------+---------+--------------+---------+------+-----+-------------------+

CoreLoadBalancer (Zero False Sharing — 1 cache line per core)
  Core 0: [ active: AtomicU32 | 60B pad ] (64B, align 64)
  Core 1: [ active: AtomicU32 | 60B pad ] (64B, align 64)
  ...
  Core N: [ active: AtomicU32 | 60B pad ] (64B, align 64)

MuxBitmap (cluster/mux.rs — 576 bytes, #[repr(C, align(64))])
  Cache line 0 (64B): [ conn_avail_mask | conn_present_mask | conn_goaway_mask | 40B pad ]
  Cache lines 1..8:   [ stream_free_masks[0..63]: 64 x AtomicU64 (64 streams per conn) ]
```

## 3. 15-Second Zombie Reaper Flow

- Every socket transfer of `> 0` bytes (`read_native_io`, `flush_native_conn`, `io_uring` `RECV`/`SEND`, including `NativeOp::Ping`) stamps `last_io_ds[slot] = monotonic_ds()`.
- Every tick interval (`<= 500ms`), `sweep_zombie_conns` iterates only set bits `slot >= 1` via `word &= word - 1`, compares `now_ds - last_io_ds[slot] >= 150` (`15s`), and immediately closes silent zombie sockets without pulling `PollMeta` or `NativeConn` of healthy connections into L1d.
