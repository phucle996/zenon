# `zenon-raft` Architecture

## System Overview

`zenon-raft` is a **pure sans-I/O** consensus and cluster state-machine crate: it consumes `RaftMessage` / `SyncChunk` payloads and emits `OutboundMsg` / encoded wire frames, while [`zenon-transport::peer`](../zenon-transport/ARCHITECTURE.md) handles all sockets, mTLS/`kTLS`, per-core lanes, and RDMA I/O.

```mermaid
flowchart LR
    subgraph Control["Control Plane & Placement"]
        PD["PlacementDriver"]
        MS["MetaState (Tablet 0)"]
        TW["TopologyWatch (ArcSwap)"]
    end

    subgraph Consensus["Multi-Raft State Machine (Sans-I/O)"]
        SLAB["TabletSlab + active_bits"]
        CORE["MultiRaftCore"]
        WAL["wal_io (CoreWal v2 HardState)"]
    end

    subgraph Sync["Live Sync & Auto-Heal (Sans-I/O)"]
        HEAL["PeerHealthTable / AutoHealDriver"]
        WIN["SyncWindow (64B)"]
        LS["LiveSyncSender / LiveSyncReceiver"]
    end

    EXT["zenon-transport::peer\n(CorePeerMesh + RDMA)"]

    PD --> MS
    MS -->|batch publish| TW
    CORE --> SLAB
    CORE <--> WAL
    CORE --> MS
    HEAL --> LS
    LS --> WIN
    CORE <-->|ZCLU Control Lane 0| EXT
    LS <-->|ZCLU Bulk Lane 1 / RDMA| EXT
```

## Memory & Wire Layouts

### 1. Active Tablet Bitmask (`raft/slab.rs`)

`TabletSlab` stores `TabletRaftGroup` slots contiguously and tracks non-standalone, non-quiescent tablets in a compact `Vec<u64>` bitmap. `MultiRaftCore::tick()` visits only active tablets via `trailing_zeros()` (`tzcnt`), skipping idle/quiescent tablets in $O(1)$ bit-scans.

```text
slots:       [ Some(T0), Some(T1), None, Some(T3), ... ]
active_bits: [ bit0=1 | bit1=0 (Quiescent) | bit2=0 (Free) | bit3=1 | ... ]
```

`active_bits` is synchronized strictly through `insert`, `remove`, `get_mut_wake`, `mark_active`, `mark_quiescent`, and `clear_active_bit`; maintenance reads/mutations (`get_mut`, `drain_committed`, `mark_recovered`) never spuriously wake quiescent tablets.

### 2. Raft WAL Hard-State v2 (`raft/wal_io.rs`)

Hard-state records are written under `tablet_id | (1 << 63)` (bit 63 is rejected for data tablets at `register_tablet`).

```text
Byte:   0      1..9     9       10..14     14..22          22..30           30..38
      +------+--------+-------+----------+---------------+----------------+----------------+
v2:   | 0x05 | term   | has_v | voted_for| last_log_index| snapshot_index | snapshot_term  |
      +------+--------+-------+----------+---------------+----------------+----------------+
      (38 bytes total; decoder remains backwards-compatible with 22-byte 0x04 v1 records)
```

Persisting `snapshot_index` and `snapshot_term` guarantees that after an `InstallSnapshot` followed by crash/restart, `recover_raft_state()` restores the snapshot floor first, replays WAL entries strictly from `snapshot_index + 1..=last_log_index`, and validates strict LSN contiguity so dense indexing `g.log[(lsn - snapshot_index) - 1]` cannot panic out-of-bounds.

### 3. Live Sync Headers & Flow-Control Window (`sync/`)

```text
SyncChunkHeader (48B, #[repr(C)], align 8):
  0..8   sync_id        | 8..16  tablet_id      | 16..24 base_lsn
  24..28 chunk_seq      | 28..32 total_chunks   | 32..36 payload_len
  36..40 payload_crc32c | 40..44 ns_id          | 44 phase | 45 flags | 46..48 _reserved

SyncWindow (64B, #[repr(C, align(64))]):
  0..8   bytes_sent     | 8..16  chunks_sent    | 16..20 next_seq | 20..24 acked_seq
  24..26 in_flight      | 26..28 window_cap     | 28..30 slot_mask | 30..32 _pad | 32..64 tail pad
```

- **Verified HW CRC boundary:** `decode_sync_chunk` always verifies software CRC32C. Skipping software CRC via `SYNC_FLAG_HW_CRC` requires callers to pass `hw_crc_verified = true` to `decode_sync_chunk_verified` only when `CorePeerMesh::is_peer_rdma_active(from)` is true.
- **Wrapping credit math:** `SyncWindow::on_credit` computes `adv = acked_seq.wrapping_sub(self.acked_seq) as i32` and advances by `min(adv, in_flight)`, preventing `u32::MAX -> 0` stalls.
- **Receiver hardening:** `LiveSyncReceiver` enforces monotonic phases (`ColdPax -> HotSnapshot -> WalDelta -> CutoverReady`), post-cutover idempotency (`if self.finished`), and a configurable `max_total_bytes` cap (default `512 MiB`).

## Key Safety & Performance Invariants

1. **L4 Binary Wire & WAL Codecs (`raft/wire.rs`, `placement/codec.rs`):** All 13 `RaftMessage` variants, `ConfChange` WAL records (`WAL_TAG_CONF_BIN = 6`, with legacy JSON v1 read fallback), and `MetaCommand` entries encode/decode as compact little-endian binary frames into caller-owned scratch buffers—eliminating `serde_json` overhead on consensus hot paths while enforcing upfront count/size caps (`MAX_ENTRIES_PER_MSG = 8192`, `MAX_WIRE_BYTES = 16 MiB`, `MAX_REPLICAS = 256`) against forged OOM bombs.
2. **Zero-Alloc Quorum Evaluation:** `TabletRaftGroup::quorum_value` evaluates up to 16 voters on a stack `[u64; 16]` array with zero heap allocations per Raft ACK or heartbeat.
3. **ConfChange Conflict Rollback:** `TabletRaftGroup` tracks committed membership (`committed_voters`, `committed_learners`) separately from speculative membership; if `on_append_entries` truncates a conflicting uncommitted `ConfChange`, membership is deterministically rolled back and replayed from the committed baseline.
4. **Batch-Atomic Meta-Raft Publishing:** `MetaState::apply_committed_meta_raft` applies each command via `apply_in_place`, advances `last_applied` only after success, and compiles + publishes one `Arc<TopologySnapshot>` per batch.
