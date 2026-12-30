# `zenon-transport` Architecture

`zenon-transport` owns every binary wire protocol and network I/O path in Zenon, split into two completely isolated planes: **Client / Admin Ingress** (`native/`, `sock/`, `uds/`) and **Cluster Node Peering** (`peer/`).

---

## 1. Two-Plane Transport Topology

```mermaid
flowchart TD
    SDK["Polyglot SDK (sdk/rust -> sdk/ffi)"]
    CLI["zenonctl (crates/zenon-ctl)"]
    RAFT["zenon-raft (Sans-I/O Consensus & LiveSync)"]
    SERVER["zenond (crates/zenon-server)"]

    subgraph Ingress["Client & Admin Ingress Plane (ALPN: Native / UDS)"]
        Header["native/header.rs (32B ZNW1 + CRC32C)"]
        Codec["native/codec/ (Session, Meta, Lock, Box)"]
        Rows["native/rows/ (Row-Binary & Columnar + AVX2)"]
        Sock["sock/listener.rs (SO_REUSEPORT + BBR)"]
        Uds["uds/ (16B ZCTL + 0600 + SO_PEERCRED)"]
    end

    subgraph Peering["Cluster Peering Plane (ALPN: Peer / RoCE)"]
        PWire["peer/wire.rs (16B ZCLU + Control/Bulk)"]
        PMesh["peer/mesh/ (CorePeerMesh: 1..4 Lanes/Peer + mTLS/kTLS)"]
        PRdma["peer/rdma/ (RdmaEngine: RDMA_WRITE_WITH_IMM)"]
    end

    SDK --> Header & Codec & Rows
    CLI --> Uds
    RAFT --> PWire
    SERVER --> Header & Codec & Rows & Sock & Uds
    SERVER --> PMesh & PRdma
    PMesh --> PWire
    PMesh -.->|optional offload| PRdma
```

---

## 2. Wire Layouts & Compile-Time Contracts

### 2.1 32-Byte `ZNW1` Client Frame Header (`native/header.rs`)

```text
Offset  Size  Field         Notes
0..4    4B    magic         0x5A4E_5731 ("ZNW1" LE)
4..8    4B    stream_id     64-stream multiplexed ID
8..12   4B    ns_id         Target NamespaceId
12      1B    op            NativeOp (1..=37)
13      1B    flags         NativeFlags (EOS|ERROR|COLUMNAR|CRC32C|READ_ONLY|PUSH|COALESCED|GAP)
14..16  2B    bucket_id     Hash-partition routing hint
16..24  8B    tx_id         Natural 8B alignment (0 padding); bit 63 = ZNW1_IDEMPOTENT_SEQ_BIT
24..28  4B    payload_len   <= ZNW1_MAX_PAYLOAD (32,736 bytes)
28..32  4B    crc32c        CRC32C(header[0..28] || payload) when CRC32C flag set
```

### 2.2 16-Byte `ZCTL` Admin UDS Frame Header (`uds/proto.rs`)

```text
Offset  Size  Field         Notes
0..4    4B    magic         0x5A43_544C ("ZCTL" LE)
4..6    2B    op            CtlOp (1..=19)
6..8    2B    status        CtlStatus (0..=5)
8..12   4B    payload_len   <= UDS_CTL_MAX_PAYLOAD (4 MiB)
12..16  4B    crc32c        CRC32C(header[0..12] || payload)
```

### 2.3 16-Byte `ZCLU` Cluster Peer Frame & Multi-Lane Routing (`peer/`)

```text
Offset  Size  Field         Notes
0..4    4B    magic         0x5A43_4C55 ("ZCLU" LE)
4       1B    version       1
5       1B    msg_type      PeerMsgType (1..=7)
6..8    2B    from_node     Sender NodeId (u16 wire range)
8..12   4B    payload_len   <= MAX_PEER_FRAME_PAYLOAD (64 MiB)
12..16  4B    crc32c        CRC32C(header[0..12] || payload)
```

- **Per-Core Lane Separation (`peer/mesh/mod.rs`):** Each `PeerSlot` holds an inline `[PeerLane; 4]` array (default `lanes_per_peer = 2`):
  - **Lane `0` (`PeerLaneKind::Control`):** Dedicated to `AuthHello`, `RaftMsg`, `TopologyPush`, `SyncCredit`, `RdmaExchange`. Heartbeats and Raft quorum ACKs are never head-of-line blocked by snapshot traffic.
  - **Lane `1..N` (`PeerLaneKind::Bulk`):** Dedicated to `ColdPaxSnapshot` and `SyncChunk` streaming.
- **RDMA Hot Cache Line (`peer/rdma/peer.rs`):** `RdmaPeerHot` is strictly `#[repr(C, align(64))]` (`size_of == 64`), bounding active writes to `send_in_flight < RDMA_RING_SLOTS` to prevent TX DMA slot overwrite.

---

## 3. Security Hardening & Release x86_64 ASM Audit

1. **Ingress OOM Defense:** `decode_columnar_chunk` enforces `row_count * col_count <= 262_144` plus upfront fixed-column byte checks; `MetadataRespPayload::decode` validates header counts upfront; zero `.unwrap()` across all codecs.
2. **Peering DoS & Auth Hardening:** `CorePeerMesh` caps inbound sockets (`MAX_INBOUND_CONNS = 256`), enforces `4 KiB` pre-auth and `64 MiB + 16B` post-auth read buffer caps, checks registered peer membership on both mTLS and plain `AuthHello`, and performs strictly non-blocking connects with backoff.
3. **RDMA Memory Safety:** `RdmaPeerEndpoint` holds `Arc<IbvLib>` and destroys `QP -> CQ -> MR` in `Drop` before `tx_buf`/`rx_buf` deallocation, registers buffers via `as_mut_ptr()`, and checks `remote_rx_addr` overflow with `checked_add`.
4. **Release x86_64 ASM Verification (Gate 3):**
   - `encode_znw1_header_asm` / `decode_znw1_header_asm` / `encode_znw1_frame` / `decode_znw1_frame` / `decode_znw1_i64_col_sum_asm`: **0 `div`, 0 panic traps**.
   - `encode_ctl_frame` / `decode_ctl_frame`: **0 `div`, 0 panic traps**.
   - `encode_peer_frame` / `decode_peer_frame` / `pack_rdma_imm_asm` / `unpack_rdma_imm_asm`: **0 `div`, 0 panic traps**.
