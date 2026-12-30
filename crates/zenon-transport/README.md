# `zenon-transport`

Unified wire-protocol and network I/O crate for **Zenon**, cleanly separating **Client / Admin Ingress** (`native/`, `sock/`, `uds/`) from **Cluster Node Peering** (`peer/`).

## Responsibilities

### 1. Client & Admin Ingress (`native/`, `sock/`, `uds/`)
- **Zenon Native Binary Wire v1 (`native/header.rs`):**
  - Fixed 32-byte `#[repr(C)] NativeFrameHeader` (`ZNW1` magic `0x5A4E_5731`, `max frame = 32 KiB`, optional `CRC32C`, 37 `NativeOp` opcodes, `NativeFlags`, `ZNW1_IDEMPOTENT_SEQ_BIT`).
  - Zero-panic, zero-`div` `encode_znw1_header_asm` / `decode_znw1_header_asm` / `encode_znw1_frame` / `decode_znw1_frame`.
- **Control & Domain Payloads (`native/codec/`):**
  - `session.rs`, `meta.rs`, `lock.rs`, `box_wire.rs` with upfront O(1) header-count validation and zero `.unwrap()`.
- **Row-Binary & Columnar Result Chunks (`native/rows/`):**
  - Row-binary and columnar (`MAX_COLUMNAR_CELLS = 262_144`) codecs, stack integer formatting, and AVX2 / branchless `decode_znw1_i64_col_sum_asm`.
- **Linux Client TCP Listener (`sock/`):**
  - `SockListener::bind_reuseport` (`SO_REUSEADDR | SO_REUSEPORT`, `TCP_NODELAY`, `TCP_QUICKACK`, `TCP_FASTOPEN`, boot-probed `bbr`) and non-blocking `accept4`.
- **Admin UDS Control Plane (`uds/`):**
  - 16-byte `ZCTL` (`0x5A43_544C`) CRC32C control protocol, `0600` `UdsListener` + `SO_PEERCRED` (`EINTR` retry), and `UdsClient`.

### 2. Cluster Peering (`peer/` — Strictly Isolated from Client Ingress)
- **Peer Frame Codec (`peer/wire.rs`):**
  - 16-byte `ZCLU` (`0x5A43_4C55`) CRC32C peer frame header (`MAX_PEER_FRAME_PAYLOAD = 64 MiB`) and `PeerLaneKind` routing (`Control` vs. `Bulk`).
- **Per-Core Multi-Lane Mesh (`peer/mesh/`):**
  - Single-owner `CorePeerMesh<A>` (`new_for_core`) owning `1..=4` persistent non-blocking TCP/mTLS/`kTLS` lanes per peer node (default `2`: **Lane 0 = Control/Raft** low-latency heartbeats/AppendEntries/Votes, **Lane 1 = Bulk** Cold-PAX snapshots & LiveSync chunks) with `MAX_INBOUND_CONNS = 256`, `4 KiB` pre-auth read cap, and registered-peer membership checks.
- **RoCE / InfiniBand RDMA Offload (`peer/rdma/`):**
  - Linux x86_64 `libibverbs.so.1` `RdmaEngine` (`RDMA_WRITE_WITH_IMM`), 64B `RdmaPeerHot`, RAII `Drop` teardown before buffer deallocation, and `send_in_flight < RDMA_RING_SLOTS` DMA ring safety.

## Module Layout

```text
crates/zenon-transport/src/
├── lib.rs                      # Public facade re-exports
├── native/                     # Client ZNW1 wire (header, codec/, rows/)
├── sock/                       # Client SO_REUSEPORT + BBR TCP listener
├── uds/                        # Admin ZCTL 0600 + SO_PEERCRED UDS
└── peer/                       # Cluster peering (separate port, ALPN Peer, auth & buffers)
    ├── mod.rs                  # PeerNet, NoopPeerNet, PeerAuthenticator, PreSharedKeyAuth
    ├── wire.rs                 # 16B ZCLU frame + CRC32C + Control/Bulk lane classification
    ├── mesh/
    │   ├── mod.rs              # CorePeerMesh (per-core multi-lane PeerSlot, DoS caps)
    │   ├── io.rs               # Non-blocking IPv4/IPv6 sockets, EINTR poll, rustls/kTLS IO
    │   └── auth.rs             # Non-blocking mTLS handshake & peer cert NodeId/CRL checks
    └── rdma/
        ├── mod.rs              # RdmaEngine (dense peer vec, RoCE GID selection)
        ├── wire.rs             # 48B RdmaHandshake & 32-bit immediate packing
        ├── peer.rs             # 64B RdmaPeerHot, RdmaPeerEndpoint (RAII Drop)
        └── verbs.rs            # Linux x86_64 libibverbs.so.1 ABI & dlopen loader
```

## Further Reading

- [Architecture & Wire Layouts](ARCHITECTURE.md)
- [Concurrency & Threading Model](THREAD_MODEL.md)
