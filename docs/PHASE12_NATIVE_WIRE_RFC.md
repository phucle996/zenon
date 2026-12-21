# Phase 12 RFC — Zenon Native Binary Wire v1 (`ZNW1`) & Standalone Polyglot SDK (`sdk/`)

Architectural specification for **Phase 12**, introducing Zenon's zero-overhead **Native Binary Wire Protocol v1 (`ZNW1`)** and an independently built **machine-code Polyglot SDK (`sdk/`)** (`libzenon.so` / `libzenon.a` + `zenon.h` + Rust, C, Go, Python bindings) designed for `velda-edge`, `velda-etp`, `velda-pack`, and multi-language applications.

---

## 1. Design Principles & Non-Goals

- **Zero Compatibility Overhead:** `ZNW1` replaces PGv3 text serialization, 3-RTT `Parse/Bind/Execute`, and single-stream head-of-line blocking with a flat 32-byte little-endian binary header, 64-stream multiplexing (`MuxBitmap`), AOT `stmt_id: u32` prepared statements, and uniform `<= 32 KiB` binary chunks (Row Binary & PAX-native `FLAG_COLUMNAR`).
- **Optional PGv3:** `pg_listen` becomes optional in `zenon.toml` (`pg_listen = ""` disables PGv3 completely, zero wasted threads/sockets); `native_listen` (`ZNW1`, `ALPN = "zenon-native/1"`) is the primary ecosystem protocol.
- **Explicit Architectural Non-Goal (Locked):** Zenon will **never** implement cross-node distributed intra-table sharding / cross-node 2PC. Horizontal scale beyond a single Zenon cluster is achieved cleanly via multiple isolated Zenon clusters routed at the edge (`velda-edge`) by `ns_id` / application shard key.

---

## 2. Fixed 32-Byte Frame Header (`ZNW1`, `½` Cache Line)

```rust
#[repr(C)]
pub struct NativeFrameHeader {
    pub magic: u32,       // 0x5A4E_5731 ("ZNW1")
    pub stream_id: u32,   // Multiplexed stream ID (0 = session control, 1..N = concurrent queries)
    pub ns_id: u32,       // Canonical NamespaceId(u32) (supports 100k+ namespaces)
    pub op: u8,           // NativeOp (Hello, Auth, Query, Prepare, ExecPrepared, BeginTx, CommitTx, RollbackTx, BatchExec, ChunkData, CreditAck, TopologyHint, Ping, Close, OkAck, ErrorResp)
    pub flags: u8,        // BIT0=EOS, BIT1=ERROR, BIT2=COLUMNAR, BIT3=CRC32C, BIT4=READ_ONLY
    pub bucket_id: u16,   // Direct XDP / Frontline core steering hint
    pub payload_len: u32, // Strictly <= 32 KiB - 32 B (32,736 B)
    pub tx_id: u64,       // Explicit 64-bit transaction handle (0 = autocommit)
    pub crc32c: u32,      // Hardware SSE4.2 CRC32C when FLAG_CRC32C set; 0 when skipped under kTLS AEAD
}
```

### Key Wire Mechanics
1. **Uniform `32 KiB` Chunk Streaming:** Every query response streams `1..K` `ChunkData` frames (`<= 32 KiB` each), terminating with `FLAG_EOS` on the final chunk (`CreditAck` enforces bounded backpressure).
2. **Dual Binary Encodings:**
   - **Row Binary (`FLAG_COLUMNAR == 0`):** Optimal for point lookups & small result sets (null bitmap + packed LE typed values: `I64`, `F64`, `Bool`, length-prefixed `Text`/`Bytes`).
   - **PAX-Native Columnar Binary (`FLAG_COLUMNAR == 1`):** Optimal for scans & multi-row results — copies contiguous typed column slices + null bitmaps straight from Cold-PAX without row-transpose overhead.
3. **Zero-Fallback `UserNsBinding` Auth:** Direct TLS 1.3 + Linux `kTLS` (`ALPN = "zenon-native/1"`), authenticating via native SCRAM-SHA-256, Password (for TLS-wrapped local links), or mTLS `Cert-Identity`, strictly validating exact `(user_id, ns_id)` binding with zero fallback to `ns_0`.
4. **Proactive `TopologyHint`:** Server pushes `(leader_addr, topology_epoch, identity_epoch)` frames on `stream_id = 0` so `zenon-client` / `zenon-pool` proactively drains stale leader connections before errors occur.

---

## 3. Standalone Polyglot SDK Tree (`sdk/`)

Built independently from the database server via `sdk/Cargo.toml`:
```text
sdk/
├── Cargo.toml       # Independent workspace for native SDK + C-ABI machine-code library
├── rust/            # zenon-client (Rust native SDK: ZNW1, zenon-pool 64-stream MuxBitmap, kTLS, Prepare cache, TxGuard, TopologyHint)
├── ffi/             # zenon-ffi (cdylib + staticlib -> libzenon.so, libzenon.a, include/zenon.h)
├── c/               # C header + gcc native integration test
├── go/              # Go binding wrapping libzenon.so (ready for velda control-plane)
└── python/          # Python ctypes binding wrapping libzenon.so
```

- **Zero-Copy Batch FFI:** `zenon_result_chunk_data()` exposes raw contiguous `32 KiB` binary/columnar chunk pointers + column descriptors — **1 FFI crossing per `32 KiB` batch** instead of per-row FFI calls!
- **Zero-Panic C-ABI:** Every `extern "C"` function returns flat `ZenonStatus` (`i32`) and populates thread-local `zenon_last_error()` cleanly without unwinding across FFI.

---

## 4. Formal Verification Target (Theorem 19)

Prove in `docs/FORMAL_PROOFS.md`:
1. **32-Byte Header Bijection & `32 KiB` Framing Safety:** Exact little-endian encode/decode bijection with `size_of == 32`, strict `payload_len <= 32,736` enforcement, and 1-bit tamper rejection under `FLAG_CRC32C`.
2. **Row Binary & PAX-Native Columnar Semantic Equivalence:** Encoding any typed result batch as Row Binary vs Columnar Binary (`FLAG_COLUMNAR`) decodes to identical `(columns, rows)` values across all types and NULL masks.
3. **64-Stream Multiplexing Isolation & Zero-Leakage:** Concurrent interleaved `stream_id` frames and explicit `tx_id` handles on a single connection never cross-contaminate results, namespaces (`ns_id`), or transaction boundaries; dirty-TX drop emits `RollbackTx`.
4. **C-ABI FFI Memory & Error Safety:** Null pointers, invalid handles, truncated chunks, and server errors across `libzenon.so` never panic or leak memory, returning deterministic `ZenonStatus` codes.
