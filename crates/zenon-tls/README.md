# `zenon-tls`

Pure Zenon TLS 1.2 / 1.3 and mTLS transport security engine with zero-allocation X.509 DER identity parsing, `kTLS` (`SOL_TLS`) kernel offload, hot certificate rotation, and a flat 64-byte handshake DoS limiter.

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — Protocol surface (TLS 1.2/1.3, Native/Peer ALPN), flat `Copy` certificate layout, CRL `ArcSwap`, and kTLS offload pipeline.
- [`THREAD_MODEL.md`](THREAD_MODEL.md) — Lock-free reader path, `SIGHUP` hot-reload synchronization, per-core handshake limiter, and DoS/revocation security invariants.

## Scope & Boundaries

- **Zenon Protocols Only:** Strictly supports `AlpnProtocol::Native` (`zenon-native/1`) for client connections and `AlpnProtocol::Peer` (`zenon-peer/1`) for intra-cluster replication/forwarding. No PostgreSQL or HTTP/1.1 ALPNs exist in this crate.
- **Zero `HashMap` / `hashbrown`:** All runtime state uses flat arrays, `Copy` inline buffers (`[u8; 64]`), and `ArcSwap<Box<[CertSerial]>>`.

## Module Layout

```text
crates/zenon-tls/src/
├── lib.rs                 # Minimal public exports
├── context/
│   ├── mod.rs             # TlsEngine, hot-reload bundle, epoch tracking, CRL check
│   └── rustls_cfg.rs      # 1-byte AlpnProtocol, TLS 1.2 + 1.3 client/server builders
├── cert/
│   ├── mod.rs             # Flat Copy ParsedPeerCert & CertSerial
│   └── der_parser.rs      # Zero-alloc ASN.1 DER X.509 v3 parser
├── transport/
│   └── mod.rs             # TlsStream (Userspace / kTLS SOL_TLS offload)
├── handshake_limiter.rs   # 64B-aligned open-addressed IpSlot rate limiter
└── tests.rs               # Unit tests (TLS 1.2/1.3, mTLS, kTLS, reload, limiter)
```

## Verification

```bash
cargo test -p zenon-tls
cargo test -p zenon-sim --test tls_dst
cargo test -p zenon-server --test e2e_tls
```
