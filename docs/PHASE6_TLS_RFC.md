# Phase 6 RFC — `zenon-tls` (TLS 1.3 / mTLS, Linux `kTLS` Offload & Zero-Downtime Rotation)

Architectural specification for **Phase 6 (`zenon-tls`)**, isolating all transport cryptography, mutual X.509 authentication, Linux Kernel TLS (`kTLS`) offload, and zero-downtime certificate rotation into a dedicated crate aligned with `velda-tls` and Zenon's Bootstrap Hardware SOT.

---

## 1. Core Security & Performance Invariants

1. **TLS 1.3 Only (Zero Legacy Bloat):**
   - Strictly enforces TLS 1.3 (`&[&rustls::version::TLS13]`) with hardware-accelerated AEAD ciphers (`TLS13_AES_128_GCM_SHA256`, `TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`, leveraging VAES / AES-NI detected at bootstrap).
   - Eliminates TLS 1.0/1.1/1.2 downgrade surfaces and keeps every handshake to **1-RTT**.
2. **Linux Kernel TLS (`kTLS`) Offload Driven by Bootstrap SOT:**
   - Handshake executes in memory-safe Rust (`rustls` with `enable_secret_extraction = true`).
   - Immediately upon handshake completion, if `bootstrap_probe().kernel.ktls_available == true` (Linux `tls` ULP available at boot — decided once, zero per-connection probing):
     1. Extracts TLS 1.3 TX/RX AEAD traffic secrets and sequence numbers from `rustls::Connection`.
     2. Installs `setsockopt(fd, IPPROTO_TCP, TCP_ULP, "tls")` + `setsockopt(fd, SOL_TLS, TLS_TX / TLS_RX, tls12_crypto_info_*)` directly into the Linux kernel.
     3. **Drops userspace `rustls::Connection` immediately**, freeing per-connection TLS state RAM and letting the kernel (or NIC hardware) encrypt/decrypt `32 KiB` chunk streams and Cold-PAX snapshots directly on the socket.
   - When `ktls_available == false` at bootstrap (e.g., KVM guest without `modprobe tls`), `TlsStream` cleanly runs userspace `rustls` with identical framing and security invariants.
3. **Zero-Downtime Rotation (`ArcSwap<TlsBundle>` + `tls_epoch: u64`) & Serial Revocation:**
   - All PEM parsing, DER validation, and `rustls::ServerConfig` / `rustls::ClientConfig` compilation occur strictly on cold paths (startup, `TlsEngine::reload_from_files()`, or `SIGHUP`), published atomically via `ArcSwap<TlsBundle>` with monotonic `tls_epoch`.
   - Adding a compromised certificate serial (`u128` / fixed-size byte key) to the binary revocation denylist bumps `tls_epoch`:
     - New handshakes presenting a revoked serial are rejected immediately inside the custom `ZenonClientCertVerifier`.
     - Existing mTLS sessions carry `(cached_tls_epoch: u64, peer_cert_serial: [u8; 20], peer_cert_serial_len: u8)` and re-check against `TlsBundle` in `O(1)` (`xorq` epoch match on hot path — zero overhead when unchanged!), kicking revoked sessions immediately and poisoning `zenon-pool`.
   - No temporary HTTP reload endpoint is added; `TlsEngine::reload_from_files()` / `revoke_serial()` expose clean Rust APIs triggered via `SIGHUP` now and by `zenonctl` CLI in a future phase.
4. **Preemptive Handshake Rate-Limiting (`TlsHandshakeLimiter`):**
   - Per-IP sliding-window/backoff limiter checked **before** `rustls` parses `ClientHello` or executes X25519 ECDHE key exchange, preventing asymmetric-crypto CPU DoS.

---

## 2. Three Unified Security Surfaces

| Surface | Listener | Protocol & ALPN | Auth & Identity Binding |
| :--- | :--- | :--- | :--- |
| **PGv3 Client** | `--listen :5432` | StartTLS (`SSLRequest`) **and** Direct TLS 1.3 (`ALPN: postgresql`, 0 extra RTT) | Server TLS, **mTLS + SCRAM-SHA-256 (2-Factor)**, or **mTLS Cert-Identity** (X.509 SAN/CN → `zenon-identity` username, passwordless) |
| **L4 `32 KiB` Binary Client** | `--l4-listen :5433` | Direct TLS 1.3 / mTLS (`ALPN: zenon-l4/1`) + `kTLS` offload | Server TLS + `AuthPassword`, **mTLS + `AuthPassword` (2-Factor)**, or **mTLS Cert-Identity** |
| **Cluster Peer Mesh** | `--peer-listen :7431` | Mutual TLS 1.3 (`ALPN: zenon-peer/1`) + `kTLS` offload | **`MtlsPeerAuth`**: verifies Cluster CA signature + cryptographically extracts & enforces `NodeId` from X.509 SAN (`spiffe://zenon/node/<id>` or `DNS:node-<id>.zenon.internal`) |

---

## 3. Formal Verification Target (Theorem 13)

Prove in `docs/FORMAL_PROOFS.md`:
1. **TLS 1.3 Version & Cipher Non-Downgrade:** No connection accepted by `TlsEngine` can negotiate TLS < 1.3 or non-AEAD ciphers.
2. **Cryptographic `NodeId` Binding (`MtlsPeerAuth`):** Under EUF-CMA security of the Cluster CA signature scheme, no peer without a valid CA-signed certificate encoding `NodeId(k)` in its SAN can impersonate `NodeId(k)` on `LinuxPeerMesh`.
3. **Zero-Escalation Cert-to-Identity Binding:** Mapping a verified client cert SAN/CN to `username` in `zenon-identity` never bypasses `IdentitySnapshot` RBAC (`RoleId`, `role_level`, `PermMask`, or `identity_epoch`).
4. **Bounded-Lag Certificate Revocation & Atomic `kTLS` Handoff:** Serial revocation bumps `tls_epoch` before `ArcSwap` release, bounding revoked session lifetime to 0 subsequent queries after commit; `kTLS` secret extraction transitions monotonically (`Handshake -> ActiveKtls | ActiveUserspace`) with zero nonce reuse and zero plaintext leak.
