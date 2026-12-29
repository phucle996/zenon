# `zenon-tls` Thread & Security Model

## 1. Concurrency & Memory Ordering

- **Lock-Free Read Path (`TlsEngine`):**
  - Frontline worker cores read the active `Arc<TlsBundle>` and CRL slice through `ArcSwap::load()`, incurring zero mutex locks and zero cache-line writes during handshakes.
  - `tls_epoch: AtomicU64` is updated with `Release` ordering on hot reload and read with `Acquire` ordering by workers to detect certificate rotation.
- **Hot Reload (`SIGHUP` / Control Plane):**
  - Reloading certificates and CRLs runs exclusively on a cold logistics/control thread: parses PEM/DER files into a fresh `TlsBundle`, validates chains fail-fast, swaps the `ArcSwap` atomically, and increments `tls_epoch`.
  - Existing live sessions continue without interruption; revoked certificates are rejected on new handshakes and invalidated via epoch checks.
- **Thread-Local Handshake Limiter (`TlsHandshakeLimiter`):**
  - Owned per frontline worker thread (no locks or atomics required).
  - Bounds per-IP handshake attempts and failures inside a fixed-capacity 64B-aligned `IpSlot` table, evicting expired/oldest slots deterministically under DoS floods.

## 2. Security Invariants & Fault Boundaries

1. **Strict Protocol Isolation:** Connections advertising non-Zenon ALPNs (e.g., `http/1.1`, `postgresql`) are rejected at TLS negotiation before any application bytes are parsed.
2. **Fail-Closed mTLS & Revocation:** Under `MtlsCertIdentity` / `MtlsWithScram`, missing client certificates, malformed DER fields, or revoked serial numbers immediately abort the handshake and record a failure in `TlsHandshakeLimiter`.
3. **Zero-Leak kTLS Fallback:** If `setsockopt(SOL_TLS, ...)` fails (unsupported kernel cipher or missing `tls` module), ownership of the socket and `rustls::Connection` cleanly downgrades to userspace TLS without dropping or corrupting the stream.
4. **Memory Bound Under Adversarial DER:** `der_parser` enforces strict slice bounds and fixed-size 64-byte identity buffers with zero recursive heap growth, eliminating OOM vectors from crafted X.509 extensions.
