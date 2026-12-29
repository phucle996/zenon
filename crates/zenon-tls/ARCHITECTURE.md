# `zenon-tls` Architecture

## 1. Protocol Matrix

| Dimension | Supported Configuration |
| :--- | :--- |
| **TLS Versions** | TLS 1.2 and TLS 1.3 (enabled together in both TLS and mTLS modes) |
| **Authentication Modes** | `None` (one-way TLS), `MtlsCertIdentity` (X.509 cert identity), `MtlsWithScram` (mTLS + SCRAM-SHA-256 2FA) |
| **ALPN (`#[repr(u8)]`)** | `AlpnProtocol::Native` (`zenon-native/1`), `AlpnProtocol::Peer` (`zenon-peer/1`) |
| **Data-Plane Crypto** | Userspace `rustls` with automatic Linux `SOL_TLS` (`kTLS`) kernel offload when supported |

## 2. Handshake, Rotation & kTLS Data-Plane Architecture

```mermaid
flowchart TD
    Sock["Non-blocking TCP Socket"]
    Lim["TlsHandshakeLimiter\n(Per-Core 64B IpSlot Table)"]
    Bundle["TlsEngine\nArcSwap<TlsBundle> + tls_epoch"]
    HS["rustls ServerConnection\n(TLS 1.2 / 1.3 + Native/Peer ALPN)"]
    DER["der_parser\n(0-Alloc ParsedPeerCert)"]
    CRL["ArcSwap<Box<[CertSerial]>>\n(Lock-Free CRL Check)"]
    KTLS{"Kernel SOL_TLS\nSupported?"}
    Offload["TlsStream::Ktls(TcpStream)\n(Kernel Crypto + io_uring Eligible)"]
    User["TlsStream::UserspaceServer"]
    Reload["SIGHUP / Control Thread\nParse PEM -> Atomic ArcSwap"]

    Sock --> Lim --> HS
    Bundle -.->|Wait-free load| HS
    Reload -.->|Atomic swap + epoch++| Bundle
    HS --> DER --> CRL --> KTLS
    KTLS -->|Yes| Offload
    KTLS -->|No| User
```

## 3. Flat Data-Oriented Memory Layout (ASCII)

```text
AlpnProtocol (1 byte enum, #[repr(u8)] — replaces Vec<Vec<u8>>)
  0 = Native ("zenon-native/1")
  1 = Peer   ("zenon-peer/1")

ParsedPeerCert (Flat Copy struct — 0 heap allocations per mTLS handshake)
+------------------+------------------+--------------------+----------------+
| cn_buf: [u8; 64] | san_buf:[u8; 64] | serial: CertSerial | lens / flags   |
| (inline UTF-8)   | (inline UTF-8)   | (fixed bytes)      | (u8 / bool)    |
+------------------+------------------+--------------------+----------------+

TlsHandshakeLimiter -> Vec<IpSlot> (each IpSlot = 64B, #[repr(C, align(64))])
 0                16          24           32           40                 64
+----------------+-----------+------------+------------+-------------------+
| ip_bytes: u128 | window_ms | attempts   | failures   | ban_until_ms /tag |
| (IPv4/IPv6)    | (u64)     | (u32)      | (u32)      | (u64 + flags)     |
+----------------+-----------+------------+------------+-------------------+

Revocation List (Wait-free reader path)
  Arc<ArcSwap<Box<[CertSerial]>>> ──► contiguous sorted [CertSerial; N]
```

## 4. Separation of Concerns

- `zenon-tls` strictly owns **Zenon Native (`ZNW1`)** and **Zenon Cluster Peer (`Peer`)** transport security.
- External HTTPS object-storage TLS (S3/MinIO/R2) is isolated inside `crates/zenon-backup/src/target/s3/http.rs` so HTTP ALPNs and public CA roots never pollute database transport configuration.
