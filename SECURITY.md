# Security Policy

## Supported Versions

Zenon is currently under active pre-1.0 development on the `main` branch. Security fixes are applied directly to `main`.

| Version / Branch | Supported |
| :--- | :---: |
| `main` (`0.1.x`) | Yes |
| Older commits | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues or pull requests.**

Instead, report vulnerabilities privately using **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab) or by contacting the maintainers privately with:

1. Affected crate(s), protocol, or file paths.
2. Clear reproduction steps or minimal proof-of-concept.
3. Impact assessment (e.g., cross-namespace isolation bypass, RBAC escalation, TLS/mTLS bypass, WAL/storage corruption, remote DoS).

We aim to acknowledge reports within **48 hours** and provide a coordinated remediation timeline once confirmed.

## Security Architecture Highlights

Zenon enforces defense-in-depth at every boundary:

- **SQL Injection Immunity by Construction:** Native binary wire protocol (`ZNW1`) separates command frames from typed binary parameters; stacked queries are rejected.
- **Zero-Fallback Multi-Tenant RBAC (`zenon-identity`):** Strict exact lookup on `(user_id, ns_id)` with zero implicit fallback from `ns_0`, RFC 5802 SCRAM-SHA-256 authentication, `AuthRateLimiter`, and live `identity_epoch` revocation across sessions and pools.
- **Transport Security (`zenon-tls`):** Pure Zenon TLS 1.2 + 1.3 (TLS & mTLS) with `ALPN = "zenon-native/1"` / `"zenon-peer/1"`, Linux `SOL_TLS` `kTLS` offload, X.509 CRL & `SIGHUP` rotation, and per-IP `TlsHandshakeLimiter`.
- **Hard Namespace Isolation (`zenon-storage` + `zenon-box`):** Physical 2-level hex fanout separation (`namespaces/{hi}/{lo}/ns_{id:08x}/`) and per-namespace quotas.
- **Local Admin Control (`zenon-ctl`):** Local Unix Domain Socket restricted to mode `0600` with Linux `SO_PEERCRED` peer credential verification.
