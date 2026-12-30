# zenon-server (`zenond`)

Composition root and multi-core runtime daemon for ZenonDB. `zenon-server` wires hardware probing, MMU-isolated configuration, frontline `io_uring`/`epoll` ingress workers, single-writer group-commit & Multi-Raft consensus, local `SO_PEERCRED` UDS control, and cold logistics lanes into the `zenond` binary.

## Architecture Highlights

- **Strict Thread-Per-Core Data Plane (`ingress/`, `runtime/writer/`):**
  - Frontline workers (`zenon-frontline-N`) pinned to probed physical cores handle `SO_REUSEPORT` TCP, TLS 1.2/1.3 + Linux `kTLS`, ZNW1 framing, local lock-free snapshot reads, and SPSC write submission.
  - Primary writer (`zenon-writer`) owns `ZenonEngine`, group-commit WAL flushing, Raft consensus (`ClusterRuntime`), lock waiters, and transactional box dispatch; secondary writer lanes coordinate intra-node 2PC intents.
- **Native L4 Binary Peering & Multi-Tenant Forwarding (`cluster/`):**
  - Inter-node Raft RPCs and forwarded Meta commands run strictly over L4 binary codecs (`zenon-raft::encode_raft_msg_into` / `decode_raft_msg`, `encode_meta_cmd_into` / `decode_meta_cmd`) inside `ZCLU` frames (zero JSON on the consensus wire).
  - Non-leader writes forward to the active leader over pooled per-namespace (`ns_id`) TLS/plaintext ZNW1 sessions with prepared-statement caching.
- **Defense-in-Depth Ingress & Control (`ingress/native/`, `control/`):**
  - Explicit ZNW1 auth state machine (`Hello -> Auth -> Ready`), constant-time credential verification, per-IP rate limiting, mTLS certificate-to-username binding, and RBAC permission checks across SQL, `Lock*`, and `Box*` opcodes.
  - Strict per-connection DoS caps on pre-auth/authed read buffers, write queues, batch frames, prepared statements, and active transactions.
  - Non-blocking `zenon-logistics-0` control plane (`UDS` `SO_PEERCRED`, `WATCH`/`NOTIFY` WAL tap, SIGHUP TLS reload) with cron backups offloaded to a dedicated cold worker thread.

## Documentation

- [ARCHITECTURE.md](./ARCHITECTURE.md) — Crate layout, data/control planes, memory layouts, and security/durability invariants.
- [THREAD_MODEL.md](./THREAD_MODEL.md) — Pinning topology, SPSC ring ownership, Dekker wakeup protocol, and RAII startup rollback.
