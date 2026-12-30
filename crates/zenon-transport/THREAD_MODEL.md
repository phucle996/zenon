# `zenon-transport` Threading & Concurrency Model

`zenon-transport` introduces **zero internal locks or shared mutable state**: wire codecs are pure functions and every network plane uses single-owner, core-local sockets.

---

## 1. Component Ownership Matrix

| Component | `Send` | `Sync` | Ownership Pattern |
| :--- | :---: | :---: | :--- |
| `native::header`, `native::codec`, `native::rows`, `peer::wire` | Pure functions | Pure functions | Zero shared state; callers pass thread-local reusable `Vec<u8>` / `[u8]` scratch buffers |
| `SockListener` | Yes | Yes (kernel `accept4` FD) | Bound per ingress worker core via `SO_REUSEPORT` (client TCP plane) |
| `UdsListener` / `UdsClient` | Yes | No (`&mut self`) | Single-owner local admin UDS control plane (`0600` + `SO_PEERCRED` + `EINTR` retry) |
| `CorePeerMesh<A>` | Yes | No (`&mut self`) | Single-owner per-core peering mesh holding `1..=4` non-blocking lanes per peer node (Lane 0 Control + Lane 1..N Bulk); zero cross-core locks |
| `RdmaEngine` / `RdmaPeerEndpoint` | Yes | No (`&mut self`) | Owned exclusively by its parent `CorePeerMesh` on one pinned core; single-threaded QP/CQ polling |

---

## 2. Lifecycle & Teardown Invariants

- **Ingress vs. Peering Isolation:** Client ingress (`SockListener`, `ZNW1`, ALPN `Native`) and cluster peering (`CorePeerMesh`, `ZCLU`, ALPN `Peer`) bind separate ports, use separate TLS ALPNs/authenticators, and share no buffers or connection tables.
- **RDMA Teardown Ordering:** `RdmaEngine::drop` clears `self.peers` first—invoking `RdmaPeerEndpoint::drop` to destroy every `QP`, `CQ`, and deregister `tx_mr`/`rx_mr` while `tx_buf`/`rx_buf` remain pinned—and only afterward deallocates the PD and closes the HCA context. `Arc<IbvLib>` guarantees `dlclose(libibverbs.so.1)` runs strictly last.
- **UDS Hygiene:** `UdsListener::bind` refuses to unlink non-socket paths (`symlink_metadata`), sets mode `0o600`, validates every peer via `SO_PEERCRED`, and unlinks the socket path on `Drop`.
