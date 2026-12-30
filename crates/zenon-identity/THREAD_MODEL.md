# zenon-identity Threading, Security & Durability Model

## 1. Concurrency & Ownership Model

| Component | Threading Contract | Synchronization |
| :--- | :--- | :--- |
| `IdentityEngine` | Shared `Send + Sync` across all ingress, query, Raft, and admin threads | Lock-free `ArcSwap<IdentitySnapshot>` for reads (`snapshot`, `snapshot_guard`, `epoch`); coarse `Mutex<()>` (`write_lock`) strictly serializing cold RBAC/user/governance mutations. |
| `IdentitySnapshot` | Immutable once published via `ArcSwap::store` | Copy-on-write clone under `write_lock`, zero reader locks, zero reader-writer contention. |
| `SessionIdentityCache` | Per-connection / per-worker `Copy` value (32B) | Single-owner local state; invalidated immediately whenever `cached_epoch != snap.epoch`. |
| `AuthRateLimiter` | Per-ingress-thread owned (`&mut self`) | Zero locks or atomics; fixed-size boxed slice tables with $O(1)$ 4-way eviction. |
| `ScramServer` / `ScramClient` | Single connection handshake state machine | Single-owner mutable; `ScramClient::drop` and `ScramDerivedKeys::drop` zeroize secret material. |

---

## 2. Live Revocation & Epoch Consistency

1. Every committed mutation (`create_role`, `drop_role`, `grant_perm`, `revoke_perm`, `create_user`, `drop_user`, `reset_password`, `transfer_namespace_owner`, `reassign_namespace_owner`, `set_namespace_suspended`, `grant_owner_perm`, `revoke_owner_perm`, `purge_namespace`, and `apply_replicated_op`) increments `IdentitySnapshot::epoch` monotonically by 1 before publishing the new `Arc<IdentitySnapshot>` via `ArcSwap::store`.
2. On every request, ingress/query workers compare `session_cache.cached_epoch == snap.epoch` (`check_base_perm_fast` / `check_perm_fast`).
3. Any epoch mismatch takes the outlined cold branch (`err_epoch_mismatch`) and triggers `refresh_session_for_namespace`, which re-validates user active status, namespace binding, namespace suspension, active role slot, and clamped owner ceiling against the latest snapshot.
4. Cluster mode prepares serialized `IdentityOp` payloads (`prepare_*`), replicates them through Meta-Raft Tablet `0`, and applies them idempotently on every node via `apply_replicated_op`.

---

## 3. Cryptographic & Memory Hygiene Invariants

- **Constant-Time Proof Comparison:** `ct_eq_32` performs a branchless 32-byte XOR/OR fold guarded by `std::hint::black_box` (verified 100% branchless in release x86-64 ASM).
- **Secret Zeroization:**
  - `derive_scram_keys` overwrites `salted_password` with zeroes + `black_box` immediately after deriving HMAC keys.
  - `ScramDerivedKeys::drop` zeroizes `client_key` on scope exit across all callers (`derive_scram_record_with_salt`, `ScramCredentials::from_password`, `ScramClient::handle_server_first`).
  - `ScramServer::handle_client_final` zeroizes recovered `client_key` before verification returns.
  - `ScramClient::drop` zeroizes its in-memory `password` buffer before deallocation.
- **No Plaintext Persistence:** Only `ScramCredentialRecord` (`salt`, `iterations`, `stored_key`, `server_key`) is stored in memory snapshots or serialized into `ZID1` files / replicated `IdentityOp` frames.

---

## 4. Crash Durability (`identity.bin`)

- `commit_locked` persists the new snapshot to `data_path` **before** calling `self.snap.store(Arc::new(next))`; if disk persistence fails, the live snapshot remains unchanged and `epoch` does not advance.
- `save_identity_file` executes:
  1. Serialize `ZID1` v4 + CRC32C.
  2. Write to `identity.bin.tmp` and call `File::sync_all()`.
  3. Atomically `std::fs::rename` over `identity.bin`.
  4. Propagate `zenon_core::fsync_dir(parent)?` (no swallowed sync errors).
