# zenon-identity

Zero-fallback multi-namespace **RBAC**, RFC 5802 **SCRAM-SHA-256** authentication, DoS-proof bounded rate limiting, and lock-free `ArcSwap` live session revocation for **Zenon**.

## Key Capabilities

- **64-Bit Hierarchical RBAC (`src/perm.rs`, `src/context.rs`):** 2-tier bitmask (`PermMask(u64)`) spanning DML, DDL, IAM, and `SYSTEM_ONLY` privileges; hidden strictly-ordered `role_level: u16` (`ROOT_LEVEL = 0`) preventing peer/superior enumeration (`NotFound` on invisible roles/users) and privilege escalation; compact `Copy` L1d session structs (`ActorContext` 24B, `SessionIdentityCache` 32B, `NsOwnerEntry` 24B).
- **7-Instruction Branchless Hot-Path Gate (`src/store/session.rs`):** `check_base_perm_fast` / `check_perm_fast` verifies `cached_epoch == snap.epoch` and `(required & !base_mask) == 0` in 7 branchless x86-64 instructions (`check_base_perm_asm`), outlining epoch refresh and per-table binary search (`TablePermEntry`) onto `#[cold] #[inline(never)]` paths.
- **Unified Namespace Store & Zero-Alloc Lookups (`src/store/`):** `IdentitySnapshot` collapses per-namespace roles, role names, role-ID counters, and `NsOwnerEntry` ceilings into a single `namespaces: HashMap<u32, NamespaceIdentity>` map, and probes `username_to_id` / `role_names` via `hashbrown::Equivalent` borrowed keys (`NsNameRef`) with **zero heap allocations** on login and resolution.
- **Single-Source SCRAM-SHA-256 & Memory Zeroization (`src/auth/`):** One shared `derive_scram_keys` primitive (PBKDF2-HMAC-SHA256 + Client/Server/StoredKey) with automatic stack/Drop zeroization of `salted_password`, `client_key`, and `ScramClient::password`, plus branchless 32-byte constant-time equality (`ct_eq_32`).
- **DoS-Proof $O(1)$ `AuthRateLimiter` (`src/auth/rate_limit.rs`):** Fixed-size 4-way set-associative flat slot tables (`40B BackoffSlot`, 4,096 slots per table) keyed by exact `u128` IPv4/IPv6 bits and dual-family 128-bit `(wyhash_bytes, fast_hash_bytes)` username fingerprints — zero heap allocations and guaranteed $O(1)$ eviction under auth-flood attacks.
- **OOM-Proof Crash-Durable `ZID1` Persistence (`src/codec/`):** Binary `ZID1` v4 snapshot and replicated `IdentityOp` codecs protected by trailing CRC32C, header-count / sparse-slot OOM validation, and atomic `bin.tmp -> sync_all -> rename -> zenon_core::fsync_dir(parent)` writes.

## Module Layout

| Path | Contents |
| :--- | :--- |
| `src/perm.rs` | `RoleId(u16)`, `UserId(u32)`, `PermMask(u64)`, `ROOT_*` constants, and ASCII permission LUT. |
| `src/context.rs` | `ActorContext` (24B), `SessionIdentityCache` (32B), and `NsOwnerEntry` (24B). |
| `src/auth/` | Single-source `derive_scram_keys`, `ScramCredentialRecord` (84B), `ct_eq_32` (`mod.rs`); RFC 5802 `ScramCredentials`/`ScramServer`/`ScramClient` (`scram.rs`); 4-way set-associative `AuthRateLimiter` (`rate_limit.rs`). |
| `src/codec/` | `ZID1` v4 `BinReader`, CRC32C, atomic `save_identity_file`/`load_identity_file` (`mod.rs`); `IdentityOp` wire codec (`op.rs`); OOM-proof snapshot codec (`snapshot.rs`). |
| `src/store/` | `IdentityEngine`, `IdentitySnapshot`, `NamespaceIdentity`, `RoleSlot` (24B), `TablePermEntry` (24B), `UserSlot` (`mod.rs`); `apply_op_in_place` (`apply.rs`); fast-path permission gates & zero-alloc auth (`session.rs`); role ops (`roles.rs`); user ops (`users.rs`); namespace governance (`governance.rs`). |

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — RBAC hierarchy, L1d struct layouts, zero-alloc lookup design, 4-way rate limiter, and `ZID1` v4 binary format.
- [THREAD_MODEL.md](THREAD_MODEL.md) — Lock-free `ArcSwap` snapshot reads, serialized CoW mutations, epoch revocation ordering, and crash-durability guarantees.
