# zenon-identity Architecture

## 1. Authentication, Authorization & Revocation Flow

```mermaid
flowchart TD
    Client["Client / Ingress Connection"]
    RL["AuthRateLimiter<br/>4-Way Set-Associative O(1)<br/>(IP u128 + Dual-Hash User)"]
    SCRAM["ScramServer (RFC 5802)<br/>Single-Source PBKDF2 + ct_eq_32"]

    subgraph Store["IdentityEngine (ArcSwap CoW Snapshot)"]
        Snap["IdentitySnapshot (epoch: u64)<br/>namespaces: HashMap&lt;u32, NamespaceIdentity&gt;<br/>username_to_id / role_names (NsNameRef 0-alloc)<br/>table_perms: sorted Vec&lt;TablePermEntry&gt;"]
        Mut["Serialized Mutations (write_lock)<br/>Roles / Users / Governance / Raft Replay"]
        Disk["identity.bin (ZID1 v4 + CRC32C)<br/>tmp -&gt; sync_all -&gt; rename -&gt; fsync_dir"]
        Mut -->|"CoW clone + epoch+1"| Disk -->|"ArcSwap::store"| Snap
    end

    subgraph HotPath["Per-Query Hot Path (L1d)"]
        Cache["SessionIdentityCache (32B)<br/>cached_epoch + clamped base_mask"]
        Gate["check_perm_fast()<br/>7-insn epoch + bitmask check"]
        Cold["#[cold] check_table_perm_cold()<br/>O(log N) binary_search table_perms"]
        Gate -->|"base_mask hit"| Allow["Allow (0 locks, 0 allocs)"]
        Gate -->|"base_mask miss"| Cold
        Gate -->|"epoch != snap.epoch"| Refresh["refresh_session()"]
    end

    Client --> RL -->|"allowed"| SCRAM
    SCRAM -->|"authenticate_user_in_ns (0-alloc)"| Snap
    Snap -->|"build cache"| Cache --> Gate
    Refresh --> Snap
```

---

## 2. Memory Layouts (L1d-Critical Structs)

All hot identity structs are `#[repr(C)]`, `Copy`, and compile-time size-guarded:

```text
SessionIdentityCache (32 bytes — half a 64B cache line):
┌───────────┬───────────┬─────────┬────────────┬──────┬──────────────┬───────────┐
│ user_id:4 │ tenant:4  │ role:2  │ role_lvl:2 │pad:4 │ cached_ep:8  │ base_msk:8│
└───────────┴───────────┴─────────┴────────────┴──────┴──────────────┴───────────┘

ActorContext (24 bytes):
┌───────────┬───────────┬─────────┬────────────┬──────┬───────────┐
│ user_id:4 │ tenant:4  │ role:2  │ role_lvl:2 │pad:4 │ base_msk:8│
└───────────┴───────────┴─────────┴────────────┴──────┴───────────┘

NsOwnerEntry (24 bytes):
┌──────────────┬──────────────┬───────────┬─────────┬──────┬────────────┐
│ owner_uid:4  │ owner_rid:2  │ owner_lv:2│ susp:1  │pad:7 │ owner_msk:8│
└──────────────┴──────────────┴───────────┴─────────┴──────┴────────────┘

RoleSlot (24 bytes) & TablePermEntry (24 bytes):
  RoleSlot:       { role_id:2, role_level:2, tenant_id:4, base_mask:8, active:1, pad:7 }
  TablePermEntry: { table_mask:8, tenant_id:4, table_id:4, role_id:2, pad:6 }
```

---

## 3. Zero-Fallback Namespace Isolation & Hierarchical RBAC

1. **Strict Namespace Binding (Zero Fallback to `ns_0`):** Every user belongs to exactly one `tenant_id` (`ns_id`). Authenticating or resolving a session in `ns_id` never falls back to system namespace `0`.
2. **Hidden `role_level` Hierarchy:**
   - `ROOT_LEVEL = 0` is strictly reserved for `ROOT_ROLE_ID` in `ns_0`.
   - Every subordinate role created by an actor gets `new_level > actor.role_level` and `base_mask ⊆ actor.base_mask`.
   - Peer (`target.role_level == actor.role_level`), superior (`target.role_level < actor.role_level`), and cross-namespace roles/users return `ZenonError::NotFound` (never leaking existence).
3. **Owner Permission Ceiling:** Every tenant namespace (`ns_id != 0`) enforces `effective_mask = (role.base_mask | table_mask) & ns.owner_ceiling(ns_id)`. Revoking a permission from a namespace owner or suspending the namespace immediately clamps or denies every subordinate user on the next epoch check.

---

## 4. Zero-Alloc Lookups & Unified `NamespaceIdentity`

- **Single Namespace Map:** `IdentitySnapshot::namespaces: HashMap<u32, NamespaceIdentity>` unifies per-namespace `owner`, `next_role_idx`, `roles`, and `role_names_by_id`. Session refresh and login probe `namespaces` **once** to retrieve suspension status, owner ceiling, and `RoleSlot`.
- **Borrowed Key Probing (`NsNameRef`):** `username_to_id` and `role_names` are keyed by `NsNameKey(u32, String)` and queried via `hashbrown::Equivalent` with `NsNameRef(u32, &str)`, eliminating temporary `String` allocations on `authenticate_user_in_ns`, `resolve_user_id_in_ns`, `resolve_role_id`, and map removals.

---

## 5. DoS-Proof 4-Way Set-Associative `AuthRateLimiter`

```text
by_user / by_ip: Box<[BackoffSlot; 4096]>  (1024 sets x 4 ways, 40B per slot = 160 KiB)
┌──────────────────────────────────────────────────────────────────────┐
│ Set s = bucket_hash & 1023 -> slice [s*4 .. s*4+4]                   │
│   Way 0..3: { key_lo:8, key_hi:8, locked_until:8, last_seen:8,       │
│               failures:4, tag:1, pad:3 }                             │
└──────────────────────────────────────────────────────────────────────┘
```

- **Keys:** Exact 128-bit IPv4/IPv6 representation (`by_ip`) and dual-family 128-bit `(wyhash_bytes, fast_hash_bytes)` fingerprint (`by_user`).
- **Eviction:** Strictly $O(1)$ across 4 ways (empty → oldest expired `now_ms >= locked_until_ms` → oldest `last_seen_ms`), preventing full-table scans under high-cardinality auth-flood attacks.

---

## 6. `ZID1` v4 Binary Format & OOM Protection

- **Magic / Version:** `b"ZID1"` + version `4` + trailing 4-byte hardware CRC32C.
- **OOM-Bomb Guards (`decode_snapshot_bin`):** Before allocating `table_perms`, `users`, `username_to_id`, `role_names`, or reading `owners`, the decoder verifies that the declared counts fit within `remaining_bytes` using exact minimum record sizes (`19B` role, `18B` table perm, `97B` user, `6B` counter, `21B` owner) and caps `user_id` slot jumps against `min(user_count + 4096, 1 << 20)`.
