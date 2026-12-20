# Phase 10 RFC — Hard Namespace Isolation (`NamespaceId(u32)` / `ns_id`), `system` (`ns_0`) & 100k-Namespace Lazy Hibernation

Architectural specification for **Phase 10**, standardizing the entire monorepo onto a single canonical multi-tenant vocabulary (**`NamespaceId(pub u32)` / `ns_id`**) and providing hard memory, storage, PAX, quota, and RBAC isolation capable of hosting **100,000+ namespaces** on a single node with sub-50 ms boot.

---

## 1. Canonical Vocabulary, `NamespaceId(0)` (`system`) & Uniform `UserNsBinding`

- **`NamespaceId(pub u32)`** replaces `TenantId` across all crates (`zenon-core`, `zenon-identity`, `zenon-pool`, `zenon-storage`, `zenon-wire`, `zenon-planner`, `zenon-worker`, `zenon-server`). External multi-tenant platforms (`velda-edge`, SaaS) pass their tenant ID directly as `ns_id`.
- **No "Global User vs Tenant User" Split — Uniform Multi-Namespace Membership (`UserNsBinding`):**
  - A `User` (`user_id`, `username`, `scram`) is a plain identity entity bound to **1 or more namespaces** (including `ns_0 = system`) via a flat sorted table:
    ```rust
    pub struct UserNsBinding {
        pub user_id: UserId,
        pub ns_id: u32,
        pub role_id: RoleId,
    }
    ```
  - **Single-Valued `role_level` Invariant:** Within any single namespace `ns_k`, a user holds **at most 1 binding** `(user_id, ns_k) -> role_id`, preserving a single scalar `role_level: u16` per namespace and all Phase 5 *Thượng tôn thứ bậc* axioms (`actor.role_level > target.role_level`).
  - **Scope + Role Level + Perm (Strict Zero-Fallback Rule):**
    - **No fallback to `ns_0`:** Logging into or switching to `ns_k` (`USE NAMESPACE <name>`) performs a **strict exact match** on `UserNsBinding(user_id, target_ns_id)`. Even a user with a Global-scope role in `ns_0` (`system`) CANNOT implicitly enter or read data in `ns_k` unless explicitly bound to `ns_k` (enforcing true Separation of Duties between system operators and tenant data).
    - `Root` (`UserId(0)`) boots with explicit bindings `(UserId(0), 0, RoleId::ROOT)` (`system`) and `(UserId(0), 1, RoleId::ROOT)` (`default`), and receives an explicit binding when creating a namespace.
    - Any regular user (e.g. `alice`) can simultaneously hold `(alice, ns_alpha, ns_admin_role)` and `(alice, ns_beta, ns_reader_role)`, or `(alice, ns_0, sys_auditor_role)` if explicitly granted `system` access.
  - **Zero-Overhead Hot Path (`32 B` `SessionIdentityCache`):** On connection auth or `USE NAMESPACE <name>`, the server performs a single exact binary search for `UserNsBinding(user_id, target_ns_id)` with **zero fallback**. If absent, it returns `ZenonError::NotFound` (never leaking namespace existence). Once hydrated, the per-query permission check remains the exact **6-instruction branchless BMI1 `andnq`** on `SessionIdentityCache`.
- **`NamespaceId(0)` = `system` (Global System Namespace):**
  - Accessible exclusively to users with an explicit `UserNsBinding(user_id, 0)` (or `zenonctl` over local `0600` UDS).
  - Exposes flat persistent registry + zero-IO virtual read-only system views: `system.namespaces`, `system.roles`, `system.users` (never exposing `role_level` or SCRAM keys), `system.nodes`, `system.wal`, `system.hardware`.
  - Users without a binding to `ns_0` cannot see or query `system.*` or any ungranted sibling namespace.

---

## 2. Anti-Explosion Architecture (100,000+ Namespaces per Node)

1. **2-Level Hex Directory Fanout (O(1) Filesystem Lookup):**
   ```text
   <data_dir>/
   ├── wal/                                         # Shared per-core Ring WAL (records tagged with ns_id)
   └── namespaces/
       ├── registry.bin                             # Compact binary ZNS1 + CRC32C (~48 B/NS; 100k NS ≈ 4.8 MiB)
       └── {hi:02x}/{lo:02x}/ns_{ns_id:08x}/        # 65,536 buckets -> 1-2 dirs/bucket at 100k NS
           ├── meta.bin                             # Per-namespace catalog & quota (CRC32C)
           ├── pax/                                 # Isolated PaxDiskStore (manifest_a/b.bin + *.pax)
           └── snapshots/                           # Instant <1ms 0-byte Linux hardlink CoW snapshots
   ```
2. **`Dormant` Default + Lazy Mount + `LogisticsLane` Auto-Hibernate:**
   - Boot reads ONLY `namespaces/registry.bin` (100k namespaces load in `< 20 ms`, `0` FDs opened, `0` PAX/B-Tree RAM allocated).
   - First query for `ns_id` lazily mounts `PaxDiskStore` into `ActiveNamespaceCache` (`< 1 ms`).
   - Idle or LRU-evicted namespaces receive `LogisticsTask::HibernateNamespace { ns_id }` on `LogisticsLane` (`SCHED_IDLE`): seals hot rows to `ns_dir/pax/`, updates `pax_disk_bytes` in `registry.bin`, and returns the namespace to `Dormant` (`0` RAM).
3. **Hard Per-Namespace Quotas (Anti-Noisy-Neighbor):**
   - `NamespaceQuota { max_ram_bytes, max_disk_bytes, max_conns, max_wal_bytes_per_sec }`.
   - Exceeding quota rejects ONLY the offending `ns_id` with `ZenonError::QuotaExceeded`, leaving all other namespaces unaffected.
   - `max_namespaces` hard cap in `zenon.toml` + `PermMask::SYSTEM_ADMIN` gate prevents namespace creation DoS.

---

## 3. Formal Verification Target (Theorem 17)

Prove in `docs/FORMAL_PROOFS.md`:
1. **Strict Namespace Non-Interference & Zero-Fallback `UserNsBinding` Non-Escalation:** No query or DDL issued by an actor in `ns_a` can read, mutate, or observe tables, PAX files, or existence of `ns_b` ($b \neq a$) or `system` (`ns_0`) without an **exact explicit** `UserNsBinding(user_id, target_ns)` (zero implicit fallback from `ns_0`); switching namespaces via `USE NAMESPACE` strictly re-hydrates `role_level` and `PermMask` from the target binding, preventing privilege carry-over across namespaces.
2. **Quota Containment:** Memory/disk/connection exhaustion in `ns_a` never causes quota denial or data eviction in an active compliant `ns_b`.
3. **`Dormant <-> Active` Hibernation Equivalence:** Hibernating `ns_k` to `ns_dir/pax/` and lazily re-activating it produces a state bit-identical to never hibernating.
4. **Sub-Linear Boot & O(1) Fanout Bound:** Boot I/O is $O(|N| \cdot 48\text{ B})$ sequential read of `registry.bin` with `0` per-namespace directory opens; directory fanout stays bounded at $\lceil |N| / 65{,}536 \rceil$.
