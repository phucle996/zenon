# Phase 5 RFC — `zenon-identity` (Flat Strict-Hierarchy RBAC & SCRAM-SHA-256 Auth)

Architectural specification for **Phase 5 (`zenon-identity`)**, locked via `/grill-me` with strict flat-entity data orientation, zero trees, zero JSON string permission arrays, and single-register `u64` bitmask authorization.

---

## 1. Bit-Packed `RoleId(u16)` & Security Axioms ("Thượng tôn thứ bậc")

Roles have **no owner and no delegation tree**. Each Role carries a human-readable `role_name` (used strictly on cold DDL/admin paths) and a **2-byte bit-packed `RoleId(pub u16)`** used everywhere on the hot path:
- **Bit 15 (`0x8000`):** Scope bit — `0` = **Global Role** (`0x0000..=0x7FFF`, up to 32,768 cluster-wide roles), `1` = **Tenant-Scoped Role** (`0x8000..=0xFFFF`, up to 32,768 roles per tenant).
- **Bits `0..=14` (`0x7FFF`):** 15-bit dense index enabling **O(1) flat-array indexing** (`global_roles[id & 0x7FFF]` / `tenant_roles[tenant][id & 0x7FFF]`, zero `HashMap` lookup on hot path; scope test = single `testw $0x8000`).

Every Role is a flat binary entity carrying a **hidden numeric rank `role_level: u16`** and a **64-bit permission register `PermMask(u64)`**. Every User maps to **exactly 1 Role** (`1 User = 1 Role`, keeping `role_level` strictly single-valued).

For any Actor $A = (\text{role\_id}_A, \text{tenant}_A, \text{level}_A, \text{mask}_A)$ and Target $B = (\text{role\_id}_B, \text{tenant}_B, \text{level}_B, \text{mask}_B)$:

1. **Axiom 1 — Unified Strict Peer Invisibility & Scope Boundary (Đồng cấp không thấy nhau):**
   - Both Global (`bit 15 == 0`) and Tenant-Scoped (`bit 15 == 1`) roles obey the **exact same strict hierarchy rule**: Actor $A$ may inspect, enumerate, or mutate Target $B$ ($B \neq A$) **iff** $\text{level}_B < \text{level}_A$ AND $B$ lies within $A$'s scope (`A` is Global → any tenant; `A` is Tenant-Scoped → only $\text{tenant}_B = \text{tenant}_A$ and $B$ is within that tenant).
   - Same-level peers ($\text{level}_B = \text{level}_A, B \neq A$) and superiors ($\text{level}_B > \text{level}_A$) unconditionally return `ZenonError::NotFound` (never leaking existence).
2. **Axiom 2 — Strict Subordinate Creation & Mutation (`<`, never `<=`):**
   - `CREATE ROLE(new_level)`, `CREATE USER(role_level)`, `GRANT`, `REVOKE`, `DROP ROLE`, `DROP USER`, and password resets strictly require:
     $$\text{level}_{\text{target}} < \text{level}_A$$
   - Even with `PERM_CREATE_ROLE`, an actor can **never** create a role at an equal level (maximum creatable level is $\text{level}_A - 1$; leaf roles at `level == 0` cannot create or mutate any role/user). If `new_level` is omitted at creation time, the engine defaults to $\text{level}_A - 1$ internally without ever exposing $\text{level}_A$ in queries, errors, or wire metadata.
   - **Indestructible Root:** First-boot seeds a single Root at `role_level = u16::MAX` (`PermMask = u64::MAX`). Because no actor has `level > u16::MAX`, Root cannot be deleted, downgraded, or cloned at equal rank.
3. **Axiom 3 — Bitmask Subset Conservation (`andnq`):**
   - Any `CREATE ROLE` or `GRANT` with permission mask $M$ requires:
     $$(M \ \& \ \neg M_{\text{actor\_effective}}) == 0$$

---

## 2. 64-Bit Permission Register (`PermMask(pub u64)`) & 2-Tier Scoping

- **Bits `0..15` (Data / DML & Query):** `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `COPY`, `EXPLAIN`, `USE_INDEX`, `USE_ROLLUP`, `READ_REPLICA`.
- **Bits `16..31` (Schema / DDL & Snapshots):** `CREATE_TABLE`, `DROP_TABLE`, `ALTER_TABLE`, `CREATE_INDEX`, `DROP_INDEX`, `CREATE_ROLLUP`, `CREATE_SNAPSHOT`.
- **Bits `32..47` (Identity & RBAC):** `CREATE_USER`, `DROP_USER`, `CREATE_ROLE`, `DROP_ROLE`, `GRANT_PERM`, `REVOKE_PERM`, `RESET_PASSWORD`, `VIEW_AUDIT`.
- **Bits `48..63` (Cluster / Topology / System):** `VIEW_TOPOLOGY`, `TRANSFER_LEADER`, `MANAGE_REPLICAS`, `MANAGE_QUOTA`, `SEAL_TABLET`, `MAINTENANCE`, `PEER_REPLICATE`, `SYSTEM_ADMIN`.
- **2-Tier Flat Scoping:**
  - `RoleRecord`: `{ role_id: u16, tenant_id: u32, role_level: u16, base_mask: u64 }` (flat binary).
  - `TablePermRecord`: `{ role_id: u16, table_id: u32, table_mask: u64 }` (flat binary).
  - Effective mask on table $T$: `role.base_mask | table_perm(role_id, T)` (pre-compiled into flat dense arrays inside `ArcSwap<IdentitySnapshot>`).

---

## 3. Authentication, Binary Persistence & Epoch Revocation

1. **User + Password Authentication (SCRAM-SHA-256):**
   - RFC 5802 SCRAM-SHA-256 (`ring` PBKDF2-HMAC-SHA256 + 16B random salt + constant-time verify), used at connection establishment for both PGv3 and L4 Binary Wire. Zero plaintext passwords are ever stored on disk, in WAL/Raft logs, or in RAM snapshots — only binary `(salt, iterations, stored_key, server_key)`.
   - Preemptive per-user/per-IP brute-force backoff checked **before** PBKDF2 execution.
2. **Binary-Only Storage & Cluster Sync:**
   - Stored as compact CRC32C-protected binary records (`identity.bin` in `Standalone`; replicated through **Meta-Raft Tablet `0`** in `Quorum`/`LocalAsync` clusters). Zero JSON permission string arrays.
3. **Zero-Cost Live Revocation (`identity_epoch: u64`):**
   - `IdentitySnapshot` holds a monotonic `identity_epoch: u64` bumped on every `GRANT`/`REVOKE`/`DROP`/`RESET_PASSWORD`.
   - Every connection caches `(principal_id, cached_epoch, cached_level, cached_base_mask)`.
   - Hot path: `if slot.cached_epoch == snap.epoch` → `< 2 ns` single-register `andq`/`cmpq`. On epoch mismatch, immediately re-resolves identity and kicks/poisons revoked or deleted sessions in `zenon-pool`.
4. **Formal Proof Target (Theorem 12):**
   - Prove Strict-Order Peer Invisibility, Zero-Escalation Bitmask Monotonicity on $\mathbb{Z}_{2^{64}}$, Root Indestructibility, and Bounded-Lag Epoch Revocation.
