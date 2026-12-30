# zenon-config Threading, Memory Isolation & Durability Model

## 1. Concurrency & MMU Transition Contract

| Component | Threading Contract | Synchronization |
| :--- | :--- | :--- |
| `ConfigVault` | `Send + Sync` (typically held in `Arc<ConfigVault>` on `ServerConfig`) | `gate: Mutex<()>` strictly serializes `mprotect(PROT_READ)` → read → `mprotect(PROT_NONE)` transitions; `knobs()` is lock-free `Copy`. |
| `ZenonConfig` | Owned cold-path value | Never shared across hot paths; `Drop` automatically zeroizes `identity.password` and `topology.peer_psk`. |
| `load_with_lkg_fallback` / `save_lkg` | Cold startup / reload | Atomic per-call unique temp filename (`TMP_SEQ` + PID), `0o600` mode, `sync_all`, `rename`, `fsync_dir`. |

---

## 2. Panic-Safe `PROT_NONE` Reseal Invariant

1. At rest, `ConfigVault`'s middle data pages and both guard pages have VMA protection `---p` (`PROT_NONE`).
2. `with_config`, `read_config`, and `save_lkg` acquire `self.gate` **before** calling `mprotect(data_ptr, data_len, PROT_READ)` and immediately bind an RAII `ResealGuard`.
3. Even if the user callback inside `with_config` panics and unwinds, `ResealGuard::drop` unconditionally executes `mprotect(data_ptr, data_len, PROT_NONE)` **before** `self.gate` unlocks.
4. No thread can observe a `PROT_READ` window after another thread closes it, and no panic can ever leave the vault unsealed.
5. **TLB Shootdown Boundary:** Because `mprotect` triggers cross-core TLB shootdowns, `with_config` / `read_config` / `save_lkg` are strictly cold-path operations (boot, `SIGHUP`, admin inspection). Hot execution paths read `vault.knobs()` or fields materialized once on `ServerConfig`.

---

## 3. Secret Zeroization Lifecycle

- **TOML → Vault:** `ConfigVault::seal(cfg)` encodes `ZCF1` into a temporary `Vec<u8>`, drops `cfg` (triggering `IdentityConfig::drop` and `TopologyConfig::drop` volatile zeroization), copies the flat bytes into the `mmap` page, volatile-zeroizes the temporary `Vec<u8>` (`write_volatile` + `compiler_fence(SeqCst)`), and seals the page to `PROT_NONE`.
- **Vault → Callback:** `with_config` decodes a temporary `ZenonConfig`, invokes the callback, explicitly drops `ZenonConfig` (zeroizing `password` and `peer_psk` on heap), and snaps the page back to `PROT_NONE`.
- **Vault Drop:** `ConfigVault::drop` unprotects to `PROT_READ | PROT_WRITE`, volatile-zeroizes the entire page-aligned `data_len` region, calls `munlock` (if locked), and `munmap`s the full region including both guard pages.
