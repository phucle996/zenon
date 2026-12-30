# zenon-config

Strict line-numbered declarative `zenon.toml` parser, SOT hardware validator, crash-durable `0o600` `ZCF1` LKG recovery, and Linux MMU-isolated `PROT_NONE` **`ConfigVault`** for **Zenon**.

## Key Capabilities

- **Zero-Dep Strict Line-Numbered TOML Parser (`src/toml_parser.rs`, `src/bind.rs`):** Custom TOML parser (zero external `toml` crate dependency) with exact `zenon.toml:<line>` diagnostics, zero-allocation checked `i64` integer accumulation (including `i64::MIN`), rejection of raw unescaped control bytes (`0x00..=0x1F`, `0x7F`), and fail-fast rejection of unknown sections, unknown keys, duplicate keys, and top-level stray keys.
- **SOT Cross-Field Validator (`src/validate.rs`):** Validates socket addresses, checked WAL segment/batch byte bounds (`batch_buf_kb * 1024 <= segment_size_mb * 1024 * 1024`), namespace residency bounds (`max_active_namespaces <= max_namespaces`), clustered Raft peer invariants, TLS/mTLS file pairings, hardware `kTLS` availability (`BootstrapHardwareProfile`), and unique outbound-only CDC sinks.
- **MMU-Isolated `PROT_NONE` `ConfigVault` & Lock-Free `RuntimeKnobs` (`src/vault.rs`, `src/schema.rs`):**
  - Stores the full declarative configuration (including `identity.password` and `topology.peer_psk`) as a **self-contained flat `ZCF1` byte image** inside a dedicated anonymous `mmap` region sandwiched between two permanent `PROT_NONE` guard pages.
  - Hardened with `MADV_DONTDUMP`, `MADV_WIPEONFORK`, and best-effort `mlock`.
  - Sealed at **`PROT_NONE`** at rest: any unauthorized read or write triggers immediate hardware `SIGSEGV`. Controlled cold reads unseal to `PROT_READ` under a mutex with an RAII `ResealGuard` (panic-safe), verify CRC32C, zeroize temporary `ZenonConfig` secrets on `Drop`, and re-seal to `PROT_NONE`.
  - Extracts non-secret operational scalars once into a 112-byte `#[repr(C)] Copy` **`RuntimeKnobs`** struct so hot paths incur zero syscalls, zero locks, and zero TLB shootdowns.
- **Atomic `0o600` `ZCF1` LKG Fallback (`src/lkg.rs`):** Persists CRC32C-protected `config.lkg.bin` with `0o600` permissions, `File::sync_all()`, atomic `rename`, single-source `zenon_core::fsync_dir(parent)?`, and immediate buffer zeroization.

## Module Layout

| Path | Contents |
| :--- | :--- |
| `src/schema.rs` | 12 declarative config structs (`ZenonConfig`), `Drop` secret zeroization (`IdentityConfig`, `TopologyConfig`), and 112B `Copy` `RuntimeKnobs`. |
| `src/toml_parser.rs` | Strict line-numbered TOML lexer/parser (zero-alloc integer parser, control-char rejection). |
| `src/bind.rs` | `ZenonConfig::from_toml_file` and `ZenonConfig::from_toml_str` binder. |
| `src/validate.rs` | `ZenonConfig::validate_against_sot` hardware & cross-field fail-fast validator. |
| `src/lkg.rs` | `ZCF1` CRC32C binary codec, `0o600` atomic `save_lkg` (`fsync_dir`), `load_lkg`, and `load_with_lkg_fallback`. |
| `src/vault.rs` | MMU-isolated `ConfigVault` (`PROT_NONE` at rest, guard pages, `MADV_DONTDUMP`, `MADV_WIPEONFORK`, `mlock`, RAII `ResealGuard`, volatile zeroize on `Drop`). |

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — `ConfigVault` virtual memory map, `ZCF1` binary layout, and hot-vs-cold separation.
- [THREAD_MODEL.md](THREAD_MODEL.md) — Unseal/reseal mutex serialization, panic safety, TLB shootdown boundaries, and secret zeroization lifecycle.
