# zenon-config Architecture

## 1. Boot, Validation, LKG & Vault Lifecycle

```mermaid
flowchart TD
    Toml["zenon.toml"]
    Lkg["config.lkg.bin<br/>(ZCF1 + CRC32C, 0600)"]
    Parse["toml_parser + bind<br/>Strict line-numbered parse"]
    Val["validate_against_sot(hw)<br/>Overflow, cross-field & kTLS checks"]

    subgraph Vault["ConfigVault (Isolated MMU Region)"]
        Guard1["Leading Guard Page (4 KiB, PROT_NONE)"]
        Data["Sealed Flat ZCF1 Pages (N x 4 KiB)<br/>MADV_DONTDUMP + MADV_WIPEONFORK + mlock<br/>PROT_NONE at rest | PROT_READ in with_config()"]
        Guard2["Trailing Guard Page (4 KiB, PROT_NONE)"]
        Knobs["RuntimeKnobs (112B #[repr(C)] Copy)<br/>Non-secret scalars: 0 syscall / 0 lock"]
    end

    Boot["zenond Boot / SIGHUP / Admin<br/>ServerConfig::from_vault()"]
    Hot["Hot Paths (WAL / Storage / Ingress)<br/>Read RuntimeKnobs / ServerConfig scalars"]

    Toml --> Parse --> Val
    Val -->|"valid"| Vault
    Val -->|"persist 0600 + fsync_dir"| Lkg
    Val -.->|"broken + --lkg-fallback"| Lkg -.-> Vault
    Vault -->|"with_config (RAII ResealGuard)"| Boot
    Knobs --> Hot
```

---

## 2. `ConfigVault` Virtual Memory Layout

Unlike a heap-resident `ZenonConfig` (whose `String` and `Vec` fields scatter plaintext secrets across general-purpose `RW` heap pages), `ConfigVault` stores a **100% self-contained flat `ZCF1` image** inside an anonymous `mmap` region with zero outbound heap pointers:

```text
Virtual Address Space (mmap MAP_PRIVATE | MAP_ANONYMOUS):
┌─────────────────────────────────────────────────────────────┐ base_ptr
│ Leading Guard Page    (os_page_size, PROT_NONE permanent)   │ <- SIGSEGV on underflow
├─────────────────────────────────────────────────────────────┤ data_ptr = base + page_size
│ Sealed Config Pages   (align_up(payload, page_size))        │
│   • MADV_DONTDUMP     (excluded from Linux core dumps)      │
│   • MADV_WIPEONFORK   (zeroed in any forked child)          │
│   • mlock()           (best-effort non-swappable RAM)       │
│   • At rest:          PROT_NONE (read OR write -> SIGSEGV)  │
│   • In with_config(): PROT_READ (CRC32C checked every read) │
│   • On Drop:          PROT_RW -> write_volatile(0) -> unmap │
├─────────────────────────────────────────────────────────────┤ data_ptr + data_len
│ Trailing Guard Page   (os_page_size, PROT_NONE permanent)   │ <- SIGSEGV on overflow
└─────────────────────────────────────────────────────────────┘ base_ptr + total_len
```

---

## 3. `ZCF1` LKG Binary Format

```text
Offset  Size  Field
──────  ────  ────────────────────────────────────────────────
0x00       4  magic        = b"ZCF1"
0x04       1  version      = 1
0x05       4  payload_len  = UTF-8 JSON byte length (u32 LE)
0x09       *  payload      = serialized ZenonConfig bytes
...        4  crc32c       = CRC32C(bytes[0..9 + payload_len])
```

- Persisted via temp file `.config.lkg.bin.tmp.<pid>.<seq>` (`0o600` on Unix) → `File::sync_all()` → atomic `fs::rename` → `zenon_core::fsync_dir(parent)?`.
- Temporary serialization and file-read `Vec<u8>` buffers are volatile-zeroized immediately after use.

---

## 4. Hot-vs-Cold Parameter Separation (`RuntimeKnobs`)

`RuntimeKnobs` is a `#[repr(C)] Copy` struct (`size_of == 112` bytes, verified at compile time) holding strictly non-secret operational scalars (`wal_segment_bytes`, `wal_batch_buf_bytes`, `max_conns`, `seal_threshold`, `logistics_interval_ms`, `max_namespaces`, `max_active_namespaces`, `ns_idle_evict_ms`, `max_staleness_ms`, `slow_query_ms`, `stream_*`, `node_id`, feature flags). It lives directly as a `Copy` field on `ConfigVault` so callers never trigger `mprotect` / TLB shootdowns to inspect non-secret runtime parameters.
