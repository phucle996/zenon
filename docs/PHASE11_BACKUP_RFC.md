# Phase 11 RFC — Local Checkpoint/Snapshot vs Off-Node Multi-Core Chunked Backup/Restore & In-RAM PITR

Architectural specification for **Phase 11**, enforcing a strict one-way separation between **Local Checkpoint/Snapshot (`zenon-storage`)** and **Off-Node Disaster Recovery Backup/Restore & PITR (`zenon-backup`)**.

---

## 1. Strict Primitive Separation (One-Way Dependency)

| Dimension | Local Checkpoint & Snapshot (`zenon-storage`) | Off-Node Backup, Restore & PITR (`zenon-backup`) |
| :--- | :--- | :--- |
| **Locality** | Same node / same NVMe volume (`ns_{id:08x}/snapshots/`) | Independent external target (Local/NFS mount or S3-compatible Object Storage / Velda Object Storage) |
| **Cost & Latency** | Instant `< 1 ms`, `0`-byte copy via Linux `hard_link` CoW on immutable `*.pax` | Parallel multi-core background execution across `LogisticsLane[0..C-1]` (`SCHED_IDLE + IOPRIO_CLASS_IDLE`) |
| **Purpose** | WAL reclaim boundary, `< 5 ms` local rollback, `< 1 ms` instant namespace clone, frozen read source for Backup | Full-node offline DR on bare hardware, online per-namespace restore, incremental `O(Δ PAX)` backups, PITR (`--to-tx` / `--to-time`) |
| **Survivability** | Lost if node disk dies | Survives total node/DC loss; AEAD-encrypted + SHA-256/CRC32C verified |

---

## 2. Backup Profiles in `ns_0` (`system`) & RBAC (`PermMask::BACKUP_ADMIN`)

- Backup destinations and credentials are stored centrally inside `ns_0` (`system`) as compact atomic binary `ZBP1` (`0o600`, CRC32C) at `<data_dir>/namespaces/00/00/ns_00000000/backup_profiles.bin`.
- **RBAC:** Protected by dedicated `PermMask::BACKUP_ADMIN` (`1 << 41`, or `SYSTEM_ADMIN`) bound explicitly in `ns_0` (`system`). The read-only virtual view `system.backup_profiles` strictly redacts `aead_key` and `s3_secret_key`.
- **Operator UX:** `zenonctl backup --profile <name>` executes over `0o600` + `SO_PEERCRED` UDS without passing secrets on the CLI.

---

## 3. Multi-Core `LogisticsLane` Chunking, AVX2 `vmovntdq` & Single Binary `*.zbk` (`ZBK1`)

1. **Zero-Blocking Freeze (`< 1 ms`):** Coordinator creates hardlink CoW snapshots per namespace; `FrontlineLane` continues serving writes with `0` stalls.
2. **Parallel Fan-Out Across All `C` `LogisticsLane`s (`chunk_id % C == c`):**
   - Each lane independently reads raw PAX/manifest/registry/identity slices into fixed chunks (`5–8 MiB`, matching S3 Multipart minimum part size), compresses via **RFC 8878 Zstandard (`zstd`)**, encrypts via **AES-256-GCM (`ring::aead`)**, and computes `SHA-256` + `CRC32C`.
   - **Zero LLC Pollution:** Staging/assembling large write-once chunk payloads into 64-byte-aligned slabs uses workflow-local inline AVX2 **`vmovntdq` + `sfence`** directly inside `zenon-backup/src/format.rs` (`nt_stage_backup_chunk_asm`), bypassing CPU caches so `FrontlineLane`'s hot working set is never evicted.
3. **Single-File Archive `*.zbk` (`ZBK1`):**
   - **Local / NFS Target:** Ordered assembly of independent `(Zstd + AES-256-GCM)` chunk frames followed by a **Chunk Index Table** + fixed **Footer (`ZBK1_END`, `index_offset`, `chunk_count`, `master_sha256`, `footer_crc32c`)**.
   - **S3-Compatible Target (Zero-SDK HTTP/1.1 + `zenon-tls` + AWS SigV4):** `CreateMultipartUpload` → parallel `UploadPart(PartNumber = chunk_id + 1)` straight from `LogisticsLane[c]` → `CompleteMultipartUpload` assembling 1 single `.zbk` object on S3 with zero local temp file.
   - **Parallel & Selective Restore:** Because every chunk is an independent Zstd+AEAD frame indexed in the Footer, Restore decrypts/decompresses **in parallel across all `C` cores** and can restore a **single `ns_id`** from a Full Backup `.zbk` using `pread` / HTTP `Range` without downloading unrelated namespaces.

---

## 4. Per-Core Bounded In-RAM PITR WAL Archiver (Zero Disk Spill)

- Instead of spilling WAL segments to local disk (which doubles NVMe write amplification and competes with live Ring WAL IOPS), each core `c` owns a **bounded in-RAM archive staging ring** (`max_slots`, `max_ram_bytes`, `archive_timeout_ms`).
- Sealed WAL segments are staged in core `c`'s RAM ring and retried asynchronously by `LogisticsLane[c]` (Zstd + AES-256-GCM upload to target).
- If the target remains unreachable past `archive_timeout_ms` or RAM budget saturates, `LogisticsLane[c]` records an explicit `PitrArchiveGap { core_id, lsn, reason }` metric (surfaced in `system.wal` / `zenonctl status`) and frees the RAM slot immediately — guaranteeing **zero NVMe write amplification, zero OOM, and zero `FrontlineLane` write stalls**.

---

## 5. Formal Verification Target (Theorem 18)

Prove in `docs/FORMAL_PROOFS.md`:
1. **Single-File `ZBK1` Cryptographic & Structural Integrity:** Any 1-bit flip in header, chunk ciphertext, AEAD tag, chunk index, or footer is rejected with probability $\ge 1 - 2^{-128}$ before touching live `<data_dir>`.
2. **Parallel Chunk Assembly & Selective Per-NS Restore Equivalence:** Parallel `C`-core Zstd + AES-256-GCM chunking + restore yields bit-identical namespace PAX/manifest/registry/identity bytes vs source snapshot; selective `ns_id` restore restores `ns_id` bit-identically without altering any sibling namespace.
3. **Bounded In-RAM PITR Non-Blocking Guarantee:** Under arbitrary target stalls/blackholes, `CoreWalArchiveQueue` memory stays strictly $\le B_{\max}$, disk spill is `0`, and expired slots transition deterministically to `PitrArchiveGap` within `archive_timeout_ms` without stalling `FrontlineLane`.
4. **Local CoW Snapshot Rollback & Clone Isolation:** Rolling back `ns_a` or cloning `ns_a -> ns_clone` via hardlink CoW preserves immutability of shared `*.pax` files and never mutates sibling `ns_b`.
