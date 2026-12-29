# `zenon-backup` Architecture

## 1. Streaming Folder-of-Chunks Pipeline

```mermaid
flowchart TD
    Trigger["Manual zenonctl / Shadow Cron\n(CronSpec O(1) bitmask match)"]
    Scan["collect_source_files()\n(PAX segments + manifests + registry/identity/config)"]
    Planner["zenon_planner::plan_backup()\n(Chunk split + Incremental base_chunks dedup)"]
    Pool["Scoped SCHED_IDLE Worker Lanes\n(Per-Lane FuelScheduler + prefetcht0/prefetcht2)"]
    Codec["Read PAX slice -> Zstd -> AES-256-GCM\n(Reused AlignedChunkSlab + raw_buf)"]
    Target{"BackupTarget"}
    Local["LocalFsTarget\n(tmp -> sync_all -> atomic rename -> dir fsync)"]
    S3["S3Target\n(OnceLock TLS 1.2+1.3 + SigV4 + HTTP/1.1 PUT)"]
    Commit["Write manifest.zbm LAST\n(Header + ChunkIndex + Master SHA-256)"]

    Trigger --> Scan --> Planner --> Pool --> Codec --> Target
    Target --> Local
    Target --> S3
    Local --> Commit
    S3 --> Commit
```

## 2. On-Disk / Object-Store Layout (ASCII)

```text
<target_root>/backup_<backup_id_hex>/
├── chunk_000000.zbc      ◄── Flushed immediately per chunk (Zstd + AES-256-GCM frame)
├── chunk_000001.zbc          Peak RAM = O(workers * chunk_size), NEVER O(namespace_size)
├── ...
├── chunk_NNNNNN.zbc
└── manifest.zbm          ◄── Atomic Commit Point (written strictly AFTER all chunks succeed)
     +--------------------------------------------------------------------+
     | ZbkHeader (fixed bytes: magic ZBK1, version, backup_id, flags)     |
     +--------------------------------------------------------------------+
     | ChunkIndexEntry[0..N] (chunk_id, ns_id, rel_path, part, raw_sha256)|
     +--------------------------------------------------------------------+
     | ZbkFooter (index_offset, index_len, chunk_count, master_sha256)    |
     +--------------------------------------------------------------------+

Selective Namespace Restore (Local or S3):
  1. GET manifest.zbm  ──► verify Master SHA-256(Header || ChunkIndex)
  2. Filter entries where entry.ns_id == target_ns
  3. GET ONLY matching chunk_XXXXXX.zbc objects (other namespaces are never downloaded)
  4. Decrypt + Decompress + Verify per-chunk SHA-256 -> write target PAX files
```

## 3. Standalone S3 TLS & `BackupProfile` v2

- **Zero `zenon-tls` Dependency:** `crates/zenon-backup/src/target/s3/http.rs` constructs a dedicated `rustls::ClientConfig` (`TLS 1.2 + 1.3`, `http/1.1` ALPN) cached once in `SYSTEM_S3_TLS_CONFIG: OnceLock` (eliminating per-request `/etc/ssl/certs` disk reads) and bounds HTTP responses at `MAX_S3_RESPONSE_BYTES = 256 MiB`.
- **`BackupProfile` Binary Format (`ZBP_VERSION = 2`):** Stores `cron_schedule: Option<String>` validated fail-fast via `zenon_core::CronSpec::parse`, while remaining backward-compatible with `ZBP_VERSION = 1` profile files.
