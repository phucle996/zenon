# `zenon-backup`

Streaming Folder-of-Chunks physical backup, restore, integrity verification, and in-RAM PITR WAL archiving for Zenon. Drives chunk work through `zenon-planner::plan_backup` and `zenon-worker::FuelScheduler`, with bounded peak RAM and a self-contained S3 TLS stack completely decoupled from `zenon-tls`.

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — Folder-of-Chunks archive layout (`chunk_XXXXXX.zbc` + atomic `manifest.zbm`), streaming pipeline, standalone S3 TLS caching, and `BackupProfile` v2 cron format.
- [`THREAD_MODEL.md`](THREAD_MODEL.md) — `SCHED_IDLE` worker pool execution, Shadow Cron scheduling, crash-consistency/atomicity invariants, and S3 TLS/PITR fault boundaries.

## Module Layout

```text
crates/zenon-backup/src/
├── lib.rs                 # Public backup / restore / verify / profile / PITR API
├── format.rs              # ZBK1 frame codec (Zstd + AES-256-GCM + Master SHA-256)
├── profile.rs             # BackupProfileRegistry (ZBP1 v2 with cron_schedule, v1 compat)
├── pitr.rs                # In-RAM PITR WAL archive queue (retry, timeout, zero disk spill)
├── engine/
│   ├── mod.rs             # Source discovery, manifest reader, SCHED_IDLE helper
│   ├── backup.rs          # Streaming Folder-of-Chunks backup via BackupPlanner + FuelScheduler
│   ├── restore.rs         # Full & single-namespace selective restore + PITR replay
│   └── verify.rs          # Full chunk + Master SHA-256 cryptographic verification
├── target/
│   ├── mod.rs             # BackupTarget trait (put_object, get_object, object_len, WAL)
│   ├── local.rs           # LocalFsTarget (atomic tmp rename + directory fsync)
│   └── s3/
│       ├── mod.rs         # S3Target (streaming per-chunk PUT/GET, zero RAM coalescing)
│       ├── http.rs        # Cached OnceLock rustls ClientConfig (TLS 1.2+1.3, http/1.1)
│       └── sigv4.rs       # AWS SigV4 request signer
└── tests.rs               # Unit tests (local, selective NS, S3 SigV4, profile v2, PITR)
```

## Verification

```bash
cargo test -p zenon-backup
cargo test -p zenon-sim --test backup_dst
cargo test -p zenon-server --test e2e_backup_snapshot
```
