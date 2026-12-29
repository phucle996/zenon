# `zenon-backup` Thread, Durability & Fault Model

## 1. Concurrency & Scheduling

- **Shadow Lane Isolation:** Scheduled backups run on `zenon-server` Shadow lane 0 (`poll_cron_backup_tick`), completely off frontline OLTP cores.
- **Scoped `SCHED_IDLE` Worker Pool:** `run_parallel_backup`, `run_parallel_restore`, and `verify_backup` spawn `lane_count` scoped OS threads configured with Linux `SCHED_IDLE` so background compression/encryption never steals CPU time from OLTP queries.
- **Per-Lane `FuelScheduler`:** Each worker lane owns an independent `FuelScheduler` driving its assigned `SubTaskDesc` chunks. Shared coordination is limited to a single `AtomicBool` abort flag (`Ordering::Acquire/Release`), an `AtomicU64` uploaded-byte counter, and final collection of chunk index metadata after each chunk completes.
- **Cached S3 TLS Config:** `SYSTEM_S3_TLS_CONFIG: OnceLock<Arc<rustls::ClientConfig>>` initializes once on first HTTPS request and serves all worker lanes lock-free thereafter.

## 2. Durability, Integrity & Fault Invariants

1. **Atomic Commit Point (`manifest.zbm` Last):**
   - Every `chunk_XXXXXX.zbc` is uploaded/fsynced before `manifest.zbm` is written.
   - If a crash or I/O error aborts a backup mid-flight, `manifest.zbm` is never written, so partial directories can never be mistaken for committed backups.
   - `LocalFsTarget` writes every object via a temporary file + `sync_all()` + atomic `rename()` + parent directory `fsync`.
2. **End-to-End Tamper Detection:**
   - Every chunk frame is authenticated with AES-256-GCM (when an AEAD key is configured) and SHA-256 content hashes recorded in `manifest.zbm`.
   - `manifest.zbm` itself is sealed with `master_sha256 = SHA256(header || chunk_index)`. A 1-bit flip in any chunk or manifest fails verification and restore immediately.
3. **Zero Poisoned-Lock Panics:** All `Mutex` guards in S3/engine paths handle errors cleanly without unwrapping poisoned locks.
4. **In-RAM PITR Queue Bound:** `pitr.rs` enforces strict RAM caps (`archive_max_ram_bytes`) and retry deadlines (`archive_timeout_ms`) with zero hidden disk spill, surfacing explicit archive-gap metrics on sustained target outage.
