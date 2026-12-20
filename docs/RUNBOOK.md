# Zenon Operations & Verification Runbook

## 1. Host & Kernel Requirements

`zenond` enforces fail-fast Linux kernel capability checks at startup. Required host settings:

- **Kernel:** Linux 6.1+ (6.6 LTS / 6.8+ recommended) with `io_uring` enabled (`kernel.io_uring_disabled = 0`).
- **Filesystem:** `O_DIRECT`-capable filesystem (`ext4`, `xfs`, raw NVMe) for `--data-dir`. Do **not** point `--data-dir` at `tmpfs`.
- **HugePages (Optional Explicit Backing):**
  ```bash
  sudo sysctl -w vm.nr_hugepages=256
  ```
  If `nr_hugepages = 0`, `HugeSlab` falls back automatically to 2 MiB-aligned anonymous `mmap` + `MADV_HUGEPAGE` (THP).

## 2. Running `zenond`

```bash
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release --bin zenond

./target/release/zenond \
  --listen 0.0.0.0:5432 \
  --data-dir /var/lib/zenon \
  --cores 4 \
  --auth scram \
  --user postgres \
  --password "<secret>" \
  --admin-addr 127.0.0.1:8081 \
  --seal-threshold 1000
```

### Admin HTTP Endpoints (`--admin-addr`)
- `GET /health` — liveness & uptime check
- `GET /metrics` — live counters (connections, queries, pre-aggregate hits, WAL flushes, sealed tablets)
- `POST /seal` — trigger immediate Hot-Row → Cold-Sealed-PAX sealing for eligible tablets
- `POST /snapshot` — capture an instant Copy-on-Write (`CowSnapshotManifest`) JSON snapshot

## 3. Running Verification Suites

```bash
# Full workspace formatting, clippy (-D warnings), unit, DST, E2E, and PG parity suite
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Dedicated PostgreSQL / Hermitage / Hot-vs-Cold Differential Oracle suite
cargo test -p zenon-sim --test pg_compat_suite -- --nocapture

# Dedicated WAL Deterministic Simulation Testing (DST)
cargo test -p zenon-wal --test dst -- --nocapture
```

## 4. Auditing Emitted x86-64-v3 Assembly

```bash
rm -f target/release/deps/zenon_*.s
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-sql --lib --release -- --emit asm
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-storage --lib --release -- --emit asm
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo rustc -p zenon-wire --lib --release -- --emit asm
```

Inspect hot-path symbols (`simd_filter_*`, `simd_sum_*`, `seal_checksum`, `verify_checksum`, `encode_data_row`) for zero heap allocs, zero `div`/`idiv`, zero `lock` RMW, and hardware AVX2/SSE4.2 instructions.

## 5. Dual-VM KVM Benchmark Procedure

1. Configure isolated KVM guests with `-cpu host` (`host-passthrough`), disjoint physical `vcpupin`, `virtio-blk` **`cache=none`**, and clean snapshots (`bench-clean`).
2. Stage `target/release/zenond` onto the SUT VM and `target/release/zenon_bench` onto the Client VM.
3. Run setup + Cold-PAX seal + timed workloads from the Client VM while profiling hardware PMU counters on the SUT VM:
   ```bash
   # On Client VM:
   ./zenon_bench --host <SUT_IP> --port 5432 --rows 20000 --workload setup
   curl -X POST http://<SUT_IP>:8081/seal
   ./zenon_bench --host <SUT_IP> --port 5432 --rows 20000 --conns 16 --duration 8 --workload point_select

   # On SUT VM (in parallel):
   sudo perf stat -p $(pgrep -x zenond) -e \
     cycles:u,cycles:k,instructions:u,instructions:k,branches,branch-misses,\
     L1-dcache-loads,L1-dcache-load-misses,L1-icache-load-misses,\
     cache-references,cache-misses,dTLB-loads,dTLB-load-misses,\
     context-switches,cpu-migrations -- sleep 8
   ```
4. Revert both KVM VMs to `bench-clean` (`shut off`) after capturing metrics.
