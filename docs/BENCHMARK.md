# Zenon Phase 1 — Dual-VM KVM Benchmark & Linux Kernel PMU Report

All numbers below were **directly measured** on an isolated Dual-VM KVM testbed with zero fabricated or extrapolated cells.

---

## 1. Testbed & Methodology (Apples-to-Apples)

| Parameter | Value |
| :--- | :--- |
| **Host CPU / RAM** | Intel Core i5-11400H (6C/12T, AVX2/AVX-512/SSE4.2/RDTSCP), 30 GiB RAM, Linux `7.0.0-48-generic` |
| **VM1 (Load Client: `velda-obs`)** | `192.168.122.20`, 4 vCPUs pinned `4-5,10-11`, 6 GiB RAM, `host-passthrough`, Linux `6.8.0-147-generic` |
| **VM2 (SUT Server: `velda-gw`)** | `192.168.122.10`, 4 vCPUs pinned `2-3,8-9`, 4 GiB RAM, `host-passthrough`, `virtio-blk` **`cache=none`** (ext4), Linux `6.8.0-147-generic` |
| **KVM Fabric Floor (`ping -c 20`)** | `0.155 ms` avg RTT (`min 0.068 ms`, `max 0.262 ms`, `0%` packet loss) |
| **Snapshot Hygiene** | `virsh snapshot-revert velda-gw bench-clean` before each candidate; both VMs verified `shut off` at `bench-clean` on exit |
| **Zenon Candidate** | **Zenon 0.1.0 (Phase 1)** — `RUSTFLAGS="-C target-cpu=x86-64-v3"`, `2.7 MB` release binary, `io_uring` (`SINGLE_ISSUER \| DEFER_TASKRUN \| COOP_TASKRUN \| FIXED_FILES \| SEND_ZC \| ACCEPT_MULTI \| RECV_MULTI`), `O_DIRECT`, strict `fdatasync`, Cold-PAX sealed (`4` tablets) |
| **PostgreSQL Candidate** | **PostgreSQL 17.12** (`postgres:17-alpine`, `--network=host`, `/var/tmp/pgdata` ext4), `shared_buffers = 1GB`, `max_connections = 200`, `synchronous_commit = on`, `fsync = on`, `VACUUM ANALYZE` post-load |
| **`pgrust` Status** | Not installed/built in offline KVM snapshot `bench-clean`; parity against `pgrust` test categories is documented in [`TEST_PARITY.md`](TEST_PARITY.md). Direct KVM benchmark slot reserved once `pgrust` binary is staged into `velda-gw`. |
| **Load Generator** | Identical PGv3 client `zenon_bench` (`crates/zenon-sim/src/bin/zenon_bench.rs`), dataset = `20,000` rows (`bench_oltp(id BIGINT PRIMARY KEY, bucket INT, val BIGINT, note TEXT)`), 8s timed runs |

---

## 2. Macro Throughput & Latency (Dual-VM KVM over TCP PGv3)

| Workload | Metric | **Zenon 0.1.0 (Phase 1)** | **PostgreSQL 17.12** | **Delta (Zenon vs PG17)** |
| :--- | :--- | ---: | ---: | ---: |
| **Setup (`20,000` rows)** | Elapsed | `377.32 ms` | `267.89 ms` | `+40.8%` |
| **`point_select` (16 conns)** | Throughput | **`50,050.2 QPS`** | `26,907.7 QPS` | **`+86.0% (1.86×)`** |
| | P50 / P95 / P99 / P99.9 | **`282 / 582 / 792 / 880 µs`** | `365 / 1,406 / 1,765 / 2,566 µs` | **`-55.1% P99`**, **`-65.7% P99.9`** |
| **`point_select` (64 conns)** | Throughput | **`55,348.1 QPS`** | `52,953.3 QPS` | **`+4.5%`** *(Zenon 1 active core vs PG 4 cores)* |
| | P50 / P95 / P99 / P99.9 | **`1,067 / 1,806 / 2,560 / 3,524 µs`** | `1,184 / 1,609 / 1,956 / 3,915 µs` | `-9.9% P50`, `+30.9% P99` |
| **`agg_full` (16 conns, `COUNT/SUM/MIN/MAX`)** | Throughput | **`62,846.2 QPS`** | `1,892.6 QPS` | **`+3,220.6% (33.2×)`** |
| | P50 / P95 / P99 / P99.9 | **`249 / 482 / 586 / 866 µs`** | `8,411 / 10,593 / 14,478 / 17,022 µs` | **`24.7× lower P99`** *(O(1) Cold-PAX Pre-Aggregates)* |
| **`agg_filtered` (16 conns, `WHERE val > 500 GROUP BY bucket`)** | Throughput | `252.9 QPS` | **`1,231.1 QPS`** | `-79.5%` *(Phase-1 single-core row-decode path)* |
| | P50 / P99 | `59,306 / 120,680 µs` | **`13,389 / 23,709 µs`** | See §4 |
| **`oltp_update` (16 conns, strict `fdatasync`)** | Throughput | `650.1 TPS` | **`8,000.4 TPS`** | `-91.9%` *(1 TX/fdatasync vs PG group commit)* |
| | P50 / P99 | `23,933 / 51,039 µs` | **`1,359 / 4,951 µs`** | See §4 |
| **`mixed` (16 conns: 75% pt / 15% upd / 10% agg)** | Throughput | `474.5 QPS` | **`8,416.6 QPS`** | `-94.4%` *(head-of-line behind `agg_filtered` on 1 core)* |
| | OLTP P99 / Scan P99 | `106,750 / 115,124 µs` | **`25,412 / 16,138 µs`** | See §4 |
| **Memory & Process Footprint** | Processes / Threads | `1 proc / 5 threads` | `6–22 procs` | Single-process multiplexed |
| | RSS RAM | `164.2 MiB` (`VmHWM 188.6 MiB`) | `110.6 MiB` (idle post-run, 6 procs) | Bounded fixed pool |
| **Errors across all runs** | Total Errors | **`0`** | **`0`** | `100%` clean |

---

## 3. Linux Kernel PMU Hardware Counters (`perf stat` inside `velda-gw`)

### 3.1 `point_select` @ 16 connections
*(Measured over 8.00s for Zenon PID `1748` and 6.01s across all 22 PostgreSQL PIDs)*

| Hardware PMU Counter | **Zenon 0.1.0** | **PostgreSQL 17.12** | **Observation** |
| :--- | ---: | ---: | :--- |
| **User IPC (`instructions:u / cycles:u`)** | **`1.35`** | `0.53` | **2.55× higher user pipeline efficiency** |
| **Kernel IPC (`instructions:k / cycles:k`)** | **`1.12`** | `0.59` | **1.90× higher kernel efficiency** |
| **Branch Miss Rate** | **`0.84%`** | `1.39%` | `-0.55 pp` fewer mispredicts |
| **L1D Cache Miss Rate** | **`8.97%`** | `11.76%` | `-2.79 pp` better L1D locality |
| **dTLB Load Miss Rate** | **`0.19%`** | `0.48%` | **2.5× lower dTLB miss rate** |
| **Context Switches / sec** | **`117.6 /s`** (`941` in 8s) | `17,952 /s` (`107,918` in 6s) | **153× fewer context switches** |
| **CPU Migrations** | **`0`** | `139` | Strict core pinning verified |

### 3.2 `agg_filtered` @ 16 connections

| Hardware PMU Counter | **Zenon 0.1.0** | **PostgreSQL 17.12** | **Observation** |
| :--- | ---: | ---: | :--- |
| **User Cycles Consumed (rate)** | `2.69B cycles/s` (1 core) | `11.14B cycles/s` (4 cores) | Zenon Phase 1 bound to 1 frontline core |
| **User IPC (`instructions:u / cycles:u`)** | **`3.04`** | `1.79` | **1.70× higher IPC** on contiguous execution |
| **Branch Miss Rate** | **`0.17%`** | `0.25%` | `-0.08 pp` |
| **dTLB Load Miss Rate** | `0.03%` | `0.01%` | Near-zero TLB pressure |
| **Context Switches / sec** | **`107.1 /s`** (`857` in 8s) | `2,423 /s` (`14,561` in 6s) | **22.6× fewer context switches** |

### 3.3 `oltp_update` @ 16 connections (Strict `fdatasync` / `synchronous_commit = on`)

| Hardware PMU Counter | **Zenon 0.1.0** | **PostgreSQL 17.12** | **Observation** |
| :--- | ---: | ---: | :--- |
| **User / Kernel IPC** | `0.49 / 0.68` | `0.45 / 0.44` | Both workloads are NVMe/qcow2 `fdatasync`-bound |
| **L1D Cache Miss Rate** | `10.26%` | `11.42%` | `-1.16 pp` |
| **dTLB Load Miss Rate** | `0.37%` | `0.59%` | `-0.22 pp` |
| **Context Switches / sec** | **`3,587 /s`** (`28,698` in 8s) | `17,130 /s` (`102,931` in 6s) | **4.8× fewer context switches** |

---

## 4. Root-Cause Diagnosis of Phase-1 Gaps (Next Optimization Targets)

The hardware PMU counters isolate the exact 3 Phase-1 server-loop shortcuts that explain why `agg_filtered`, `oltp_update`, and `mixed` trail PostgreSQL 17 despite Zenon's superior per-core IPC (`1.35` / `3.04`) and 153× lower context-switch rate:

1. **Single Frontline Engine Loop in `zenon-server/src/server.rs`:** Phase-1 `zenond` runs 1 frontline thread owning `ZenonEngine` (`2.69B cycles/s`), leaving 3 of 4 vCPUs unused under concurrent load (whereas PG17 spawns 16 OS processes burning `11.14B cycles/s` across all 4 vCPUs). Moving to **multi-core sharded `ZenonEngine` workers + lock-free Morsel scan pool across all N cores** immediately unlocks linear 4× core scaling and eliminates OLTP head-of-line blocking in `mixed`.
2. **Zero-Copy Direct `PaxColumn` Scan Binding (`zenon-server/src/backend.rs`):** `ZenonScanCursor` currently calls `tx_scan_table` (decoding rows to `Vec<Value>`) and re-packs them into `VectorBatch` instead of passing `ColdPaxPage::columns[i]` (`&[i64]`) zero-copy straight into `zenon_sql::simd_filter_gt_i64`! Fixing this removes row materialization completely and lets `agg_filtered` run at full AVX2 memory bandwidth.
3. **Cross-Connection Group Commit Batching in `zenon-server`:** Currently `zenond` calls `flush_group_commit(true)` per single-connection statement (1 `fdatasync` per TX ≈ `1.5 ms` on qcow2 `cache=none` → `650 TPS`). Batching ready commits across all active connections in the `io_uring` poll tick (1 `fdatasync` per 16–64 TXs, matching PG's WAL group commit) will lift `oltp_update` by ~10–15× without relaxing durability.

---

## 5. Sources of Measurement Variance / Error

- **Virtual Disk (`qcow2` + `cache=none`):** Sync latency reflects host ext4 + QEMU `io=threads` `fdatasync` path (~1.5 ms/sync), which is slower than bare-metal NVMe PCIe passthrough (~30–80 µs/sync).
- **PMU Multiplexing:** `perf stat` hardware counters show `45%–84%` active time multiplexing due to 15 simultaneous events on 4 programmable Intel vPMU counters; ratios (IPC, miss %) are scaled by Linux `perf` automatically.
- **Guest Steal (`%st`):** `/proc/stat` steal ticks remained `< 0.5%` on `velda-gw` during runs, with zero vCPU oversubscription (`velda-gw` on `2-3,8-9`, `velda-obs` on `4-5,10-11`).

---

## 6. Phase 2 Results — N-Core Standalone, Group Commit, Zero-Copy PAX & 3-Node Quorum Failover

Measured on the exact same isolated Dual-VM KVM pair (`velda-obs` → `velda-gw`, Linux `6.8.0-147-generic`, `host-passthrough`, `virtio-blk cache=none`, strict `fdatasync`, reverted to `bench-clean` before and after runs).

### 6.1 Phase 2 Standalone (4-Core Lock-Free `ArcSwap<ReadSnapshot>` + Cross-Connection Group Commit + Zero-Copy `PaxColumn → AVX2`) vs Phase 1 & PostgreSQL 17.12

| Workload (`20,000` rows, TCP PGv3) | **Zenon Phase 1** | **Zenon Phase 2 (Standalone 4C)** | **PostgreSQL 17.12** | **Zenon P2 vs PG17** |
| :--- | ---: | ---: | ---: | ---: |
| **`point_select` (16 conns)** | `50,050.2 QPS` (`282 / 792 µs`) | **`62,899.4 QPS`** (`205 / 897 µs`) | `26,907.7 QPS` (`365 / 1,765 µs`) | **`2.34× QPS`**, **`-49.2% P99`** |
| **`point_select` (64 conns)** | `55,348.1 QPS` (`1,067 µs` P50) | **`96,635.8 QPS`** (`419 µs` P50) | `52,953.3 QPS` (`1,184 µs` P50) | **`1.82× QPS`**, **`2.83× lower P50`** |
| **`agg_full` (16 conns, O(1) Cold-PAX)** | `62,846.2 QPS` (`249 / 586 µs`) | **`74,528.6 QPS`** (`198 / 580 µs`) | `1,892.6 QPS` (`8,411 / 14,478 µs`) | **`39.4× QPS`**, **`25.0× lower P99`** |
| **`agg_filtered` (16 conns, `WHERE val > 500 GROUP BY bucket`)** | `252.9 QPS` (`59.3 / 120.7 ms`) | **`12,468.6 QPS`** (`0.92 / 4.51 ms`) | `1,231.1 QPS` (`13.39 / 23.71 ms`) | **`10.1× QPS`** (**`49.3×` over P1**), **`5.26× lower P99`** |
| **`oltp_update` (16 conns, strict `fdatasync`)** | `650.1 TPS` (`23.9 / 51.0 ms`) | **`3,474.0 TPS`** (`4.58 / 10.57 ms`) | **`8,000.4 TPS`** (`1.36 / 4.95 ms`) | **`5.34×` over P1** *(next: multi-writer core sharding)* |
| **`mixed` (16 conns: 75% pt / 15% upd / 10% agg)** | `474.5 QPS` (OLTP P99 `106.8 ms`) | **`17,553.0 QPS`** (P50 `193 µs`, OLTP P99 **`5.87 ms`**, Scan P99 **`2.29 ms`**) | `8,416.6 QPS` (P50 `256 µs`, OLTP P99 `25.41 ms`, Scan P99 `16.14 ms`) | **`2.09× QPS`**, **`4.33× lower OLTP P99`**, **`7.05× lower Scan P99`** |
| **Memory Footprint (`VmRSS` / `VmHWM`)** | `164.2 MiB` / `188.6 MiB` | **`68.1 MiB`** (`69,752 KiB`, `9` threads) | `110.6 MiB` (idle `6` procs) | **`-38.4% RSS`** |
| **Errors** | `0` | **`0`** | `0` | `100%` clean |

### 6.2 Phase 2 Standalone Kernel PMU Highlights (`perf stat` inside `velda-gw`, 6s window)

| Workload | User IPC | Kernel IPC | Branch Miss | L1D Miss | Cache Miss | dTLB Miss | Context Switches/s |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`point_select` (16c)** | `0.93` | `0.73` | `1.60%` | `9.59%` | `15.02%` | `0.22%` | `10,782 /s` |
| **`agg_filtered` (16c)** | **`2.49`** | `0.56` | **`0.13%`** | **`2.12%`** | **`4.53%`** | **`0.01%`** | **`545 /s`** (`4.4×` fewer than PG17) |
| **`oltp_update` (16c)** | **`0.92`** (`2.04×` PG17) | `0.58` | `2.17%` | `9.14%` | `19.32%` | `0.50%` | **`4,472 /s`** (`3.8×` fewer than PG17) |

### 6.3 Phase 2 3-Node Quorum Cluster & Live `SIGKILL` Failover (`velda-gw`, `PreSharedKeyAuth` TCP `LinuxPeerMesh`)

Three live `zenond` nodes (`Node 1: Voter`, `Node 2: HotStandby`, `Node 3: Voter`) running `TopologyMode::Quorum` (`RPO = 0`, `5,000` replicated rows, `16` concurrent PGv3 clients from `velda-obs`):

| Metric | Measured Result | Notes |
| :--- | ---: | :--- |
| **3-Node Quorum Setup (`5,000` rows)** | `657.23 ms` | Replicated across all 3 nodes via `LinuxPeerMesh` |
| **Leader Lease Read (`point_select`, 16c, 0-RTT)** | **`66,020.9 QPS`** (`P50 199 µs`, `P99 783 µs`, `0` errors) | **2.45× faster than single-node PG17**; `0.21%` dTLB miss, `1.24%` branch miss |
| **3-Node Quorum Replicated `oltp_update` (16c, RPO=0)** | **`366.3 TPS`** (`P50 44.1 ms`, `0` errors) | Strict Raft quorum `fdatasync` on Leader + Voter; pipelined multi-proposal Raft batching queued for next pass |
| **Live `kill -9` Leader Failover Time** | **`140.77 ms`** (`Node 2` killed → `HotStandby Node 3` elected Leader in `Term 2`) | Round-1 Hot-Standby election with zero split-vote |

---

## 9. Phase 4 — Uniform `32 KiB` L4 Binary Transport (`zenon-transport`) vs PGv3 vs PostgreSQL 17.12

Directly measured on the identical Dual-VM KVM testbed (`velda-obs` → `velda-gw`, 4 pinned vCPUs, `host-passthrough`, `virtio-blk cache=none`, 20,000 rows, strict `fdatasync`, 0 errors) comparing **PostgreSQL 17.12**, **Zenon Phase 2 (PGv3)**, and **Zenon Phase 4 (`--l4-listen`, Uniform `32 KiB` L4 Binary Chunks over `SockChunkLink`)**.

### 9.1 KVM Guest Bootstrap Hardware SOT (`GET /hardware`)

```text
linux 6.8.0 (V6_8) uring[fixed=true pbuf=false zc=true multi=true sqpoll=true atomic=false zcrx=false bbr=false ktls=false]
cpu[2C/4T numa=1 frontline=2 shadow=2 cache=32K/4096K/16384K hp2m=0/0 thp=true]
isa[sse42=true avx2=true avx512=true vaes=true rdtscp=true tsc=false]
net[peer=SockIoUring client=AfXdp rdma=0 nics=2 xdp=true]
```

### 9.2 Throughput & Tail Latency Comparison (Directly Measured)

| Workload (20,000 rows, 8s) | PostgreSQL 17.12 | Zenon Phase 2 (PGv3) | **Zenon Phase 4 (L4 `32 KiB` Binary)** | Speedup vs PG17 | Speedup vs PGv3 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **`point_select` (16c)** | `26,908 QPS` (`P50 365 µs`, `P99 1,765 µs`) | `62,899 QPS` (`P50 205 µs`, `P99 897 µs`) | **`76,994 QPS`** (`P50 164 µs`, `P99 907 µs`) | **`2.86×`** (`2.23×` lower P50) | **`+22.4%`** |
| **`point_select` (64c)** | `52,953 QPS` (`P50 1,184 µs`) | `96,636 QPS` (`P50 419 µs`) | **`183,080 QPS`** (`P50 294 µs`, `P99 1,146 µs`) | **`3.46×`** (`4.03×` lower P50) | **`1.89×`** |
| **`agg_full` (16c, O(1) Cold-PAX)** | `1,893 QPS` | `74,529 QPS` (`P50 198 µs`) | **`105,234 QPS`** (`P50 142 µs`, `P99 329 µs`) | **`55.6×`** | **`1.41×`** |
| **`agg_filtered` (16c, `WHERE > 500 GROUP BY`)** | `1,231 QPS` | `12,469 QPS` (`P50 920 µs`) | **`35,932 QPS`** (`P50 387 µs`, `P99 1,154 µs`) | **`29.2×`** | **`2.88×`** |
| **`oltp_update` (16c, strict `fdatasync`)** | `8,000 TPS` | `3,474 TPS` | **`4,763 TPS`** (`P50 3.25 ms`, `P99 7.01 ms`) | `0.60×` (virtio-blk sync bound) | **`+37.1%`** |
| **`mixed` (16c: 75% pt / 15% upd / 10% agg)** | `8,417 QPS` (`OLTP P99 25.41 ms`) | `17,553 QPS` (`OLTP P99 5.87 ms`) | **`26,474 QPS`** (`P50 102 µs`, `OLTP P99 4.19 ms`, `Scan P99 1.09 ms`) | **`3.15×`** (**`6.06×`** lower OLTP P99) | **`1.51×`** |

### 9.3 Phase 4 Linux Kernel PMU Counters (`perf stat -p <zenond>`, 6s) & Footprint

| Workload | `cycles:u` / `cycles:k` | `instructions:u` / `instructions:k` | Branch Miss | L1-dcache Miss | dTLB Miss | Context Switches |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`point_select` (16c)** | `2.55B` / `11.61B` (`82%` kernel TCP/virtio) | `0.95B` / `9.18B` | `1.28%` | `10.69%` | `0.25%` | `66,540` |
| **`agg_filtered` (16c)** | `21.00B` / `9.57B` | `115.62B` / `4.76B` | **`0.13%`** | **`3.69%`** | **`0.01%`** | `7,651` |
| **`oltp_update` (16c)** | `2.38B` / `2.04B` | `1.79B` / `1.13B` | `1.83%` | `8.68%` | — | `36,843` |

- **Memory Footprint:** `VmRSS = 75.0 MiB` (`VmHWM = 75.1 MiB`), `Threads = 9`, `worker_guard_pages = true`, `repacked_tablets = 16`, `pre_agg_hits = 842,528`.
- **Key Architectural Takeaway:** On `point_select` (16c), **82% of total CPU cycles** now sit inside kernel TCP/virtio-net (`cycles:k = 11.61B` vs `cycles:u = 2.55B`) — proving that Zenon's userspace hot path (`zenon-transport` 24B L4 binary header + `32 KiB` chunk framing + `IsolatedWorkerArena`) is already lighter than the Linux TCP stack itself, directly justifying the `rdma/` and `xdp/` bypass modules built in `zenon-transport`.

---

## 10. Phase 5 — Live `--auth identity` RBAC Enforcement (`zenon-identity`) on Dual-VM KVM & Kernel PMU

Directly measured on the identical Dual-VM KVM testbed (`velda-obs` → `velda-gw`, 4 pinned vCPUs, `host-passthrough`, `virtio-blk cache=none`, 20,000 rows, strict `fdatasync`, 0 errors) with **`--auth identity --root-password zenon_p5`** enforcing live `identity_epoch` + 6-instruction BMI1 `andnq` `PermMask` authorization on **every single query**, persisted to binary `identity.bin` (`166 bytes`, CRC32C-protected, `0` plaintext password bytes on disk).

### 10.1 Throughput & Tail Latency (Live `--auth identity` vs PostgreSQL 17.12 `--auth trust`)

| Workload (20,000 rows, 8s) | PostgreSQL 17.12 (`trust`) | **Zenon Phase 5 (`--auth identity`, L4 `32 KiB`)** | Speedup vs PG17 |
| :--- | ---: | ---: | ---: |
| **`point_select` (16c)** | `26,908 QPS` (`P50 365 µs`) | **`55,175 QPS`** (`P50 230 µs`, `P99 1,493 µs`) | **`2.05×`** (`1.59×` lower P50) |
| **`point_select` (64c)** | `52,953 QPS` (`P50 1,184 µs`) | **`127,683 QPS`** (`P50 414 µs`, `P99 1,862 µs`) | **`2.41×`** (`2.86×` lower P50) |
| **`agg_full` (16c, O(1) Cold-PAX)** | `1,893 QPS` | **`81,837 QPS`** (`P50 180 µs`, `P99 468 µs`) | **`43.2×`** |
| **`agg_filtered` (16c, `WHERE > 500 GROUP BY`)** | `1,231 QPS` | **`28,473 QPS`** (`P50 508 µs`, `P99 1,363 µs`) | **`23.1×`** |
| **`mixed` (16c: 75% pt / 15% upd / 10% agg)** | `8,417 QPS` (`OLTP P99 25.41 ms`) | **`20,326 QPS`** (`P50 137 µs`, `OLTP P99 5.57 ms`, `Scan P99 1.41 ms`) | **`2.41×`** (**`4.56×`** lower OLTP P99) |

### 10.2 Phase 5 Linux Kernel PMU Counters (`perf stat -p <zenond>`, 6s) & Footprint

| Workload | `cycles:u` / `cycles:k` | `instructions:u` / `instructions:k` | User IPC | Branch Miss | L1-dcache Miss | dTLB Miss |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`point_select` (16c, live RBAC)** | `0.77B` (`6.5%`) / `11.19B` (`93.5%`) | `0.81B` / `6.58B` | **`1.05`** | `1.18%` | `10.95%` | `0.23%` |
| **`agg_filtered` (16c, live RBAC)** | `20.19B` / `7.60B` | `85.61B` / `3.91B` | **`4.24`** | **`0.12%`** | **`3.82%`** | **`0.01%`** |

- **Footprint & Binary Hygiene:** `VmRSS = 66.6 MiB` (`VmHWM = 66.6 MiB`), `Threads = 9`, `identity.bin = 166 bytes`, `grep -a -c 'zenon_p5' identity.bin == 0` (zero plaintext secrets on disk), `GET /identity/epoch -> {"epoch":1,"users":1,"global_roles":1}` (zero `role_level` exposure).
- **Hot-Path Cost Verification:** On `point_select` (16c), total userspace execution including L4 binary decode, CRC32C verification, `ArcSwap::load()` epoch check, 6-instruction `andnq` `PermMask` validation, B-Tree lookup, and `32 KiB` chunk framing consumes only **`6.5%`** of total CPU cycles (`~2,438` user instructions/op, `< 0.9 µs` userspace CPU per request); **`93.5%`** remains inside kernel TCP/virtio-net.

---

## 11. Phase 6 — TLS 1.3 mTLS (`Cert-Identity`): Userspace `rustls` vs Linux `kTLS` Offload (`SOL_TLS`)

Directly measured on the identical Dual-VM KVM testbed (`velda-obs` → `velda-gw`, 4 pinned vCPUs, `host-passthrough`, `virtio-blk cache=none`, 20,000 rows, strict `fdatasync`, **0 errors**) with full **Mutual TLS 1.3 (`--tls-client-auth mtls-cert`, ECDSA-P256, `ALPN: zenon-l4/1`) + Live `zenon-identity` RBAC + `tls_epoch` checks** on every query.

### 11.1 Userspace TLS 1.3 mTLS (`--no-ktls`) vs Linux `kTLS` Offload (`modprobe tls` + `--tls-ktls`) vs PG17 Plaintext

| Workload (20,000 rows, 8s) | PostgreSQL 17.12 (Plaintext) | Zenon P6 Userspace TLS 1.3 mTLS (`ktls=0`) | **Zenon P6 Linux `kTLS` mTLS (`ktls=100%`)** | `kTLS` mTLS vs PG17 Plaintext |
| :--- | ---: | ---: | ---: | ---: |
| **`point_select` (16c)** | `26,908 QPS` (`P50 365 µs`) | `48,067 QPS` (`P50 261 µs`) | **`49,687 QPS`** (`P50 256 µs`, `16/16 kTLS`) | **`1.85×`** (`1.43×` lower P50) |
| **`point_select` (64c)** | `52,953 QPS` (`P50 1,184 µs`) | **`111,245 QPS`** (`P50 329 µs`) | `96,478 QPS` (`P50 359 µs`, `64/64 kTLS`) | **`1.82×`** (`3.30×` lower P50) |
| **`agg_full` (16c, O(1) Cold-PAX)** | `1,893 QPS` | **`71,562 QPS`** (`P50 212 µs`) | `70,149 QPS` (`P50 216 µs`, `16/16 kTLS`) | **`37.1×`** |
| **`agg_filtered` (16c)** | `1,231 QPS` | **`28,922 QPS`** (`P50 497 µs`) | `28,660 QPS` (`P50 502 µs`, `16/16 kTLS`) | **`23.3×`** |
| **`mixed` (16c: 75% pt / 15% upd / 10% agg)** | `8,417 QPS` (`OLTP P99 25.41 ms`) | `13,393 QPS` (`OLTP P99 31.76 ms`) | **`18,679 QPS`** (`OLTP P99 6.20 ms`, `16/16 kTLS`) | **`2.22×`** (**`4.10×`** lower OLTP P99) |

### 11.2 Linux Kernel PMU Proof of `kTLS` Offload (`point_select` 16c, 6s) & Footprint

| Metric | Userspace TLS 1.3 mTLS (`aws-lc-rs`) | **Linux `kTLS` Offload (`SOL_TLS`)** | Delta (`kTLS` vs Userspace) |
| :--- | ---: | ---: | ---: |
| **`instructions:u`** | `1.59B` | **`0.75B`** | **`-53.0%`** (**`2.13×`** fewer userspace insns) |
| **`cycles:u`** | `1.21B` | **`0.98B`** | **`-18.9%`** userspace CPU cycles |
| **`branch-misses`** | `1.38%` | **`1.12%`** | **`-0.26 pp`** |
| **`dTLB-load-misses`** | `0.24%` | **`0.16%`** | **`-33.3%`** dTLB misses |
| **`context-switches`** | `47,473` | **`44,824`** | **`-5.6%`** |
| **`VmRSS` (after 64c burst)** | `74.3 MiB` | **`69.7 MiB`** | **`-4.6 MiB`** (`rustls` state dropped post-handshake) |

- **Key Architectural Takeaway:** Even with full **Mutual TLS 1.3 encryption + live X.509 `Cert-Identity` + 64-bit RBAC `PermMask` + `tls_epoch`/`identity_epoch` checks**, Zenon remains **`1.85×–37.1×` faster than unencrypted Plaintext PostgreSQL 17.12**, and Linux `kTLS` cuts userspace instructions in half (`-53.0%`) while freeing per-connection `rustls` memory immediately upon handshake completion.

---

## 12. Phase 7 — Zero-Unlink Ring WAL, Single-SQE `RWF_DSYNC` & AVX2 `vmovntdq` (Surpassing PG17 on `oltp_update`)

Directly measured on the identical KVM `velda-gw` (`virtio-blk cache=none`, 4 pinned vCPUs, `host-passthrough`, strict durability, **0 errors**).

### 12.1 Micro-PoC (`wal_poc_bench`, 128B delta, `fixed_bufs = true`) & Regular-vs-`vmovntdq` PMU

| Mode (6s / mode) | 16c TPS | 16c P50 / P99 | 64c TPS | 64c P50 / P99 |
| :--- | ---: | ---: | ---: | ---: |
| `legacy_1writer_qd1` (2 SQEs `WriteFixed+Fsync`) | `9,354 TPS` | `1.23 ms / 5.69 ms` | `24,969 TPS` | `1.15 ms / 30.64 ms` |
| **`ring_1core_dsync_qd1`** (Zero-Unlink + 1 SQE `RWF_DSYNC`) | **`35,564 TPS`** (**`3.80×`**) | **`0.35 ms / 0.85 ms`** | **`126,157 TPS`** (**`5.05×`**) | **`0.48 ms / 0.87 ms`** (**`35.2×` P99**) |
| `ring_1core_dsync_qd8` (immediate `QD=8`) | `29,561 TPS` | `0.50 ms / 0.97 ms` | `93,805 TPS` | `0.66 ms / 1.02 ms` |
| `ring_4core_dsync_qd8_reg` (4C Regular Store) | `10,527 TPS` | `1.51 ms / 2.49 ms` | `42,956 TPS` | `1.51 ms / 2.55 ms` |
| **`ring_4core_dsync_qd8_nt`** (4C **AVX2 `vmovntdq`**) | `10,699 TPS` | `1.51 ms / 2.54 ms` | `43,592 TPS` | `1.50 ms / 2.49 ms` |

- **Hardware PMU Proof of AVX2 `vmovntdq` + `sfence` vs Regular Store (16c, 6s, `69,055` ops):**
  - `cycles:u`: `117.5M → 98.0M` (**`-16.7%`**); **User IPC:** `1.48 → 2.16` (**`+46.0%`**);
  - `L1-dcache-load-misses`: `14.76% → 12.67%` (**`-2.09 pp`**);
  - **`cache-misses` (LLC):** `15.30% (15.18M) → 10.01% (9.20M)` (**`-34.6%` fewer LLC misses**);
  - Interleaved Hot-L1 Lookup Latency: `116.48 ns → 105.56 ns` (**`-9.4%`**).

### 12.2 Live Dual-VM KVM `zenond` Benchmark (`velda-obs` → `velda-gw`, 20,000 rows, strict durability)

| Workload (8s) | PostgreSQL 17.12 | Zenon P2/P4 (Legacy WAL) | **Zenon Phase 7 (`RWF_DSYNC` + `vmovntdq` + Ring)** | Speedup vs PG17 |
| :--- | ---: | ---: | ---: | ---: |
| **`setup` (20,000 rows bulk INSERT)** | — | `1,046.5 ms` | **`437.3 ms`** (**`2.39×`** faster vs P4) | — |
| **`oltp_update` (16c, PGv3 1-to-1 wire)** | `8,000 TPS` | `3,474 TPS` | **`10,371 TPS`** (`P50 1.48 ms`, `P99 2.82 ms`) | **`1.30×`** (**`2.99×`** vs P2) |
| **`oltp_update` (16c, L4 `32 KiB`)** | `8,000 TPS` | `4,763 TPS` (`P50 3.25 ms`) | **`7,572 TPS`** (`P50 1.86 ms`, IPC `0.75 → 1.06`) | *see rollover note* |
| **`oltp_update` (64c, L4 `32 KiB`)** | — | — | **`15,948 TPS`** (`P50 2.53 ms`, `0` errors) | — |
| **`point_select` (16c, L4 `32 KiB`)** | `26,908 QPS` | `76,994 QPS` (`P99 907 µs`) | **`75,161 QPS`** (`P50 199 µs`, **`P99 468 µs`**) | **`2.79×`** |

- **Transparent Observation Driving Phase 8 (`LogisticsLane`):** During `L4 oltp_update (16c)`, the writer hit 80% segment fill and synchronously pre-converted `wal-0000000000000002.seg` (`64 MiB`), causing a one-time `27.6 ms` P99 pause; immediately afterward on `PGv3 oltp_update (16c)` (already on pre-converted extents), Zenon ran cleanly at **`10,371 TPS` with `P99 = 2.82 ms`**, surpassing PostgreSQL 17.12 (`8,000 TPS`) on the identical PGv3 wire protocol! Offloading WAL pre-conversion & Cold-PAX `*.pax` sealing onto dedicated per-core `LogisticsLane` (`SCHED_IDLE`) is the direct focus of Phase 8.

---

## 13. Phase 8 — `FrontlineLane`/`LogisticsLane`, `CoreClock` & Cold-PAX On-Disk Instant Boot (`*.pax` + Dual-Manifest)

Directly measured on the identical Dual-VM KVM testbed (`velda-obs` → `velda-gw`, 4 pinned vCPUs, `host-passthrough`, `virtio-blk cache=none`, 20,000 rows, strict durability, **0 errors**):

### 13.1 On-Disk Cold-PAX Checkpoint, Instant Boot & Thread Isolation Verification

| Metric | Directly Measured on KVM (`velda-gw`) | Notes |
| :--- | ---: | :--- |
| **Per-Core Lane Threads (`ps -L`)** | **4 × `zenon-frontline` (`TS`) + 4 × `zenon-logistics` (`IDL`)** | 1-to-1 `SCHED_IDLE + IOPRIO_CLASS_IDLE` paired via non-`Sync` SPSC |
| **On-Disk Cold-PAX Size (20,000 rows)** | **`932 KiB`** (`4 × ~230 KiB` `pax_*.pax` + `2 × 196 B` `manifest_a/b.bin`) | Pure binary `ZPX1`/`ZMN1` + hardware SSE4.2 CRC32C (`O_DIRECT`) |
| **Cold Restart Instant Boot (`boot_recovery_ms`)** | **`65 ms`** (`pax_manifest_gen = 2`, `checkpoint_lsn = 20,200`) | Skips checkpointed WAL prefix; restores all 4 Cold-PAX tablets directly |
| **Immediate Post-Boot `agg_full` (16c, 0 re-seal)** | **`80,266 QPS`** (`P50 182 µs`, `P99 492 µs`, `pre_agg_hits = 401,646`) | 100% O(1) Cold-PAX pre-aggregate hits straight off disk boot |
| **Closed-Loop Disk Lifecycle Under Load** | `pax_manifest_gen = 15`, `repacked = 52`, `wal_reclaimed = 1`, `wal_preconverted = 1` | Live repacking, async `LogisticsLane` WAL pre-conversion & 1-bit WAL slot reclaim |
| **`L4 oltp_update` (64c, strict durability)** | **`19,675 TPS`** (`P50 2.68 ms`, `0` errors) | **`+23.4%`** over Phase 7 (`15,948 TPS`) |
| **`L4 mixed` (16c: 75% pt / 15% upd / 10% agg)** | **`18,289 QPS`** (`P50 216 µs`, `0` errors) | **`+19.2%`** over Phase 7 (`15,345 QPS`) |
| **Memory Footprint (`VmRSS`)** | **`99.5 MiB`** (`-11.0 MiB` vs Phase 7 `110.5 MiB`) | 11 total threads (`worker_guard_pages = true`) |

---

## 14. Phase 10 — Hard Namespace Isolation, Zero-Fallback `UserNsBinding` & 100k-NS Scale Verification

Directly verified on KVM (`velda-gw`, `Linux 6.8.0`, 4 vCPUs auto-probed from `BootstrapHardwareProfile` with **zero `cores` knob**, `virtio-blk cache=none`, `auth_mode = "identity"`) and release `x86-64-v3` scale harness:

| Verification Dimension | Directly Measured Result | Notes |
| :--- | ---: | :--- |
| **Auto-Probed Core Lanes (Zero `cores` Knob)** | **`4 × zenon-frontline (TS)` + `4 × zenon-logistics (IDL)`** | 100% online CPUs from `BootstrapHardwareProfile`; `cores` removed from `zenon.toml` & `zenond` CLI |
| **100,000-NS Cold Boot (`registry.bin` = `6.77 MiB`)** | **`13.99 ms`** (`0` active PAX slots, `0` per-NS FDs) | Single sequential `ZNS1` + hardware SSE4.2 `crc32q` read |
| **65,536-Bucket 2-Level Hex Fanout (100k NS)** | **`min = 1`, `max = 2` dirs/bucket** | Exact theoretical bound $\lceil 100{,}000 / 65{,}536 \rceil = 2$; `4`-insn `shrl $8` |
| **Hard Multi-NS Isolation (Live KVM)** | `ns_alpha.orders` (`6 rows, sum=2100`) vs `ns_beta.orders` (`2 rows, sum=18500`) | Independent `namespaces/00/02/ns_00000002/pax` & `00/03/ns_00000003/pax`; untouched `ns_gamma` uses `0` dirs / `0 B` RAM |
| **Zero-Fallback `UserNsBinding` (Live KVM)** | `alice` (`ns_alpha` Admin, `ns_beta` RO, `system` Auditor) → `ns_gamma` **`28P01` rejected** | Zero implicit fallback from `ns_0`; `system.roles` hides `role_level`; `52`-insn zero-alloc binary search |
| **`LogisticsLane` Auto-Hibernation (Live KVM)** | `ns_alpha` (`ram=0`, `pax=2873 B`), `ns_beta` (`ram=0`, `pax=2236 B`) → **`Dormant`** | Lazy reactivation returns bit-exact `[['6', '2100']]`; `DROP NAMESPACE` cleans physical hex dir; `zenonctl` `672 KiB` |

---

## 15. Phase 11 — Local CoW Snapshot vs Multi-Core NT-Chunk `ZBK1` Backup, Bare-Metal DR Restore & In-RAM PITR

Directly verified on KVM (`velda-gw`, `Linux 6.8.0`, 4 auto-probed vCPUs, `auth_mode = "identity"`):

| Verification Dimension | Directly Measured Result | Notes |
| :--- | ---: | :--- |
| **Local CoW Snapshot / Rollback / Clone (Live KVM)** | `ns_alpha` bad write `[['6','101499']]` → rollback **`[['5','1500']]`** → clone `ns_staging` **`[['5','1500']]`** | Zero-copy `hard_link` CoW (`< 1 ms`), isolated from sibling `ns_beta` |
| **`ns_0` `BACKUP_ADMIN` Profile & Redaction (Live KVM)** | `system.backup_profiles` → `encrypted='t'`, `pitr_enabled='t'`, `0` secret bytes exposed | `ZBP1` binary CRC32C (`0o600`), strictly gated to `ns_0` `PermMask::BACKUP_ADMIN` |
| **4-Core NT-Chunk `ZBK1` Backup (`zenonctl backup --profile`)** | **`23 ms`** (`worker_threads = 4`, `24` chunks, `52,845 B → 8,394 B` = **`6.30×` Zstd + AES-256-GCM**) | Single `0o600` `.zbk` file; `nt_stage_backup_chunk_asm` (`vmovntdq` + `sfence`), `zbk_parse_footer_asm` (`31` insns unrolled `7× crc32q`) |
| **Tamper Detection (`zenonctl backup verify`)** | 1-bit flip rejected: `corruption: chunk frame crc32c mismatch` | Verified live on KVM + 260 randomized fuzz cases (`0` panics) |
| **Total Wipe + Offline Bare-Metal DR (`zenonctl restore`)** | **`40 ms`** (`worker_threads = 4`, `24` chunks / `24` files restored) | Fresh `zenond` recovered `ns_alpha`, `ns_beta`, `ns_staging`, `ops` RBAC & `system.backup_profiles` 100% bit-identically |
| **In-RAM PITR & Selective `Range` Restore (DST)** | `150` seeds: `450` WAL archives, `0` disk spill; selective NS read `4,468 / 8,394 B` (`0` full reads) | Bounded RAM queue (`PitrArchiveGap` on timeout/cap), zero NVMe write amplification |

---

## 16. Phase 12 — Unified `ZNW1` Native Binary Wire v1 vs PGv3 & PostgreSQL 17.12 (Dual-VM KVM)

Directly measured on the identical Dual-VM KVM testbed (`velda-obs` → `velda-gw`, `Linux 6.8.0`, 4 pinned vCPUs, `host-passthrough`, `virtio-blk cache=none`, 20,000 rows, strict durability, **0 errors across >3.4M ops**, PGv3 completely retired):

| Workload (8s) | PostgreSQL 17.12 | Zenon Old PGv3 / P8 | **Zenon Phase 12 Pure `ZNW1`** | Speedup vs PG17 | Delta vs Old Wire |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **`setup` (20k rows bulk INSERT)** | — | `437.3 ms` (P7) | **`342.83 ms`** | — | **`1.28×` faster** |
| **`point_select` (16c)** | `26,908 QPS` | `76,994 QPS` (`P99 468 µs`) | **`100,749 QPS`** (`P50 145 µs`, **`P99 350 µs`**) | **`3.74×`** | **`+30.9%`** |
| **`point_select` (64c)** | `52,953 QPS` | — | **`131,663 QPS`** (`P50 420 µs`, `P99 1.84 ms`) | **`2.49×`** | — |
| **`agg_full` (`COUNT/SUM/MIN/MAX`, 16c)** | `1,893 QPS` | `105,234 QPS` (`P50 142 µs`) | **`111,014 QPS`** (**`P50 120 µs`**) | **`58.6×`** | **`+5.5%`** |
| **`agg_filtered` (`WHERE val > 500 GROUP BY`, 16c)** | `1,231 QPS` | — | **`20,492 QPS`** (`P50 633 µs`) | **`16.6×`** | — |
| **`oltp_update` (16c, strict durability)** | `8,000 TPS` | `10,371 TPS` (`P99 2.82 ms`) | **`14,964 TPS`** (**`P50 1.04 ms`, `P99 1.45 ms`**) | **`1.87×`** | **`+44.3%`** (**`1.95×` lower P99**) |
| **`oltp_update` (64c, strict durability)** | — | `19,675 TPS` (P8 L4) | **`25,439 TPS`** (`P50 2.38 ms`, `P99 4.14 ms`) | — | **`+29.3%`** |
| **`mixed` (16c: 75% pt / 15% upd / 10% agg)** | `8,417 QPS` (`OLTP P99 25.41 ms`) | `26,474 QPS` (`OLTP P99 4.19 ms`) | **`29,527 QPS`** (**`OLTP P99 3.38 ms`**) | **`3.51×`** (**`7.52×` lower OLTP P99**) | **`+11.5%`** |
| **Memory Footprint (`VmRSS`)** | — | `99.5 MiB` (P8) | **`77.9 MiB`** (`79,752 kB`) | — | **`-21.6 MiB`** |

---

## 17. Phase 15 — Real-World Standalone Microservice Pulse A/B Benchmark (Dual-VM KVM)

Pure microservice topology: **`velda-obs`** (`pulse-sim`) → **`velda-gw`** (`velda-edge` pure HTTP reverse proxy, 4 core-pinned `SO_REUSEPORT` workers on `:8090`, **NO Wasm, NO ETP, NO Redis**) → **4 standalone Go HTTP processes (`:9101..:9104`)** → database:
- **Arm A (PG17):** `postgres:17-alpine` (`PostgreSQL 17.12`, `synchronous_commit = on`, `max_connections = 300`) + 4 Go `pgxpool` (`PG_MAX_CONNS=32`) services (`/home/phucle/Desktop/pulse-pg-standalone/`).
- **Arm B (Zenon Phase 15):** `zenond` (`c427f0b`, `--auth identity`, `io[blk=IoUringDirect sock=IoUringSendZc]`, strict `RWF_DSYNC`, 4 least-privilege RBAC users) + 4 Go services pulling **`github.com/phucle996/zenon/sdk/go@v0.2.0`** directly from GitHub (**zero local `replace`**) using **Phase 13 `BIGSERIAL`** + **Phase 14 single-RTT/single-`RWF_DSYNC` `wCTE`** (`/home/phucle/Desktop/pulse-zenon/`).
- Identical seed dataset (`users=8`, `follows=16`, `posts=24`, `indexed_posts=24`, `post_likes=26`, `comments=10`, `notifications=12`), 15s per tier, **0 error/warn lines** in any server log (`503` ≈ 1% intentional `search?q=boom` probe in `pulse-sim`).

| Tier (15s) | Arm | Total Reqs | Effective RPS | Transport Errs | 2xx | P50 (ms) | P95 (ms) | P99 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **100 RPS / 16w** | **A (PG17)** | 1,500 | 99.9 | 1 | 1,223 | 0.95 | 1.63 | 27.37 |
| **100 RPS / 16w** | **B (Zenon)** | 1,499 | 99.9 | **0** | 1,244 | **0.89** | 1.98 | **9.64** (`2.84×` lower) |
| **500 RPS / 32w** | **A (PG17)** | 7,496 | 499.7 | 1 | 7,272 | 1.16 | 5.89 | 10.12 |
| **500 RPS / 32w** | **B (Zenon)** | 7,498 | 499.8 | 1 | 7,348 | 1.23 | **1.98** (`2.97×` lower) | **2.81** (`3.60×` lower) |
| **1000 RPS / 48w** | **A (PG17)** | 14,599 | 950.5 | 342 | 14,118 | 9.65 | 93.68 | 144.18 |
| **1000 RPS / 48w** | **B (Zenon)** | 14,630 | **974.9** | **6** | **14,464** | **2.89** (`3.34×` lower) | **14.28** (`6.56×` lower) | 148.02 |
| **2000 RPS / 64w** | **A (PG17)** | 15,077 | 734.2 | 4,064* | 10,905 | 67.76 | 186.80 | 424.89 |
| **2000 RPS / 64w** | **B (Zenon)** | 18,112 | **936.6** (`+27.6%`) | 4,063* | **13,917** | **43.52** (`-35.8%`) | 194.56 | 497.04 |

*\*At 2000 RPS (saturated 2C/4T VM), `pulse-sim` closes its buffered `chan int` (`cap = 2 * rps = 4,000`) on 15s context expiry without draining queued items, recording `~4,063` client-side `context canceled` errors.*

| Resource Footprint (Post-Bench) | Arm A (PG17) | Arm B (Zenon Phase 15) |
| :--- | ---: | ---: |
| **Database Process / Thread / `VmRSS`** | `62` procs / `62` thr, **`1,453.88 MiB`** *(sum of 62 forked procs; double-counts shared buffers)* | **`1` proc / `10` thr, `46.02 MiB`** *(exact unique RSS)* |
| **4 Go Services Total** | `4` procs / `40` thr, `77.30 MiB` | `4` procs / `123` thr *(CGO blocking threads)*, `78.50 MiB` |
| **`velda-edge` (HTTP Proxy)** | `1` proc / `10` thr, `35.32 MiB` | `1` proc / `10` thr, `35.61 MiB` |
