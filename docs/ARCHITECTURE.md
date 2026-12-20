# Zenon — Long-Term Architecture Blueprint (RFC v1)

Bản thiết kế kiến trúc dài hạn cho **Zenon** (`zenond`) — một **OLTP Database** độc lập, viết từ con số 0 bằng Rust (Edition 2024), tương thích giao thức PostgreSQL Wire v3 (`psql`, `pgx`, `velda-etp`), khai thác **triệt để Linux Kernel ngay từ dòng code đầu tiên (không công tắc bật/tắt, không fallback POSIX)**, tối ưu cho **độ trễ OLTP cực thấp** đồng thời **chạy query nặng siêu nhanh**, sẵn sàng mở rộng **Per-Tablet Raft Replication** ở Phase 2.

> [!IMPORTANT]
> **Ranh giới Hệ sinh thái & Triết lý Kernel-Native:**
> - `velda-edge` giữ nguyên tính chất stateless / zero disk I/O trên hot path và gọi ra **Zenon** qua `velda-etp`.
> - **Zenon** tách thành repository độc lập (`zenon`), tập trung thuần túy vào **Storage & Query** (không ôm Vector DB, Cache/KV hay Log Store).
> - **Linux-First, Zero Fallback Toggles:** `zenond` yêu cầu Linux kernel hiện đại (6.1+ / 6.6+), fail-fast khi khởi động nếu thiếu primitive kernel cần thiết. Không duy trì nhánh fallback `std::fs` / `epoll` / `Tokio` hay công tắc tắt `io_uring`/`O_DIRECT` trong binary production.

---

## 1. Tổng quan Kiến trúc (System Architecture)

```mermaid
flowchart TD
    Clients["Clients: velda-etp / psql / pgx / Drivers"]
    CP["Velda Control Plane (Tenant / Quota / Metrics API)"]

    subgraph IngressLayer["Protocol & Routing Layer"]
        PGWire["PGv3 Wire + StartTLS + SCRAM-SHA-256"]
        Mux["Built-in Connection Multiplexer & Plan Cache"]
        Planner["SQL Parser + Cost/Rule Planner + Expression IR"]
        Coord["Tx Coordinator (Single-Tablet Fast Path / Parallel Commits 2PC)"]
    end

    subgraph CorePool["Pinned CPU Cores (Asymmetric Ownership)"]
        subgraph Core0["Core 0 (Exclusive Write Owner)"]
            C0Buf["Per-Core Hot Buffer Pool"]
            C0Hot["Hot-Row B-Tree + 64-bit Undo Log"]
            C0Delta["Cold Delete Bitmap / Delta Overlay"]
            C0Wal["Per-Core WAL (raft-engine + io_uring O_DIRECT)"]
        end

        subgraph CoreN["Core N (Exclusive Write Owner)"]
            CNBuf["Per-Core Hot Buffer Pool"]
            CNHot["Hot-Row B-Tree + 64-bit Undo Log"]
            CNDelta["Cold Delete Bitmap / Delta Overlay"]
            CNWal["Per-Core WAL (raft-engine + io_uring O_DIRECT)"]
        end

        SPSC["Lock-Free SPSC Rings (Cross-Core 2PC & Exchange)"]
        Core0 <--> SPSC
        SPSC <--> CoreN
    end

    subgraph ReadShared["Immutable Cold Storage (Lock-Free Shared Read)"]
        PAX["Cold-Sealed-PAX Tablets (16KB/32KB Mini-Columnar + Zone Maps)"]
        Morsel["Morsel-Driven Parallel Vectorized SIMD Engine (AVX2 / NEON)"]
        Shadow["SCHED_IDLE Shadow Maintenance (Local Repack >20% / Coalesce <15% / WAL GC)"]
    end

    subgraph EnvLayer["Zero-Cost Deterministic Simulation Boundary (Static Dispatch)"]
        ProdEnv["LinuxIoUringEnv (O_DIRECT + TSC Clock)"]
        SimEnv["SimulatedEnv (Seeded Crash / Torn-Write / Network Faults)"]
    end

    Clients --> PGWire --> Mux --> Planner --> Coord
    CP --> Mux
    Coord --> Core0
    Coord --> CoreN
    Core0 --> PAX
    CoreN --> PAX
    PAX --> Morsel
    Morsel --> Coord
    Shadow --> PAX
    Shadow --> C0Wal
    Shadow --> CNWal
    Core0 --> EnvLayer
    CoreN --> EnvLayer
```

---

## 2. Bảng Chốt Các Quyết Định Kiến Trúc (Locked Design Decisions)

| Nhánh kiến trúc | Quyết định đã chốt | Lý do & Giá trị dài hạn |
| :--- | :--- | :--- |
| **Repo & Ranh giới** | Repository độc lập (`zenon` / binary `zenond`), tách khỏi `velda-edge` | Giữ `velda-edge` 100% stateless/zero-IO; `velda-etp/src/postgres` kết nối thẳng qua PGv3 + StartTLS + SCRAM-SHA-256. |
| **Linux Kernel-Native Core** | **Unified Per-Core `io_uring` Loop** (`SINGLE_ISSUER` + `DEFER_TASKRUN` + `COOP_TASKRUN`) gánh **cả Network PGv3 lẫn NVMe Disk I/O** trên cùng 1 ring (không dùng Tokio trên hot path). Bắt buộc từ đầu: `O_DIRECT`, Registered Fixed Buffers & Fixed Files, `FALLOC_FL_KEEP_SIZE`, 2MB HugePages + NUMA-local (`mbind` + `sched_setaffinity`), `SO_REUSEPORT` + `TCP_NODELAY`/`TCP_QUICKACK`/`TCP_FASTOPEN`, Multishot `ACCEPT`/`RECV` với `PBUF_RING`, `SEND_ZC`, và `SCHED_IDLE` + `IOPRIO_CLASS_IDLE` cho shadow maintenance | Không công tắc bật/tắt, không fallback POSIX: loại bỏ hoàn toàn double-buffering OS Page Cache, atomic `fdget/fdput`, dTLB miss và context-switch mạng/đĩa ngay từ kiến trúc gốc. |
| **Storage Engine** | **Disk-backed B-Tree + Undo Log + WAL** (64-bit MVCC) | Cập nhật tại chỗ (in-place) cho P99 OLTP thấp nhất; loại bỏ hoàn toàn `autovacuum` và lỗi 32-bit XID wraparound của Postgres; hỗ trợ dataset lớn hơn RAM. |
| **Partitioning & Sharding** | **Hash-Prefix Buckets + Disjoint Key-Range Tablets** (mặc định băm Partition Key/Tenant thành `B` bucket cố định; trong mỗi bucket tách Disjoint Range Tablet `[min, max)` khi đạt ngưỡng `N` pages; tùy chọn Pure Range nếu cần `ORDER BY PK` toàn cục) | Vá triệt để **Right-Edge Write Hotspot** với khóa tăng dần (`UUIDv7`/auto-id) trên 64 core và Raft đa node, vẫn giữ được khả năng đóng lạnh tablet theo dải khóa/thời gian bên trong từng bucket. |
| **Hot / Cold Page Layout** | **Hot-Row / Cold-Sealed-PAX + Zone Maps** | Tablet nóng dùng Row B-Tree page (ghi/sửa đơn dòng cực nhanh). Khi chạm ngưỡng `N` pages, đóng lạnh thành **PAX** (mini-columnar bên trong page 16KB/32KB) kèm `min/max` Zone Maps từng cột để bỏ qua >90% trang thừa khi quét. |
| **Chống phân mảnh dài hạn** | **Không có LSM Multi-Level Compaction**. Chỉ có 2 tác vụ cục bộ chạy dưới `SCHED_IDLE`: **(1)** Delete Bitmap / Delta Overlay trên Cold-PAX + **Local Single-Tablet Repack** khi dòng chết > 20%, **(2)** **Adjacent Tablet Coalesce** khi 2 tablet kề nhau cùng bucket tụt < 15% dung lượng | Giữ nguyên tính bất biến của Cold-PAX (phục vụ CoW Snapshot/S3), né hoàn toàn compaction storm/write-amplification, nhưng vẫn sống bền 3–5 năm không bị phình Raft group rỗng sau các đợt `DELETE` lớn. |
| **Concurrency & CPU Model** | **Asymmetric Ownership + Cooperative OLTP Priority** | Ghi / Hot B-Tree / Undo / WAL sở hữu độc quyền **1 core duy nhất** (zero write lock, zero cache-line bounce). Riêng **Cold-Sealed-PAX** bất biến cho phép mọi core rảnh nhảy vào đọc song song không lock (**Morsel-Driven Parallelism**). Query nặng tự **yield sau mỗi batch 1024–2048 dòng (~10–20µs)** để bảo vệ P99 OLTP. |
| **Transactions & Commit** | **Single-Tablet Fast Path (0 cross-core hop)** + **Cross-Tablet ACID Snapshot Isolation** qua **Parallel Commits 2PC** (trên lock-free SPSC ring + 64-bit HLC) | Giao dịch 1 tablet chạy thuần 1 core. Giao dịch xuyên tablet (multi-table hoặc Global Secondary Index) ghi Intent song song với Staging TX record chỉ tốn **đúng 1 vòng `fsync` (Phase 1) / 1 vòng Raft RTT (Phase 2)** thay vì 2 vòng như 2PC cổ điển. |
| **Secondary Indexes** | **Hybrid:** Mặc định **Global Partitioned Secondary Index** (tập tablet riêng theo `(index_col, pk)`, cập nhật atomic qua Parallel Commits 2PC), hỗ trợ khai báo thêm **`LOCAL INDEX`** gắn theo Partition Key | Point-lookup (`WHERE email = ?`) và `UNIQUE` luôn chỉ chọc đúng **1 index tablet** bất kể bảng có hàng nghìn tablet; còn truy vấn nội bộ theo tenant/partition dùng `LOCAL INDEX` đạt **0 cross-core hop** khi ghi. |
| **WAL & Durability** | **Per-Core Physical Segmented WAL** (64MB segments, Group Commit qua `io_uring O_DIRECT`, mặc định strict `fsync`, cho phép `async` per-session) theo mô hình **`raft-engine`** | Mỗi core chỉ ghi nối tiếp 1 luồng vật lý duy nhất để đạt max NVMe IOPS. Mỗi record gắn `(tablet_id, raft_term, tablet_lsn)`, đi kèm in-memory index `(tablet_id, raft_index) -> (segment_id, offset)` và `SCHED_IDLE` segment GC rewrite để cắt WAL độc lập từng tablet. |
| **Query Execution** | **Pure Vectorized SIMD Operators** (AVX2/NEON theo batch 1024–2048 dòng) + **Expression IR sạch** | Đạt 90–95% tốc độ JIT ngay từ Phase 1, an toàn bộ nhớ tuyệt đối, dễ audit ASM; ranh giới Expression IR tách sạch để mở cửa cắm JIT backend sau này mà không sửa Planner hay Storage. |
| **Wire & SQL Dialect** | **Phase 1:** PGv3 đầy đủ (Simple + Extended Query `Parse/Bind/Describe/Execute`, Binary/Text, SCRAM-SHA-256, StartTLS, `COPY`) + Clean Modern SQL Core để đối sánh 1-1 (`psql`, `sysbench`, differential oracle với PostgreSQL/`pgrust`). **Dài hạn (Phase 2+):** **Zenon Native Binary Wire** (0 overhead tương thích PGv3, pre-bound stmt ID + raw binary batch zero-copy tích hợp trực tiếp vào `velda-pack` SDK/pool/ORM và `velda-etp`) | Tách cứng `zenon-wire` ở tầng vỏ ngoài giúp Phase 1 benchmark chuẩn 1-1 với Postgres/`pgrust`, đồng thời chuyển sang Native Binary Wire dài hạn mà lõi `zenon-storage`/`zenon-tx`/`zenon-sql` không phải sửa 1 dòng nào. |
| **Năng lực Native Velda** | **4 trụ cột lõi:** (1) Native Multi-Tenant & Resource Quotas (RAM/IOPS/disk/conn/timeout), (2) Built-in Connection Multiplexing & Plan Cache, (3) Instant CoW Snapshots / DB Branching (tận dụng Cold-PAX bất biến), (4) Velda Control Plane & Observability Hooks | Tạo khác biệt cấu trúc thật sự so với PostgreSQL ở tầng Edge mà vẫn giữ sự thuần khiết của một Storage/Query Engine. |
| **Phase 2 Replication** | **Per-Tablet Raft Consensus** (mỗi tablet là 1 Raft group 3 bản sao độc lập; Phase 1 chạy single-voter 1-node) | Auto-failover RPO=0, cân bằng tải ghi/đọc trên cụm đa node. Phase 1 ghi sẵn `(raft_term, tablet_lsn)` trong WAL và đóng gói Cold-PAX bất biến nên chuyển lên Phase 2 không cần đập lại định dạng đĩa hay WAL. |
| **Độ bền & Kiểm thử** | **Compile-Time Deterministic Simulation Testing (DST)** ngay từ dòng code đầu tiên (static-dispatch trait `StorageEnv`: `BlockIo`, `Clock`, `Rng` — `zenond` production monomorphize thẳng vào `LinuxKernelEnv` không qua bất kỳ runtime branch/toggle nào; `SimEnv` chỉ biên dịch ở binary test/sim) | Tái hiện 100% các lỗi hiếm gặp khi mất điện, torn-write, `fsync` reordering, Parallel Commits 2PC và phân mảnh mạng Raft bằng đúng 1 random seed mà không trả 1 nanosecond overhead nào ở production. |

---

## 3. Nguyên lý "Tiên phát chế nhân" (Ahead-of-Time Pre-Computation & Zero Event-Driven Stall)

Đa phần database chậm vì vận hành **bị động theo sự kiện (event-driven)**: đợi query đến rồi mới bắt đầu parse, tìm đường, quét đĩa, giải mã MVCC, tính `SUM/COUNT`, hay đợi bộ đệm đầy mới đi flush. **Zenon** lật ngược hoàn toàn mô hình đó bằng **3 tầng tính toán trước** (nhưng vẫn bảo vệ tuyệt đối tốc độ ghi OLTP):

### Tầng A — Tính toán trước lúc DDL / Load / Prepare (Zero Work trên Hot Path)
* **Pre-Bound Physical Offsets & SIMD Dispatch:** Ngay khi biên dịch Catalog vào flat immutable snapshot trong RAM, tính sẵn byte-offset cố định từng cột, null-bitmap mask và con trỏ SIMD kernel — hot path truy xuất cột bằng `base_ptr + const_offset`, không bao giờ duyệt vòng lặp metadata schema.
* **Pre-Baked PGv3 Wire Frames:** Lúc `Prepare` / vào Plan Cache, đóng gói sẵn nguyên mảng byte `RowDescription` + type OIDs — lúc trả kết quả chỉ đẩy thẳng ra `SEND_ZC` buffer.
* **Flat L1 Routing Array:** Ánh xạ `hash_bucket -> (core_id, tablet_handle)` được dựng thành mảng phẳng nằm gọn L1 cache (O(1) array index, không tra `HashMap` động).

### Tầng B — Tính toán trước lúc Seal Cold-PAX & trên Shadow `SCHED_IDLE` (Trả lời Query nặng trước khi Query đến)
* **Seal-Time Pre-Aggregates:** Khi đóng Cold-Sealed-PAX, tính sẵn `COUNT`, `SUM`, `MIN`, `MAX`, `NULL_COUNT` ở cả cấp Page lẫn cấp Tablet — các câu tổng hợp lớn trên hàng trăm triệu dòng trả lời trong **microsecond (O(số tablet))** thay vì quét dữ liệu.
* **Pre-Built Zone Maps, Dictionary & Bitset/Bloom Filters:** Tính sẵn cấu trúc lọc theo cột lúc đóng trang để query lọc loại bỏ >95% trang bằng phép bitmask trước khi đọc payload.
* **Pre-Resolved MVCC (`all_visible` Flattening):** Các dòng đã commit dưới ngưỡng `min_active_tx` được chốt cứng 1 bit `all_visible` cấp trang lúc đóng lạnh — khi đọc bỏ qua 100% logic kiểm tra Undo Log / TxID từng dòng.
* **Incremental Materialized Rollups (Shadow IVM):** Với các góc nhìn/tổng hợp nóng do backend đăng ký, shadow worker tiêu thụ trực tiếp luồng WAL delta để cộng dồn sẵn kết quả liên tục — query đến chỉ đọc kết quả O(1).
* **Co-Located Physical Clustering (Pre-Joined Layout):** Các bảng quan hệ khai báo cùng Partition Key / Bucket được sắp xếp liền kề theo khóa cha ngay lúc ghi/seal để `JOIN` duyệt tuần tự O(N) thay vì bùng nổ Hash Join.

### Tầng C — Chuẩn bị sẵn Tài nguyên & Đường băng I/O (0 Stall lúc chạy)
* **Pre-Allocated WAL & Fixed Files:** Shadow worker pre-allocate (`FALLOC_FL_KEEP_SIZE`) segment WAL 64MB kế tiếp và đăng ký sẵn `io_uring_register_files` từ mốc 80% — rollover trên hot path chỉ là đổi con trỏ `< 10 ns`.
* **Proactive Buffer Pool Runway:** Shadow flusher (`SCHED_IDLE` + `IOPRIO_CLASS_IDLE`) luôn giữ sẵn **5–10% frame trống sạch** — OLTP không bao giờ chờ synchronous dirty eviction.
* **Pre-Split (mốc 85%) & Pipeline NVMe Read-Ahead:** Dựng sẵn tablet kế tiếp trước khi đầy 100%; quét range/Morsel luôn đẩy `IORING_OP_READ_FIXED` trước `K` trang + prefetch L1/L2 trước vòng lặp SIMD.
* **Preemptive Admission Control:** Khóa quota RAM / IOPS / connection từng tenant ngay tại cửa PGv3 Multiplexer *trước khi* lọt vào core loop.

---

## 4. Chiến lược Kiểm chứng An toàn & Benchmark Đối sánh 1-1

* **An toàn 3 lớp:** (1) Lọc subset SQL/Isolation cốt lõi từ PostgreSQL + `sqllogictest` + driver tests (`velda-etp`, `pgx`, `tokio-postgres`, `psql`), (2) **Differential Fuzzing** lấy PostgreSQL gốc làm Oracle so từng dòng kết quả (Hot-Row vs Cold-PAX, Index vs Table), (3) **Deterministic Simulation Testing (DST)** trên `SimulatedEnv` + **Hermitage** (Phase 1) / **Elle-Jepsen** (Phase 2).
* **Benchmark 1-1 (Zenon vs PostgreSQL vs `pgrust`):** Khóa công bằng tuyệt đối (`synchronous_commit = on` / strict `fdatasync`, cùng trần RAM bằng `cgroup v2 memory.max`, cùng `cpuset`, đo end-to-end qua PGv3) trên 4 kịch bản: *OLTP + Connection Storm (2k–10k conn)*, *TPC-C Multi-table + Global UNIQUE*, *Mixed HTAP (OLTP song song Query nặng)*, và *Long-Run Soak + `SIGKILL` Recovery*.

---

## 5. Lộ trình Triển khai Đề xuất (Phased Roadmap)

```mermaid
flowchart LR
    M1["M1: StorageEnv DST + Per-Core WAL + Page Format"]
    M2["M2: Hot-Row B-Tree + 64-bit Undo MVCC + Auto-Split"]
    M3["M3: PGv3 Server + SQL Core + Single-Tablet Fast Path"]
    M4["M4: Parallel Commits 2PC + Hybrid Secondary Index"]
    M5["M5: Cold-Sealed-PAX + Zone Maps + Vectorized SIMD"]
    M6["M6: Multi-Tenant Quotas + CoW Snapshots + Control Plane"]
    P2["Phase 2: Per-Tablet Raft Consensus + Cluster Rebalance"]

    M1 --> M2 --> M3 --> M4 --> M5 --> M6 --> P2
```

### Phase 1 — Single-Node Production-Grade Core
1. **M1 — Foundation & DST Harness:** Định nghĩa zero-cost `StorageEnv` (`BlockIo`, `Clock`, `Rng`), `LinuxIoUringEnv`, `SimulatedEnv` (fault injection: crash, torn page, dropped fsync), định dạng binary cho Page Header (checksum CRC32C) và Per-Core Segmented WAL (`raft-engine` layout với `(tablet_id, raft_term, tablet_lsn)`).
2. **M2 — Transactional Storage Core:** Hot-Row B-Tree, 64-bit MVCC Undo Log, Per-Core Buffer Pool, Hash-Prefix Bucket Router, và Auto-Split Disjoint Range Tablets — toàn bộ được stress-test dưới `SimulatedEnv`.
3. **M3 — PGv3 Wire & SQL Engine:** Server PGv3 (StartTLS, SCRAM-SHA-256, Simple/Extended Query, Built-in Multiplexer), Plan Cache, SQL Parser/Planner/Expression IR, chạy được `psql` và `velda-etp` end-to-end.
4. **M4 — Cross-Tablet ACID & Hybrid Indexes:** Lock-free SPSC rings giữa các core, Parallel Commits 2PC (1-round `fsync` + reader intent resolution), Global Partitioned Secondary Indexes và `LOCAL INDEX`.
5. **M5 — Heavy Query Acceleration:** Cơ chế đóng Cold-Sealed-PAX (16KB/32KB mini-columnar + Zone Maps), Delete Bitmap/Delta Overlay, Asymmetric Morsel-Driven Parallel Scan + Cooperative Batch Yielding, và Vectorized SIMD kernels (AVX2/NEON) + `SCHED_IDLE` Repack/Coalesce.
6. **M6 — Velda Ecosystem Native Pillars:** Multi-Tenant Resource Quotas (RAM/IOPS/disk/conn/timeout), Instant CoW Snapshots / Branching (đẩy S3), và Control Plane / Telemetry API.

### Phase 2 — Distributed Edge Cluster
* Bật đa thành viên (3-voter) trên **Per-Tablet Raft** (tái sử dụng thẳng `(raft_term, tablet_lsn)` của WAL và Cold-PAX file cho Raft Snapshot).
* Tích hợp Lease Reads (đọc local tại Leader không cần quorum RTT), Placement Driver điều phối cân bằng tablet theo tải/vùng, và mở rộng Parallel Commits 2PC qua mạng giữa các node.
