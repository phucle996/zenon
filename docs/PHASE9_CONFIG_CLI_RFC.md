# Phase 9 RFC — `zenon.toml` (`zenon-config`), `zenon-transport/uds` (`SO_PEERCRED`) & Standalone `zenonctl` UDS Debugger CLI

Architectural specification for **Phase 9**, replacing ad-hoc long CLI flag chains and temporary HTTP admin endpoints with a fail-fast declarative `zenon.toml` configuration system (compiled to binary LKG) and a standalone Unix Domain Socket debugger/control binary (`zenonctl`).

---

## 1. Design Philosophy: Independent Debugger Binary over Linux UDS

- **`zenond` runs 100% standalone without `zenonctl`:** Installing or running `zenonctl` is purely optional — omitting it simply means no local operator intervention/debugging tool is attached.
- **Zero Extra UDS Crate:** UDS transport lives cleanly in `crates/zenon-transport/src/uds/` right alongside `sock/`, `rdma/`, and `xdp/`, reusing `zenon-transport`'s CRC32C binary framing discipline.
- **Kernel-Enforced Access Control (`0600` + `SO_PEERCRED`):**
  - `UdsListener` binds an `AF_UNIX` `SOCK_STREAM` socket (default `<data_dir>/zenond.sock`), restricts file mode to `0600`, and verifies `getsockopt(fd, SOL_SOCKET, SO_PEERCRED)` (`uid == server_uid || uid == 0`) on every accepted connection before reading a single byte.
  - Runs strictly on `LogisticsLane` (`SCHED_IDLE + IOPRIO_CLASS_IDLE`) with zero impact on `FrontlineLane` serving latency.

---

## 2. `zenon-config`: Strict `zenon.toml` + Fail-Fast SOT Validation + Binary LKG

- Zero external TOML crate bloat: strict, line-numbered parser rejecting unknown sections/keys fail-fast at boot.
- Declarative sections: `[node]`, `[topology]` (+ `[[topology.peers]]`), `[transport]`, `[wal]`, `[storage]`, `[identity]`, `[tls]`.
- `validate_against_sot(&BootstrapHardwareProfile)`: validates ports, paths, topology quorum invariants, TLS cert/key pairs, and hardware limits before any listener binds.
- Binary LKG (`config.lkg.bin`, magic `ZCF1` v1 + hardware SSE4.2 `crc32c`, atomic write + `fsync` + rename) persisted upon successful boot so `--lkg-fallback` can recover cleanly if an edited `zenon.toml` is broken.

---

## 3. Standalone `zenonctl` Binary (`crates/zenon-ctl`)

Tiny independent CLI binary depending ONLY on `zenon-transport`, `zenon-config`, `zenon-core`, and `serde_json` (zero storage/SQL/Raft engine linkage):
- **One-shot commands:**
  - `zenonctl config validate <zenon.toml>` (offline validation against live hardware SOT)
  - `zenonctl --socket <path> status | hardware | metrics | topology | wal | identity`
  - `zenonctl --socket <path> seal`
  - `zenonctl --socket <path> snapshot <name>`
  - `zenonctl --socket <path> transfer-leader <node_id>`
  - `zenonctl --socket <path> tls reload`
  - `zenonctl --socket <path> tls revoke <hex_serial>`
- **Interactive Debugger REPL:**
  - `zenonctl attach <socket>` opens `zenon> ` prompt for live inspection and operational control.
