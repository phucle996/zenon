# Zenon Polyglot SDK (`v0.3.0`)

Standalone, self-contained client SDK workspace (zero external gateway/proxy dependencies) for **Zenon** over the **Zenon Native Binary Wire v1 (`ZNW1`)** protocol. Every language binding talks directly to `zenon-client` (Rust) or the 29-symbol C-ABI shared library (`libzenon.so` / `libzenon.a`, [`ffi/include/zenon.h`](ffi/include/zenon.h)).

---

## Security Guarantee: Strict Command vs Parameter Separation

Across all 8 languages, SQL commands and bound parameters **never** share a string buffer:
- **Commands (`NativeOp::Prepare` / `NativeOp::Query`):** Parsed strictly as a **single** SQL statement (`parse_sql`); stacked multi-statement payloads (e.g., `SELECT 1; DROP TABLE ...`) are rejected server-side (`InvalidArg` / `42601`).
- **Parameters (`NativeOp::ExecPrepared`):** Transmitted strictly as typed binary `WireValue` / `ZenonParam` records (`NULL`, `BOOL`, `INT64`, `FLOAT64`, `TEXT`, `BYTES`, `TIMESTAMP`, `UUID`, `ULID`) — parameters **never** enter the SQL lexer or parser, making string-escape SQL injection structurally impossible.
- Every language binding verifies this contract live in **Conformance Check #9** (`'; DROP TABLE ...; --`, `"alpha' OR '1'='1"`, and stacked `SELECT 1; DROP TABLE ...`).

---

## Supported Languages (All 8 Verified Live via `run_polyglot_e2e.sh`)

| Language | Directory | Transport / Binding | Build / Test |
| :--- | :--- | :--- | :--- |
| **Rust** | [`rust/`](rust/) | Native `zenon-client` (`ZNW1`, `kTLS`, `zenon-pool`) | `cargo test -p zenon-client` |
| **C11** | [`c/`](c/) | Direct `zenon.h` + `libzenon.so` (`-Wall -Wextra -Werror`) | `make -C c test` |
| **C++20** | [`cpp/`](cpp/) | Header-only RAII [`include/zenon.hpp`](cpp/include/zenon.hpp) | `make -C cpp test` |
| **Go 1.27** | [`go/`](go/) | Self-contained cgo (`go get github.com/phucle996/zenon/sdk/go@v0.3.0`) | `cd go && go test -v ./...` |
| **Python 3.14** | [`python/`](python/) | Zero-dep `ctypes` ([`pyproject.toml`](python/pyproject.toml)) | `cd python && python3 -m unittest discover -s tests -v` |
| **Node.js 24 / TS** | [`node/`](node/) | Native N-API C addon + `index.d.ts` (zero npm deps) | `make -C node && node node/test/test_zenon.mjs` |
| **Java 21 LTS** | [`java/`](java/) | Native JNI + `AutoCloseable` `com.zenon` (zero Maven deps) | `make -C java test` |
| **Zig 0.17.1** | [`zig/`](zig/) | Direct `extern "c"` bindings with `comptime` layout asserts | `make -C zig test` |

---

## Core C-ABI Surface (`29` Exported Symbols in `libzenon.so`)

- **Metadata & Errors:** `zenon_sdk_version`, `zenon_last_error`
- **Pool Lifecycle:** `zenon_pool_connect`, `zenon_pool_ping`, `zenon_pool_close`
- **Queries & Cached Prepared:** `zenon_query`, `zenon_query_params`, `zenon_prepare`, `zenon_exec_prepared`, `zenon_stmt_close`
- **Transactions:** `zenon_tx_begin`, `zenon_tx_query`, `zenon_tx_query_params`, `zenon_tx_exec_prepared`, `zenon_tx_commit`, `zenon_tx_rollback`
- **Results & Zero-Copy Batches:** `zenon_result_chunk_count`, `zenon_result_chunk_raw`, `zenon_result_rows_affected`, `zenon_result_row_count`, `zenon_result_col_count`, `zenon_result_col_name`, `zenon_result_col_type`, `zenon_result_is_null`, `zenon_result_get_i64`, `zenon_result_get_f64`, `zenon_result_get_bool`, `zenon_result_get_bytes`, `zenon_result_free`

---

## Build & Run the 8-Language Live Conformance Suite

```bash
# Build release FFI library (x86-64-v3)
cd sdk && RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release -p zenon-ffi

# Run all 8 languages live against a fresh temporary zenond (--auth identity)
./run_polyglot_e2e.sh
```

Each language executes **9 conformance checks** on isolated tables (`sdk_<lang>_*`):
1. `version() == "0.3.0"` & `ping()`
2. DDL + all 5 Auto-IDs (`BIGSERIAL`, `SNOWFLAKE`, `UUID7`, `UUID4`, `ULID`) + `INSERT ... RETURNING` + typed `UUID`/`ULID` params + `NULL`/scalar roundtrips
3. Cached one-shot `query_params` + explicit `prepare`/`exec_prepared`
4. Atomic multi-table `wCTE` + conditional `ToggleLike` `ExistenceGuard` short-circuit
5. Explicit `BEGIN` -> `ROLLBACK` (`0` rows) & `BEGIN` -> `COMMIT` (`1` row)
6. Zero-copy `raw_chunk` access
7. RBAC `42501` (`ZENON_PERMISSION_DENIED`) enforcement on read-only role
8. Concurrent multi-threaded / goroutine / `Promise.all` pool stress
9. **SQLi bound-param literal roundtrip, tautology `row_count == 0` & stacked multi-statement rejection**
