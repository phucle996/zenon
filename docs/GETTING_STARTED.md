# Getting Started with Zenon

## 1. Prerequisites

- **OS:** Linux x86_64 or aarch64 (Linux 5.15+ recommended for full `io_uring` + `kTLS`; older kernels automatically downgrade to POSIX I/O at boot).
- **Toolchain:** Rust `1.98+` (Edition 2024).

## 2. Build from Source

```bash
# Release build (optimized for current CPU ISA)
RUSTFLAGS="-C target-cpu=native" cargo build --release --bin zenond --bin zenonctl --bin zenon_bench
```

For portable x86-64-v3 Linux servers:

```bash
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release --bin zenond --bin zenonctl --bin zenon_bench
```

## 3. Start `zenond`

### Standalone (Local Development)

```bash
./target/release/zenond --config ./docs/zenon.example.toml
```

### Standalone with Mutual TLS 1.3 (`kTLS`) & Cert-Identity RBAC

```bash
./target/release/zenond \
  --config ./docs/zenon.example.toml \
  --auth identity \
  --root-password secret \
  --tls-cert ./server.pem \
  --tls-key ./server.key \
  --tls-client-ca ./ca.pem \
  --tls-client-auth mtls-cert
```

`zenond` automatically probes online CPUs, kernel `io_uring`, and `kTLS` capabilities once at startup.

## 4. Inspect & Administer with `zenonctl`

`zenonctl` connects over the local `0600` Unix Domain Socket (`SO_PEERCRED` authenticated):

```bash
./target/release/zenonctl --socket ./zenon_data/zenond.sock status
./target/release/zenonctl --socket ./zenon_data/zenond.sock namespaces
./target/release/zenonctl --socket ./zenon_data/zenond.sock slowlog
./target/release/zenonctl --socket ./zenon_data/zenond.sock attach
```

## 5. Relational Tables + Transactional Outbox (`zenon-box`) Example

Connect using any [Polyglot SDK](../sdk/README.md) (Rust, Go, Python, Node.js/TS, C, C++, Java, or Zig) or `zenonctl attach`:

```sql
-- Create a relational table
CREATE TABLE orders (
    id BIGINT PRIMARY KEY,
    amount BIGINT NOT NULL
);

-- Create a Transactional Outbox (RETENTION is mandatory; infinite retention is disallowed)
CREATE BOX order_events RETENTION '3d' DEDUP;

-- Atomically push into order_events inside the exact same WAL transaction as orders INSERT/UPDATE
CREATE BOX RULE r_orders
    WHEN TABLE orders ON INSERT, UPDATE
    PUSH INTO order_events KEY id;

-- Both the table row and the outbox event commit or roll back atomically
BEGIN;
INSERT INTO orders VALUES (1001, 4500);
COMMIT;

-- Inspect or claim batches from the outbox
BOX PEEK order_events LIMIT 10;
SHOW BOXES;
```

## 6. Run the Verification Harness

Zenon ships with a unified 4-tier verification script covering unit tests, 15 Deterministic Simulation Testing (DST) & fuzz suites, live `zenond` E2E tests, and all 8 polyglot SDKs:

```bash
# Run all tiers
./scripts/test_harness.sh --all

# Or target a specific tier
./scripts/test_harness.sh --unit
./scripts/test_harness.sh --dst
./scripts/test_harness.sh --e2e
./scripts/test_harness.sh --sdk
```

To check static analysis across the workspace:

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path sdk/Cargo.toml --all-targets -- -D warnings
```
