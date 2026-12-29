# Contributing to Zenon

Thank you for your interest in contributing to **Zenon**. Zenon is engineered with strict Linux kernel and NGINX systems discipline — please read the contracts below before opening a pull request.

## 1. Engineering Standards

All code contributions must follow:

- **[AGENTS.md](AGENTS.md)** — Data-oriented contiguous memory layouts, zero OOP hierarchies, private by default, flat control flow, zero-alloc hot paths, single-source pure primitives, fail-fast validation, strict comment tags (`SAFETY:`, `HOTFIX:`, `QUIRK:` only), and lean contract-focused tests.
- **Zero Warnings & Zero `#[allow(...)]`:** Both the root workspace and `/sdk` must pass `cargo clippy --all-targets -- -D warnings` with zero warnings and zero lint suppressions.
- **In-Crate Documentation:** Architectural changes to core crates should update that crate's local `README.md`, `ARCHITECTURE.md`, and `THREAD_MODEL.md` rather than bloating the repository root `README.md`.

## 2. Development Setup

```bash
# Verify toolchain (Rust 1.98+ / Edition 2024)
rustc --version
cargo --version

# Run workspace lints
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path sdk/Cargo.toml --all-targets -- -D warnings
```

## 3. Testing & Verification

Run targeted tests during iteration and the full verification harness before opening a PR:

```bash
# Targeted crate test
cargo test -p zenon-box

# Unified 4-tier harness (unit, 15 DST/fuzz suites, live E2E, 8-language SDK)
./scripts/test_harness.sh --unit
./scripts/test_harness.sh --dst
./scripts/test_harness.sh --e2e
```

For hot-path or storage/WAL/consensus changes, also audit emitted release assembly (`cargo rustc -p <crate> --release -- --emit=asm -C llvm-args=-x86-asm-syntax=intel`) for integer division (`div`/`idiv`), hidden bounds/panic traps, and L1d/L1i cold-code leakage, and document your invariant proof in the PR description.

## 4. Pull Request Checklist

- [ ] Root cause fixed natively (any deferred workaround carries an explicit `HOTFIX:` comment with removal condition).
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with 0 warnings and 0 `#[allow(...)]`.
- [ ] Relevant unit, DST, and E2E tests pass (short test names with 1–2 line `///` contract comments).
- [ ] Crate-local docs (`README.md`, `ARCHITECTURE.md`, `THREAD_MODEL.md`) updated if architecture or ownership changed.
- [ ] Commits are small, focused, and follow Conventional Commits (`feat(box): ...`, `fix(wal): ...`, `refactor(pool): ...`, `docs: ...`).

## 5. License

By contributing to Zenon, you agree that your contributions will be licensed under the [Apache License, Version 2.0](LICENSE).
