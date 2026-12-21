#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:---all}"

cd "${ROOT_DIR}"

run_lint() {
    echo "=== [Lint & Format] ==="
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    if grep -rn "allow(clippy::" crates/ sdk/; then
        echo "ERROR: found disallowed clippy suppression"
        exit 1
    fi
}

run_unit() {
    echo "=== [Tier 1: Crate Unit Tests] ==="
    cargo test --workspace --lib --exclude zenon-sim
}

run_dst() {
    echo "=== [Tier 2: Deterministic Simulation & Fuzz Suite] ==="
    cargo test -p zenon-sim
}

run_e2e() {
    echo "=== [Tier 3: Live Server & CLI E2E Suite] ==="
    cargo test -p zenon-server --tests
    cargo test -p zenon-ctl --tests
}

run_sdk() {
    echo "=== [Tier 4: Polyglot SDK (8 Languages)] ==="
    (
        cd "${ROOT_DIR}/sdk"
        cargo fmt --all -- --check
        cargo clippy --workspace --all-targets -- -D warnings
        cargo test --workspace
        ./run_polyglot_e2e.sh
    )
}

case "${MODE}" in
    --all)
        run_lint
        run_unit
        run_dst
        run_e2e
        run_sdk
        ;;
    --unit)
        run_unit
        ;;
    --dst)
        run_dst
        ;;
    --e2e)
        run_e2e
        ;;
    --sdk)
        run_sdk
        ;;
    *)
        echo "Usage: $0 [--all|--unit|--dst|--e2e|--sdk]"
        exit 2
        ;;
esac
