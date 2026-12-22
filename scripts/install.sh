#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${HOME}/.local/bin"
DO_BUILD=1
TARGET="ctl"

while [[ $# -gt 0 ]]; do
    case "$1" in
        ctl|server|all)
            TARGET="$1"
            shift
            ;;
        --prefix)
            PREFIX="$2"
            shift 2
            ;;
        --system)
            PREFIX="/usr/local/bin"
            shift
            ;;
        --no-build)
            DO_BUILD=0
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [ctl|server|all] [--prefix <dir>] [--system] [--no-build]"
            echo "  ctl     Build and install only zenonctl + zctl symlink (default)"
            echo "  server  Build and install only zenond"
            echo "  all     Build and install both zenond and zenonctl + zctl"
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            exit 2
            ;;
    esac
done

BINS=()
case "${TARGET}" in
    ctl)    BINS=(--bin zenonctl) ;;
    server) BINS=(--bin zenond) ;;
    all)    BINS=(--bin zenond --bin zenonctl) ;;
esac

if [[ "${DO_BUILD}" -eq 1 ]]; then
    (cd "${ROOT_DIR}" && RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release "${BINS[@]}")
fi

mkdir -p "${PREFIX}"
INSTALLED=()
if [[ "${TARGET}" == "server" || "${TARGET}" == "all" ]]; then
    install -m 0755 "${ROOT_DIR}/target/release/zenond" "${PREFIX}/zenond"
    INSTALLED+=("${PREFIX}/zenond")
fi
if [[ "${TARGET}" == "ctl" || "${TARGET}" == "all" ]]; then
    install -m 0755 "${ROOT_DIR}/target/release/zenonctl" "${PREFIX}/zenonctl"
    ln -sfn "${PREFIX}/zenonctl" "${PREFIX}/zctl"
    INSTALLED+=("${PREFIX}/zenonctl" "${PREFIX}/zctl -> zenonctl")
fi

echo "Installed (${TARGET}): ${INSTALLED[*]}"
case ":${PATH}:" in
    *":${PREFIX}:"*) ;;
    *) echo "Add to PATH: export PATH=\"${PREFIX}:\$PATH\"" ;;
esac
