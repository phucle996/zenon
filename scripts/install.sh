#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${HOME}/.local/bin"
DO_BUILD=1

while [[ $# -gt 0 ]]; do
    case "$1" in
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
            echo "Usage: $0 [--prefix <dir>] [--system] [--no-build]"
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "${DO_BUILD}" -eq 1 ]]; then
    (cd "${ROOT_DIR}" && RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release --bin zenond --bin zenonctl)
fi

mkdir -p "${PREFIX}"
install -m 0755 "${ROOT_DIR}/target/release/zenond" "${PREFIX}/zenond"
install -m 0755 "${ROOT_DIR}/target/release/zenonctl" "${PREFIX}/zenonctl"
ln -sfn "${PREFIX}/zenonctl" "${PREFIX}/zctl"

echo "Installed: ${PREFIX}/zenond, ${PREFIX}/zenonctl, ${PREFIX}/zctl -> zenonctl"
case ":${PATH}:" in
    *":${PREFIX}:"*) ;;
    *) echo "Add to PATH: export PATH=\"${PREFIX}:\$PATH\"" ;;
esac
