#!/usr/bin/env bash
set -euo pipefail

SDK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SDK_DIR}/.." && pwd)"
ZENOND_BIN="${ROOT_DIR}/target/release/zenond"
LIBZENON_DIR="${SDK_DIR}/target/release"

(cd "${ROOT_DIR}" && RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release --bin zenond)
(cd "${SDK_DIR}" && RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release -p zenon-ffi)

TMP_DIR="$(mktemp -d /tmp/zenon_polyglot_e2e.XXXXXX)"
ZENOND_PID=""
cleanup() {
    if [[ -n "${ZENOND_PID}" ]] && kill -0 "${ZENOND_PID}" 2>/dev/null; then
        kill "${ZENOND_PID}" 2>/dev/null || true
        wait "${ZENOND_PID}" 2>/dev/null || true
    fi
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
export ZENON_ADDR="127.0.0.1:${PORT}"
ROOT_PASS="zenon-sdk-root"

"${ZENOND_BIN}" \
    --listen "${ZENON_ADDR}" \
    --data-dir "${TMP_DIR}/data" \
    --auth identity \
    --root-password "${ROOT_PASS}" \
    >"${TMP_DIR}/zenond.log" 2>&1 &
ZENOND_PID="$!"

for _ in $(seq 1 50); do
    if python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(s.connect_ex(('127.0.0.1', ${PORT})))" 2>/dev/null; then
        break
    fi
    sleep 0.1
done

export ZENON_NS="sdk_e2e"
export ZENON_USER="sdk_rw"
export ZENON_PASSWORD="SdkRwPassword1!"
export ZENON_RO_USER="sdk_ro"
export ZENON_RO_PASSWORD="SdkRoPassword1!"
export ZENON_LIB_PATH="${LIBZENON_DIR}/libzenon.so"
export LD_LIBRARY_PATH="${LIBZENON_DIR}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"

OWNER_PERMS="SELECT, INSERT, UPDATE, DELETE, TRUNCATE, COPY, EXPLAIN, USE_INDEX, USE_ROLLUP, READ_REPLICA, ANALYZE, PERF, WATCH, LISTEN, NOTIFY, CREATE_TABLE, DROP_TABLE, ALTER_TABLE, CREATE_INDEX, DROP_INDEX, CREATE_ROLLUP, CREATE_SNAPSHOT, CREATE_USER, DROP_USER, CREATE_ROLE, DROP_ROLE, GRANT_PERM, REVOKE_PERM, RESET_PASSWORD"
RW_PERMS="SELECT, INSERT, UPDATE, DELETE, TRUNCATE, COPY, EXPLAIN, USE_INDEX, USE_ROLLUP, READ_REPLICA, ANALYZE, PERF, WATCH, LISTEN, NOTIFY, CREATE_TABLE, DROP_TABLE, ALTER_TABLE, CREATE_INDEX, DROP_INDEX, CREATE_ROLLUP, CREATE_SNAPSHOT"

python3 - <<PYEOF
import sys
sys.path.insert(0, "${SDK_DIR}/python")
import zenon

with zenon.Pool(zenon.Config(
    addr="${ZENON_ADDR}",
    ns_name="system",
    user="root",
    password="${ROOT_PASS}",
    max_conns=2,
)) as pool:
    pool.query("CREATE ROLE sdk_owner_role LEVEL 500 WITH PERMISSIONS ${OWNER_PERMS}").close()
    pool.query("CREATE USER sdk_owner PASSWORD 'SdkOwnerPassword1!' ROLE sdk_owner_role").close()
    pool.query("CREATE NAMESPACE ${ZENON_NS} OWNER sdk_owner").close()

with zenon.Pool(zenon.Config(
    addr="${ZENON_ADDR}",
    ns_name="${ZENON_NS}",
    user="sdk_owner",
    password="SdkOwnerPassword1!",
    max_conns=2,
)) as pool:
    pool.query("CREATE ROLE sdk_rw_role LEVEL 200 WITH PERMISSIONS ${RW_PERMS}").close()
    pool.query("CREATE USER ${ZENON_USER} PASSWORD '${ZENON_PASSWORD}' ROLE sdk_rw_role").close()
    pool.query("CREATE ROLE sdk_ro_role LEVEL 100 WITH PERMISSIONS SELECT").close()
    pool.query("CREATE USER ${ZENON_RO_USER} PASSWORD '${ZENON_RO_PASSWORD}' ROLE sdk_ro_role").close()
PYEOF

RESULTS=()
PASS_COUNT=0
FAIL_COUNT=0

run_lang() {
    local name="$1"
    shift
    echo "=== [${name}] ==="
    if "$@"; then
        RESULTS+=("${name}: PASS")
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        RESULTS+=("${name}: FAIL")
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

run_lang "Rust"     bash -c "cd '${SDK_DIR}' && cargo test -p zenon-client --test live_e2e -- --nocapture"
run_lang "C11"      bash -c "'${SDK_DIR}/c/test_zenon_c'"
run_lang "C++20"    bash -c "'${SDK_DIR}/cpp/test_zenon_cpp'"
run_lang "Go"       bash -c "cd '${SDK_DIR}/go' && CGO_ENABLED=0 go test -v -count=1 ./..."
run_lang "Python"   bash -c "cd '${SDK_DIR}/python' && python3 -m unittest discover -s tests -v"
run_lang "Node.js"  bash -c "node '${SDK_DIR}/node/test/test_zenon.mjs'"
run_lang "Java"     bash -c "java -Djava.library.path='${SDK_DIR}/java/build' -cp '${SDK_DIR}/java/build/classes:${SDK_DIR}/java/build/test-classes' ZenonE2ETest"
run_lang "Zig"      bash -c "'${SDK_DIR}/zig/zig-out/bin/test_e2e'"

echo ""
echo "========================================"
echo "  Zenon Polyglot SDK v0.3.0 E2E Summary"
echo "========================================"
for line in "${RESULTS[@]}"; do
    echo "  ${line}"
done
echo "----------------------------------------"
echo "  Total: ${PASS_COUNT} passed, ${FAIL_COUNT} failed"
echo "========================================"

if [[ "${FAIL_COUNT}" -ne 0 ]]; then
    echo "--- zenond.log (tail) ---"
    tail -n 40 "${TMP_DIR}/zenond.log" || true
    exit 1
fi
