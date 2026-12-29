#!/usr/bin/env bash
set -e

# Put the maintained lockfile in place once, before the bindings run in
# parallel. Each binding's own use_lockfile then finds it already in place
# instead of racing the others for the lock directory.
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$REPO_ROOT"
source contrib/lockfile.sh
use_lockfile Cargo-recent.lock

cd "$REPO_ROOT/payjoin-ffi"
cargo test --package payjoin-ffi --verbose --features=_manual-tls,_test-utils
BINDINGS=(dart javascript python csharp kotlin)
pids=()
tmpfiles=()
# Stream each binding's output as it runs, prefixed with its name, and keep a
# copy so a failing binding's log can be shown again in one piece at the end.
# pipefail makes each pipeline report the test script's status, not sed's.
set -o pipefail
for binding in "${BINDINGS[@]}"; do
    tmpfile=$(mktemp)
    tmpfiles+=("$tmpfile")
    (cd "$binding" && ./contrib/test.sh) 2>&1 | tee "$tmpfile" | sed -u "s/^/[$binding] /" &
    pids+=($!)
done
failed=()
set +e
for i in "${!pids[@]}"; do
    if ! wait "${pids[$i]}"; then
        failed+=("${BINDINGS[$i]}")
        echo ""
        echo "==> FAILED: ${BINDINGS[$i]}"
        echo "--- output ---"
        cat "${tmpfiles[$i]}"
        echo "--------------"
    fi
    rm -f "${tmpfiles[$i]}"
done
set -e
if [ ${#failed[@]} -gt 0 ]; then
    echo "==> Failed bindings: ${failed[*]}"
    exit 1
fi
echo "==> All bindings passed"
