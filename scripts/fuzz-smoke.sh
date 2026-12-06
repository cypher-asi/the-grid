#!/usr/bin/env bash
# Run every cargo-fuzz target in fuzz/ for a short time (p6-gates smoke run).
#
# Usage: scripts/fuzz-smoke.sh [SECONDS_PER_TARGET] [TARGET...]
#   SECONDS_PER_TARGET  default 10 (or $FUZZ_SECONDS)
#   TARGET...           default: every target (`cargo fuzz list`)
#
# Needs a nightly toolchain and cargo-fuzz:
#   rustup toolchain install nightly --profile minimal
#   cargo install cargo-fuzz --locked
#
# Corpora go to fuzz/corpus/<target>/ and crashes to fuzz/artifacts/<target>/
# (both ignored by git). Reproduce a crash with
#   cd fuzz && cargo +nightly fuzz run <target> artifacts/<target>/<file>
# Exits non-zero if any target finds a crash, leak or timeout, or if the
# build fails.

set -euo pipefail

cd "$(dirname "$0")/../fuzz"

secs="${1:-${FUZZ_SECONDS:-10}}"
shift || true
toolchain="${FUZZ_TOOLCHAIN:-nightly}"

if ! cargo "+${toolchain}" fuzz --help >/dev/null 2>&1; then
    echo "error: needs cargo-fuzz on the ${toolchain} toolchain" \
        "(rustup toolchain install nightly; cargo install cargo-fuzz)" >&2
    exit 2
fi

if [ "$#" -gt 0 ]; then
    targets=("$@")
else
    mapfile -t targets < <(cargo "+${toolchain}" fuzz list)
fi

echo "== building ${#targets[@]} targets"
cargo "+${toolchain}" fuzz build

failed=()
for t in "${targets[@]}"; do
    echo "== ${t} (${secs}s)"
    mkdir -p "corpus/${t}"
    # -timeout: one input may take at most 20 s (the node targets reconnect
    # and handshake); -rss_limit_mb: the node targets keep a node running.
    set +e
    cargo "+${toolchain}" fuzz run "$t" "corpus/${t}" -- \
        -max_total_time="$secs" -timeout=20 -rss_limit_mb=4096 \
        -print_final_stats=1 2>&1 | tail -n 25
    status="${PIPESTATUS[0]}"
    set -e
    if [ "$status" -ne 0 ]; then
        failed+=("$t")
    fi
done

if [ "${#failed[@]}" -gt 0 ]; then
    echo "FAIL: ${failed[*]}" >&2
    exit 1
fi
echo "ok: ${#targets[@]} targets ran ${secs}s each without a finding"
