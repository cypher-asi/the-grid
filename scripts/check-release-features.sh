#!/usr/bin/env bash
# Release-build gates (p6-gates, docs/security/pq-hardening-plan.md).
#
# 1. The shipped binaries (zode-bin, zode-cli, grid-relayd), each resolved on
#    its own as it is built for release, must not enable the
#    `test-skip-proof-verification` feature anywhere in their dependency
#    graph. Only the load-test orchestrator may turn it on. Cargo feature
#    unification turns it on in whole-workspace builds, which is why release
#    binaries must be built with `-p <bin>`, and why this checks them one at a
#    time.
# 2. No crate on the `deny.toml` ban list (elliptic-curve, RSA, TLS, Noise,
#    QUIC, libp2p, arkworks) is a normal (linked) dependency of any workspace
#    crate, on any target. `cargo deny check bans` enforces the same list; this
#    is an independent check over `cargo tree -e normal`.
#
# Usage: scripts/check-release-features.sh   (from anywhere in the repo)
# Exits non-zero on any violation, and when a check cannot run.

set -euo pipefail

cd "$(dirname "$0")/.."

FEATURE="test-skip-proof-verification"
RELEASE_BINS=(zode-bin zode-cli grid-relayd)
# The one crate allowed to enable the feature; used as a positive control so a
# change in `cargo tree` output cannot make the check pass vacuously.
CONTROL_BIN="zephyr-orchestrator-bin"

fail=0

features_of() {
    # Features of everything the package links, for every target platform,
    # without dev-dependencies (they are not shipped).
    cargo tree --locked -p "$1" -e features,no-dev --target all
}

echo "== ${FEATURE} in release binaries"
control="$(features_of "$CONTROL_BIN")"
if ! grep -q "feature \"${FEATURE}\"" <<<"$control"; then
    echo "error: the control ${CONTROL_BIN} does not show ${FEATURE};" \
        "the check is broken (cargo tree output changed?)" >&2
    exit 2
fi
for bin in "${RELEASE_BINS[@]}"; do
    tree="$(features_of "$bin")"
    if [ -z "$tree" ]; then
        echo "error: cargo tree printed nothing for ${bin}" >&2
        exit 2
    fi
    hits="$(grep -n "feature \"${FEATURE}\"" <<<"$tree" || true)"
    if [ -n "$hits" ]; then
        echo "FAIL: ${bin} enables ${FEATURE}:" >&2
        echo "$hits" >&2
        echo "  inverted tree:" >&2
        cargo tree --locked -p "$bin" -e features,no-dev --target all \
            -i grid-services-zephyr 2>&1 | sed 's/^/    /' >&2 || true
        fail=1
    else
        echo "ok: ${bin}"
    fi
done

echo "== banned crates in the normal dependency graph"
# Crate names from the [bans] deny list: lines like `{ crate = "name", ... }`.
banned="$(sed -n '/^\[bans\]/,/^\[/p' deny.toml |
    sed -n 's/^[[:space:]]*{[[:space:]]*crate[[:space:]]*=[[:space:]]*"\([^"@]*\).*/\1/p' |
    sort -u)"
if [ "$(wc -l <<<"$banned")" -lt 10 ]; then
    echo "error: could not read the ban list from deny.toml" >&2
    exit 2
fi
linked="$(cargo tree --locked --workspace -e normal --target all --prefix none --format '{p}' |
    awk 'NF { print $1 }' | sort -u)"
if [ -z "$linked" ]; then
    echo "error: cargo tree printed no crates" >&2
    exit 2
fi
found="$(comm -12 <(echo "$banned") <(echo "$linked"))"
if [ -n "$found" ]; then
    echo "FAIL: banned crates are linked:" >&2
    for crate in $found; do
        echo "  ${crate}, pulled in by:" >&2
        cargo tree --locked --workspace -e normal --target all -i "$crate" 2>&1 |
            sed 's/^/    /' >&2 || true
    done
    fail=1
else
    echo "ok: none of $(wc -l <<<"$banned") banned crates is linked" \
        "($(wc -l <<<"$linked") crates checked)"
fi

exit "$fail"
