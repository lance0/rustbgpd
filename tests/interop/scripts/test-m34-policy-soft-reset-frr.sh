#!/usr/bin/env bash
# leg: m34  slug: policy-quickstart
# proves: IPv4 import-policy SIGHUP removes one of three accepted prefixes while preserving the other two and the established session; no .rpol parity, IPv6, forwarding or scale claim
# claims: stored
# evidence: docs/interop.md#m34-test-results-2026-04-30-frr-1031
# pinned: FRR 10.3.1, 2026-04-30; the dated result records no daemon revision
#
# M34 interop test — SIGHUP policy soft-reset
#
# Validates the auto-fire path inside
# `PeerManager::update_runtime_policies`: when a SIGHUP changes a
# policy referenced by an Established peer's import chain, the peer
# manager issues a Route Refresh so routes already accepted in the
# AdjRibIn under the prior policy get re-evaluated.
#
# Test flow:
#   1. Establish session FRR (AS 65002) ↔ rustbgpd (AS 65001).
#   2. FRR advertises 192.168.1.0/24, 192.168.2.0/24, 10.10.0.0/16.
#   3. Wait until rustbgpd's RIB has all three (initial config has
#      `policy.definitions.filter.default_action = "permit"`).
#   4. Capture session uptime so we can verify the SIGHUP doesn't
#      flap the session.
#   5. Replace /etc/rustbgpd/config.toml with the deny variant
#      (adds a deny rule for 192.168.1.0/24) and SIGHUP.
#   6. Wait briefly, then assert:
#        - Session is still Established (no flap).
#        - 192.168.1.0/24 is gone from rustbgpd's RIB (auto Route
#          Refresh fired and the new policy filtered it out on
#          re-import).
#        - 192.168.2.0/24 and 10.10.0.0/16 are still present.
#
# Prerequisites:
#   - containerlab deployed: containerlab deploy -t tests/interop/m34-policy-soft-reset-frr.clab.yml
#   - grpcurl + jq installed on the host

set -euo pipefail

TOPO="m34-policy-soft-reset-frr"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INTEROP_TEST_OPERATOR_AUTH=1
export INTEROP_TEST_OPERATOR_AUTH
source "$SCRIPT_DIR/test-lib.sh"
FRR="clab-${TOPO}-frr"

preflight
resolve_grpc_addr
start_rustbgpd

# ---------------------------------------------------------------------------
# 1. Session establishment + initial route import
# ---------------------------------------------------------------------------

wait_frr_established "$FRR" "10.0.0.1" "rustbgpd ↔ FRR"

grpc_list_received() {
    grpcurl_call \
        "$GRPC_ADDR" rustbgpd.v1.RibService/ListReceivedRoutes 2>/dev/null
}

count_prefix() {
    # The gRPC payload returns `prefix` (network address) and
    # `prefixLength` separately; join them and count exact matches.
    local prefix=$1
    grpc_list_received \
        | jq -r --arg p "$prefix" \
            '[.routes[]? | "\(.prefix)/\(.prefixLength)"] | map(select(. == $p)) | length'
}

wait_route() {
    local prefix=$1
    log "Waiting for $prefix in rustbgpd's RIB..."
    for i in $(seq 1 20); do
        if [ "$(count_prefix "$prefix")" -ge 1 ]; then
            ok "$prefix present after ${i}s"
            return 0
        fi
        sleep 1
    done
    fail "$prefix never appeared in RIB within 20s"
    return 1
}

wait_route "192.168.1.0/24"
wait_route "192.168.2.0/24"
wait_route "10.10.0.0/16"

# ---------------------------------------------------------------------------
# 2. Capture rustbgpd's own no-flap signal — both `flapCount` and
#    `uptimeSeconds` from NeighborState.
#
#    Originally we read FRR's `bgpTimerUpEstablishedEpoch` and
#    asserted strict equality across the SIGHUP. That signal turned
#    out to be flaky under heavy parallel-runner CI load — the field
#    is rounded to whole seconds and the rounding direction can shift
#    by ±1s without the session actually flapping (observed multiple
#    times during dependabot churn on 2026-05-01, including epoch
#    going *backwards* by 1s, which is physically impossible for a
#    real flap).
#
#    `flapCount` alone is necessary but not sufficient: every fresh
#    `PeerSession` handle starts at `flap_count = 0`, so a regression
#    that tore the session down and let it re-establish on a new
#    handle within the 6s sleep would silently roundtrip 0 → 0 and
#    pass. To pin "session continuity" rather than just "this handle
#    didn't increment", we additionally require `uptimeSeconds` to
#    monotonically advance across the SIGHUP — a handle replacement
#    resets it to ~0, far below the pre-SIGHUP reading.
#
#    Compare uptime against the time strictly between RPCs. A slow
#    reply or a descheduled client must not look like a session reset.
# ---------------------------------------------------------------------------

session_state_json() {
    grpcurl_call -emit-defaults \
        -d '{"address": "10.0.0.2"}' \
        "$GRPC_ADDR" rustbgpd.v1.NeighborService/GetNeighborState 2>/dev/null
}

session_sample() {
    session_state_json | jq -er '
        select(.config.address == "10.0.0.2" and .state == "SESSION_STATE_ESTABLISHED")
        | [.flapCount, .uptimeSeconds] | map(tonumber) | @tsv'
}

# A just-established session can already have routes in its first second.
# Let the baseline age beyond the two-second rounding tolerance.
for attempt in 1 2 3 4; do
    sample=$(session_sample) || { fail "cannot read Established pre-SIGHUP session"; exit 1; }
    read -r initial_flaps initial_uptime <<<"$sample"
    if (( initial_uptime > 2 )); then break; fi
    if (( attempt == 4 )); then fail "pre-SIGHUP session uptime did not advance"; exit 1; fi
    sleep 1
done
initial_sample_seconds=$SECONDS
log "Pre-SIGHUP rustbgpd 10.0.0.2: flapCount=$initial_flaps uptimeSeconds=$initial_uptime"

# ---------------------------------------------------------------------------
# 3. SIGHUP with the deny variant
# ---------------------------------------------------------------------------

log "Replacing config with deny variant and sending SIGHUP..."
# `pgrep` isn't in the rustbgpd:dev image; walk /proc to find the
# daemon PID. The container's other processes (init, sleep, this
# exec sh) don't match the comm name.
docker exec "$RUSTBGPD" sh -c '
    set -e
    cp /etc/rustbgpd/config.deny.toml /etc/rustbgpd/config.toml
    pid=$(grep -lF rustbgpd /proc/[0-9]*/comm 2>/dev/null | head -1 | cut -d/ -f3)
    if [ -z "$pid" ]; then
        echo "ERROR: rustbgpd PID not found in /proc" >&2
        exit 1
    fi
    kill -HUP "$pid"
    echo "SIGHUP sent to PID $pid"
'

# Reload + Route Refresh + re-import takes a moment. 6 seconds is a
# generous bound for this single-peer / 3-route scenario; tighten if
# CI proves stable.
sleep 6

# ---------------------------------------------------------------------------
# 4. Assertions
# ---------------------------------------------------------------------------

elapsed_seconds=$((SECONDS - initial_sample_seconds))
sample=$(session_sample) || { fail "cannot read Established post-SIGHUP session"; exit 1; }
read -r post_flaps post_uptime <<<"$sample"
min_post_uptime=$((initial_uptime + elapsed_seconds - 2))
log "Post-SIGHUP rustbgpd 10.0.0.2: flapCount=$post_flaps uptimeSeconds=$post_uptime (elapsed ${elapsed_seconds}s)"
if [ "$post_flaps" != "$initial_flaps" ]; then
    fail "session flapped during SIGHUP (rustbgpd flapCount moved $initial_flaps → $post_flaps); \
         policy reload should NOT tear the session — the auto-refresh path is a Route \
         Refresh, not a session reset"
elif [ "$post_uptime" -lt "$min_post_uptime" ]; then
    fail "session was torn down and re-established (uptimeSeconds $initial_uptime → $post_uptime \
         over ${elapsed_seconds}s, expected at least $min_post_uptime); policy reload should NOT \
         replace the session handle — the auto-refresh path is a Route Refresh, not a session reset"
else
    ok "session stayed Established across SIGHUP (no flap; flapCount=$post_flaps, uptimeSeconds $initial_uptime → $post_uptime over ${elapsed_seconds}s)"
fi

# The headline assertion: 192.168.1.0/24 should be gone, the others stay.
denied_count=$(count_prefix "192.168.1.0/24")
if [ "$denied_count" -eq 0 ]; then
    ok "192.168.1.0/24 dropped from RIB after SIGHUP — auto Route Refresh + re-import fired"
else
    fail "192.168.1.0/24 still in RIB ($denied_count entries) — auto Route Refresh \
         did NOT fire or did not re-filter on import. This is the correctness gap \
         the M34 test is designed to catch."
fi

permitted_a=$(count_prefix "192.168.2.0/24")
permitted_b=$(count_prefix "10.10.0.0/16")
if [ "$permitted_a" -ge 1 ] && [ "$permitted_b" -ge 1 ]; then
    ok "192.168.2.0/24 and 10.10.0.0/16 still present (re-imported under new policy)"
else
    fail "expected 192.168.2.0/24 + 10.10.0.0/16 to survive (default_action=permit); \
         got counts $permitted_a / $permitted_b"
fi

print_summary
