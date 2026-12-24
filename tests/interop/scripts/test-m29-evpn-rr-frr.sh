#!/usr/bin/env bash
# M29 interop test — rustbgpd EVPN Route Reflector ↔ FRR VTEP
#
# Phase 1 scope: control-plane sanity. Validates that:
#   1. FRR reaches Established with the L2VPN/EVPN family.
#   2. FRR reports the L2VPN/EVPN capability negotiated.
#   3. rustbgpd's gRPC ListNeighbors reports the FRR peer Established.
#   4. rustbgpd's gRPC ListBestEvpnRoutes returns a well-formed response
#      (the route table may be empty; Phase 1 configures no VNIs or bridges).
#
# Not in Phase 1: VXLAN data-plane interfaces, MAC learning, Type 2
# exchange. Those require kernel-level VXLAN setup inside the containers
# and are pushed to follow-up work once the basic RR is production-tested.
#
# Prerequisites:
#   - docker build --target dev -t rustbgpd:dev .
#   - containerlab deployed: containerlab deploy -t tests/interop/m29-evpn-rr-frr.clab.yml
#   - grpcurl and jq installed on the host
#
# Usage:
#   bash tests/interop/scripts/test-m29-evpn-rr-frr.sh

TOPO="m29-evpn-rr-frr"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INTEROP_TEST_OPERATOR_AUTH=1
export INTEROP_TEST_OPERATOR_AUTH
source "$SCRIPT_DIR/test-lib.sh"
FRR="clab-${TOPO}-frr"

# ---------------------------------------------------------------------------
# gRPC helpers
# ---------------------------------------------------------------------------

grpc_list_neighbors() {
    grpcurl_call \
        "$GRPC_ADDR" rustbgpd.v1.NeighborService/ListNeighbors 2>/dev/null
}

grpc_list_evpn() {
    # Stdout is one {"routes": [...]} document; stderr is the diagnostic.
    list_best_evpn_routes "$GRPC_ADDR"
}

# ---------------------------------------------------------------------------
# FRR helpers
# ---------------------------------------------------------------------------

frr_neighbor_state() {
    docker exec "$FRR" vtysh -c "show bgp l2vpn evpn summary json" 2>/dev/null \
        | grep -o '"state":"[^"]*"' | head -1 | cut -d'"' -f4 || true
}

frr_evpn_negotiated() {
    # FRR's "show bgp neighbor" exposes negotiated address families;
    # look for the L2VPN EVPN capability or family advertisement. FRR
    # versions render the family name with either a slash ("L2VPN/EVPN")
    # or a space ("L2VPN EVPN"); accept both.
    docker exec "$FRR" vtysh -c "show bgp neighbor 10.0.0.1" 2>/dev/null \
        | grep -cE "L2VPN[/ ]EVPN"
}

# ---------------------------------------------------------------------------
# Wait helpers
# ---------------------------------------------------------------------------

# Not test-lib's wait_frr_established: polls the L2VPN/EVPN summary, and stays
# silent because [test 1/4] records the counted verdict.
wait_established() {
    log "Waiting for BGP L2VPN/EVPN session to reach Established..."
    for i in $(seq 1 45); do
        local state
        state=$(frr_neighbor_state)
        if [ "$state" = "Established" ]; then
            log "BGP session established (attempt $i)"
            return 0
        fi
        sleep 2
    done
    echo "ERROR: BGP session did not reach Established within 90s" >&2
    return 1
}

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

preflight
resolve_grpc_addr
start_rustbgpd

# Test 1: session reaches Established with L2VPN/EVPN family
log "[test 1/4] L2VPN/EVPN session reaches Established"
if wait_established; then
    ok "FRR reports Established for L2VPN/EVPN"
else
    fail "FRR did not reach Established"
fi

# Test 2: FRR reports the L2VPN/EVPN capability
log "[test 2/4] FRR reports L2VPN/EVPN capability negotiated"
if [ "$(frr_evpn_negotiated)" -gt 0 ]; then
    ok "L2VPN/EVPN advertised + received on FRR side"
else
    fail "L2VPN/EVPN not present in FRR capability summary"
fi

# Test 3: rustbgpd sees FRR neighbor Established
log "[test 3/4] rustbgpd reports the FRR peer Established"
neighbors=$(grpc_list_neighbors)
if grep -q '"state": "SESSION_STATE_ESTABLISHED"' <<<"$neighbors"; then
    ok "rustbgpd reports Established"
else
    fail "rustbgpd does not report Established"
    echo "$neighbors" >&2
fi

# Test 4: ListBestEvpnRoutes works (may be empty — FRR won't advertise
# without configured VNIs/bridges, which Phase 1 doesn't set up). The
# helper fails on any RPC error, so an empty table cannot hide one.
log "[test 4/4] ListBestEvpnRoutes returns a well-formed response"
evpn_err=$(mktemp)
if evpn_routes=$(grpc_list_evpn 2>"$evpn_err") \
    && echo "$evpn_routes" | jq -e '.routes | type == "array"' >/dev/null; then
    ok "ListBestEvpnRoutes returned a valid response"
else
    fail "ListBestEvpnRoutes failed or returned unexpected output"
    cat "$evpn_err" >&2
    echo "${evpn_routes:-}" >&2
fi
rm -f "$evpn_err"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

echo
log "Summary: $pass passed, $fail failed"
if [ "$fail" -gt 0 ]; then
    exit 1
fi
