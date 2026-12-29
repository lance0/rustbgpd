#!/usr/bin/env bash
# M45 interop test — controller-injected EVPN Type 5 (IP Prefix) route
# through rustbgpd's gRPC InjectionService toward a real FRR peer.
#
# Validates the injection direction added in PR #204 (the mirror of
# M30b's decode direction):
#   1. rustbgpd reaches Established with FRR on L2VPN/EVPN.
#   2. InjectionService.AddEvpnRoute (route_type 5) is accepted.
#   3. rustbgpd's ListBestEvpnRoutes surfaces the injected Type 5 route.
#   4. FRR receives the Type 5 NLRI into its global BGP EVPN RIB with
#      the injected prefix, next-hop = rustbgpd (10.0.0.1), and the
#      requested route-target — proving the over-the-wire NLRI +
#      extended-community encoding decodes cleanly on a real peer.
#   5. DeleteEvpnRoute withdraws it; FRR drops it from the EVPN RIB.
#   6. A second Type 5 carrying a non-zero Gateway Address is accepted,
#      surfaces through ListBestEvpnRoutes with that gateway, reaches FRR's
#      EVPN RIB, and withdraws cleanly.
#
# Pure control-plane: no kernel VRF / L3VNI on the FRR side, so the
# route lands in `show bgp l2vpn evpn` (received, not VRF-imported).
# This keeps the smoke runnable on the hosted CI runner. Kernel install
# of a received Type 5 is covered by the M39 symmetric-IRB test.
#
# Prerequisites:
#   - containerlab deploy -t tests/interop/m45-evpn-type5-injection.clab.yml
#   - grpcurl installed on the host
#
# Usage:
#   bash tests/interop/scripts/test-m45-evpn-type5-injection.sh

TOPO="m45-evpn-type5-injection"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INTEROP_TEST_OPERATOR_AUTH=1
export INTEROP_TEST_OPERATOR_AUTH
# shellcheck source=tests/interop/scripts/test-lib.sh
source "$SCRIPT_DIR/test-lib.sh"

FRR="clab-${TOPO}-frr"
RUSTBGPD_IP="10.0.0.1"
RD="65000:5000"
PREFIX="198.51.100.0"
PREFIX_LEN=24
OVERLAY_PREFIX="198.51.101.0"
OVERLAY_PREFIX_LEN=24
OVERLAY_GATEWAY="192.0.2.254"
VNI=100
RT="65000:100"
ROUTER_MAC="02:00:00:00:50:00"

# ---------------------------------------------------------------------------
# gRPC helpers
# ---------------------------------------------------------------------------

# `|| true` so a non-zero grpcurl exit (RPC error) doesn't trip the
# `set -e` from test-lib.sh — the assertions inspect the captured text.
grpc_add_type5() {
    grpcurl_call \
        -d "{\"routeType\":5,\"rd\":\"$RD\",\"ethernetTag\":0,\"label\":$VNI,\"nextHop\":\"$RUSTBGPD_IP\",\"routeTargets\":[\"$RT\"],\"disableVxlanEncap\":false,\"prefix\":\"$PREFIX\",\"prefixLength\":$PREFIX_LEN,\"routerMac\":\"$ROUTER_MAC\"}" \
        "$GRPC_ADDR" rustbgpd.v1.InjectionService/AddEvpnRoute 2>&1 || true
}

grpc_add_type5_overlay_gateway() {
    grpcurl_call \
        -d "{\"routeType\":5,\"rd\":\"$RD\",\"ethernetTag\":0,\"label\":$VNI,\"nextHop\":\"$RUSTBGPD_IP\",\"routeTargets\":[\"$RT\"],\"disableVxlanEncap\":false,\"prefix\":\"$OVERLAY_PREFIX\",\"prefixLength\":$OVERLAY_PREFIX_LEN,\"routerMac\":\"$ROUTER_MAC\",\"gateway\":\"$OVERLAY_GATEWAY\"}" \
        "$GRPC_ADDR" rustbgpd.v1.InjectionService/AddEvpnRoute 2>&1 || true
}

grpc_delete_type5() {
    grpcurl_call \
        -d "{\"routeType\":5,\"rd\":\"$RD\",\"ethernetTag\":0,\"prefix\":\"$PREFIX\",\"prefixLength\":$PREFIX_LEN}" \
        "$GRPC_ADDR" rustbgpd.v1.InjectionService/DeleteEvpnRoute 2>&1 || true
}

grpc_delete_type5_overlay_gateway() {
    grpcurl_call \
        -d "{\"routeType\":5,\"rd\":\"$RD\",\"ethernetTag\":0,\"prefix\":\"$OVERLAY_PREFIX\",\"prefixLength\":$OVERLAY_PREFIX_LEN}" \
        "$GRPC_ADDR" rustbgpd.v1.InjectionService/DeleteEvpnRoute 2>&1 || true
}

grpc_list_evpn() {
    list_best_evpn_routes "$GRPC_ADDR" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# FRR helpers
# ---------------------------------------------------------------------------

frr_type5_routes() {
    docker exec "$FRR" vtysh -c "show bgp l2vpn evpn route type prefix" 2>/dev/null
}

# Poll FRR's EVPN RIB until the injected prefix is present / absent.
wait_frr_type5_present() {
    local timeout=${1:-30}
    local prefix=${2:-$PREFIX}
    local attempts=$((timeout / 2))
    local routes
    for _ in $(seq 1 "$attempts"); do
        if routes=$(frr_type5_routes); then
            if printf '%s\n' "$routes" | grep -F -- "$prefix" >/dev/null; then
                return 0
            fi
        fi
        sleep 2
    done
    return 1
}

wait_frr_type5_absent() {
    local timeout=${1:-20}
    local prefix=${2:-$PREFIX}
    local attempts=$((timeout / 2))
    local routes
    for _ in $(seq 1 "$attempts"); do
        if routes=$(frr_type5_routes); then
            if ! printf '%s\n' "$routes" | grep -F -- "$prefix" >/dev/null; then
                return 0
            fi
        fi
        sleep 2
    done
    return 1
}

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

resolve_grpc_addr
start_rustbgpd

# Test 1: rustbgpd ↔ FRR Established on L2VPN/EVPN.
# wait_frr_established records its own ok/fail; on failure it exits via
# print_summary rather than being wrapped in a second ok/fail.
wait_frr_established "$FRR" "$RUSTBGPD_IP" "FRR L2VPN/EVPN" || print_summary

# Test 2: inject the Type 5 route via the gRPC InjectionService
log "[test] Injecting Type 5 ${PREFIX}/${PREFIX_LEN} via AddEvpnRoute"
add_out=$(grpc_add_type5)
if echo "$add_out" | grep -qi "error"; then
    fail "AddEvpnRoute Type 5 rejected: $add_out"
else
    ok "AddEvpnRoute Type 5 accepted"
fi

# Test 3: rustbgpd ListBestEvpnRoutes surfaces the injected Type 5
log "[test] rustbgpd ListBestEvpnRoutes shows the injected Type 5"
evpn_json=$(grpc_list_evpn)
if grep -q '"routeType": 5' <<<"$evpn_json" && grep -q "$PREFIX" <<<"$evpn_json"; then
    ok "ListBestEvpnRoutes includes the injected Type 5 prefix"
else
    fail "ListBestEvpnRoutes missing the injected Type 5"
    head -40 <<<"$evpn_json" >&2
fi

# Test 4: FRR receives the Type 5 NLRI into its global EVPN RIB
log "[test] FRR receives the injected Type 5 NLRI"
if wait_frr_type5_present 30; then
    ok "FRR EVPN RIB contains injected ${PREFIX}/${PREFIX_LEN}"
else
    fail "FRR never received the injected Type 5 within 30s"
    frr_type5_routes >&2 || true
fi

# Test 4b: the received route carries the right next-hop + route-target.
log "[test] Received Type 5 carries next-hop + route-target"
if ! detail_json=$(docker exec "$FRR" vtysh -c "show bgp l2vpn evpn route detail json" 2>/dev/null); then
    fail "could not read FRR EVPN route detail"
    detail_json=""
fi
entry=$(jq -c --arg ip "$PREFIX" '
    [.. | objects | select(.routeType? == 5 and .ip? == $ip)] | first // empty
' <<<"$detail_json" 2>/dev/null || true)
if [ -z "$entry" ] || [ "$entry" = "null" ]; then
    fail "FRR route detail does not contain Type 5 ${PREFIX}"
    head -40 <<<"$detail_json" >&2
else
    nh=$(jq -r '.paths[0][0].nexthops[0].ip // empty' <<<"$entry" 2>/dev/null || true)
    if [ "$nh" = "$RUSTBGPD_IP" ]; then
        ok "next-hop ${RUSTBGPD_IP} preserved on the received Type 5"
    else
        fail "next-hop on received Type 5 is '${nh:-<none>}', expected ${RUSTBGPD_IP}"
    fi
    ec=$(jq -r '.paths[0][0].extendedCommunity.string // empty' <<<"$entry" 2>/dev/null || true)
    if grep -qE "(^| )RT:${RT}( |$)" <<<"$ec"; then
        ok "route-target ${RT} decoded on the received Type 5"
    else
        fail "route-target ${RT} missing on the received Type 5 (extended community: '${ec:-<none>}')"
    fi
fi

# Test 5: withdrawal — DeleteEvpnRoute removes it; FRR drops it
log "[test] Withdrawal: DeleteEvpnRoute removes the Type 5"
del_out=$(grpc_delete_type5)
if echo "$del_out" | grep -qi "error"; then
    fail "DeleteEvpnRoute Type 5 rejected: $del_out"
else
    ok "DeleteEvpnRoute Type 5 accepted"
fi
if wait_frr_type5_absent 20; then
    ok "FRR dropped ${PREFIX}/${PREFIX_LEN} after withdrawal"
else
    fail "FRR still shows ${PREFIX}/${PREFIX_LEN} 20s after withdrawal"
    frr_type5_routes >&2 || true
fi

# Test 6: overlay-index Gateway Address injection — still control-plane only,
# but now the NLRI carries a non-zero Gateway Address.
log "[test] Injecting overlay-index Type 5 ${OVERLAY_PREFIX}/${OVERLAY_PREFIX_LEN} gateway ${OVERLAY_GATEWAY}"
overlay_add_out=$(grpc_add_type5_overlay_gateway)
if echo "$overlay_add_out" | grep -qi "error"; then
    fail "AddEvpnRoute overlay-index Type 5 rejected: $overlay_add_out"
else
    ok "AddEvpnRoute overlay-index Type 5 accepted"
fi

log "[test] rustbgpd ListBestEvpnRoutes shows the overlay-index gateway"
evpn_json=$(grpc_list_evpn)
if grep -q "$OVERLAY_PREFIX" <<<"$evpn_json" \
    && grep -q "\"gateway\": \"$OVERLAY_GATEWAY\"" <<<"$evpn_json"; then
    ok "ListBestEvpnRoutes includes overlay-index Type 5 gateway ${OVERLAY_GATEWAY}"
else
    fail "ListBestEvpnRoutes missing overlay-index Type 5 gateway ${OVERLAY_GATEWAY}"
    head -60 <<<"$evpn_json" >&2
fi

log "[test] FRR receives the overlay-index Type 5 NLRI"
if wait_frr_type5_present 30 "$OVERLAY_PREFIX"; then
    ok "FRR EVPN RIB contains overlay-index ${OVERLAY_PREFIX}/${OVERLAY_PREFIX_LEN}"
else
    fail "FRR never received overlay-index Type 5 within 30s"
    frr_type5_routes >&2 || true
fi

log "[test] Withdrawal: DeleteEvpnRoute removes the overlay-index Type 5"
overlay_del_out=$(grpc_delete_type5_overlay_gateway)
if echo "$overlay_del_out" | grep -qi "error"; then
    fail "DeleteEvpnRoute overlay-index Type 5 rejected: $overlay_del_out"
else
    ok "DeleteEvpnRoute overlay-index Type 5 accepted"
fi
if wait_frr_type5_absent 20 "$OVERLAY_PREFIX"; then
    ok "FRR dropped overlay-index ${OVERLAY_PREFIX}/${OVERLAY_PREFIX_LEN} after withdrawal"
else
    fail "FRR still shows overlay-index ${OVERLAY_PREFIX}/${OVERLAY_PREFIX_LEN} 20s after withdrawal"
    frr_type5_routes >&2 || true
fi

print_summary
