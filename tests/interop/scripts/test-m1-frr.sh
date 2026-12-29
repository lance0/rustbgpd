#!/usr/bin/env bash
# M1 interop test — rustbgpd ↔ FRR route exchange
#
# Prerequisites:
#   - containerlab deployed: containerlab deploy -t tests/interop/m1-frr.clab.yml
#   - grpcurl installed on the host
#
# Usage:
#   bash tests/interop/scripts/test-m1-frr.sh


TOPO="m1-frr"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INTEROP_TEST_OPERATOR_AUTH=1
export INTEROP_TEST_OPERATOR_AUTH
# shellcheck source=tests/interop/scripts/test-lib.sh
source "$SCRIPT_DIR/test-lib.sh"
FRR="clab-${TOPO}-frr"


# Resolve rustbgpd container management IP for gRPC access

grpc_list_routes() {
    grpcurl_call \
        "$GRPC_ADDR" rustbgpd.v1.RibService/ListReceivedRoutes 2>/dev/null
}

grpc_list_routes_for_peer() {
    grpcurl_call \
        -d "{\"neighbor_address\": \"$1\"}" \
        "$GRPC_ADDR" rustbgpd.v1.RibService/ListReceivedRoutes 2>/dev/null
}

# Wait for routes to appear in the RIB (FRR may take a moment to send UPDATEs)
wait_routes() {
    local expected=$1
    log "Waiting for $expected routes in RIB..."
    for i in $(seq 1 15); do
        local count
        count=$(grpc_list_routes | grep -c '"prefix"' || true)
        if [ "$count" -ge "$expected" ]; then
            ok "Got $count routes in RIB (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "Expected $expected routes, got $(grpc_list_routes | grep -c '"prefix"' || echo 0)"
    return 1
}

# ---------------------------------------------------------------------------
# Test 1: Routes appear in RIB after session establishment
# ---------------------------------------------------------------------------
test_routes_received() {
    log "Test 1: Routes appear in RIB after session establishment"

    wait_frr_established "$FRR" 10.0.0.1 || return 1
    wait_routes 3 || return 1

    local routes
    routes=$(grpc_list_routes_for_peer "10.0.0.2")

    # Check each expected prefix is present
    for prefix in "192.168.1.0" "192.168.2.0" "10.10.0.0"; do
        if grep -q "\"prefix\": \"$prefix\"" <<<"$routes"; then
            ok "Prefix $prefix present"
        else
            fail "Prefix $prefix missing"
        fi
    done

    # Verify total count
    local total
    if total=$(jq -er '.totalCount | tonumber | select(. >= 3)' <<<"$routes" 2>/dev/null); then
        ok "totalCount >= 3 (got $total)"
    else
        fail "totalCount missing or below 3"
    fi
}

# ---------------------------------------------------------------------------
# Test 2: Route attributes are correct
# ---------------------------------------------------------------------------
test_route_attributes() {
    log "Test 2: Route attributes (ORIGIN, AS_PATH, NEXT_HOP)"

    local routes
    routes=$(grpc_list_routes_for_peer "10.0.0.2")

    # ORIGIN should be 0 (IGP) for network statements; proto3 omits a
    # default zero, so a nonzero value is the only failure form.
    if jq -e '(.routes | type) == "array" and (.routes | length) > 0
        and ([.routes[] | (.origin // 0)] | all(. == 0))' <<<"$routes" >/dev/null 2>&1; then
        ok "ORIGIN=IGP on every received route"
    else
        fail "ORIGIN is not IGP on every received route"
    fi

    # AS_PATH should contain 65002
    if grep -q "65002" <<<"$routes"; then
        ok "AS_PATH contains 65002"
    else
        fail "AS_PATH missing 65002"
    fi

    # NEXT_HOP should be 10.0.0.2
    if grep -q '"nextHop": "10.0.0.2"' <<<"$routes"; then
        ok "NEXT_HOP=10.0.0.2"
    else
        fail "NEXT_HOP incorrect"
    fi
}

# ---------------------------------------------------------------------------
# Test 3: FRR withdraws a network — prefix removed from RIB
# ---------------------------------------------------------------------------
test_withdrawal() {
    log "Test 3: Route withdrawal"

    # Withdraw 192.168.2.0/24 from FRR
    docker exec "$FRR" vtysh -c "conf t" -c "router bgp 65002" \
        -c "address-family ipv4 unicast" -c "no network 192.168.2.0/24" \
        -c "end" 2>/dev/null

    log "Waiting for withdrawal to propagate..."
    sleep 5

    local routes
    routes=$(grpc_list_routes_for_peer "10.0.0.2")

    if grep -q '"prefix": "192.168.2.0"' <<<"$routes"; then
        fail "192.168.2.0/24 still present after withdrawal"
    else
        ok "192.168.2.0/24 withdrawn"
    fi

    # Other routes should still be present
    if grep -q '"prefix": "192.168.1.0"' <<<"$routes"; then
        ok "192.168.1.0/24 still present"
    else
        fail "192.168.1.0/24 unexpectedly removed"
    fi

    # Re-add the route for subsequent tests
    docker exec "$FRR" vtysh -c "conf t" -c "router bgp 65002" \
        -c "address-family ipv4 unicast" -c "network 192.168.2.0/24" \
        -c "end" 2>/dev/null
    sleep 3
}

# ---------------------------------------------------------------------------
# Test 4: Peer restart — RIB cleared then repopulated
# ---------------------------------------------------------------------------
test_peer_restart() {
    log "Test 4: Peer restart — RIB cleared and repopulated"

    # Pause watchfrr so bgpd stays down until the cleared RIB is
    # observed, then resume it for the single controlled restart.
    if ! docker exec "$FRR" killall -STOP watchfrr; then
        fail "could not pause FRR watchfrr before killing bgpd"
        return 1
    fi
    if ! docker exec "$FRR" killall -9 bgpd; then
        if ! docker exec "$FRR" killall -CONT watchfrr; then
            fail "could not kill FRR bgpd or resume watchfrr"
        else
            fail "could not kill FRR bgpd"
        fi
        return 1
    fi

    # RIB must clear once the peer is gone; poll briefly for FSM detection.
    local cleared=0 count_after_kill=0 read_ok=0 routes_after_kill
    for _ in $(seq 1 10); do
        if routes_after_kill=$(grpc_list_routes_for_peer "10.0.0.2" 2>/dev/null) \
            && count_after_kill=$(jq -er 'if type != "object" then error else ((.routes // []) | if type == "array" then length else error end) end' <<<"$routes_after_kill"); then
            read_ok=1
            if [ "$count_after_kill" -eq 0 ]; then
                cleared=1
                break
            fi
        else
            read_ok=0
        fi
        sleep 1
    done
    if [ "$cleared" -eq 1 ]; then
        ok "RIB cleared after peer down"
    elif [ "$read_ok" -eq 1 ]; then
        fail "RIB still has $count_after_kill routes after peer down"
    else
        fail "could not read received routes for 10.0.0.2 after peer down"
    fi

    # Resume watchfrr so it restarts bgpd with the checked-in config.
    log "Resuming watchfrr so it restarts bgpd and rustbgpd reconnects..."
    if ! docker exec "$FRR" killall -CONT watchfrr; then
        fail "could not resume FRR watchfrr after killing bgpd"
        return 1
    fi
    sleep 2

    # Wait for session re-establishment and routes
    wait_frr_established "$FRR" 10.0.0.1 || return 1
    wait_routes 3 || return 1

    ok "RIB repopulated after peer restart"
}

# Use the robust `start_rustbgpd` from test-lib.sh (10 s poll loop
# rather than a 3 s fixed sleep) — required under parallel CI load
# where the docker fork can land slowly.

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    log "M1 interop test: rustbgpd ↔ FRR"
    log "Topology: $TOPO"

    resolve_grpc_addr
    # Intentional: the shared helper defaults its optional extra arguments.
    # shellcheck disable=SC2119
    start_rustbgpd

    test_routes_received
    test_route_attributes
    test_withdrawal
    test_peer_restart

    echo ""
    log "Results: $pass passed, $fail failed"
    if [ "$fail" -gt 0 ]; then
        exit 1
    fi
}

main "$@"
