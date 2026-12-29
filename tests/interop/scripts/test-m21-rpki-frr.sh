#!/usr/bin/env bash
# M21 interop test — rustbgpd ↔ FRR + StayRTR RPKI cache
#
# Validates:
#   1. RTR session establishment with StayRTR
#   2. VRP delivery and route origin validation
#   3. Validation states visible via gRPC (valid/invalid/not_found)
#   4. Best routes carry the expected RPKI validation state (valid/invalid;
#      each test prefix has one candidate, so this is not a preference test)
#
# Prerequisites:
#   - containerlab deployed: containerlab deploy -t tests/interop/m21-rpki-frr.clab.yml
#   - grpcurl installed on the host
#   - rpki/stayrtr:latest pulled
#
# Usage:
#   bash tests/interop/scripts/test-m21-rpki-frr.sh


TOPO="m21-rpki-frr"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INTEROP_TEST_OPERATOR_AUTH=1
export INTEROP_TEST_OPERATOR_AUTH
source "$SCRIPT_DIR/test-lib.sh"
FRR="clab-${TOPO}-frr"
STAYRTR="clab-${TOPO}-stayrtr"


# Patch the StayRTR address into the rustbgpd config before starting.
# containerlab nodes communicate over the management network.
patch_rpki_config() {
    local stayrtr_ip
    stayrtr_ip=$(resolve_ip "$STAYRTR")
    if [ -z "$stayrtr_ip" ]; then
        echo "ERROR: cannot resolve management IP for $STAYRTR" >&2
        exit 1
    fi
    log "StayRTR address: ${stayrtr_ip}:3323"

    # Rewrite the placeholder in the config
    docker exec "$RUSTBGPD" sh -c \
        "sed 's/STAYRTR_ADDR/${stayrtr_ip}/' /etc/rustbgpd/config.toml > /tmp/config.toml"
}

grpc_list_received() {
    grpcurl_call \
        -d '{"neighbor_address": "10.0.0.2"}' \
        "$GRPC_ADDR" rustbgpd.v1.RibService/ListReceivedRoutes 2>/dev/null
}

grpc_list_best() {
    grpcurl_call \
        "$GRPC_ADDR" rustbgpd.v1.RibService/ListBestRoutes 2>/dev/null
}


grpc_metrics() {
    grpcurl_call \
        "$GRPC_ADDR" rustbgpd.v1.ControlService/GetMetrics 2>/dev/null
}

# ---------------------------------------------------------------------------
# Wait helpers
# ---------------------------------------------------------------------------

wait_routes() {
    local expected=$1
    log "Waiting for $expected routes in RIB..."
    for i in $(seq 1 15); do
        local count
        count=$(grpc_list_received | grep -c '"prefix"' || true)
        if [ "$count" -ge "$expected" ]; then
            ok "Got $count routes in RIB (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "Expected $expected routes, got $(grpc_list_received | grep -c '"prefix"' || echo 0)"
    return 1
}

# Wait for RPKI validation states to be populated (not all "not_found")
wait_rpki_validation() {
    log "Waiting for RPKI validation states to populate..."
    for i in $(seq 1 30); do
        local routes
        routes=$(grpc_list_received)
        # Check if any route has "valid" or "invalid" state (not just "not_found")
        if grep -q '"validationState": "valid"' <<<"$routes"; then
            ok "RPKI validation states populated (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "RPKI validation states not populated within 60s"
    return 1
}

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

test_rtr_session() {
    log "Test 1: RTR session establishment with StayRTR"

    # Check StayRTR is running and listening
    local stayrtr_ip stayrtr_running
    stayrtr_ip=$(resolve_ip "$STAYRTR")
    stayrtr_running=$(docker inspect -f '{{.State.Running}}' "$STAYRTR" 2>/dev/null || true)
    if [ -n "$stayrtr_ip" ] && [ "$stayrtr_running" = "true" ]; then
        ok "StayRTR container running at ${stayrtr_ip}"
    else
        fail "StayRTR container not running"
        return 1
    fi

    # The RTR session must have completed an End of Data exchange and
    # delivered VRPs; a listening process or metric name alone is not proof.
    local metrics
    if ! metrics=$(grpc_metrics | python3 -c "
import json, sys
print(json.load(sys.stdin).get('prometheusText', ''))
" 2>/dev/null) || [ -z "$metrics" ]; then
        fail "GetMetrics returned no Prometheus text"
        return 1
    fi

    local ready_line vrps_line
    ready_line=$(grep -E '^bgp_rpki_cache_end_of_data_ready\{cache="[^"]+"\} 1$' <<<"$metrics" | head -1 || true)
    vrps_line=$(grep -E '^bgp_rpki_vrps\{afi="[^"]+"\} [1-9][0-9]*$' <<<"$metrics" | head -1 || true)
    if [ -n "$ready_line" ] && [ -n "$vrps_line" ]; then
        ok "RTR cache End of Data ready with VRPs ($vrps_line)"
    else
        fail "RTR cache not ready or no VRPs delivered (ready='${ready_line}', vrps='${vrps_line}')"
    fi
}

test_rpki_valid() {
    log "Test 2: 192.168.1.0/24 should be RPKI Valid (VRP: AS 65002, max /24)"

    local routes
    routes=$(grpc_list_received)

    local state
    state=$(echo "$routes" | python3 -c "
import sys, json
resp = json.load(sys.stdin)
for r in resp.get('routes', []):
    if r['prefix'] == '192.168.1.0' and r['prefixLength'] == 24:
        print(r.get('validationState', 'missing'))
        break
" 2>/dev/null || echo "missing")

    if [ "$state" = "valid" ]; then
        ok "192.168.1.0/24 validation_state = valid"
    else
        fail "192.168.1.0/24 validation_state = '$state' (expected 'valid')"
    fi
}

test_rpki_invalid() {
    log "Test 3: 192.168.2.0/24 should be RPKI Invalid (VRP says AS 65099, origin is AS 65002)"

    local routes
    routes=$(grpc_list_received)

    local state
    state=$(echo "$routes" | python3 -c "
import sys, json
resp = json.load(sys.stdin)
for r in resp.get('routes', []):
    if r['prefix'] == '192.168.2.0' and r['prefixLength'] == 24:
        print(r.get('validationState', 'missing'))
        break
" 2>/dev/null || echo "missing")

    if [ "$state" = "invalid" ]; then
        ok "192.168.2.0/24 validation_state = invalid"
    else
        fail "192.168.2.0/24 validation_state = '$state' (expected 'invalid')"
    fi
}

test_rpki_not_found() {
    log "Test 4: 10.10.0.0/16 should be RPKI NotFound (no VRP covers it)"

    local routes
    routes=$(grpc_list_received)

    local state
    state=$(echo "$routes" | python3 -c "
import sys, json
resp = json.load(sys.stdin)
for r in resp.get('routes', []):
    if r['prefix'] == '10.10.0.0' and r['prefixLength'] == 16:
        print(r.get('validationState', 'missing'))
        break
" 2>/dev/null || echo "missing")

    if [ "$state" = "not_found" ]; then
        ok "10.10.0.0/16 validation_state = not_found"
    else
        fail "10.10.0.0/16 validation_state = '$state' (expected 'not_found')"
    fi
}

test_rpki_best_path() {
    log "Test 5: best routes carry the expected RPKI validation state"

    # Each prefix has one candidate from this single source, so this
    # checks the validation state on the best route, not path preference
    # (best_path.rs unit tests cover Valid over Invalid).
    local best
    best=$(grpc_list_best)

    local valid_in_best
    valid_in_best=$(echo "$best" | python3 -c "
import sys, json
resp = json.load(sys.stdin)
for r in resp.get('routes', []):
    if r['prefix'] == '192.168.1.0' and r['prefixLength'] == 24:
        print(r.get('validationState', 'missing'))
        break
" 2>/dev/null || echo "missing")

    if [ "$valid_in_best" = "valid" ]; then
        ok "RPKI Valid route (192.168.1.0/24) in best routes with state=valid"
    else
        fail "Best route for 192.168.1.0/24 has validation_state='$valid_in_best'"
    fi

    # Invalid route should still be best (only candidate) but marked invalid
    local invalid_in_best
    invalid_in_best=$(echo "$best" | python3 -c "
import sys, json
resp = json.load(sys.stdin)
for r in resp.get('routes', []):
    if r['prefix'] == '192.168.2.0' and r['prefixLength'] == 24:
        print(r.get('validationState', 'missing'))
        break
" 2>/dev/null || echo "missing")

    if [ "$invalid_in_best" = "invalid" ]; then
        ok "RPKI Invalid route (192.168.2.0/24) in best routes with state=invalid (only candidate)"
    else
        fail "Best route for 192.168.2.0/24 has validation_state='$invalid_in_best'"
    fi
}

test_health_rpki() {
    log "Test 6: Health endpoint shows routes with RPKI state"

    local health
    health=$(grpc_health)

    local total_routes
    total_routes=$(echo "$health" | python3 -c "
import sys, json
resp = json.load(sys.stdin)
print(resp.get('totalRoutes', 0))
" 2>/dev/null || echo 0)

    if [ "$total_routes" -ge 3 ]; then
        ok "Health shows $total_routes total routes (expected >= 3)"
    else
        fail "Health shows $total_routes total routes (expected >= 3)"
    fi
}

# ---------------------------------------------------------------------------
# Start rustbgpd with patched RPKI config
# ---------------------------------------------------------------------------
# Custom config path requires running the daemon directly
# rather than through the wrapper. The standardized
# `start_rustbgpd` helper accepts an override command for
# exactly this case.
start_with_custom_config() {
    start_rustbgpd "/usr/local/bin/rustbgpd /tmp/config.toml"
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    log "M21 interop test: rustbgpd ↔ FRR + StayRTR RPKI cache"
    log "Topology: $TOPO"

    resolve_grpc_addr
    patch_rpki_config
    start_with_custom_config

    wait_frr_established "$FRR" 10.0.0.1 || exit 1
    wait_routes 3 || exit 1
    wait_rpki_validation || exit 1

    test_rtr_session
    test_rpki_valid
    test_rpki_invalid
    test_rpki_not_found
    test_rpki_best_path
    test_health_rpki

    echo ""
    log "Results: $pass passed, $fail failed"
    if [ "$fail" -gt 0 ]; then
        exit 1
    fi
}

main "$@"
