#!/usr/bin/env bash
# M13 interop test — Policy Engine
#
# Validates: import/export policy actions end-to-end with FRR.
#   - Import: set_local_pref, set_community_add, AS_PATH regex match, prefix deny (> /24)
#   - Export: set_med, set_as_path_prepend, prefix deny filter
#   - Plain eBGP export strips non-transitive Extended Communities
#
# Topology: FRR-A (AS 65002) → rustbgpd (AS 65001) → FRR-B (AS 65003)
#
# Prerequisites:
#   - containerlab deployed: containerlab deploy -t tests/interop/m13-policy-frr.clab.yml
#   - grpcurl, jq and python3 installed on the host
#
# Usage:
#   bash tests/interop/scripts/test-m13-policy-frr.sh


TOPO="m13-policy-frr"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INTEROP_TEST_OPERATOR_AUTH=1
export INTEROP_TEST_OPERATOR_AUTH
source "$SCRIPT_DIR/test-lib.sh"
FRR_A="clab-${TOPO}-frr-a"
FRR_B="clab-${TOPO}-frr-b"


grpc_list_received() {
    grpcurl_call \
        "$GRPC_ADDR" rustbgpd.v1.RibService/ListReceivedRoutes 2>/dev/null
}

grpc_list_received_for_peer() {
    grpcurl_call \
        -d "{\"neighbor_address\": \"$1\"}" \
        "$GRPC_ADDR" rustbgpd.v1.RibService/ListReceivedRoutes 2>/dev/null
}

grpc_list_rejected_for_peer() {
    grpcurl_call \
        -d "{\"peer_address\": \"$1\"}" \
        "$GRPC_ADDR" rustbgpd.v1.PolicyService/ListRejectedRoutes 2>/dev/null
}

grpc_list_best() {
    grpcurl_call \
        "$GRPC_ADDR" rustbgpd.v1.RibService/ListBestRoutes 2>/dev/null
}
grpc_add_path() {
    grpcurl_call \
        -d "$1" \
        "$GRPC_ADDR" rustbgpd.v1.InjectionService/AddPath 2>/dev/null
}

grpc_delete_path() {
    grpcurl_call \
        -d "$1" \
        "$GRPC_ADDR" rustbgpd.v1.InjectionService/DeletePath 2>/dev/null
}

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

# Wait for FRR-B to receive routes from rustbgpd
wait_frr_b_routes() {
    local expected=$1
    log "Waiting for FRR-B to receive $expected routes..."
    for i in $(seq 1 20); do
        local count
        count=$(docker exec "$FRR_B" vtysh -c "show bgp ipv4 unicast json" 2>/dev/null \
            | grep -o '"prefix":"[^"]*"' | wc -l || true)
        if [ "$count" -ge "$expected" ]; then
            ok "FRR-B has $count routes (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "FRR-B expected $expected routes, got $(docker exec "$FRR_B" vtysh -c "show bgp ipv4 unicast json" 2>/dev/null | grep -o '"prefix":"[^"]*"' | wc -l || echo 0)"
    return 1
}

# ---------------------------------------------------------------------------
# Test 1: Import policy — AS_PATH regex sets LOCAL_PREF
# ---------------------------------------------------------------------------
test_import_local_pref() {
    log "Test 1: Import policy — AS_PATH regex match sets LOCAL_PREF 200"

    local best
    best=$(grpc_list_best)

    # Routes from AS 65002 should have LOCAL_PREF 200 (via match_as_path "_65002_")
    local lp
    lp=$(echo "$best" | python3 -c "
import json, sys
data = json.load(sys.stdin)
for r in data.get('routes', []):
    if r.get('prefix') == '192.168.1.0':
        print(r.get('localPref', 0))
        break
" 2>/dev/null || echo "")

    if [ "$lp" = "200" ]; then
        ok "192.168.1.0/24 has LOCAL_PREF 200"
    else
        fail "192.168.1.0/24 LOCAL_PREF expected 200, got '$lp'"
        echo "$best" | grep -A10 "192.168.1.0" || true
    fi
}

# ---------------------------------------------------------------------------
# Test 2: Import policy — community added to matching prefix
# ---------------------------------------------------------------------------
test_import_community_add() {
    log "Test 2: Import policy — community 65001:100 added to 10.10.0.0/16"

    local best
    best=$(grpc_list_best)

    # 10.10.0.0/16 matches prefix 10.0.0.0/8 le 16, should get community 65001:100
    # Standard community encoding is (ASN << 16) | value.
    local comm_value=$(((65001 << 16) | 100))

    if echo "$best" | python3 -c "
import json, sys
data = json.load(sys.stdin)
for r in data.get('routes', []):
    if r.get('prefix') == '10.10.0.0':
        comms = r.get('communities', [])
        if $comm_value in comms:
            sys.exit(0)
sys.exit(1)
" 2>/dev/null; then
        ok "10.10.0.0/16 has community 65001:100"
    else
        fail "10.10.0.0/16 missing community 65001:100"
        echo "$best" | grep -A10 "10.10.0.0" || true
    fi
}

# ---------------------------------------------------------------------------
# Test 8: Import policy — deny-long-prefixes rejects a prefix longer than /24
# ---------------------------------------------------------------------------
test_import_deny_long_prefix() {
    log "Test 8: Import policy — deny-long-prefixes rejects 10.200.1.0/25"
    local long_prefix="10.200.1.0"
    local long_len=25
    local control="192.168.1.0"

    # Originate a /25 from FRR-A. The import chain's deny-long-prefixes
    # term matches 0.0.0.0/0 ge 25 le 32 and must reject it.
    if ! docker exec "$FRR_A" vtysh -c "configure terminal" \
        -c "ip route ${long_prefix}/${long_len} blackhole" \
        -c "router bgp 65002" -c "address-family ipv4 unicast" \
        -c "network ${long_prefix}/${long_len}" >/dev/null 2>&1; then
        fail "FRR-A could not originate ${long_prefix}/${long_len}"
        return
    fi

    local sourced=0
    for i in $(seq 1 15); do
        if docker exec "$FRR_A" vtysh -c "show bgp ipv4 unicast ${long_prefix}/${long_len} json" 2>/dev/null \
            | jq -e --arg p "${long_prefix}/${long_len}" '.prefix == $p' >/dev/null 2>&1; then
            sourced=1
            break
        fi
        sleep 1
    done
    if [ "$sourced" -ne 1 ]; then
        fail "FRR-A did not originate ${long_prefix}/${long_len}"
        docker exec "$FRR_A" vtysh -c "configure terminal" \
            -c "router bgp 65002" -c "address-family ipv4 unicast" \
            -c "no network ${long_prefix}/${long_len}" >/dev/null 2>&1 || true
        docker exec "$FRR_A" vtysh -c "configure terminal" \
            -c "no ip route ${long_prefix}/${long_len} blackhole" >/dev/null 2>&1 || true
        return
    fi
    # FRR owning the route only proves it originated the /25, not that
    # rustbgpd processed it. Wait for rustbgpd to record the denial for
    # this peer, prefix, and policy before trusting absence below.
    local rejected=0 rejected_json=""
    for i in $(seq 1 15); do
        rejected_json=$(grpc_list_rejected_for_peer "10.0.0.2" || true)
        if echo "$rejected_json" | python3 -c "
import json, sys
data = json.load(sys.stdin)
routes = data.get('routes', [])
sys.exit(0 if any(
    r.get('prefix') == '$long_prefix'
    and r.get('prefixLength') == $long_len
    and r.get('reason') == 'policy_reject'
    and r.get('reasonDetail') == 'deny-long-prefixes'
    for r in routes
) else 1)
" 2>/dev/null; then
            rejected=1
            break
        fi
        sleep 1
    done
    if [ "$rejected" -eq 1 ]; then
        ok "ListRejectedRoutes records $long_prefix/$long_len denied by deny-long-prefixes"
    else
        fail "ListRejectedRoutes did not record $long_prefix/$long_len rejected by deny-long-prefixes"
        echo "$rejected_json" >&2
        docker exec "$FRR_A" vtysh -c "configure terminal" \
            -c "router bgp 65002" -c "address-family ipv4 unicast" \
            -c "no network ${long_prefix}/${long_len}" >/dev/null 2>&1 || true
        docker exec "$FRR_A" vtysh -c "configure terminal" \
            -c "no ip route ${long_prefix}/${long_len} blackhole" >/dev/null 2>&1 || true
        return
    fi

    local received
    if ! received=$(grpc_list_received); then
        fail "ListReceivedRoutes query failed"
        docker exec "$FRR_A" vtysh -c "configure terminal" \
            -c "router bgp 65002" -c "address-family ipv4 unicast" \
            -c "no network ${long_prefix}/${long_len}" >/dev/null 2>&1 || true
        docker exec "$FRR_A" vtysh -c "configure terminal" \
            -c "no ip route ${long_prefix}/${long_len} blackhole" >/dev/null 2>&1 || true
        return
    fi

    # Prove the query returned the accepted control route before trusting
    # absence of the denied /25.
    if echo "$received" | python3 -c "
import json, sys
data = json.load(sys.stdin)
routes = data.get('routes', [])
sys.exit(0 if any(r.get('prefix') == '$control' and r.get('prefixLength') == 24 for r in routes) else 1)
" 2>/dev/null; then
        ok "ListReceivedRoutes query worked and holds control route $control/24"
    else
        fail "ListReceivedRoutes query malformed or missing control route $control/24"
        echo "$received" >&2
    fi

    if echo "$received" | python3 -c "
import json, sys
data = json.load(sys.stdin)
routes = data.get('routes', [])
sys.exit(1 if any(r.get('prefix') == '$long_prefix' and r.get('prefixLength') == $long_len for r in routes) else 0)
" 2>/dev/null; then
        ok "10.200.1.0/25 is absent from ListReceivedRoutes after deny-long-prefixes"
    else
        fail "10.200.1.0/25 was not rejected by deny-long-prefixes"
        echo "$received" | grep -A6 "$long_prefix" >&2 || true
    fi

    docker exec "$FRR_A" vtysh -c "configure terminal" \
        -c "router bgp 65002" -c "address-family ipv4 unicast" \
        -c "no network ${long_prefix}/${long_len}" >/dev/null 2>&1 || true
    docker exec "$FRR_A" vtysh -c "configure terminal" \
        -c "no ip route ${long_prefix}/${long_len} blackhole" >/dev/null 2>&1 || true
}

# ---------------------------------------------------------------------------
# Test 3: Export policy — 10.10.0.0/16 denied to FRR-B
# ---------------------------------------------------------------------------
test_export_deny() {
    log "Test 3: Export policy — 10.10.0.0/16 denied to FRR-B"

    local frr_b_routes
    frr_b_routes=$(docker exec "$FRR_B" vtysh -c "show bgp ipv4 unicast json" 2>/dev/null)

    if grep -q "10.10.0.0" <<<"$frr_b_routes"; then
        fail "10.10.0.0/16 should be denied but appeared on FRR-B"
    else
        ok "10.10.0.0/16 correctly denied to FRR-B"
    fi

    # 192.168.1.0 and 192.168.2.0 should be present
    for prefix in "192.168.1.0" "192.168.2.0"; do
        if grep -q "$prefix" <<<"$frr_b_routes"; then
            ok "$prefix/24 present on FRR-B"
        else
            fail "$prefix/24 missing on FRR-B"
        fi
    done
}

# ---------------------------------------------------------------------------
# Test 4: Export policy — MED set to 50 on FRR-B
# ---------------------------------------------------------------------------
test_export_med() {
    log "Test 4: Export policy — MED 50 on routes received by FRR-B"

    local route_json
    route_json=$(docker exec "$FRR_B" vtysh -c "show bgp ipv4 unicast 192.168.1.0/24 json" 2>/dev/null)

    local med
    med=$(echo "$route_json" | grep -o '"metric":[0-9]*' | head -1 | cut -d: -f2 || true)

    if [ "$med" = "50" ]; then
        ok "192.168.1.0/24 MED=50 on FRR-B"
    else
        fail "192.168.1.0/24 MED expected 50, got '$med'"
        echo "$route_json" | head -20 || true
    fi
}

# ---------------------------------------------------------------------------
# Test 5: Export policy — AS_PATH prepended (65001 appears 3 times total)
# ---------------------------------------------------------------------------
test_export_as_path_prepend() {
    log "Test 5: Export policy — AS_PATH prepend (65001 ×2 + natural = 3 occurrences)"

    local route_json
    route_json=$(docker exec "$FRR_B" vtysh -c "show bgp ipv4 unicast 192.168.1.0/24 json" 2>/dev/null)

    # AS_PATH should be: 65001 65001 65001 65002
    # (1 natural eBGP prepend + 2 from policy = 3× 65001, then 65002)
    # FRR JSON nests aspath as {"string": "...", "segments": [...]}
    local as_path
    as_path=$(echo "$route_json" | python3 -c "
import json, sys
data = json.load(sys.stdin)
for prefix_data in data.get('paths', data.get('routes', {}).values() if isinstance(data.get('routes'), dict) else []):
    paths = prefix_data if isinstance(prefix_data, list) else [prefix_data]
    for p in paths:
        asp = p.get('aspath', {})
        if isinstance(asp, dict):
            print(asp.get('string', ''))
        elif isinstance(asp, str):
            print(asp)
        break
    break
" 2>/dev/null || true)

    local count_65001
    count_65001=$(echo "$as_path" | grep -o "65001" | wc -l || true)

    if [ "$count_65001" -eq 3 ]; then
        ok "AS_PATH has 3× 65001 (1 natural + 2 prepended): $as_path"
    else
        fail "AS_PATH expected 3× 65001, got $count_65001: '$as_path'"
    fi

    if echo "$as_path" | grep -q "65002"; then
        ok "AS_PATH contains origin AS 65002"
    else
        fail "AS_PATH missing origin AS 65002"
    fi
}

# ---------------------------------------------------------------------------
# Test 6: Import LOCAL_PREF applies to all routes from AS 65002
# ---------------------------------------------------------------------------
test_import_local_pref_all_routes() {
    log "Test 6: Import LOCAL_PREF 200 applies to all routes from AS 65002"

    local best
    best=$(grpc_list_best)

    for prefix in "192.168.1.0" "192.168.2.0" "10.10.0.0"; do
        local lp
        lp=$(echo "$best" | python3 -c "
import json, sys
data = json.load(sys.stdin)
for r in data.get('routes', []):
    if r.get('prefix') == '$prefix':
        print(r.get('localPref', 0))
        break
" 2>/dev/null || echo "")

        if [ "$lp" = "200" ]; then
            ok "$prefix has LOCAL_PREF 200"
        else
            fail "$prefix LOCAL_PREF expected 200, got '$lp'"
        fi
    done
}
# ---------------------------------------------------------------------------
# Test 7: Plain eBGP export strips non-transitive Extended Communities
# ---------------------------------------------------------------------------
test_export_strips_non_transitive_extended_communities() {
    log "Test 7: Plain eBGP export strips non-transitive Extended Communities"

    local transitive_ec="842127122628650"        # 0x0002_FDE9_0000_002A (RT:65001:42, transitive)
    local non_transitive_ec="4827858800541171714" # 0x4300_0000_0000_0002 (OVS Invalid, non-transitive)

    if grpc_add_path "{
        \"prefix\": \"10.99.0.0\",
        \"prefix_length\": 24,
        \"next_hop\": \"10.0.1.1\",
        \"origin\": 0,
        \"as_path\": [65001],
        \"extended_communities\": [\"$transitive_ec\", \"$non_transitive_ec\"]
    }" >/dev/null; then
        ok "Injected 10.99.0.0/24 with transitive and non-transitive extended communities"
    else
        fail "AddPath rejected 10.99.0.0/24 with extended communities"
        return 1
    fi

    sleep 3

    # Verify rustbgpd Loc-RIB retains both
    local best
    best=$(grpc_list_best)
    if grep -q "$transitive_ec" <<<"$best" && grep -q "$non_transitive_ec" <<<"$best"; then
        ok "rustbgpd Loc-RIB retains both transitive and non-transitive extended communities"
    else
        fail "rustbgpd Loc-RIB missing one or both extended communities"
    fi

    # Verify FRR-B receives the route
    local frr_b_route
    frr_b_route=$(docker exec "$FRR_B" vtysh -c "show bgp ipv4 unicast 10.99.0.0/24 json" 2>/dev/null)
    if echo "$frr_b_route" | jq -e '.prefix == "10.99.0.0/24" and .pathCount >= 1' >/dev/null 2>&1; then
        ok "FRR-B received 10.99.0.0/24 from rustbgpd"
    else
        fail "FRR-B did not receive 10.99.0.0/24"
    fi

    # FRR renders extended communities as text on the path, never as the
    # 64-bit wire integer, so both assertions read the exact field rather than
    # grepping the whole document. `//` is deliberate: a path with no extended
    # community at all must read as the empty string and fail the transitive
    # assertion, not skip it.
    local frr_b_ec
    frr_b_ec=$(echo "$frr_b_route" \
        | jq -r '[.paths[]?.extendedCommunity.string // empty] | first // ""' 2>/dev/null)

    # Transitive EC (RT:65001:42) must be preserved in FRR-B
    case "$frr_b_ec" in
        *"RT:65001:42"*)
            ok "FRR-B received transitive extended community (RT:65001:42)" ;;
        *)
            fail "FRR-B missing transitive extended community RT:65001:42 (reported: '$frr_b_ec')" ;;
    esac

    # The non-transitive EC must NOT survive export, so the exact set FRR
    # reports is the transitive one and nothing else. The injected
    # 0x4300_0000_0000_0002 is the RFC 8097 origin-validation-state community,
    # which FRR renders in this same field as "OVS:invalid" when it arrives.
    if [ "$frr_b_ec" = "RT:65001:42" ]; then
        ok "FRR-B export stripped non-transitive extended community (exact set: RT:65001:42)"
    else
        fail "FRR-B extended communities are '$frr_b_ec', want exactly 'RT:65001:42'"
    fi

    # Cleanup
    grpc_delete_path '{"prefix": "10.99.0.0", "prefix_length": 24}'
    sleep 2
}

# Use the robust `start_rustbgpd` from test-lib.sh (10 s poll loop
# rather than a 3 s fixed sleep) — required under parallel CI load
# where the docker fork can land slowly.

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    log "M13 interop test: Policy Engine"
    log "Topology: $TOPO"

    resolve_grpc_addr
    start_rustbgpd

    # Wait for both sessions
    wait_frr_established "$FRR_A" "10.0.0.1" "$FRR_A" || true
    wait_frr_established "$FRR_B" "10.0.1.1" "$FRR_B" || true

    # Wait for routes from FRR-A to arrive
    wait_routes 3 || true

    # Wait for FRR-B to receive exported routes (2 of 3 — 10.10.0.0 denied)
    wait_frr_b_routes 2 || true

    test_import_local_pref
    test_import_community_add
    test_import_local_pref_all_routes
    test_export_deny
    test_import_deny_long_prefix
    test_export_med
    test_export_as_path_prepend

    test_export_strips_non_transitive_extended_communities
    echo ""
    log "Results: $pass passed, $fail failed"
    if [ "$fail" -gt 0 ]; then
        exit 1
    fi
}

main "$@"
