#!/usr/bin/env bash
# M72 interop test — rustbgpd refuses to install an RFC 9136 §4.3 ESI
# overlay-index Type 5 route of an ALL-ACTIVE segment on two real GoBGP
# peers.
#
# rustbgpd is the device under test (VTEP / receive side) with a full
# L3 VRF datapath. pe1 originates an ESI overlay-index Type 5 (non-zero
# ESI, Router-MAC extcomm, Gateway Address 0.0.0.0). pe1 and pe2
# originate all-active EAD-per-ES + EAD-per-EVI routes for that ESI.
# rustbgpd keeps the Type 5 in the BGP table, installs no route,
# neighbor, FDB row or nexthop for it, and counts it once in
# `evpn_ip_vrf_remote_prefix_drops{vrf="vrf1",reason=
# "unsupported_esi_overlay_index"}`.
#
# Ordinary Type 5 routes, sent after the EAD routes on both sessions,
# show that rustbgpd has processed them.
#
# Usage:
#   containerlab deploy -t tests/interop/m72-evpn-esi-overlay-type5-all-active-gobgp.clab.yml
#   bash tests/interop/scripts/test-m72-evpn-esi-overlay-type5-all-active-gobgp.sh
#   containerlab destroy -t tests/interop/m72-evpn-esi-overlay-type5-all-active-gobgp.clab.yml

set -euo pipefail

TOPO="m72-evpn-esi-overlay-type5-all-active-gobgp"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INTEROP_TEST_OPERATOR_AUTH=1
export INTEROP_TEST_OPERATOR_AUTH

VTEP="clab-${TOPO}-vtep"
PE1="clab-${TOPO}-pe1"
PE2="clab-${TOPO}-pe2"
RUSTBGPD="$VTEP"
export RUSTBGPD

# shellcheck disable=SC1091
# shellcheck source=tests/interop/scripts/test-lib.sh
source "$SCRIPT_DIR/test-lib.sh"

VTEP_IP="10.0.1.1"
PE1_IP="10.0.1.2"
PE2_IP="10.0.2.2"
L3VNI=100
L2VNI=10
TENANT_VRF="vrf1"
TABLE_ID=100
VTEP_ROUTER_MAC="02:00:00:00:01:01"
L3VXLAN="l3vxlan${L3VNI}"

TARGET_PREFIX="203.0.113.0/24"
RD_L3="65000:100"
RT_L3="65000:100"
RD_L2_PE1="65000:11"
RD_L2_PE2="65000:12"
RT_L2="65000:10"
TYPE5_ROUTER_MAC="02:00:00:00:72:01"
ESI_GOBGP=(esi 0 00:00:00:00:00:00:00:00:01)
ESI_WIRE="00:00:00:00:00:00:00:00:00:01"
REFUSED="unsupported_esi_overlay_index"

# One ordinary (interface-less) Type 5 per PE.
ORDINARY_PREFIX_PE1="198.51.100.0/25"
ORDINARY_PREFIX_PE2="198.51.100.128/25"
ORDINARY_ROUTER_MAC_PE1="02:00:00:00:72:11"
ORDINARY_ROUTER_MAC_PE2="02:00:00:00:72:12"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

pe1_rib() { docker exec "$PE1" gobgp global rib "$@"; }
pe2_rib() { docker exec "$PE2" gobgp global rib "$@"; }

wait_gobgp_established() {
    local pe=${1:?}
    local peer=${2:?}
    local label=${3:-BGP}
    log "Waiting for $label session to reach Established..."
    for i in $(seq 1 45); do
        local state
        state=$(docker exec "$pe" gobgp neighbor "$peer" 2>/dev/null | grep -i 'BGP state' || true)
        if echo "$state" | grep -qi "establ"; then
            ok "$label session established (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "$label session did not reach Established within 90s"
    docker exec "$pe" gobgp neighbor "$peer" >&2 2>/dev/null || true
    return 1
}

drop_gauge() {
    local reason=${1:?}
    local metrics
    metrics=$(prom_scrape "$VTEP") || return 1
    awk \
        -v v="vrf=\"${TENANT_VRF}\"" \
        -v r="reason=\"${reason}\"" '
        !found && $0 ~ /^evpn_ip_vrf_remote_prefix_drops\{/ && index($0, v) && index($0, r) {
            print $2
            found=1
        }' <<<"$metrics"
}

drop_gauge_is_zero() {
    local reason=${1:?}
    local got metrics
    metrics=$(prom_scrape "$VTEP") || return 1
    [ -n "$metrics" ] || return 1
    got=$(awk \
        -v v="vrf=\"${TENANT_VRF}\"" \
        -v r="reason=\"${reason}\"" '
        !found && $0 ~ /^evpn_ip_vrf_remote_prefix_drops\{/ && index($0, v) && index($0, r) {
            print $2
            found=1
        }' <<<"$metrics")
    [ -z "$got" ] && return 0
    [ "$got" -eq 0 ] 2>/dev/null
}

route_dump() {
    docker exec "$VTEP" ip route show table "$TABLE_ID" "$TARGET_PREFIX" 2>/dev/null || true
}

vrf_route_absent() {
    [ -z "$(route_dump)" ]
}

vrf_installed_count() {
    grpcurl_call \
        -d '{"name":"'"$TENANT_VRF"'"}' \
        "$GRPC_ADDR" rustbgpd.v1.EvpnService/GetIpVrf 2>/dev/null \
        | jq -er --arg vrf "$TENANT_VRF" 'if type == "object" and .name == $vrf
            and ((.installedRoutesCount // 0) | type == "number")
            then (.installedRoutesCount // 0)
            else error("missing installedRoutesCount") end' \
            2>/dev/null
}

vrf_installed_count_is() {
    local want=${1:?}
    [ "$(vrf_installed_count)" = "$want" ]
}

# The BGP table still holds the Type 5 route with the ESI.
bgp_table_has_esi_type5() {
    list_best_evpn_routes "$GRPC_ADDR" \
        "{\"route_type_filter\": 5, \"esi_filter\": \"$ESI_WIRE\"}" 2>/dev/null \
        | jq -e '(.routes // []) | length == 1' >/dev/null
}

# No route for $TARGET_PREFIX, and no neighbor or FDB row with the MAC of
# the ESI route, and no nexthop object.
no_esi_kernel_rows() {
    local neighbors fdb
    neighbors=$(docker exec "$VTEP" ip neigh show dev "$L3VXLAN") || return 1
    fdb=$(docker exec "$VTEP" bridge fdb show dev "$L3VXLAN") || return 1
    vrf_route_absent || return 1
    [ -z "$(docker exec "$VTEP" ip nexthop show)" ] || return 1
    ! grep -qi "$TYPE5_ROUTER_MAC" <<<"$neighbors$fdb"
}

drop_gauge_is_1() { [ "$(drop_gauge "$REFUSED")" = 1 ]; }

dump_state() {
    docker exec "$VTEP" ip route show table "$TABLE_ID" >&2 || true
    docker exec "$VTEP" ip neigh show dev "$L3VXLAN" >&2 || true
    docker exec "$VTEP" bridge fdb show dev "$L3VXLAN" >&2 || true
    docker exec "$VTEP" ip nexthop show >&2 || true
    prom_scrape "$VTEP" | grep '^evpn_ip_vrf_remote_prefix_drops' >&2 || true
    docker exec "$VTEP" tail -60 /var/log/rustbgpd.log >&2 2>/dev/null || true
}

assert_refused() {
    local phase=${1:?}
    if wait_until 20 2 drop_gauge_is_1 && no_esi_kernel_rows && bgp_table_has_esi_type5; then
        ok "$phase: route in the BGP table, no kernel rows, $REFUSED = 1"
    else
        fail "$phase: the ESI overlay-index Type 5 is not refused as expected"
        dump_state
    fi
}

pe1_add_type5() {
    pe1_rib add -a evpn prefix "$TARGET_PREFIX" "${ESI_GOBGP[@]}" gw 0.0.0.0 etag 0 label "$L3VNI" \
        rd "$RD_L3" rt "$RT_L3" encap vxlan router-mac "$TYPE5_ROUTER_MAC" \
        nexthop "$PE1_IP"
}

pe1_del_type5() {
    pe1_rib del -a evpn prefix "$TARGET_PREFIX" "${ESI_GOBGP[@]}" gw 0.0.0.0 etag 0 label "$L3VNI" \
        rd "$RD_L3" 2>/dev/null || true
}

add_ordinary() {
    local pe=${1:?} prefix=${2:?} rd=${3:?} mac=${4:?} ip=${5:?}
    "$pe" add -a evpn prefix "$prefix" gw 0.0.0.0 etag 0 label "$L3VNI" \
        rd "$rd" rt "$RT_L3" encap vxlan router-mac "$mac" nexthop "$ip"
}

del_ordinary() {
    local pe=${1:?} prefix=${2:?} rd=${3:?}
    "$pe" del -a evpn prefix "$prefix" gw 0.0.0.0 etag 0 label "$L3VNI" rd "$rd" 2>/dev/null || true
}

add_ead_per_es_all_active() {
    local pe=${1:?}
    local rd=${2:?}
    local ip=${3:?}
    "$pe" add -a evpn a-d "${ESI_GOBGP[@]}" etag 4294967295 label 0 \
        rd "$rd" rt "$RT_L2" encap vxlan esi-label 0 \
        nexthop "$ip"
}

del_ead_per_es() {
    local pe=${1:?}
    local rd=${2:?}
    "$pe" del -a evpn a-d "${ESI_GOBGP[@]}" etag 4294967295 label 0 \
        rd "$rd" 2>/dev/null || true
}

add_ead_per_evi() {
    local pe=${1:?}
    local rd=${2:?}
    local ip=${3:?}
    "$pe" add -a evpn a-d "${ESI_GOBGP[@]}" etag 0 label "$L2VNI" \
        rd "$rd" rt "$RT_L2" encap vxlan nexthop "$ip"
}

del_ead_per_evi() {
    local pe=${1:?}
    local rd=${2:?}
    "$pe" del -a evpn a-d "${ESI_GOBGP[@]}" etag 0 label "$L2VNI" \
        rd "$rd" 2>/dev/null || true
}

pe1_add_all_active_eads() {
    add_ead_per_es_all_active pe1_rib "$RD_L2_PE1" "$PE1_IP" &&
    add_ead_per_evi pe1_rib "$RD_L2_PE1" "$PE1_IP"
}

pe2_add_all_active_eads() {
    add_ead_per_es_all_active pe2_rib "$RD_L2_PE2" "$PE2_IP" &&
    add_ead_per_evi pe2_rib "$RD_L2_PE2" "$PE2_IP"
}

pe1_del_all_active_eads() {
    del_ead_per_es pe1_rib "$RD_L2_PE1" &&
    del_ead_per_evi pe1_rib "$RD_L2_PE1"
}

pe2_del_all_active_eads() {
    del_ead_per_es pe2_rib "$RD_L2_PE2" &&
    del_ead_per_evi pe2_rib "$RD_L2_PE2"
}

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

log "vtep (DUT): $VTEP — pe1/pe2 (GoBGP route sources): $PE1 / $PE2"

log "Provisioning VTEP kernel topology (vrf1 + L3VNI $L3VNI + linked L2VNI $L2VNI)"
docker exec "$VTEP" /usr/local/bin/start-rustbgpd-m72-vtep.sh \
    "$VTEP_IP" "$L3VNI" "$TENANT_VRF" "$VTEP_ROUTER_MAC" "$L2VNI" >/dev/null

resolve_grpc_addr
start_rustbgpd

wait_gobgp_established "$PE1" "$VTEP_IP" "GoBGP-PE1 ↔ rustbgpd-VTEP L2VPN/EVPN" || print_summary
wait_gobgp_established "$PE2" "10.0.2.1" "GoBGP-PE2 ↔ rustbgpd-VTEP L2VPN/EVPN" || print_summary

log "Clearing any stale M72 routes from the GoBGP RIBs"
pe1_del_type5
pe1_del_all_active_eads
pe2_del_all_active_eads
del_ordinary pe1_rib "$ORDINARY_PREFIX_PE1" "$RD_L2_PE1"
del_ordinary pe2_rib "$ORDINARY_PREFIX_PE2" "$RD_L2_PE2"

# ---------------------------------------------------------------------------
# Phase 1 — the ESI overlay Type 5 alone
# ---------------------------------------------------------------------------

log "[phase 1] PE1 injects only the ESI overlay-index Type 5"
pe1_add_type5 || fail "PE1 Type 5 injection failed"
assert_refused "Type 5 without EAD routes"

# ---------------------------------------------------------------------------
# Phase 2 — two PEs with all-active EAD routes
# ---------------------------------------------------------------------------

log "[phase 2] PE1 and PE2 add all-active EAD routes, then one ordinary Type 5 each"
pe1_add_all_active_eads || fail "PE1 all-active EAD injection failed"
pe2_add_all_active_eads || fail "PE2 all-active EAD injection failed"
add_ordinary pe1_rib "$ORDINARY_PREFIX_PE1" "$RD_L2_PE1" "$ORDINARY_ROUTER_MAC_PE1" "$PE1_IP" \
    || fail "PE1 ordinary Type 5 injection failed"
add_ordinary pe2_rib "$ORDINARY_PREFIX_PE2" "$RD_L2_PE2" "$ORDINARY_ROUTER_MAC_PE2" "$PE2_IP" \
    || fail "PE2 ordinary Type 5 injection failed"
if wait_until 45 2 vrf_installed_count_is 2; then
    ok "both ordinary Type 5 routes are installed"
else
    fail "the ordinary Type 5 routes were not installed"
    dump_state
fi
assert_refused "all-active segment on two PEs"

# ---------------------------------------------------------------------------
# Phase 3 — one PE leaves the segment
# ---------------------------------------------------------------------------

log "[phase 3] PE2 withdraws its EAD routes and its ordinary Type 5"
pe2_del_all_active_eads
del_ordinary pe2_rib "$ORDINARY_PREFIX_PE2" "$RD_L2_PE2"
if wait_until 45 2 vrf_installed_count_is 1; then
    ok "the ordinary Type 5 of PE2 is removed"
else
    fail "the ordinary Type 5 of PE2 is still installed"
    dump_state
fi
assert_refused "all-active segment on one PE"

# ---------------------------------------------------------------------------
# Phase 4 — withdraw
# ---------------------------------------------------------------------------

log "[phase 4] PE1 withdraws the ESI overlay-index Type 5"
pe1_del_type5
if wait_until 20 2 drop_gauge_is_zero "$REFUSED" && no_esi_kernel_rows \
    && vrf_installed_count_is 1; then
    ok "metric clean after the withdrawal, the ordinary route of PE1 stays"
else
    fail "unexpected state after the withdrawal"
    dump_state
fi

log "[phase 4] PE1 removes its other routes for a rerun"
pe1_del_all_active_eads
del_ordinary pe1_rib "$ORDINARY_PREFIX_PE1" "$RD_L2_PE1"

print_summary
