#!/usr/bin/env bash
# M71 interop test — rustbgpd refuses to install RFC 9136 §4.3 ESI
# overlay-index Type 5 routes from a real GoBGP peer.
#
# rustbgpd is the device under test (VTEP / receive side) with a full
# L3 VRF datapath. GoBGP is the route source. The driver injects an
# ESI overlay-index Type 5 (non-zero ESI, Router-MAC extcomm, Gateway
# Address 0.0.0.0) and the Type 1 EAD-per-ES / EAD-per-EVI rows of the
# segment. In every phase the route must stay in the BGP table, have no
# kernel rows, and count once in `evpn_ip_vrf_remote_prefix_drops{
# vrf="vrf1",reason="unsupported_esi_overlay_index"}`:
#
#   Phase 1: the Type 5 alone.
#   Phase 2: with a single-active EAD-per-ES and an EAD-per-EVI.
#   Phase 3: with an all-active EAD-per-ES.
#   Phase 4: an ordinary Type 5 for the same prefix is installed.
#   Phase 5: withdrawing both leaves vrf1 and the metric clean.
#
# An ordinary Type 5 for another prefix, sent after the EAD rows on the
# same session, shows that rustbgpd has processed them.
#
# Why GoBGP and not FRR: the EAD-per-ES Single-Active flag and the ESI in
# the Type 5 need exact control. FRR's EVPN multi-homing is all-active
# only, and FRR does not originate a Type 5 with an ESI.
#
# Usage:
#   containerlab deploy -t tests/interop/m71-evpn-esi-overlay-type5-receive-gobgp.clab.yml
#   bash tests/interop/scripts/test-m71-evpn-esi-overlay-type5-receive-gobgp.sh
#   containerlab destroy -t tests/interop/m71-evpn-esi-overlay-type5-receive-gobgp.clab.yml

set -euo pipefail

TOPO="m71-evpn-esi-overlay-type5-receive-gobgp"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INTEROP_TEST_OPERATOR_AUTH=1
export INTEROP_TEST_OPERATOR_AUTH

VTEP="clab-${TOPO}-vtep"
PE="clab-${TOPO}-pe"
# The shared lib's resolve_grpc_addr / start_rustbgpd target $RUSTBGPD.
RUSTBGPD="$VTEP"
export RUSTBGPD

# shellcheck disable=SC1091
# shellcheck source=tests/interop/scripts/test-lib.sh
source "$SCRIPT_DIR/test-lib.sh"

VTEP_IP="10.0.0.1"
PE_IP="10.0.0.2"
L3VNI=100
L2VNI=10
TENANT_VRF="vrf1"
TABLE_ID=100
VTEP_ROUTER_MAC="02:00:00:00:01:01"
L3VXLAN="l3vxlan${L3VNI}"

# The ESI overlay Type 5 the PE originates.
TARGET_PREFIX="203.0.113.0/24"
RD_L3="65000:100"
RT_L3="65000:100"
RD_L2="65000:10"
RT_L2="65000:10"
# Router MAC carried by the Type 5 (the inner destination MAC for the
# recursive lookup). Operator-independent of the VTEP's own router_mac.
TYPE5_ROUTER_MAC="02:00:00:00:71:01"
# 10-byte wire ESI 00:00:00:00:00:00:00:00:00:01 — gobgp CLI form is
# `esi 0 <9 value bytes>` (type 0 + 9 value bytes); same shape as M65.
ESI_GOBGP=(esi 0 00:00:00:00:00:00:00:00:01)
ESI_WIRE="00:00:00:00:00:00:00:00:00:01"
REFUSED="unsupported_esi_overlay_index"

# Ordinary (interface-less) Type 5 routes of the same PE.
ORDINARY_ROUTER_MAC="02:00:00:00:71:02"
ORDINARY_RD="65000:101"
FENCE_PREFIX="198.51.100.0/24"

if ! command -v jq >/dev/null 2>&1; then
    echo "ERROR: jq is required (apt-get install jq)" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

pe_rib() { docker exec "$PE" gobgp global rib "$@"; }

# Wait for the GoBGP peer's session to the VTEP to reach Established.
wait_gobgp_established() {
    local peer=${1:?}
    local label=${2:-BGP}
    log "Waiting for $label session to reach Established..."
    for i in $(seq 1 45); do
        local state
        state=$(docker exec "$PE" gobgp neighbor "$peer" 2>/dev/null | grep -i 'BGP state' || true)
        if echo "$state" | grep -qi "establ"; then
            ok "$label session established (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "$label session did not reach Established within 90s"
    docker exec "$PE" gobgp neighbor "$peer" >&2 2>/dev/null || true
    return 1
}

# Value of the drop gauge for a given reason (label order tolerant).
# Empty when the series is absent.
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

# True once the named drop gauge reads 0 (or the series is absent),
# but only when the scrape itself succeeded.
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

# The full kernel route line for $TARGET_PREFIX in vrf1's table, or
# empty if absent.
vrf_route_line() {
    docker exec "$VTEP" ip route show table "$TABLE_ID" "$TARGET_PREFIX" 2>/dev/null \
        | head -1 || true
}

# True once the kernel installed $TARGET_PREFIX via the PE VTEP on the
# L3VXLAN device (the imported-Type-5 shape: proto bgp + onlink).
vrf_route_installed_via_pe() {
    local line
    line=$(vrf_route_line)
    [ -n "$line" ] || return 1
    case " $line " in *" via $PE_IP "*) ;; *) return 1 ;; esac
    case " $line " in *" dev $L3VXLAN "*) ;; *) return 1 ;; esac
    case " $line " in *" proto bgp "*) ;; *) return 1 ;; esac
    case " $line " in *" onlink "*) ;; *) return 1 ;; esac
}

vrf_route_absent() {
    [ -z "$(vrf_route_line)" ]
}

# gRPC installed_routes_count for vrf1, used as a second assertion after
# the kernel route is present.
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
# the ESI route.
no_esi_kernel_rows() {
    local neighbors fdb
    neighbors=$(docker exec "$VTEP" ip neigh show dev "$L3VXLAN") || return 1
    fdb=$(docker exec "$VTEP" bridge fdb show dev "$L3VXLAN") || return 1
    vrf_route_absent || return 1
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

# Inject / withdraw the ESI overlay-index Type 5 from the PE. Non-zero
# ESI, Router-MAC extcomm, explicit unspecified Gateway Address 0.0.0.0,
# L3VNI 100 in the label
# slot, RT 65000:100.
pe_add_type5() {
    pe_rib add -a evpn prefix "$TARGET_PREFIX" "${ESI_GOBGP[@]}" gw 0.0.0.0 etag 0 label "$L3VNI" \
        rd "$RD_L3" rt "$RT_L3" encap vxlan router-mac "$TYPE5_ROUTER_MAC" \
        nexthop "$PE_IP"
}

pe_del_type5() {
    pe_rib del -a evpn prefix "$TARGET_PREFIX" "${ESI_GOBGP[@]}" gw 0.0.0.0 etag 0 label "$L3VNI" \
        rd "$RD_L3" 2>/dev/null || true
}

# EAD-per-ES with the Single-Active ESI Label flag (RFC 7432 §7.5). etag
# MAX_ET (4294967295), label 0. The single_active mode is keyed on
# (next_hop, ESI) — its etag is not part of the Type 5 resolution match.
pe_add_ead_per_es_single_active() {
    pe_rib add -a evpn a-d "${ESI_GOBGP[@]}" etag 4294967295 label 0 \
        rd "$RD_L2" rt "$RT_L2" encap vxlan esi-label 0 single-active \
        nexthop "$PE_IP"
}

pe_del_ead_per_es() {
    pe_rib del -a evpn a-d "${ESI_GOBGP[@]}" etag 4294967295 label 0 \
        rd "$RD_L2" 2>/dev/null || true
}

# EAD-per-ES advertised as ALL-ACTIVE (no single-active flag).
pe_add_ead_per_es_all_active() {
    pe_rib add -a evpn a-d "${ESI_GOBGP[@]}" etag 4294967295 label 0 \
        rd "$RD_L2" rt "$RT_L2" encap vxlan esi-label 0 \
        nexthop "$PE_IP"
}

# EAD-per-EVI on L2VNI 10 (etag 0, label == L2VNI). Its label names the
# local L2VNI for the resolver; its etag (0) must match the Type 5's.
pe_add_ead_per_evi() {
    pe_rib add -a evpn a-d "${ESI_GOBGP[@]}" etag 0 label "$L2VNI" \
        rd "$RD_L2" rt "$RT_L2" encap vxlan nexthop "$PE_IP"
}

pe_del_ead_per_evi() {
    pe_rib del -a evpn a-d "${ESI_GOBGP[@]}" etag 0 label "$L2VNI" \
        rd "$RD_L2" 2>/dev/null || true
}

pe_add_ordinary() {
    pe_rib add -a evpn prefix "${1:?}" gw 0.0.0.0 etag 0 label "$L3VNI" \
        rd "$ORDINARY_RD" rt "$RT_L3" encap vxlan router-mac "$ORDINARY_ROUTER_MAC" \
        nexthop "$PE_IP"
}

pe_del_ordinary() {
    pe_rib del -a evpn prefix "${1:?}" gw 0.0.0.0 etag 0 label "$L3VNI" \
        rd "$ORDINARY_RD" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

log "vtep (DUT, receive side): $VTEP — pe (route source, GoBGP): $PE"

log "Provisioning VTEP kernel topology (vrf1 + L3VNI $L3VNI + linked L2VNI $L2VNI)"
docker exec "$VTEP" /usr/local/bin/start-rustbgpd-m71-vtep.sh \
    "$VTEP_IP" "$L3VNI" "$TENANT_VRF" "$VTEP_ROUTER_MAC" "$L2VNI" >/dev/null

resolve_grpc_addr
start_rustbgpd

wait_gobgp_established "$VTEP_IP" "GoBGP-PE ↔ rustbgpd-VTEP L2VPN/EVPN" || print_summary

log "Clearing any stale M71 routes from the GoBGP RIB"
pe_del_type5
pe_del_ead_per_es
pe_del_ead_per_evi
pe_del_ordinary "$TARGET_PREFIX"
pe_del_ordinary "$FENCE_PREFIX"

# ---------------------------------------------------------------------------
# Phase 1 — the ESI overlay Type 5 alone
# ---------------------------------------------------------------------------

log "[phase 1] PE injects only the ESI overlay-index Type 5"
pe_add_type5 || fail "PE Type 5 injection failed"
assert_refused "Type 5 without EAD routes"

# ---------------------------------------------------------------------------
# Phase 2 — single-active segment
# ---------------------------------------------------------------------------

log "[phase 2] PE adds a single-active EAD-per-ES, an EAD-per-EVI and an ordinary Type 5"
pe_add_ead_per_es_single_active || fail "PE EAD-per-ES (single-active) injection failed"
pe_add_ead_per_evi || fail "PE EAD-per-EVI injection failed"
pe_add_ordinary "$FENCE_PREFIX" || fail "PE ordinary Type 5 injection failed"
if wait_until 45 2 vrf_installed_count_is 1; then
    ok "the ordinary Type 5 for $FENCE_PREFIX is installed"
else
    fail "the ordinary Type 5 for $FENCE_PREFIX was not installed"
    dump_state
fi
assert_refused "single-active segment"

# ---------------------------------------------------------------------------
# Phase 3 — all-active segment
# ---------------------------------------------------------------------------

log "[phase 3] PE advertises the EAD-per-ES as all-active and withdraws the ordinary Type 5"
pe_add_ead_per_es_all_active || fail "PE EAD-per-ES (all-active) advertise failed"
pe_del_ordinary "$FENCE_PREFIX"
if wait_until 45 2 vrf_installed_count_is 0; then
    ok "the ordinary Type 5 for $FENCE_PREFIX is removed"
else
    fail "the ordinary Type 5 for $FENCE_PREFIX is still installed"
    dump_state
fi
assert_refused "all-active segment"

# ---------------------------------------------------------------------------
# Phase 4 — an ordinary Type 5 for the same prefix
# ---------------------------------------------------------------------------

log "[phase 4] PE adds an ordinary Type 5 for $TARGET_PREFIX"
pe_add_ordinary "$TARGET_PREFIX" || fail "PE ordinary Type 5 injection failed"
if wait_until 45 2 vrf_route_installed_via_pe && wait_until 15 2 vrf_installed_count_is 1; then
    ok "the ordinary route is installed: $(vrf_route_line)"
else
    fail "the ordinary Type 5 for $TARGET_PREFIX was not installed"
    dump_state
fi
if drop_gauge_is_1 && bgp_table_has_esi_type5; then
    ok "the ESI route is still in the BGP table and still counted"
else
    fail "the ordinary route changed the state of the ESI route"
    dump_state
fi

# ---------------------------------------------------------------------------
# Phase 5 — withdraw both
# ---------------------------------------------------------------------------

log "[phase 5] PE withdraws the ordinary Type 5, then the ESI overlay-index Type 5"
pe_del_ordinary "$TARGET_PREFIX"
if wait_until 30 2 vrf_installed_count_is 0; then
    ok "the ordinary route is removed"
else
    fail "the ordinary route survived its withdrawal"
    dump_state
fi
assert_refused "after the ordinary route is gone"
pe_del_type5
if wait_until 20 2 drop_gauge_is_zero "$REFUSED" && no_esi_kernel_rows; then
    ok "vrf1 and the metric are clean after the withdrawal"
else
    fail "vrf1 or the metric is not clean after the withdrawal"
    dump_state
fi

log "[phase 5] PE removes the EAD routes for a rerun"
pe_del_ead_per_es
pe_del_ead_per_evi

print_summary
