#!/usr/bin/env bash
# M75 interop test — RT-Constrain (RFC 4684) VPNv4 and EVPN reflection filtering
# against GoBGP v4.
#
# Validates:
#   1. iBGP sessions establish to all three RR clients; SAFI 128 negotiated
#      everywhere; SAFI 132 (rtc) negotiated on src + sink only.
#   2. Both GoBGP RTC peers ACCEPT the RR's self-originated default RTC
#      NLRI into adj-in (wire-level pin: the default carries the mandatory
#      empty AS_PATH; without it GoBGP treat-as-withdraws the UPDATE and
#      the whole feature dead-ends).
#   3. RR receives BOTH VPN routes from the source (the accepted default
#      defeats GoBGP's outbound RTC filter toward the RR).
#   4. rbgp rib rtc (Loc-RIB, best-only) shows the local default row,
#      sink's unique extra-RT /96, src's red /96, and the dual-originated
#      blue /96 exactly once.
#   5. RTC routes themselves reflect between clients (src sees sink's NLRI
#      through the RR, with the RR's router ID as ORIGINATOR_ID and its
#      session address as next hop, RFC 4684 section 3.2).
#   6. The filter: sink (VRF blue only) receives the RT-65001:100 route and
#      NOT the RT-65001:200 route.
#   7. sink2 (no rtc family) receives BOTH routes unfiltered —
#      SAFI-132-not-negotiated means no filtering.
#   8. Widening sink's membership with origin AS 65002 for RT 65001:200
#      delivers the red route with zero session flaps; narrowing withdraws
#      exactly it. The received /96 pins origin-AS-independent matching.
#   9. The default RTC NLRI injected by the sink matches ALL RTs (red
#      re-delivered), and its withdrawal narrows back.
#  10. Nothing is installed into any dataplane on the RR.
#  11. No RTC reflection UPDATE storm (GoBGP issue #1630 signature): the
#      RR's UPDATE counters are quiet after convergence.
# The same membership transitions also pin EVPN Type 2 RT filtering: sink
# initially receives only blue, sink2 receives both tenants, and the sink's
# red route appears/disappears with red RTC membership.
#
# All three peers are iBGP clients of the reflector.
#
# Prerequisites:
#   - docker build --target dev -t rustbgpd:dev .
#   - docker build -t gobgp:interop -f tests/interop/Dockerfile.gobgp tests/interop
#   - containerlab deployed:
#       containerlab deploy -t tests/interop/m75-rtc-vpnv4-filter-gobgp.clab.yml

TOPO="m75-rtc-vpnv4-filter-gobgp"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INTEROP_TEST_OPERATOR_AUTH=1
export INTEROP_TEST_OPERATOR_AUTH
source "$SCRIPT_DIR/test-lib.sh"

GOBGP_SRC="clab-${TOPO}-gobgp-src"
GOBGP_SINK="clab-${TOPO}-gobgp-sink"
GOBGP_SINK2="clab-${TOPO}-gobgp-sink2"

# The RR's router ID is also its address on the src session.
RR_ADDR="10.0.0.1"
SRC_ADDR="10.0.0.2"
SINK_ADDR="10.0.1.2"
SINK2_ADDR="10.0.2.2"

BLUE_PREFIX="10.100.1.0/24"
RED_PREFIX="10.200.1.0/24"
BLUE_RD="65001:100"
RED_RD="65001:200"
BLUE_RT="65001:100"
RED_RT="65001:200"
# Membership origin identifies the interested AS, not the RT administrator.
RED_MEMBERSHIP_AS=65002
# Extra import RT on the sink's blue VRF, matched by no VPN route: its /96
# RTC NLRI is unique in the topology, so a sink-attributed row is visible in
# rustbgpd's best-path-only RTC view (src and sink both originate the blue
# /96, and only the tiebreak winner shows).
SINK_EXTRA_RT="65001:111"
BLUE_MAC="aa:bb:cc:00:75:01"
RED_MAC="aa:bb:cc:00:75:02"
BLUE_IP="10.75.100.1"
RED_IP="10.75.200.1"
BLUE_EVPN_KEY="[type:macadv][rd:${BLUE_RD}][etag:0][mac:${BLUE_MAC}][ip:${BLUE_IP}]"
RED_EVPN_KEY="[type:macadv][rd:${RED_RD}][etag:0][mac:${RED_MAC}][ip:${RED_IP}]"

start_gobgpd() {
    local container=${1:?}
    log "Starting gobgpd in $container..."
    docker exec -d "$container" sh -c \
        'nohup gobgpd -f /config/gobgp.toml >/tmp/gobgpd.log 2>&1'
}

gobgp() {
    local container=${1:?}
    shift
    docker exec "$container" gobgp "$@" 2>/dev/null
}

gobgp_neighbor() {
    local container=${1:?}
    gobgp "$container" neighbor 2>/dev/null || true
}

gobgp_vpnv4_json() {
    local container=${1:?}
    gobgp "$container" global rib -a vpnv4 -j
}

gobgp_evpn_json() {
    local container=${1:?}
    gobgp "$container" global rib -a evpn -j
}

# Check an exact decoded NLRI key, not just a route count. Require a valid
# GoBGP JSON object so a failed CLI query cannot masquerade as an absence.
evpn_key_state() {
    local container=${1:?} key=${2:?} want=${3:?}
    gobgp_evpn_json "$container" | jq -e --arg key "$key" --argjson want "$want" \
        'type == "object" and (has($key) == $want)' >/dev/null
}

wait_evpn_key_state() {
    local container=${1:?} key=${2:?} want=${3:?} label=${4:?}
    log "Waiting for $label EVPN key present=$want..."
    for i in $(seq 1 30); do
        if evpn_key_state "$container" "$key" "$want"; then
            ok "$label EVPN key present=$want (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "$label EVPN key did not reach present=$want: $key"
    gobgp_evpn_json "$container" | jq -r 'keys[]' || true
    return 1
}

rustbgpd_vpn_json() {
    docker exec "$RUSTBGPD" rbgp -s http://127.0.0.1:50051 rib vpn -j
}

rustbgpd_rtc_json() {
    docker exec "$RUSTBGPD" rbgp -s http://127.0.0.1:50051 rib rtc -j
}

rustbgpd_neighbor_json() {
    local peer=${1:?}
    docker exec "$RUSTBGPD" rbgp -s http://127.0.0.1:50051 neighbor "$peer" -j
}

wait_gobgp_established() {
    local container=${1:?}
    local peer=${2:?}
    local label=${3:?}

    log "Waiting for $label session to $peer..."
    for i in $(seq 1 45); do
        local state
        state=$(gobgp_neighbor "$container" | grep -F -- "$peer" || true)
        if echo "$state" | grep -qi "establ"; then
            ok "$label session established (attempt $i)"
            return 0
        fi
        sleep 2
    done

    fail "$label session did not reach Established within 90s"
    gobgp_neighbor "$container" || true
    return 1
}

# Assert an afi-safi shows "advertised and received" in GoBGP's per-neighbor
# capability view. Family names render as e.g. "l3vpn-ipv4-unicast:" and
# "rtc:" under the multiprotocol capability.
assert_family_negotiated() {
    local container=${1:?}
    local peer=${2:?}
    local family=${3:?}
    local label=${4:?}

    if gobgp "$container" neighbor "$peer" \
        | grep -A 30 "Neighbor capabilities" \
        | grep -E "(^|[[:space:]])${family}:" \
        | grep "advertised and received" >/dev/null; then
        ok "$label negotiated $family"
    else
        fail "$label did not negotiate $family"
        gobgp "$container" neighbor "$peer" | grep -A 30 "Neighbor capabilities" || true
    fi
}

assert_family_absent() {
    local container=${1:?}
    local peer=${2:?}
    local family=${3:?}
    local label=${4:?}

    if gobgp "$container" neighbor "$peer" \
        | grep -A 30 "Neighbor capabilities" \
        | grep -E "(^|[[:space:]])${family}:" \
        | grep "advertised and received" >/dev/null; then
        fail "$label unexpectedly negotiated $family"
        gobgp "$container" neighbor "$peer" | grep -A 30 "Neighbor capabilities" || true
    else
        ok "$label did not negotiate $family (as configured)"
    fi
}

# Wire-level regression pin for the missing-AS_PATH fix on the RR's
# self-originated default RTC NLRI: GoBGP must ACCEPT it into adj-in. A
# malformed default (no empty AS_PATH) is treated-as-withdraw instead
# (gobgpd.log: "well-known mandatory attributes are not present. type : 2").
# shellcheck source=tests/interop/scripts/gobgp-rtc.sh
source "$SCRIPT_DIR/gobgp-rtc.sh"

rustbgpd_rd_count() {
    local rd=${1:?}
    rustbgpd_vpn_json | jq --arg rd "$rd" \
        '[.[] | select(.route_distinguisher == $rd)] | length' 2>/dev/null || echo 0
}

wait_rustbgpd_rd() {
    local rd=${1:?}
    log "Waiting for rustbgpd VPN RIB to hold rd=$rd..."
    for i in $(seq 1 30); do
        if [ "$(rustbgpd_rd_count "$rd")" -ge 1 ]; then
            ok "rustbgpd holds rd=$rd (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "rustbgpd VPN RIB missing rd=$rd"
    rustbgpd_vpn_json | jq . || true
    return 1
}

# The sink's GoBGP vpnv4 JSON is keyed by "<rd>:<prefix>".
vpnv4_key_present() {
    local container=${1:?}
    local key=${2:?}
    gobgp_vpnv4_json "$container" | jq -e --arg key "$key" 'has($key)' >/dev/null
}

wait_vpnv4_key() {
    local container=${1:?} key=${2:?} label=${3:?}
    log "Waiting for $label to hold $key..."
    for i in $(seq 1 30); do
        if vpnv4_key_present "$container" "$key"; then
            ok "$label holds $key (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "$label missing $key"
    gobgp_vpnv4_json "$container" | jq . || true
    return 1
}

wait_vpnv4_key_gone() {
    local container=${1:?} key=${2:?} label=${3:?}
    log "Waiting for $label to drop $key..."
    for i in $(seq 1 30); do
        if ! vpnv4_key_present "$container" "$key"; then
            ok "$label dropped $key (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "$label still holds $key"
    gobgp_vpnv4_json "$container" | jq . || true
    return 1
}

assert_vpnv4_key_absent() {
    local container=${1:?} key=${2:?} label=${3:?}
    if vpnv4_key_present "$container" "$key"; then
        fail "$label holds $key but must not (RTC filter breach)"
        gobgp_vpnv4_json "$container" | jq . || true
    else
        ok "$label does not hold $key"
    fi
}

# One RTC row in rustbgpd's RIB matching origin-AS / RT / len / peer.
rtc_row_count() {
    local origin_as=${1:?} rt=${2:?} len=${3:?} peer=${4:?}
    rustbgpd_rtc_json | jq \
        --argjson oas "$origin_as" --arg rt "$rt" \
        --argjson len "$len" --arg peer "$peer" '
        [.[] | select(
            .is_default == false
            and .origin_as == $oas
            and .route_target == $rt
            and .prefix_len == $len
            and .peer_address == $peer
        )] | length' 2>/dev/null || echo 0
}

wait_rtc_row() {
    local origin_as=${1:?} rt=${2:?} len=${3:?} peer=${4:?} label=${5:?}
    log "Waiting for RR RTC RIB row: $label..."
    for i in $(seq 1 30); do
        if [ "$(rtc_row_count "$origin_as" "$rt" "$len" "$peer")" -ge 1 ]; then
            ok "RR RTC RIB holds $label (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "RR RTC RIB missing $label"
    rustbgpd_rtc_json | jq . || true
    return 1
}

sink_flap_count() {
    rustbgpd_neighbor_json "$SINK_ADDR" | jq -er '.flap_count
        | if type == "number" or type == "string" then tonumber else error("missing flap_count") end'
}

sink_session_state() {
    rustbgpd_neighbor_json "$SINK_ADDR" | jq -er '.state
        | if type == "string" and length > 0 then . else error("missing state") end'
}

assert_no_flap() {
    local baseline=${1:?} label=${2:?}
    local now state
    now=$(sink_flap_count) || { fail "$label: cannot read sink flap count"; return 1; }
    state=$(sink_session_state) || { fail "$label: cannot read sink session state"; return 1; }
    if [ "$now" = "$baseline" ] && [ "$state" = "Established" ]; then
        ok "$label: sink session Established, flap count unchanged ($now)"
    else
        fail "$label: sink flapped (flap_count $baseline -> $now, state $state)"
    fi
}

rr_updates_sent_total() {
    local total=0 peer v
    for peer in "$SRC_ADDR" "$SINK_ADDR" "$SINK2_ADDR"; do
        if ! v=$(rustbgpd_neighbor_json "$peer" | jq -er '.updates_sent
            | if type == "number" then . else error("missing updates_sent") end'); then
            return 1
        fi
        total=$((total + v))
    done
    echo "$total"
}

test_setup_vrfs() {
    log "Setup: src VRFs blue(RT $BLUE_RT) + red(RT $RED_RT), one route each; sink VRF blue only"
    gobgp "$GOBGP_SRC" vrf add blue rd "$BLUE_RD" rt both "$BLUE_RT"
    gobgp "$GOBGP_SRC" vrf add red rd "$RED_RD" rt both "$RED_RT"
    gobgp "$GOBGP_SRC" vrf blue rib add "$BLUE_PREFIX" nexthop "$SRC_ADDR"
    gobgp "$GOBGP_SRC" vrf red rib add "$RED_PREFIX" nexthop "$SRC_ADDR"
    gobgp "$GOBGP_SINK" vrf add blue rd "$BLUE_RD" rt both "$BLUE_RT" "$SINK_EXTRA_RT"
    ok "VRFs configured and one VPN route injected per src VRF"

    gobgp "$GOBGP_SRC" global rib add -a evpn macadv "$BLUE_MAC" "$BLUE_IP" \
        etag 0 label 10100 rd "$BLUE_RD" rt "$BLUE_RT" encap vxlan nexthop "$SRC_ADDR" \
        || { fail "blue EVPN route injection failed"; return 1; }
    gobgp "$GOBGP_SRC" global rib add -a evpn macadv "$RED_MAC" "$RED_IP" \
        etag 0 label 10200 rd "$RED_RD" rt "$RED_RT" encap vxlan nexthop "$SRC_ADDR" \
        || { fail "red EVPN route injection failed"; return 1; }
    ok "one EVPN Type 2 route injected per tenant"
}

test_rr_receives_both() {
    log "Test 1: RR receives BOTH VPN routes (default-RTC origination defeats GoBGP's filter toward the RR)"
    wait_rustbgpd_rd "$BLUE_RD"
    wait_rustbgpd_rd "$RED_RD"
}

# NOTE: rbgp rib rtc reads the Loc-RIB (best path per NLRI only). src and
# sink both originate the blue /96, so only the tiebreak winner is visible
# with its peer attribution; sink's membership visibility is pinned via its
# unique SINK_EXTRA_RT /96 instead, and the total row count pins that
# nothing else leaked in.
test_rr_rtc_table() {
    log "Test 2: rbgp rib rtc shows local default + sink's unique /96 + src's two /96s"

    if rustbgpd_rtc_json | jq -e \
        '[.[] | select(.is_default == true and .peer_address == "0.0.0.0")] | length >= 1' >/dev/null; then
        ok "RR RTC RIB holds the locally-originated default row"
    else
        fail "RR RTC RIB missing the locally-originated default row"
        rustbgpd_rtc_json | jq . || true
    fi

    wait_rtc_row 65001 "RT:$SINK_EXTRA_RT" 96 "$SINK_ADDR" "sink's 65001:RT:$SINK_EXTRA_RT/96"
    wait_rtc_row 65001 "RT:$RED_RT" 96 "$SRC_ADDR" "src's 65001:RT:$RED_RT/96"

    # The blue /96 is dual-originated (src + sink); best-only view shows one
    # winner, from either peer.
    if rustbgpd_rtc_json | jq -e --arg rt "RT:$BLUE_RT" \
        --arg src "$SRC_ADDR" --arg sink "$SINK_ADDR" '
        [.[] | select(.is_default == false and .route_target == $rt
                      and .prefix_len == 96
                      and (.peer_address == $src or .peer_address == $sink))]
        | length == 1' >/dev/null; then
        ok "RR RTC RIB holds the dual-originated 65001:RT:$BLUE_RT/96 (best-only)"
    else
        fail "RR RTC RIB missing 65001:RT:$BLUE_RT/96"
        rustbgpd_rtc_json | jq . || true
    fi

    # Exactly 4 rows total: default + blue(best) + red(src) + extra(sink).
    local count
    count=$(rustbgpd_rtc_json | jq 'length')
    if [ "$count" -eq 4 ]; then
        ok "RR RTC RIB holds exactly 4 rows"
    else
        fail "RR RTC RIB holds $count rows, expected 4"
        rustbgpd_rtc_json | jq . || true
    fi
}

test_rtc_reflection() {
    log "Test 3: RTC routes reflect between clients (src sees sink's NLRI via the RR)"
    # Only the sink originates the extra RT, so src can have this NLRI only
    # from the RR. RFC 4684 section 3.2: toward a client the RR sets
    # ORIGINATOR_ID (type 9) to its own router ID and the next hop (type 14)
    # to its session address.
    for i in $(seq 1 30); do
        if gobgp "$GOBGP_SRC" global rib -a rtc -j | jq -e \
            --arg key "65001:$SINK_EXTRA_RT/96" --arg rr "$RR_ADDR" '
            .[$key] | length == 1 and (.[0].attrs
                | any(.type == 9 and .value == $rr)
                  and any(.type == 14 and .nexthop == $rr))' >/dev/null; then
            ok "src holds sink's reflected RTC NLRI with the RR's ORIGINATOR_ID and next hop (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "src never received sink's reflected RTC NLRI"
    gobgp "$GOBGP_SRC" global rib -a rtc -j | jq . || true
    return 1
}

test_sink_filtered() {
    log "Test 4: the filter — sink gets the blue route and NOT the red route"
    wait_vpnv4_key "$GOBGP_SINK" "${BLUE_RD}:${BLUE_PREFIX}" "sink"
    # Blue arrived, so the RR has staged toward the sink; give any in-flight
    # UPDATE a moment, then pin red's absence.
    sleep 3
    assert_vpnv4_key_absent "$GOBGP_SINK" "${RED_RD}:${RED_PREFIX}" "sink"
}

test_sink2_unfiltered() {
    log "Test 5: sink2 (rtc NOT negotiated) receives BOTH routes unfiltered"
    wait_vpnv4_key "$GOBGP_SINK2" "${BLUE_RD}:${BLUE_PREFIX}" "sink2"
    wait_vpnv4_key "$GOBGP_SINK2" "${RED_RD}:${RED_PREFIX}" "sink2"
}

test_evpn_filtering() {
    log "EVPN extension: sink gets blue only; non-RTC sink2 gets both exact tenant NLRIs"
    wait_evpn_key_state "$GOBGP_SINK2" "$BLUE_EVPN_KEY" true "sink2 blue" || return 1
    wait_evpn_key_state "$GOBGP_SINK2" "$RED_EVPN_KEY" true "sink2 red" || return 1
    wait_evpn_key_state "$GOBGP_SINK" "$BLUE_EVPN_KEY" true "sink blue" || return 1
    # Both routes reached sink2; let the RR's sink-bound queue settle before
    # checking that the unmatched red tenant was filtered.
    sleep 3
    if gobgp_evpn_json "$GOBGP_SINK" | jq -e --arg blue "$BLUE_EVPN_KEY" \
        'type == "object" and (keys == [$blue])' >/dev/null; then
        ok "sink holds exactly the blue EVPN NLRI"
    else
        fail "sink EVPN table is not exactly the blue tenant"
        gobgp_evpn_json "$GOBGP_SINK" | jq -r 'keys[]' || true
        return 1
    fi
    if gobgp_evpn_json "$GOBGP_SINK2" | jq -e \
        --arg blue "$BLUE_EVPN_KEY" --arg red "$RED_EVPN_KEY" \
        'type == "object" and (keys == ([$blue, $red] | sort))' >/dev/null; then
        ok "non-RTC sink2 holds exactly both EVPN tenants"
    else
        fail "non-RTC sink2 EVPN table is not exactly both tenants"
        gobgp_evpn_json "$GOBGP_SINK2" | jq -r 'keys[]' || true
        return 1
    fi
}

# A VRF uses the local AS. Inject the /96 directly to test a different
# origin AS, then exercise VRF-derived membership separately.
test_widen_without_reset() {
    log "Test 6: widening sink's membership (add RTC $RED_RT) delivers red with zero flaps"
    local flap_before
    flap_before=$(sink_flap_count)
    gobgp "$GOBGP_SINK" global rib add -a rtc asn "$RED_MEMBERSHIP_AS" rt "$RED_RT"
    wait_rtc_row "$RED_MEMBERSHIP_AS" "RT:$RED_RT" 96 "$SINK_ADDR" \
        "sink's differing-origin $RED_MEMBERSHIP_AS:RT:$RED_RT/96"
    wait_vpnv4_key "$GOBGP_SINK" "${RED_RD}:${RED_PREFIX}" "sink"
    wait_evpn_key_state "$GOBGP_SINK" "$RED_EVPN_KEY" true "sink red after widen" || return 1
    wait_evpn_key_state "$GOBGP_SINK" "$BLUE_EVPN_KEY" true "sink blue after widen" || return 1
    assert_no_flap "$flap_before" "widen"
}

test_narrow_withdraws() {
    log "Test 7: narrowing (del RTC $RED_RT) withdraws exactly the red route"
    local flap_before
    flap_before=$(sink_flap_count)
    gobgp "$GOBGP_SINK" global rib del -a rtc asn "$RED_MEMBERSHIP_AS" rt "$RED_RT"
    wait_vpnv4_key_gone "$GOBGP_SINK" "${RED_RD}:${RED_PREFIX}" "sink"
    wait_evpn_key_state "$GOBGP_SINK" "$RED_EVPN_KEY" false "sink red after narrow" || return 1
    wait_evpn_key_state "$GOBGP_SINK" "$BLUE_EVPN_KEY" true "sink blue after narrow" || return 1
    if vpnv4_key_present "$GOBGP_SINK" "${BLUE_RD}:${BLUE_PREFIX}"; then
        ok "sink still holds the blue route after the red withdraw"
    else
        fail "sink lost the blue route alongside the red withdraw"
    fi
    assert_no_flap "$flap_before" "narrow"
}

test_vrf_membership() {
    local flap_before
    flap_before=$(sink_flap_count)
    gobgp "$GOBGP_SINK" vrf add red rd "$RED_RD" rt both "$RED_RT"
    wait_vpnv4_key "$GOBGP_SINK" "${RED_RD}:${RED_PREFIX}" "sink after VRF add"
    gobgp "$GOBGP_SINK" vrf del red
    wait_vpnv4_key_gone "$GOBGP_SINK" "${RED_RD}:${RED_PREFIX}" "sink after VRF delete"
    wait_vpnv4_key "$GOBGP_SINK" "${BLUE_RD}:${BLUE_PREFIX}" "sink after VRF delete"
    wait_default_rtc_accepted "$GOBGP_SINK" "10.0.1.1" "sink after VRF delete"
    assert_no_flap "$flap_before" "VRF add/delete"
}

# The default RTC NLRI matches every RT: injecting it re-delivers red;
# removing it withdraws red again while the VRF-derived blue /96 keeps blue.
test_default_rtc_injection() {
    log "Test 8: sink injects the default RTC NLRI — matches ALL RTs"
    gobgp "$GOBGP_SINK" global rib add -a rtc default
    wait_vpnv4_key "$GOBGP_SINK" "${RED_RD}:${RED_PREFIX}" "sink"

    gobgp "$GOBGP_SINK" global rib del -a rtc default
    wait_vpnv4_key_gone "$GOBGP_SINK" "${RED_RD}:${RED_PREFIX}" "sink"
    if vpnv4_key_present "$GOBGP_SINK" "${BLUE_RD}:${BLUE_PREFIX}"; then
        ok "sink still holds the blue route after the default withdrawal"
    else
        fail "sink lost the blue route alongside the default withdrawal"
    fi
}

test_no_dataplane_install() {
    log "Test 9: RR installed nothing into any dataplane"

    local mpls ipv4
    if capture_ip_routes mpls "$RUSTBGPD" MPLS -M; then
        if [ -z "$mpls" ]; then
            ok "RR MPLS routing table is empty"
        else
            fail "RR has unexpected MPLS routes"
            printf '%s\n' "$mpls" >&2
        fi
    fi

    if capture_ip_routes ipv4 "$RUSTBGPD" IPv4; then
        if grep -qE "${BLUE_PREFIX%/*}|${RED_PREFIX%/*}" <<<"$ipv4"; then
            fail "RR kernel routing table contains a VPN-derived route"
            printf '%s\n' "$ipv4" >&2
        else
            ok "RR kernel routing table has no VPN-derived routes"
        fi
    fi
}

capture_ip_routes() {
    local output_var=$1 container=$2 table_label=$3 captured
    shift 3
    if ! captured=$(docker exec "$container" ip "$@" route show 2>&1); then
        fail "$container $table_label route inspection failed"
        printf '%s\n' "$captured" >&2
        return 1
    fi
    printf -v "$output_var" '%s' "$captured"
}

test_no_update_storm() {
    log "Test 10: no RTC reflection UPDATE storm (GoBGP #1630 signature)"
    local before after delta
    before=$(rr_updates_sent_total) || { fail "cannot read RR UPDATE counters before"; return 1; }
    sleep 6
    after=$(rr_updates_sent_total) || { fail "cannot read RR UPDATE counters after"; return 1; }
    delta=$((after - before))
    if [ "$delta" -le 2 ]; then
        ok "RR UPDATE counters quiet after convergence (delta=$delta over 6s)"
    else
        fail "RR still sending UPDATEs after convergence (delta=$delta over 6s) — possible RTC reflection loop"
    fi
}

main() {
    log "M75 interop test: RT-Constrain VPNv4 reflection filtering via GoBGP"
    log "Topology: $TOPO"

    preflight
    resolve_grpc_addr
    start_gobgpd "$GOBGP_SRC"
    start_gobgpd "$GOBGP_SINK"
    start_gobgpd "$GOBGP_SINK2"
    start_rustbgpd

    wait_gobgp_established "$GOBGP_SRC" "10.0.0.1" "source" || exit 1
    wait_gobgp_established "$GOBGP_SINK" "10.0.1.1" "sink" || exit 1
    wait_gobgp_established "$GOBGP_SINK2" "10.0.2.1" "sink2" || exit 1

    assert_family_negotiated "$GOBGP_SRC" "10.0.0.1" "l3vpn-ipv4-unicast" "source"
    assert_family_negotiated "$GOBGP_SINK" "10.0.1.1" "l3vpn-ipv4-unicast" "sink"
    assert_family_negotiated "$GOBGP_SINK2" "10.0.2.1" "l3vpn-ipv4-unicast" "sink2"
    assert_family_negotiated "$GOBGP_SRC" "10.0.0.1" "l2vpn-evpn" "source"
    assert_family_negotiated "$GOBGP_SINK" "10.0.1.1" "l2vpn-evpn" "sink"
    assert_family_negotiated "$GOBGP_SINK2" "10.0.2.1" "l2vpn-evpn" "sink2"
    assert_family_negotiated "$GOBGP_SRC" "10.0.0.1" "rtc" "source"
    assert_family_negotiated "$GOBGP_SINK" "10.0.1.1" "rtc" "sink"
    assert_family_absent "$GOBGP_SINK2" "10.0.2.1" "rtc" "sink2"

    wait_default_rtc_accepted "$GOBGP_SRC" "10.0.0.1" "source"
    wait_default_rtc_accepted "$GOBGP_SINK" "10.0.1.1" "sink"

    test_setup_vrfs
    test_rr_receives_both
    test_rr_rtc_table
    test_rtc_reflection
    test_sink_filtered
    test_sink2_unfiltered
    test_evpn_filtering
    test_widen_without_reset
    test_narrow_withdraws
    test_vrf_membership
    test_default_rtc_injection
    test_no_dataplane_install
    test_no_update_storm

    echo ""
    log "Results: $pass passed, $fail failed"
    if [ "$fail" -gt 0 ]; then
        exit 1
    fi
}

main "$@"
