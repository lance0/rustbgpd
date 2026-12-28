#!/usr/bin/env bash
# M107 sibling interop test — global + link-local next hops at a rendered
# route server.
#
# BIRD and FRR members on a shared IPv6 LAN send two next-hop addresses, their
# global and their link-local one (RFC 2545 section 3), for IPv6 unicast and
# for RFC 8950 IPv4 unicast. The route server runs the unmodified
# rs-config-render output of the M107 site, with
# `next_hop_ownership = "strict_peer"` on both sessions.
#
# Contract:
#   - the capture shows 32-octet next hops from both members in both families
#   - the route server accepts the four owned routes with the global next hop
#   - it rejects BIRD's route with member2's address: next_hop_ownership /
#     foreign_next_hop, and no route as unverified_link_local_companion
#   - each member receives the other's routes with the originator's global
#     next hop only; every next hop the route server sends has 16 octets
#
# Prerequisites: see the topology header. jq and cargo on the host.
#
# Usage:
#   bash tests/interop/scripts/test-m107-rs-next-hop-pair.sh

TOPO="m107-rs-next-hop-pair"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=test-lib.sh
source "$SCRIPT_DIR/test-lib.sh"

REPO_DIR="$(cd "$SCRIPT_DIR/../../.." && pwd)"
SITE_DIR="$SCRIPT_DIR/../m107-rs-rfc8950-uniform-fleet"
RS_ADDR="2001:db8:107::9"
BIRD_ADDR="2001:db8:107::11"
FRR_ADDR="2001:db8:107::12"
BIRD="clab-${TOPO}-member1"
FRR="clab-${TOPO}-member2"
RS_LOG="/var/log/rustbgpd.log"
# The BIRD image has tshark, so the capture sidecar needs no other image.
CAPTURE="clab-${TOPO}-capture"
PCAP="/tmp/m107-pair.pcap"
RENDER_DIR=$(mktemp -d)

pair_on_exit() {
    local exit_code=$?
    docker rm -f "$CAPTURE" >/dev/null 2>&1 || true
    rm -rf "$RENDER_DIR"
    _cleanup_on_exit || true
    exit "$exit_code"
}
trap pair_on_exit EXIT

rs_ctl() {
    docker exec "$RUSTBGPD" rbgp -s unix:///var/lib/rustbgpd/grpc.sock "$@" 2>/dev/null
}

# check LABEL COMMAND... — wait up to 60 s for COMMAND to succeed.
check() {
    local label=${1:?}
    shift
    for _ in $(seq 1 30); do
        if "$@" >/dev/null 2>&1; then
            ok "$label"
            return 0
        fi
        sleep 2
    done
    fail "$label"
    return 1
}

rs_sessions_up() {
    rs_ctl neighbor -j | jq -e '[.[] | select(.state == "Established")] | length == 2'
}

rs_accepted() {
    local member=${1:?} family=${2:?} prefix=${3:?}
    rs_ctl rib received "$member" -a "$family" -j | jq -e --arg p "$prefix" --arg nh "$member" \
        '[.[] | select(.prefix == $p) | .next_hop] == [$nh]'
}

rs_rejected_only_the_foreign_route() {
    rs_ctl rib received "$BIRD_ADDR" --rejected -j | jq -e --arg nh "$FRR_ADDR" '
        [.rejected_routes[] | [.prefix, .reason, .reason_detail, .next_hop]]
        == [["198.51.100.128/25", "next_hop_ownership", "foreign_next_hop", $nh]]' &&
        rs_ctl rib received "$FRR_ADDR" --rejected -j | jq -e '.rejected_routes == []'
}

# BIRD prints "global link-local" for a pair and one address otherwise.
bird_has() {
    docker exec "$BIRD" birdc show route protocol rs all "${1:?}" |
        grep -qxE "[[:space:]]+BGP.next_hop: ${FRR_ADDR}[[:space:]]*"
}

# FRR lists a received link-local next hop as a second `nexthops` entry.
frr_has() {
    docker exec "$FRR" vtysh -c "show bgp ${1:?} unicast ${2:?} json" |
        jq -e --arg nh "$BIRD_ADDR" '[.paths[] | [.nexthops[].ip]] == [[$nh]]'
}

frr_lacks_foreign() {
    docker exec "$FRR" vtysh -c "show bgp ipv4 unicast 198.51.100.128/25 json" |
        jq -e '((.paths // []) | length) == 0'
}

# One line per captured MP_REACH_NLRI from ADDRESS: the next-hop length octet
# and the next hop as hex digits, then the announced prefixes.
captured_next_hops() {
    docker exec "$CAPTURE" tshark -r "$PCAP" -T json --no-duplicate-keys \
        -Y "bgp.type == 2 && ipv6.src == ${1:?}" 2>/dev/null | jq -r '
        .. | objects | select(has("bgp.update.path_attribute.mp_reach_nlri.next_hop"))
        | (.["bgp.update.path_attribute.mp_reach_nlri.next_hop"] | gsub(":"; ""))
          + " " + ([.. | objects | (.["bgp.mp_reach_nlri_ipv4_prefix"],
                                    .["bgp.mp_reach_nlri_ipv6_prefix"]) // empty] | join(" "))'
}

captured_pair() {
    captured_next_hops "${1:?}" | grep -E "^20[0-9a-f]{32}fe80[0-9a-f]{28} .*${2:?}"
}

render_and_start() {
    log "Rendering the M107 site..."
    if cargo run --release -q -p rs-config-render --manifest-path "$REPO_DIR/Cargo.toml" -- \
        --context "$SITE_DIR/context.yml" --out-dir "$RENDER_DIR/out"; then
        ok "rs-config-render rendered the site"
    else
        fail "rs-config-render refused or failed"
        exit 1
    fi
    if [ "$(grep -c '^next_hop_ownership = "strict_peer"$' "$RENDER_DIR/out/config.toml")" -eq 2 ]; then
        ok "both member sessions bind next_hop_ownership = strict_peer"
    else
        fail "rendered sessions lack strict_peer"
    fi
    docker cp "$RENDER_DIR/out/." "$RUSTBGPD:/etc/rustbgpd/"

    docker run -d --name "$CAPTURE" --network "container:$RUSTBGPD" \
        --cap-add=NET_ADMIN --cap-add=NET_RAW "$(docker inspect -f '{{.Config.Image}}' "$BIRD")" \
        tshark -p -i any -f 'tcp port 179' -w "$PCAP" >/dev/null
    wait_capture_ready "$CAPTURE" "$PCAP" - || exit 1

    log "Starting rustbgpd and BIRD; FRR's image started it already..."
    docker exec -d "$RUSTBGPD" sh -c \
        "/usr/local/bin/rustbgpd /etc/rustbgpd/config.toml >>'$RS_LOG' 2>&1"
    check "rustbgpd answers on its local socket" rs_ctl global \
        || { docker exec "$RUSTBGPD" tail -40 "$RS_LOG" >&2 || true; exit 1; }
    docker exec -d "$BIRD" bird -c /etc/bird/bird.conf
    check "both member sessions Established" rs_sessions_up \
        || { rs_ctl neighbor >&2 || true; exit 1; }
}

main() {
    render_and_start

    log "Route server: the global next hop decides..."
    check "accepted 198.51.100.0/24 from BIRD" rs_accepted "$BIRD_ADDR" ipv4 198.51.100.0/24 || true
    check "accepted 2001:db8:1::/48 from BIRD" rs_accepted "$BIRD_ADDR" ipv6 2001:db8:1::/48 || true
    check "accepted 203.0.113.0/24 from FRR" rs_accepted "$FRR_ADDR" ipv4 203.0.113.0/24 || true
    check "accepted 2001:db8:2::/48 from FRR" rs_accepted "$FRR_ADDR" ipv6 2001:db8:2::/48 || true
    check "rejected only the foreign next hop, as foreign_next_hop" \
        rs_rejected_only_the_foreign_route \
        || rs_ctl rib received "$BIRD_ADDR" --rejected -j >&2 || true

    log "Members: the originator's global next hop, no link-local one..."
    check "BIRD received 203.0.113.0/24 via $FRR_ADDR" bird_has 203.0.113.0/24 || true
    check "BIRD received 2001:db8:2::/48 via $FRR_ADDR" bird_has 2001:db8:2::/48 || true
    check "FRR received 198.51.100.0/24 via $BIRD_ADDR" frr_has ipv4 198.51.100.0/24 || true
    check "FRR received 2001:db8:1::/48 via $BIRD_ADDR" frr_has ipv6 2001:db8:1::/48 || true
    check "FRR did not receive the foreign-next-hop route" frr_lacks_foreign || true

    log "Wire: 32-octet next hops in, 16-octet next hops out..."
    check "BIRD sent a pair for 198.51.100.0/24" captured_pair "$BIRD_ADDR" 198.51.100.0 || true
    check "BIRD sent a pair for 2001:db8:1::/48" captured_pair "$BIRD_ADDR" 2001:db8:1:: || true
    check "FRR sent a pair for 203.0.113.0/24" captured_pair "$FRR_ADDR" 203.0.113.0 || true
    check "FRR sent a pair for 2001:db8:2::/48" captured_pair "$FRR_ADDR" 2001:db8:2:: || true
    local sent
    sent=$(captured_next_hops "$RS_ADDR")
    # Four owned routes went out, none with a second address.
    if [ "$(grep -cE '^10[0-9a-f]{32} ' <<<"$sent")" -ge 4 ] && ! grep -qvE '^10' <<<"$sent"; then
        ok "the route server sent only 16-octet next hops"
    else
        fail "unexpected next hops from the route server: $sent"
    fi
    # shellcheck disable=SC2154 # pass/fail are provided by test-lib.sh
    if [ "$fail" -gt 0 ]; then
        capture_summary "$CAPTURE" "$PCAP"
    fi

    if rs_sessions_up >/dev/null; then
        ok "both member sessions still Established"
    else
        fail "a member session went down"
    fi
    print_summary
}

main "$@"
