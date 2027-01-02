#!/usr/bin/env bash
# shellcheck disable=SC2016 # single-quoted scripts expand inside the containers
# SRv6 uSID locator lab: rustbgpd with NEXT-CSID locator layouts against
# FRR 10.7.1 classic and behavior usid peers, plus a second rustbgpd for the
# 48-bit block layout.
#
# Covered:
#   - layout block_len 32 (/48 locator, block_len omitted) against FRR classic
#   - layout block_len 32 (/48 locator, explicit block_len) against FRR behavior
#     usid per-VRF (wire behavior 64)
#   - layout block_len 48 (/64 locator, block_len omitted) between two rustbgpd
#     PEs with per-VRF and per-family service SIDs
#   - FRR behavior usid per-AF advertisements (wire behaviors 63/62)
#   - reduced and full rustbgpd encapsulation, IPv4 and IPv6 ping both ways,
#     installed /128 routes, imported VRF routes, BGP capture, data packet
#     capture, and withdraw/recover on both PEs.
#
# Isolated containers on a private internal bridge; no host network, module or
# sysctl changes. Captures use tcpdump and are decoded with tcpdump/tshark.
#
# Run from the repository root:
#   BIN_DIR=target/debug bash tests/interop/scripts/lab-srv6-usid-frr.sh
# Optional:
#   ARTIFACT_DIR=/path  # default: a fresh UTC-timestamped /tmp directory
#   KEEP_LAB=1          # keep containers/volumes/network for inspection
#   RB_IMAGE=...        # needs glibc >= 2.38, iproute2, tcpdump and tshark
#   FRR_IMAGE=...       # pinned quay.io/frrouting/frr 10.7.1 digest
#
# Default images are pinned by digest or by name on the lab host.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ -z "${ARTIFACT_DIR:-}" ]; then
  ARTIFACT_DIR="${TMPDIR:-/tmp}/srv6-usid-frr-$(date -u +%Y%m%dT%H%M%SZ)-$$"
fi
mkdir -p "$ARTIFACT_DIR"
ARTIFACT_DIR="$(cd "$ARTIFACT_DIR" && pwd)"

# Reuse the SRv6 edge lab's preflight, wait, route, capture and status helpers.
# Its main is guarded by BASH_SOURCE, so sourcing only defines helpers.
# shellcheck source=lab-srv6-vpn-edge-frr.sh
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lab-srv6-vpn-edge-frr.sh"

RUN_ID="srv6usid-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
USID_NET="${RUN_ID}-net"
USID_NET_CREATED=0
USID_CONFIG_DIR="$ARTIFACT_DIR/configs"
mkdir -p "$USID_CONFIG_DIR"

declare -a USID_CONTAINERS=()
declare -a USID_VOLUMES=()
declare -a OWN_SIDS=()
declare -a PEER_SIDS=()

PE1=""
PE2=""
FRR=""
SCENARIO=""
ENCAP=""
PE1_SID_RED=""
PE1_SID_BLUE_DT4=""
PE1_SID_BLUE_DT6=""
PE2_SID_RED=""
PE2_SID_BLUE_DT4=""
PE2_SID_BLUE_DT6=""
PEER_RED_DT4=""
PEER_RED_DT6=""
PEER_BLUE_DT4=""
PEER_BLUE_DT6=""
PE1_BASE=""
PE2_BASE=""
PE1_BLOCK=""
PE1_OFFSET=""
PE2_BLOCK=""
PE2_OFFSET=""

# Container-local addresses and prefixes (same shape as the SRv6 edge lab).
RB_LOOP="fd00:111::1"
FRR_LOOP="fd00:222::2"
RB_UNDERLAY="fd00:20::11"
FRR_UNDERLAY="fd00:20::12"
RB_V4="10.10.10.0/24"
RB_V6="fd10:10::/64"
FRR_V4="10.20.20.0/24"
FRR_V6="fd10:20::/64"
EXTRA_RB_V4="10.10.30.0/24"
EXTRA_RB_V6="fd10:30::/64"
EXTRA_RB_HOST_V4="10.10.30.1"
EXTRA_RB_HOST_V6="fd10:30::1"
SID_METRIC=42760

usid_scenario_teardown() {
  local c v failed=0
  if [ "${KEEP_LAB:-0}" = "1" ]; then
    if [ "${#USID_CONTAINERS[@]}" -gt 0 ] || [ "${#USID_VOLUMES[@]}" -gt 0 ]; then
      printf 'KEEP_LAB=1: retained containers [%s], volumes [%s]\n' \
        "${USID_CONTAINERS[*]:-}" "${USID_VOLUMES[*]:-}" >&2
    fi
    for c in "${USID_CONTAINERS[@]:-}"; do
      [ -n "$c" ] || continue
      if ! timeout 20 docker network disconnect -f "$USID_NET" "$c" \
        >/dev/null 2>&1; then
        printf 'KEEP_LAB=1: failed to disconnect container %s from %s\n' \
          "$c" "$USID_NET" >&2
        failed=1
      fi
    done
    USID_CONTAINERS=()
    USID_VOLUMES=()
    return "$failed"
  fi
  for c in "${USID_CONTAINERS[@]:-}"; do
    [ -n "$c" ] && timeout 20 docker rm -f "$c" >/dev/null 2>&1 || true
  done
  for v in "${USID_VOLUMES[@]:-}"; do
    [ -n "$v" ] && timeout 20 docker volume rm "$v" >/dev/null 2>&1 || true
  done
  USID_CONTAINERS=()
  USID_VOLUMES=()
}

usid_cleanup() {
  local status=$? teardown_status=0
  trap - EXIT INT TERM HUP
  usid_scenario_teardown || teardown_status=$?
  if [ "$status" -eq 0 ] && [ "$teardown_status" -ne 0 ]; then
    status=$teardown_status
  fi
  if [ "${KEEP_LAB:-0}" = "1" ]; then
    if [ "$USID_NET_CREATED" = "1" ]; then
      printf 'KEEP_LAB=1: retained network %s\n' "$USID_NET" >&2
    fi
  elif [ "$USID_NET_CREATED" = "1" ]; then
    timeout 20 docker network rm "$USID_NET" >/dev/null 2>&1 || true
  fi
  USID_NET_CREATED=0
  exit "$status"
}

collect_diag() {
  local c
  printf -- '--- diagnostics (%s) ---\n' "$ARTIFACT_DIR" >&2
  for c in "${USID_CONTAINERS[@]:-}"; do
    [ -n "$c" ] || continue
    if timeout 5 docker inspect "$c" >/dev/null 2>&1; then
      timeout 5 docker exec "$c" ip -6 route show table all \
        >"$ARTIFACT_DIR/diag-${c}-ipv6-all.txt" 2>&1 || true
      timeout 5 docker exec "$c" ip route show table all \
        >"$ARTIFACT_DIR/diag-${c}-ipv4-all.txt" 2>&1 || true
    fi
  done
  for c in "$PE1" "$PE2"; do
    [ -n "$c" ] || continue
    if timeout 5 docker inspect "$c" >/dev/null 2>&1; then
      timeout 5 docker exec "$c" /usr/local/bin/rbgp -s http://127.0.0.1:50051 \
        --token-file /run/rustbgpd/grpc-test-only-operator.token vrf --json \
        >"$ARTIFACT_DIR/diag-${c}-vrf.json" 2>&1 || true
    fi
  done
  if [ -n "$FRR" ] && timeout 5 docker inspect "$FRR" >/dev/null 2>&1; then
    timeout 5 docker exec "$FRR" vtysh -c 'show bgp ipv4 vpn json' \
      >"$ARTIFACT_DIR/diag-frr-vpnv4.json" 2>&1 || true
    timeout 5 docker exec "$FRR" vtysh -c 'show bgp ipv6 vpn json' \
      >"$ARTIFACT_DIR/diag-frr-vpnv6.json" 2>&1 || true
  fi
  for c in "$PE1" "$PE2"; do
    [ -n "$c" ] || continue
    local log="$ARTIFACT_DIR/${SCENARIO}-${ENCAP}-${c##*-}.log"
    if [ -s "$log" ]; then
      printf '%s\n' "--- $log (tail) ---" >&2
      tail -40 "$log" >&2 || true
    fi
  done
}

usid_preflight() {
  preflight
  timeout 20 docker run --rm --pull never --memory 2g --entrypoint sh "$RB_IMAGE" -ec \
    'command -v tshark >/dev/null' \
    || fail "rustbgpd container image $RB_IMAGE lacks tshark for BGP decode"
  pass "preflight tshark available for BGP wire decode"
}

create_network() {
  local octet=$(( (RANDOM % 100) + 100 )) subnet
  for _ in 1 2 3 4 5; do
    subnet="172.31.${octet}.0/24"
    if timeout 20 docker network create --internal --driver bridge \
      --subnet "$subnet" "$USID_NET" >/dev/null 2>"$ARTIFACT_DIR/network.log"; then
      USID_NET_CREATED=1
      return 0
    fi
    octet=$(( octet >= 199 ? 100 : octet + 1 ))
  done
  fail "could not create private bridge: $(cat "$ARTIFACT_DIR/network.log")"
}

create_rb_container() { # name
  local name=$1
  local vol="${name}-state"
  timeout 20 docker volume create "$vol" >/dev/null || fail "volume create failed: $vol"
  USID_VOLUMES+=("$vol")
  timeout 30 docker run -d --pull never --name "$name" --hostname "$name" --privileged \
    --memory 2g --network "$USID_NET" \
    --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.conf.all.forwarding=1 \
    --sysctl net.vrf.strict_mode=1 \
    -v "$(command -v ping):/usr/local/bin/ping:ro" \
    -v "$RUSTBGPD_BIN:/usr/local/bin/rustbgpd:ro" \
    -v "$RBGP_BIN:/usr/local/bin/rbgp:ro" \
    -v "$ARTIFACT_DIR:/artifacts:rw" \
    -v "$vol:/var/lib/rustbgpd/state:rw" \
    --entrypoint sleep "$RB_IMAGE" infinity >/dev/null \
    || fail "could not create rustbgpd container $name"
  USID_CONTAINERS+=("$name")
  timeout 15 docker exec -i "$name" sh -ec '
    umask 077
    mkdir -p /run/rustbgpd
    cat > /run/rustbgpd/grpc-test-only-operator.token
    chmod 600 /run/rustbgpd/grpc-test-only-operator.token
  ' <"$TOKEN_FIXTURE" || fail "could not install gRPC token in $name"
}

create_frr_container() { # name
  local name=$1
  timeout 30 docker run -d --pull never --name "$name" --hostname srv6-frr --privileged \
    --memory 2g --network "$USID_NET" \
    --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.conf.all.forwarding=1 \
    --sysctl net.vrf.strict_mode=1 \
    -v "$ARTIFACT_DIR:/artifacts:rw" \
    --entrypoint sleep "$FRR_IMAGE" infinity >/dev/null \
    || fail "could not create FRR container $name"
  USID_CONTAINERS+=("$name")
  timeout 15 docker cp "$DAEMONS_FRR" "$name:/etc/frr/daemons" \
    || fail "could not copy FRR daemons to $name"
}

setup_pe_net() { # container underlay loop peer_loop peer_underlay peer_locator side
  local container=$1 underlay=$2 loop=$3 peer_loop=$4 peer_underlay=$5 peer_locator=$6 side=$7
  timeout 30 docker exec "$container" sh -ec '
    underlay=$1; loop=$2; peer_loop=$3; peer_underlay=$4; peer_locator=$5; side=$6
    echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6
    echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6
    ip link set lo up
    ip link set eth0 up
    ip -6 addr add "$underlay"/64 dev eth0 nodad
    ip -6 addr add "$loop"/128 dev lo nodad
    ip -6 route add "$peer_loop"/128 via "$peer_underlay"
    ip -6 route add "$peer_locator" via "$peer_underlay"
    if ! ip sr tunsrc set "$loop" 2>/dev/null; then
      ip -6 addr add "$loop"/128 dev eth0 nodad 2>/dev/null || true
    fi
    mkdir -p /run/netns
    ip netns add red-host
    ip netns add blue-host
    ip link add red type vrf table 10
    echo 0 > /proc/sys/net/ipv6/conf/red/disable_ipv6
    ip link set red up
    ip link add pe-r type veth peer name host-r
    echo 0 > /proc/sys/net/ipv6/conf/pe-r/disable_ipv6
    ip link set host-r netns red-host
    ip netns exec red-host sh -ec "
      echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6
      echo 0 > /proc/sys/net/ipv6/conf/host-r/disable_ipv6
      ip link set lo up
      ip link set host-r up
    "
    ip link set pe-r master red
    ip link set pe-r up
    ip addr add "10.${side}.${side}.254/24" dev pe-r
    ip -6 addr add "fd10:${side}::254/64" dev pe-r nodad
    ip netns exec red-host ip addr add "10.${side}.${side}.1/24" dev host-r
    ip netns exec red-host ip -6 addr add "fd10:${side}::1/64" dev host-r nodad
    ip netns exec red-host ip route add default via "10.${side}.${side}.254" dev host-r
    ip netns exec red-host ip -6 route add default via "fd10:${side}::254" dev host-r
    ip link add blue type vrf table 11
    echo 0 > /proc/sys/net/ipv6/conf/blue/disable_ipv6
    ip link set blue up
    ip link add pe-b type veth peer name host-b
    echo 0 > /proc/sys/net/ipv6/conf/pe-b/disable_ipv6
    ip link set host-b netns blue-host
    ip netns exec blue-host sh -ec "
      echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6
      echo 0 > /proc/sys/net/ipv6/conf/host-b/disable_ipv6
      ip link set lo up
      ip link set host-b up
    "
    ip link set pe-b master blue
    ip link set pe-b up
    ip addr add "10.${side}.${side}.253/24" dev pe-b
    ip -6 addr add "fd10:${side}::253/64" dev pe-b nodad
    ip netns exec blue-host ip addr add "10.${side}.${side}.2/24" dev host-b
    ip netns exec blue-host ip -6 addr add "fd10:${side}::2/64" dev host-b nodad
    ip netns exec blue-host ip route add default via "10.${side}.${side}.253" dev host-b
    ip netns exec blue-host ip -6 route add default via "fd10:${side}::253" dev host-b
    echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null || true
  ' sh "$underlay" "$loop" "$peer_loop" "$peer_underlay" "$peer_locator" "$side"
}

write_rb_config() { # path side locator block(empty to omit) encapsulation
  local path=$1 side=$2 locator=$3 block=$4 encap=$5
  local router_id loop underlay neighbor rd_red rd_blue block_line=""
  if [ "$side" = 1 ]; then
    router_id="10.20.0.1"
    loop="$RB_LOOP"
    underlay="$RB_UNDERLAY"
    neighbor="$FRR_LOOP"
    rd_red="65001:10"
    rd_blue="65001:11"
  else
    router_id="10.20.0.2"
    loop="$FRR_LOOP"
    underlay="$FRR_UNDERLAY"
    neighbor="$RB_LOOP"
    rd_red="65001:110"
    rd_blue="65001:111"
  fi
  if [ -n "$block" ]; then
    block_line="block_len = $block"
  fi
  cat >"$path" <<EOF
config_epoch = 2

[global]
asn = 65001
router_id = "$router_id"
listen_port = 179
listen_addresses = ["$loop"]
ebgp_requires_policy = false
runtime_state_dir = "/var/lib/rustbgpd/state"

[global.telemetry]
log_format = "text"

[global.telemetry.grpc_tcp]
address = "127.0.0.1:50051"
token_file = "/run/rustbgpd/grpc-test-only-operator.token"
principal = "rustbgpd://operator/test-only"

[[neighbors]]
address = "$neighbor"
remote_asn = 65001
description = "srv6-usid-peer"
hold_time = 90
families = ["l3vpn_ipv4_unicast", "l3vpn_ipv6_unicast"]

[security.grpc]
enforcement = "tier"

[security.grpc.roles]
"rustbgpd://operator/test-only" = "operator"

[srv6]
source_address = "$loop"
underlay_device = "eth0"
encapsulation = "$encap"

[[srv6_locators]]
name = "loc1"
prefix = "$locator"
$block_line
usid = true

[[vrfs]]
name = "red"
device = "red"
table_id = 10
rd = "$rd_red"
export_route_targets = ["65001:10"]
import_route_targets = ["65001:10"]
locator = "loc1"
sid_behavior = "dt46"

[[vrfs]]
name = "blue"
device = "blue"
table_id = 11
rd = "$rd_blue"
export_route_targets = ["65001:11"]
import_route_targets = ["65001:11"]
locator = "loc1"
sid_behavior = "per_family"
EOF
}

write_frr_config() { # path behavior classic|usid sid_mode per_vrf|per_af encapsulation reduced|full
  local path=$1 behavior=$2 sid_mode=$3 encap=$4
  local behavior_line="" encap_line="" per_vrf_line="" per_af_line=""
  if [ "$behavior" = "usid" ]; then
    behavior_line="    behavior usid"
  fi
  if [ "$encap" = "reduced" ]; then
    encap_line="  encap-behavior H_Encaps_Red"
  fi
  if [ "$sid_mode" = "per_vrf" ]; then
    per_vrf_line=" sid vpn per-vrf export auto"
  else
    per_af_line="  sid vpn export auto"
  fi
  cat >"$path" <<EOF
frr defaults traditional
hostname srv6-frr
log stdout informational
!
segment-routing
 srv6
  locators
   locator loc1
    prefix fd00:2:2::/48 block-len 32 node-len 16 func-bits 16
$behavior_line
   exit
  exit
 exit
exit
!
router bgp 65001
 bgp router-id 10.20.0.2
 no bgp default ipv4-unicast
 neighbor fd00:111::1 remote-as 65001
 neighbor fd00:111::1 passive
 neighbor fd00:111::1 update-source fd00:222::2
 neighbor fd00:111::1 capability extended-nexthop
 neighbor fd00:111::1 timers 3 10
 neighbor fd00:111::1 timers connect 1
 address-family ipv4 vpn
  neighbor fd00:111::1 activate
 exit-address-family
 address-family ipv6 vpn
  neighbor fd00:111::1 activate
 exit-address-family
 segment-routing srv6
  locator loc1
$encap_line
 exit
exit
!
router bgp 65001 vrf red
 bgp router-id 10.20.0.2
$per_vrf_line
 address-family ipv4 unicast
  network 10.20.20.0/24
$per_af_line
  rd vpn export 65001:110
  rt vpn both 65001:10
  import vpn
  export vpn
 exit-address-family
 address-family ipv6 unicast
  network fd10:20::/64
$per_af_line
  rd vpn export 65001:110
  rt vpn both 65001:10
  import vpn
  export vpn
 exit-address-family
exit
!
router bgp 65001 vrf blue
 bgp router-id 10.20.0.2
$per_vrf_line
 address-family ipv4 unicast
  network 10.20.20.0/24
$per_af_line
  rd vpn export 65001:111
  rt vpn both 65001:11
  import vpn
  export vpn
 exit-address-family
 address-family ipv6 unicast
  network fd10:20::/64
$per_af_line
  rd vpn export 65001:111
  rt vpn both 65001:11
  import vpn
  export vpn
 exit-address-family
exit
EOF
}

rbgp_host() { # host args...
  local host=$1
  shift
  timeout 15 docker exec "$host" /usr/local/bin/rbgp \
    -s http://127.0.0.1:50051 \
    --token-file /run/rustbgpd/grpc-test-only-operator.token "$@"
}

rb_daemon_start() { # host name config-in-container
  local host=$1 name=$2 config=$3
  rm -f "$ARTIFACT_DIR/$name.pid"
  timeout 15 docker exec -d "$host" sh -ec '
    name=$1; config=$2
    umask 022
    /usr/local/bin/rustbgpd "$config" >>"/artifacts/$name.log" 2>&1 &
    echo $! > "/artifacts/$name.pid"
    wait $!
  ' sh "$name" "$config" || fail "could not start rustbgpd $name"
  local i=0
  while [ "$i" -lt 200 ]; do
    if [ -s "$ARTIFACT_DIR/$name.pid" ]; then
      return 0
    fi
    sleep 0.05
    i=$((i + 1))
  done
  fail "rustbgpd $name pid file did not appear"
}

neighbor_ok_host() { # host peer
  rbgp_host "$1" neighbor "$2" --json 2>/dev/null \
    | jq -e --arg a "$2" '.address == $a and .state == "Established" and (.stale // false) == false' \
      >/dev/null 2>&1
}

status_ok_host() { # host rd_red rd_blue red_sid blue_dt4_sid blue_dt6_sid
  local host=$1 rd_red=$2 rd_blue=$3 red=$4 b4=$5 b6=$6
  rbgp_host "$host" vrf --json 2>/dev/null | jq -e \
    --arg rdred "$rd_red" --arg rdblue "$rd_blue" \
    --arg red "$red" --arg b4 "$b4" --arg b6 "$b6" '
    length == 2 and
    any(.[]; .name == "red" and .table_id == 10 and .rd == $rdred and
        .sids == [$red] and .ready == true and .reason == "" and
        .announced_routes == 2 and .imported_routes == 2 and
        .installed_routes == 2 and .waiting_routes == 0 and .rejected_routes == 0 and
        .waiting_reasons == {} and .rejected_reasons == {}) and
    any(.[]; .name == "blue" and .table_id == 11 and .rd == $rdblue and
        .sids == [$b4, $b6] and .ready == true and .reason == "" and
        .announced_routes == 2 and .imported_routes == 2 and
        .installed_routes == 2 and .waiting_routes == 0 and .rejected_routes == 0 and
        .waiting_reasons == {} and .rejected_reasons == {})
  ' >/dev/null 2>&1
}

assert_status_host() { # tag host rd_red rd_blue red_sid blue_dt4_sid blue_dt6_sid
  local tag=$1
  shift
  local host=$1 rd_red=$2 rd_blue=$3 red=$4 b4=$5 b6=$6
  local file="$ARTIFACT_DIR/status-$tag.json"
  rbgp_host "$host" vrf --json >"$file" || fail "rbgp vrf --json failed ($tag)"
  jq -e --arg rdred "$rd_red" --arg rdblue "$rd_blue" \
    --arg red "$red" --arg b4 "$b4" --arg b6 "$b6" '
    length == 2 and
    any(.[]; .name == "red" and .table_id == 10 and .rd == $rdred and
        .sids == [$red] and .ready == true and .reason == "" and
        .announced_routes == 2 and .imported_routes == 2 and
        .installed_routes == 2 and .waiting_routes == 0 and .rejected_routes == 0 and
        .waiting_reasons == {} and .rejected_reasons == {}) and
    any(.[]; .name == "blue" and .table_id == 11 and .rd == $rdblue and
        .sids == [$b4, $b6] and .ready == true and .reason == "" and
        .announced_routes == 2 and .imported_routes == 2 and
        .installed_routes == 2 and .waiting_routes == 0 and .rejected_routes == 0 and
        .waiting_reasons == {} and .rejected_reasons == {})
  ' "$file" >/dev/null || { cat "$file" >&2; fail "VRF status mismatch ($tag)"; }
}

host_route_lines() { # host family table
  local host=$1 family=$2 table=$3
  if [ "$family" = v4 ]; then
    timeout 10 docker exec "$host" ip -o route show table "$table" 2>/dev/null
  else
    timeout 10 docker exec "$host" ip -o -6 route show table "$table" 2>/dev/null
  fi
}

host_route_absent() { # host family table dest
  route_listing_absent "$4" host_route_lines "$1" "$2" "$3"
}

import_route_ok_host() { # host family table dest sid encap(reduced|full)
  local host=$1 family=$2 table=$3 dest=$4 sid=$5 encap=$6 out line
  out=$(host_route_lines "$host" "$family" "$table") || return 1
  line=$(printf '%s\n' "$out" | awk -v d="$dest" '$1 == d')
  [ "$(printf '%s\n' "$line" | grep -c '[^[:space:]]')" -eq 1 ] || return 1
  line=$(printf '%s\n' "$line" | tr -s '[:space:]' ' ')
  if [ "$encap" = "full" ]; then
    printf '%s\n' "$line" | grep -qF "encap seg6 mode encap segs 1 [ $sid ] dev eth0" || return 1
  else
    printf '%s\n' "$line" | grep -qF "encap seg6 mode encap.red segs 1 [ $sid ] dev eth0" || return 1
  fi
  printf '%s\n' "$line" | grep -qF "proto 197" || return 1
  printf '%s\n' "$line" | grep -qE "metric ${SID_METRIC}( |$)" || return 1
}

frr_route_ok_host() { # host family table dest sid encap(reduced|full)
  local host=$1 family=$2 table=$3 dest=$4 sid=$5 encap=$6 out line
  out=$(host_route_lines "$host" "$family" "$table") || return 1
  line=$(printf '%s\n' "$out" | awk -v d="$dest" '$1 == d')
  [ "$(printf '%s\n' "$line" | grep -c '[^[:space:]]')" -eq 1 ] || return 1
  if [ "$encap" = "full" ]; then
    printf '%s\n' "$line" | grep -qE 'encap seg6 mode encap ' || return 1
    if printf '%s\n' "$line" | grep -qF 'encap.red'; then
      return 1
    fi
  else
    printf '%s\n' "$line" | grep -qF 'encap seg6 mode encap.red' || return 1
  fi
  printf '%s\n' "$line" | grep -qF "$sid" || return 1
  printf '%s\n' "$line" | grep -qF 'proto bgp' || return 1
}

sid_route_ok_host() { # host sid action table
  local host=$1 sid=$2 action=$3 table=$4 out normalized
  out=$(timeout 10 docker exec "$host" ip -6 route show "$sid/128" 2>/dev/null) || return 1
  [ "$(printf '%s\n' "$out" | grep -c '[^[:space:]]')" -eq 1 ] || return 1
  normalized=$(printf '%s\n' "$out" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//')
  printf '%s\n' "$normalized" | grep -qxE \
    "${sid}(/128)? encap seg6local action ${action} vrftable ${table} dev eth0 proto 197 metric ${SID_METRIC}( pref medium)?" \
    || return 1
}

assert_pe_sids() { # tag host red blue4 blue6
  local tag=$1 host=$2 red=$3 b4=$4 b6=$5
  sid_route_ok_host "$host" "$red" End.DT46 10 \
    || fail "$tag: red End.DT46 /128 route mismatch ($red)"
  sid_route_ok_host "$host" "$b4" End.DT4 11 \
    || fail "$tag: blue End.DT4 /128 route mismatch ($b4)"
  sid_route_ok_host "$host" "$b6" End.DT6 11 \
    || fail "$tag: blue End.DT6 /128 route mismatch ($b6)"
  timeout 10 docker exec "$host" ip -6 route show >"$ARTIFACT_DIR/rb-ipv6-routes-$tag.txt"
}

pe1_imports_ok() { # encap
  local encap=$1
  import_route_ok_host "$PE1" v4 10 "$FRR_V4" "$PEER_RED_DT4" "$encap" &&
  import_route_ok_host "$PE1" v6 10 "$FRR_V6" "$PEER_RED_DT6" "$encap" &&
  import_route_ok_host "$PE1" v4 11 "$FRR_V4" "$PEER_BLUE_DT4" "$encap" &&
  import_route_ok_host "$PE1" v6 11 "$FRR_V6" "$PEER_BLUE_DT6" "$encap"
}

assert_pe1_imports() { # tag encap
  local tag=$1 encap=$2
  pe1_imports_ok "$encap" || fail "$tag: PE1 imported VRF encap routes are not the exact $encap shapes"
  host_route_lines "$PE1" v4 10 >"$ARTIFACT_DIR/rb-table10-v4-$tag.txt"
  host_route_lines "$PE1" v6 10 >"$ARTIFACT_DIR/rb-table10-v6-$tag.txt"
  host_route_lines "$PE1" v4 11 >"$ARTIFACT_DIR/rb-table11-v4-$tag.txt"
  host_route_lines "$PE1" v6 11 >"$ARTIFACT_DIR/rb-table11-v6-$tag.txt"
}

frr_vpn_ok_for_pe1() {
  timeout 10 docker exec "$FRR" vtysh -c 'show bgp ipv4 vpn json' 2>/dev/null \
    | jq -e '
      .routes.routeDistinguishers as $r |
      (($r["65001:10"]["10.10.10.0/24"] // []) | any(.[]; .valid == true and .stale != true)) and
      (($r["65001:11"]["10.10.10.0/24"] // []) | any(.[]; .valid == true and .stale != true))
    ' >/dev/null 2>&1 || return 1
  timeout 10 docker exec "$FRR" vtysh -c 'show bgp ipv6 vpn json' 2>/dev/null \
    | jq -e '
      .routes.routeDistinguishers as $r |
      (($r["65001:10"]["fd10:10::/64"] // []) | any(.[]; .valid == true and .stale != true)) and
      (($r["65001:11"]["fd10:10::/64"] // []) | any(.[]; .valid == true and .stale != true))
    ' >/dev/null 2>&1 || return 1
}

frr_receives_pe1_ok() { # encap
  local encap=$1
  frr_vpn_ok_for_pe1 || return 1
  frr_route_ok_host "$FRR" v4 10 "$RB_V4" "$PE1_SID_RED" "$encap" || return 1
  frr_route_ok_host "$FRR" v6 10 "$RB_V6" "$PE1_SID_RED" "$encap" || return 1
  frr_route_ok_host "$FRR" v4 11 "$RB_V4" "$PE1_SID_BLUE_DT4" "$encap" || return 1
  frr_route_ok_host "$FRR" v6 11 "$RB_V6" "$PE1_SID_BLUE_DT6" "$encap" || return 1
}

pe2_imports_ok() { # encap
  local encap=$1
  import_route_ok_host "$PE2" v4 10 "$RB_V4" "$PE1_SID_RED" "$encap" &&
  import_route_ok_host "$PE2" v6 10 "$RB_V6" "$PE1_SID_RED" "$encap" &&
  import_route_ok_host "$PE2" v4 11 "$RB_V4" "$PE1_SID_BLUE_DT4" "$encap" &&
  import_route_ok_host "$PE2" v6 11 "$RB_V6" "$PE1_SID_BLUE_DT6" "$encap"
}

frr_sids_ready_mode() { # behavior classic|usid sid_mode per_vrf|per_af tag
  local behavior=$1 sid_mode=$2 tag=$3
  local file="$ARTIFACT_DIR/frr-sids-$tag.json"
  timeout 10 docker exec "$FRR" vtysh -c 'show segment-routing srv6 locator loc1 sid json' \
    >"$file" 2>/dev/null || return 1
  if [ "$sid_mode" = "per_vrf" ]; then
    local bh="End.DT46"
    [ "$behavior" = "usid" ] && bh="uDT46"
    jq -e --arg bh "$bh" '
      length == 2 and
      any(to_entries[]; .key == "fd00:2:2:1::" and .value.behavior == $bh and
          .value.context.vrfName == "red" and .value.context.table == 10) and
      any(to_entries[]; .key == "fd00:2:2:2::" and .value.behavior == $bh and
          .value.context.vrfName == "blue" and .value.context.table == 11)
    ' "$file" >/dev/null || return 1
    frr_sid_route_ok fd00:2:2:1:: 10 || return 1
    frr_sid_route_ok fd00:2:2:2:: 11 || return 1
  else
    jq -e '
      length == 4 and
      any(to_entries[]; .key == "fd00:2:2:1::" and .value.behavior == "uDT4" and
          .value.context.vrfName == "red" and .value.context.table == 10) and
      any(to_entries[]; .key == "fd00:2:2:2::" and .value.behavior == "uDT6" and
          .value.context.vrfName == "red" and .value.context.table == 10) and
      any(to_entries[]; .key == "fd00:2:2:3::" and .value.behavior == "uDT4" and
          .value.context.vrfName == "blue" and .value.context.table == 11) and
      any(to_entries[]; .key == "fd00:2:2:4::" and .value.behavior == "uDT6" and
          .value.context.vrfName == "blue" and .value.context.table == 11)
    ' "$file" >/dev/null || return 1
    frr_peraf_sid_routes_ok || return 1
  fi
}

frr_peraf_sid_routes_ok() {
  local spec sid want out norm
  for spec in \
    'fd00:2:2:1::|End.DT4 vrftable 10' \
    'fd00:2:2:2::|End.DT6 table 10' \
    'fd00:2:2:3::|End.DT4 vrftable 11' \
    'fd00:2:2:4::|End.DT6 table 11'; do
    sid=${spec%%|*}
    want=${spec#*|}
    out=$(timeout 10 docker exec "$FRR" ip -6 route show "$sid/128" 2>/dev/null) || return 1
    [ "$(printf '%s\n' "$out" | grep -c '[^[:space:]]')" -eq 1 ] || return 1
    norm=$(printf '%s\n' "$out" | tr -s '[:space:]' ' ')
    printf '%s\n' "$norm" | grep -qF "encap seg6local action $want dev" || return 1
  done
}

frr_start() { # config path host
  local cfg=$1
  timeout 15 docker cp "$cfg" "$FRR:/etc/frr/frr.conf" \
    || fail "could not copy FRR config $cfg"
  timeout 15 docker exec "$FRR" sh -ec '
    touch /etc/frr/vtysh.conf
    mkdir -p /var/run/frr /var/log/frr
    chown -R frr:frr /etc/frr /var/run/frr /var/log/frr
    chmod 644 /etc/frr/frr.conf /etc/frr/daemons
    chmod 775 /var/run/frr
  '
  timeout 15 docker exec "$FRR" vtysh -C -f /etc/frr/frr.conf \
    || fail "FRR rejected config $cfg"
  timeout 10 docker exec "$FRR" /usr/lib/frr/bgpd --version \
    >"$ARTIFACT_DIR/$SCENARIO-$ENCAP-frr-version.txt" 2>&1 || true
  grep -Eq '^bgpd version (10\.7\.1(_git)?|10\.8(\.[0-9]+)?(_git|-dev|-rc[0-9]+)?)$' "$ARTIFACT_DIR/$SCENARIO-$ENCAP-frr-version.txt" \
    || fail "FRR bgpd version is not 10.7.1 or 10.8"
  timeout 15 docker exec "$FRR" /usr/lib/frr/frrinit.sh start \
    || fail "FRR failed to start"
  wait_for 20 "FRR vtysh ready ($SCENARIO $ENCAP)" frr_ready
}

ping_host() { # host netns family src dst
  local host=$1 ns=$2 fam=$3 src=$4 dst=$5
  case "$fam" in
    v4) timeout 6 docker exec "$host" ip netns exec "$ns" ping -c 1 -W 2 -I "$src" "$dst" >/dev/null 2>&1 ;;
    v6) timeout 6 docker exec "$host" ip netns exec "$ns" ping -6 -c 1 -W 2 -I "$src" "$dst" >/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}

ping_pair() { # host_a host_b
  local a=$1 b=$2
  ping_host "$a" red-host v4 10.10.10.1 10.20.20.1 &&
  ping_host "$a" red-host v6 fd10:10::1 fd10:20::1 &&
  ping_host "$a" blue-host v4 10.10.10.2 10.20.20.2 &&
  ping_host "$a" blue-host v6 fd10:10::2 fd10:20::2 &&
  ping_host "$b" red-host v4 10.20.20.1 10.10.10.1 &&
  ping_host "$b" red-host v6 fd10:20::1 fd10:10::1 &&
  ping_host "$b" blue-host v4 10.20.20.2 10.10.10.2 &&
  ping_host "$b" blue-host v6 fd10:20::2 fd10:10::2
}

capture_start_on() { # host name
  local host=$1 name=$2
  timeout 20 docker exec "$host" sh -ec '
    name=$1
    rm -f "/artifacts/$name.pcap" "/artifacts/$name.pid" "/artifacts/$name.tcpdump.log"
    tcpdump -Z root -i eth0 --immediate-mode -s0 -n -e -vv -U \
      -w "/artifacts/$name.pcap" "ip6" >"/artifacts/$name.tcpdump.log" 2>&1 </dev/null &
    echo $! >"/artifacts/$name.pid"
  ' sh "$name"
  local i=0
  while [ "$i" -lt 60 ]; do
    if timeout 5 docker exec "$host" test -s "/artifacts/$name.pid" \
      && timeout 5 docker exec "$host" test -e "/artifacts/$name.pcap"; then
      sleep 0.3
      return 0
    fi
    sleep 0.1
    i=$((i + 1))
  done
  fail "capture $name did not start on $host"
}

capture_stop_on() { # host name
  local host=$1 name=$2
  timeout 15 docker exec "$host" sh -ec '
    name=$1
    p=$(cat "/artifacts/$name.pid" 2>/dev/null || true)
    if [ -n "$p" ]; then
      kill -INT "$p" 2>/dev/null || true
      i=0
      while kill -0 "$p" 2>/dev/null && [ "$i" -lt 30 ]; do
        sleep 0.1
        i=$((i + 1))
      done
    fi
  ' sh "$name"
  [ -s "$ARTIFACT_DIR/$name.pcap" ] || fail "capture $name is empty"
}

decode_tcpdump() { # host name
  local host=$1 name=$2
  timeout 30 docker exec "$host" tcpdump -nn -e -vv -r "/artifacts/$name.pcap" \
    >"$ARTIFACT_DIR/$name.tcpdump.txt" 2>"$ARTIFACT_DIR/$name.tcpdump.err" \
    || fail "could not decode capture $name with tcpdump"
  [ -s "$ARTIFACT_DIR/$name.tcpdump.txt" ] || fail "tcpdump decode of $name is empty"
}

decode_tshark_bgp() { # host name
  local host=$1 name=$2
  timeout 60 docker exec "$host" tshark -r "/artifacts/$name.pcap" -n -Y bgp -V \
    >"$ARTIFACT_DIR/$name.tshark.txt" 2>"$ARTIFACT_DIR/$name.tshark.err" \
    || fail "could not decode capture $name with tshark"
  [ -s "$ARTIFACT_DIR/$name.tshark.txt" ] || fail "tshark decode of $name has no BGP packets"
}

assert_tshark_fixed() { # file pattern
  local file=$1 pattern=$2
  grep -qF -- "$pattern" "$file" \
    || fail "BGP decode $(basename "$file") missing expected: $pattern"
}

assert_tshark_absent() { # file pattern
  local file=$1 pattern=$2
  if grep -qF -- "$pattern" "$file"; then
    fail "BGP decode $(basename "$file") has unexpected: $pattern"
  else
    [[ $? == 1 ]] || fail "could not check BGP decode $file"
  fi
}

assert_bgp_rustbgpd() { # file base block offset
  local file=$1 base=$2 block=$3 offset=$4
  assert_tshark_fixed "$file" "SRv6 SID Value: $base"
  assert_tshark_fixed "$file" "SRv6 Endpoint Behavior: End.DT46 (0x0014)"
  assert_tshark_fixed "$file" "SRv6 Endpoint Behavior: End.DT4 (0x0013)"
  assert_tshark_fixed "$file" "SRv6 Endpoint Behavior: End.DT6 (0x0012)"
  assert_tshark_fixed "$file" "Locator Block Length: $block"
  assert_tshark_fixed "$file" "Locator Node Length: 16"
  assert_tshark_fixed "$file" "Function Length: 16"
  assert_tshark_fixed "$file" "Argument Length: 0"
  assert_tshark_fixed "$file" "Transposition Length: 16"
  assert_tshark_fixed "$file" "Transposition Offset: $offset"
  assert_tshark_fixed "$file" "Label Stack: 160 (bottom)"
  assert_tshark_fixed "$file" "Label Stack: 176 (bottom)"
  assert_tshark_fixed "$file" "Label Stack: 192 (bottom)"
}

assert_bgp_frr_classic() { # file
  local file=$1
  assert_tshark_fixed "$file" "SRv6 SID Value: fd00:2:2::"
  assert_tshark_fixed "$file" "SRv6 Endpoint Behavior: End.DT46 (0x0014)"
  assert_tshark_fixed "$file" "Label Stack: 16 (bottom)"
  assert_tshark_fixed "$file" "Label Stack: 32 (bottom)"
  assert_tshark_absent "$file" "with NEXT-CSID"
}

assert_bgp_frr_usid_per_vrf() { # file
  local file=$1
  assert_tshark_fixed "$file" "SRv6 SID Value: fd00:2:2::"
  assert_tshark_fixed "$file" "SRv6 Endpoint Behavior: End.DT46 with NEXT-CSID (0x0040)"
  assert_tshark_fixed "$file" "Label Stack: 16 (bottom)"
  assert_tshark_fixed "$file" "Label Stack: 32 (bottom)"
  assert_tshark_absent "$file" "0x003f"
  assert_tshark_absent "$file" "0x003e"
}

assert_bgp_frr_usid_per_af() { # file
  local file=$1
  assert_tshark_fixed "$file" "SRv6 SID Value: fd00:2:2::"
  assert_tshark_fixed "$file" "SRv6 Endpoint Behavior: End.DT4 with NEXT-CSID (0x003f)"
  assert_tshark_fixed "$file" "SRv6 Endpoint Behavior: End.DT6 with NEXT-CSID (0x003e)"
  assert_tshark_fixed "$file" "Label Stack: 16 (bottom)"
  assert_tshark_fixed "$file" "Label Stack: 32 (bottom)"
  assert_tshark_fixed "$file" "Label Stack: 48 (bottom)"
  assert_tshark_fixed "$file" "Label Stack: 64 (bottom)"
  assert_tshark_absent "$file" "0x0040"
}

assert_local_vpn_pe() { # tag host nh v4 v6 rd_red rd_blue rt_red rt_blue base block offset
  local tag=$1 host=$2 nh=$3 p4=$4 p6=$5 rdred=$6 rdblue=$7 rtred=$8 rtblue=$9
  local base=${10} block=${11} offset=${12}
  local v4="$ARTIFACT_DIR/local-vpnv4-$tag.json" v6="$ARTIFACT_DIR/local-vpnv6-$tag.json"
  rbgp_host "$host" rib vpn -a vpnv4 --json >"$v4" || fail "rbgp rib vpn v4 failed ($tag)"
  rbgp_host "$host" rib vpn -a vpnv6 --json >"$v6" || fail "rbgp rib vpn v6 failed ($tag)"
  jq -e --arg nh "$nh" --arg p "$p4" --arg rdred "$rdred" --arg rdblue "$rdblue" \
    --arg rtred "RT:$rtred" --arg rtblue "RT:$rtblue" --arg base "$base" \
    --argjson block "$block" --argjson offset "$offset" '
    map(select(.peer_address == "0.0.0.0")) as $l |
    ($l | length) == 2 and
    any($l[]; .afi_safi == "l3vpn_ipv4_unicast" and .route_distinguisher == $rdred and
      .prefix == $p and .labels == [160] and .next_hop == $nh and
      ((.extended_communities // []) | index($rtred)) != null and
      .prefix_sid.flags == 192 and .prefix_sid.services[0].tlv_type == 5 and
      .prefix_sid.services[0].sids[0].sid_value == $base and
      .prefix_sid.services[0].sids[0].endpoint_behavior == 20 and
      .prefix_sid.services[0].sids[0].flags == 0 and
      .prefix_sid.services[0].sids[0].structures[0] ==
        {locator_block_length:$block, locator_node_length:16, function_length:16,
         argument_length:0, transposition_length:16, transposition_offset:$offset}) and
    any($l[]; .afi_safi == "l3vpn_ipv4_unicast" and .route_distinguisher == $rdblue and
      .prefix == $p and .labels == [176] and .next_hop == $nh and
      ((.extended_communities // []) | index($rtblue)) != null and
      .prefix_sid.flags == 192 and .prefix_sid.services[0].tlv_type == 5 and
      .prefix_sid.services[0].sids[0].sid_value == $base and
      .prefix_sid.services[0].sids[0].endpoint_behavior == 19 and
      .prefix_sid.services[0].sids[0].flags == 0 and
      .prefix_sid.services[0].sids[0].structures[0] ==
        {locator_block_length:$block, locator_node_length:16, function_length:16,
         argument_length:0, transposition_length:16, transposition_offset:$offset})
  ' "$v4" >/dev/null || { cat "$v4" >&2; fail "local VPNv4 RIB mismatch ($tag)"; }
  jq -e --arg nh "$nh" --arg p "$p6" --arg rdred "$rdred" --arg rdblue "$rdblue" \
    --arg rtred "RT:$rtred" --arg rtblue "RT:$rtblue" --arg base "$base" \
    --argjson block "$block" --argjson offset "$offset" '
    map(select(.peer_address == "0.0.0.0")) as $l |
    ($l | length) == 2 and
    any($l[]; .afi_safi == "l3vpn_ipv6_unicast" and .route_distinguisher == $rdred and
      .prefix == $p and .labels == [160] and .next_hop == $nh and
      ((.extended_communities // []) | index($rtred)) != null and
      .prefix_sid.flags == 192 and .prefix_sid.services[0].tlv_type == 5 and
      .prefix_sid.services[0].sids[0].sid_value == $base and
      .prefix_sid.services[0].sids[0].endpoint_behavior == 20 and
      .prefix_sid.services[0].sids[0].flags == 0 and
      .prefix_sid.services[0].sids[0].structures[0] ==
        {locator_block_length:$block, locator_node_length:16, function_length:16,
         argument_length:0, transposition_length:16, transposition_offset:$offset}) and
    any($l[]; .afi_safi == "l3vpn_ipv6_unicast" and .route_distinguisher == $rdblue and
      .prefix == $p and .labels == [192] and .next_hop == $nh and
      ((.extended_communities // []) | index($rtblue)) != null and
      .prefix_sid.flags == 192 and .prefix_sid.services[0].tlv_type == 5 and
      .prefix_sid.services[0].sids[0].sid_value == $base and
      .prefix_sid.services[0].sids[0].endpoint_behavior == 18 and
      .prefix_sid.services[0].sids[0].flags == 0 and
      .prefix_sid.services[0].sids[0].structures[0] ==
        {locator_block_length:$block, locator_node_length:16, function_length:16,
         argument_length:0, transposition_length:16, transposition_offset:$offset})
  ' "$v6" >/dev/null || { cat "$v6" >&2; fail "local VPNv6 RIB mismatch ($tag)"; }
  pass "$tag: exact local VPNv4/VPNv6 Prefix-SID structures, SIDs and labels"
}

assert_data_capture() { # name host encap
  local name=$1 host=$2 encap=$3 file="$ARTIFACT_DIR/$1.tcpdump.txt"
  local sid pat
  decode_tcpdump "$host" "$name"
  for sid in "${OWN_SIDS[@]}" "${PEER_SIDS[@]}"; do
    grep -qF -- "> $sid" "$file" \
      || fail "data capture $name missing outer IPv6 DA $sid"
  done
  while IFS= read -r pat; do
    [ -n "$pat" ] || continue
    grep -qE -- "$pat" "$file" \
      || fail "data capture $name missing expected packet: $pat"
  done <<'PATTERNS'
10\.20\.20\.1 > 10\.10\.10\.1:.*ICMP.*echo request
10\.10\.10\.1 > 10\.20\.20\.1:.*ICMP.*echo reply
10\.10\.10\.1 > 10\.20\.20\.1:.*ICMP.*echo request
10\.20\.20\.1 > 10\.10\.10\.1:.*ICMP.*echo reply
fd10:20::1 > fd10:10::1:.*ICMP6.*echo request
fd10:10::1 > fd10:20::1:.*ICMP6.*echo reply
fd10:10::1 > fd10:20::1:.*ICMP6.*echo request
fd10:20::1 > fd10:10::1:.*ICMP6.*echo reply
10\.20\.20\.2 > 10\.10\.10\.2:.*ICMP.*echo request
10\.10\.10\.2 > 10\.20\.20\.2:.*ICMP.*echo reply
10\.10\.10\.2 > 10\.20\.20\.2:.*ICMP.*echo request
10\.20\.20\.2 > 10\.10\.10\.2:.*ICMP.*echo reply
fd10:20::2 > fd10:10::2:.*ICMP6.*echo request
fd10:10::2 > fd10:20::2:.*ICMP6.*echo reply
fd10:10::2 > fd10:20::2:.*ICMP6.*echo request
fd10:20::2 > fd10:10::2:.*ICMP6.*echo reply
PATTERNS
  if [ "$encap" = "full" ]; then
    grep -qF -- "[0]$PEER_RED_DT4" "$file" \
      || fail "full data capture $name missing SRH segment toward peer red SID"
    grep -qF -- "[0]$PE1_SID_RED" "$file" \
      || fail "full data capture $name missing SRH segment toward PE1 red SID"
    grep -qE -- 'next-header Routing \(43\)' "$file" \
      || fail "full data capture $name lacks an IPv6 Routing header"
  else
    if grep -qF -- 'RT6' "$file"; then
      fail "reduced data capture $name contains an SRH"
    fi
    grep -qF -- 'next-header IPIP (4)' "$file" \
      || fail "reduced data capture $name lacks IPIP encapsulation"
  fi
  pass "$name: outer IPv6 DA, inner ICMP v4/v6 both ways and $encap packet shape proven"
}

frr_set_network() { # vrf af action(network|no) prefix
  local vrf=$1 af=$2 action=$3 prefix=$4 cmd
  if [ "$action" = "no" ]; then
    cmd="no network $prefix"
  else
    cmd="network $prefix"
  fi
  timeout 10 docker exec "$FRR" vtysh -c 'configure terminal' \
    -c "router bgp 65001 vrf $vrf" \
    -c "address-family $af unicast" \
    -c "$cmd" >/dev/null || fail "FRR vtysh failed: $cmd"
}

peer_sees_extra_pe1() { # encap
  local encap=$1
  if [ -n "$FRR" ]; then
    frr_vpn_present ipv4 65001:10 "$EXTRA_RB_V4" &&
    frr_vpn_present ipv6 65001:10 "$EXTRA_RB_V6" &&
    frr_route_ok_host "$FRR" v4 10 "$EXTRA_RB_V4" "$PE1_SID_RED" "$encap" &&
    frr_route_ok_host "$FRR" v6 10 "$EXTRA_RB_V6" "$PE1_SID_RED" "$encap"
  else
    import_route_ok_host "$PE2" v4 10 "$EXTRA_RB_V4" "$PE1_SID_RED" "$encap" &&
    import_route_ok_host "$PE2" v6 10 "$EXTRA_RB_V6" "$PE1_SID_RED" "$encap"
  fi
}

peer_lacks_extra_pe1() {
  if [ -n "$FRR" ]; then
    frr_vpn_absent ipv4 65001:10 "$EXTRA_RB_V4" &&
    frr_vpn_absent ipv6 65001:10 "$EXTRA_RB_V6" &&
    host_route_absent "$FRR" v4 10 "$EXTRA_RB_V4" &&
    host_route_absent "$FRR" v6 10 "$EXTRA_RB_V6"
  else
    host_route_absent "$PE2" v4 10 "$EXTRA_RB_V4" &&
    host_route_absent "$PE2" v6 10 "$EXTRA_RB_V6"
  fi
}

pe1_peer_red_ok() { # encap
  local encap=$1
  import_route_ok_host "$PE1" v4 10 "$FRR_V4" "$PEER_RED_DT4" "$encap" &&
  import_route_ok_host "$PE1" v6 10 "$FRR_V6" "$PEER_RED_DT6" "$encap"
}

pe1_peer_red_absent() {
  host_route_absent "$PE1" v4 10 "$FRR_V4" &&
  host_route_absent "$PE1" v6 10 "$FRR_V6"
}

withdraw_recover_test() { # tag peer_host encap
  local tag=$1 peer=$2 encap=$3
  timeout 15 docker exec "$PE1" sh -ec '
    ip addr add 10.10.30.254/24 dev pe-r
    ip -6 addr add fd10:30::254/64 dev pe-r nodad
    ip netns exec red-host ip addr add 10.10.30.1/24 dev host-r
    ip netns exec red-host ip -6 addr add fd10:30::1/64 dev host-r nodad
  ' || fail "$tag: could not add PE1 extra red prefix"
  wait_for 35 "$tag peer imports PE1 extra red prefix" peer_sees_extra_pe1 "$encap"
  ping_host "$peer" red-host v4 10.20.20.1 "$EXTRA_RB_HOST_V4" \
    || fail "$tag: peer cannot ping PE1 extra IPv4 prefix"
  ping_host "$peer" red-host v6 fd10:20::1 "$EXTRA_RB_HOST_V6" \
    || fail "$tag: peer cannot ping PE1 extra IPv6 prefix"
  timeout 15 docker exec "$PE1" sh -ec '
    ip addr del 10.10.30.254/24 dev pe-r
    ip -6 addr del fd10:30::254/64 dev pe-r
    ip netns exec red-host ip addr del 10.10.30.1/24 dev host-r
    ip netns exec red-host ip -6 addr del fd10:30::1/64 dev host-r
  ' || fail "$tag: could not remove PE1 extra red prefix"
  wait_for 25 "$tag peer withdraws PE1 extra red prefix" peer_lacks_extra_pe1
  if ! ping_unanswered "$peer" red-host v4 10.20.20.1 "$EXTRA_RB_HOST_V4"; then
    fail "$tag: IPv4 expected an unanswered ping  after PE1 withdrawal"
  fi
  if ! ping_unanswered "$peer" red-host v6 fd10:20::1 "$EXTRA_RB_HOST_V6"; then
    fail "$tag: IPv6 expected an unanswered ping  after PE1 withdrawal"
  fi
  timeout 15 docker exec "$PE1" sh -ec '
    ip addr add 10.10.30.254/24 dev pe-r
    ip -6 addr add fd10:30::254/64 dev pe-r nodad
    ip netns exec red-host ip addr add 10.10.30.1/24 dev host-r
    ip netns exec red-host ip -6 addr add fd10:30::1/64 dev host-r nodad
  ' || fail "$tag: could not restore PE1 extra red prefix"
  wait_for 35 "$tag peer recovers PE1 extra red prefix" peer_sees_extra_pe1 "$encap"
  ping_host "$peer" red-host v4 10.20.20.1 "$EXTRA_RB_HOST_V4" \
    || fail "$tag: peer cannot ping restored PE1 extra IPv4 prefix"
  ping_host "$peer" red-host v6 fd10:20::1 "$EXTRA_RB_HOST_V6" \
    || fail "$tag: peer cannot ping restored PE1 extra IPv6 prefix"
  pass "$tag: rustbgpd withdraw/recover propagated to peer with kernel routes and pings"

  if [ -n "$FRR" ]; then
    frr_set_network red ipv4 no "$FRR_V4"
    frr_set_network red ipv6 no "$FRR_V6"
  else
    timeout 15 docker exec "$PE2" sh -ec '
      ip addr del 10.20.20.254/24 dev pe-r
      ip -6 addr del fd10:20::254/64 dev pe-r
    ' || fail "$tag: could not withdraw peer red prefix"
  fi
  wait_for 30 "$tag PE1 withdraws peer red routes" pe1_peer_red_absent
  if ! ping_unanswered "$PE1" red-host v4 10.10.10.1 10.20.20.1; then
    fail "$tag: IPv4 expected an unanswered ping to peer  after peer withdrawal"
  fi
  if ! ping_unanswered "$PE1" red-host v6 fd10:10::1 fd10:20::1; then
    fail "$tag: IPv6 expected an unanswered ping to peer  after peer withdrawal"
  fi
  if [ -n "$FRR" ]; then
    frr_set_network red ipv4 yes "$FRR_V4"
    frr_set_network red ipv6 yes "$FRR_V6"
  else
    timeout 15 docker exec "$PE2" sh -ec '
      ip addr add 10.20.20.254/24 dev pe-r
      ip -6 addr add fd10:20::254/64 dev pe-r nodad
    ' || fail "$tag: could not restore peer red prefix"
  fi
  wait_for 35 "$tag PE1 recovers peer red routes" pe1_peer_red_ok "$encap"
  ping_host "$PE1" red-host v4 10.10.10.1 10.20.20.1 \
    || fail "$tag: IPv4 ping to peer fails after recovery"
  ping_host "$PE1" red-host v6 fd10:10::1 fd10:20::1 \
    || fail "$tag: IPv6 ping after recovery fails"
  pass "$tag: peer withdraw/recover propagated to rustbgpd with kernel routes and pings"
}

run_frr_mode() { # scenario behavior classic|usid sid_mode per_vrf|per_af block(omit|32) encap
  local scenario=$1 behavior=$2 sid_mode=$3 block_spec=$4 encap=$5
  local tag="$scenario-$encap"
  SCENARIO=$scenario
  ENCAP=$encap
  PE1="${RUN_ID}-${scenario}-${encap}-pe1"
  FRR="${RUN_ID}-${scenario}-${encap}-frr"
  PE2=""
  PE1_SID_RED="fd00:1:1:a::"
  PE1_SID_BLUE_DT4="fd00:1:1:b::"
  PE1_SID_BLUE_DT6="fd00:1:1:c::"
  PE1_BASE="fd00:1:1::"
  PE1_BLOCK=32
  PE1_OFFSET=48
  if [ "$sid_mode" = "per_af" ]; then
    PEER_RED_DT4="fd00:2:2:1::"
    PEER_RED_DT6="fd00:2:2:2::"
    PEER_BLUE_DT4="fd00:2:2:3::"
    PEER_BLUE_DT6="fd00:2:2:4::"
  else
    PEER_RED_DT4="fd00:2:2:1::"
    PEER_RED_DT6="fd00:2:2:1::"
    PEER_BLUE_DT4="fd00:2:2:2::"
    PEER_BLUE_DT6="fd00:2:2:2::"
  fi
  OWN_SIDS=("$PE1_SID_RED" "$PE1_SID_BLUE_DT4" "$PE1_SID_BLUE_DT6")
  PEER_SIDS=("$PEER_RED_DT4" "$PEER_RED_DT6" "$PEER_BLUE_DT4" "$PEER_BLUE_DT6")
  local block_arg=""
  [ "$block_spec" = "32" ] && block_arg="32"
  local pe1_cfg="$USID_CONFIG_DIR/$tag-pe1.toml"
  local frr_cfg="$USID_CONFIG_DIR/$tag-frr.conf"
  local bgp_cap="bgp-$tag"

  printf -- '--- scenario %s (%s, FRR %s %s) ---\n' "$tag" "$encap" "$behavior" "$sid_mode"
  create_rb_container "$PE1"
  create_frr_container "$FRR"
  setup_pe_net "$PE1" "$RB_UNDERLAY" "$RB_LOOP" "$FRR_LOOP" "$FRR_UNDERLAY" \
    fd00:2:2::/48 10
  setup_pe_net "$FRR" "$FRR_UNDERLAY" "$FRR_LOOP" "$RB_LOOP" "$RB_UNDERLAY" \
    fd00:1:1::/48 20
  write_rb_config "$pe1_cfg" 1 fd00:1:1::/48 "$block_arg" "$encap"
  write_frr_config "$frr_cfg" "$behavior" "$sid_mode" "$encap"
  timeout 15 docker exec "$PE1" /usr/local/bin/rustbgpd --check --strict \
    "/artifacts/configs/$tag-pe1.toml" \
    || fail "$tag: rustbgpd rejected config"

  capture_start_on "$PE1" "$bgp_cap"
  frr_start "$frr_cfg"
  rb_daemon_start "$PE1" "$tag-pe1" "/artifacts/configs/$tag-pe1.toml"
  wait_for 30 "PE1 VRF status ready ($tag)" status_ok_host \
    "$PE1" 65001:10 65001:11 "$PE1_SID_RED" "$PE1_SID_BLUE_DT4" "$PE1_SID_BLUE_DT6"
  wait_for 25 "BGP session established ($tag)" neighbor_ok_host "$PE1" "$FRR_LOOP"
  wait_for 30 "FRR SIDs and routes ($tag)" frr_sids_ready_mode "$behavior" "$sid_mode" "$tag"
  wait_for 45 "PE1 imports FRR routes ($tag)" pe1_imports_ok "$encap"
  wait_for 45 "FRR imports PE1 routes ($tag)" frr_receives_pe1_ok "$encap"
  assert_status_host "$tag" "$PE1" 65001:10 65001:11 \
    "$PE1_SID_RED" "$PE1_SID_BLUE_DT4" "$PE1_SID_BLUE_DT6"
  assert_pe_sids "$tag" "$PE1" "$PE1_SID_RED" "$PE1_SID_BLUE_DT4" "$PE1_SID_BLUE_DT6"
  assert_pe1_imports "$tag" "$encap"
  assert_local_vpn_pe "$tag-pe1" "$PE1" "$RB_LOOP" "$RB_V4" "$RB_V6" \
    65001:10 65001:11 65001:10 65001:11 "$PE1_BASE" 32 48
  sleep 0.5
  capture_stop_on "$PE1" "$bgp_cap"
  decode_tshark_bgp "$PE1" "$bgp_cap"
  local bgp_file="$ARTIFACT_DIR/$bgp_cap.tshark.txt"
  if [ "$sid_mode" = "per_af" ]; then
    assert_bgp_rustbgpd "$bgp_file" "$PE1_BASE" "$PE1_BLOCK" "$PE1_OFFSET"
    assert_bgp_frr_usid_per_af "$bgp_file"
    pass "$tag: captured FRR per-AF NEXT-CSID 63/62 and rustbgpd classic 18/19/20"
    pass "$tag: rustbgpd imported FRR per-AF 63/62 SIDs into exact /128 encap rows"
    usid_scenario_teardown
    return 0
  fi

  wait_for 20 "baseline IPv4/IPv6 pings both ways ($tag)" ping_pair "$PE1" "$FRR"
  local data_cap="data-$tag"
  capture_start_on "$PE1" "$data_cap"
  wait_for 15 "pings during data capture ($tag)" ping_pair "$PE1" "$FRR"
  capture_stop_on "$PE1" "$data_cap"
  assert_data_capture "$data_cap" "$PE1" "$encap"
  if [ "$behavior" = "usid" ]; then
    assert_bgp_rustbgpd "$bgp_file" "$PE1_BASE" "$PE1_BLOCK" "$PE1_OFFSET"
    assert_bgp_frr_usid_per_vrf "$bgp_file"
    pass "$tag: captured FRR behavior usid 0x0040 and rustbgpd classic 18/19/20/160/176/192"
  else
    assert_bgp_rustbgpd "$bgp_file" "$PE1_BASE" "$PE1_BLOCK" "$PE1_OFFSET"
    assert_bgp_frr_classic "$bgp_file"
    pass "$tag: captured FRR classic and rustbgpd classic Prefix-SID attributes"
  fi
  assert_pe1_imports "$tag-data" "$encap"
  assert_local_vpn_pe "$tag-data-pe1" "$PE1" "$RB_LOOP" "$RB_V4" "$RB_V6" \
    65001:10 65001:11 65001:10 65001:11 "$PE1_BASE" 32 48
  wait_for 20 "post-capture baseline pings ($tag)" ping_pair "$PE1" "$FRR"
  withdraw_recover_test "$tag" "$FRR" "$encap"
  pass "$tag: full scenario passed in $encap mode"
  usid_scenario_teardown
}

run_two_rb_mode() { # encap
  local encap=$1
  local scenario="rb-rb"
  local tag="rb-rb-$encap"
  SCENARIO=$scenario
  ENCAP=$encap
  PE1="${RUN_ID}-rbrb-${encap}-pe1"
  PE2="${RUN_ID}-rbrb-${encap}-pe2"
  FRR=""
  PE1_SID_RED="fd00:1:2:3:a::"
  PE1_SID_BLUE_DT4="fd00:1:2:3:b::"
  PE1_SID_BLUE_DT6="fd00:1:2:3:c::"
  PE1_BASE="fd00:1:2:3::"
  PE1_BLOCK=48
  PE1_OFFSET=64
  PE2_SID_RED="fd00:2:2:3:a::"
  PE2_SID_BLUE_DT4="fd00:2:2:3:b::"
  PE2_SID_BLUE_DT6="fd00:2:2:3:c::"
  PE2_BASE="fd00:2:2:3::"
  PE2_BLOCK=48
  PE2_OFFSET=64
  PEER_RED_DT4="$PE2_SID_RED"
  PEER_RED_DT6="$PE2_SID_RED"
  PEER_BLUE_DT4="$PE2_SID_BLUE_DT4"
  PEER_BLUE_DT6="$PE2_SID_BLUE_DT6"
  OWN_SIDS=("$PE1_SID_RED" "$PE1_SID_BLUE_DT4" "$PE1_SID_BLUE_DT6")
  PEER_SIDS=("$PE2_SID_RED" "$PE2_SID_BLUE_DT4" "$PE2_SID_BLUE_DT6")
  local pe1_cfg="$USID_CONFIG_DIR/$tag-pe1.toml"
  local pe2_cfg="$USID_CONFIG_DIR/$tag-pe2.toml"
  local bgp_cap="bgp-$tag"

  printf -- '--- scenario %s (%s, two rustbgpd /64 locators block_len 48) ---\n' "$tag" "$encap"
  create_rb_container "$PE1"
  create_rb_container "$PE2"
  setup_pe_net "$PE1" "$RB_UNDERLAY" "$RB_LOOP" "$FRR_LOOP" "$FRR_UNDERLAY" \
    fd00:2:2:3::/64 10
  setup_pe_net "$PE2" "$FRR_UNDERLAY" "$FRR_LOOP" "$RB_LOOP" "$RB_UNDERLAY" \
    fd00:1:2:3::/64 20
  write_rb_config "$pe1_cfg" 1 fd00:1:2:3::/64 "" "$encap"
  write_rb_config "$pe2_cfg" 2 fd00:2:2:3::/64 48 "$encap"
  timeout 15 docker exec "$PE1" /usr/local/bin/rustbgpd --check --strict \
    "/artifacts/configs/$tag-pe1.toml" \
    || fail "$tag: rustbgpd PE1 rejected /64 omitted-block config"
  timeout 15 docker exec "$PE2" /usr/local/bin/rustbgpd --check --strict \
    "/artifacts/configs/$tag-pe2.toml" \
    || fail "$tag: rustbgpd PE2 rejected /64 explicit-block config"

  capture_start_on "$PE1" "$bgp_cap"
  rb_daemon_start "$PE1" "$tag-pe1" "/artifacts/configs/$tag-pe1.toml"
  rb_daemon_start "$PE2" "$tag-pe2" "/artifacts/configs/$tag-pe2.toml"
  wait_for 30 "PE1 VRF status ready ($tag)" status_ok_host \
    "$PE1" 65001:10 65001:11 "$PE1_SID_RED" "$PE1_SID_BLUE_DT4" "$PE1_SID_BLUE_DT6"
  wait_for 30 "PE2 VRF status ready ($tag)" status_ok_host \
    "$PE2" 65001:110 65001:111 "$PE2_SID_RED" "$PE2_SID_BLUE_DT4" "$PE2_SID_BLUE_DT6"
  wait_for 25 "PE1 BGP session established ($tag)" neighbor_ok_host "$PE1" "$FRR_LOOP"
  wait_for 25 "PE2 BGP session established ($tag)" neighbor_ok_host "$PE2" "$RB_LOOP"
  wait_for 45 "PE1 imports PE2 routes ($tag)" pe1_imports_ok "$encap"
  wait_for 45 "PE2 imports PE1 routes ($tag)" pe2_imports_ok "$encap"
  assert_status_host "$tag-pe1" "$PE1" 65001:10 65001:11 \
    "$PE1_SID_RED" "$PE1_SID_BLUE_DT4" "$PE1_SID_BLUE_DT6"
  assert_status_host "$tag-pe2" "$PE2" 65001:110 65001:111 \
    "$PE2_SID_RED" "$PE2_SID_BLUE_DT4" "$PE2_SID_BLUE_DT6"
  assert_pe_sids "$tag-pe1" "$PE1" "$PE1_SID_RED" "$PE1_SID_BLUE_DT4" "$PE1_SID_BLUE_DT6"
  assert_pe_sids "$tag-pe2" "$PE2" "$PE2_SID_RED" "$PE2_SID_BLUE_DT4" "$PE2_SID_BLUE_DT6"
  assert_pe1_imports "$tag" "$encap"
  assert_local_vpn_pe "$tag-pe1" "$PE1" "$RB_LOOP" "$RB_V4" "$RB_V6" \
    65001:10 65001:11 65001:10 65001:11 "$PE1_BASE" "$PE1_BLOCK" "$PE1_OFFSET"
  assert_local_vpn_pe "$tag-pe2" "$PE2" "$FRR_LOOP" "$FRR_V4" "$FRR_V6" \
    65001:110 65001:111 65001:10 65001:11 "$PE2_BASE" "$PE2_BLOCK" "$PE2_OFFSET"
  sleep 0.5
  capture_stop_on "$PE1" "$bgp_cap"
  decode_tshark_bgp "$PE1" "$bgp_cap"
  local bgp_file="$ARTIFACT_DIR/$bgp_cap.tshark.txt"
  assert_bgp_rustbgpd "$bgp_file" "$PE1_BASE" "$PE1_BLOCK" "$PE1_OFFSET"
  assert_tshark_fixed "$bgp_file" "SRv6 SID Value: $PE2_BASE"
  assert_tshark_fixed "$bgp_file" "Locator Block Length: 48"
  assert_tshark_fixed "$bgp_file" "Locator Node Length: 16"
  assert_tshark_fixed "$bgp_file" "Transposition Offset: 64"
  assert_tshark_absent "$bgp_file" "with NEXT-CSID"
  pass "$tag: captured both /64 block_len 48 Prefix-SID attributes and labels 160/176/192"

  wait_for 20 "baseline IPv4/IPv6 pings both ways ($tag)" ping_pair "$PE1" "$PE2"
  local data_cap="data-$tag"
  capture_start_on "$PE1" "$data_cap"
  wait_for 15 "pings during data capture ($tag)" ping_pair "$PE1" "$PE2"
  capture_stop_on "$PE1" "$data_cap"
  assert_data_capture "$data_cap" "$PE1" "$encap"
  wait_for 20 "post-capture baseline pings ($tag)" ping_pair "$PE1" "$PE2"
  withdraw_recover_test "$tag" "$PE2" "$encap"
  pass "$tag: full scenario passed in $encap mode"
  usid_scenario_teardown
}

main() {
  : >"$ARTIFACT_DIR/lab-srv6-usid-frr.log"
  printf 'SRv6 uSID locator lab, artifacts: %s\n' "$ARTIFACT_DIR"
  usid_preflight
  create_network
  trap usid_cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP

  run_frr_mode frr-classic classic per_vrf omit reduced
  run_frr_mode frr-classic classic per_vrf omit full
  run_frr_mode frr-usid usid per_vrf 32 reduced
  run_frr_mode frr-usid usid per_vrf 32 full
  run_frr_mode frr-usid-peraf usid per_af omit reduced
  run_two_rb_mode reduced
  run_two_rb_mode full

  printf 'ALL PASS (%d checks); artifacts: %s\n' "$PASS" "$ARTIFACT_DIR"
}

main "$@"
