#!/usr/bin/env bash
# SRv6 VPN edge slice 2 lab: two rustbgpd PEs and one rustbgpd route
# reflector in isolated Docker. Each PE has one VRF and only peers with the
# reflector; the reflector is the only iBGP peer on both sides.
#
# The lab proves bidirectional VRF traffic over SRv6 H.Encaps (full mode) for
# IPv4 and IPv6, import status from `rbgp vrf --json`, kernel rows and routes
# learned through the reflector (never directly between the PEs), plus
# tcpdump captures of both tunnel directions and the BGP sessions.
#
# Isolated containers on a private internal bridge; no host network, module or
# sysctl changes. Captures use tcpdump only. No FRR is required.
#
# Run from the repository root:
#   BIN_DIR=target/debug bash tests/interop/scripts/lab-srv6-vpn-edge-rr.sh
# Optional:
#   ARTIFACT_DIR=/path  # default: a fresh UTC-timestamped /tmp directory
#   KEEP_LAB=1          # keep containers and network for inspection
#   RB_IMAGE=...        # needs glibc >= 2.38, iproute2 and tcpdump;
#                       # default frr-run:trixie-10.7.1
#
# The script is self-contained for CI: it mounts the freshly built binaries
# read-only, creates unique runner names, uses bounded waits and removes what
# it created.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
BIN_DIR="${BIN_DIR:-$REPO_ROOT/target/debug}"
RUSTBGPD_BIN="${RUSTBGPD_BIN:-$BIN_DIR/rustbgpd}"
RBGP_BIN="${RBGP_BIN:-$BIN_DIR/rbgp}"
RB_IMAGE="${RB_IMAGE:-frr-run:trixie-10.7.1}"
TOKEN_FIXTURE="$REPO_ROOT/tests/fixtures/grpc-test-only-operator.token"

CONFIG_PE1="$REPO_ROOT/tests/interop/configs/rustbgpd-srv6-vpn-edge-rr-pe1.toml"
CONFIG_PE2="$REPO_ROOT/tests/interop/configs/rustbgpd-srv6-vpn-edge-rr-pe2.toml"
CONFIG_RR="$REPO_ROOT/tests/interop/configs/rustbgpd-srv6-vpn-edge-rr-reflector.toml"

PE1_LOOP="fd00:111::1"
PE2_LOOP="fd00:222::2"
RR_LOOP="fd00:333::3"
PE1_UNDERLAY="fd00:20::11"
PE2_UNDERLAY="fd00:20::12"
RR_UNDERLAY="fd00:20::13"

LOC_PE1="fd00:1:1::/48"
LOC_PE2="fd00:2:2::/48"
SID_PE1="fd00:1:1:a::"
SID_PE2="fd00:2:2:a::"

RD_PE1="65001:10"
RD_PE2="65001:20"

V4_PE1="10.10.10.0/24"
V4_PE2="10.20.20.0/24"
V6_PE1="fd10:10::/64"
V6_PE2="fd10:20::/64"

RUN_ID="srv6rr-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
NET="${RUN_ID}-net"
PE1="${RUN_ID}-pe1"
PE2="${RUN_ID}-pe2"
RR="${RUN_ID}-rr"

if [ -z "${ARTIFACT_DIR:-}" ]; then
  ARTIFACT_DIR="${TMPDIR:-/tmp}/srv6-vpn-edge-rr-$(date -u +%Y%m%dT%H%M%SZ)-$$"
fi
mkdir -p "$ARTIFACT_DIR"
ARTIFACT_DIR="$(cd "$ARTIFACT_DIR" && pwd)"
PASS=0

pass() { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$*"; }

collect_diag() {
  local c
  printf -- '--- diagnostics (%s) ---\n' "$ARTIFACT_DIR" >&2
  for c in "$PE1" "$PE2" "$RR"; do
    if timeout 5 docker inspect "$c" >/dev/null 2>&1; then
      timeout 5 docker exec "$c" ip -6 route show table all >"$ARTIFACT_DIR/diag-$(basename "$c")-ipv6-all.txt" 2>&1 || true
      timeout 5 docker exec "$c" ip route show table all >"$ARTIFACT_DIR/diag-$(basename "$c")-ipv4-all.txt" 2>&1 || true
    fi
  done
  if timeout 5 docker inspect "$PE1" >/dev/null 2>&1; then
    timeout 5 docker exec "$PE1" /usr/local/bin/rbgp -s http://127.0.0.1:50051 \
      --token-file /run/rustbgpd/grpc-test-only-operator.token vrf --json \
      >"$ARTIFACT_DIR/diag-pe1-vrf.json" 2>&1 || true
    timeout 5 docker exec "$PE1" /usr/local/bin/rbgp -s http://127.0.0.1:50051 \
      --token-file /run/rustbgpd/grpc-test-only-operator.token rib vpn -a vpnv4 --json \
      >"$ARTIFACT_DIR/diag-pe1-vpnv4.json" 2>&1 || true
    timeout 5 docker exec "$PE1" /usr/local/bin/rbgp -s http://127.0.0.1:50051 \
      --token-file /run/rustbgpd/grpc-test-only-operator.token rib vpn -a vpnv6 --json \
      >"$ARTIFACT_DIR/diag-pe1-vpnv6.json" 2>&1 || true
  fi
  if timeout 5 docker inspect "$PE2" >/dev/null 2>&1; then
    timeout 5 docker exec "$PE2" /usr/local/bin/rbgp -s http://127.0.0.1:50051 \
      --token-file /run/rustbgpd/grpc-test-only-operator.token vrf --json \
      >"$ARTIFACT_DIR/diag-pe2-vrf.json" 2>&1 || true
  fi
  if timeout 5 docker inspect "$RR" >/dev/null 2>&1; then
    timeout 5 docker exec "$RR" /usr/local/bin/rbgp -s http://127.0.0.1:50051 \
      --token-file /run/rustbgpd/grpc-test-only-operator.token rib vpn -a vpnv4 --json \
      >"$ARTIFACT_DIR/diag-rr-vpnv4.json" 2>&1 || true
    timeout 5 docker exec "$RR" /usr/local/bin/rbgp -s http://127.0.0.1:50051 \
      --token-file /run/rustbgpd/grpc-test-only-operator.token rib vpn -a vpnv6 --json \
      >"$ARTIFACT_DIR/diag-rr-vpnv6.json" 2>&1 || true
  fi
  for c in pe1 pe2 rr; do
    if [ -s "$ARTIFACT_DIR/$c-rustbgpd.log" ]; then
      printf '%s\n' "--- $c-rustbgpd.log (tail) ---" >&2
      tail -40 "$ARTIFACT_DIR/$c-rustbgpd.log" >&2 || true
    fi
  done
}

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  collect_diag
  exit 1
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM HUP
  if [ "${KEEP_LAB:-0}" = "1" ]; then
    printf 'KEEP_LAB=1: retained containers %s %s %s, network %s\n' "$PE1" "$PE2" "$RR" "$NET" >&2
  else
    timeout 15 docker rm -f "$PE1" >/dev/null 2>&1 || true
    timeout 15 docker rm -f "$PE2" >/dev/null 2>&1 || true
    timeout 15 docker rm -f "$RR" >/dev/null 2>&1 || true
    timeout 20 docker network rm "$NET" >/dev/null 2>&1 || true
  fi
  exit "$status"
}

rb() {
  local c=$1
  shift
  timeout 20 docker exec "$c" "$@"
}

rbgp_cli() {
  local c=$1
  shift
  timeout 15 docker exec "$c" /usr/local/bin/rbgp \
    -s http://127.0.0.1:50051 \
    --token-file /run/rustbgpd/grpc-test-only-operator.token "$@"
}

wait_for() {
  local secs=$1 desc=$2
  shift 2
  local deadline=$((SECONDS + secs))
  while (( SECONDS < deadline )); do
    if "$@" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  fail "timed out after ${secs}s waiting for $desc"
}

require_image() {
  local image=$1
  timeout 20 docker image inspect "$image" >/dev/null 2>&1 \
    || fail "image $image is not present locally; no pulls are performed"
}

preflight() {
  local cmd
  for cmd in docker jq timeout od tr; do
    command -v "$cmd" >/dev/null 2>&1 || fail "required host command not found: $cmd"
  done
  [ -x "$RUSTBGPD_BIN" ] || fail "rustbgpd binary not executable: $RUSTBGPD_BIN (set BIN_DIR)"
  [ -x "$RBGP_BIN" ] || fail "rbgp binary not executable: $RBGP_BIN (set BIN_DIR)"
  [ -s "$TOKEN_FIXTURE" ] || fail "missing test token fixture: $TOKEN_FIXTURE"
  RUSTBGPD_BIN="$(realpath -e "$RUSTBGPD_BIN")"
  RBGP_BIN="$(realpath -e "$RBGP_BIN")"
  require_image "$RB_IMAGE"

  timeout 40 docker run --rm --pull never --memory 2g \
    -v "$(command -v ping):/usr/local/bin/ping:ro" \
    -v "$RUSTBGPD_BIN:/usr/local/bin/rustbgpd:ro" \
    -v "$RBGP_BIN:/usr/local/bin/rbgp:ro" \
    --entrypoint sh "$RB_IMAGE" -ec '
      command -v ip >/dev/null
      ping -V >/dev/null
      command -v tcpdump >/dev/null
      /usr/local/bin/rustbgpd --version >/dev/null
      /usr/local/bin/rbgp --version >/dev/null
    ' || fail "rustbgpd container image $RB_IMAGE cannot run the host binaries or lacks ip/tcpdump (needs glibc >= 2.38)"
  pass "preflight binaries and image (rustbgpd=$(basename "$RUSTBGPD_BIN"), runtime $RB_IMAGE)"
}

create_lab() {
  local name
  for name in "$PE1" "$PE2" "$RR"; do
    if timeout 10 docker container inspect "$name" >/dev/null 2>&1; then
      fail "runner resource already exists: $name"
    fi
  done
  if timeout 10 docker network inspect "$NET" >/dev/null 2>&1; then
    fail "runner network already exists: $NET"
  fi

  local lane=$(( (RANDOM % 200) + 20 )) attempt
  for attempt in 1 2 3 4 5; do
    if timeout 20 docker network create --internal --driver bridge \
      --subnet "172.30.${lane}.0/24" "$NET" >/dev/null 2>"$ARTIFACT_DIR/network.log"; then
      break
    fi
    [ "$attempt" -eq 5 ] && fail "could not create private bridge: $(cat "$ARTIFACT_DIR/network.log")"
    lane=$(( lane >= 219 ? 20 : lane + 1 ))
  done

  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP

  local c
  run_node "$PE1" pe1 "$CONFIG_PE1"
  run_node "$PE2" pe2 "$CONFIG_PE2"
  run_node "$RR" rr "$CONFIG_RR"
  for c in "$PE1" "$PE2" "$RR"; do
    # Container-local root-owned 0600 token: the daemon runs as uid 0.
    timeout 15 docker exec -i "$c" sh -ec '
      umask 077
      mkdir -p /run/rustbgpd /var/lib/rustbgpd/state /run/netns
      cat > /run/rustbgpd/grpc-test-only-operator.token
      chmod 600 /run/rustbgpd/grpc-test-only-operator.token
    ' <"$TOKEN_FIXTURE" || fail "could not install gRPC token in container $c"
  done
  pass "created isolated lab $RUN_ID"
}

run_node() {
  local name=$1 host=$2 config=$3
  timeout 30 docker run -d --pull never --name "$name" --hostname "$host" --privileged \
    --memory 2g --network "$NET" \
    --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.conf.all.forwarding=1 \
    --sysctl net.vrf.strict_mode=1 \
    -v "$(command -v ping):/usr/local/bin/ping:ro" \
    -v "$RUSTBGPD_BIN:/usr/local/bin/rustbgpd:ro" \
    -v "$RBGP_BIN:/usr/local/bin/rbgp:ro" \
    -v "$config:/etc/rustbgpd/config.toml:ro" \
    -v "$ARTIFACT_DIR:/artifacts:rw" \
    --entrypoint sleep "$RB_IMAGE" infinity >/dev/null \
    || fail "could not start container $name"
}

setup_pe_net() {
  local c=$1 underlay=$2 loopback=$3 rr_underlay=$4 rr_loop=$5
  local remote_underlay=$6 remote_loop=$7 remote_locator=$8
  local pe_v4=$9 host_v4=${10} pe_v6=${11} host_v6=${12}
  rb "$c" sh -ec '
    echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6
    echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6
    ip link set lo up
    ip link set eth0 up
    ip -6 addr add '"$underlay"'/64 dev eth0 nodad
    ip -6 addr add '"$loopback"'/128 dev lo nodad
    ip sr tunsrc set '"$loopback"'
    ip -6 route add '"$rr_loop"'/128 via '"$rr_underlay"' src '"$loopback"'
    ip -6 route add '"$remote_loop"'/128 via '"$remote_underlay"' src '"$loopback"'
    ip -6 route add '"$remote_locator"' via '"$remote_underlay"' src '"$loopback"'
    mkdir -p /run/netns /var/lib/rustbgpd/state
    ip netns add host
    ip link add red type vrf table 10
    echo 0 > /proc/sys/net/ipv6/conf/red/disable_ipv6
    ip link set red up
    ip route add unreachable default metric 4278198272 table 10
    ip -6 route add unreachable default metric 4278198272 table 10
    ip -6 rule add from '"$loopback"' lookup main pref 900
    ip -6 rule add from '"$loopback"' unreachable pref 901
    ip link add pe-r type veth peer name host-r
    echo 0 > /proc/sys/net/ipv6/conf/pe-r/disable_ipv6
    ip link set host-r netns host
    ip netns exec host sh -ec "
      echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6
      echo 0 > /proc/sys/net/ipv6/conf/host-r/disable_ipv6
      ip link set lo up
      ip link set host-r up
    "
    ip link set pe-r master red
    ip link set pe-r up
    ip addr add '"$pe_v4"'/24 dev pe-r
    ip -6 addr add '"$pe_v6"'/64 dev pe-r nodad
    ip netns exec host ip addr add '"$host_v4"'/24 dev host-r
    ip netns exec host ip -6 addr add '"$host_v6"'/64 dev host-r nodad
    ip netns exec host ip route add default via '"$pe_v4"' dev host-r
    ip netns exec host ip -6 route add default via '"$pe_v6"' dev host-r
    echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null || true
  ' || fail "could not set up network in PE container $c"
}

setup_rr_net() {
  local c=$1 underlay=$2 loopback=$3
  local pe1_underlay=$4 pe1_loop=$5 pe2_underlay=$6 pe2_loop=$7
  rb "$c" sh -ec '
    echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6
    echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6
    ip link set lo up
    ip link set eth0 up
    ip -6 addr add '"$underlay"'/64 dev eth0 nodad
    ip -6 addr add '"$loopback"'/128 dev lo nodad
    ip -6 route add '"$pe1_loop"'/128 via '"$pe1_underlay"' src '"$loopback"'
    ip -6 route add '"$pe2_loop"'/128 via '"$pe2_underlay"' src '"$loopback"'
    mkdir -p /var/lib/rustbgpd/state
  ' || fail "could not set up network in RR container $c"
}

setup_networks() {
  setup_pe_net "$PE1" "$PE1_UNDERLAY" "$PE1_LOOP" "$RR_UNDERLAY" "$RR_LOOP" \
    "$PE2_UNDERLAY" "$PE2_LOOP" "$LOC_PE2" 10.10.10.254 10.10.10.1 fd10:10::254 fd10:10::1
  setup_pe_net "$PE2" "$PE2_UNDERLAY" "$PE2_LOOP" "$RR_UNDERLAY" "$RR_LOOP" \
    "$PE1_UNDERLAY" "$PE1_LOOP" "$LOC_PE1" 10.20.20.254 10.20.20.1 fd10:20::254 fd10:20::1
  setup_rr_net "$RR" "$RR_UNDERLAY" "$RR_LOOP" \
    "$PE1_UNDERLAY" "$PE1_LOOP" "$PE2_UNDERLAY" "$PE2_LOOP"
  pass "underlay, VRF devices and host namespaces are up"
}

check_configs() {
  local c
  for c in "$PE1" "$PE2" "$RR"; do
    rb "$c" /usr/local/bin/rustbgpd --check --strict /etc/rustbgpd/config.toml \
      || fail "rustbgpd --check --strict rejected config in $c"
  done
  pass "all three rustbgpd configs accepted by --check --strict"
}

start_capture() {
  local c=$1 name=$2 filter=$3
  rb "$c" sh -ec "
    rm -f /artifacts/$name.pcap /artifacts/$name.pid
    tcpdump -Z root -i eth0 --immediate-mode -s0 -n -e -vv -U -w /artifacts/$name.pcap '$filter' \
      >/artifacts/$name.tcpdump.log 2>&1 </dev/null &
    echo \$! > /artifacts/$name.pid
  "
  local i=0
  while [ "$i" -lt 40 ]; do
    if [ -s "$ARTIFACT_DIR/$name.pid" ] && [ -e "$ARTIFACT_DIR/$name.pcap" ]; then
      sleep 0.3
      return 0
    fi
    sleep 0.1
    i=$((i + 1))
  done
  fail "capture $name did not start in $c"
}

stop_capture() {
  local c=$1 name=$2
  rb "$c" sh -ec "
    p=\$(cat /artifacts/$name.pid 2>/dev/null || true)
    if [ -n \"\$p\" ]; then
      kill -INT \$p 2>/dev/null || true
      i=0
      while kill -0 \$p 2>/dev/null && [ \$i -lt 30 ]; do
        sleep 0.1
        i=\$((i + 1))
      done
    fi
  "
  [ -s "$ARTIFACT_DIR/$name.pcap" ] || fail "capture $name is empty"
}

decode_capture() {
  local c=$1 name=$2
  [ -s "$ARTIFACT_DIR/$name.pcap" ] || fail "capture $name is missing"
  timeout 15 docker exec "$c" tcpdump -nn -e -vv -r "/artifacts/$name.pcap" \
    >"$ARTIFACT_DIR/$name.decode.txt" 2>"$ARTIFACT_DIR/$name.decode.err" \
    || fail "could not decode capture $name"
}

assert_capture() {
  local c=$1 name=$2 pat
  shift 2
  decode_capture "$c" "$name"
  for pat in "$@"; do
    grep -qE -- "$pat" "$ARTIFACT_DIR/$name.decode.txt" \
      || fail "capture $name missing expected pattern: $pat"
  done
}

assert_capture_absent() {
  local c=$1 name=$2 pat=$3
  decode_capture "$c" "$name"
  if grep -qE -- "$pat" "$ARTIFACT_DIR/$name.decode.txt"; then
    fail "capture $name unexpectedly contains pattern: $pat"
  fi
}

start_daemon() {
  local c=$1 name=$2
  rm -f "$ARTIFACT_DIR/$name.pid" "$ARTIFACT_DIR/$name.log"
  timeout 15 docker exec -d "$c" sh -ec "
    /usr/local/bin/rustbgpd /etc/rustbgpd/config.toml >>/artifacts/$name.log 2>&1 &
    echo \$! > /artifacts/$name.pid
    wait \$!
  "
  local i=0
  while [ "$i" -lt 50 ]; do
    if [ -s "$ARTIFACT_DIR/$name.pid" ]; then
      return 0
    fi
    sleep 0.1
    i=$((i + 1))
  done
  fail "rustbgpd pid file did not appear for $name"
}

neighbor_established() {
  local c=$1 address=$2
  rbgp_cli "$c" neighbor "$address" --json 2>/dev/null \
    | jq -e --arg a "$address" '.address == $a and .state == "Established" and (.stale // false) == false' >/dev/null 2>&1
}

rr_client_established() {
  local c=$1 address=$2
  rbgp_cli "$c" neighbor "$address" --json 2>/dev/null \
    | jq -e --arg a "$address" '.address == $a and .state == "Established" and (.stale // false) == false and .route_reflector_client == true' >/dev/null 2>&1
}

vrf_ready_ok() {
  local c=$1 rd=$2 sid=$3
  rbgp_cli "$c" vrf --json 2>/dev/null | jq -e --arg rd "$rd" --arg sid "$sid" '
    length == 1 and
    .[0].name == "red" and .[0].table_id == 10 and
    .[0].rd == $rd and .[0].sids == [$sid] and
    .[0].ready == true and .[0].reason == ""
  ' >/dev/null 2>&1
}

vrf_import_status_ok() {
  local c=$1 rd=$2 sid=$3
  rbgp_cli "$c" vrf --json 2>/dev/null | jq -e --arg rd "$rd" --arg sid "$sid" '
    length == 1 and
    .[0].name == "red" and .[0].table_id == 10 and
    .[0].rd == $rd and .[0].sids == [$sid] and
    .[0].ready == true and .[0].reason == "" and
    .[0].announced_routes == 2 and
    .[0].imported_routes == 2 and .[0].installed_routes == 2 and
    .[0].waiting_routes == 0 and .[0].rejected_routes == 0 and
    .[0].waiting_reasons == {} and .[0].rejected_reasons == {}
  ' >/dev/null 2>&1
}

assert_vrf_status() {
  local c=$1 rd=$2 sid=$3 tag=$4
  local base file
  base=$(basename "$c")
  file="$ARTIFACT_DIR/vrf-$tag-$base.json"
  rbgp_cli "$c" vrf --json >"$file" || fail "rbgp vrf --json failed on $c ($tag)"
  jq -e --arg rd "$rd" --arg sid "$sid" '
    length == 1 and
    .[0].name == "red" and .[0].table_id == 10 and
    .[0].rd == $rd and .[0].sids == [$sid] and
    .[0].ready == true and .[0].reason == "" and
    .[0].announced_routes == 2 and
    .[0].imported_routes == 2 and .[0].installed_routes == 2 and
    .[0].waiting_routes == 0 and .[0].rejected_routes == 0 and
    .[0].waiting_reasons == {} and .[0].rejected_reasons == {}
  ' "$file" >/dev/null || { cat "$file" >&2; fail "VRF import status mismatch on $c ($tag)"; }
}

JQ_PE1_V4=$(cat <<'JQ'
  any(.[]; .peer_address == "0.0.0.0" and .afi_safi == "l3vpn_ipv4_unicast" and
    .route_distinguisher == "65001:10" and .prefix == "10.10.10.0/24" and
    .labels == [160] and .next_hop == "fd00:111::1" and
    (.extended_communities | index("RT:65001:10")) != null and
    .prefix_sid.flags == 192 and
    .prefix_sid.services[0].tlv_type == 5 and
    .prefix_sid.services[0].sids[0].sid_value == "fd00:1:1::" and
    .prefix_sid.services[0].sids[0].endpoint_behavior == 20) and
  any(.[]; .peer_address == "fd00:333::3" and .afi_safi == "l3vpn_ipv4_unicast" and
    .route_distinguisher == "65001:20" and .prefix == "10.20.20.0/24" and
    .labels == [160] and .next_hop == "fd00:222::2" and
    (.extended_communities | index("RT:65001:10")) != null and
    .prefix_sid.flags == 224 and
    .prefix_sid.services[0].sids[0].sid_value == "fd00:2:2::" and
    .prefix_sid.services[0].sids[0].endpoint_behavior == 20) and
  all(.[]; .peer_address == "0.0.0.0" or .peer_address == "fd00:333::3") and
  all(.[]; .peer_address != "fd00:222::2")
JQ
)

JQ_PE1_V6=$(cat <<'JQ'
  any(.[]; .peer_address == "0.0.0.0" and .afi_safi == "l3vpn_ipv6_unicast" and
    .route_distinguisher == "65001:10" and .prefix == "fd10:10::/64" and
    .labels == [160] and .next_hop == "fd00:111::1" and
    (.extended_communities | index("RT:65001:10")) != null and
    .prefix_sid.flags == 192 and
    .prefix_sid.services[0].sids[0].sid_value == "fd00:1:1::" and
    .prefix_sid.services[0].sids[0].endpoint_behavior == 20) and
  any(.[]; .peer_address == "fd00:333::3" and .afi_safi == "l3vpn_ipv6_unicast" and
    .route_distinguisher == "65001:20" and .prefix == "fd10:20::/64" and
    .labels == [160] and .next_hop == "fd00:222::2" and
    (.extended_communities | index("RT:65001:10")) != null and
    .prefix_sid.flags == 224 and
    .prefix_sid.services[0].sids[0].sid_value == "fd00:2:2::" and
    .prefix_sid.services[0].sids[0].endpoint_behavior == 20) and
  all(.[]; .peer_address == "0.0.0.0" or .peer_address == "fd00:333::3") and
  all(.[]; .peer_address != "fd00:222::2")
JQ
)

JQ_PE2_V4=$(cat <<'JQ'
  any(.[]; .peer_address == "0.0.0.0" and .afi_safi == "l3vpn_ipv4_unicast" and
    .route_distinguisher == "65001:20" and .prefix == "10.20.20.0/24" and
    .labels == [160] and .next_hop == "fd00:222::2" and
    (.extended_communities | index("RT:65001:10")) != null and
    .prefix_sid.flags == 192 and
    .prefix_sid.services[0].sids[0].sid_value == "fd00:2:2::" and
    .prefix_sid.services[0].sids[0].endpoint_behavior == 20) and
  any(.[]; .peer_address == "fd00:333::3" and .afi_safi == "l3vpn_ipv4_unicast" and
    .route_distinguisher == "65001:10" and .prefix == "10.10.10.0/24" and
    .labels == [160] and .next_hop == "fd00:111::1" and
    (.extended_communities | index("RT:65001:10")) != null and
    .prefix_sid.flags == 224 and
    .prefix_sid.services[0].sids[0].sid_value == "fd00:1:1::" and
    .prefix_sid.services[0].sids[0].endpoint_behavior == 20) and
  all(.[]; .peer_address == "0.0.0.0" or .peer_address == "fd00:333::3") and
  all(.[]; .peer_address != "fd00:111::1")
JQ
)

JQ_PE2_V6=$(cat <<'JQ'
  any(.[]; .peer_address == "0.0.0.0" and .afi_safi == "l3vpn_ipv6_unicast" and
    .route_distinguisher == "65001:20" and .prefix == "fd10:20::/64" and
    .labels == [160] and .next_hop == "fd00:222::2" and
    (.extended_communities | index("RT:65001:10")) != null and
    .prefix_sid.flags == 192 and
    .prefix_sid.services[0].sids[0].sid_value == "fd00:2:2::" and
    .prefix_sid.services[0].sids[0].endpoint_behavior == 20) and
  any(.[]; .peer_address == "fd00:333::3" and .afi_safi == "l3vpn_ipv6_unicast" and
    .route_distinguisher == "65001:10" and .prefix == "fd10:10::/64" and
    .labels == [160] and .next_hop == "fd00:111::1" and
    (.extended_communities | index("RT:65001:10")) != null and
    .prefix_sid.flags == 224 and
    .prefix_sid.services[0].sids[0].sid_value == "fd00:1:1::" and
    .prefix_sid.services[0].sids[0].endpoint_behavior == 20) and
  all(.[]; .peer_address == "0.0.0.0" or .peer_address == "fd00:333::3") and
  all(.[]; .peer_address != "fd00:111::1")
JQ
)

JQ_RR_V4=$(cat <<'JQ'
  any(.[]; .peer_address == "fd00:111::1" and .afi_safi == "l3vpn_ipv4_unicast" and
    .route_distinguisher == "65001:10" and .prefix == "10.10.10.0/24" and
    .labels == [160] and .next_hop == "fd00:111::1" and
    .prefix_sid.flags == 192 and
    .prefix_sid.services[0].sids[0].sid_value == "fd00:1:1::" and
    .prefix_sid.services[0].sids[0].endpoint_behavior == 20) and
  any(.[]; .peer_address == "fd00:222::2" and .afi_safi == "l3vpn_ipv4_unicast" and
    .route_distinguisher == "65001:20" and .prefix == "10.20.20.0/24" and
    .labels == [160] and .next_hop == "fd00:222::2" and
    .prefix_sid.flags == 192 and
    .prefix_sid.services[0].sids[0].sid_value == "fd00:2:2::" and
    .prefix_sid.services[0].sids[0].endpoint_behavior == 20)
JQ
)

JQ_RR_V6=$(cat <<'JQ'
  any(.[]; .peer_address == "fd00:111::1" and .afi_safi == "l3vpn_ipv6_unicast" and
    .route_distinguisher == "65001:10" and .prefix == "fd10:10::/64" and
    .labels == [160] and .next_hop == "fd00:111::1" and
    .prefix_sid.flags == 192 and
    .prefix_sid.services[0].sids[0].sid_value == "fd00:1:1::" and
    .prefix_sid.services[0].sids[0].endpoint_behavior == 20) and
  any(.[]; .peer_address == "fd00:222::2" and .afi_safi == "l3vpn_ipv6_unicast" and
    .route_distinguisher == "65001:20" and .prefix == "fd10:20::/64" and
    .labels == [160] and .next_hop == "fd00:222::2" and
    .prefix_sid.flags == 192 and
    .prefix_sid.services[0].sids[0].sid_value == "fd00:2:2::" and
    .prefix_sid.services[0].sids[0].endpoint_behavior == 20)
JQ
)

rib_ok() {
  local c=$1 family=$2 program=$3
  rbgp_cli "$c" rib vpn -a "$family" --json 2>/dev/null \
    | jq -e "$program" >/dev/null 2>&1
}

assert_rib() {
  local c=$1 family=$2 program=$3 tag=$4
  local base file
  base=$(basename "$c")
  file="$ARTIFACT_DIR/rib-$tag-$base-$family.json"
  rbgp_cli "$c" rib vpn -a "$family" --json >"$file" \
    || fail "rbgp rib vpn -a $family --json failed on $c ($tag)"
  jq -e "$program" "$file" >/dev/null \
    || { cat "$file" >&2; fail "VPN RIB mismatch on $c $family ($tag)"; }
}

pe1_rib_ok() {
  rib_ok "$PE1" vpnv4 "$JQ_PE1_V4" && rib_ok "$PE1" vpnv6 "$JQ_PE1_V6"
}

pe2_rib_ok() {
  rib_ok "$PE2" vpnv4 "$JQ_PE2_V4" && rib_ok "$PE2" vpnv6 "$JQ_PE2_V6"
}

rr_rib_ok() {
  rib_ok "$RR" vpnv4 "$JQ_RR_V4" && rib_ok "$RR" vpnv6 "$JQ_RR_V6"
}

sid_route_ok() {
  local c=$1 sid=$2 table=$3 out normalized
  out=$(timeout 10 docker exec "$c" ip -6 route show "$sid/128" 2>/dev/null) || return 1
  [ "$(printf '%s\n' "$out" | grep -c '[^[:space:]]')" -eq 1 ] || return 1
  normalized=$(printf '%s\n' "$out" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//')
  printf '%s\n' "$normalized" | grep -qxE \
    "${sid}(/128)? encap seg6local action End.DT46 vrftable ${table} dev eth0 proto 197 metric 42760( pref medium)?" || return 1
}

assert_sid_route() {
  local c=$1 sid=$2 table=$3 tag=$4
  sid_route_ok "$c" "$sid" "$table" \
    || { timeout 10 docker exec "$c" ip -6 route show table main >&2 || true; fail "$tag: SID $sid route on $c is not the exact owned shape"; }
}

assert_encap_route() {
  local c=$1 family=$2 table=$3 dest=$4 sid=$5 tag=$6
  local out line
  if [ "$family" = v4 ]; then
    out=$(timeout 10 docker exec "$c" ip route show table "$table" 2>/dev/null) || out=""
  else
    out=$(timeout 10 docker exec "$c" ip -6 route show table "$table" 2>/dev/null) || out=""
  fi
  line=$(printf '%s\n' "$out" | awk -v d="$dest" '$1 == d')
  [ "$(printf '%s\n' "$line" | grep -c '[^[:space:]]')" -eq 1 ] \
    || fail "$tag: expected exactly one $family route for $dest in table $table on $c (got: $line)"
  printf '%s\n' "$line" | grep -qF "encap seg6 mode encap segs 1 [ $sid ]" \
    || fail "$tag: $family route for $dest on $c lacks full encap toward $sid: $line"
  printf '%s\n' "$line" | grep -qF "dev eth0" \
    || fail "$tag: $family route for $dest on $c lacks dev eth0: $line"
  printf '%s\n' "$line" | grep -qF "proto 197" \
    || fail "$tag: $family route for $dest on $c lacks proto 197: $line"
  printf '%s\n' "$line" | grep -qF "metric 42760" \
    || fail "$tag: $family route for $dest on $c lacks metric 42760: $line"
}

assert_kernel_state() {
  local tag=$1
  assert_sid_route "$PE1" "$SID_PE1" 10 "$tag"
  assert_sid_route "$PE2" "$SID_PE2" 10 "$tag"
  assert_encap_route "$PE1" v4 10 "$V4_PE2" "$SID_PE2" "$tag"
  assert_encap_route "$PE1" v6 10 "$V6_PE2" "$SID_PE2" "$tag"
  assert_encap_route "$PE2" v4 10 "$V4_PE1" "$SID_PE1" "$tag"
  assert_encap_route "$PE2" v6 10 "$V6_PE1" "$SID_PE1" "$tag"
}

ping_ok() { # container family src dst
  local c=$1 fam=$2 src=$3 dst=$4
  case "$fam" in
    v4) timeout 6 docker exec "$c" ip netns exec host ping -c 1 -W 2 -I "$src" "$dst" >/dev/null 2>&1 ;;
    v6) timeout 6 docker exec "$c" ip netns exec host ping -6 -c 1 -W 2 -I "$src" "$dst" >/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}

ping_pe1_to_pe2() {
  ping_ok "$PE1" v4 10.10.10.1 10.20.20.1 &&
  ping_ok "$PE1" v6 fd10:10::1 fd10:20::1
}

ping_pe2_to_pe1() {
  ping_ok "$PE2" v4 10.20.20.1 10.10.10.1 &&
  ping_ok "$PE2" v6 fd10:20::1 fd10:10::1
}

ping_both() {
  ping_pe1_to_pe2 && ping_pe2_to_pe1
}

main() {
  printf 'SRv6 VPN edge slice 2 RR lab, artifacts: %s\n' "$ARTIFACT_DIR"
  printf 'Topology: %s (PE1) -- %s (RR) -- %s (PE2); PEs have no direct BGP session\n' "$PE1" "$RR" "$PE2"
  : >"$ARTIFACT_DIR/pe1-rustbgpd.log"
  : >"$ARTIFACT_DIR/pe2-rustbgpd.log"
  : >"$ARTIFACT_DIR/rr-rustbgpd.log"

  preflight
  create_lab
  setup_networks
  check_configs

  # Capture BGP on PE1 before startup: only the session to the RR may appear.
  start_capture "$PE1" bgp-pe1 'tcp port 179'

  start_daemon "$RR" rr
  start_daemon "$PE1" pe1
  start_daemon "$PE2" pe2

  wait_for 40 "PE1 neighbor to RR established" neighbor_established "$PE1" "$RR_LOOP"
  wait_for 40 "PE2 neighbor to RR established" neighbor_established "$PE2" "$RR_LOOP"
  wait_for 40 "RR neighbors to PE1/PE2 established as reflectors" \
    rr_client_established "$RR" "$PE1_LOOP"
  wait_for 40 "RR neighbor to PE2 established as reflector" \
    rr_client_established "$RR" "$PE2_LOOP"
  wait_for 40 "PE1 VRF ready" vrf_ready_ok "$PE1" "$RD_PE1" "$SID_PE1"
  wait_for 40 "PE2 VRF ready" vrf_ready_ok "$PE2" "$RD_PE2" "$SID_PE2"
  wait_for 40 "PE1 VPN RIB learned via RR" pe1_rib_ok
  wait_for 40 "PE2 VPN RIB learned via RR" pe2_rib_ok
  wait_for 40 "RR VPN RIB from both PEs" rr_rib_ok
  wait_for 40 "PE1 import status installed" \
    vrf_import_status_ok "$PE1" "$RD_PE1" "$SID_PE1"
  wait_for 40 "PE2 import status installed" \
    vrf_import_status_ok "$PE2" "$RD_PE2" "$SID_PE2"

  stop_capture "$PE1" bgp-pe1
  assert_capture "$PE1" bgp-pe1 \
    'fd00:111::1.*179.*fd00:333::3|fd00:333::3.*179.*fd00:111::1'
  assert_capture_absent "$PE1" bgp-pe1 'next-header TCP .*fd00:222::2[.][0-9]+'
  pass "BGP capture shows only PE1-RR session, no direct PE1-PE2 session"

  assert_rib "$PE1" vpnv4 "$JQ_PE1_V4" initial
  assert_rib "$PE1" vpnv6 "$JQ_PE1_V6" initial
  assert_rib "$PE2" vpnv4 "$JQ_PE2_V4" initial
  assert_rib "$PE2" vpnv6 "$JQ_PE2_V6" initial
  assert_rib "$RR" vpnv4 "$JQ_RR_V4" initial
  assert_rib "$RR" vpnv6 "$JQ_RR_V6" initial
  pass "VPNv4/VPNv6 routes learned through RR (peer_address is RR, no direct PE routes)"

  assert_vrf_status "$PE1" "$RD_PE1" "$SID_PE1" initial
  assert_vrf_status "$PE2" "$RD_PE2" "$SID_PE2" initial
  pass "import status: imported=2 installed=2 waiting=0 rejected=0 with empty reason maps"

  assert_kernel_state initial
  pass "kernel: End.DT46 local SIDs and full-mode H.Encaps VRF rows toward remote SID"

  # Forward: PE1 host -> PE2 host, IPv4 and IPv6.
  start_capture "$PE1" forward ip6
  wait_for 10 "PE1->PE2 IPv4/IPv6 pings" ping_pe1_to_pe2
  stop_capture "$PE1" forward
  assert_capture "$PE1" forward \
    'fd00:111::1 > fd00:2:2:a::' \
    'fd00:222::2 > fd00:1:1:a::' \
    '10\.10\.10\.1 > 10\.20\.20\.1:.*ICMP.*echo request' \
    '10\.20\.20\.1 > 10\.10\.10\.1:.*ICMP.*echo reply' \
    'fd10:10::1 > fd10:20::1:.*ICMP6.*echo request' \
    'fd10:20::1 > fd10:10::1:.*ICMP6.*echo reply'
  pass "PE1->PE2 IPv4/IPv6 ping and SRv6 full-mode capture pass"

  # Reverse: PE2 host -> PE1 host, IPv4 and IPv6.
  start_capture "$PE1" reverse ip6
  wait_for 10 "PE2->PE1 IPv4/IPv6 pings" ping_pe2_to_pe1
  stop_capture "$PE1" reverse
  assert_capture "$PE1" reverse \
    'fd00:222::2 > fd00:1:1:a::' \
    'fd00:111::1 > fd00:2:2:a::' \
    '10\.20\.20\.1 > 10\.10\.10\.1:.*ICMP.*echo request' \
    '10\.10\.10\.1 > 10\.20\.20\.1:.*ICMP.*echo reply' \
    'fd10:20::1 > fd10:10::1:.*ICMP6.*echo request' \
    'fd10:10::1 > fd10:20::1:.*ICMP6.*echo reply'
  pass "PE2->PE1 IPv4/IPv6 ping and SRv6 full-mode capture pass"

  wait_for 10 "bidirectional pings after captures" ping_both
  pass "bidirectional VRF traffic over SRv6 full encapsulation works in both directions"

  printf 'ALL PASS (%d checks); artifacts: %s\n' "$PASS" "$ARTIFACT_DIR"
}

main "$@"
