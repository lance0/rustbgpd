#!/usr/bin/env bash
# SRv6 uSID packed transit lab: a Linux transit node with NEXT-CSID End
# advances a packed service container and delivers it to the exact plain
# End.DT46 SID installed by a real rustbgpd PE. No rustbgpd transit action
# is used or expected.
#
# Both locator layouts of the uSID profile are exercised:
#   layout a: locator fd00:1:2::/48, block_len 32, red table-10 SID fd00:1:2:a::
#             P fd00:1:9::/48 End next-csid lblen 32 nflen 16,
#             source DA fd00:1:9:2:a:: -> fd00:1:2:a::
#   layout b: locator fd00:1:2:3::/64, block_len 48, red table-10 SID
#             fd00:1:2:3:a::, P fd00:1:2:9::/64 End next-csid lblen 48 nflen 16,
#             source DA fd00:1:2:9:3:a:: -> fd00:1:2:3:a::
#
# For each layout the lab checks:
#   - exact plain DT46 SID routes on the rustbgpd PE (proto 197, metric 42760),
#   - packed delivery through P for inner IPv4 and IPv6, with tcpdump before
#     and after P and on the tenant interface,
#   - a wrong final function (table-10 SID with function 12) does not reach the
#     red tenant, while the unrelated blue VRF (table 11, function 11) stays up,
#   - removing the P NEXT-CSID action breaks only the packed path: direct
#     one-SID delivery to the red and blue service SIDs still works, and the
#     packed path works again after the action is restored.
#
# Isolated containers on a private internal bridge; no host network, module or
# sysctl changes. Captures use tcpdump only. No FRR or BGP peer is required.
#
# Run from the repository root:
#   BIN_DIR=target/debug bash tests/interop/scripts/lab-srv6-packed.sh
# Optional:
#   ARTIFACT_DIR=/path  # default: a fresh UTC-timestamped /tmp directory
#   KEEP_LAB=1          # keep containers and network for inspection
#   RB_IMAGE=...        # needs glibc >= 2.38, iproute2 and tcpdump;
#                       # default frr-run:trixie-10.7.1
#
# The script is self-contained: it mounts the freshly built binaries read-only,
# creates unique runner names, uses bounded waits and removes what it created.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=tests/interop/scripts/srv6-probes.sh
# shellcheck disable=SC1091
source "$SCRIPT_DIR/srv6-probes.sh"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
BIN_DIR="${BIN_DIR:-$REPO_ROOT/target/debug}"
RUSTBGPD_BIN="${RUSTBGPD_BIN:-$BIN_DIR/rustbgpd}"
RBGP_BIN="${RBGP_BIN:-$BIN_DIR/rbgp}"
RB_IMAGE="${RB_IMAGE:-frr-run:trixie-10.7.1}"
TOKEN_FIXTURE="$REPO_ROOT/tests/fixtures/grpc-test-only-operator.token"

PE_UNDERLAY="fd00:20::11"
P_UNDERLAY="fd00:20::1"
SRC_UNDERLAY="fd00:20::10"
PE_LOOP="fd00:111::1"

CAP_FILTER="ip6 and src host $SRC_UNDERLAY"
SRC_V4="10.99.99.1"
SRC_V6="fd10:99::1"
SRC_V4_PREFIX="10.99.99.0/24"
SRC_V6_PREFIX="fd10:99::/64"

RED_V4="10.10.10.0/24"
RED_V6="fd10:10::/64"
RED_PE_V4="10.10.10.254"
RED_HOST_V4="10.10.10.1"
RED_PE_V6="fd10:10::254"
RED_HOST_V6="fd10:10::1"

BLUE_V4="10.10.11.0/24"
BLUE_V6="fd10:11::/64"
BLUE_PE_V4="10.10.11.254"
BLUE_HOST_V4="10.10.11.1"
BLUE_PE_V6="fd10:11::254"
BLUE_HOST_V6="fd10:11::1"

RUN_ID="srv6usid-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
NET="${RUN_ID}-net"
PE="${RUN_ID}-pe"
P="${RUN_ID}-p"
SRC="${RUN_ID}-src"

if [ -z "${ARTIFACT_DIR:-}" ]; then
  ARTIFACT_DIR="${TMPDIR:-/tmp}/srv6-usid-packed-$(date -u +%Y%m%dT%H%M%SZ)-$$"
fi
mkdir -p "$ARTIFACT_DIR"
ARTIFACT_DIR="$(cd "$ARTIFACT_DIR" && pwd)"
CONFIG_DIR="$ARTIFACT_DIR/configs"
PASS=0

LOC_PREFIX=""
LOC_BLOCK=""
RED_SID=""
BLUE_SID=""
WRONG_SID=""
P_LOCATOR_PREFIX=""
P_LBLEN=""
PE_LOCATOR_ROUTE=""
PACKED_RED=""
PACKED_BLUE=""
PACKED_WRONG=""

pass() { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$*"; }

collect_diag() {
  local c
  printf -- '--- diagnostics (%s) ---\n' "$ARTIFACT_DIR" >&2
  for c in "$PE" "$P" "$SRC"; do
    if timeout 5 docker inspect "$c" >/dev/null 2>&1; then
      timeout 5 docker exec "$c" ip -6 route show table all \
        >"$ARTIFACT_DIR/diag-$(basename "$c")-ipv6-all.txt" 2>&1 || true
      timeout 5 docker exec "$c" ip route show table all \
        >"$ARTIFACT_DIR/diag-$(basename "$c")-ipv4-all.txt" 2>&1 || true
    fi
  done
  if timeout 5 docker inspect "$PE" >/dev/null 2>&1; then
    timeout 5 docker exec "$PE" /usr/local/bin/rbgp -s http://127.0.0.1:50051 \
      --token-file /run/rustbgpd/grpc-test-only-operator.token vrf --json \
      >"$ARTIFACT_DIR/diag-pe-vrf.json" 2>&1 || true
  fi
  for f in "$ARTIFACT_DIR"/*-rustbgpd.log; do
    if [ -s "$f" ]; then
      printf -- '--- %s (tail) ---\n' "$(basename "$f")" >&2
      tail -40 "$f" >&2 || true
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
    printf 'KEEP_LAB=1: retained containers %s %s %s, network %s\n' "$PE" "$P" "$SRC" "$NET" >&2
  else
    timeout 15 docker rm -f "$PE" >/dev/null 2>&1 || true
    timeout 15 docker rm -f "$P" >/dev/null 2>&1 || true
    timeout 15 docker rm -f "$SRC" >/dev/null 2>&1 || true
    timeout 20 docker network rm "$NET" >/dev/null 2>&1 || true
  fi
  exit "$status"
}

dex() {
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

write_configs() {
  local layout prefix block
  mkdir -p "$CONFIG_DIR"
  for spec in "a:fd00:1:2::/48:32" "b:fd00:1:2:3::/64:48"; do
    layout=${spec%%:*}
    prefix=${spec#*:}
    block=${prefix##*:}
    prefix=${spec#*:}
    prefix=${prefix%:*}
    cat >"$CONFIG_DIR/$layout.toml" <<EOF
config_epoch = 2

[global]
asn = 65001
router_id = "10.20.0.1"
listen_port = 179
listen_addresses = ["$PE_LOOP"]
ebgp_requires_policy = false
runtime_state_dir = "/var/lib/rustbgpd/state-$layout"

[global.telemetry]
log_format = "text"

[global.telemetry.grpc_tcp]
address = "127.0.0.1:50051"
token_file = "/run/rustbgpd/grpc-test-only-operator.token"
principal = "rustbgpd://operator/test-only"

[security.grpc]
enforcement = "tier"

[security.grpc.roles]
"rustbgpd://operator/test-only" = "operator"

[srv6]
source_address = "$PE_LOOP"
underlay_device = "eth0"
encapsulation = "reduced"

[[srv6_locators]]
name = "loc1"
prefix = "$prefix"
block_len = $block
usid = true

[[vrfs]]
name = "red"
device = "red"
table_id = 10
rd = "65001:10"
export_route_targets = ["65001:10"]
import_route_targets = ["65001:10"]
locator = "loc1"
sid_behavior = "dt46"

[[vrfs]]
name = "blue"
device = "blue"
table_id = 11
rd = "65001:11"
export_route_targets = ["65001:11"]
import_route_targets = ["65001:11"]
locator = "loc1"
sid_behavior = "dt46"
EOF
  done
}

create_lab() {
  local name
  for name in "$PE" "$P" "$SRC"; do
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

  timeout 30 docker run -d --pull never --name "$PE" --hostname pe --privileged \
    --memory 2g --network "$NET" \
    --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.conf.all.forwarding=1 \
    --sysctl net.vrf.strict_mode=1 \
    -v "$(command -v ping):/usr/local/bin/ping:ro" \
    -v "$RUSTBGPD_BIN:/usr/local/bin/rustbgpd:ro" \
    -v "$RBGP_BIN:/usr/local/bin/rbgp:ro" \
    -v "$ARTIFACT_DIR:/artifacts:rw" \
    --entrypoint sleep "$RB_IMAGE" infinity >/dev/null

  timeout 30 docker run -d --pull never --name "$P" --hostname p --privileged \
    --memory 2g --network "$NET" \
    --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.conf.all.forwarding=1 \
    -v "$ARTIFACT_DIR:/artifacts:rw" \
    --entrypoint sleep "$RB_IMAGE" infinity >/dev/null

  timeout 30 docker run -d --pull never --name "$SRC" --hostname src --privileged \
    --memory 2g --network "$NET" \
    --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.conf.all.forwarding=1 \
    -v "$(command -v ping):/usr/local/bin/ping:ro" \
    -v "$ARTIFACT_DIR:/artifacts:rw" \
    --entrypoint sleep "$RB_IMAGE" infinity >/dev/null

  # Container-local root-owned 0600 token: the daemon runs as uid 0.
  timeout 15 docker exec -i "$PE" sh -ec '
    umask 077
    mkdir -p /run/rustbgpd /run/netns
    cat > /run/rustbgpd/grpc-test-only-operator.token
    chmod 600 /run/rustbgpd/grpc-test-only-operator.token
  ' <"$TOKEN_FIXTURE" || fail "could not install gRPC token in PE container"
  pass "created isolated lab $RUN_ID"
}

setup_pe_net() {
  dex "$PE" sh -ec '
    echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6
    echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6
    echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null || true
    ip link set lo up
    ip link set eth0 up
    ip -6 addr add '"$PE_UNDERLAY"'/64 dev eth0 nodad
    ip -6 addr add '"$PE_LOOP"'/128 dev lo nodad
    ip sr tunsrc set '"$PE_LOOP"' 2>/dev/null || true
    mkdir -p /run/netns /var/lib/rustbgpd/state-a /var/lib/rustbgpd/state-b
    ip netns add red-host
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
    ip addr add '"$RED_PE_V4"'/24 dev pe-r
    ip -6 addr add '"$RED_PE_V6"'/64 dev pe-r nodad
    ip netns exec red-host ip addr add '"$RED_HOST_V4"'/24 dev host-r
    ip netns exec red-host ip -6 addr add '"$RED_HOST_V6"'/64 dev host-r nodad
    ip netns exec red-host ip route add default via '"$RED_PE_V4"' dev host-r
    ip netns exec red-host ip -6 route add default via '"$RED_PE_V6"' dev host-r
    ip netns add blue-host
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
    ip addr add '"$BLUE_PE_V4"'/24 dev pe-b
    ip -6 addr add '"$BLUE_PE_V6"'/64 dev pe-b nodad
    ip netns exec blue-host ip addr add '"$BLUE_HOST_V4"'/24 dev host-b
    ip netns exec blue-host ip -6 addr add '"$BLUE_HOST_V6"'/64 dev host-b nodad
    ip netns exec blue-host ip route add default via '"$BLUE_PE_V4"' dev host-b
    ip netns exec blue-host ip -6 route add default via '"$BLUE_PE_V6"' dev host-b
    # Plain return path to the test source, excluded from VPN export candidates.
    ip route add table 10 '"$SRC_V4_PREFIX"' dev eth0 proto 198 metric 42761
    ip -6 route add table 10 '"$SRC_V6_PREFIX"' dev eth0 proto 198 metric 42761
    ip route add table 11 '"$SRC_V4_PREFIX"' dev eth0 proto 198 metric 42761
    ip -6 route add table 11 '"$SRC_V6_PREFIX"' dev eth0 proto 198 metric 42761
  ' || fail "could not set up PE network"
}

setup_p_net() {
  dex "$P" sh -ec '
    echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6
    echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6
    ip link set lo up
    ip link set eth0 up
    ip -6 addr add '"$P_UNDERLAY"'/64 dev eth0 nodad
  ' || fail "could not set up P network"
}

setup_src_net() {
  dex "$SRC" sh -ec '
    echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6
    echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6
    echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null || true
    ip link set lo up
    ip link set eth0 up
    ip -6 addr add '"$SRC_UNDERLAY"'/64 dev eth0 nodad
    ip addr add '"$SRC_V4"'/24 dev eth0
    ip -6 addr add '"$SRC_V6"'/64 dev eth0 nodad
    ip -6 route add default via '"$P_UNDERLAY"' dev eth0 src '"$SRC_UNDERLAY"'
  ' || fail "could not set up source network"
}

set_layout() {
  case "$1" in
    a)
      LOC_PREFIX="fd00:1:2::/48"
      LOC_BLOCK=32
      RED_SID="fd00:1:2:a::"
      BLUE_SID="fd00:1:2:b::"
      WRONG_SID="fd00:1:2:c::"
      P_LOCATOR_PREFIX="fd00:1:9::/48"
      P_LBLEN=32
      PE_LOCATOR_ROUTE="fd00:1:2::/48"
      PACKED_RED="fd00:1:9:2:a::"
      PACKED_BLUE="fd00:1:9:2:b::"
      PACKED_WRONG="fd00:1:9:2:c::"
      ;;
    b)
      LOC_PREFIX="fd00:1:2:3::/64"
      LOC_BLOCK=48
      RED_SID="fd00:1:2:3:a::"
      BLUE_SID="fd00:1:2:3:b::"
      WRONG_SID="fd00:1:2:3:c::"
      P_LOCATOR_PREFIX="fd00:1:2:9::/64"
      P_LBLEN=48
      PE_LOCATOR_ROUTE="fd00:1:2:3::/64"
      PACKED_RED="fd00:1:2:9:3:a::"
      PACKED_BLUE="fd00:1:2:9:3:b::"
      PACKED_WRONG="fd00:1:2:9:3:c::"
      ;;
    *)
      fail "unknown layout $1"
      ;;
  esac
}

p_setup_layout() {
  dex "$P" sh -ec '
    ip -6 route del '"$P_LOCATOR_PREFIX"' 2>/dev/null || true
    ip -6 route del '"$PE_LOCATOR_ROUTE"' 2>/dev/null || true
    ip -6 route replace '"$P_LOCATOR_PREFIX"' encap seg6local action End flavors next-csid lblen '"$P_LBLEN"' nflen 16 dev eth0
    ip -6 route replace '"$PE_LOCATOR_ROUTE"' via '"$PE_UNDERLAY"' dev eth0
  ' || fail "could not install P NEXT-CSID action"
}

p_add_action() {
  dex "$P" ip -6 route replace "$P_LOCATOR_PREFIX" \
    encap seg6local action End flavors next-csid lblen "$P_LBLEN" nflen 16 dev eth0 \
    || fail "could not restore P action route $P_LOCATOR_PREFIX"
}

p_del_action() {
  dex "$P" ip -6 route del "$P_LOCATOR_PREFIX" \
    || fail "could not remove P action route $P_LOCATOR_PREFIX"
}

p_remove_layout() {
  dex "$P" sh -ec '
    ip -6 route del '"$P_LOCATOR_PREFIX"' 2>/dev/null || true
    ip -6 route del '"$PE_LOCATOR_ROUTE"' 2>/dev/null || true
  '
}

p_action_absent_ok() {
  route_absent_ok "$P" v6 "$P_LOCATOR_PREFIX"
}

route_absent_ok() { # container family dest
  local c=$1 fam=$2 dest=$3 out
  if [ "$fam" = v4 ]; then
    out=$(timeout 10 docker exec "$c" ip route show "$dest" 2>/dev/null) || return 1
  else
    out=$(timeout 10 docker exec "$c" ip -6 route show "$dest" 2>/dev/null) || return 1
  fi
  [ -z "$out" ]
}

sid_route_ok() { # container sid table
  local c=$1 sid=$2 table=$3 out normalized
  out=$(timeout 10 docker exec "$c" ip -6 route show "$sid/128" 2>/dev/null) || return 1
  [ "$(printf '%s\n' "$out" | grep -c '[^[:space:]]')" -eq 1 ] || return 1
  normalized=$(printf '%s\n' "$out" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//')
  printf '%s\n' "$normalized" | grep -qxE \
    "${sid}(/128)? encap seg6local action End.DT46 vrftable ${table} dev eth0 proto 197 metric 42760( pref medium)?" || return 1
}

assert_sid_route() { # container sid table tag
  local c=$1 sid=$2 table=$3 tag=$4
  sid_route_ok "$c" "$sid" "$table" \
    || { timeout 10 docker exec "$c" ip -6 route show table main >&2 || true; fail "$tag: SID $sid route on $c is not the exact plain DT46 shape"; }
}

sid_route_absent_ok() { # container sid
  route_absent_ok "$1" v6 "$2/128"
}

layout_sids_gone() {
  sid_route_absent_ok "$PE" "$RED_SID" && sid_route_absent_ok "$PE" "$BLUE_SID"
}

start_daemon() { # container name config-path
  local c=$1 name=$2 config=$3
  rm -f "$ARTIFACT_DIR/$name.pid" "$ARTIFACT_DIR/$name.log"
  # shellcheck disable=SC2016 # expanded inside the PE container
  timeout 15 docker exec -d "$c" sh -ec '
    /usr/local/bin/rustbgpd "$1" >>"/artifacts/$2.log" 2>&1 &
    echo $! > "/artifacts/$2.pid"
    wait $!
  ' sh "$config" "$name"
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

daemon_exited() { # container pid
  process_gone "$1" "$2"
}

stop_daemon() { # container name
  local c=$1 name=$2 pid
  pid=$(timeout 10 docker exec "$c" cat "/artifacts/$name.pid") || fail "cannot read pid for $name"
  [ -n "$pid" ] || fail "no pid file for $name"
  # shellcheck disable=SC2016 # expanded inside the PE container
  timeout 10 docker exec "$c" sh -ec 'kill -TERM "$1"' sh "$pid"
  wait_for 20 "rustbgpd $name exit" daemon_exited "$c" "$pid"
}

vrf_status_ok() { # red-sid blue-sid
  local red=$1 blue=$2
  rbgp_cli "$PE" vrf --json 2>/dev/null | jq -e --arg r "$red" --arg b "$blue" '
    length == 2 and
    ([.[] | select(.name == "red" and .table_id == 10 and .sids == [$r]
      and .ready == true and .reason == "" and .announced_routes == 2)] | length == 1) and
    ([.[] | select(.name == "blue" and .table_id == 11 and .sids == [$b]
      and .ready == true and .reason == "" and .announced_routes == 2)] | length == 1)
  ' >/dev/null 2>&1
}

start_capture() { # container name iface filter [netns]
  local c=$1 name=$2 iface=$3 filter=$4 netns=${5:-}
  # shellcheck disable=SC2016 # expanded inside the container shell
  timeout 20 docker exec "$c" sh -ec '
    name=$1 iface=$2 filter=$3 netns=$4
    rm -f "/artifacts/$name.pcap" "/artifacts/$name.pid"
    if [ -n "$netns" ]; then
      ip netns exec "$netns" tcpdump -Z root -i "$iface" --immediate-mode -s0 -n -e -vv -U \
        -w "/artifacts/$name.pcap" "$filter" >"/artifacts/$name.tcpdump.log" 2>&1 </dev/null &
    else
      tcpdump -Z root -i "$iface" --immediate-mode -s0 -n -e -vv -U \
        -w "/artifacts/$name.pcap" "$filter" >"/artifacts/$name.tcpdump.log" 2>&1 </dev/null &
    fi
    echo $! > "/artifacts/$name.pid"
  ' sh "$name" "$iface" "$filter" "$netns"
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

stop_capture() { # container name
  local c=$1 name=$2
  # shellcheck disable=SC2016 # expanded inside the container shell
  timeout 20 docker exec "$c" sh -ec '
    p=$(cat "/artifacts/$1.pid" 2>/dev/null || true)
    if [ -n "$p" ]; then
      kill -INT "$p" 2>/dev/null || true
      i=0
      while kill -0 "$p" 2>/dev/null && [ "$i" -lt 20 ]; do
        state=$(awk "{print \$3}" "/proc/$p/stat" 2>/dev/null || echo Z)
        [ "$state" = Z ] && break
        sleep 0.05
        i=$((i + 1))
      done
      kill -KILL "$p" 2>/dev/null || true
    fi
  ' sh "$name"
  [ -s "$ARTIFACT_DIR/$name.pcap" ] || fail "capture $name is empty"
}

decode_capture() { # container name
  local c=$1 name=$2
  [ -s "$ARTIFACT_DIR/$name.pcap" ] || fail "capture $name is missing"
  timeout 15 docker exec "$c" tcpdump -nn -e -vv -r "/artifacts/$name.pcap" \
    >"$ARTIFACT_DIR/$name.decode.txt" 2>"$ARTIFACT_DIR/$name.decode.err" \
    || fail "could not decode capture $name"
}

assert_capture() { # container name pattern...
  local c=$1 name=$2 pat
  shift 2
  decode_capture "$c" "$name"
  for pat in "$@"; do
    grep -qE -- "$pat" "$ARTIFACT_DIR/$name.decode.txt" \
      || fail "capture $name missing expected pattern: $pat"
  done
}

assert_capture_absent() { # container name pattern
  local c=$1 name=$2 pat=$3
  decode_capture "$c" "$name"
  if grep -qE -- "$pat" "$ARTIFACT_DIR/$name.decode.txt"; then
    fail "capture $name unexpectedly contains pattern: $pat"
  else
    [[ $? == 1 ]] || fail "could not check capture $name"
  fi
}

set_src_route() { # family dest sid
  local fam=$1 dest=$2 sid=$3
  case "$fam" in
    v4) timeout 10 docker exec "$SRC" ip route replace "$dest" \
          encap seg6 mode encap.red segs "$sid" dev eth0 ;;
    v6) timeout 10 docker exec "$SRC" ip -6 route replace "$dest" \
          encap seg6 mode encap.red segs "$sid" dev eth0 ;;
    *) fail "unknown inner family $fam" ;;
  esac
}

src_ping() { # family src dst
  local fam=$1 src=$2 dst=$3
  case "$fam" in
    v4) timeout 8 docker exec "$SRC" ping -c 1 -W 2 -I "$src" "$dst" >/dev/null 2>&1 ;;
    v6) timeout 8 docker exec "$SRC" ping -6 -c 1 -W 2 -I "$src" "$dst" >/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}

ping_red() {
  case "$1" in
    v4) src_ping v4 "$SRC_V4" "$RED_HOST_V4" ;;
    v6) src_ping v6 "$SRC_V6" "$RED_HOST_V6" ;;
    *) return 1 ;;
  esac
}

ping_blue() {
  case "$1" in
    v4) src_ping v4 "$SRC_V4" "$BLUE_HOST_V4" ;;
    v6) src_ping v6 "$SRC_V6" "$BLUE_HOST_V6" ;;
    *) return 1 ;;
  esac
}

ping_red_must_fail() { # family label
  case "$1" in
    v4) ping_unanswered "$SRC" "" v4 "$SRC_V4" "$RED_HOST_V4" ;;
    v6) ping_unanswered "$SRC" "" v6 "$SRC_V6" "$RED_HOST_V6" ;;
    *) return 1 ;;
  esac || fail "$2: expected an unanswered red $1 ping"
}

inner_patterns() { # family -> INNER_REQ, INNER_REP, HOST_FILTER
  case "$1" in
    v4)
      INNER_REQ='10\.99\.99\.1 > 10\.10\.10\.1:.*ICMP.*echo request'
      INNER_REP='10\.10\.10\.1 > 10\.99\.99\.1:.*ICMP.*echo reply'
      BLUE_REQ='10\.99\.99\.1 > 10\.10\.11\.1:.*ICMP.*echo request'
      BLUE_REP='10\.10\.11\.1 > 10\.99\.99\.1:.*ICMP.*echo reply'
      HOST_FILTER=icmp
      ;;
    v6)
      INNER_REQ='fd10:99::1 > fd10:10::1:.*ICMP6.*echo request'
      INNER_REP='fd10:10::1 > fd10:99::1:.*ICMP6.*echo reply'
      BLUE_REQ='fd10:99::1 > fd10:11::1:.*ICMP6.*echo request'
      BLUE_REP='fd10:11::1 > fd10:99::1:.*ICMP6.*echo reply'
      HOST_FILTER=icmp6
      ;;
    *) fail "unknown inner family $1" ;;
  esac
  case "$1" in
    v4)
      RED_DEST="$RED_V4"
      BLUE_DEST="$BLUE_V4"
      ;;
    v6)
      RED_DEST="$RED_V6"
      BLUE_DEST="$BLUE_V6"
      ;;
  esac
}

dump_layout_evidence() { # layout
  local layout=$1
  {
    printf 'layout=%s\n' "$layout"
    printf 'locator=%s block_len=%s\n' "$LOC_PREFIX" "$LOC_BLOCK"
    printf 'red_table=10 red_sid=%s\n' "$RED_SID"
    printf 'blue_table=11 blue_sid=%s\n' "$BLUE_SID"
    printf 'wrong_function_sid=%s\n' "$WRONG_SID"
    printf 'p_locator=%s p_action=End.next-csid lblen=%s nflen=16\n' "$P_LOCATOR_PREFIX" "$P_LBLEN"
    printf 'packed_red=%s packed_blue=%s packed_wrong=%s\n' "$PACKED_RED" "$PACKED_BLUE" "$PACKED_WRONG"
    printf 'source=%s inner_v4=%s inner_v6=%s\n' "$SRC_UNDERLAY" "$SRC_V4" "$SRC_V6"
  } >"$ARTIFACT_DIR/$layout-facts.txt"
  timeout 10 docker exec "$PE" ip -6 route show table main >"$ARTIFACT_DIR/$layout-pe-main-ipv6.txt"
  timeout 10 docker exec "$PE" ip route show table 10 >"$ARTIFACT_DIR/$layout-pe-red-v4.txt"
  timeout 10 docker exec "$PE" ip -6 route show table 10 >"$ARTIFACT_DIR/$layout-pe-red-v6.txt"
  timeout 10 docker exec "$PE" ip route show table 11 >"$ARTIFACT_DIR/$layout-pe-blue-v4.txt"
  timeout 10 docker exec "$PE" ip -6 route show table 11 >"$ARTIFACT_DIR/$layout-pe-blue-v6.txt"
  timeout 10 docker exec "$PE" ip -6 route show "$RED_SID/128" >"$ARTIFACT_DIR/$layout-red-sid-route.txt"
  timeout 10 docker exec "$PE" ip -6 route show "$BLUE_SID/128" >"$ARTIFACT_DIR/$layout-blue-sid-route.txt"
  rbgp_cli "$PE" vrf --json >"$ARTIFACT_DIR/$layout-vrf.json"
  timeout 10 docker exec "$P" ip -6 route show >"$ARTIFACT_DIR/$layout-p-ipv6.txt"
  timeout 10 docker exec "$SRC" ip route show >"$ARTIFACT_DIR/$layout-src-ipv4.txt"
  timeout 10 docker exec "$SRC" ip -6 route show >"$ARTIFACT_DIR/$layout-src-ipv6.txt"
}

test_packed_red() {
  local layout=$1 fam
  local p_cap pe_cap host_cap
  for fam in v4 v6; do
    inner_patterns "$fam"
    set_src_route "$fam" "$RED_DEST" "$PACKED_RED"
    p_cap="$layout-pack-red-$fam-p"
    pe_cap="$layout-pack-red-$fam-pe"
    host_cap="$layout-pack-red-$fam-host"
    start_capture "$P" "$p_cap" eth0 "$CAP_FILTER"
    start_capture "$PE" "$pe_cap" eth0 "$CAP_FILTER"
    start_capture "$PE" "$host_cap" host-r "$HOST_FILTER" red-host
    ping_red "$fam" || fail "$layout: packed red $fam ping failed"
    stop_capture "$P" "$p_cap"
    stop_capture "$PE" "$pe_cap"
    stop_capture "$PE" "$host_cap"
    assert_capture "$P" "$p_cap" \
      "$SRC_UNDERLAY > $PACKED_RED" \
      "$SRC_UNDERLAY > $RED_SID" \
      "$INNER_REQ"
    assert_capture "$PE" "$pe_cap" \
      "$SRC_UNDERLAY > $RED_SID" \
      "$INNER_REQ"
    assert_capture_absent "$PE" "$pe_cap" "$SRC_UNDERLAY > $PACKED_RED"
    assert_capture "$PE" "$host_cap" "$INNER_REQ" "$INNER_REP"
  done
  pass "$layout: packed red IPv4/IPv6 shifts through P to $RED_SID and reaches the table-10 tenant"
}

test_wrong_function() {
  local layout=$1 fam
  local p_cap pe_cap red_cap blue_cap
  for fam in v4 v6; do
    inner_patterns "$fam"
    set_src_route "$fam" "$RED_DEST" "$PACKED_WRONG"
    set_src_route "$fam" "$BLUE_DEST" "$BLUE_SID"
    p_cap="$layout-wrong-$fam-p"
    pe_cap="$layout-wrong-$fam-pe"
    red_cap="$layout-wrong-$fam-red-host"
    blue_cap="$layout-wrong-$fam-blue-host"
    start_capture "$P" "$p_cap" eth0 "$CAP_FILTER"
    start_capture "$PE" "$pe_cap" eth0 "$CAP_FILTER"
    start_capture "$PE" "$red_cap" host-r "$HOST_FILTER" red-host
    start_capture "$PE" "$blue_cap" host-b "$HOST_FILTER" blue-host
    ping_red_must_fail "$fam" "$layout wrong-function"
    ping_blue "$fam" || fail "$layout: unrelated blue VRF $fam ping failed during wrong-function test"
    stop_capture "$P" "$p_cap"
    stop_capture "$PE" "$pe_cap"
    stop_capture "$PE" "$red_cap"
    stop_capture "$PE" "$blue_cap"
    assert_capture "$P" "$p_cap" \
      "$SRC_UNDERLAY > $PACKED_WRONG" \
      "$SRC_UNDERLAY > $WRONG_SID"
    assert_capture "$PE" "$pe_cap" \
      "$SRC_UNDERLAY > $WRONG_SID" \
      "$SRC_UNDERLAY > $BLUE_SID"
    assert_capture_absent "$PE" "$pe_cap" "$SRC_UNDERLAY > $RED_SID"
    assert_capture_absent "$PE" "$red_cap" 'echo request'
    assert_capture "$PE" "$blue_cap" "$BLUE_REQ" "$BLUE_REP"
    route_absent_ok "$PE" v6 "$WRONG_SID/128" \
      || fail "$layout: PE unexpectedly has a route for wrong-function SID $WRONG_SID"
  done
  pass "$layout: wrong function $WRONG_SID does not reach red tenant; blue VRF stays up IPv4/IPv6"
}

test_no_p_action() {
  local layout=$1 fam
  local p_cap red_cap blue_cap p_cap2 red_cap2 p_cap3 host_cap3
  p_del_action
  p_action_absent_ok || fail "$layout: P action route still present after deletion"
  for fam in v4 v6; do
    inner_patterns "$fam"
    # Packed path must fail with the P action removed.
    set_src_route "$fam" "$RED_DEST" "$PACKED_RED"
    p_cap="$layout-nop-$fam-p"
    red_cap="$layout-nop-packed-$fam-red-host"
    start_capture "$P" "$p_cap" eth0 "$CAP_FILTER"
    start_capture "$PE" "$red_cap" host-r "$HOST_FILTER" red-host
    ping_red_must_fail "$fam" "$layout no-P packed"
    stop_capture "$P" "$p_cap"
    stop_capture "$PE" "$red_cap"
    assert_capture "$P" "$p_cap" "$SRC_UNDERLAY > $PACKED_RED"
    assert_capture_absent "$P" "$p_cap" "$SRC_UNDERLAY > $RED_SID"
    assert_capture_absent "$PE" "$red_cap" 'echo request'

    # Direct one-SID delivery must still work without any P action.
    set_src_route "$fam" "$RED_DEST" "$RED_SID"
    set_src_route "$fam" "$BLUE_DEST" "$BLUE_SID"
    p_cap2="$layout-nop-direct-$fam-p"
    red_cap2="$layout-nop-direct-$fam-red-host"
    blue_cap="$layout-nop-direct-$fam-blue-host"
    start_capture "$P" "$p_cap2" eth0 "$CAP_FILTER"
    start_capture "$PE" "$red_cap2" host-r "$HOST_FILTER" red-host
    start_capture "$PE" "$blue_cap" host-b "$HOST_FILTER" blue-host
    ping_red "$fam" || fail "$layout: direct red one-SID $fam ping failed without P action"
    ping_blue "$fam" || fail "$layout: direct blue one-SID $fam ping failed without P action"
    stop_capture "$P" "$p_cap2"
    stop_capture "$PE" "$red_cap2"
    stop_capture "$PE" "$blue_cap"
    assert_capture "$P" "$p_cap2" "$SRC_UNDERLAY > $RED_SID"
    assert_capture "$PE" "$red_cap2" "$INNER_REQ" "$INNER_REP"
    assert_capture "$PE" "$blue_cap" "$BLUE_REQ" "$BLUE_REP"
  done

  p_add_action
  for fam in v4 v6; do
    inner_patterns "$fam"
    set_src_route "$fam" "$RED_DEST" "$PACKED_RED"
    p_cap3="$layout-restored-$fam-p"
    host_cap3="$layout-restored-$fam-red-host"
    start_capture "$P" "$p_cap3" eth0 "$CAP_FILTER"
    start_capture "$PE" "$host_cap3" host-r "$HOST_FILTER" red-host
    ping_red "$fam" || fail "$layout: packed red $fam ping failed after restoring P action"
    stop_capture "$P" "$p_cap3"
    stop_capture "$PE" "$host_cap3"
    assert_capture "$P" "$p_cap3" \
      "$SRC_UNDERLAY > $PACKED_RED" \
      "$SRC_UNDERLAY > $RED_SID"
    assert_capture "$PE" "$host_cap3" "$INNER_REQ" "$INNER_REP"
  done
  pass "$layout: removing P action breaks only the packed path; direct one-SID red/blue and restored packed path work"
}

run_layout() {
  local layout=$1
  set_layout "$layout"
  printf '=== layout %s: block %s locator %s, red %s, blue %s ===\n' \
    "$layout" "$LOC_BLOCK" "$LOC_PREFIX" "$RED_SID" "$BLUE_SID"
  p_setup_layout
  dex "$PE" /usr/local/bin/rustbgpd --check --strict "/artifacts/configs/$layout.toml" \
    || fail "$layout: rustbgpd --check --strict rejected config"
  start_daemon "$PE" "$layout" "/artifacts/configs/$layout.toml"
  wait_for 40 "rustbgpd VRF status ready for layout $layout" \
    vrf_status_ok "$RED_SID" "$BLUE_SID"
  assert_sid_route "$PE" "$RED_SID" 10 "$layout red"
  assert_sid_route "$PE" "$BLUE_SID" 11 "$layout blue"
  dump_layout_evidence "$layout"
  pass "$layout: installed exact table-10 DT46 $RED_SID and table-11 DT46 $BLUE_SID"
  test_packed_red "$layout"
  test_wrong_function "$layout"
  test_no_p_action "$layout"
  stop_daemon "$PE" "$layout"
  wait_for 15 "layout $layout clean stop to remove local SID routes" layout_sids_gone
  p_remove_layout
  pass "$layout: clean stop removed local SID routes"
}

main() {
  printf 'SRv6 uSID packed transit lab, artifacts: %s\n' "$ARTIFACT_DIR"
  printf 'Topology: %s (source) -- %s (Linux P) -- %s (rustbgpd PE)\n' "$SRC" "$P" "$PE"
  preflight
  write_configs
  create_lab
  setup_pe_net
  setup_p_net
  setup_src_net
  pass "lab network ready: PE $PE_UNDERLAY, P $P_UNDERLAY, source $SRC_UNDERLAY"
  run_layout a
  run_layout b
  printf 'ALL PASS (%d checks); artifacts: %s\n' "$PASS" "$ARTIFACT_DIR"
}

main "$@"
