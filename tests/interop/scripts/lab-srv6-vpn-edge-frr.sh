#!/usr/bin/env bash
# SRv6 VPN edge slice 1 lab: two rustbgpd VRFs announce VPNv4/VPNv6 SRv6
# services to FRR 10.7.1, which imports them into matching VRFs and pings a
# host behind FRR into each rustbgpd VRF over the SID.
#
# Isolated containers on a private internal bridge; no host network, module or
# sysctl changes. Captures use tcpdump only.
#
# IMPORTANT: rustbgpd slice 1 does not import routes or forward toward FRR
# (slice 2). The reply path in this lab is a hand-made iproute2 route in each
# rustbgpd VRF table:
#   ip route replace table 10 10.20.20.0/24 encap seg6 mode encap.red segs <FRR red SID> dev eth0 proto 197
# and the equivalent IPv6/blue routes. This script installs them itself and
# prints a note.
#
# Run from the repository root:
#   BIN_DIR=target/debug bash tests/interop/scripts/lab-srv6-vpn-edge-frr.sh
# Optional:
#   ARTIFACT_DIR=/path  # default: a fresh UTC-timestamped /tmp directory
#   KEEP_LAB=1          # keep containers/volume/network for inspection
#   RB_IMAGE=...        # needs glibc >= 2.38, iproute2 and tcpdump;
#                       # default frr-run:trixie-10.7.1
#   FRR_IMAGE=...       # default pinned quay.io/frrouting/frr 10.7.1 digest
#
# Default images are pinned by digest or by name on the lab host. The script is
# self-contained for CI: it mounts the two freshly built binaries read-only,
# creates unique runner names, uses bounded waits and removes what it created.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
BIN_DIR="${BIN_DIR:-$REPO_ROOT/target/debug}"
RUSTBGPD_BIN="${RUSTBGPD_BIN:-$BIN_DIR/rustbgpd}"
RBGP_BIN="${RBGP_BIN:-$BIN_DIR/rbgp}"
FRR_IMAGE="${FRR_IMAGE:-quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2}"
RB_IMAGE="${RB_IMAGE:-frr-run:trixie-10.7.1}"
TOKEN_FIXTURE="$REPO_ROOT/tests/fixtures/grpc-test-only-operator.token"

CONFIG_RB="$REPO_ROOT/tests/interop/configs/rustbgpd-srv6-vpn-edge.toml"
CONFIG_FRR="$REPO_ROOT/tests/interop/configs/frr-srv6-vpn-edge.conf"
DAEMONS_FRR="$REPO_ROOT/tests/interop/configs/frr-srv6-vpn-edge-daemons"

RD_RED="65001:10"
RD_BLUE="65001:11"
SID_RED_DT46="fd00:1:1:a::"
SID_BLUE_DT4="fd00:1:1:b::"
SID_BLUE_DT6="fd00:1:1:c::"

RB_LOOP="fd00:111::1"
FRR_LOOP="fd00:222::2"
RB_UNDERLAY="fd00:20::11"
FRR_UNDERLAY="fd00:20::12"

RB_V4="10.10.10.0/24"
RB_V6="fd10:10::/64"
FRR_V4="10.20.20.0/24"
FRR_V6="fd10:20::/64"
EXTRA_RED_V4="10.10.30.0/24"
EXTRA_RED_V6="fd10:30::/64"
EXTRA_BLUE_V4="10.10.31.0/24"
EXTRA_BLUE_V6="fd10:31::/64"

RUN_ID="srv6edge-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
NET="${RUN_ID}-net"
RB="${RUN_ID}-rb"
FRR="${RUN_ID}-frr"
ZEBRA="${RUN_ID}-zebra"
VOL="${RUN_ID}-state"

if [ -z "${ARTIFACT_DIR:-}" ]; then
  ARTIFACT_DIR="${TMPDIR:-/tmp}/srv6-vpn-edge-$(date -u +%Y%m%dT%H%M%SZ)-$$"
fi
mkdir -p "$ARTIFACT_DIR"
ARTIFACT_DIR="$(cd "$ARTIFACT_DIR" && pwd)"
FRR_RED_SID=""
FRR_BLUE_SID=""
PASS=0

pass() { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$*"; }

collect_diag() {
  printf -- '--- diagnostics (%s) ---\n' "$ARTIFACT_DIR" >&2
  if timeout 5 docker inspect "$RB" >/dev/null 2>&1; then
    timeout 5 docker exec "$RB" ip -6 route show >"$ARTIFACT_DIR/diag-rb-ipv6-routes.txt" 2>&1 || true
    timeout 5 docker exec "$RB" ip -6 route show table all >"$ARTIFACT_DIR/diag-rb-ipv6-all.txt" 2>&1 || true
    timeout 5 docker exec "$RB" ip route show table all >"$ARTIFACT_DIR/diag-rb-ipv4-all.txt" 2>&1 || true
  fi
  if timeout 5 docker inspect "$FRR" >/dev/null 2>&1; then
    timeout 5 docker exec "$FRR" vtysh -c 'show bgp ipv4 vpn json' >"$ARTIFACT_DIR/diag-frr-vpnv4.json" 2>&1 || true
    timeout 5 docker exec "$FRR" vtysh -c 'show bgp ipv6 vpn json' >"$ARTIFACT_DIR/diag-frr-vpnv6.json" 2>&1 || true
    timeout 5 docker exec "$FRR" ip route show table all >"$ARTIFACT_DIR/diag-frr-ipv4-all.txt" 2>&1 || true
    timeout 5 docker exec "$FRR" ip -6 route show table all >"$ARTIFACT_DIR/diag-frr-ipv6-all.txt" 2>&1 || true
  fi
  if [ -s "$ARTIFACT_DIR/rustbgpd.log" ]; then
    printf '%s\n' '--- rustbgpd.log (tail) ---' >&2
    tail -40 "$ARTIFACT_DIR/rustbgpd.log" >&2 || true
  fi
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
    printf 'KEEP_LAB=1: retained containers %s %s, volume %s, network %s\n' "$RB" "$FRR" "$VOL" "$NET" >&2
  else
    timeout 10 docker rm -f "$ZEBRA" >/dev/null 2>&1 || true
    timeout 20 docker rm -f "$RB" >/dev/null 2>&1 || true
    timeout 20 docker rm -f "$FRR" >/dev/null 2>&1 || true
    timeout 20 docker volume rm "$VOL" >/dev/null 2>&1 || true
    timeout 20 docker network rm "$NET" >/dev/null 2>&1 || true
  fi
  exit "$status"
}

rb() { timeout 20 docker exec "$RB" "$@"; }
frr() { timeout 20 docker exec "$FRR" "$@"; }

rbgp_cli() {
  timeout 15 docker exec "$RB" /usr/local/bin/rbgp \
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
  require_image "$FRR_IMAGE"
  require_image "$RB_IMAGE"

  timeout 40 docker run --rm --pull never --memory 2g \
    -v "$RUSTBGPD_BIN:/usr/local/bin/rustbgpd:ro" \
    -v "$RBGP_BIN:/usr/local/bin/rbgp:ro" \
    --entrypoint sh "$RB_IMAGE" -ec '
      command -v ip >/dev/null
      command -v tcpdump >/dev/null
      /usr/local/bin/rustbgpd --version >/dev/null
      /usr/local/bin/rbgp --version >/dev/null
    ' || fail "rustbgpd container image $RB_IMAGE cannot run the host binaries or lacks ip/tcpdump (needs glibc >= 2.38)"

  timeout 20 docker run --rm --pull never --memory 2g --entrypoint /usr/lib/frr/bgpd "$FRR_IMAGE" --version 2>/dev/null \
    | grep -q '^bgpd version 10\.7\.1' \
    || fail "FRR image $FRR_IMAGE is not FRR 10.7.1"
  pass "preflight binaries and images (rustbgpd=$(basename "$RUSTBGPD_BIN"), FRR 10.7.1, runtime $RB_IMAGE)"
}

create_lab() {
  for name in "$RB" "$FRR" "$ZEBRA" "$VOL"; do
    if timeout 10 docker container inspect "$name" >/dev/null 2>&1 \
      || timeout 10 docker volume inspect "$name" >/dev/null 2>&1; then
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
  timeout 20 docker volume create "$VOL" >/dev/null
  mkdir -p "$ARTIFACT_DIR"
  timeout 30 docker run -d --pull never --name "$RB" --hostname rustbgpd --privileged \
    --memory 2g --network "$NET" \
    --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.conf.all.forwarding=1 \
    --sysctl net.vrf.strict_mode=1 \
    -v "$RUSTBGPD_BIN:/usr/local/bin/rustbgpd:ro" \
    -v "$RBGP_BIN:/usr/local/bin/rbgp:ro" \
    -v "$CONFIG_RB:/etc/rustbgpd/config.toml:ro" \
    -v "$VOL:/var/lib/rustbgpd/state:rw" \
    -v "$ARTIFACT_DIR:/artifacts:rw" \
    --entrypoint sleep "$RB_IMAGE" infinity >/dev/null

  timeout 30 docker run -d --pull never --name "$FRR" --hostname srv6-frr --privileged \
    --memory 2g --network "$NET" \
    --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.conf.all.forwarding=1 \
    --sysctl net.vrf.strict_mode=1 \
    -v "$CONFIG_FRR:/etc/frr/frr.conf:ro" \
    -v "$DAEMONS_FRR:/etc/frr/daemons:ro" \
    --entrypoint sleep "$FRR_IMAGE" infinity >/dev/null

  # Container-local root-owned 0600 token: the daemon runs as uid 0.
  timeout 15 docker exec -i "$RB" sh -ec '
    umask 077
    mkdir -p /run/rustbgpd
    cat > /run/rustbgpd/grpc-test-only-operator.token
    chmod 600 /run/rustbgpd/grpc-test-only-operator.token
  ' <"$TOKEN_FIXTURE" || fail "could not install gRPC token in rustbgpd container"
  pass "created isolated lab $RUN_ID"
}

setup_rb_net() {
  rb sh -ec '
    echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6
    echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6
    ip link set lo up
    ip link set eth0 up
    ip -6 addr add '"$RB_UNDERLAY"'/64 dev eth0 nodad
    ip -6 addr add '"$RB_LOOP"'/128 dev lo nodad
    ip -6 route add '"$FRR_LOOP"'/128 via '"$FRR_UNDERLAY"' src '"$RB_LOOP"'
    ip -6 route add fd00:2:2::/48 via '"$FRR_UNDERLAY"'
    mkdir -p /run/netns
    ip netns add red-host
    ip netns add blue-host
    # red VRF attachment: pe-r in VRF red, host-r in red-host netns.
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
    ip addr add 10.10.10.254/24 dev pe-r
    ip -6 addr add fd10:10::254/64 dev pe-r nodad
    ip netns exec red-host ip addr add 10.10.10.1/24 dev host-r
    ip netns exec red-host ip -6 addr add fd10:10::1/64 dev host-r nodad
    ip netns exec red-host ip route add default via 10.10.10.254 dev host-r
    ip netns exec red-host ip -6 route add default via fd10:10::254 dev host-r
    # blue VRF attachment: pe-b in VRF blue, host-b in blue-host netns.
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
    ip addr add 10.10.10.253/24 dev pe-b
    ip -6 addr add fd10:10::253/64 dev pe-b nodad
    ip netns exec blue-host ip addr add 10.10.10.2/24 dev host-b
    ip netns exec blue-host ip -6 addr add fd10:10::2/64 dev host-b nodad
    ip netns exec blue-host ip route add default via 10.10.10.253 dev host-b
    ip netns exec blue-host ip -6 route add default via fd10:10::253 dev host-b
    echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null || true
  '
}

setup_frr_net() {
  frr sh -ec '
    echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6
    echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6
    ip link set lo up
    ip link set eth0 up
    ip -6 addr add '"$FRR_UNDERLAY"'/64 dev eth0 nodad
    ip -6 addr add '"$FRR_LOOP"'/128 dev lo nodad
    ip -6 route add '"$RB_LOOP"'/128 via '"$RB_UNDERLAY"'
    ip -6 route add fd00:1:1::/48 via '"$RB_UNDERLAY"'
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
    ip addr add 10.20.20.254/24 dev pe-r
    ip -6 addr add fd10:20::254/64 dev pe-r nodad
    ip netns exec red-host ip addr add 10.20.20.1/24 dev host-r
    ip netns exec red-host ip -6 addr add fd10:20::1/64 dev host-r nodad
    ip netns exec red-host ip route add default via 10.20.20.254 dev host-r
    ip netns exec red-host ip -6 route add default via fd10:20::254 dev host-r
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
    ip addr add 10.20.20.253/24 dev pe-b
    ip -6 addr add fd10:20::253/64 dev pe-b nodad
    ip netns exec blue-host ip addr add 10.20.20.2/24 dev host-b
    ip netns exec blue-host ip -6 addr add fd10:20::2/64 dev host-b nodad
    ip netns exec blue-host ip route add default via 10.20.20.253 dev host-b
    ip netns exec blue-host ip -6 route add default via fd10:20::253 dev host-b
    echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null || true
  '
  timeout 8 docker exec "$FRR" ping -6 -c 1 -W 2 "$RB_LOOP" >/dev/null 2>&1 \
    || fail "underlay IPv6 path FRR -> rustbgpd loopback is not working"
  pass "underlay and VRF host namespaces are up"
}

frr_ready() { timeout 10 docker exec "$FRR" vtysh -c 'show version' >/dev/null 2>&1; }

frr_sid_route_ok() {
  local sid=$1 table=$2 out normalized
  out=$(timeout 10 docker exec "$FRR" ip -6 route show "$sid/128" 2>/dev/null) || return 1
  [ "$(printf '%s\n' "$out" | grep -c '[^[:space:]]')" -eq 1 ] || return 1
  normalized=$(printf '%s\n' "$out" | tr -s '[:space:]' ' ')
  printf '%s\n' "$normalized" | grep -qE "^${sid}(/128)? " || return 1
  printf '%s\n' "$normalized" | grep -qF "encap seg6local action End.DT46 vrftable $table" || return 1
}

frr_sids_ready() {
  timeout 10 docker exec "$FRR" vtysh -c 'show segment-routing srv6 locator loc1 sid json' \
    > "$ARTIFACT_DIR/frr-sids.json" 2>/dev/null || return 1
  jq -e '
    to_entries as $e |
    ([$e[] | select(.value.context.vrfName == "red" and .value.context.table == 10 and .value.behavior == "End.DT46")] | length == 1) and
    ([$e[] | select(.value.context.vrfName == "blue" and .value.context.table == 11 and .value.behavior == "End.DT46")] | length == 1)
  ' "$ARTIFACT_DIR/frr-sids.json" >/dev/null 2>&1 || return 1
  FRR_RED_SID=$(jq -r 'to_entries[] | select(.value.context.vrfName == "red") | .value.sid' "$ARTIFACT_DIR/frr-sids.json")
  FRR_BLUE_SID=$(jq -r 'to_entries[] | select(.value.context.vrfName == "blue") | .value.sid' "$ARTIFACT_DIR/frr-sids.json")
  case "$FRR_RED_SID" in fd00:2:2:*) ;; *) return 1 ;; esac
  case "$FRR_BLUE_SID" in fd00:2:2:*) ;; *) return 1 ;; esac
  [ "$FRR_RED_SID" != "$FRR_BLUE_SID" ] || return 1
  frr_sid_route_ok "$FRR_RED_SID" 10 || return 1
  frr_sid_route_ok "$FRR_BLUE_SID" 11 || return 1
}

start_frr() {
  frr sh -ec '
    touch /etc/frr/vtysh.conf
    mkdir -p /var/run/frr /var/log/frr
    chown frr:frr /etc/frr/vtysh.conf /var/run/frr /var/log/frr
    chmod 775 /var/run/frr
  '
  frr vtysh -C -f /etc/frr/frr.conf || fail "FRR config rejected by vtysh -C"
  timeout 10 docker exec "$FRR" /usr/lib/frr/bgpd --version >"$ARTIFACT_DIR/frr-version.txt" 2>&1 || true
  grep -q '^bgpd version 10\.7\.1' "$ARTIFACT_DIR/frr-version.txt" \
    || fail "FRR bgpd version is not 10.7.1"
  frr /usr/lib/frr/frrinit.sh start || fail "FRR failed to start"
  wait_for 20 "FRR vtysh" frr_ready
  wait_for 25 "FRR per-VRF SIDs and End.DT46 routes" frr_sids_ready
  pass "FRR 10.7.1 started; red SID $FRR_RED_SID, blue SID $FRR_BLUE_SID"
}

install_return_routes() {
  # Slice 2 gap: hand-made H.Encaps.Red return routes on rustbgpd.
  # Protocol 197 keeps the VRF route observer from exporting them as local routes.
  rb ip route replace table 10 "$FRR_V4" encap seg6 mode encap.red segs "$FRR_RED_SID" dev eth0 proto 197
  rb ip -6 route replace table 10 "$FRR_V6" encap seg6 mode encap.red segs "$FRR_RED_SID" dev eth0 proto 197
  rb ip route replace table 11 "$FRR_V4" encap seg6 mode encap.red segs "$FRR_BLUE_SID" dev eth0 proto 197
  rb ip -6 route replace table 11 "$FRR_V6" encap seg6 mode encap.red segs "$FRR_BLUE_SID" dev eth0 proto 197
}

rb_sid_route() { timeout 10 docker exec "$RB" ip -6 route show "$1/128" 2>/dev/null || true; }

rb_sid_route_ok() {
  local sid=$1 action=$2 table=$3 out normalized line
  out=$(rb_sid_route "$sid")
  [ "$(printf '%s\n' "$out" | grep -c '[^[:space:]]')" -eq 1 ] || return 1
  normalized=$(printf '%s\n' "$out" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//')
  printf '%s\n' "$normalized" | grep -qxE \
    "${sid}(/128)? encap seg6local action ${action} vrftable ${table} dev eth0 proto 197 metric 42760( pref medium)?" || return 1
}

rb_sid_route_absent() {
  local out
  out=$(rb_sid_route "$1")
  [ -z "$(printf '%s\n' "$out" | tr -d '[:space:]')" ]
}

assert_rb_sid_routes() {
  local tag=$1
  rb_sid_route_ok "$SID_RED_DT46" End.DT46 10 || fail "$tag: red End.DT46 SID route is not the exact owned shape"
  rb_sid_route_ok "$SID_BLUE_DT4" End.DT4 11 || fail "$tag: blue End.DT4 SID route is not the exact owned shape"
  rb_sid_route_ok "$SID_BLUE_DT6" End.DT6 11 || fail "$tag: blue End.DT6 SID route is not the exact owned shape"
  rb ip -6 route show >"$ARTIFACT_DIR/rb-ipv6-routes-$tag.txt"
}

assert_rb_sid_routes_absent() {
  local tag=$1
  rb_sid_route_absent "$SID_RED_DT46" || fail "$tag: red SID route still present"
  rb_sid_route_absent "$SID_BLUE_DT4" || fail "$tag: blue DT4 SID route still present"
  rb_sid_route_absent "$SID_BLUE_DT6" || fail "$tag: blue DT6 SID route still present"
}

STATUS_JQ=$(cat <<'JQ'
  length == 2 and
  (map(select(.name == "red")) | length == 1) and
  (map(select(.name == "blue")) | length == 1) and
  any(.[]; .name == "red" and .table_id == 10 and .rd == "65001:10" and
      .sids == ["fd00:1:1:a::"] and .ready == true and .reason == "" and
      .announced_routes == $count) and
  any(.[]; .name == "blue" and .table_id == 11 and .rd == "65001:11" and
      .sids == ["fd00:1:1:b::", "fd00:1:1:c::"] and .ready == true and .reason == "" and
      .announced_routes == $count)
JQ
)

status_count_ok() {
  rbgp_cli vrf --json 2>/dev/null \
    | jq -e --argjson count "$1" "$STATUS_JQ" >/dev/null 2>&1
}

status_ready_ok() {
  rbgp_cli vrf --json 2>/dev/null \
    | jq -e 'length == 2 and all(.[]; .ready == true and (.sids | length) > 0)' >/dev/null 2>&1
}

wait_status_count() {
  local want=$1 secs=$2 label=$3
  wait_for "$secs" "$label VRF status (announced_routes=$want)" status_count_ok "$want"
}

assert_status_count() {
  local want=$1 name=$2
  rbgp_cli vrf --json >"$ARTIFACT_DIR/status-$name.json" \
    || fail "rbgp vrf --json failed ($name)"
  jq -e --argjson count "$want" "$STATUS_JQ" "$ARTIFACT_DIR/status-$name.json" >/dev/null \
    || { cat "$ARTIFACT_DIR/status-$name.json" >&2; fail "VRF status mismatch ($name)"; }
}

red_down_status_ok() {
  rbgp_cli vrf --json 2>/dev/null | jq -e '
    length == 2 and
    any(.[]; .name == "red" and .ready == false and (.reason | length) > 0 and .announced_routes == 0) and
    any(.[]; .name == "blue" and .table_id == 11 and .rd == "65001:11" and
        .sids == ["fd00:1:1:b::", "fd00:1:1:c::"] and .ready == true and .reason == "" and
        .announced_routes == 2)
  ' >/dev/null 2>&1
}

# The peer is a GR helper. A crash leaves stale routes until fresh updates
# and End-of-RIB; unlike a clean stop, it does not send withdrawals.
frr_baseline_stale() {
  local afi prefix
  for afi in ipv4 ipv6; do
    prefix=$RB_V4
    if [ "$afi" = ipv6 ]; then prefix=$RB_V6; fi
    frr vtysh -c "show bgp $afi vpn json" >"$ARTIFACT_DIR/stale-$afi.json" || return 1
    jq -e --arg p "$prefix" '
      .routes.routeDistinguishers as $r |
      all(["65001:10","65001:11"][]; $r[.][$p][0].stale == true)
    ' "$ARTIFACT_DIR/stale-$afi.json" >/dev/null || return 1
  done
}

frr_vpn_present() { # family rd prefix
  timeout 10 docker exec "$FRR" vtysh -c "show bgp $1 vpn json" 2>/dev/null \
    | jq -e --arg rd "$2" --arg p "$3" \
      '((.routes.routeDistinguishers[$rd] // {})[$p] // []) | any(.[]; .valid == true and .stale != true)' >/dev/null 2>&1
}

frr_vpn_absent() { # family rd prefix
  timeout 10 docker exec "$FRR" vtysh -c "show bgp $1 vpn json" 2>/dev/null \
    | jq -e --arg rd "$2" --arg p "$3" \
      '((.routes.routeDistinguishers[$rd] // {})[$p] // []) | length == 0' >/dev/null 2>&1
}

frr_route_lines() { # family table
  if [ "$1" = v4 ]; then
    timeout 10 docker exec "$FRR" ip route show table "$2" 2>/dev/null
  else
    timeout 10 docker exec "$FRR" ip -6 route show table "$2" 2>/dev/null
  fi
}

frr_route_ok() { # family table dest sid
  local out line
  out=$(frr_route_lines "$1" "$2") || return 1
  line=$(printf '%s\n' "$out" | awk -v d="$3" '$1 == d')
  [ "$(printf '%s\n' "$line" | grep -c '[^[:space:]]')" -eq 1 ] || return 1
  printf '%s\n' "$line" | grep -qF "encap seg6 mode encap.red" || return 1
  printf '%s\n' "$line" | grep -qF "$4" || return 1
  printf '%s\n' "$line" | grep -qF "proto bgp" || return 1
}

frr_route_absent() { # family table dest
  local out line
  out=$(frr_route_lines "$1" "$2") || return 0
  line=$(printf '%s\n' "$out" | awk -v d="$3" '$1 == d')
  [ -z "$(printf '%s\n' "$line" | tr -d '[:space:]')" ]
}

baseline_frr_routes_present() {
  frr_route_ok v4 10 "$RB_V4" "$SID_RED_DT46" &&
  frr_route_ok v6 10 "$RB_V6" "$SID_RED_DT46" &&
  frr_route_ok v4 11 "$RB_V4" "$SID_BLUE_DT4" &&
  frr_route_ok v6 11 "$RB_V6" "$SID_BLUE_DT6"
}

baseline_frr_vpn_present() {
  frr_vpn_present ipv4 "$RD_RED" "$RB_V4" &&
  frr_vpn_present ipv6 "$RD_RED" "$RB_V6" &&
  frr_vpn_present ipv4 "$RD_BLUE" "$RB_V4" &&
  frr_vpn_present ipv6 "$RD_BLUE" "$RB_V6"
}

extra_frr_vpn_present() {
  frr_vpn_present ipv4 "$RD_RED" "$EXTRA_RED_V4" &&
  frr_vpn_present ipv6 "$RD_RED" "$EXTRA_RED_V6" &&
  frr_vpn_present ipv4 "$RD_BLUE" "$EXTRA_BLUE_V4" &&
  frr_vpn_present ipv6 "$RD_BLUE" "$EXTRA_BLUE_V6"
}

extra_frr_routes_present() {
  frr_route_ok v4 10 "$EXTRA_RED_V4" "$SID_RED_DT46" &&
  frr_route_ok v6 10 "$EXTRA_RED_V6" "$SID_RED_DT46" &&
  frr_route_ok v4 11 "$EXTRA_BLUE_V4" "$SID_BLUE_DT4" &&
  frr_route_ok v6 11 "$EXTRA_BLUE_V6" "$SID_BLUE_DT6"
}

extra_frr_absent() {
  frr_vpn_absent ipv4 "$RD_RED" "$EXTRA_RED_V4" &&
  frr_vpn_absent ipv6 "$RD_RED" "$EXTRA_RED_V6" &&
  frr_vpn_absent ipv4 "$RD_BLUE" "$EXTRA_BLUE_V4" &&
  frr_vpn_absent ipv6 "$RD_BLUE" "$EXTRA_BLUE_V6" &&
  frr_route_absent v4 10 "$EXTRA_RED_V4" &&
  frr_route_absent v6 10 "$EXTRA_RED_V6" &&
  frr_route_absent v4 11 "$EXTRA_BLUE_V4" &&
  frr_route_absent v6 11 "$EXTRA_BLUE_V6"
}

red_down_frr_absent() {
  frr_vpn_absent ipv4 "$RD_RED" "$RB_V4" &&
  frr_vpn_absent ipv6 "$RD_RED" "$RB_V6" &&
  frr_route_absent v4 10 "$RB_V4" &&
  frr_route_absent v6 10 "$RB_V6"
}

red_up_frr_present() {
  frr_vpn_present ipv4 "$RD_RED" "$RB_V4" &&
  frr_vpn_present ipv6 "$RD_RED" "$RB_V6" &&
  frr_route_ok v4 10 "$RB_V4" "$SID_RED_DT46" &&
  frr_route_ok v6 10 "$RB_V6" "$SID_RED_DT46"
}

baseline_frr_absent() {
  frr_route_absent v4 10 "$RB_V4" &&
  frr_route_absent v6 10 "$RB_V6" &&
  frr_route_absent v4 11 "$RB_V4" &&
  frr_route_absent v6 11 "$RB_V6" &&
  frr_vpn_absent ipv4 "$RD_RED" "$RB_V4" &&
  frr_vpn_absent ipv6 "$RD_RED" "$RB_V6" &&
  frr_vpn_absent ipv4 "$RD_BLUE" "$RB_V4" &&
  frr_vpn_absent ipv6 "$RD_BLUE" "$RB_V6"
}

ping_ok() { # vrf family src dst
  local fam=$2 src=$3 dst=$4 ns="${1}-host"
  case "$fam" in
    v4) timeout 6 docker exec "$FRR" ip netns exec "$ns" ping -c 1 -W 2 -I "$src" "$dst" >/dev/null 2>&1 ;;
    v6) timeout 6 docker exec "$FRR" ip netns exec "$ns" ping -6 -c 1 -W 2 -I "$src" "$dst" >/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}

ping_baseline() {
  ping_ok red v4 10.20.20.1 10.10.10.1 &&
  ping_ok red v6 fd10:20::1 fd10:10::1 &&
  ping_ok blue v4 10.20.20.2 10.10.10.2 &&
  ping_ok blue v6 fd10:20::2 fd10:10::2
}

ping_added() {
  ping_ok red v4 10.20.20.1 10.10.30.1 &&
  ping_ok red v6 fd10:20::1 fd10:30::1 &&
  ping_ok blue v4 10.20.20.2 10.10.31.1 &&
  ping_ok blue v6 fd10:20::2 fd10:31::1
}

ping_added_fails() {
  ! ping_ok red v4 10.20.20.1 10.10.30.1 &&
  ! ping_ok red v6 fd10:20::1 fd10:30::1 &&
  ! ping_ok blue v4 10.20.20.2 10.10.31.1 &&
  ! ping_ok blue v6 fd10:20::2 fd10:31::1
}

start_capture() { # name
  local name=$1
  rb sh -ec "
    rm -f /artifacts/$name.pcap /artifacts/$name.pid
    tcpdump -Z root -i eth0 --immediate-mode -s0 -n -e -vv -U -w /artifacts/$name.pcap 'ip6' \
      >/artifacts/$name.tcpdump.log 2>&1 </dev/null &
    echo \$! > /artifacts/$name.pid
  "
  local i=0
  while [ "$i" -lt 40 ]; do
    if rb test -s "/artifacts/$name.pid" && rb test -e "/artifacts/$name.pcap"; then
      sleep 0.3
      return 0
    fi
    sleep 0.1
    i=$((i + 1))
  done
  fail "capture $name did not start"
}

stop_capture() { # name
  local name=$1
  rb sh -ec "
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

assert_capture() { # name pattern...
  local name=$1 pat
  shift
  [ -s "$ARTIFACT_DIR/$name.pcap" ] || fail "capture $name is missing"
  timeout 15 docker exec "$RB" tcpdump -nn -e -vv -r "/artifacts/$name.pcap" \
    >"$ARTIFACT_DIR/$name.decode.txt" 2>"$ARTIFACT_DIR/$name.decode.err" \
    || fail "could not decode capture $name"
  for pat in "$@"; do
    grep -qE -- "$pat" "$ARTIFACT_DIR/$name.decode.txt" \
      || fail "capture $name missing expected pattern: $pat"
  done
}

capture_baseline_patterns() {
  printf '%s\n' \
    "> $SID_RED_DT46" \
    "> $SID_BLUE_DT4" \
    "> $SID_BLUE_DT6" \
    "> $FRR_RED_SID" \
    "> $FRR_BLUE_SID" \
    '10\.20\.20\.1 > 10\.10\.10\.1:.*ICMP.*echo request' \
    '10\.10\.10\.1 > 10\.20\.20\.1:.*ICMP.*echo reply' \
    'fd10:20::1 > fd10:10::1:.*ICMP6.*echo request' \
    'fd10:10::1 > fd10:20::1:.*ICMP6.*echo reply' \
    '10\.20\.20\.2 > 10\.10\.10\.2:.*ICMP.*echo request' \
    '10\.10\.10\.2 > 10\.20\.20\.2:.*ICMP.*echo reply' \
    'fd10:20::2 > fd10:10::2:.*ICMP6.*echo request' \
    'fd10:10::2 > fd10:20::2:.*ICMP6.*echo reply'
}

assert_baseline_capture() {
  local name=$1
  local -a patterns=()
  mapfile -t patterns < <(capture_baseline_patterns)
  assert_capture "$name" "${patterns[@]}"
}

assert_added_capture() {
  local name=$1
  local -a patterns=()
  mapfile -t patterns < <(capture_baseline_patterns)
  patterns+=(
    '10\.20\.20\.1 > 10\.10\.30\.1:.*ICMP.*echo request'
    '10\.10\.30\.1 > 10\.20\.20\.1:.*ICMP.*echo reply'
    'fd10:20::1 > fd10:30::1:.*ICMP6.*echo request'
    'fd10:30::1 > fd10:20::1:.*ICMP6.*echo reply'
    '10\.20\.20\.2 > 10\.10\.31\.1:.*ICMP.*echo request'
    '10\.10\.31\.1 > 10\.20\.20\.2:.*ICMP.*echo reply'
    'fd10:20::2 > fd10:31::1:.*ICMP6.*echo request'
    'fd10:31::1 > fd10:20::2:.*ICMP6.*echo reply'
  )
  assert_capture "$name" "${patterns[@]}"
}

start_daemon() {
  rm -f "$ARTIFACT_DIR/rustbgpd.pid"
  timeout 15 docker exec -d "$RB" sh -ec '
    /usr/local/bin/rustbgpd /etc/rustbgpd/config.toml >>/artifacts/rustbgpd.log 2>&1 &
    echo $! > /artifacts/rustbgpd.pid
    wait $!
  '
  local i=0
  while [ "$i" -lt 50 ]; do
    if [ -s "$ARTIFACT_DIR/rustbgpd.pid" ]; then
      return 0
    fi
    sleep 0.1
    i=$((i + 1))
  done
  fail "rustbgpd pid file did not appear"
}

signal_daemon() { # SIGNAL
  local sig=$1 pid
  pid=$(rb cat /artifacts/rustbgpd.pid 2>/dev/null || true)
  [ -n "$pid" ] || fail "no rustbgpd pid file"
  rb sh -ec "kill -$sig $pid 2>/dev/null || true"
  local i=0
  while [ "$i" -lt 300 ]; do
    if ! rb sh -ec "kill -0 $pid 2>/dev/null"; then
      return 0
    fi
    sleep 0.1
    i=$((i + 1))
  done
  fail "rustbgpd pid $pid did not exit after SIG$sig"
}

assert_local_vpn_v4() {
  local tag=$1 file="$ARTIFACT_DIR/rib-vpnv4-$1.json"
  rbgp_cli rib vpn -a vpnv4 --json >"$file" || fail "rbgp rib vpn v4 failed ($tag)"
  jq -e '
    map(select(.peer_address == "0.0.0.0")) as $l |
    ($l | length) == 2 and
    any($l[]; .afi_safi == "l3vpn_ipv4_unicast" and .route_distinguisher == "65001:10" and
      .prefix == "10.10.10.0/24" and .labels == [160] and .next_hop == "fd00:111::1" and
      (.extended_communities | index("RT:65001:10")) != null and
      .prefix_sid.flags == 192 and .prefix_sid.services[0].tlv_type == 5 and
      .prefix_sid.services[0].sids[0].sid_value == "fd00:1:1::" and
      .prefix_sid.services[0].sids[0].endpoint_behavior == 20 and
      .prefix_sid.services[0].sids[0].flags == 0 and
      .prefix_sid.services[0].sids[0].structures[0] ==
        {"locator_block_length":32,"locator_node_length":16,"function_length":16,
         "argument_length":0,"transposition_length":16,"transposition_offset":48}) and
    any($l[]; .afi_safi == "l3vpn_ipv4_unicast" and .route_distinguisher == "65001:11" and
      .prefix == "10.10.10.0/24" and .labels == [176] and .next_hop == "fd00:111::1" and
      (.extended_communities | index("RT:65001:11")) != null and
      .prefix_sid.flags == 192 and .prefix_sid.services[0].sids[0].endpoint_behavior == 19 and
      .prefix_sid.services[0].sids[0].sid_value == "fd00:1:1::")
  ' "$file" >/dev/null || fail "local VPNv4 RIB entries mismatch ($tag)"
}

assert_local_vpn_v6() {
  local tag=$1 file="$ARTIFACT_DIR/rib-vpnv6-$1.json"
  rbgp_cli rib vpn -a vpnv6 --json >"$file" || fail "rbgp rib vpn v6 failed ($tag)"
  jq -e '
    map(select(.peer_address == "0.0.0.0")) as $l |
    ($l | length) == 2 and
    any($l[]; .afi_safi == "l3vpn_ipv6_unicast" and .route_distinguisher == "65001:10" and
      .prefix == "fd10:10::/64" and .labels == [160] and .next_hop == "fd00:111::1" and
      (.extended_communities | index("RT:65001:10")) != null and
      .prefix_sid.flags == 192 and .prefix_sid.services[0].sids[0].endpoint_behavior == 20 and
      .prefix_sid.services[0].sids[0].sid_value == "fd00:1:1::") and
    any($l[]; .afi_safi == "l3vpn_ipv6_unicast" and .route_distinguisher == "65001:11" and
      .prefix == "fd10:10::/64" and .labels == [192] and .next_hop == "fd00:111::1" and
      (.extended_communities | index("RT:65001:11")) != null and
      .prefix_sid.flags == 192 and .prefix_sid.services[0].sids[0].endpoint_behavior == 18 and
      .prefix_sid.services[0].sids[0].sid_value == "fd00:1:1::")
  ' "$file" >/dev/null || fail "local VPNv6 RIB entries mismatch ($tag)"
}

assert_local_vpn_entries() { # tag rd prefix label behavior
  local tag=$1 rd=$2 prefix=$3 label=$4 behavior=$5
  local v4="$ARTIFACT_DIR/rib-vpnv4-$tag.json" v6="$ARTIFACT_DIR/rib-vpnv6-$tag.json"
  local file=""
  case "$prefix" in
    *:*) file="$v6" ;;
    *) file="$v4" ;;
  esac
  jq -e --arg rd "$rd" --arg p "$prefix" --argjson label "$label" --argjson beh "$behavior" '
    any(.[]; .peer_address == "0.0.0.0" and .route_distinguisher == $rd and .prefix == $p and
        .labels == [$label] and .next_hop == "fd00:111::1" and
        .prefix_sid.flags == 192 and
        .prefix_sid.services[0].sids[0].endpoint_behavior == $beh)
  ' "$file" >/dev/null || fail "local RIB missing $rd $prefix ($tag)"
}

assert_local_absent() { # tag rd prefix
  local tag=$1 rd=$2 prefix=$3
  local file="$ARTIFACT_DIR/rib-vpnv4-$tag.json"
  case "$prefix" in
    *:*) file="$ARTIFACT_DIR/rib-vpnv6-$tag.json" ;;
  esac
  jq -e --arg rd "$rd" --arg p "$prefix" '
    all(.[]; (.peer_address == "0.0.0.0" and .route_distinguisher == $rd and .prefix == $p) | not)
  ' "$file" >/dev/null || fail "local RIB still has $rd $prefix ($tag)"
}

# Use FRR's pinned image in the daemon's network namespace. Freeze the
# owner while zebra starts twice: a repair must not mask a deletion.
zebra_ready() {
  timeout 5 docker exec "$ZEBRA" vtysh -d zebra -c 'show ipv6 route' >"$ARTIFACT_DIR/zebra.txt" 2>&1 &&
    grep -q 'fd00:20::/64' "$ARTIFACT_DIR/zebra.txt"
}

ours() {
  rb ip -6 route show table main proto 197
  for table in 10 11; do
    rb ip route show table "$table" proto 197
    rb ip -6 route show table "$table" proto 197
  done
}

restart_local_zebra() {
  ours >"$ARTIFACT_DIR/before-zebra.txt"
  [ "$(wc -l <"$ARTIFACT_DIR/before-zebra.txt")" -eq 7 ] || fail 'expected three SIDs and four manual encap routes'
  rb sh -c "kill -STOP \"\$1\"" sh "$(cat "$ARTIFACT_DIR/rustbgpd.pid")"
  timeout 20 docker run --pull never -d --memory 1g --privileged --name "$ZEBRA" \
    --network "container:$RB" --entrypoint sh "$FRR_IMAGE" -ec '
      mkdir -p /run/frr; chown frr:frr /run/frr
      exec /usr/lib/frr/zebra -A 127.0.0.1 -f /dev/null
    ' >/dev/null
  wait_for 10 'local zebra startup' zebra_ready
  timeout 15 docker restart -t 3 "$ZEBRA" >/dev/null
  wait_for 10 'local zebra restart' zebra_ready
  ours >"$ARTIFACT_DIR/after-zebra.txt"
  diff -u "$ARTIFACT_DIR/before-zebra.txt" "$ARTIFACT_DIR/after-zebra.txt" || fail 'zebra changed protocol 197 routes'
  rb sh -c "kill -CONT \"\$1\"" sh "$(cat "$ARTIFACT_DIR/rustbgpd.pid")"
  timeout 10 docker rm -f "$ZEBRA" >/dev/null
  wait_for 10 'host pings after local zebra restart' ping_baseline
  pass 'local zebra restart preserved three protocol 197 SIDs and four encap routes while rustbgpd was frozen'
}

main() {
  printf 'SRv6 VPN edge slice 1 lab, artifacts: %s\n' "$ARTIFACT_DIR"
  printf 'NOTE: rustbgpd slice 1 does not import or forward toward FRR; reply\n'
  printf '      path uses hand-made iproute2 encap.red routes in the rustbgpd\n'
  printf '      red/blue VRF tables toward the FRR per-VRF SIDs.\n'
  : >"$ARTIFACT_DIR/rustbgpd.log"

  preflight
  create_lab
  setup_rb_net
  setup_frr_net
  start_frr
  install_return_routes

  # Config check runs after the VRF devices exist inside the rustbgpd netns.
  rb /usr/local/bin/rustbgpd --check --strict /etc/rustbgpd/config.toml \
    || fail "rustbgpd --check --strict rejected the lab config"

  # 1. Initial announcement, FRR import, kernel SID shapes and pings.
  start_capture initial
  start_daemon
  wait_for 30 "rustbgpd VRF status ready" status_ready_ok
  wait_status_count 2 40 initial
  assert_status_count 2 initial
  assert_rb_sid_routes initial
  wait_for 40 "FRR VPNv4/VPNv6 routes from rustbgpd" baseline_frr_vpn_present
  wait_for 40 "FRR VRF encap routes toward rustbgpd SIDs" baseline_frr_routes_present
  frr vtysh -c "show bgp ipv4 vpn json" >"$ARTIFACT_DIR/live-ipv4.json"
  frr vtysh -c "show bgp ipv6 vpn json" >"$ARTIFACT_DIR/live-ipv6.json"
  frr ip -4 route show table all proto bgp >"$ARTIFACT_DIR/frr-ipv4.txt"
  frr ip -6 route show table all proto bgp >"$ARTIFACT_DIR/frr-ipv6.txt"
  assert_local_vpn_v4 initial
  assert_local_vpn_v6 initial
  wait_for 10 "initial IPv4/IPv6 pings in red and blue VRFs" ping_baseline
  stop_capture initial
  assert_baseline_capture initial
  pass "initial: two VRFs announce VPNv4/VPNv6, FRR imports, pings and capture pass"

  restart_local_zebra

  # 2. Add and remove connected prefixes (distinct extra networks; the baseline overlaps).
  rb sh -ec '
    ip addr add 10.10.30.254/24 dev pe-r
    ip -6 addr add fd10:30::254/64 dev pe-r nodad
    ip addr add 10.10.31.254/24 dev pe-b
    ip -6 addr add fd10:31::254/64 dev pe-b nodad
    ip netns exec red-host ip addr add 10.10.30.1/24 dev host-r
    ip netns exec red-host ip -6 addr add fd10:30::1/64 dev host-r nodad
    ip netns exec blue-host ip addr add 10.10.31.1/24 dev host-b
    ip netns exec blue-host ip -6 addr add fd10:31::1/64 dev host-b nodad
  '
  wait_status_count 4 40 add-connected
  assert_status_count 4 add-connected
  wait_for 40 "FRR VPN routes for added connected prefixes" extra_frr_vpn_present
  wait_for 20 "FRR VRF encap routes for added prefixes" extra_frr_routes_present
  rbgp_cli rib vpn -a vpnv4 --json >"$ARTIFACT_DIR/rib-vpnv4-add-connected.json"
  rbgp_cli rib vpn -a vpnv6 --json >"$ARTIFACT_DIR/rib-vpnv6-add-connected.json"
  jq -e 'map(select(.peer_address == "0.0.0.0")) | length == 4' \
    "$ARTIFACT_DIR/rib-vpnv4-add-connected.json" >/dev/null || fail "VPNv4 local RIB count after add is not 4"
  jq -e 'map(select(.peer_address == "0.0.0.0")) | length == 4' \
    "$ARTIFACT_DIR/rib-vpnv6-add-connected.json" >/dev/null || fail "VPNv6 local RIB count after add is not 4"
  assert_local_vpn_entries add-connected "$RD_RED" "$EXTRA_RED_V4" 160 20
  assert_local_vpn_entries add-connected "$RD_RED" "$EXTRA_RED_V6" 160 20
  assert_local_vpn_entries add-connected "$RD_BLUE" "$EXTRA_BLUE_V4" 176 19
  assert_local_vpn_entries add-connected "$RD_BLUE" "$EXTRA_BLUE_V6" 192 18
  start_capture add-prefix
  wait_for 10 "pings to added connected prefixes" ping_added
  wait_for 10 "baseline pings during add phase" ping_baseline
  stop_capture add-prefix
  assert_added_capture add-prefix
  pass "add connected prefix: announced in both VRFs, imported by FRR and pingable"

  rb sh -ec '
    ip addr del 10.10.30.254/24 dev pe-r
    ip -6 addr del fd10:30::254/64 dev pe-r
    ip addr del 10.10.31.254/24 dev pe-b
    ip -6 addr del fd10:31::254/64 dev pe-b
    ip netns exec red-host ip addr del 10.10.30.1/24 dev host-r
    ip netns exec red-host ip -6 addr del fd10:30::1/64 dev host-r
    ip netns exec blue-host ip addr del 10.10.31.1/24 dev host-b
    ip netns exec blue-host ip -6 addr del fd10:31::1/64 dev host-b
  '
  wait_status_count 2 40 remove-connected
  assert_status_count 2 remove-connected
  wait_for 30 "FRR routes for removed connected prefixes gone" extra_frr_absent
  rbgp_cli rib vpn -a vpnv4 --json >"$ARTIFACT_DIR/rib-vpnv4-remove-connected.json"
  rbgp_cli rib vpn -a vpnv6 --json >"$ARTIFACT_DIR/rib-vpnv6-remove-connected.json"
  jq -e 'map(select(.peer_address == "0.0.0.0")) | length == 2' \
    "$ARTIFACT_DIR/rib-vpnv4-remove-connected.json" >/dev/null || fail "VPNv4 local RIB count after remove is not 2"
  jq -e 'map(select(.peer_address == "0.0.0.0")) | length == 2' \
    "$ARTIFACT_DIR/rib-vpnv6-remove-connected.json" >/dev/null || fail "VPNv6 local RIB count after remove is not 2"
  assert_local_absent remove-connected "$RD_RED" "$EXTRA_RED_V4"
  assert_local_absent remove-connected "$RD_RED" "$EXTRA_RED_V6"
  assert_local_absent remove-connected "$RD_BLUE" "$EXTRA_BLUE_V4"
  assert_local_absent remove-connected "$RD_BLUE" "$EXTRA_BLUE_V6"
  wait_for 10 "pings to removed connected prefixes fail" ping_added_fails
  pass "remove connected prefix: withdrawn from RIB, FRR and kernel routes gone"

  # 3. VRF device down and up: red withdraws and cleans its SID, blue stays up.
  rb ip link set red down
  wait_for 25 "red End.DT46 SID route removed after device down" \
    rb_sid_route_absent "$SID_RED_DT46"
  wait_for 30 "FRR red routes withdrawn after device down" red_down_frr_absent
  wait_for 20 "red not ready and blue still ready" red_down_status_ok
  rbgp_cli vrf --json >"$ARTIFACT_DIR/status-red-down.json"
  rb_sid_route_ok "$SID_BLUE_DT4" End.DT4 11 || fail "blue DT4 SID route lost while red device is down"
  rb_sid_route_ok "$SID_BLUE_DT6" End.DT6 11 || fail "blue DT6 SID route lost while red device is down"
  frr_route_ok v4 11 "$RB_V4" "$SID_BLUE_DT4" || fail "FRR blue IPv4 route lost while red device is down"
  frr_route_ok v6 11 "$RB_V6" "$SID_BLUE_DT6" || fail "FRR blue IPv6 route lost while red device is down"
  ping_ok blue v4 10.20.20.2 10.10.10.2 || fail "blue IPv4 ping failed while red device is down"
  ping_ok blue v6 fd10:20::2 fd10:10::2 || fail "blue IPv6 ping failed while red device is down"
  pass "VRF device down: red withdrawn, red SID cleaned, blue unaffected"

  rb ip link set red up
  rb ip link set pe-r up
  rb sh -ec '
    ip addr replace 10.10.10.254/24 dev pe-r
    ip -6 addr replace fd10:10::254/64 dev pe-r nodad
    ip netns exec red-host ip link set host-r up
  '
  install_return_routes
  wait_for 25 "red End.DT46 SID route restored after device up" \
    rb_sid_route_ok "$SID_RED_DT46" End.DT46 10
  wait_status_count 2 40 red-up
  assert_status_count 2 red-up
  wait_for 40 "FRR red routes restored after device up" red_up_frr_present
  assert_rb_sid_routes red-up
  start_capture red-up
  wait_for 10 "pings after red device up" ping_baseline
  stop_capture red-up
  assert_baseline_capture red-up
  pass "VRF device up: same red SID restored, FRR reimports, pings and capture pass"

  # 4. Normal restart: withdraw and remove SID routes, then restore same SIDs.
  signal_daemon TERM
  assert_rb_sid_routes_absent normal-stop
  wait_for 30 "FRR routes withdrawn on normal stop" baseline_frr_absent
  start_daemon
  wait_for 30 "rustbgpd VRF status ready after normal restart" status_ready_ok
  wait_status_count 2 40 normal-restart
  assert_status_count 2 normal-restart
  assert_rb_sid_routes normal-restart
  wait_for 40 "FRR routes restored after normal restart" baseline_frr_vpn_present
  wait_for 40 "FRR encap routes restored after normal restart" baseline_frr_routes_present
  start_capture normal-restart
  wait_for 10 "pings after normal restart" ping_baseline
  stop_capture normal-restart
  assert_baseline_capture normal-restart
  pass "normal restart: withdraw/cleanup, then same SIDs and routes restored"

  # 5. SIGKILL and restart: adopt own surviving SID routes.
  signal_daemon KILL
  assert_rb_sid_routes crash-leftover
  wait_for 15 "FRR GR marks all four paths stale after SIGKILL" frr_baseline_stale
  start_daemon
  wait_for 30 "rustbgpd VRF status ready after SIGKILL restart" status_ready_ok
  wait_status_count 2 40 sigkill-restart
  assert_status_count 2 sigkill-restart
  assert_rb_sid_routes sigkill-restart
  wait_for 40 "FRR routes restored after SIGKILL restart" baseline_frr_vpn_present
  wait_for 40 "FRR encap routes restored after SIGKILL restart" baseline_frr_routes_present
  frr vtysh -c "show bgp ipv4 vpn json" >"$ARTIFACT_DIR/recovered-ipv4.json"
  frr vtysh -c "show bgp ipv6 vpn json" >"$ARTIFACT_DIR/recovered-ipv6.json"
  start_capture sigkill-restart
  wait_for 10 "pings after SIGKILL restart" ping_baseline
  stop_capture sigkill-restart
  assert_baseline_capture sigkill-restart
  pass "SIGKILL restart: surviving SID routes adopted with the same SIDs"

  printf 'ALL PASS (%d checks); artifacts: %s\n' "$PASS" "$ARTIFACT_DIR"
  printf 'NOTE: return path used hand-made iproute2 encap.red routes on rustbgpd (slice 2 not built).\n'
}

main "$@"
