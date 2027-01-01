#!/usr/bin/env bash
# SRv6 VPN edge slice 2 lab: two rustbgpd VRFs and FRR 10.7.1 exchange
# VPNv4/VPNv6 SRv6 services in both directions through automatic import into
# matching VRFs. rustbgpd installs the encap routes toward FRR's per-VRF SIDs
# and FRR installs the routes toward rustbgpd's SIDs, with no hand-made
# route. IPv4 and IPv6 ping in both directions through red and blue VRFs.
#
# The lab also checks VRF status and kernel route shapes, restarts local zebra,
# tests reduced and full SRv6 encapsulation, and measures packet loss with a
# 100 packets-per-second ping across withdrawal, BGP neighbor loss and return,
# underlay outage and restoration, clean restart and SIGKILL.
#
# Isolated containers on a private internal bridge; no host network, module or
# sysctl changes. Captures use tcpdump only.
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
RB_CONFIG="/etc/rustbgpd/config.toml"
RB_CONFIG_FULL="/artifacts/config-full.toml"
SID_METRIC=42760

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
sed 's/^encapsulation = "reduced"$/encapsulation = "full"/' "$CONFIG_RB" \
  >"$ARTIFACT_DIR/config-full.toml"
FRR_RED_SID=""
FRR_BLUE_SID=""
PASS=0
LOSS_SUMMARY="$ARTIFACT_DIR/loss-summary.txt"
TIMINGS_SUMMARY="$ARTIFACT_DIR/timings.txt"
: >"$LOSS_SUMMARY"
: >"$TIMINGS_SUMMARY"

pass() { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$*"; }

collect_diag() {
  printf -- '--- diagnostics (%s) ---\n' "$ARTIFACT_DIR" >&2
  if timeout 5 docker inspect "$RB" >/dev/null 2>&1; then
    timeout 5 docker exec "$RB" ip -6 route show >"$ARTIFACT_DIR/diag-rb-ipv6-routes.txt" 2>&1 || true
    timeout 5 docker exec "$RB" ip -6 route show table all >"$ARTIFACT_DIR/diag-rb-ipv6-all.txt" 2>&1 || true
    timeout 5 docker exec "$RB" ip route show table all >"$ARTIFACT_DIR/diag-rb-ipv4-all.txt" 2>&1 || true
    timeout 5 docker exec "$RB" /usr/local/bin/rbgp -s http://127.0.0.1:50051 \
      --token-file /run/rustbgpd/grpc-test-only-operator.token vrf --json \
      >"$ARTIFACT_DIR/diag-rb-vrf.json" 2>&1 || true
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

now_ms() { /usr/bin/date +%s%3N; }

# Poll a predicate every 50 ms and leave the elapsed time in WAIT_ELAPSED_MS.
timed_wait() {
  local max_ms=$1 desc=$2
  shift 2
  local start deadline
  start=$(now_ms)
  deadline=$((start + max_ms))
  while :; do
    if "$@" >/dev/null 2>&1; then
      return 0
    fi
    if [ "$(now_ms)" -ge "$deadline" ]; then
      fail "timed out after ${max_ms}ms waiting for $desc"
    fi
    sleep 0.05
  done
}

record_timing() { # label key=value...
  local label=$1
  shift
  printf '%s %s\n' "$label" "$*" >>"$TIMINGS_SUMMARY"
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
  grep -q '^encapsulation = "full"$' "$ARTIFACT_DIR/config-full.toml" \
    || fail "could not derive the full-encapsulation rustbgpd config"
  RUSTBGPD_BIN="$(realpath -e "$RUSTBGPD_BIN")"
  RBGP_BIN="$(realpath -e "$RBGP_BIN")"
  require_image "$FRR_IMAGE"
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
    -v "$(command -v ping):/usr/local/bin/ping:ro" \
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
    -v "$ARTIFACT_DIR:/artifacts:rw" \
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
    # Match the configured [srv6] source_address as the SRv6 tunnel source.
    if ! ip sr tunsrc set '"$RB_LOOP"' 2>/dev/null; then
      ip -6 addr add '"$RB_LOOP"'/128 dev eth0 nodad 2>/dev/null || true
    fi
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

rb_route_lines() { # family table
  if [ "$1" = v4 ]; then
    timeout 10 docker exec "$RB" ip route show table "$2" 2>/dev/null
  else
    timeout 10 docker exec "$RB" ip -6 route show table "$2" 2>/dev/null
  fi
}

rb_route_absent() { # family table dest
  local out line
  out=$(rb_route_lines "$1" "$2") || return 1
  line=$(printf '%s\n' "$out" | awk -v d="$3" '$1 == d')
  [ -z "$(printf '%s\n' "$line" | tr -d '[:space:]')" ]
}

rb_route_present() { # family table dest
  local out line
  out=$(rb_route_lines "$1" "$2") || return 1
  line=$(printf '%s\n' "$out" | awk -v d="$3" '$1 == d')
  [ "$(printf '%s\n' "$line" | grep -c '[^[:space:]]')" -eq 1 ]
}

# Automatic import: one encap row per remote prefix in each VRF table.
rb_import_route_ok() { # family table dest sid mode
  local out line
  out=$(rb_route_lines "$1" "$2") || return 1
  line=$(printf '%s\n' "$out" | awk -v d="$3" '$1 == d')
  [ "$(printf '%s\n' "$line" | grep -c '[^[:space:]]')" -eq 1 ] || return 1
  line=$(printf '%s\n' "$line" | tr -s '[:space:]' ' ')
  if [ "$5" = "encap.red" ]; then
    printf '%s\n' "$line" | grep -qF "encap seg6 mode encap.red segs 1 [ $4 ] dev eth0" || return 1
  else
    printf '%s\n' "$line" | grep -qF "encap seg6 mode encap segs 1 [ $4 ] dev eth0" || return 1
  fi
  printf '%s\n' "$line" | grep -qF "proto 197" || return 1
  printf '%s\n' "$line" | grep -qE "metric ${SID_METRIC}( |$)" || return 1
}

rb_import_route_absent() { # family table dest
  rb_route_absent "$1" "$2" "$3"
}

rb_imported_routes_present() { # mode
  local mode=${1:-encap.red}
  rb_import_route_ok v4 10 "$FRR_V4" "$FRR_RED_SID" "$mode" &&
  rb_import_route_ok v6 10 "$FRR_V6" "$FRR_RED_SID" "$mode" &&
  rb_import_route_ok v4 11 "$FRR_V4" "$FRR_BLUE_SID" "$mode" &&
  rb_import_route_ok v6 11 "$FRR_V6" "$FRR_BLUE_SID" "$mode"
}

rb_imported_routes_absent() {
  rb_import_route_absent v4 10 "$FRR_V4" &&
  rb_import_route_absent v6 10 "$FRR_V6" &&
  rb_import_route_absent v4 11 "$FRR_V4" &&
  rb_import_route_absent v6 11 "$FRR_V6"
}

assert_rb_imported_routes() { # tag mode
  local tag=$1 mode=${2:-encap.red}
  rb_imported_routes_present "$mode"     || fail "$tag: imported VRF encap routes are not the exact $mode shapes"
  rb_route_lines v4 10 >"$ARTIFACT_DIR/rb-table10-v4-$tag.txt"
  rb_route_lines v6 10 >"$ARTIFACT_DIR/rb-table10-v6-$tag.txt"
  rb_route_lines v4 11 >"$ARTIFACT_DIR/rb-table11-v4-$tag.txt"
  rb_route_lines v6 11 >"$ARTIFACT_DIR/rb-table11-v6-$tag.txt"
}

assert_rb_imported_routes_absent() { # tag
  local tag=$1
  rb_imported_routes_absent || fail "$tag: imported VRF encap routes remain"
}

rb_sid_route() { timeout 10 docker exec "$RB" ip -6 route show "$1/128" 2>/dev/null || true; }

rb_sid_route_ok() {
  local sid=$1 action=$2 table=$3 out normalized line
  out=$(rb_sid_route "$sid")
  [ "$(printf '%s\n' "$out" | grep -c '[^[:space:]]')" -eq 1 ] || return 1
  normalized=$(printf '%s\n' "$out" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//')
  printf '%s\n' "$normalized" | grep -qxE \
    "${sid}(/128)? encap seg6local action ${action} vrftable ${table} dev eth0 proto 197 metric ${SID_METRIC}( pref medium)?" || return 1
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
      .announced_routes == $ann and .imported_routes == $imp and
      .installed_routes == $inst and .waiting_routes == $wait and
      .rejected_routes == $rej and
      (.waiting_reasons | type == "object") and
      ([.waiting_reasons[]] | add // 0) == $wait and
      (.rejected_reasons | type == "object") and
      ([.rejected_reasons[]] | add // 0) == $rej) and
  any(.[]; .name == "blue" and .table_id == 11 and .rd == "65001:11" and
      .sids == ["fd00:1:1:b::", "fd00:1:1:c::"] and .ready == true and .reason == "" and
      .announced_routes == $ann and .imported_routes == $imp and
      .installed_routes == $inst and .waiting_routes == $wait and
      .rejected_routes == $rej and
      (.waiting_reasons | type == "object") and
      ([.waiting_reasons[]] | add // 0) == $wait and
      (.rejected_reasons | type == "object") and
      ([.rejected_reasons[]] | add // 0) == $rej)
JQ
)

status_counts_ok() { # announced imported installed waiting rejected
  rbgp_cli vrf --json 2>/dev/null \
    | jq -e --argjson ann "$1" --argjson imp "$2" --argjson inst "$3" \
      --argjson wait "$4" --argjson rej "$5" "$STATUS_JQ" >/dev/null 2>&1
}

status_baseline_ok() { status_counts_ok 2 2 2 0 0; }

status_ready_ok() {
  rbgp_cli vrf --json 2>/dev/null \
    | jq -e 'length == 2 and all(.[]; .ready == true and (.sids | length) > 0)' >/dev/null 2>&1
}

wait_status() { # secs label announced imported installed waiting rejected
  local secs=$1 label=$2
  shift 2
  wait_for "$secs" "$label VRF status" status_counts_ok "$@"
}

assert_status() { # label announced imported installed waiting rejected
  local label=$1
  shift
  rbgp_cli vrf --json >"$ARTIFACT_DIR/status-$label.json" \
    || fail "rbgp vrf --json failed ($label)"
  jq -e --argjson ann "$1" --argjson imp "$2" --argjson inst "$3" \
    --argjson wait "$4" --argjson rej "$5" "$STATUS_JQ" "$ARTIFACT_DIR/status-$label.json" >/dev/null \
    || { cat "$ARTIFACT_DIR/status-$label.json" >&2; fail "VRF status mismatch ($label)"; }
}

red_down_status_ok() {
  rbgp_cli vrf --json 2>/dev/null | jq -e '
    length == 2 and
    any(.[]; .name == "red" and .ready == false and (.reason | length) > 0 and
        .announced_routes == 0 and .imported_routes == 2 and
        .installed_routes == 0 and .waiting_routes == 2 and .rejected_routes == 0 and
        (.waiting_reasons | type == "object") and
        ([.waiting_reasons[]] | add // 0) == 2 and
        (.rejected_reasons | type == "object") and
        ([.rejected_reasons[]] | add // 0) == 0) and
    any(.[]; .name == "blue" and .table_id == 11 and .rd == "65001:11" and
        .sids == ["fd00:1:1:b::", "fd00:1:1:c::"] and .ready == true and .reason == "" and
        .announced_routes == 2 and .imported_routes == 2 and
        .installed_routes == 2 and .waiting_routes == 0 and .rejected_routes == 0 and
        .waiting_reasons == {} and .rejected_reasons == {})
  ' >/dev/null 2>&1
}

status_waiting_ok() {
  rbgp_cli vrf --json 2>/dev/null | jq -e '
    length == 2 and
    all(.[]; .ready == true and .reason == "" and .announced_routes == 2 and
        .imported_routes == 2 and .installed_routes == 0 and .waiting_routes == 2 and
        .rejected_routes == 0 and
        .waiting_reasons == {sid_unreachable: 2} and
        ([.waiting_reasons[]] | add // 0) == 2 and
        ([.waiting_reasons | keys[] | select(test("^[a-z0-9_]+$") == false)] | length == 0) and
        .rejected_reasons == {})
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

ping_rb_ok() { # vrf family src dst
  local fam=$2 src=$3 dst=$4 ns="${1}-host"
  case "$fam" in
    v4) timeout 6 docker exec "$RB" ip netns exec "$ns" ping -c 1 -W 2 -I "$src" "$dst" >/dev/null 2>&1 ;;
    v6) timeout 6 docker exec "$RB" ip netns exec "$ns" ping -6 -c 1 -W 2 -I "$src" "$dst" >/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}

ping_baseline_frr_to_rb() {
  ping_ok red v4 10.20.20.1 10.10.10.1 &&
  ping_ok red v6 fd10:20::1 fd10:10::1 &&
  ping_ok blue v4 10.20.20.2 10.10.10.2 &&
  ping_ok blue v6 fd10:20::2 fd10:10::2
}

ping_baseline_rb_to_frr() {
  ping_rb_ok red v4 10.10.10.1 10.20.20.1 &&
  ping_rb_ok red v6 fd10:10::1 fd10:20::1 &&
  ping_rb_ok blue v4 10.10.10.2 10.20.20.2 &&
  ping_rb_ok blue v6 fd10:10::2 fd10:20::2
}

ping_baseline() {
  ping_baseline_frr_to_rb &&
  ping_baseline_rb_to_frr
}

ping_added_frr_to_rb() {
  ping_ok red v4 10.20.20.1 10.10.30.1 &&
  ping_ok red v6 fd10:20::1 fd10:30::1 &&
  ping_ok blue v4 10.20.20.2 10.10.31.1 &&
  ping_ok blue v6 fd10:20::2 fd10:31::1
}

ping_added_rb_to_frr() {
  ping_rb_ok red v4 10.10.30.1 10.20.20.1 &&
  ping_rb_ok red v6 fd10:30::1 fd10:20::1 &&
  ping_rb_ok blue v4 10.10.31.1 10.20.20.2 &&
  ping_rb_ok blue v6 fd10:31::1 fd10:20::2
}

ping_added() {
  ping_added_frr_to_rb &&
  ping_added_rb_to_frr
}

ping_added_fails() {
  ! ping_ok red v4 10.20.20.1 10.10.30.1 &&
  ! ping_ok red v6 fd10:20::1 fd10:30::1 &&
  ! ping_ok blue v4 10.20.20.2 10.10.31.1 &&
  ! ping_ok blue v6 fd10:20::2 fd10:31::1 &&
  ! ping_rb_ok red v4 10.10.30.1 10.20.20.1 &&
  ! ping_rb_ok red v6 fd10:30::1 fd10:20::1 &&
  ! ping_rb_ok blue v4 10.10.31.1 10.20.20.2 &&
  ! ping_rb_ok blue v6 fd10:31::1 fd10:20::2
}

ping_baseline_fails() {
  ! ping_ok red v4 10.20.20.1 10.10.10.1 &&
  ! ping_ok blue v6 fd10:20::2 fd10:10::2
}

start_loss_ping() { # name family namespace src dst
  local name=$1 family=$2 ns=$3 src=$4 dst=$5
  # shellcheck disable=SC2016 # expanded inside the FRR container
  timeout 10 docker exec -d "$FRR" sh -ec '
    name=$1; family=$2; ns=$3; src=$4; dst=$5
    rm -f "/artifacts/$name.ping" "/artifacts/$name.pid"
    if [ "$family" = v6 ]; then
      ip netns exec "$ns" ping -6 -q -i 0.01 -W 1 -I "$src" "$dst" >"/artifacts/$name.ping" 2>&1 &
    else
      ip netns exec "$ns" ping -q -i 0.01 -W 1 -I "$src" "$dst" >"/artifacts/$name.ping" 2>&1 &
    fi
    child=$!
    echo "$child" >"/artifacts/$name.pid"
    wait "$child"
  ' sh "$name" "$family" "$ns" "$src" "$dst" || fail "could not start loss ping $name"
  local i=0
  while [ "$i" -lt 100 ]; do
    if [ -s "$ARTIFACT_DIR/$name.pid" ]; then
      return 0
    fi
    sleep 0.05
    i=$((i + 1))
  done
  fail "loss ping $name pid did not appear"
}

stop_loss_ping() { # name
  local name=$1
  # shellcheck disable=SC2016 # expanded inside the FRR container
  frr sh -ec '
    name=$1
    p=$(cat "/artifacts/$name.pid" 2>/dev/null || true)
    if [ -n "$p" ]; then
      kill -INT "$p" 2>/dev/null || true
      i=0
      while kill -0 "$p" 2>/dev/null && [ "$i" -lt 100 ]; do
        sleep 0.05
        i=$((i + 1))
      done
      if kill -0 "$p" 2>/dev/null; then kill -KILL "$p" 2>/dev/null || true; fi
    fi
  ' sh "$name"
  local i=0
  while [ "$i" -lt 50 ] && ! grep -q 'packets transmitted' "$ARTIFACT_DIR/$name.ping" 2>/dev/null; do
    sleep 0.05
    i=$((i + 1))
  done
}

ping_stats() { # name -> PING_SENT PING_RECV PING_LOSS PING_PCT
  local file="$ARTIFACT_DIR/$1.ping" line sent recv
  [ -s "$file" ] || fail "loss ping $1 produced no output"
  line=$(grep 'packets transmitted' "$file" | tail -1 || true)
  [ -n "$line" ] || { cat "$file" >&2; fail "loss ping $1 has no summary"; }
  read -r sent recv < <(
    printf '%s\n' "$line" | awk '{
      for (i=1; i<=NF; i++) {
        if ($i == "packets" && $(i+1) == "transmitted,") sent = $(i-1);
        if ($i == "received,") {
          if ($(i-1) == "packets") recv = $(i-2); else recv = $(i-1);
        }
      }
      print sent, recv
    }'
  )
  case "$sent" in ''|*[!0-9]*) fail "loss ping $1 summary has no transmitted count: $line" ;; esac
  case "$recv" in ''|*[!0-9]*) fail "loss ping $1 summary has no received count: $line" ;; esac
  PING_SENT=$sent
  PING_RECV=$recv
  PING_LOSS=$((sent - recv))
  PING_PCT=$(awk -v l="$PING_LOSS" -v s="$sent" 'BEGIN { if (s == 0) print "0.0"; else printf "%.1f", 100*l/s }')
}

assert_loss_ping() { # event name min_loss max_loss elapsed_ms
  local event=$1 name=$2 min_loss=$3 max_loss=$4 elapsed_ms=$5
  ping_stats "$name"
  local min_sent=$(( elapsed_ms * 60 / 1000 ))
  [ "$PING_SENT" -ge "$min_sent" ] || fail "$event $name sent only $PING_SENT packets in ${elapsed_ms}ms (expected 100 pps)"
  [ "$PING_SENT" -ge 100 ] || fail "$event $name sent only $PING_SENT packets"
  [ "$PING_RECV" -gt 0 ] || fail "$event $name received no packets"
  [ "$PING_LOSS" -ge "$min_loss" ] || fail "$event $name lost $PING_LOSS packets, expected at least $min_loss"
  [ "$PING_LOSS" -le "$max_loss" ] || fail "$event $name lost $PING_LOSS packets, expected at most $max_loss"
  printf '%s event=%s flow=%s sent=%s received=%s lost=%s loss_pct=%s elapsed_ms=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$event" "$name" "$PING_SENT" "$PING_RECV" \
    "$PING_LOSS" "$PING_PCT" "$elapsed_ms" >>"$LOSS_SUMMARY"
  pass "$event $name: sent=$PING_SENT received=$PING_RECV lost=$PING_LOSS (${PING_PCT}%) over ${elapsed_ms}ms"
}

assert_elapsed_le() { # label elapsed_ms max_ms
  local label=$1 elapsed_ms=$2 max_ms=$3
  record_timing "$label" "elapsed_ms=$elapsed_ms"
  [ "$elapsed_ms" -le "$max_ms" ] || fail "$label took ${elapsed_ms}ms, expected at most ${max_ms}ms"
  pass "$label transition in ${elapsed_ms}ms (bound ${max_ms}ms)"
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
    '10\.10\.10\.1 > 10\.20\.20\.1:.*ICMP.*echo request' \
    '10\.20\.20\.1 > 10\.10\.10\.1:.*ICMP.*echo reply' \
    'fd10:20::1 > fd10:10::1:.*ICMP6.*echo request' \
    'fd10:10::1 > fd10:20::1:.*ICMP6.*echo reply' \
    'fd10:10::1 > fd10:20::1:.*ICMP6.*echo request' \
    'fd10:20::1 > fd10:10::1:.*ICMP6.*echo reply' \
    '10\.20\.20\.2 > 10\.10\.10\.2:.*ICMP.*echo request' \
    '10\.10\.10\.2 > 10\.20\.20\.2:.*ICMP.*echo reply' \
    '10\.10\.10\.2 > 10\.20\.20\.2:.*ICMP.*echo request' \
    '10\.20\.20\.2 > 10\.10\.10\.2:.*ICMP.*echo reply' \
    'fd10:20::2 > fd10:10::2:.*ICMP6.*echo request' \
    'fd10:10::2 > fd10:20::2:.*ICMP6.*echo reply' \
    'fd10:10::2 > fd10:20::2:.*ICMP6.*echo request' \
    'fd10:20::2 > fd10:10::2:.*ICMP6.*echo reply'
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
    '10\.10\.30\.1 > 10\.20\.20\.1:.*ICMP.*echo request'
    '10\.20\.20\.1 > 10\.10\.30\.1:.*ICMP.*echo reply'
    'fd10:20::1 > fd10:30::1:.*ICMP6.*echo request'
    'fd10:30::1 > fd10:20::1:.*ICMP6.*echo reply'
    'fd10:30::1 > fd10:20::1:.*ICMP6.*echo request'
    'fd10:20::1 > fd10:30::1:.*ICMP6.*echo reply'
    '10\.20\.20\.2 > 10\.10\.31\.1:.*ICMP.*echo request'
    '10\.10\.31\.1 > 10\.20\.20\.2:.*ICMP.*echo reply'
    '10\.10\.31\.1 > 10\.20\.20\.2:.*ICMP.*echo request'
    '10\.20\.20\.2 > 10\.10\.31\.1:.*ICMP.*echo reply'
    'fd10:20::2 > fd10:31::1:.*ICMP6.*echo request'
    'fd10:31::1 > fd10:20::2:.*ICMP6.*echo reply'
    'fd10:31::1 > fd10:20::2:.*ICMP6.*echo request'
    'fd10:20::2 > fd10:31::1:.*ICMP6.*echo reply'
  )
  assert_capture "$name" "${patterns[@]}"
}

start_daemon() { # [config path inside rustbgpd container]
  local config=${1:-$RB_CONFIG}
  rm -f "$ARTIFACT_DIR/rustbgpd.pid"
  # shellcheck disable=SC2016 # expanded inside the rustbgpd container
  timeout 15 docker exec -d "$RB" sh -ec '
    config=$1
    /usr/local/bin/rustbgpd "$config" >>/artifacts/rustbgpd.log 2>&1 &
    echo $! > /artifacts/rustbgpd.pid
    wait $!
  ' sh "$config"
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

daemon_pid() { cat "$ARTIFACT_DIR/rustbgpd.pid" 2>/dev/null || true; }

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

withdraw_absent_ok() {
  status_counts_ok 2 2 2 0 0 &&
  extra_frr_absent &&
  rb_route_absent v4 10 "$EXTRA_RED_V4" &&
  rb_route_absent v6 10 "$EXTRA_RED_V6" &&
  rb_route_absent v4 11 "$EXTRA_BLUE_V4" &&
  rb_route_absent v6 11 "$EXTRA_BLUE_V6"
}

extra_restored_ok() {
  status_counts_ok 4 2 2 0 0 &&
  extra_frr_routes_present &&
  extra_frr_vpn_present &&
  rb_route_present v4 10 "$EXTRA_RED_V4" &&
  rb_route_present v6 10 "$EXTRA_RED_V6" &&
  rb_route_present v4 11 "$EXTRA_BLUE_V4" &&
  rb_route_present v6 11 "$EXTRA_BLUE_V6"
}

baseline_sids_ok() {
  rb_sid_route_ok "$SID_RED_DT46" End.DT46 10 &&
  rb_sid_route_ok "$SID_BLUE_DT4" End.DT4 11 &&
  rb_sid_route_ok "$SID_BLUE_DT6" End.DT6 11
}

neighbor_down_ok() {
  status_counts_ok 2 0 0 0 0 &&
  rb_imported_routes_absent &&
  baseline_sids_ok
}

baseline_state_ok() { # mode
  local mode=${1:-encap.red}
  status_baseline_ok &&
  baseline_frr_vpn_present &&
  baseline_frr_routes_present &&
  rb_imported_routes_present "$mode" &&
  baseline_sids_ok
}

underlay_waiting_ok() {
  status_waiting_ok &&
  rb_imported_routes_absent &&
  baseline_sids_ok
}

clean_stopped_ok() {
  rb_sid_route_absent "$SID_RED_DT46" &&
  rb_sid_route_absent "$SID_BLUE_DT4" &&
  rb_sid_route_absent "$SID_BLUE_DT6" &&
  rb_imported_routes_absent &&
  baseline_frr_absent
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
  [ "$(wc -l <"$ARTIFACT_DIR/before-zebra.txt")" -eq 7 ] || fail 'expected three SIDs and four imported encap routes'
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
  pass 'local zebra restart preserved three protocol 197 SIDs and four imported encap routes while rustbgpd was frozen'
}

# Review point 3: a more-specific local route covering the base address of an
# imported prefix. Two temporary FRR VRFs export 10.0.0.0/8 under the red
# import target with distinct explicit SIDs; the lower SID wins the import
# selection, so adding the second route changes only the SID of the existing
# kernel row. The local 10.0.0.0/24 must stay unchanged throughout.
shadowed_import_replace() { # [mode]
  local mode=${1:-encap.red}
  local sid_hi="fd00:2:2:ff02::"
  local sid_lo="fd00:2:2:ff01::"
  local route24 ready=0 i=0
  frr sh -ec '
    ip link add labhi type vrf table 12
    ip link set labhi up
    ip link add labhi-a type veth peer name labhi-b
    ip link set labhi-a master labhi
    ip link set labhi-a up
    ip link set labhi-b up
    ip addr add 10.0.0.1/8 dev labhi-a
    ip link add lablo type vrf table 13
    ip link set lablo up
    ip link add lablo-a type veth peer name lablo-b
    ip link set lablo-a master lablo
    ip link set lablo-a up
    ip link set lablo-b up
    ip addr add 10.0.0.2/8 dev lablo-a
  '
  while [ "$i" -lt 100 ]; do
    if frr vtysh -c 'show vrf' 2>/dev/null | grep -q '^vrf labhi .* table 12$' \
      && frr vtysh -c 'show vrf' 2>/dev/null | grep -q '^vrf lablo .* table 13$'; then
      ready=1
      break
    fi
    i=$((i + 1))
    sleep 0.1
  done
  [ "$ready" -eq 1 ] || fail "FRR did not learn temporary VRFs labhi and lablo"
  sleep 0.5

  frr vtysh -c 'configure terminal' \
    -c 'router bgp 65001 vrf labhi' \
    -c 'bgp router-id 10.20.0.2' \
    -c "sid vpn per-vrf export explicit $sid_hi" \
    -c 'address-family ipv4 unicast' \
    -c 'network 10.0.0.0/8' \
    -c 'rd vpn export 65001:112' \
    -c 'rt vpn export 65001:10' \
    -c 'export vpn' \
    -c 'exit-address-family' \
    -c 'exit' \
    || fail "FRR rejected the temporary labhi VRF config"
  wait_for 30 "FRR high-SID 10.0.0.0/8 import" \
    rb_import_route_ok v4 10 10.0.0.0/8 "$sid_hi" "$mode"

  rb ip route add 10.0.0.0/24 via 10.10.10.1 dev pe-r table 10
  route24=$(rb_route_lines v4 10 | awk '$1 == "10.0.0.0/24"')
  [ -n "$route24" ] || fail "more-specific 10.0.0.0/24 route was not installed"

  frr vtysh -c 'configure terminal' \
    -c 'router bgp 65001 vrf lablo' \
    -c 'bgp router-id 10.20.0.2' \
    -c "sid vpn per-vrf export explicit $sid_lo" \
    -c 'address-family ipv4 unicast' \
    -c 'network 10.0.0.0/8' \
    -c 'rd vpn export 65001:113' \
    -c 'rt vpn export 65001:10' \
    -c 'export vpn' \
    -c 'exit-address-family' \
    -c 'exit' \
    || fail "FRR rejected the temporary lablo VRF config"
  wait_for 30 "FRR low-SID 10.0.0.0/8 replace under shadowing /24" \
    rb_import_route_ok v4 10 10.0.0.0/8 "$sid_lo" "$mode"
  [ "$(rb_route_lines v4 10 | awk '$1 == "10.0.0.0/24"')" = "$route24" ] \
    || fail "10.0.0.0/24 changed during the shadowed SID replacement"

  frr vtysh -c 'configure terminal' \
    -c 'router bgp 65001 vrf lablo' \
    -c 'address-family ipv4 unicast' \
    -c 'no network 10.0.0.0/8' \
    -c 'exit-address-family' \
    -c 'exit'
  wait_for 30 "FRR lablo withdrawal restores high SID under shadowing /24" \
    rb_import_route_ok v4 10 10.0.0.0/8 "$sid_hi" "$mode"
  [ "$(rb_route_lines v4 10 | awk '$1 == "10.0.0.0/24"')" = "$route24" ] \
    || fail "10.0.0.0/24 changed when the shadowed SID reverted"

  frr vtysh -c 'configure terminal' \
    -c 'router bgp 65001 vrf labhi' \
    -c 'address-family ipv4 unicast' \
    -c 'no network 10.0.0.0/8' \
    -c 'exit-address-family' \
    -c 'exit'
  wait_for 30 "shadowed 10.0.0.0/8 deletion with 10.0.0.0/24 still present" \
    rb_import_route_absent v4 10 10.0.0.0/8
  [ "$(rb_route_lines v4 10 | awk '$1 == "10.0.0.0/24"')" = "$route24" ] \
    || fail "10.0.0.0/24 changed when the shadowed /8 was deleted"

  rb ip route del 10.0.0.0/24 via 10.10.10.1 dev pe-r table 10
  frr vtysh -c 'configure terminal' \
    -c 'no router bgp 65001 vrf lablo' \
    -c 'no router bgp 65001 vrf labhi'
  frr sh -ec '
    ip link del lablo-a 2>/dev/null || true
    ip link del labhi-a 2>/dev/null || true
    ip link del lablo 2>/dev/null || true
    ip link del labhi 2>/dev/null || true
  '
  wait_for 40 "baseline restored after shadowed SID change" baseline_state_ok "$mode"
  pass "shadowed /8: SID replaced, reverted and deleted while /24 stayed"
}

main() {
  printf 'SRv6 VPN edge slice 2 lab, artifacts: %s\n' "$ARTIFACT_DIR"
  printf 'Two rustbgpd VRFs and FRR import each other over VPNv4/VPNv6; no\n'
  printf 'hand-made return routes.\n'
  : >"$ARTIFACT_DIR/rustbgpd.log"

  preflight
  create_lab
  setup_rb_net
  setup_frr_net
  start_frr

  # Config check runs after the VRF devices exist inside the rustbgpd netns.
  rb /usr/local/bin/rustbgpd --check --strict "$RB_CONFIG" \
    || fail "rustbgpd --check --strict rejected the reduced lab config"
  rb /usr/local/bin/rustbgpd --check --strict "$RB_CONFIG_FULL" \
    || fail "rustbgpd --check --strict rejected the full lab config"

  # 1. Initial two-way automatic import: both daemons install encap routes,
  #    both directions ping in red and blue over IPv4 and IPv6.
  start_capture initial
  start_daemon "$RB_CONFIG"
  wait_for 30 "rustbgpd VRF status ready" status_ready_ok
  wait_status 40 initial 2 2 2 0 0
  assert_status initial 2 2 2 0 0
  assert_rb_sid_routes initial
  wait_for 40 "FRR VPNv4/VPNv6 routes from rustbgpd" baseline_frr_vpn_present
  wait_for 40 "FRR VRF encap routes toward rustbgpd SIDs" baseline_frr_routes_present
  timed_wait 45000 "reduced two-way automatic import" baseline_state_ok encap.red
  assert_rb_imported_routes initial encap.red
  frr vtysh -c "show bgp ipv4 vpn json" >"$ARTIFACT_DIR/live-ipv4.json"
  frr vtysh -c "show bgp ipv6 vpn json" >"$ARTIFACT_DIR/live-ipv6.json"
  frr ip -4 route show table all proto bgp >"$ARTIFACT_DIR/frr-ipv4.txt"
  frr ip -6 route show table all proto bgp >"$ARTIFACT_DIR/frr-ipv6.txt"
  assert_local_vpn_v4 initial
  assert_local_vpn_v6 initial
  wait_for 15 "initial IPv4/IPv6 pings in both directions" ping_baseline
  stop_capture initial
  assert_baseline_capture initial
  pass "initial: rustbgpd and FRR import each other, ping both ways, capture pass"

  rb ip route del table 10 "$FRR_V4" proto 197 metric "$SID_METRIC"
  wait_for 10 "red IPv4 import repaired after local deletion" rb_import_route_ok v4 10 "$FRR_V4" "$FRR_RED_SID" encap.red
  ping_baseline || fail "traffic failed after import repair"
  pass "external deletion repaired without a VPN update"

  restart_local_zebra

  # 2. Add connected prefixes on both VRFs, announce to FRR, and ping both ways.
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
  wait_status 40 add-connected 4 2 2 0 0
  assert_status add-connected 4 2 2 0 0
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
  assert_rb_imported_routes add-connected encap.red
  start_capture add-prefix
  wait_for 15 "pings both ways to added connected prefixes" ping_added
  wait_for 15 "baseline pings during add phase" ping_baseline
  stop_capture add-prefix
  assert_added_capture add-prefix
  pass "add connected prefix: announced in both VRFs, imported by FRR and pingable"

  # 3. Withdrawal and return at 100 pps on red IPv4 and blue IPv6 extra prefixes.
  start_loss_ping wd-red-v4 v4 red-host 10.20.20.1 10.10.30.1
  start_loss_ping wd-blue-v6 v6 blue-host fd10:20::2 fd10:31::1
  measure_start=$(now_ms)
  sleep 1
  ping_added || fail "loss pings are not reaching the extra prefixes before withdrawal"
  event_start=$(now_ms)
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
  timed_wait 20000 "withdrawal state in status, FRR and kernel" withdraw_absent_ok
  withdraw_ms=$(( $(now_ms) - event_start ))
  assert_elapsed_le withdraw "$withdraw_ms" 20000
  assert_status withdraw 2 2 2 0 0
  rbgp_cli rib vpn -a vpnv4 --json >"$ARTIFACT_DIR/rib-vpnv4-withdraw.json"
  rbgp_cli rib vpn -a vpnv6 --json >"$ARTIFACT_DIR/rib-vpnv6-withdraw.json"
  jq -e 'map(select(.peer_address == "0.0.0.0")) | length == 2' \
    "$ARTIFACT_DIR/rib-vpnv4-withdraw.json" >/dev/null || fail "VPNv4 local RIB count after withdrawal is not 2"
  jq -e 'map(select(.peer_address == "0.0.0.0")) | length == 2' \
    "$ARTIFACT_DIR/rib-vpnv6-withdraw.json" >/dev/null || fail "VPNv6 local RIB count after withdrawal is not 2"
  assert_local_absent withdraw "$RD_RED" "$EXTRA_RED_V4"
  assert_local_absent withdraw "$RD_RED" "$EXTRA_RED_V6"
  assert_local_absent withdraw "$RD_BLUE" "$EXTRA_BLUE_V4"
  assert_local_absent withdraw "$RD_BLUE" "$EXTRA_BLUE_V6"
  ! ping_ok red v4 10.20.20.1 10.10.30.1 || fail "withdrawn red IPv4 prefix still pings"
  ! ping_ok blue v6 fd10:20::2 fd10:31::1 || fail "withdrawn blue IPv6 prefix still pings"
  restore_start=$(now_ms)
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
  timed_wait 20000 "withdrawal return in status, FRR and kernel" extra_restored_ok
  restore_ms=$(( $(now_ms) - restore_start ))
  assert_elapsed_le withdraw-return "$restore_ms" 20000
  assert_status withdraw-return 4 2 2 0 0
  wait_for 15 "pings both ways restored after withdrawal" ping_added
  sleep 0.5
  measure_end=$(now_ms)
  stop_loss_ping wd-red-v4
  stop_loss_ping wd-blue-v6
  elapsed_ms=$(( measure_end - measure_start ))
  assert_loss_ping withdraw wd-red-v4 1 2000 "$elapsed_ms"
  assert_loss_ping withdraw wd-blue-v6 1 2000 "$elapsed_ms"
  pass "withdrawal: VPN, kernel and status transitions and 100 pps loss measured"

  # Return to the two baseline prefixes per VRF for the remaining phases.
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
  timed_wait 20000 "baseline prefixes restored after extra withdrawal" withdraw_absent_ok
  assert_status post-withdraw 2 2 2 0 0
  wait_for 15 "baseline pings both ways after extra removal" ping_baseline

  # 4. VRF device down and up: red withdraws and cleans its SID and imported
  #    rows, blue keeps forwarding both ways.
  rb ip link set red down
  wait_for 25 "red End.DT46 SID route removed after device down" \
    rb_sid_route_absent "$SID_RED_DT46"
  wait_for 30 "FRR red routes withdrawn after device down" red_down_frr_absent
  wait_for 20 "red not ready and blue still ready" red_down_status_ok
  rbgp_cli vrf --json >"$ARTIFACT_DIR/status-red-down.json"
  rb_import_route_absent v4 10 "$FRR_V4" || fail "red IPv4 imported route remains while red is down"
  rb_import_route_absent v6 10 "$FRR_V6" || fail "red IPv6 imported route remains while red is down"
  rb_sid_route_ok "$SID_BLUE_DT4" End.DT4 11 || fail "blue DT4 SID route lost while red device is down"
  rb_sid_route_ok "$SID_BLUE_DT6" End.DT6 11 || fail "blue DT6 SID route lost while red device is down"
  rb_import_route_ok v4 11 "$FRR_V4" "$FRR_BLUE_SID" encap.red || fail "blue IPv4 imported route lost while red is down"
  rb_import_route_ok v6 11 "$FRR_V6" "$FRR_BLUE_SID" encap.red || fail "blue IPv6 imported route lost while red is down"
  frr_route_ok v4 11 "$RB_V4" "$SID_BLUE_DT4" || fail "FRR blue IPv4 route lost while red device is down"
  frr_route_ok v6 11 "$RB_V6" "$SID_BLUE_DT6" || fail "FRR blue IPv6 route lost while red device is down"
  ping_ok blue v4 10.20.20.2 10.10.10.2 || fail "blue IPv4 ping failed while red device is down"
  ping_ok blue v6 fd10:20::2 fd10:10::2 || fail "blue IPv6 ping failed while red device is down"
  ping_rb_ok blue v4 10.10.10.2 10.20.20.2 || fail "blue IPv4 reverse ping failed while red device is down"
  ping_rb_ok blue v6 fd10:10::2 fd10:20::2 || fail "blue IPv6 reverse ping failed while red device is down"
  pass "VRF device down: red withdrawn, red SID and imports cleaned, blue unaffected"

  rb ip link set red up
  rb ip link set pe-r up
  rb sh -ec '
    ip addr replace 10.10.10.254/24 dev pe-r
    ip -6 addr replace fd10:10::254/64 dev pe-r nodad
    ip netns exec red-host ip link set host-r up
  '
  wait_for 25 "red End.DT46 SID route restored after device up" \
    rb_sid_route_ok "$SID_RED_DT46" End.DT46 10
  timed_wait 40000 "red two-way state restored after device up" baseline_state_ok encap.red
  assert_status red-up 2 2 2 0 0
  wait_for 40 "FRR red routes restored after device up" red_up_frr_present
  assert_rb_sid_routes red-up
  assert_rb_imported_routes red-up encap.red
  start_capture red-up
  wait_for 15 "pings both ways after red device up" ping_baseline
  stop_capture red-up
  assert_baseline_capture red-up
  pass "VRF device up: same red SID restored, imports return, pings both ways pass"

  # 5. Drop and restore the BGP session while leaving zebra and the
  #    other protocols running. The scale lab also exercises a TCP RST.
  start_loss_ping neighbor-red-v4 v4 red-host 10.20.20.1 10.10.10.1
  start_loss_ping neighbor-blue-v6 v6 blue-host fd10:20::2 fd10:10::2
  measure_start=$(now_ms)
  sleep 1
  ping_baseline || fail "baseline pings are not working before neighbor loss"
  event_start=$(now_ms)
  frr vtysh -c "configure terminal" -c "router bgp 65001" -c "neighbor $RB_LOOP shutdown"
  timed_wait 10000 "BGP neighbor loss transition" neighbor_down_ok
  down_ms=$(( $(now_ms) - event_start ))
  assert_elapsed_le neighbor-down "$down_ms" 10000
  assert_status neighbor-down 2 0 0 0 0
  assert_rb_imported_routes_absent neighbor-down
  ping_baseline_fails || fail "pings still succeed while the BGP neighbor is down"
  restore_start=$(now_ms)
  frr vtysh -c "configure terminal" -c "router bgp 65001" -c "no neighbor $RB_LOOP shutdown"
  timed_wait 30000 "BGP neighbor return transition" baseline_state_ok encap.red
  return_ms=$(( $(now_ms) - restore_start ))
  assert_elapsed_le neighbor-return "$return_ms" 30000
  assert_status neighbor-return 2 2 2 0 0
  assert_rb_imported_routes neighbor-return encap.red
  wait_for 15 "pings both ways after BGP neighbor return" ping_baseline
  sleep 0.5
  measure_end=$(now_ms)
  stop_loss_ping neighbor-red-v4
  stop_loss_ping neighbor-blue-v6
  elapsed_ms=$(( measure_end - measure_start ))
  assert_loss_ping neighbor-loss neighbor-red-v4 1 2500 "$elapsed_ms"
  assert_loss_ping neighbor-loss neighbor-blue-v6 1 2500 "$elapsed_ms"
  pass "neighbor loss and return: status, kernel and 100 pps loss measured"

  # 6. Underlay outage and restoration at 100 pps: removing the route to the
  #    FRR locator leaves BGP up but makes the remote SID unreachable.
  start_loss_ping underlay-red-v4 v4 red-host 10.20.20.1 10.10.10.1
  start_loss_ping underlay-blue-v6 v6 blue-host fd10:20::2 fd10:10::2
  measure_start=$(now_ms)
  sleep 1
  ping_baseline || fail "baseline pings are not working before underlay outage"
  event_start=$(now_ms)
  rb ip -6 route del fd00:2:2::/48 via "$FRR_UNDERLAY"
  timed_wait 15000 "underlay outage waiting state" underlay_waiting_ok
  outage_ms=$(( $(now_ms) - event_start ))
  assert_elapsed_le underlay-outage "$outage_ms" 15000
  rbgp_cli vrf --json >"$ARTIFACT_DIR/status-underlay-outage.json"
  assert_rb_sid_routes underlay-outage
  assert_rb_imported_routes_absent underlay-outage
  baseline_frr_vpn_present || fail "BGP VPN routes disappeared during underlay outage"
  baseline_frr_routes_present || fail "FRR routes toward rustbgpd disappeared during underlay outage"
  ping_baseline_fails || fail "pings still succeed while the FRR SID is unreachable"
  restore_start=$(now_ms)
  rb ip -6 route add fd00:2:2::/48 via "$FRR_UNDERLAY"
  timed_wait 15000 "underlay restoration transition" baseline_state_ok encap.red
  restore_ms=$(( $(now_ms) - restore_start ))
  assert_elapsed_le underlay-restore "$restore_ms" 15000
  assert_status underlay-restore 2 2 2 0 0
  assert_rb_imported_routes underlay-restore encap.red
  wait_for 15 "pings both ways after underlay restoration" ping_baseline
  sleep 0.5
  measure_end=$(now_ms)
  stop_loss_ping underlay-red-v4
  stop_loss_ping underlay-blue-v6
  elapsed_ms=$(( measure_end - measure_start ))
  assert_loss_ping underlay underlay-red-v4 1 2500 "$elapsed_ms"
  assert_loss_ping underlay underlay-blue-v6 1 2500 "$elapsed_ms"
  pass "underlay outage and restoration: waiting status, kernel and 100 pps loss measured"

  # 7. Clean restart at 100 pps: TERM cleans SIDs and imports, then same SIDs
  #    and routes come back with a new process.
  start_loss_ping clean-red-v4 v4 red-host 10.20.20.1 10.10.10.1
  start_loss_ping clean-blue-v6 v6 blue-host fd10:20::2 fd10:10::2
  measure_start=$(now_ms)
  sleep 1
  ping_baseline || fail "baseline pings are not working before clean restart"
  old_pid=$(daemon_pid)
  [ -n "$old_pid" ] || fail "could not find rustbgpd pid"
  event_start=$(now_ms)
  signal_daemon TERM
  timed_wait 30000 "clean stop cleanup" clean_stopped_ok
  stop_ms=$(( $(now_ms) - event_start ))
  assert_elapsed_le clean-stop "$stop_ms" 30000
  assert_rb_sid_routes_absent normal-stop
  assert_rb_imported_routes_absent normal-stop
  ping_baseline_fails || fail "pings still succeed after clean stop"
  restore_start=$(now_ms)
  start_daemon "$RB_CONFIG"
  new_pid=$(daemon_pid)
  [ -n "$new_pid" ] && [ "$new_pid" != "$old_pid" ] \
    || fail "clean restart did not start a new rustbgpd pid ($old_pid -> $new_pid)"
  timed_wait 45000 "clean restart ready with same SIDs and imports" baseline_state_ok encap.red
  restart_ms=$(( $(now_ms) - restore_start ))
  assert_elapsed_le clean-restart "$restart_ms" 45000
  assert_status normal-restart 2 2 2 0 0
  assert_rb_sid_routes normal-restart
  assert_rb_imported_routes normal-restart encap.red
  wait_for 15 "pings both ways after clean restart" ping_baseline
  sleep 0.5
  measure_end=$(now_ms)
  stop_loss_ping clean-red-v4
  stop_loss_ping clean-blue-v6
  elapsed_ms=$(( measure_end - measure_start ))
  assert_loss_ping clean-restart clean-red-v4 1 2500 "$elapsed_ms"
  assert_loss_ping clean-restart clean-blue-v6 1 2500 "$elapsed_ms"
  start_capture normal-restart
  wait_for 15 "pings both ways during clean restart capture" ping_baseline
  stop_capture normal-restart
  assert_baseline_capture normal-restart
  pass "clean restart: withdraw/cleanup, same SIDs and routes restored, 100 pps loss measured"

  # 8. SIGKILL and restart at 100 pps: forwarding rows survive the crash,
  #    FRR marks paths stale, and restart adopts the same SIDs and imports.
  start_loss_ping sigkill-red-v4 v4 red-host 10.20.20.1 10.10.10.1
  start_loss_ping sigkill-blue-v6 v6 blue-host fd10:20::2 fd10:10::2
  measure_start=$(now_ms)
  sleep 1
  ping_baseline || fail "baseline pings are not working before SIGKILL"
  old_pid=$(daemon_pid)
  [ -n "$old_pid" ] || fail "could not find rustbgpd pid"
  event_start=$(now_ms)
  signal_daemon KILL
  assert_rb_sid_routes crash-leftover
  assert_rb_imported_routes crash-leftover encap.red
  ping_baseline || fail "pings failed while rustbgpd was dead despite surviving kernel rows"
  timed_wait 15000 "FRR GR stale paths after SIGKILL" frr_baseline_stale
  stale_ms=$(( $(now_ms) - event_start ))
  assert_elapsed_le sigkill-stale "$stale_ms" 15000
  restore_start=$(now_ms)
  start_daemon "$RB_CONFIG"
  new_pid=$(daemon_pid)
  [ -n "$new_pid" ] && [ "$new_pid" != "$old_pid" ] \
    || fail "SIGKILL restart did not start a new rustbgpd pid ($old_pid -> $new_pid)"
  timed_wait 45000 "SIGKILL restart ready with same SIDs and imports" baseline_state_ok encap.red
  restart_ms=$(( $(now_ms) - restore_start ))
  assert_elapsed_le sigkill-restart "$restart_ms" 45000
  assert_status sigkill-restart 2 2 2 0 0
  assert_rb_sid_routes sigkill-restart
  assert_rb_imported_routes sigkill-restart encap.red
  frr vtysh -c "show bgp ipv4 vpn json" >"$ARTIFACT_DIR/recovered-ipv4.json"
  frr vtysh -c "show bgp ipv6 vpn json" >"$ARTIFACT_DIR/recovered-ipv6.json"
  wait_for 15 "pings both ways after SIGKILL restart" ping_baseline
  sleep 0.5
  measure_end=$(now_ms)
  stop_loss_ping sigkill-red-v4
  stop_loss_ping sigkill-blue-v6
  elapsed_ms=$(( measure_end - measure_start ))
  assert_loss_ping sigkill sigkill-red-v4 0 1000 "$elapsed_ms"
  assert_loss_ping sigkill sigkill-blue-v6 0 1000 "$elapsed_ms"
  start_capture sigkill-restart
  wait_for 15 "pings both ways during SIGKILL restart capture" ping_baseline
  stop_capture sigkill-restart
  assert_baseline_capture sigkill-restart
  pass "SIGKILL restart: surviving SIDs and imports adopted, 100 pps loss measured"

  # Review point 3: more-specific local /24 covers the base of an imported /8.
  shadowed_import_replace encap.red

  # 9. Full SRv6 encapsulation: restart with the full config and verify kernel
  #    rows use mode encap (not encap.red), status and both ping directions hold.
  signal_daemon TERM
  timed_wait 30000 "clean stop before full encapsulation" clean_stopped_ok
  start_daemon "$RB_CONFIG_FULL"
  wait_for 30 "rustbgpd VRF status ready with full encapsulation" status_ready_ok
  timed_wait 45000 "full encapsulation two-way import state" baseline_state_ok encap
  assert_status full 2 2 2 0 0
  assert_rb_sid_routes full
  assert_rb_imported_routes full encap
  if rb_imported_routes_present encap.red; then
    fail "full encapsulation still has encap.red imported routes"
  fi
  wait_for 15 "pings both ways with full encapsulation" ping_baseline
  start_capture full-baseline
  wait_for 15 "pings both ways during full encapsulation capture" ping_baseline
  stop_capture full-baseline
  assert_baseline_capture full-baseline
  pass "full encapsulation: full-mode imported rows, status and pings both ways pass"

  printf 'ALL PASS (%d checks); artifacts: %s\n' "$PASS" "$ARTIFACT_DIR"
  printf '%s\n' '--- loss summary ---'
  cat "$LOSS_SUMMARY"
  printf '%s\n' '--- transition timings ---'
  cat "$TIMINGS_SUMMARY"
}

main "$@"
