#!/usr/bin/env bash
# Networks lab: rustbgpd announces [[networks]] to two FRR neighbors in
# isolated Docker, an eBGP one over IPv4 and an iBGP one over IPv6.
#
# Checks, all read from FRR: both families at start with next-hop self and
# communities; reload add, change and remove; a rejected reload; a transaction
# that is aborted; an injected route and a neighbor's better route for the same
# prefix; and a graceful restart in which no own prefix is ever missing and each goes out ahead of
# End-of-RIB (tcpdump).
#
# A private internal bridge; no host network, module or sysctl changes.
#
# Run from the repository root:
#   BIN_DIR=target/debug bash tests/interop/scripts/lab-networks-frr.sh
# Optional:
#   ARTIFACT_DIR=/path  # default: a fresh UTC-timestamped /tmp directory
#   KEEP_LAB=1          # keep containers and network for inspection
#   FRR_IMAGE=...       # default: the FRR release pinned by the other labs
#   RB_IMAGE=...        # needs glibc >= 2.38, iproute2 and tcpdump;
#                       # default frr-run:trixie-10.7.1

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
BIN_DIR="$(realpath -e "${BIN_DIR:-$REPO_ROOT/target/debug}")"
RB_IMAGE="${RB_IMAGE:-frr-run:trixie-10.7.1}"
FRR_IMAGE="${FRR_IMAGE:-quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2}"
RUN_ID="networks-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
NET="$RUN_ID-net" RB="$RUN_ID-rb" EXT="$RUN_ID-ext" INT="$RUN_ID-int"
ARTIFACT_DIR="${ARTIFACT_DIR:-/tmp/networks-$(date -u +%Y%m%dT%H%M%SZ)-$$}"
mkdir -p "$ARTIFACT_DIR"
ARTIFACT_DIR="$(cd "$ARTIFACT_DIR" && pwd)"
RB6=fd00:91::1 EXT6=fd00:91::2 INT6=fd00:91::3
V4_A=192.0.2.0/24 V4_B=198.51.100.0/24 V4_C=203.0.113.0/24
V6_A=2001:db8:a::/48 V6_B=2001:db8:b::/48
PASS=0

pass() { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$*"; }

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  tail -30 "$ARTIFACT_DIR/rustbgpd.log" >&2 2>/dev/null || true
  for c in "$EXT" "$INT"; do
    frr "$c" 'show bgp ipv4 unicast' 'show bgp ipv6 unicast' >&2 2>/dev/null || true
  done
  exit 1
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM HUP
  if [ "${KEEP_LAB:-0}" = 1 ]; then
    printf 'KEEP_LAB=1: kept %s %s %s %s\n' "$RB" "$EXT" "$INT" "$NET" >&2
  else
    timeout 120 docker rm -f "$RB" "$EXT" "$INT" >/dev/null 2>&1 || true
    timeout 20 docker network rm "$NET" >/dev/null 2>&1 || true
  fi
  exit "$status"
}

in_rb() { timeout 40 docker exec "$RB" "$@"; }
rbgp() { in_rb rbgp -s unix:///run/rustbgpd/grpc.sock "$@"; }
frr() {
  local c=$1 args=()
  shift
  for command in "$@"; do args+=(-c "$command"); done
  timeout 15 docker exec "$c" vtysh "${args[@]}"
}

wait_for() { # seconds description command...
  local deadline=$((SECONDS + $1)) what=$2
  shift 2
  while ((SECONDS < deadline)); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 0.2
  done
  fail "timed out waiting for $what"
}

# The one path FRR holds for a prefix, as JSON; empty object without one.
path() { # container prefix
  local family=ipv4
  [[ $2 == *:* ]] && family=ipv6
  frr "$1" "show bgp $family unicast $2 json" | jq -c '.paths[0] // {}'
}
holds() { path "$1" "$2" | jq -e "$3" >/dev/null; } # container prefix jq-filter
has() { holds "$1" "$2" '.valid == true'; }
lacks() { holds "$1" "$2" '. == {}'; }

established_count() { # container peer
  frr "$1" "show bgp neighbors $2 json" |
    jq -e --arg p "$2" '.[$p] | select(.bgpState == "Established") | .connectionsEstablished'
}
sessions() { printf '%s %s\n' "$(established_count "$EXT" "$RB4")" "$(established_count "$INT" "$RB6")"; }
sessions_up() { sessions | grep -Eq '^[0-9]+ [0-9]+$'; }

write_config() { # file networks-toml
  cat >"$ARTIFACT_DIR/$1" <<TOML
config_epoch = 2

[global]
asn = 65001
router_id = "10.91.0.1"
listen_port = 179
listen_addresses = ["$RB4", "$RB6"]
runtime_state_dir = "/var/lib/rustbgpd"

[global.telemetry]
log_format = "json"

[global.telemetry.grpc_uds]
path = "/run/rustbgpd/grpc.sock"

$2

[policy.definitions.own-only]
default_action = "deny"

[[policy.definitions.own-only.statements]]
action = "permit"
match_route_type = "local"

[policy.definitions.none]
default_action = "deny"

[[neighbors]]
address = "$EXT4"
remote_asn = 65002
families = ["ipv4_unicast", "ipv6_unicast"]
local_ipv6_nexthop = "$RB6"
graceful_restart = true
gr_restart_time = 60
import_policy_chain = ["none"]
export_policy_chain = ["own-only"]

[[neighbors]]
address = "$INT6"
remote_asn = 65001
families = ["ipv6_unicast"]
graceful_restart = true
gr_restart_time = 60
TOML
}

# A confirmed apply needs the config in a directory that only root can write.
install_config() { in_rb install -D "/artifacts/$1" /etc/rustbgpd/config.toml; } # file

reload() { # file
  install_config "$1"
  rbgp reload >"$ARTIFACT_DIR/reload-${1%.toml}.log" 2>&1
}

start_daemon() {
  # shellcheck disable=SC2016 # expands in the container
  timeout 15 docker exec -d "$RB" sh -c \
    'echo $$ >/run/daemon.pid; exec rustbgpd /etc/rustbgpd/config.toml >>/artifacts/rustbgpd.log 2>&1'
  wait_for 30 'the daemon' rbgp health
}

start_frr() { # container config
  printf '%s\n' "$2" | docker exec -i "$1" sh -ec '
    cat > /etc/frr/frr.conf
    printf "bgpd=yes\nzebra=yes\nbgpd_options=\"-A 127.0.0.1\"\n" > /etc/frr/daemons
    : > /etc/frr/vtysh.conf
    chown -R frr:frr /etc/frr
    /usr/lib/frr/frrinit.sh start' >"$ARTIFACT_DIR/$1.start.log" 2>&1 || fail "FRR in $1"
}

for command in docker jq timeout od; do
  command -v "$command" >/dev/null || { echo "missing $command" >&2; exit 1; }
done
for image in "$RB_IMAGE" "$FRR_IMAGE"; do
  timeout 20 docker image inspect "$image" >/dev/null 2>&1 || { echo "no image $image" >&2; exit 1; }
done
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

lane=$((RANDOM % 200 + 20))
for attempt in 1 2 3 4 5; do
  timeout 20 docker network create --internal --subnet "172.31.$lane.0/24" "$NET" >/dev/null 2>&1 && break
  [ "$attempt" -lt 5 ] || fail 'no free subnet'
  lane=$((lane >= 219 ? 20 : lane + 1))
done
RB4=172.31.$lane.11 EXT4=172.31.$lane.12 INT4=172.31.$lane.13

run_node() { # name ipv4 ipv6 image
  timeout 120 docker run -d --pull never --name "$1" --privileged --memory 1g \
    --network "$NET" --ip "$2" \
    -v "$BIN_DIR/rustbgpd:/usr/local/bin/rustbgpd:ro" -v "$BIN_DIR/rbgp:/usr/local/bin/rbgp:ro" \
    -v "$ARTIFACT_DIR:/artifacts" --entrypoint sleep "$4" infinity >/dev/null
  timeout 60 docker exec "$1" sh -ec "
    echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6
    ip -6 addr add $3/64 dev eth0 nodad
    mkdir -p /run/rustbgpd /var/lib/rustbgpd"
}
run_node "$RB" "$RB4" "$RB6" "$RB_IMAGE"
run_node "$EXT" "$EXT4" "$EXT6" "$FRR_IMAGE"
run_node "$INT" "$INT4" "$INT6" "$FRR_IMAGE"

write_config start.toml "[[networks]]
prefixes = [\"$V4_A\", \"$V4_B\", \"$V6_A\"]
communities = [\"65001:100\"]
local_pref = 250"
install_config start.toml
in_rb rustbgpd --check --strict /etc/rustbgpd/config.toml >"$ARTIFACT_DIR/check.log" 2>&1 ||
  fail "--check --strict: $(cat "$ARTIFACT_DIR/check.log")"
start_daemon
start_frr "$EXT" "router bgp 65002
 bgp router-id 10.91.0.2
 no bgp ebgp-requires-policy
 neighbor $RB4 remote-as 65001
 address-family ipv6 unicast
  neighbor $RB4 activate
 exit-address-family"
start_frr "$INT" "router bgp 65001
 bgp router-id 10.91.0.3
 no bgp default ipv4-unicast
 neighbor $RB6 remote-as 65001
 address-family ipv6 unicast
  neighbor $RB6 activate
 exit-address-family"
wait_for 60 'both sessions' sessions_up

# Start: both families, next-hop self, communities; LOCAL_PREF to iBGP only.
tagged='.community.string == "65001:100" and .aspath.string == "65001" and .origin == "IGP"'
wait_for 20 "$V4_A" holds "$EXT" "$V4_A" "$tagged and .nexthops[0].ip == \"$RB4\""
wait_for 20 "$V4_B" holds "$EXT" "$V4_B" "$tagged"
wait_for 20 "$V6_A" holds "$EXT" "$V6_A" "$tagged and any(.nexthops[]; .ip == \"$RB6\")"
wait_for 20 "$V6_A over iBGP" holds "$INT" "$V6_A" \
  ".locPrf == 250 and .aspath.string == \"Local\" and any(.nexthops[]; .ip == \"$RB6\")"
rbgp --json rib received 0.0.0.0 >"$ARTIFACT_DIR/rib.json"
[ "$(jq '[.[] | select(.configured == true)] | length' "$ARTIFACT_DIR/rib.json")" = 3 ] ||
  fail 'rbgp rib does not mark three configured routes'
rbgp rib | grep -q config || fail 'rbgp rib text does not show config'
pass 'start: both families with next-hop self on eBGP and iBGP'

# Reload: add one per family, change one, remove one.
before=$(sessions)
write_config reload.toml "[[networks]]
prefixes = [\"$V4_A\", \"$V4_C\", \"$V6_B\"]
communities = [\"65001:100\"]
local_pref = 250

[[networks]]
prefixes = [\"$V6_A\"]
med = 7"
rbgp config diff /artifacts/reload.toml >"$ARTIFACT_DIR/diff.txt" 2>&1 || true
for line in "+ \[\[networks\]\] $V4_C" "+ \[\[networks\]\] $V6_B" \
  "~ \[\[networks\]\] $V6_A" "- \[\[networks\]\] $V4_B"; do
  grep -q -- "$line" "$ARTIFACT_DIR/diff.txt" || fail "config diff lacks: $line"
done
reload reload.toml || fail 'reload'
reloaded() {
  has "$EXT" "$V4_A" && has "$EXT" "$V4_C" && has "$EXT" "$V6_B" && lacks "$EXT" "$V4_B" &&
    holds "$EXT" "$V6_A" '.metric == 7 and (has("community") | not)' &&
    has "$INT" "$V6_B" && holds "$INT" "$V6_A" '.metric == 7'
}
wait_for 20 'the reloaded list' reloaded
pass 'reload: added, changed and removed'

# A file that does not load changes nothing.
write_config broken.toml "[[networks]]
prefixes = [\"192.0.2.1/24\"]"
if reload broken.toml; then fail 'a prefix with host bits was accepted'; fi
sleep 2
reloaded || fail 'the rejected reload changed what is announced'
install_config reload.toml
pass 'rejected reload: nothing changed'

# A transaction back to the first list, then abort.
rc=0
rbgp --json config plan /artifacts/start.toml >"$ARTIFACT_DIR/plan.json" || rc=$?
[ "$rc" = 2 ] || fail "config plan exited $rc"
rbgp --json config apply /artifacts/start.toml --confirm-id own --confirm-timeout 120 \
  --expected-runtime-snapshot-token "$(jq -er .runtime_snapshot_token "$ARTIFACT_DIR/plan.json")" \
  --plan-token "$(jq -er .plan_token "$ARTIFACT_DIR/plan.json")" \
  >"$ARTIFACT_DIR/apply.json" || fail 'config apply'
applied() {
  has "$EXT" "$V4_B" && lacks "$EXT" "$V4_C" && lacks "$INT" "$V6_B" &&
    holds "$EXT" "$V6_A" '.community.string == "65001:100"'
}
wait_for 20 'the applied list' applied
rbgp --json config abort own >"$ARTIFACT_DIR/abort.json" || fail 'config abort'
wait_for 20 'the list after the abort' reloaded
pass 'transaction: applied, then undone by abort'

# An injected route for an own prefix: both exist, each side removes its own.
rbgp rib add "$V4_A" --next-hop 0.0.0.0 --local-pref 300 --med 99 >/dev/null || fail 'rib add'
wait_for 20 'the injected route' holds "$EXT" "$V4_A" '.metric == 99'
if rbgp rib delete "$V4_A" --path-id 4294967295 >"$ARTIFACT_DIR/refused.log" 2>&1; then
  fail 'the API deleted a configured route'
fi
rbgp rib delete "$V4_A" >/dev/null || fail 'rib delete'
wait_for 20 'the configured route again' holds "$EXT" "$V4_A" "$tagged and .metric == null"
pass 'injected route: wins while present, and the own prefix returns'

# The iBGP neighbor announces an own prefix with a higher LOCAL_PREF.
twin() { # best_reason number-of-candidates
  rbgp --json rib --prefix "$V6_A" --explain >"$ARTIFACT_DIR/twin.json" &&
    jq -e ".best_reason == \"$1\" and (.candidates | length) == $2" "$ARTIFACT_DIR/twin.json" >/dev/null
}
frr "$INT" 'configure terminal' "ipv6 route $V6_A Null0" \
  'route-map better permit 10' 'set local-preference 900' 'exit' \
  'router bgp 65001' 'address-family ipv6 unicast' \
  "network $V6_A route-map better" >/dev/null
wait_for 20 "the neighbor's route" twin configured_network 1
sleep 1
holds "$EXT" "$V6_A" '.metric == 7 and .aspath.string == "65001"' ||
  fail "a neighbor's route displaced an own prefix"
frr "$INT" 'configure terminal' 'router bgp 65001' 'address-family ipv6 unicast' \
  "no network $V6_A" >/dev/null
wait_for 20 "the neighbor's withdrawal" twin only_path 0
pass "neighbor's better route: kept as a candidate, never announced instead"

[ "$(sessions)" = "$before" ] || fail "a session was reset: $before, now $(sessions)"
pass 'no session was reset'

# Graceful restart. FRR keeps the prefixes as stale while the daemon is down and
# until End-of-RIB; a sampler looks at all of them the whole time.
own=("$V4_A" "$V4_C" "$V6_A" "$V6_B")
all_own() { # jq-filter
  local prefix
  for prefix in "${own[@]}"; do holds "$EXT" "$prefix" "$1" || return 1; done
}
sampler() {
  while [ ! -e "$ARTIFACT_DIR/restart.done" ]; do
    if all_own '.valid == true and .stale == true'; then
      echo stale
    elif all_own '.valid == true'; then
      echo held
    else
      echo missing
    fi
  done >"$ARTIFACT_DIR/samples.txt"
}
timeout 15 docker exec -d "$RB" sh -c \
  "echo \$\$ >/run/tcpdump.pid; exec tcpdump -Z root -i eth0 --immediate-mode -s0 -U -w /artifacts/restart.pcap 'host $EXT4 and src host $RB4 and tcp port 179' 2>/artifacts/tcpdump.log"
wait_for 10 'tcpdump' test -s "$ARTIFACT_DIR/restart.pcap"
sampler &
# shellcheck disable=SC2016 # expands in the container
in_rb sh -c 'p=$(cat /run/daemon.pid); kill -TERM "$p"; while kill -0 "$p" 2>/dev/null; do sleep 0.1; done'
sleep 4
start_daemon
sessions_again() { sessions_up && [ "$(sessions)" != "$before" ]; }
wait_for 90 'the sessions after the restart' sessions_again
wait_for 60 'fresh paths after End-of-RIB' all_own '.valid == true and (.stale | not)'
wait_for 20 "$V6_A over iBGP after the restart" has "$INT" "$V6_A"
touch "$ARTIFACT_DIR/restart.done"
wait
grep -q missing "$ARTIFACT_DIR/samples.txt" && fail 'an own prefix went missing during the restart'
stale=$(grep -c stale "$ARTIFACT_DIR/samples.txt") || fail 'FRR never kept the prefixes as stale'
# shellcheck disable=SC2016 # expands in the container
in_rb sh -c 'kill -INT "$(cat /run/tcpdump.pid)"'
sleep 1
timeout 20 docker exec "$RB" tcpdump -nn -vv -r /artifacts/restart.pcap \
  >"$ARTIFACT_DIR/restart.txt" 2>"$ARTIFACT_DIR/restart.err"
# RFC 4724: the IPv4 End-of-RIB is an empty UPDATE (23 octets), the IPv6 one
# carries an empty MP_UNREACH_NLRI (29 octets).
awk -v a4="$V4_A" -v c4="$V4_C" -v a6="$V6_A" -v b6="$V6_B" '
  /Update Message/ { eor4 = eor4 ? eor4 : /length: 23$/ * NR; eor6 = eor6 ? eor6 : /length: 29$/ * NR }
  index($0, a4) || index($0, c4) { n4++; last4 = NR }
  index($0, a6) || index($0, b6) { n6++; last6 = NR }
  END { exit !(n4 == 2 && n6 == 2 && eor4 && eor6 && last4 < eor4 && last6 < eor6) }
' "$ARTIFACT_DIR/restart.txt" || fail 'an own prefix is not ahead of the End-of-RIB of its family'
pass "graceful restart: $(wc -l <"$ARTIFACT_DIR/samples.txt") samples without a gap, $stale stale; own prefixes ahead of End-of-RIB"

printf '%s checks passed; artifacts in %s\n' "$PASS" "$ARTIFACT_DIR"
