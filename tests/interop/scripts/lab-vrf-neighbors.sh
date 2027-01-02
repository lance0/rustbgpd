#!/usr/bin/env bash
# One address, three neighbors: a global FRR neighbor, an FRR neighbor in VRF
# blue and a BIRD neighbor in VRF red, all at 192.0.2.2 and fd00:2::2 on
# separate links, against one rustbgpd. Each sends the same prefixes. The lab
# checks that every table keeps its own routes, that the kernel routes of a VRF
# stay on the VRF's links, a neighbor reset, a VRF device that goes away and
# comes back, a daemon that starts without the device, and the planned stop.
#
# Isolated containers on private internal bridges; no host network changes.
#   BIN_DIR=target/debug bash tests/interop/scripts/lab-vrf-neighbors.sh
# Optional: ARTIFACT_DIR, KEEP_LAB=1, RB_IMAGE, FRR_IMAGE, BIRD_IMAGE
# WITH_RELOADS=1 also requires a daemon that can add and remove VRFs live.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
BIN_DIR="$(realpath -e "${BIN_DIR:-$REPO_ROOT/target/debug}")"
RB_IMAGE="${RB_IMAGE:-frr-run:trixie-10.7.1}"
FRR_IMAGE="${FRR_IMAGE:-frr-run:trixie-10.7.1}"
BIRD_IMAGE="${BIRD_IMAGE:-bird:v3.4.1-m101}"
for exe in rustbgpd rbgp; do test -x "$BIN_DIR/$exe"; done
for image in "$RB_IMAGE" "$FRR_IMAGE" "$BIRD_IMAGE"; do
  timeout 20 docker image inspect "$image" >/dev/null
done
[[ ${WITH_RELOADS:-0} == [01] ]] || { echo 'WITH_RELOADS must be 0 or 1' >&2; exit 2; }
ART="${ARTIFACT_DIR:-$(mktemp -d)}"; mkdir -p "$ART"; ART="$(cd "$ART" && pwd)"
RUN="vrfnbr-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
RB="$RUN-rb"; PASS=0
TABLES=(global blue red)

pass() { PASS=$((PASS + 1)); printf 'PASS: %s\n' "$*"; }
fail() {
  printf 'FAIL: %s\n' "$*" >&2
  tail -n "${LOG_TAIL:-5}" "$ART/rustbgpd.log" >&2 || true
  exit 1
}
cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [ "${KEEP_LAB:-0}" != 1 ]; then
    timeout 300 docker rm -f "$RB" "$RUN-global" "$RUN-blue" "$RUN-red" >/dev/null 2>&1 || true
    for t in "${TABLES[@]}"; do timeout 300 docker network rm "$RUN-net-$t" >/dev/null 2>&1 || true; done
  fi
  printf 'artifacts: %s\n' "$ART"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

rb() { timeout 20 docker exec "$RB" "$@"; }
rbgp() { rb rbgp -s unix:///tmp/rb/grpc.sock "$@"; }
dump() {
  for table in 100 1001 1002; do echo "== table $table"; rb sh -c "ip -d route show table $table; ip -6 -d route show table $table"; done
  rb ip route get 192.0.2.2 oif vrf-blue fibmatch || true; rb ip -6 route get fd00:2::2 oif vrf-blue fibmatch || true
  rb ip route get 192.0.2.2 vrf vrf-blue fibmatch || true
  rb python3 -c 'import urllib.request;print(urllib.request.urlopen("http://127.0.0.1:9179/metrics").read().decode())' | grep -i fib | grep -v '^#' || true
  rbgp neighbor || true; rbgp rib || true; rbgp rib fib || true; rbgp vrf || true
}
wait_for() {
  local secs=$1 what=$2; shift 2
  local end=$((SECONDS + secs))
  until "$@" >/dev/null 2>&1; do
    [ $SECONDS -lt $end ] || { dump; fail "$what (after ${secs}s)"; }
    sleep 0.3
  done
  pass "$what"
}

# One link per table. Docker's own addresses are replaced: every link has the
# same subnets.
start() {
  local name=$1; shift
  timeout 60 docker run -d --pull never --memory 1g --name "$name" --cap-add NET_ADMIN --cap-add NET_RAW \
    --cap-add SYS_NICE --sysctl net.ipv6.conf.all.disable_ipv6=0 --entrypoint sleep "$@" infinity >/dev/null
}
for t in "${TABLES[@]}"; do timeout 300 docker network create --internal --ipv6 "$RUN-net-$t" >/dev/null; done
start "$RB" --network "$RUN-net-global" -v "$BIN_DIR/rustbgpd:/usr/local/bin/rustbgpd:ro" \
  -v "$BIN_DIR/rbgp:/usr/local/bin/rbgp:ro" -v "$ART:/art" "$RB_IMAGE"
timeout 300 docker network connect "$RUN-net-blue" "$RB"
timeout 300 docker network connect "$RUN-net-red" "$RB"
start "$RUN-global" --network "$RUN-net-global" -v "$ART:/art" "$FRR_IMAGE"
start "$RUN-blue" --network "$RUN-net-blue" -v "$ART:/art" "$FRR_IMAGE"
start "$RUN-red" --network "$RUN-net-red" -v "$ART:/art" "$BIRD_IMAGE"

address() { # container interface host-part
  timeout 20 docker exec "$1" sh -ec "ip addr flush dev $2 scope global; ip addr add 192.0.2.$3/24 dev $2; ip -6 addr add fd00:2::$3/64 dev $2 nodad"
}
device_of() { # interface of $RB on the link of table $1
  local mac
  mac=$(timeout 10 docker inspect -f "{{(index .NetworkSettings.Networks \"$RUN-net-$1\").MacAddress}}" "$RB")
  rb sh -c "ip -o link | grep -i '$mac' | sed 's/^[0-9]*: \([^@:]*\).*/\1/'"
}
make_vrf() { # name table device
  rb sh -c "ip link add vrf-$1 type vrf table $2 && ip link set vrf-$1 up && ip link set $3 master vrf-$1"
}
GLOBAL=$(device_of global); BLUE=$(device_of blue); RED=$(device_of red)
make_vrf blue 1001 "$BLUE"; make_vrf red 1002 "$RED"
for device in "$GLOBAL" "$BLUE" "$RED"; do address "$RB" "$device" 1; done
for t in "${TABLES[@]}"; do address "$RUN-$t" eth0 2; done

AS=65001
asn() { case $1 in global) echo 65010 ;; blue) echo 65011 ;; red) echo 65012 ;; esac; }
frr_config() { # table own-prefix
  cat <<CONF
frr defaults traditional
router bgp $(asn "$1")
 bgp router-id 10.0.0.$3
 no bgp ebgp-requires-policy
 no bgp default ipv4-unicast
 no bgp network import-check
 neighbor 192.0.2.1 remote-as $AS
 neighbor 192.0.2.1 timers 3 9
 neighbor 192.0.2.1 timers connect 2
 neighbor fd00:2::1 remote-as $AS
 neighbor fd00:2::1 timers 3 9
 neighbor fd00:2::1 timers connect 2
 address-family ipv4 unicast
  neighbor 192.0.2.1 activate
  network 10.9.0.0/24
  network $2
 exit-address-family
 address-family ipv6 unicast
  neighbor fd00:2::1 activate
  network fd99::/64
 exit-address-family
CONF
}
frr_config global 10.10.0.0/24 10 >"$ART/frr-global.conf"
frr_config blue 10.11.0.0/24 11 >"$ART/frr-blue.conf"
cat >"$ART/bird-red.conf" <<CONF
router id 10.0.0.12;
protocol device {}
protocol static { ipv4; route 10.9.0.0/24 blackhole; route 10.12.0.0/24 blackhole; }
protocol static { ipv6; route fd99::/64 blackhole; }
template bgp rb { local as 65012; hold time 9; keepalive time 3; connect retry time 2; connect delay time 1; password "red-secret"; }
protocol bgp v4 from rb { neighbor 192.0.2.1 as $AS; ipv4 { import all; export where source = RTS_STATIC; }; }
protocol bgp v6 from rb { neighbor fd00:2::1 as $AS; ipv6 { import all; export where source = RTS_STATIC; }; }
CONF

{
  cat <<CONF
[global]
asn = $AS
router_id = "10.0.0.1"
listen_port = 179
runtime_state_dir = "/tmp/rb"
ebgp_requires_policy = false
[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "text"
[global.telemetry.grpc_uds]
path = "/tmp/rb/grpc.sock"
principal = "lab"
[security.grpc]
enforcement = "tier"
[security.grpc.roles]
"lab" = "operator"
[[vrfs]]
name = "blue"
device = "vrf-blue"
table_id = 1001
[[vrfs]]
name = "red"
device = "vrf-red"
table_id = 1002
[[fib_tables]]
name = "edge"
table_id = 100
metric = 200
families = ["ipv4_unicast", "ipv6_unicast"]
CONF
  for t in blue red; do
    printf '[[fib_tables]]\nname = "%s"\nvrf = "%s"\nmetric = 200\nfamilies = ["ipv4_unicast", "ipv6_unicast"]\n' "$t" "$t"
  done
  for t in "${TABLES[@]}"; do
    for address in 192.0.2.2 fd00:2::2; do
      printf '[[neighbors]]\naddress = "%s"\nremote_asn = %s\nhold_time = 9\n' "$address" "$(asn "$t")"
      [ "$t" = global ] || printf 'vrf = "%s"\n' "$t"
      # Only red has a password: the key must not reach the twins' listeners.
      [ "$t" != red ] || printf 'md5_password = "red-secret"\n'
    done
  done
} >"$ART/rb.toml"
rb rustbgpd --check /art/rb.toml >"$ART/check.txt" 2>&1 || { cat "$ART/check.txt"; fail "config check"; }
pass "the configuration passes its check"

frr_start() {
  timeout 20 docker exec "$RUN-$1" sh -c "mkdir -p /var/run/frr && /usr/lib/frr/bgpd -d -n -Z -S -f /art/frr-$1.conf" \
    >"$ART/frr-$1.log" 2>&1 || { cat "$ART/frr-$1.log"; fail "FRR in $1"; }
}
frr_start global; frr_start blue
timeout 20 docker exec "$RUN-red" bird -c /art/bird-red.conf
run_daemon() {
  rb mkdir -p /tmp/rb
  timeout 20 docker exec -d "$RB" sh -c 'exec "$@" >>/art/rustbgpd.log 2>&1' \
    sh env RUST_LOG=info rustbgpd "${1:-/art/rb.toml}"
}
run_daemon

stop_daemon() { rb sh -c "kill -$1 \$(pidof rustbgpd)"; }
metric() { rb python3 -c "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:9179/metrics').read().decode())"; }
routes() { # table-id
  rb ip route show table "$1" proto bgp &&
    rb ip -6 route show table "$1" proto bgp
}
has_routes() { # table-id own-prefix device
  local out
  out=$(routes "$1") || return 1
  awk -v own="$2" -v dev="$3" '
    { seen[$1]++; for (i = 2; i < NF; i++) if ($i == "dev" && $(i+1) == dev) matches++ }
    END { exit !(NR == 3 && matches == 3 && seen[own] && seen["10.9.0.0/24"] && seen["fd99::/64"]) }
  ' <<<"$out"
}
all_routes() {
  has_routes 100 10.10.0.0/24 "$GLOBAL" && has_routes 1001 10.11.0.0/24 "$BLUE" && has_routes 1002 10.12.0.0/24 "$RED"
}
no_routes() {
  local out
  out=$(routes "$1") && [[ -z $out ]]
}
established() { # one peer label prefix per table, empty for global
  local sessions prefix
  sessions=$(metric | grep '^bgp_peer_session_established{' | grep ' 1$') || return 1
  for prefix in "$@"; do
    [[ $sessions == *"peer=\"${prefix}192.0.2.2\""* && $sessions == *"peer=\"${prefix}fd00:2::2\""* ]] || return 1
  done
}
no_neighbors() {
  local neighbors
  neighbors=$(rbgp neighbor) && [[ $neighbors != *blue* ]]
}
no_blue() {
  local vrfs
  vrfs=$(rbgp vrf) && [[ $vrfs != *blue* ]] && no_neighbors
}
blue_up() { # address expected-port-pattern (ss: local peer)
  rb ss -Htn state established | awk '$3 ~ /%vrf-blue:/ {print $3, $4}' | grep -F "$1" | grep -qE "$2"
}
wait_for 40 "three neighbors at one address fill three kernel tables" all_routes
metric >"$ART/metrics.txt"
for series in 'peer="192.0.2.2"' 'peer="vrf=blue/192.0.2.2"' 'peer="vrf=red/192.0.2.2"'; do
  grep '^bgp_rib_prefixes{' "$ART/metrics.txt" | grep ipv4_unicast | grep -F "$series" | grep -q ' 2$' || fail "bgp_rib_prefixes for $series"
done
pass "each neighbor has its own route count in the metrics"
[ -z "$(grep -v '^#' "$ART/metrics.txt" | sed 's/ [^ ]*$//' | sort | uniq -d)" ] || fail "a series appears twice"
pass "no series appears twice"
rbgp vrf >"$ART/vrf.txt"; cat "$ART/vrf.txt"

# The red customer is sent nothing of the other tables.
timeout 10 docker exec "$RUN-red" birdc show route >"$ART/red-rib.txt"
grep -q '10\.12\.0\.0' "$ART/red-rib.txt" || fail "no routes read from red"
! grep -qE '10\.1[01]\.0\.0' "$ART/red-rib.txt" || fail "red sees another table"
pass "a VRF neighbor is sent no route of another table"

# The API and CLI name the VRF; without a name they mean the global table.
rbgp neighbor >"$ART/neighbors.txt"; cat "$ART/neighbors.txt"
rbgp -j neighbor >"$ART/neighbors.json"
python3 - "$ART/neighbors.json" <<'PY' || fail "the neighbor list"
import json,sys
rows = json.load(open(sys.argv[1]))
expected = {(address, vrf, asn) for address in ("192.0.2.2", "fd00:2::2")
            for vrf, asn in ((None, 65010), ("blue", 65011), ("red", 65012))}
assert len(rows) == len(expected)
assert {(r["address"], r.get("vrf"), r["remote_asn"]) for r in rows} == expected, rows
assert all(r.get("prefixes_sent") is not None for r in rows)
PY
pass "the neighbor list has each neighbor once, with its VRF"
rib() { rbgp -j rib "$@" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(" ".join(sorted(r["prefix"] for r in (d["routes"] if isinstance(d,dict) else d))))'; }
[ "$(rib received 192.0.2.2)" = "10.10.0.0/24 10.9.0.0/24" ] || fail "global received: $(rib received 192.0.2.2)"
[ "$(rib --vrf blue received 192.0.2.2)" = "10.11.0.0/24 10.9.0.0/24" ] || fail "blue received: $(rib --vrf blue received 192.0.2.2)"
[ "$(rib --vrf red -a ipv4_unicast)" = "10.12.0.0/24 10.9.0.0/24" ] || fail "red best: $(rib --vrf red -a ipv4_unicast)"
pass "routes are read from the named table"
rbgp rib --vrf blue --prefix 10.11.0.0/24 --explain
rbgp rib lookup 10.12.0.7 --vrf red
rbgp neighbor 192.0.2.2 --vrf blue
rbgp rib lookup 10.12.0.7 >/dev/null 2>&1 && fail "the global table knows a red route"
rbgp rib --vrf green >/dev/null 2>"$ART/green.txt" && fail "an unknown VRF was read"; cat "$ART/green.txt"
state() { rbgp -j neighbor | python3 -c "import json,sys; print([r['state'] for r in json.load(sys.stdin) if r['address']=='192.0.2.2' and r.get('vrf')==($1)][0])"; }
rbgp neighbor 192.0.2.2 --vrf blue disable
blue_down() { [ "$(state '"blue"')" = Idle ]; }
wait_for 10 "disabling the blue neighbor stops it" blue_down
[ "$(state None)" = Established ] && [ "$(state '"red"')" = Established ] || fail "the wrong neighbor was disabled"
pass "its twins stay up"
rbgp neighbor 192.0.2.2 --vrf blue enable
wait_for 60 "enabling brings it back" has_routes 1001 10.11.0.0/24 "$BLUE"

# A link that fails in one VRF leaves the others alone.
before=$(metric | grep '^bgp_session_state_transitions_total' | grep -v 'vrf=blue' | sort)
timeout 10 docker exec "$RUN-blue" ip link set eth0 down
wait_for 30 "a dead link in blue empties the blue table" no_routes 1001
others_ready() { has_routes 100 10.10.0.0/24 "$GLOBAL" && has_routes 1002 10.12.0.0/24 "$RED"; }
others_ready || fail "another table changed"
after=$(metric | grep '^bgp_session_state_transitions_total' | grep -v 'vrf=blue' | sort)
[ "$before" = "$after" ] || fail "another table's sessions moved"
pass "the other tables and sessions did not move"
timeout 10 docker exec "$RUN-blue" ip link set eth0 up
address "$RUN-blue" eth0 2
wait_for 60 "blue comes back" has_routes 1001 10.11.0.0/24 "$BLUE"

# The device goes away and is created again.
rb ip link del vrf-blue
not_ready() { rbgp vrf | grep blue | grep -qi 'not\|false'; }
wait_for 20 "blue without its device is not ready" not_ready
make_vrf blue 1001 "$BLUE"; address "$RB" "$BLUE" 1
wait_for 60 "a new VRF device gets its listener, sessions and routes back" has_routes 1001 10.11.0.0/24 "$BLUE"
# The customer connects instead: the new listener answers as the neighbor of
# the VRF.
kill_blue() {
  # shellcheck disable=SC2016 # Resolve the PID in the FRR container.
  timeout 10 docker exec "$RUN-blue" sh -c 'kill -KILL $(pidof bgpd)'
}
kill_blue
wait_for 30 "a dead customer empties the blue table" no_routes 1001
answers() {
  timeout 15 docker exec "$RUN-blue" python3 -c '
import socket
s = socket.create_connection(("192.0.2.1", 179), 5)
s.settimeout(5)
opened = b""
while len(opened) < 29:
    part = s.recv(4096)
    assert part, "closed"
    opened += part
assert opened[18] == 1 and int.from_bytes(opened[20:22], "big") == 65001
'
}
wait_for 30 "the listener of the VRF answers its customer with an OPEN" answers
frr_start blue
wait_for 60 "the customer returns" has_routes 1001 10.11.0.0/24 "$BLUE"

# Planned stop: every table is emptied, then a start without the device.
stop_daemon TERM
gone() { rb sh -c '! pidof rustbgpd'; }
wait_for 90 "the daemon stops" gone
empty_tables() { no_routes 100 && no_routes 1001 && no_routes 1002; }
empty_tables || fail "routes left after the stop"
pass "the stop empties every table"
rb ip link del vrf-blue
run_daemon
wait_for 40 "without the blue device the other tables fill" others_ready
make_vrf blue 1001 "$BLUE"; address "$RB" "$BLUE" 1
wait_for 60 "a late VRF device starts the VRF" all_routes

# A kill leaves the routes; the next start keeps them until the sessions are back.
stop_daemon KILL; wait_for 10 "killed" gone
has_routes 1001 10.11.0.0/24 "$BLUE" || fail "routes lost with the process"
run_daemon
for _ in $(seq 1 40); do
  has_routes 1001 10.11.0.0/24 "$BLUE" || fail "the restart took the blue routes away"
  sleep 0.2
done
recovered() {
  established '' vrf=blue/ vrf=red/ && all_routes
}
wait_for 40 "routes stay over a crash and the neighbors return" recovered
if [ "${WITH_RELOADS:-0}" = 1 ]; then
  cp "$ART/rb.toml" "$ART/rb-all.toml"
  # Leaves out the VRFs named, with their neighbors and kernel tables.
  without() {
    python3 - "$ART/rb-all.toml" "$ART/rb.toml" "$@" <<'PY'
import re, sys
source, target, *names = sys.argv[1:]
blocks = re.split(r"(?m)^(?=\[\[)", open(source).read())
# A new inode would not matter: the directory is mounted, not the file.
open(target, "w").write("".join(b for b in blocks if not any(f'"{n}"' in b for n in names)))
PY
  }
  reload() { stop_daemon HUP; }
  moves() { metric | grep '^bgp_session_state_transitions_total' | grep -v "$1" | sort; }
  refused() { timeout 10 docker exec "$RUN-blue" python3 -c '
import socket
try: socket.create_connection(("192.0.2.1", 179), 3)
except ConnectionRefusedError: raise SystemExit(0)
raise SystemExit(1)'; }

  before=$(moves vrf=blue)
  without blue; reload
  wait_for 20 "a reload without blue empties its table" no_routes 1001
  wait_for 10 "blue is gone from the lists" no_blue
  wait_for 10 "nothing listens in blue" refused
  cp "$ART/rb-all.toml" "$ART/rb.toml"; reload
  wait_for 40 "a reload brings blue back with its neighbors and routes" has_routes 1001 10.11.0.0/24 "$BLUE"
  others_ready || fail "another table changed"
  [ "$before" = "$(moves vrf=blue)" ] || fail "a reload of blue moved other sessions"
  pass "the reloads left the other tables and sessions alone"

  sed '/name = "blue"/,/table_id/s/table_id = 1001/table_id = 1009/' "$ART/rb-all.toml" >"$ART/rb.toml"
  grep -q 1009 "$ART/rb.toml" || fail "the edit of the table"
  reload; sleep 2
  has_routes 1001 10.11.0.0/24 "$BLUE" || fail "another table for blue"
  grep -q 'ERROR.*vrfs' "$ART/rustbgpd.log" || fail "no refusal logged for a changed table"
  pass "another table for a running VRF waits for a restart"
  cp "$ART/rustbgpd.log" "$ART/rustbgpd-refused.log"

  # A daemon that started without any VRF.
  stop_daemon TERM; wait_for 90 "the daemon stops again" gone
  rb sh -c ': >/art/rustbgpd.log'
  without blue red; run_daemon
  wait_for 40 "a daemon without VRFs fills the global table" has_routes 100 10.10.0.0/24 "$GLOBAL"
  before=$(moves vrf=)
  cp "$ART/rb-all.toml" "$ART/rb.toml"; reload
  wait_for 40 "one reload adds two VRFs with neighbors, a password and kernel tables" all_routes
  [ "$before" = "$(moves vrf=)" ] || fail "the reload moved a global session"
  pass "the global sessions stayed up"
  metric >"$ART/metrics-added.txt"
  [ -z "$(grep -v '^#' "$ART/metrics-added.txt" | sed 's/ [^ ]*$//' | sort | uniq -d)" ] || fail "a series appears twice"
  pass "no series appears twice after the reload"
  [ "$(rib --vrf red -a ipv4_unicast)" = "10.12.0.0/24 10.9.0.0/24" ] || fail "red best"
  pass "the routes of an added VRF can be read"
  stop_daemon TERM; wait_for 90 "the daemon stops" gone
  empty_tables || fail "routes left after the stop"
  pass "the stop empties the added tables"

  # The lost kernel routes of a VRF removed by a reload: a later daemon reads
  # that record when it opens the VRF again, now without a kernel table.
  # The image has no vtysh: the socket takes a command at a time, and each answer ends
  # with three zero bytes and a return code.
  vty() { timeout 20 docker exec "$RUN-blue" python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect("/var/run/frr/bgpd.vty"); s.settimeout(10)
for command in ["enable", *sys.argv[1:]]:
    s.sendall(command.encode() + bytes(1))
    out = b""
    while len(out) < 4 or out[-4:-1] != bytes(3):
        part = s.recv(65536)
        assert part, "closed"
        out += part
    assert not out[-1], (command, out)
print(out[:-4].decode())' "$@"; }
  edit() { # python statements on `blocks` of rb-all.toml, written to rb.toml or $OUT
    python3 - "$ART/rb-all.toml" "${OUT:-$ART/rb.toml}" "$1" <<'PY'
import re, sys
source, target, code = sys.argv[1:]
blocks = re.split(r"(?m)^(?=\[\[)", open(source).read())
of = lambda b, kind, name='"blue"': b.startswith(f"[[{kind}]]") and name in b
exec(code)
open(target, "w").write("".join(blocks))
PY
  }
  f_bit() { vty 'show bgp neighbors 192.0.2.1 json' | tee "$ART/frr-neighbor.txt" | python3 -c '
import json, sys
info = next(iter(json.loads("{" + sys.stdin.read().split("{", 1)[1]).values()))["gracefulRestartInfo"]
print(info["ipv4Unicast"]["fBit"])'; }
  loss() { rb test -f /tmp/rb/gr-loss-ipv4-vrf-blue.toml; }
  rb sh -c 'rm -f /tmp/rb/gr-loss-*-vrf-*'
  run_daemon; wait_for 40 "every table fills again" all_routes
  ! loss || fail "a loss before any removal"
  without blue; reload
  wait_for 20 "a reload without blue empties its table again" no_routes 1001
  loss || fail "no record of the lost routes"; rb cat /tmp/rb/gr-loss-ipv4-vrf-blue.toml
  ! rb test -f /tmp/rb/gr-loss-ipv4-vrf-red.toml || fail "red lost nothing"
  pass "the removal recorded the loss of blue alone"
  sum() { rb md5sum /tmp/rb/gr-loss-ipv4-vrf-blue.toml; }
  recorded=$(sum); sleep 2
  stop_daemon TERM; wait_for 90 "the daemon stops without blue" gone
  [ "$recorded" = "$(sum)" ] || fail "the stop changed the record of a removed VRF"
  pass "a later stop leaves that record alone"
  run_daemon; wait_for 40 "it starts without blue" has_routes 100 10.10.0.0/24 "$GLOBAL"
  edit 'blocks = [b for b in blocks if not of(b, "fib_tables")]'; reload
  wait_for 40 "blue returns without a kernel table" established vrf=blue/
  no_routes 1001 || fail "a route in the table of blue"
  [ "$(f_bit)" = False ] || { vty 'show bgp neighbors 192.0.2.1 json' | grep -A12 gracefulRestartInfo; fail "F bit: $(f_bit)"; }
  pass "its OPEN does not claim that forwarding went on"

  # A reload opens blue with a neighbor that only listens and one that dials
  # another port. The next reload swaps the two.
  stop_daemon TERM; wait_for 90 "the daemon stops before the port changes" gone
  without blue; run_daemon
  wait_for 40 "the other tables are back" has_routes 1002 10.12.0.0/24 "$RED"
  kill_blue
  sleep 1
  timeout 20 docker exec "$RUN-blue" sh -c '/usr/lib/frr/bgpd -d -n -Z -S -p 1790 -f /art/frr-blue.conf'
  vty 'configure terminal' 'router bgp 65011' 'neighbor fd00:2::1 passive'
  edit '
for i, b in enumerate(blocks):
    if of(b, "neighbors"):
        blocks[i] = b + ("passive = true\n" if "192.0.2.2" in b else "remote_port = 1790\nconnect_retry_time = 5\n")'
  before=$(moves vrf=blue)
  reload
  wait_for 40 "a reload opens blue with a passive neighbor and another port" has_routes 1001 10.11.0.0/24 "$BLUE"
  rb ss -Htn state established
  blue_up '192.0.2.2' '192\.0\.2\.1(%[^:]*)?:179 ' || fail "the passive neighbor"
  blue_up 'fd00:2::2' ':1790$' || fail "the other port"
  pass "the passive neighbor was dialed by its peer, the other one on port 1790"
  rb ip link del vrf-blue; wait_for 20 "blue loses its device" no_routes 1001
  make_vrf blue 1001 "$BLUE"; address "$RB" "$BLUE" 1
  wait_for 60 "a new device brings the passive neighbor back" has_routes 1001 10.11.0.0/24 "$BLUE"
  blue_up '192.0.2.2' '192\.0\.2\.1(%[^:]*)?:179 ' || fail "the passive neighbor after the reset"
  vty 'configure terminal' 'router bgp 65011' 'no neighbor fd00:2::1 passive' 'neighbor 192.0.2.1 passive'
  edit '
for i, b in enumerate(blocks):
    if of(b, "neighbors"):
        blocks[i] = b + ("passive = true\n" if "fd00:2::2" in b else "remote_port = 1790\nconnect_retry_time = 2\n")'
  reload
  swapped() { blue_up '192.0.2.2' ':1790$' && blue_up 'fd00:2::2' '\[fd00:2::1\](%[^:]*)?:179 ' && has_routes 1001 10.11.0.0/24 "$BLUE"; }
  wait_for 60 "the next reload swaps passive, port and retry time" swapped
  [ "$before" = "$(moves vrf=blue)" ] || fail "other sessions moved"
  pass "no session outside blue moved"

  # A transaction adds the VRF, the next one its neighbors with a group and a
  # policy. Undone, both leave nothing.
  stop_daemon TERM; wait_for 90 "the daemon stops before the transactions" gone
  kill_blue; sleep 1; frr_start blue
  without blue
  rb sh -c 'mkdir -m 700 /root/rb && cat /art/rb.toml >/root/rb/rb.toml' # a transaction wants a private directory
  run_daemon /root/rb/rb.toml
  wait_for 40 "red is back for the transactions" has_routes 1002 10.12.0.0/24 "$RED"
  apply() { # file
    local token
    token=$(rbgp -j config plan "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["runtime_snapshot_token"])')
    rbgp config apply "$1" --expected-runtime-snapshot-token "$token" "${@:2}"
  }
  OUT="$ART/step1.toml" edit 'blocks = [b for b in blocks if b.startswith("[[vrfs]]") or "\"blue\"" not in b]'
  OUT="$ART/step2.toml" edit '
blocks = [b.replace("hold_time = 9\n", "peer_group = \"customers\"\n") if of(b, "neighbors") else b for b in blocks if not of(b, "fib_tables")]
first = next(i for i, b in enumerate(blocks) if b.startswith("[["))
blocks.insert(first, "[peer_groups.customers]\nhold_time = 9\nimport_policy_chain = [\"only-own\"]\n[policy.definitions.only-own]\ndefault_action = \"deny\"\n[[policy.definitions.only-own.statements]]\naction = \"permit\"\nprefix = \"10.11.0.0/24\"\n")'
  before=$(moves vrf=blue)
  apply /art/step1.toml || fail "the first step"
  rbgp vrf | grep -q blue || fail "no blue after the first step"
  apply /art/step2.toml --confirm-id blue --confirm-timeout 300 || fail "the second step"
  own_only() { [ "$(rib --vrf blue -a ipv4_unicast)" = 10.11.0.0/24 ]; }
  wait_for 40 "the second step adds the neighbors with their group and policy" own_only
  rbgp config abort blue || fail "the abort"
  wait_for 20 "the abort removes the neighbors and keeps the VRF" no_neighbors
  rbgp vrf | grep -q blue || fail "the abort took the VRF"
  apply /art/step2.toml || fail "the second step again"
  wait_for 40 "the neighbors are back" own_only
  [ "$before" = "$(moves vrf=blue)" ] || fail "other sessions moved"
  pass "the transactions moved no session outside blue"
  stop_daemon TERM; wait_for 90 "the daemon stops after the transactions" gone

  # Only VRFs have a kernel table: no global writer runs, and none is missed.
  python3 - "$ART/rb-all.toml" "$ART/rb.toml" <<'PY'
import re, sys
blocks = re.split(r"(?m)^(?=\[\[)", open(sys.argv[1]).read())
kept = [b for b in blocks if not (b.startswith("[[fib_tables]]") and "table_id" in b)]
assert len(kept) == len(blocks) - 1, blocks
open(sys.argv[2], "w").write("".join(kept))
PY
  run_daemon
  vrf_routes() { has_routes 1001 10.11.0.0/24 "$BLUE" && has_routes 1002 10.12.0.0/24 "$RED"; }
  wait_for 40 "a daemon with kernel tables in VRFs only fills them" vrf_routes
  rbgp health >"$ART/health.txt"; cat "$ART/health.txt"
  grep -q . "$ART/health.txt" || fail "empty health report"
  if grep -q 'Kernel tables' "$ART/health.txt"; then fail "a fault is reported"; fi
  pass "it reports no kernel table fault"
  stop_daemon TERM; wait_for 90 "the daemon stops" gone
fi
test -s "$ART/rustbgpd.log" || fail "missing daemon log"
if grep -E ' ERROR |panicked' "$ART/rustbgpd.log"; then fail "errors in the log"; fi
pass "no error in the log"
printf '%s checks passed\n' "$PASS"
