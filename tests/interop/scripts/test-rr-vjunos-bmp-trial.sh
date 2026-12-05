#!/usr/bin/env bash
# vJunos-router incumbent RR versus rustbgpd main over post-policy
# Adj-RIB-Out BMP. Local and operator-run; never in CI. Run from the
# repository root on a quiet host (one KVM VM plus five containers):
#
#   VJUNOS_IMAGE=vrnetlab/juniper_vjunos-router:<version> \
#   RR_MAIN_IMAGE_ALIAS=rustbgpd:rr-vjunos-<short-sha> \
#   bash tests/interop/scripts/test-rr-vjunos-bmp-trial.sh probe|full
#
# probe: boot, wait for both RRs' sessions, capture CAPTURE_SECONDS (120) of
#        BMP, report message shapes and run from-bmp on the vJunos capture.
# full:  the #3052 controls. Equal cluster IDs must be InSync; changing only
#        rustbgpd's cluster_id must give exactly one CLUSTER_LIST delta.
#
# The driver deploys the topology itself and, with CLEANUP=1 (default),
# destroys it on exit. Evidence goes to ARTIFACT_DIR, by default a new
# dated directory under ~/.local/share/rustbgpd-bench/.
set -euo pipefail

MODE=${1:-}
case "$MODE" in probe | full) ;; *) echo "usage: $0 probe|full" >&2; exit 2 ;; esac
TOPO=rr-vjunos-bmp-trial
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
TOPO_FILE=$SCRIPT_DIR/../$TOPO.clab.yml
MAIN=clab-${TOPO}-main
VJ=clab-${TOPO}-incumbent
SOURCE=clab-${TOPO}-originator
OBSERVER=clab-${TOPO}-observer
SINK=clab-${TOPO}-bmpsink
RUSTBGPD=$MAIN
INTEROP_TEST_OPERATOR_AUTH=1
CLEANUP=${CLEANUP:-1}
CAPTURE_SECONDS=${CAPTURE_SECONDS:-120}
export INTEROP_TEST_OPERATOR_AUTH

readonly PREFIX=198.51.100.0/24
readonly VJ_IP=10.97.0.10 MAIN_IP=10.97.0.11 SOURCE_IP=10.97.0.20 OBSERVER_IP=10.97.0.30 SINK_IP=10.97.0.40
readonly CLUSTER=192.0.2.1
VJUNOS_IMAGE=${VJUNOS_IMAGE:?set the locally built vrnetlab vJunos-router image}
RR_MAIN_IMAGE_ALIAS=${RR_MAIN_IMAGE_ALIAS:?set an owned alias of a dev image built from this checkout}
export VJUNOS_IMAGE RR_MAIN_IMAGE_ALIAS
case "$RR_MAIN_IMAGE_ALIAS" in rustbgpd:rr-vjunos-*) ;; *) echo 'use an owned rustbgpd:rr-vjunos-* alias' >&2; exit 2 ;; esac
ARTIFACT_DIR=${ARTIFACT_DIR:-$HOME/.local/share/rustbgpd-bench/rr-vjunos-bmp-$(date -u +%Y%m%dT%H%M%SZ)-$MODE}
CHECKER=$SCRIPT_DIR/check-rr-upgrade-bmp-trial.py
mkdir -p "$ARTIFACT_DIR"
test -z "$(ls -A "$ARTIFACT_DIR")"
ARTIFACT_DIR=$(cd "$ARTIFACT_DIR" && pwd)
echo "Evidence directory: $ARTIFACT_DIR"

retain_logs() {
    local status=$? cleanup_status=0 node
    trap - EXIT
    for node in "$MAIN" "$SOURCE" "$OBSERVER"; do
        docker cp "$node:/tmp/daemon.log" "$ARTIFACT_DIR/$node.log" 2>/dev/null || true
    done
    docker logs "$VJ" > "$ARTIFACT_DIR/$VJ.console.log" 2>&1 || true
    docker cp "$SINK:/tmp/sink.log" "$ARTIFACT_DIR/sink.log" 2>/dev/null || true
    docker cp "$SINK:/tmp/bmp-raw-11019.jsonl" "$ARTIFACT_DIR/final-incumbent.jsonl" 2>/dev/null || true
    docker cp "$SINK:/tmp/bmp-raw-11020.jsonl" "$ARTIFACT_DIR/final-main.jsonl" 2>/dev/null || true
    printf '%s\n' "$status" > "$ARTIFACT_DIR/driver.exit"
    if [ "$CLEANUP" = 1 ]; then
        containerlab destroy -t "$TOPO_FILE" --cleanup > "$ARTIFACT_DIR/cleanup.log" 2>&1 || cleanup_status=$?
        printf '%s\n' "$cleanup_status" > "$ARTIFACT_DIR/cleanup.exit"
        if [ "$status" -eq 0 ]; then status=$cleanup_status; fi
    fi
    exit "$status"
}

echo "Checking host, images and source identity before deploy"
test "$(uname -m)" = x86_64
test -c /dev/kvm
tree_id=$(bash scripts/source-id.sh)
{
    printf 'mode=%s\nhead=%s\nsource_id=%s\n' "$MODE" "$(git rev-parse HEAD)" "$tree_id"
    git status --short
    docker image inspect -f 'main_image={{.Id}}' "$RR_MAIN_IMAGE_ALIAS"
    docker image inspect -f 'vjunos_image={{.Id}} {{index .RepoTags 0}}' "$VJUNOS_IMAGE"
    containerlab version
} > "$ARTIFACT_DIR/versions.txt"

trap retain_logs EXIT
deploy_status=0
containerlab deploy -t "$TOPO_FILE" > "$ARTIFACT_DIR/deploy.log" 2>&1 || deploy_status=$?
printf '%s\n' "$deploy_status" > "$ARTIFACT_DIR/deploy.exit"
test "$deploy_status" -eq 0
# test-lib's preflight needs the deployed lab, and it installs its own EXIT
# trap; restore this driver's evidence-retaining trap after sourcing it.
# shellcheck source=tests/interop/scripts/test-lib.sh
source "$SCRIPT_DIR/test-lib.sh"
trap retain_logs EXIT

test "$(docker exec "$MAIN" cat /usr/local/share/rustbgpd/source-id)" = "$tree_id"
docker cp "$MAIN:/usr/local/bin/rbgp" "$ARTIFACT_DIR/rbgp"
RBGP=$ARTIFACT_DIR/rbgp
comparator_status=0
"$RBGP" --version > "$ARTIFACT_DIR/comparator-exec.log" 2>&1 || comparator_status=$?
printf '%s\n' "$comparator_status" > "$ARTIFACT_DIR/comparator-exec.exit"
if [ "$comparator_status" -ne 0 ]; then
    echo 'Cannot execute the copied rbgp comparator: the Linux amd64 host needs a Debian 12 (Bookworm)-compatible glibc loader and libraries.' >&2
    cat "$ARTIFACT_DIR/comparator-exec.log" >&2
    exit "$comparator_status"
fi
for node in "$SOURCE" "$OBSERVER"; do
    test "$(docker exec "$node" gobgp --version)" = 'gobgp version 4.10.0'
    test "$(docker exec "$node" gobgpd --version)" = 'gobgpd version 4.10.0'
    test "$(docker exec "$node" sha256sum /usr/local/bin/gobgp | cut -d' ' -f1)" = 55eded2e53f5c597baab409f69d18729292a6e28084fd0ce2be9b5383a406f86
    test "$(docker exec "$node" sha256sum /usr/local/bin/gobgpd | cut -d' ' -f1)" = bea17d8561b776cb35820ce14601a617e26acb1efa687b9d949a1737ee2f670d
done
{
    docker exec "$MAIN" rustbgpd --version
    docker exec "$MAIN" sha256sum /usr/local/bin/rustbgpd /usr/local/bin/rbgp
} >> "$ARTIFACT_DIR/versions.txt"
docker inspect "$MAIN" "$VJ" "$SOURCE" "$OBSERVER" "$SINK" > "$ARTIFACT_DIR/containers.json"
cp "$SCRIPT_DIR/../configs/vjunos-rr-bmp.conf" "$ARTIFACT_DIR/incumbent.conf"

rr_config() {
    local name=$1 cluster=$2
    sed -e "s/RR_ID/192.0.2.11/g" -e "s/CLUSTER_ID/$cluster/g" \
        -e "s/SINK_ADDR/$SINK_IP/g" -e "s/SINK_PORT/11020/g" \
        -e "s/ORIGINATOR_ADDR/$SOURCE_IP/g" -e "s/OBSERVER_ADDR/$OBSERVER_IP/g" \
        tests/interop/configs/rustbgpd-rr-upgrade-bmp.toml > "$ARTIFACT_DIR/$name.toml"
}
rr_config main-equal "$CLUSTER"
rr_config main-divergent 192.0.2.2
for role in originator observer; do
    identity=192.0.2.20
    if [ "$role" = observer ]; then identity=192.0.2.30; fi
    sed -e "s/PEER_ID/$identity/g" -e "s/INCUMBENT_ADDR/$VJ_IP/g" -e "s/MAIN_ADDR/$MAIN_IP/g" \
        tests/interop/configs/gobgp-rr-upgrade-bmp.toml > "$ARTIFACT_DIR/$role.toml"
    docker cp "$ARTIFACT_DIR/$role.toml" "clab-${TOPO}-$role:/tmp/config.toml"
done
docker cp "$ARTIFACT_DIR/main-equal.toml" "$MAIN:/tmp/config.toml"
docker exec "$MAIN" rustbgpd --check --strict /tmp/config.toml > "$ARTIFACT_DIR/main-config-check.log" 2>&1

sink_ready() { docker exec "$SINK" sh -c 'grep -q "listening on :11019" /tmp/sink.log && grep -q "listening on :11020" /tmp/sink.log'; }
collector_ready() {
    docker exec "$SINK" python3 -c '
import json, pathlib, sys
try:
    rows = [json.loads(line) for line in pathlib.Path("/tmp/bmp-raw-" + sys.argv[1] + ".jsonl").read_text().splitlines()]
    sys.exit(0 if any(row["conn"] == int(sys.argv[2]) and row["type"] == 4 for row in rows) else 1)
except (OSError, ValueError):
    sys.exit(1)
' "$1" "$2"
}
# vrnetlab logs this once the VM has booted and accepted its configuration.
vjunos_booted() { docker logs "$VJ" 2>&1 | grep -q 'Startup complete'; }
peer_state() {
    local node=$1 peer=$2 expected=$3 status=0
    local output="$ARTIFACT_DIR/peer-$node-$peer"
    rm -f "$output.check.stdout" "$output.check.stderr" "$output.check.exit"
    printf '%s\n' "$expected" > "$output.expected-state"
    docker exec "$node" gobgp --json neighbor "$peer" > "$output.json" 2> "$output.stderr" || status=$?
    printf '%s\n' "$status" > "$output.exit"
    if [ "$status" -ne 0 ]; then return "$status"; fi
    # Reuse the M83 GoBGP leg's structured identity/state predicate.
    jq -e -s --arg neighbor "$peer" --argjson expected "$expected" '
        length == 1
        and (.[0] | type == "object")
        and (.[0].state | type == "object")
        and .[0].state.neighbor_address == $neighbor
        and .[0].state.local_asn == 65001
        and .[0].state.peer_asn == 65001
        and (.[0].state.session_state | type == "number")
        and .[0].state.session_state == $expected
    ' "$output.json" > "$output.check.stdout" 2> "$output.check.stderr" || status=$?
    printf '%s\n' "$status" > "$output.check.exit"
    return "$status"
}
peer_ready() { peer_state "$1" "$2" 6; }
peer_down() { peer_state "$1" "$2" 1; }
observer_ready() {
    local peer=$1 cluster=$2 output=$3
    docker exec "$OBSERVER" gobgp neighbor "$peer" adj-in -a ipv4 -j > "$output" &&
        python3 "$CHECKER" observer "$output" "$SOURCE_IP" "$cluster" > "$output.check.json"
}
start_main() {
    resolve_grpc_addr
    start_rustbgpd "echo \$\$ > /tmp/daemon.pid; exec /usr/local/bin/rustbgpd /tmp/config.toml >>/tmp/daemon.log 2>&1"
}
# The newest vJunos BMP connection; Junos may reconnect while it boots.
latest_connection() { jq -s 'map(.conn) | max // 0' "$1"; }

log "Starting both BMP collectors and rustbgpd main"
docker exec "$SINK" sh -c 'test ! -e /tmp/bmp-raw-11019.jsonl && test ! -e /tmp/bmp-raw-11020.jsonl'
docker exec -d "$SINK" sh -c 'exec python3 /usr/local/bin/bmp-raw-sink.py >/tmp/sink.log 2>&1'
wait_until 10 1 sink_ready
start_main
wait_until 30 1 collector_ready 11020 0
log "Waiting up to 20 minutes for the vJunos VM to boot"
wait_until 1200 1 vjunos_booted || { echo 'vJunos VM did not report Startup complete' >&2; exit 1; }
date -u +%FT%TZ > "$ARTIFACT_DIR/vjunos-booted.utc"
for node in "$SOURCE" "$OBSERVER"; do
    docker exec -d "$node" sh -c 'exec gobgpd -f /tmp/config.toml >/tmp/daemon.log 2>&1'
done
for node in "$SOURCE" "$OBSERVER"; do
    wait_until 600 1 peer_ready "$node" "$VJ_IP" || { echo "$node: no vJunos session" >&2; exit 1; }
    wait_until 60 1 peer_ready "$node" "$MAIN_IP"
done
wait_until 120 1 collector_ready 11019 0 || { echo 'vJunos sent no BMP Initiation on 11019' >&2; exit 1; }
date -u +%FT%TZ > "$ARTIFACT_DIR/sessions-established.utc"
docker exec "$SOURCE" gobgp global rib add "$PREFIX" nexthop "$SOURCE_IP"

if [ "$MODE" = probe ]; then
    log "Capturing ${CAPTURE_SECONDS}s of BMP from both RRs"
    sleep "$CAPTURE_SECONDS"
    mkdir "$ARTIFACT_DIR/probe"
    out=$ARTIFACT_DIR/probe
    docker cp "$SINK:/tmp/bmp-raw-11019.jsonl" "$out/incumbent.jsonl"
    docker cp "$SINK:/tmp/bmp-raw-11020.jsonl" "$out/main.jsonl"
    docker exec "$OBSERVER" gobgp neighbor "$VJ_IP" adj-in -a ipv4 -j > "$out/observer-incumbent.json" || true
    docker exec "$OBSERVER" gobgp neighbor "$MAIN_IP" adj-in -a ipv4 -j > "$out/observer-main.json" || true
    conn=$(latest_connection "$out/incumbent.jsonl")
    python3 "$CHECKER" summary "$out/incumbent.jsonl" "$OBSERVER_IP" "$conn" "$out/incumbent.bmp" > "$out/incumbent-summary.json"
    python3 "$CHECKER" summary "$out/main.jsonl" "$OBSERVER_IP" 0 "$out/main.bmp" > "$out/main-summary.json"
    # Each check keeps its own exit; the probe reports all of them.
    probe_status=0
    run_check() {
        local name=$1 status=0
        shift
        "$@" > "$out/$name.out" 2> "$out/$name.err" || status=$?
        printf '%s\n' "$status" > "$out/$name.exit"
        if [ "$status" -ne 0 ]; then probe_status=1; fi
    }
    run_check incumbent-from-bmp "$RBGP" diff snapshot from-bmp "$out/incumbent.bmp" --neighbor "$OBSERVER_IP" --generation 1
    run_check incumbent-strict-capture python3 "$CHECKER" capture "$out/incumbent.jsonl" "$conn" "$OBSERVER_IP" "$out/incumbent-strict.bmp"
    run_check incumbent-observer python3 "$CHECKER" observer "$out/observer-incumbent.json" "$SOURCE_IP" "$CLUSTER"
    cat "$out/incumbent-summary.json"
    for name in incumbent-from-bmp incumbent-strict-capture incumbent-observer; do
        printf '%s exit %s\n' "$name" "$(cat "$out/$name.exit")"
    done
    exit "$probe_status"
fi

convert_phase() {
    local phase=$1 connection=$2 cluster=$3 generation=$4 incumbent_conn
    docker cp "$SINK:/tmp/bmp-raw-11019.jsonl" "$ARTIFACT_DIR/$phase/incumbent.jsonl" &&
    docker cp "$SINK:/tmp/bmp-raw-11020.jsonl" "$ARTIFACT_DIR/$phase/main.jsonl" &&
    incumbent_conn=$(latest_connection "$ARTIFACT_DIR/$phase/incumbent.jsonl") &&
    python3 "$CHECKER" capture "$ARTIFACT_DIR/$phase/incumbent.jsonl" "$incumbent_conn" "$OBSERVER_IP" "$ARTIFACT_DIR/$phase/incumbent.bmp" > "$ARTIFACT_DIR/$phase/incumbent-capture.json" &&
    python3 "$CHECKER" capture "$ARTIFACT_DIR/$phase/main.jsonl" "$connection" "$OBSERVER_IP" "$ARTIFACT_DIR/$phase/main.bmp" > "$ARTIFACT_DIR/$phase/main-capture.json" &&
    "$RBGP" diff snapshot from-bmp "$ARTIFACT_DIR/$phase/incumbent.bmp" --neighbor "$OBSERVER_IP" --generation "$generation" > "$ARTIFACT_DIR/$phase/incumbent.ndjson" &&
    "$RBGP" diff snapshot from-bmp "$ARTIFACT_DIR/$phase/main.bmp" --neighbor "$OBSERVER_IP" --generation "$generation" > "$ARTIFACT_DIR/$phase/main.ndjson" &&
    python3 "$CHECKER" snapshot "$ARTIFACT_DIR/$phase/incumbent.ndjson" "$OBSERVER_IP" "$SOURCE_IP" "$CLUSTER" > "$ARTIFACT_DIR/$phase/incumbent-snapshot.json" &&
    python3 "$CHECKER" snapshot "$ARTIFACT_DIR/$phase/main.ndjson" "$OBSERVER_IP" "$SOURCE_IP" "$cluster" > "$ARTIFACT_DIR/$phase/main-snapshot.json"
}
phase() {
    local name=$1 connection=$2 cluster=$3 generation=$4 expected=$5 status=0
    mkdir "$ARTIFACT_DIR/$name"
    wait_until 60 1 observer_ready "$VJ_IP" "$CLUSTER" "$ARTIFACT_DIR/$name/observer-incumbent.json"
    wait_until 60 1 observer_ready "$MAIN_IP" "$cluster" "$ARTIFACT_DIR/$name/observer-main.json"
    docker exec "$OBSERVER" gobgp neighbor "$VJ_IP" -j > "$ARTIFACT_DIR/$name/observer-incumbent-session.json"
    docker exec "$OBSERVER" gobgp neighbor "$MAIN_IP" -j > "$ARTIFACT_DIR/$name/observer-main-session.json"
    # Observer delivery can precede BMP export or a complete sink JSONL write.
    wait_until 30 1 convert_phase "$name" "$connection" "$cluster" "$generation"
    "$RBGP" diff snapshots "$ARTIFACT_DIR/$name/incumbent.ndjson" "$ARTIFACT_DIR/$name/main.ndjson" --json > "$ARTIFACT_DIR/$name/diff.json" || status=$?
    printf '%s\n' "$status" > "$ARTIFACT_DIR/$name/diff.exit"
    test "$status" -eq "$expected"
    python3 "$CHECKER" report "$ARTIFACT_DIR/$name/diff.json" "$name" > "$ARTIFACT_DIR/$name/result.json"
}

phase equal 0 "$CLUSTER" 1 0
log "Changing only main's configured cluster ID and restarting its RR"
for node in "$SOURCE" "$OBSERVER"; do
    docker exec "$node" gobgp neighbor "$MAIN_IP" disable
    wait_until 30 1 peer_down "$node" "$MAIN_IP"
done
docker exec "$MAIN" sh -c 'kill -TERM "$(cat /tmp/daemon.pid)"'
main_stopped() { ! docker exec "$MAIN" sh -c 'kill -0 "$(cat /tmp/daemon.pid)" 2>/dev/null'; }
wait_until 30 1 main_stopped
docker cp "$ARTIFACT_DIR/main-divergent.toml" "$MAIN:/tmp/config.toml"
start_main
wait_until 30 1 collector_ready 11020 1
for node in "$SOURCE" "$OBSERVER"; do docker exec "$node" gobgp neighbor "$MAIN_IP" enable; done
wait_until 60 1 peer_ready "$SOURCE" "$MAIN_IP"
wait_until 60 1 peer_ready "$OBSERVER" "$MAIN_IP"
phase divergent 1 192.0.2.2 2 1
log "PASS: vJunos and rustbgpd equal-cluster InSync and cluster-list-only divergence"
