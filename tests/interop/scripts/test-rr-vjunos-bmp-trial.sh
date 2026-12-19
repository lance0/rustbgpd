#!/usr/bin/env bash
# Junos incumbent RR versus rustbgpd main over post-policy Adj-RIB-Out BMP.
# Local and operator-run; never in CI. See rr-vjunos-bmp-trial.md. Run from
# the repository root on a quiet host:
#
#   VJUNOS_IMAGE=<local vrnetlab vJunos-router image> \
#   RR_MAIN_IMAGE_ALIAS=rustbgpd:rr-<short-sha> \
#   ARTIFACT_DIR=<new empty evidence directory> \
#   bash tests/interop/scripts/test-rr-vjunos-bmp-trial.sh probe|full|churn
#
# INCUMBENT=evo with EVO_IMAGE=<local cJunos Evolved image> replaces the
# vJunos-router incumbent (INCUMBENT=vjunos, the default) with cJunos Evolved.
#
# probe: boot, wait for every session, capture CAPTURE_SECONDS (120) of BMP,
#        report message shapes and run from-bmp on the incumbent capture.
# full:  three comparisons. Equal configuration must be InSync; changing only
#        rustbgpd's cluster_id must change only CLUSTER_LIST on every route;
#        an export community on rustbgpd must change only communities.
# churn: settled comparisons after withdrawing/re-announcing a subset,
#        flipping contested winners, resetting one originator's sessions, and
#        one single-row negative control during churn.
#
# The driver deploys the topology and, with CLEANUP=1 (default), destroys it
# on exit, retaining logs, exit codes and captures in ARTIFACT_DIR.
set -euo pipefail

MODE=${1:-}
case "$MODE" in probe | full | churn) ;; *) echo "usage: $0 probe|full|churn" >&2; exit 2 ;; esac
TOPO=rr-vjunos-bmp-trial
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
TOPO_FILE=$SCRIPT_DIR/../$TOPO.clab.yml
MAIN=clab-${TOPO}-main
VJ=clab-${TOPO}-incumbent
OBSERVER=clab-${TOPO}-observer
SINK=clab-${TOPO}-bmpsink
ORIGINATOR="clab-${TOPO}-originator"
ORIGINATOR2="clab-${TOPO}-originator2"
CLIENTS=("$ORIGINATOR" "$ORIGINATOR2" "$OBSERVER")
RUSTBGPD=$MAIN
INTEROP_TEST_OPERATOR_AUTH=1
CLEANUP=${CLEANUP:-1}
CAPTURE_SECONDS=${CAPTURE_SECONDS:-120}
SETTLE_TIMEOUT=${SETTLE_TIMEOUT:-120}
SETTLE_POLL_SECONDS=${SETTLE_POLL_SECONDS:-1}
SETTLE_QUIET_POLLS=${SETTLE_QUIET_POLLS:-3}
export INTEROP_TEST_OPERATOR_AUTH

readonly VJ_IP=10.97.0.10 MAIN_IP=10.97.0.11 OBSERVER_IP=10.97.0.30
readonly CLUSTER=192.0.2.1
INCUMBENT=${INCUMBENT:-vjunos}
case "$INCUMBENT" in
    vjunos)
        INCUMBENT_KIND=juniper_vjunosrouter INCUMBENT_PORT=eth1
        INCUMBENT_IMAGE=${VJUNOS_IMAGE:?set the locally built vrnetlab vJunos-router image} ;;
    evo)
        INCUMBENT_KIND=juniper_cjunosevolved INCUMBENT_PORT=eth4
        INCUMBENT_IMAGE=${EVO_IMAGE:?set the local cJunos Evolved image} ;;
    *) echo 'INCUMBENT must be vjunos or evo' >&2; exit 2 ;;
esac
INCUMBENT_CONFIG=./configs/$INCUMBENT-rr-bmp.conf
RR_MAIN_IMAGE_ALIAS=${RR_MAIN_IMAGE_ALIAS:?set an owned alias of a dev image built from this checkout}
export INCUMBENT_KIND INCUMBENT_PORT INCUMBENT_IMAGE INCUMBENT_CONFIG RR_MAIN_IMAGE_ALIAS
case "$RR_MAIN_IMAGE_ALIAS" in rustbgpd:rr-*) ;; *) echo 'use an owned rustbgpd:rr-* alias' >&2; exit 2 ;; esac
ARTIFACT_DIR=${ARTIFACT_DIR:?set a new, empty evidence directory}
CAPTURE=$SCRIPT_DIR/check-rr-upgrade-bmp-trial.py
CHECKER=$SCRIPT_DIR/check-rr-vjunos-bmp-trial.py
mkdir -p "$ARTIFACT_DIR"
test -z "$(ls -A "$ARTIFACT_DIR")"
ARTIFACT_DIR=$(cd "$ARTIFACT_DIR" && pwd)
echo "Evidence directory: $ARTIFACT_DIR"

retain_logs() {
    local status=$? cleanup_status=0 node
    trap - EXIT
    for node in "$MAIN" "${CLIENTS[@]}"; do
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
python3 "$CHECKER" --self-test > "$ARTIFACT_DIR/checker-self-test.json"
tree_id=$(bash scripts/source-id.sh)
{
    printf 'mode=%s\nhead=%s\nsource_id=%s\n' "$MODE" "$(git rev-parse HEAD)" "$tree_id"
    git status --short
    docker image inspect -f 'main_image={{.Id}}' "$RR_MAIN_IMAGE_ALIAS"
    printf 'incumbent=%s\n' "$INCUMBENT"
    docker image inspect -f 'incumbent_image={{.Id}} {{index .RepoTags 0}}' "$INCUMBENT_IMAGE"
    containerlab version
} > "$ARTIFACT_DIR/versions.txt"

trap retain_logs EXIT
deploy_status=0
containerlab deploy -t "$TOPO_FILE" > "$ARTIFACT_DIR/deploy.log" 2>&1 || deploy_status=$?
printf '%s\n' "$deploy_status" > "$ARTIFACT_DIR/deploy.exit"
test "$deploy_status" -eq 0
# test-lib's preflight needs the deployed lab and can exit while it is being
# sourced. Its EXIT trap would replace retain_logs for that exit, so ignore
# EXIT trap changes while sourcing; its INT, TERM and HUP traps still apply.
# shellcheck disable=SC2064 # a pass-through wrapper; the caller already quoted its handler.
trap() { if [ "${*: -1}" = EXIT ]; then return 0; fi; builtin trap "$@"; }
# shellcheck source=tests/interop/scripts/test-lib.sh
source "$SCRIPT_DIR/test-lib.sh"
unset -f trap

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
for node in "${CLIENTS[@]}"; do
    test "$(docker exec "$node" gobgp --version)" = 'gobgp version 4.10.0'
    test "$(docker exec "$node" gobgpd --version)" = 'gobgpd version 4.10.0'
    test "$(docker exec "$node" sha256sum /usr/local/bin/gobgp | cut -d' ' -f1)" = 55eded2e53f5c597baab409f69d18729292a6e28084fd0ce2be9b5383a406f86
    test "$(docker exec "$node" sha256sum /usr/local/bin/gobgpd | cut -d' ' -f1)" = bea17d8561b776cb35820ce14601a617e26acb1efa687b9d949a1737ee2f670d
done
{
    docker exec "$MAIN" rustbgpd --version
    docker exec "$MAIN" sha256sum /usr/local/bin/rustbgpd /usr/local/bin/rbgp
} >> "$ARTIFACT_DIR/versions.txt"
docker inspect "$MAIN" "$VJ" "${CLIENTS[@]}" "$SINK" > "$ARTIFACT_DIR/containers.json"
cp "$SCRIPT_DIR/../$INCUMBENT_CONFIG" "$ARTIFACT_DIR/incumbent.conf"

# Three rustbgpd configurations differ in exactly one setting each.
sed "s/CLUSTER_ID/$CLUSTER/" tests/interop/configs/rustbgpd-rr-vjunos-bmp.toml > "$ARTIFACT_DIR/main-equal.toml"
sed "s/CLUSTER_ID/192.0.2.2/" tests/interop/configs/rustbgpd-rr-vjunos-bmp.toml > "$ARTIFACT_DIR/main-cluster.toml"
{
    cat "$ARTIFACT_DIR/main-equal.toml"
    for range in 0.0.0.0/0:32 ::/0:128; do
        printf '\n[[neighbors.export_policy]]\nprefix = "%s"\nle = %s\naction = "permit"\nset_community_add = ["65000:9999"]\n' \
            "${range%:*}" "${range##*:}"
    done
} > "$ARTIFACT_DIR/main-community.toml"
if [ "$MODE" = churn ]; then
    {
        cat "$ARTIFACT_DIR/main-equal.toml"
        cat <<'EOF'

[[neighbors.export_policy]]
prefix = "198.18.2.0/24"
le = 24
action = "permit"
set_community_add = ["65000:9999"]

[[neighbors.export_policy]]
prefix = "0.0.0.0/0"
le = 32
action = "permit"

[[neighbors.export_policy]]
prefix = "::/0"
le = 128
action = "permit"
EOF
    } > "$ARTIFACT_DIR/main-churn-mark.toml"
fi
for role in originator originator2 observer; do
    case $role in originator) identity=192.0.2.20 ;; originator2) identity=192.0.2.21 ;; *) identity=192.0.2.30 ;; esac
    sed -e "s/PEER_ID/$identity/g" -e "s/INCUMBENT_ADDR/$VJ_IP/g" -e "s/MAIN_ADDR/$MAIN_IP/g" \
        tests/interop/configs/gobgp-rr-vjunos-bmp.toml > "$ARTIFACT_DIR/$role.toml"
    # An originator that accepted the reflected winner would prefer a higher
    # LOCAL_PREF over its own path and withdraw it, ending that contest. The
    # global import policy drops routes from the reflectors, never local ones.
    if [ "$role" != observer ]; then
        printf '%s\n' '' '[global.apply-policy.config]' 'import-policy-list = ["reject-reflected"]' \
            'default-import-policy = "accept-route"' '' '[[defined-sets.neighbor-sets]]' \
            'neighbor-set-name = "reflectors"' "neighbor-info-list = [\"$VJ_IP\", \"$MAIN_IP\"]" '' \
            '[[policy-definitions]]' 'name = "reject-reflected"' '[[policy-definitions.statements]]' \
            '[policy-definitions.statements.conditions.match-neighbor-set]' 'neighbor-set = "reflectors"' \
            '[policy-definitions.statements.actions]' 'route-disposition = "reject-route"' >> "$ARTIFACT_DIR/$role.toml"
    fi
    docker cp "$ARTIFACT_DIR/$role.toml" "clab-${TOPO}-$role:/tmp/config.toml"
done
for index in 1 2; do python3 "$CHECKER" routes "$index" > "$ARTIFACT_DIR/routes-$index.sh"; done
docker cp "$ARTIFACT_DIR/routes-1.sh" "$ORIGINATOR:/tmp/routes.sh"
docker cp "$ARTIFACT_DIR/routes-2.sh" "$ORIGINATOR2:/tmp/routes.sh"
if [ "$MODE" = churn ]; then
    for action in withdraw reannounce flip; do
        python3 "$CHECKER" churn "$action" > "$ARTIFACT_DIR/churn-$action.sh"
        docker cp "$ARTIFACT_DIR/churn-$action.sh" "$ORIGINATOR:/tmp/churn-$action.sh"
    done
fi
for name in equal cluster community; do
    docker cp "$ARTIFACT_DIR/main-$name.toml" "$MAIN:/tmp/config.toml"
    docker exec "$MAIN" rustbgpd --check --strict /tmp/config.toml > "$ARTIFACT_DIR/main-$name-config-check.log" 2>&1
done
if [ "$MODE" = churn ]; then
    docker cp "$ARTIFACT_DIR/main-churn-mark.toml" "$MAIN:/tmp/config.toml"
    docker exec "$MAIN" rustbgpd --check --strict /tmp/config.toml > "$ARTIFACT_DIR/main-churn-mark-config-check.log" 2>&1
fi
docker cp "$ARTIFACT_DIR/main-equal.toml" "$MAIN:/tmp/config.toml"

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
    local peer=$1 cluster=$2 prefix=$3 family
    for family in ipv4 ipv6; do
        docker exec "$OBSERVER" gobgp neighbor "$peer" adj-in -a "$family" -j > "$prefix-$family.json" &&
            python3 "$CHECKER" observer "$prefix-$family.json" "$family" "$cluster" > "$prefix-$family.check.json" || return 1
    done
}
# Both candidates of every contested prefix must be in each reflector's input:
# each originator's Adj-RIB-Out toward the incumbent and rustbgpd's Adj-RIB-In.
candidates_present() {
    local prefix=$1 state=${2:-baseline} k node address family
    for k in 1 2; do
        if [ "$state" = session-down ] && [ "$k" = 1 ]; then continue; fi
        node=$ORIGINATOR; address=10.97.0.20
        if [ "$k" = 2 ]; then node=$ORIGINATOR2; address=10.97.0.21; fi
        for family in ipv4 ipv6; do
            docker exec "$node" gobgp neighbor "$VJ_IP" adj-out -a "$family" -j > "$prefix-incumbent-$k-$family.json" || return 1
            "$RBGP" -s "http://$GRPC_ADDR" --token-file "$INTEROP_TEST_OPERATOR_TOKEN_FILE" rib received "$address" \
                -a "${family}_unicast" -j > "$prefix-main-$k-$family.json" || return 1
        done
        python3 "$CHECKER" candidates-state "$state" "$k" "$prefix-incumbent-$k-ipv4.json" "$prefix-incumbent-$k-ipv6.json" \
            > "$prefix-incumbent-$k.check.json" || return 1
        python3 "$CHECKER" candidates-state "$state" "$k" "$prefix-main-$k-ipv4.json" "$prefix-main-$k-ipv6.json" \
            > "$prefix-main-$k.check.json" || return 1
    done
}
start_main() {
    resolve_grpc_addr
    start_rustbgpd "echo \$\$ > /tmp/daemon.pid; exec /usr/local/bin/rustbgpd /tmp/config.toml >>/tmp/daemon.log 2>&1"
}
# The newest incumbent BMP connection; Junos may reconnect while it boots.
latest_connection() { jq -s 'map(.conn) | max // 0' "$1"; }

log "Starting both BMP collectors and rustbgpd main"
docker exec "$SINK" sh -c 'test ! -e /tmp/bmp-raw-11019.jsonl && test ! -e /tmp/bmp-raw-11020.jsonl'
docker exec -d "$SINK" sh -c 'exec python3 /usr/local/bin/bmp-raw-sink.py >/tmp/sink.log 2>&1'
wait_until 10 1 sink_ready
start_main
wait_until 30 1 collector_ready 11020 0
# The incumbent's BMP Initiation shows Junos booted, loaded the startup config
# and reached the data bridge. vrnetlab's own "Startup complete" line is not a
# reliable signal: its console login can wait indefinitely for a prompt.
log "Waiting up to 20 minutes for the $INCUMBENT incumbent to boot and open BMP"
wait_until 1200 1 collector_ready 11019 0 || { echo "$INCUMBENT sent no BMP Initiation on 11019" >&2; exit 1; }
date -u +%FT%TZ > "$ARTIFACT_DIR/incumbent-booted.utc"
python3 "$CHECKER" initiation <(docker exec "$SINK" cat /tmp/bmp-raw-11019.jsonl) > "$ARTIFACT_DIR/incumbent-initiation.json"
for node in "${CLIENTS[@]}"; do
    docker exec -d "$node" sh -c 'exec gobgpd -f /tmp/config.toml >/tmp/daemon.log 2>&1'
done
for node in "${CLIENTS[@]}"; do
    wait_until 600 1 peer_ready "$node" "$VJ_IP" || { echo "$node: no $INCUMBENT session" >&2; exit 1; }
    wait_until 60 1 peer_ready "$node" "$MAIN_IP"
done
date -u +%FT%TZ > "$ARTIFACT_DIR/sessions-established.utc"
log "Announcing the route set from both originators"
for node in "clab-${TOPO}-originator" "clab-${TOPO}-originator2"; do
    docker exec "$node" sh /tmp/routes.sh > "$ARTIFACT_DIR/$node-routes.log" 2>&1
done

if [ "$MODE" = probe ]; then
    log "Capturing ${CAPTURE_SECONDS}s of BMP from both RRs"
    sleep "$CAPTURE_SECONDS"
    mkdir "$ARTIFACT_DIR/probe"
    out=$ARTIFACT_DIR/probe
    docker cp "$SINK:/tmp/bmp-raw-11019.jsonl" "$out/incumbent.jsonl"
    docker cp "$SINK:/tmp/bmp-raw-11020.jsonl" "$out/main.jsonl"
    conn=$(latest_connection "$out/incumbent.jsonl")
    python3 "$CAPTURE" summary "$out/incumbent.jsonl" "$OBSERVER_IP" "$conn" "$out/incumbent.bmp" > "$out/incumbent-summary.json"
    python3 "$CAPTURE" summary "$out/main.jsonl" "$OBSERVER_IP" 0 "$out/main.bmp" > "$out/main-summary.json"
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
    run_check incumbent-strict-capture python3 "$CAPTURE" capture "$out/incumbent.jsonl" "$conn" "$OBSERVER_IP" "$out/incumbent-strict.bmp"
    run_check incumbent-snapshot python3 "$CHECKER" snapshot "$out/incumbent-from-bmp.out" "$OBSERVER_IP" "$CLUSTER"
    run_check incumbent-observer observer_ready "$VJ_IP" "$CLUSTER" "$out/observer-incumbent"
    run_check candidates candidates_present "$out/candidates"
    cat "$out/incumbent-summary.json"
    for name in incumbent-from-bmp incumbent-strict-capture incumbent-snapshot incumbent-observer candidates; do
        printf '%s exit %s\n' "$name" "$(cat "$out/$name.exit")"
    done
    exit "$probe_status"
fi

convert_phase() {
    local phase=$1 connection=$2 cluster=$3 generation=$4 state=${5:-baseline} incumbent_conn
    docker cp "$SINK:/tmp/bmp-raw-11019.jsonl" "$ARTIFACT_DIR/$phase/incumbent.jsonl" &&
    docker cp "$SINK:/tmp/bmp-raw-11020.jsonl" "$ARTIFACT_DIR/$phase/main.jsonl" &&
    incumbent_conn=$(latest_connection "$ARTIFACT_DIR/$phase/incumbent.jsonl") &&
    python3 "$CAPTURE" capture "$ARTIFACT_DIR/$phase/incumbent.jsonl" "$incumbent_conn" "$OBSERVER_IP" "$ARTIFACT_DIR/$phase/incumbent.bmp" > "$ARTIFACT_DIR/$phase/incumbent-capture.json" &&
    python3 "$CAPTURE" capture "$ARTIFACT_DIR/$phase/main.jsonl" "$connection" "$OBSERVER_IP" "$ARTIFACT_DIR/$phase/main.bmp" > "$ARTIFACT_DIR/$phase/main-capture.json" &&
    "$RBGP" diff snapshot from-bmp "$ARTIFACT_DIR/$phase/incumbent.bmp" --neighbor "$OBSERVER_IP" --generation "$generation" > "$ARTIFACT_DIR/$phase/incumbent.ndjson" &&
    "$RBGP" diff snapshot from-bmp "$ARTIFACT_DIR/$phase/main.bmp" --neighbor "$OBSERVER_IP" --generation "$generation" > "$ARTIFACT_DIR/$phase/main.ndjson" &&
    python3 "$CHECKER" snapshot "$ARTIFACT_DIR/$phase/incumbent.ndjson" "$OBSERVER_IP" "$CLUSTER" "$state" > "$ARTIFACT_DIR/$phase/incumbent-snapshot.json" &&
    python3 "$CHECKER" snapshot "$ARTIFACT_DIR/$phase/main.ndjson" "$OBSERVER_IP" "$cluster" "$state" > "$ARTIFACT_DIR/$phase/main-snapshot.json"
}
phase() {
    local name=$1 connection=$2 cluster=$3 generation=$4 expected=$5 status=0
    mkdir "$ARTIFACT_DIR/$name"
    wait_until 120 1 observer_ready "$VJ_IP" "$CLUSTER" "$ARTIFACT_DIR/$name/observer-incumbent"
    wait_until 120 1 observer_ready "$MAIN_IP" "$cluster" "$ARTIFACT_DIR/$name/observer-main"
    # Observer delivery can precede BMP export or a complete sink JSONL write.
    wait_until 60 1 convert_phase "$name" "$connection" "$cluster" "$generation"
    candidates_present "$ARTIFACT_DIR/$name/candidates"
    "$RBGP" diff snapshots "$ARTIFACT_DIR/$name/incumbent.ndjson" "$ARTIFACT_DIR/$name/main.ndjson" --json > "$ARTIFACT_DIR/$name/diff.json" || status=$?
    printf '%s\n' "$status" > "$ARTIFACT_DIR/$name/diff.exit"
    test "$status" -eq "$expected"
    python3 "$CHECKER" report "$ARTIFACT_DIR/$name/diff.json" "$name" > "$ARTIFACT_DIR/$name/result.json"
}
restart_main() {
    local config=$1 connection=$2 node
    log "Restarting rustbgpd main with $config"
    for node in "${CLIENTS[@]}"; do
        docker exec "$node" gobgp neighbor "$MAIN_IP" disable
        wait_until 30 1 peer_down "$node" "$MAIN_IP"
    done
    docker exec "$MAIN" sh -c 'kill -TERM "$(cat /tmp/daemon.pid)"'
    wait_until 30 1 main_stopped
    docker cp "$ARTIFACT_DIR/main-$config.toml" "$MAIN:/tmp/config.toml"
    start_main
    wait_until 30 1 collector_ready 11020 "$connection"
    for node in "${CLIENTS[@]}"; do docker exec "$node" gobgp neighbor "$MAIN_IP" enable; done
    for node in "${CLIENTS[@]}"; do wait_until 60 1 peer_ready "$node" "$MAIN_IP"; done
}
main_stopped() { ! docker exec "$MAIN" sh -c 'kill -0 "$(cat /tmp/daemon.pid)" 2>/dev/null'; }

# A settled point needs both snapshots to match the expected churn state and
# the BMP connection to emit no new route-monitoring message for a quiet
# interval; the overall deadline fails loudly. Statistics messages do not
# reset the quiet condition.
settled_phase() {
    local name=$1 state=$2 connection=$3 cluster=$4 generation=$5 expected=$6 kind=$7
    local dir=$ARTIFACT_DIR/$name deadline=$((SECONDS + SETTLE_TIMEOUT))
    local quiet=0 last="" attempts=0 status=0 incumbent_conn progress1 progress2
    local phase_ok checked=0
    mkdir -p "$dir"
    while [ "$SECONDS" -lt "$deadline" ]; do
        attempts=$((attempts + 1))
        phase_ok=0
        convert_phase "$name" "$connection" "$cluster" "$generation" "$state" > "$dir/settle-last.log" 2>&1 || phase_ok=$?
        if [ "$phase_ok" -eq 0 ]; then
            if ! python3 "$CHECKER" latest-connection "$dir/main.jsonl" "$connection" > /dev/null; then
                echo "FAIL: $name: latest main BMP connection is not $connection" >&2
                return 1
            fi
            incumbent_conn=$(latest_connection "$dir/incumbent.jsonl")
            progress1=$(python3 "$CHECKER" bmp-progress "$dir/incumbent.jsonl" "$incumbent_conn" | jq -c '{connection,route_monitoring}')
            progress2=$(python3 "$CHECKER" bmp-progress "$dir/main.jsonl" "$connection" | jq -c '{connection,route_monitoring}')
            if [ "$progress1 $progress2" = "$last" ]; then
                quiet=$((quiet + 1))
            else
                last="$progress1 $progress2"
                quiet=0
            fi
            if [ "$quiet" -ge "$SETTLE_QUIET_POLLS" ] && [ "$SECONDS" -lt "$deadline" ]; then
                candidates_present "$dir/candidates" "$state" || return 1
                "$RBGP" diff snapshots "$dir/incumbent.ndjson" "$dir/main.ndjson" --json > "$dir/diff.json" || status=$?
                printf '%s\n' "$status" > "$dir/diff.exit"
                test "$status" -eq "$expected"
                python3 "$CHECKER" report "$dir/diff.json" "$kind" "$state" > "$dir/result.json"
                printf '%s\n' "$attempts" > "$dir/settle-attempts"
                printf '%s\n' "$quiet" > "$dir/settle-quiet-polls"
                return 0
            fi
        else
            checked=$(python3 "$CHECKER" latest-connection "$dir/main.jsonl" 2>/dev/null | jq -r .connection || true)
            if [ -n "$checked" ] && [ "$checked" != "$connection" ]; then
                echo "FAIL: $name: latest main BMP connection is $checked, expected $connection" >&2
                return 1
            fi
            quiet=0
            last=""
        fi
        sleep "$SETTLE_POLL_SECONDS"
    done
    echo "FAIL: $name did not settle to state $state within ${SETTLE_TIMEOUT}s (attempts=$attempts)" >&2
    tail -10 "$dir/settle-last.log" >&2 || true
    return 1
}

churn_phase() {
    local name=$1 previous=$2 state=$3 connection=$4 cluster=$5 generation=$6 expected=$7 kind=$8
    mkdir -p "$ARTIFACT_DIR/$name"
    if [ -n "$previous" ]; then
        python3 "$CHECKER" state-change "$previous" "$state" > "$ARTIFACT_DIR/$name/state-change.json"
    fi
    settled_phase "$name" "$state" "$connection" "$cluster" "$generation" "$expected" "$kind"
}

if [ "$MODE" = churn ]; then
    main_connection=0
    churn_phase baseline "" baseline "$main_connection" "$CLUSTER" 1 0 equal

    log "Churn: withdraw a subset from originator 1"
    docker exec "$ORIGINATOR" sh /tmp/churn-withdraw.sh > "$ARTIFACT_DIR/churn-withdraw.log" 2>&1
    churn_phase withdraw baseline withdrawn "$main_connection" "$CLUSTER" 2 0 equal

    log "Churn negative control: one-row community mark on rustbgpd"
    restart_main churn-mark 1
    churn_phase churn-mark "" withdrawn 1 "$CLUSTER" 3 1 churn-mark
    restart_main equal 2
    main_connection=2

    log "Churn: settle the reconnected rustbgpd in the withdrawn state"
    settled_phase withdrawn-after-control withdrawn "$main_connection" "$CLUSTER" 4 0 equal

    log "Churn: re-announce the withdrawn subset"
    docker exec "$ORIGINATOR" sh /tmp/churn-reannounce.sh > "$ARTIFACT_DIR/churn-reannounce.log" 2>&1
    churn_phase reannounce withdrawn baseline "$main_connection" "$CLUSTER" 5 0 equal

    log "Churn: flip contested winners at originator 1"
    docker exec "$ORIGINATOR" sh /tmp/churn-flip.sh > "$ARTIFACT_DIR/churn-flip.log" 2>&1
    churn_phase flip baseline flipped "$main_connection" "$CLUSTER" 6 0 equal

    log "Churn: reset originator 1 sessions to both reflectors"
    for peer in "$VJ_IP" "$MAIN_IP"; do
        docker exec "$ORIGINATOR" gobgp neighbor "$peer" disable
    done
    for peer in "$VJ_IP" "$MAIN_IP"; do
        wait_until 30 1 peer_down "$ORIGINATOR" "$peer"
    done
    churn_phase reset-down flipped session-down "$main_connection" "$CLUSTER" 7 0 equal
    for peer in "$VJ_IP" "$MAIN_IP"; do
        docker exec "$ORIGINATOR" gobgp neighbor "$peer" enable
    done
    for peer in "$VJ_IP" "$MAIN_IP"; do
        wait_until 60 1 peer_ready "$ORIGINATOR" "$peer"
    done
    churn_phase reset-up session-down flipped "$main_connection" "$CLUSTER" 8 0 equal

    log "PASS: churn states settled InSync; one-row churn control reported exactly 198.18.2.0/24"
    exit 0
fi

phase equal 0 "$CLUSTER" 1 0
restart_main cluster 1
phase cluster 1 192.0.2.2 2 1
restart_main community 2
phase community 2 "$CLUSTER" 3 1
log "PASS: equal InSync; cluster_id and export-community controls changed only their attribute"
