#!/usr/bin/env bash
# M56 interop test — `Subscribe ON_CHANGE` for
# neighbor/state/session-state with the default configuration.
#
# Validates the v1 contract:
#
#   1. STREAM + ON_CHANGE on the wildcard session-state path is
#      accepted; the initial snapshot delivers one Update per
#      configured peer followed by sync_response.
#   2. A peer flap on the FRR side produces a fresh Update for the
#      transition WITHOUT waiting for a SAMPLE interval.
#   3. ON_CHANGE on an unsupported leaf (peer-as) is rejected with
#      Unimplemented.
#   4. Reconnect after a flap yields a fresh initial snapshot, NOT
#      a replay of the disconnected-window transitions.
#
# Prerequisites:
#   docker build --target dev -t rustbgpd:dev .
#   bash tests/interop/scripts/gen-m54-certs.sh   # certs reused
#   containerlab deploy -t tests/interop/m56-gnmi-onchange-frr.clab.yml
#   gnmic, grpcurl and jq installed on the host
#
# Usage:
#   bash tests/interop/scripts/test-m56-gnmi-onchange-frr.sh

TOPO="m56-gnmi-onchange-frr"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=tests/interop/scripts/test-lib.sh
source "$SCRIPT_DIR/test-lib.sh"

CERT_DIR="$SCRIPT_DIR/../configs/m54-certs"
SERVER_NAME="rustbgpd.local"
OC_BGP="/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp"
FRR_PEER="clab-${TOPO}-frr-peer"
RUSTBGPD_PEER="10.56.0.2"

if ! command -v gnmic &>/dev/null; then
    echo "ERROR: gnmic not found in PATH" >&2
    exit 1
fi

gnmic_mtls_timeout() {
    local duration=$1
    shift
    timeout "$duration" gnmic \
        --address "$GRPC_ADDR" \
        --tls-ca "$CERT_DIR/ca.pem" \
        --tls-cert "$CERT_DIR/operator.pem" \
        --tls-key "$CERT_DIR/operator.key" \
        --tls-server-name "$SERVER_NAME" \
        --format json \
        --no-prefix \
        "$@" 2>&1
}

start_rustbgpd_gnmi() {
    log "Starting rustbgpd (mTLS gNMI)..."
    docker exec -d "$RUSTBGPD" sh -c "/usr/local/bin/start-rustbgpd.sh"

    local up=0
    for i in $(seq 1 10); do
        if rustbgpd_running; then
            log "rustbgpd process up (after ${i}s)"
            up=1
            break
        fi
        sleep 1
    done
    if [ "$up" -ne 1 ]; then
        fail "rustbgpd failed to start"
        print_summary
        exit 1
    fi

    log "Waiting for gNMI Capabilities over mTLS..."
    for i in $(seq 1 15); do
        if gnmic_mtls_timeout 3s capabilities >/dev/null 2>&1; then
            ok "gNMI endpoint ready (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "gNMI endpoint not reachable within 30s"
    print_summary
    exit 1
}

# Wait until the rustbgpd-side neighbor row shows ESTABLISHED. Uses
# gnmic Get rather than a peer-mgr round-trip so the test only depends
# on the gNMI surface.
wait_neighbor_established() {
    local got=""
    for i in $(seq 1 30); do
        got=$(gnmic_mtls_timeout 3s get \
            --encoding json_ietf \
            --type STATE \
            --path "$OC_BGP/neighbors/neighbor[neighbor-address=$RUSTBGPD_PEER]/state/session-state" \
            2>/dev/null || true)
        if printf '%s' "$got" | grep -Fq 'ESTABLISHED'; then
            ok "neighbor reached ESTABLISHED (attempt $i)"
            return 0
        fi
        sleep 1
    done
    fail "neighbor never reached ESTABLISHED"
    printf '  last get output:\n%s\n' "$got" >&2
    print_summary
    exit 1
}

# Decode gnmic --format json response objects in order and require the
# snapshot contract: exactly one ESTABLISHED session-state update for the
# configured peer before one true sync-response, and no later session-state
# updates during the quiet window.
assert_snapshot_stream() {
    local label=$1
    local stream=$2
    local detail
    if detail=$(printf '%s' "$stream" | python3 -c '
import json, sys

peer = sys.argv[1]
raw = sys.stdin.read()
decoder = json.JSONDecoder()
objects = []
index = 0
while index < len(raw):
    start = raw.find("{", index)
    if start < 0:
        break
    try:
        obj, end = decoder.raw_decode(raw, start)
    except json.JSONDecodeError:
        index = start + 1
        continue
    objects.append(obj)
    index = end

before = []
after = []
syncs = 0
seen_sync = False
for obj in objects:
    marker = obj.get("sync-response")
    if marker is True:
        syncs += 1
        seen_sync = True
        continue
    if marker is False:
        continue
    for update in obj.get("updates") or []:
        path = update.get("Path", update.get("path", ""))
        if not path.endswith("/state/session-state"):
            continue
        values = update.get("values", update.get("Values", {}))
        state = None
        if isinstance(values, dict):
            if "session-state" in values:
                state = values["session-state"]
            else:
                for key, value in values.items():
                    if key.endswith("/state/session-state"):
                        state = value
        entry = (path, state)
        (after if seen_sync else before).append(entry)

wanted = f"neighbor[neighbor-address={peer}]"
ok = (
    syncs == 1
    and len(before) == 1
    and wanted in before[0][0]
    and before[0][1] == "ESTABLISHED"
    and not after
)
if not ok:
    print(f"sync={syncs} before={before} after={after}")
    sys.exit(1)
' "$RUSTBGPD_PEER"); then
        ok "$label: exactly one ESTABLISHED update for $RUSTBGPD_PEER before sync_response, no later updates"
    else
        fail "$label snapshot ordering/content wrong: $detail"
        printf '  output:\n%s\n' "$stream" >&2
    fi
}

main() {
    log "M56 interop test: gNMI Subscribe ON_CHANGE (session-state)"
    log "Topology: $TOPO"

    resolve_grpc_addr
    start_rustbgpd_gnmi
    wait_neighbor_established

    # --- Test 1: ON_CHANGE on an unsupported leaf is rejected. ----------------
    #
    # gnmic in its default --format swallows RPC errors silently and
    # retries indefinitely on subscribe (treating them as transient).
    # Use --debug to surface the error log, then grep for the server's
    # Unimplemented status. The retry behavior is gnmic-side; the
    # daemon does return Status::unimplemented immediately on the
    # first SubscriptionList parse.
    log "Checking ON_CHANGE rejects unsupported leaves (peer-as)..."
    local err_output rc
    set +e
    err_output=$(timeout 3s gnmic --debug \
        --address "$GRPC_ADDR" \
        --tls-ca "$CERT_DIR/ca.pem" \
        --tls-cert "$CERT_DIR/operator.pem" \
        --tls-key "$CERT_DIR/operator.key" \
        --tls-server-name "$SERVER_NAME" \
        subscribe --encoding json_ietf --mode stream --stream-mode on-change \
        --path "$OC_BGP/neighbors/neighbor[neighbor-address=*]/state/peer-as" 2>&1)
    rc=$?
    set -e
    if grep -qE 'code = Unimplemented.*session-state|covers only.*session-state' <<<"$err_output"
    then
        ok "ON_CHANGE on peer-as is rejected with Unimplemented"
    else
        fail "ON_CHANGE on peer-as was not rejected as expected (rc=$rc)"
        printf '  output (last 20 lines):\n' >&2
        printf '%s\n' "$err_output" | tail -20 >&2
    fi

    # --- Test 2a: Initial snapshot scope — short-window subscribe with
    # NO flap, so the captured log can only contain the initial-sync
    # Updates + sync_response. Asserting on the full post-flap log
    # would let a later re-ESTABLISHED transition satisfy the
    # initial-snapshot check, hiding a regression where the initial
    # snapshot is missing.
    log "Validating initial snapshot (no flap window)..."
    local initial_log
    initial_log=$(mktemp)
    set +e
    gnmic_mtls_timeout 3s subscribe \
        --encoding json_ietf \
        --mode stream \
        --stream-mode on-change \
        --path "$OC_BGP/neighbors/neighbor[neighbor-address=*]/state/session-state" \
        > "$initial_log" 2>&1
    set -e
    local initial
    initial=$(cat "$initial_log")
    rm -f "$initial_log"

    assert_snapshot_stream "Initial snapshot" "$initial"

    # --- Test 2b: Post-flap transition delivery. Subscribe in the
    # background, sleep briefly to clear the initial-sync window,
    # then flap. The assertion below scans for a non-ESTABLISHED
    # state which can ONLY come from the flap (the initial snapshot
    # already showed ESTABLISHED, so any IDLE/CONNECT/etc must be
    # post-flap).
    log "Validating post-flap transition delivery..."
    local flap_log
    flap_log=$(mktemp)
    # 8s is enough for: initial sync (~immediate) + flap-down-up
    # cycle (down ≤3s + transition observable within another second).
    set +e
    gnmic_mtls_timeout 8s subscribe \
        --encoding json_ietf \
        --mode stream \
        --stream-mode on-change \
        --path "$OC_BGP/neighbors/neighbor[neighbor-address=*]/state/session-state" \
        > "$flap_log" 2>&1 &
    local sub_pid=$!
    set -e

    # Give the subscriber a moment to attach + receive the initial sync.
    sleep 2

    log "Flapping FRR peer (clear bgp neighbor on rustbgpd side via FRR)..."
    docker exec "$FRR_PEER" vtysh -c "clear bgp 10.56.0.1" >/dev/null 2>&1 || true

    # Wait for the gnmic subscriber to exit (timeout-driven).
    wait "$sub_pid" || true

    local stream
    stream=$(cat "$flap_log")
    rm -f "$flap_log"

    # Any non-ESTABLISHED state in this log must be post-flap (the
    # initial snapshot saw ESTABLISHED; the only way to see a
    # different state is via a transition the flap triggered).
    if grep -qE 'IDLE|CONNECT|ACTIVE|OPENSENT|OPENCONFIRM' <<<"$stream"; then
        ok "ON_CHANGE delivered a post-flap transition Update"
    else
        fail "ON_CHANGE did not deliver a post-flap transition Update"
        printf '  output:\n%s\n' "$stream" >&2
    fi

    # On a fast reconvergence both transitions can finish before the
    # subscriber disconnects. Run a separate down/up cycle with no
    # subscriber attached and verify it completes, so the disconnected
    # window definitely contains events before Test 3 subscribes.
    log "Flapping FRR peer with no subscriber (disconnected window)..."
    docker exec "$FRR_PEER" ip link set eth1 down >/dev/null 2>&1 || true
    local down=0 got
    for i in $(seq 1 30); do
        got=$(gnmic_mtls_timeout 3s get \
            --encoding json_ietf \
            --type STATE \
            --path "$OC_BGP/neighbors/neighbor[neighbor-address=$RUSTBGPD_PEER]/state/session-state" \
            2>/dev/null || true)
        if [ -n "$got" ] \
            && printf '%s' "$got" | grep -Fq 'session-state' \
            && printf '%s' "$got" | grep -Eq '"(IDLE|CONNECT|ACTIVE|OPENSENT|OPENCONFIRM)"'; then
            down=1
            break
        fi
        sleep 1
    done
    docker exec "$FRR_PEER" ip link set eth1 up >/dev/null 2>&1 || true
    if [ "$down" -eq 1 ]; then
        ok "neighbor left ESTABLISHED during disconnected-window flap"
    else
        fail "neighbor never left ESTABLISHED during disconnected-window flap"
    fi
    wait_frr_established "$FRR_PEER" "10.56.0.1" "M56 FRR peer after disconnected-window flap" || true
    wait_neighbor_established

    # --- Test 3: Reconnect yields a FRESH initial snapshot, no replay. -------
    log "Verifying reconnect = fresh snapshot (no replay)..."
    local reconnect_log
    reconnect_log=$(gnmic_mtls_timeout 4s subscribe \
        --encoding json_ietf \
        --mode stream \
        --stream-mode on-change \
        --path "$OC_BGP/neighbors/neighbor[neighbor-address=*]/state/session-state" 2>&1 || true)
    assert_snapshot_stream "Reconnect snapshot" "$reconnect_log"

    print_summary
}

main "$@"
