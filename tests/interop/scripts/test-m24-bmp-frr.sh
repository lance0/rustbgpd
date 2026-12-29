#!/usr/bin/env bash
# leg: m24  slug: monitoring-feed
# proves: BMP collector session delivering Initiation, PeerUp and one RouteMonitoring per FRR prefix, with Initiation before PeerUp; not RouteMonitoring ordering, every BMP view, draft BMPv4 or collector outage replay
# claims: encoded advertised
# evidence: docs/interop.md#m24-test-results-2026-03-15-frr-1031--python-bmp-receiver
# pinned: FRR 10.3.1 and the described Python BMP receiver, 2026-03-15
#
# M24 interop test — BMP collector integration
#
# Validates:
#   1. rustbgpd connects outbound to BMP receiver (TCP 11019)
#   2. Initiation message sent with sys_name
#   3. PeerUp sent when FRR session establishes
#   4. RouteMonitoring sent when FRR sends UPDATEs
#
# Prerequisites:
#   - containerlab deployed: containerlab deploy -t tests/interop/m24-bmp-frr.clab.yml
#   - grpcurl installed on the host
#
# Usage:
#   bash tests/interop/scripts/test-m24-bmp-frr.sh


TOPO="m24-bmp-frr"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INTEROP_TEST_OPERATOR_AUTH=1
export INTEROP_TEST_OPERATOR_AUTH
source "$SCRIPT_DIR/test-lib.sh"
FRR="clab-${TOPO}-frr"
BMP_RECEIVER="clab-${TOPO}-bmp-receiver"
BMP_MESSAGES="/tmp/bmp-messages.json"


# Patch BMP receiver address into rustbgpd config
patch_bmp_config() {
    local bmp_ip
    bmp_ip=$(resolve_ip "$BMP_RECEIVER")
    if [ -z "$bmp_ip" ]; then
        echo "ERROR: cannot resolve management IP for $BMP_RECEIVER" >&2
        exit 1
    fi
    log "BMP receiver address: ${bmp_ip}:11019"

    docker exec "$RUSTBGPD" sh -c \
        "sed 's/BMP_RECEIVER_ADDR/${bmp_ip}/' /etc/rustbgpd/config.toml > /tmp/config.toml"
}

start_bmp_receiver() {
    log "Starting BMP receiver..."
    docker exec -d "$BMP_RECEIVER" python3 /usr/local/bin/bmp-receiver.py
    sleep 1
    log "BMP receiver started"
}

# Custom config path requires running the daemon directly
# rather than through the wrapper. The standardized
# `start_rustbgpd` helper accepts an override command for
# exactly this case.
start_with_custom_config() {
    start_rustbgpd "/usr/local/bin/rustbgpd /tmp/config.toml"
}

# Read BMP messages from the receiver's output file
get_bmp_messages() {
    docker exec "$BMP_RECEIVER" cat "$BMP_MESSAGES" 2>/dev/null || echo '{"messages":[]}'
}

has_bmp_type() {
    local type_name=$1
    get_bmp_messages | python3 -c "
import sys, json
data = json.load(sys.stdin)
types = [m['type_name'] for m in data.get('messages', [])]
sys.exit(0 if '$type_name' in types else 1)
" 2>/dev/null
}

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

test_bmp_initiation() {
    log "Test 1: BMP Initiation message received"

    # Wait for BMP Initiation to appear
    for i in $(seq 1 30); do
        if has_bmp_type "Initiation"; then
            ok "BMP Initiation message received (attempt $i)"
            if get_bmp_messages | python3 -c "
import sys, json
data = json.load(sys.stdin)
ok = any(m.get('type_name') == 'Initiation' and m.get('sys_name') == 'rustbgpd-m24'
         for m in data.get('messages', []))
sys.exit(0 if ok else 1)
" 2>/dev/null; then
                ok "BMP Initiation carries sys_name rustbgpd-m24"
            else
                fail "BMP Initiation missing or wrong sys_name"
                get_bmp_messages >&2
            fi
            return 0
        fi
        sleep 2
    done
    fail "No BMP Initiation message within 60s"
    log "DEBUG: BMP messages received:"
    get_bmp_messages
}

test_bmp_peerup() {
    log "Test 2: BMP PeerUp message received (after BGP session establishes)"

    for i in $(seq 1 15); do
        if has_bmp_type "PeerUp"; then
            ok "BMP PeerUp message received (attempt $i)"
            return 0
        fi
        sleep 2
    done
    fail "No BMP PeerUp message within 30s"
}

test_bmp_route_monitoring() {
    log "Test 3: BMP RouteMonitoring messages received (FRR sends UPDATEs)"

    # FRR advertises 2 prefixes — should generate RouteMonitoring messages
    local snapshot="" result=""
    for i in $(seq 1 15); do
        snapshot=$(get_bmp_messages)
        if result=$(printf '%s\n' "$snapshot" | python3 -c "
import sys, json
data = json.load(sys.stdin)
routes = [m for m in data.get('messages', [])
          if m.get('type_name') == 'RouteMonitoring']
seen = {p for m in routes for p in m.get('prefixes', [])}
want = {'192.168.1.0/24', '192.168.2.0/24'}
missing = sorted(want - seen)
if missing:
    missing_text = ','.join(missing)
    print(f'count={len(routes)} missing={missing_text}')
    sys.exit(1)
print(f'count={len(routes)}')
" 2>/dev/null); then
            ok "BMP RouteMonitoring messages received (${result}, attempt $i)"
            ok "BMP RouteMonitoring carries both FRR prefixes"
            return 0
        fi
        sleep 2
    done
    fail "BMP RouteMonitoring missing one or both FRR prefixes within 30s (last check: ${result:-no output})"
    printf '%s\n' "$snapshot" >&2
}

test_bmp_message_order() {
    log "Test 4: BMP message ordering (Initiation before PeerUp)"

    local messages
    messages=$(get_bmp_messages)

    local order_ok
    order_ok=$(echo "$messages" | python3 -c "
import sys, json
data = json.load(sys.stdin)
msgs = data.get('messages', [])
types = [m['type_name'] for m in msgs]
if 'Initiation' not in types or 'PeerUp' not in types:
    print('missing')
    sys.exit(0)
init_idx = types.index('Initiation')
peer_idx = types.index('PeerUp')
print('ok' if init_idx < peer_idx else 'wrong_order')
" 2>/dev/null || echo "error")

    if [ "$order_ok" = "ok" ]; then
        ok "Initiation received before PeerUp"
    else
        fail "Message ordering incorrect: $order_ok"
    fi
}

test_bmp_message_summary() {
    log "Test 5: BMP message summary"

    local messages
    messages=$(get_bmp_messages)

    local summary
    summary=$(echo "$messages" | python3 -c "
import sys, json
data = json.load(sys.stdin)
msgs = data.get('messages', [])
from collections import Counter
counts = Counter(m['type_name'] for m in msgs)
total = len(msgs)
parts = [f'{k}={v}' for k, v in sorted(counts.items())]
print(f'{total} total: {', '.join(parts)}')
" 2>/dev/null || echo "error")

    local total
    total=$(echo "$messages" | python3 -c "
import sys, json
print(len(json.load(sys.stdin).get('messages', [])))
" 2>/dev/null || echo 0)

    if [ "$total" -ge 3 ]; then
        ok "BMP summary: $summary"
    else
        fail "Expected at least 3 BMP messages, got: $summary"
    fi
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    log "M24 interop test: BMP collector integration"
    log "Topology: $TOPO"

    resolve_grpc_addr
    patch_bmp_config
    start_bmp_receiver
    start_with_custom_config

    wait_frr_established "$FRR" 10.0.0.1 || exit 1

    # Give BMP messages time to flow after session establishment
    sleep 5

    test_bmp_initiation
    test_bmp_peerup
    test_bmp_route_monitoring
    test_bmp_message_order
    test_bmp_message_summary

    echo ""
    log "Results: $pass passed, $fail failed"
    if [ "$fail" -gt 0 ]; then
        exit 1
    fi
}

main "$@"
