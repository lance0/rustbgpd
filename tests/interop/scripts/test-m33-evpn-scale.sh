#!/usr/bin/env bash
# M33 — EVPN Route Reflector scale validation (Gate 5).
#
# Shape: 2 testers each advertise 25k Type 2 MAC/IP routes; rustbgpd RR
# reflects the 50k total to a third observer; observer measures the
# Established-to-50k convergence time. Then drives a 60-second churn
# phase (withdraw + re-advertise a sliding window at 1000 rps) and
# asserts no route loss, no session flap, and RR-side consistency.
#
# Assertions (post-fix; reflect what the script actually checks):
#   1. Monitor reaches Established and sees 50,000 Type 2 routes during
#      initial convergence.
#   2. Initial convergence completes within 60s.
#   3. After churn, monitor's live route count is within ±batch (40) of
#      50,000 — sampling at observation end can land mid-cycle, so we
#      tolerate a single tester batch of slack rather than asserting an
#      exact equality that would flake on a healthy run.
#   4. Monitor observed at least floor(CHURN_RATE * CHURN_DURATION / 2)
#      withdrawals — i.e., churn was actually exercised, not just
#      announced (gates against a regression that drops withdrawals
#      and lets the live set ride at 50k forever).
#   5. rustbgpd ListBestEvpnRoutes total_count reports >= 50,000 Type 2 routes (RR's
#      own view matches what the monitor received).
#   6. The two TESTER peers stay Established throughout (the monitor's
#      session is observation-only; we do not gate on its liveness).
#   7. rustbgpd gRPC stays healthy the entire time (no crashes).
#   8. The final RR memory snapshot stays under a 2 GB soft ceiling
#      (hard failure above 2048 MB; the value is logged).
#
# Notes on assertion scope (see docs/project/evpn-enablement.md § Gate 5):
# this suite validates reflection throughput, churn fidelity, and
# RR-side process health. It does NOT audit per-MAC identity or full
# per-route attribute preservation — those are covered by the FRR-based
# interop tests (M30-M32). Treat M33 as the hot-path scale gate.
#
# Prerequisites:
#   - docker build --target dev -t rustbgpd:dev .  (must include evpn-tester + evpn-monitor)
#   - containerlab deploy -t tests/interop/m33-evpn-scale.clab.yml

TOPO="m33-evpn-scale"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INTEROP_TEST_OPERATOR_AUTH=1
# shellcheck source=test-lib.sh
source "$SCRIPT_DIR/test-lib.sh"

TESTER_A="clab-${TOPO}-tester-a"
TESTER_B="clab-${TOPO}-tester-b"
MONITOR="clab-${TOPO}-monitor"

COUNT_PER_TESTER=25000
TOTAL_COUNT=50000
ADVERTISE_RATE=5000
CHURN_DURATION=60
CHURN_RATE=1000
CONVERGE_TIMEOUT=120
# Keep testers Established through the entire post-run assertion phase
# so the RR's gRPC snapshot reflects a loaded, live topology — not a
# torn-down one where all routes have been withdrawn due to peer-down.
TESTER_LINGER=240

# Loc-RIB Type 2 count from one page's total_count; no route rows needed.
# proto3 JSON renders uint64 as a string and omits it when zero.
grpc_type2_count() {
    grpcurl_call -d '{"route_type_filter": 2, "page_size": 1}' \
        "$GRPC_ADDR" rustbgpd.v1.RibService/ListBestEvpnRoutes 2>/dev/null \
        | jq -r '.totalCount // "0" | tonumber' || echo 0
}

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

resolve_grpc_addr
start_rustbgpd

# ---------------------------------------------------------------------------
# Stage 1: bring all 3 sessions to Established, then start the monitor
# before testers inject so convergence is measured from first route seen.
# ---------------------------------------------------------------------------

log "[stage 1] launch monitor in background — expects ${TOTAL_COUNT} Type 2 routes"
MON_LOG=$(mktemp)
MON_JSON=$(mktemp)
docker exec -d "$MONITOR" sh -c "evpn-monitor \
    --listen 0.0.0.0:179 \
    --local-as 65000 \
    --router-id 10.0.0.20 \
    --expect ${TOTAL_COUNT} \
    --stable-sec 5 \
    --timeout-sec ${CONVERGE_TIMEOUT} \
    --observe-sec $((CHURN_DURATION + 60)) \
    > /tmp/monitor.json 2> /tmp/monitor.log"
sleep 2

# ---------------------------------------------------------------------------
# Stage 2: fire the two testers in parallel.
# ---------------------------------------------------------------------------

log "[stage 2] launch tester-a (${COUNT_PER_TESTER} routes @ ${ADVERTISE_RATE}/s)"
docker exec -d "$TESTER_A" sh -c "evpn-tester \
    --listen 0.0.0.0:179 \
    --local-as 65000 \
    --router-id 10.0.0.11 \
    --count ${COUNT_PER_TESTER} \
    --rate ${ADVERTISE_RATE} \
    --batch 40 \
    --vni 100 \
    --churn-duration-sec ${CHURN_DURATION} \
    --churn-rate ${CHURN_RATE} \
    --linger-sec ${TESTER_LINGER} \
    > /tmp/tester.log 2>&1"

log "[stage 2] launch tester-b (${COUNT_PER_TESTER} routes @ ${ADVERTISE_RATE}/s)"
docker exec -d "$TESTER_B" sh -c "evpn-tester \
    --listen 0.0.0.0:179 \
    --local-as 65000 \
    --router-id 10.0.0.12 \
    --count ${COUNT_PER_TESTER} \
    --rate ${ADVERTISE_RATE} \
    --batch 40 \
    --vni 100 \
    --churn-duration-sec ${CHURN_DURATION} \
    --churn-rate ${CHURN_RATE} \
    --linger-sec ${TESTER_LINGER} \
    > /tmp/tester.log 2>&1"

# ---------------------------------------------------------------------------
# Stage 3: wait for monitor to converge or time out.
# ---------------------------------------------------------------------------

log "[stage 3] wait for monitor — convergence timeout ${CONVERGE_TIMEOUT}s + churn ${CHURN_DURATION}s"
wait_seconds=$((CONVERGE_TIMEOUT + CHURN_DURATION + 60))
for i in $(seq 1 "$wait_seconds"); do
    if ! docker exec "$MONITOR" sh -c 'test -f /tmp/monitor.json && test -s /tmp/monitor.json' 2>/dev/null; then
        sleep 1
        continue
    fi
    if docker exec "$MONITOR" sh -c 'grep -q "\"converged\"" /tmp/monitor.json' 2>/dev/null; then
        break
    fi
    sleep 1
done

docker cp "${MONITOR}:/tmp/monitor.json" "$MON_JSON" 2>/dev/null || true
docker cp "${MONITOR}:/tmp/monitor.log" "$MON_LOG" 2>/dev/null || true

if [ ! -s "$MON_JSON" ]; then
    fail "monitor never produced a JSON report"
    cat "$MON_LOG" >&2 || true
    print_summary
fi

log "monitor report:"
cat "$MON_JSON"

# ---------------------------------------------------------------------------
# Assertions
# ---------------------------------------------------------------------------

converged=$(grep -o '"converged": true' "$MON_JSON" || true)
if [ -n "$converged" ]; then
    ok "monitor reached convergence"
else
    fail "monitor did not converge"
fi

# Initial convergence: time from session-est to first time the live set
# reached expect. This is the RR reflection hot-path — the number we
# actually care about for scale claims.
initial_sec=$(jq -r '.initial_convergence_sec // "null"' "$MON_JSON")
if [ -n "$initial_sec" ] && [ "$initial_sec" != "null" ]; then
    int_sec=${initial_sec%.*}
    if [ "${int_sec:-0}" -le 60 ]; then
        ok "initial convergence under 60s (${initial_sec}s)"
    else
        fail "initial convergence exceeded 60s (${initial_sec}s)"
    fi
fi
# Stable convergence: first time the set reached expect AND stayed there
# for stable_sec seconds. This is later than initial when churn is on
# (each churn tick resets the stable window). Logged, not gated.
stable_sec_reported=$(jq -r '.stable_convergence_sec // "null"' "$MON_JSON")
log "stable-after-churn convergence: ${stable_sec_reported}s"

final_count=$(grep -o '"final_count": [0-9]*' "$MON_JSON" | awk '{print $2}')
# `final_count` is the live-set size at observation end. With churn
# enabled we may sample mid-cycle — a tester-side withdraw race or
# scheduling jitter can leave it ±batch off the steady-state
# TOTAL_COUNT for one tick. Use the tester batch (40) as the single-
# tick tolerance; anything outside that is a genuine loss.
batch_tolerance=40
diff=$(( final_count - TOTAL_COUNT ))
abs_diff=${diff#-}
if [ "${abs_diff:-0}" -le "$batch_tolerance" ]; then
    if [ "$abs_diff" -eq 0 ]; then
        ok "post-churn route count is exactly ${TOTAL_COUNT} (no loss)"
    else
        ok "post-churn route count ${final_count} within ±${batch_tolerance} of ${TOTAL_COUNT}"
    fi
else
    fail "expected ${TOTAL_COUNT} ±${batch_tolerance} routes; got ${final_count}"
fi

# Final-count alone can be satisfied by a regression that drops withdrawals
# entirely (live set never decrements, then re-announces are no-ops). Gate
# explicitly on withdrawal events observed at the monitor — churn must
# have surfaced as actual MP_UNREACH_NLRI traffic. With churn at
# CHURN_RATE for CHURN_DURATION seconds the expected lower bound is
# roughly floor(CHURN_RATE * CHURN_DURATION); we gate at half that to
# absorb startup ramp-up jitter.
total_withdrawals=$(grep -o '"total_withdrawals": [0-9]*' "$MON_JSON" | awk '{print $2}')
if [ "${CHURN_RATE:-0}" -gt 0 ] && [ "${CHURN_DURATION:-0}" -gt 0 ]; then
    expected_min=$(( CHURN_RATE * CHURN_DURATION / 2 ))
    if [ "${total_withdrawals:-0}" -ge "$expected_min" ]; then
        ok "monitor observed ${total_withdrawals} withdrawals (>= ${expected_min} expected)"
    else
        fail "monitor observed only ${total_withdrawals} withdrawals; expected >= ${expected_min}"
    fi
else
    log "monitor observed ${total_withdrawals:-0} withdrawals (no churn — gate skipped)"
fi

log "[check] rustbgpd ListBestEvpnRoutes total_count matches the monitor's view"
type2_count=$(grpc_type2_count)
# RR should hold at least the full monitor-visible set. It may briefly
# exceed it during churn windows, but must not fall below.
if [ "$type2_count" -ge "$TOTAL_COUNT" ]; then
    ok "ListBestEvpnRoutes counted ${type2_count} Type 2 routes (>= monitor's ${TOTAL_COUNT})"
else
    fail "ListBestEvpnRoutes counted only ${type2_count} Type 2 routes (< monitor's ${TOTAL_COUNT})"
fi

log "[check] tester peers stayed Established without mid-run flaps"
neighbors_json=$(grpcurl_call \
    "$GRPC_ADDR" rustbgpd.v1.NeighborService/ListNeighbors 2>/dev/null)
# `jq` is mandatory — the prior awk parser was fragile to JSON layout
# changes and could miscount under proto3 default-field elision.
if ! command -v jq >/dev/null 2>&1; then
    fail "jq is required for neighbor-state parsing (install with apt-get install jq)"
    print_summary
fi
tester_established=$(echo "$neighbors_json" | jq -r '
    [.neighbors[]?
        | select(.config.description // "" | test("^tester-[ab]$"))
        | select(.state == "SESSION_STATE_ESTABLISHED")]
    | length')
if [ "${tester_established:-0}" -eq 2 ]; then
    ok "both tester peers still Established"
else
    fail "expected 2 tester peers Established; got ${tester_established}"
    echo "$neighbors_json" >&2
fi
# Sum flapCount across both tester peers. `flapCount` is omitted when
# zero (proto3 default elision); jq treats the absent field as 0.
tester_flaps=$(echo "$neighbors_json" | jq -r '
    [.neighbors[]?
        | select(.config.description // "" | test("^tester-[ab]$"))
        | (.flapCount // 0 | tonumber)]
    | add // 0')
if [ "${tester_flaps:-0}" -eq 0 ]; then
    ok "no flap counter on either tester peer"
else
    fail "tester peers reported ${tester_flaps} flap(s) mid-run"
fi

log "[check] rustbgpd gRPC still healthy"
if grpc_health >/dev/null 2>&1; then
    ok "gRPC health check passes post-run"
else
    fail "gRPC health failed — RR may have crashed"
fi

log "[info] RR final resource snapshot (memory > 2048 MB fails)"
# docker stats prints memory like "85.3MiB / 125GiB", "3.0GiB / 125GiB",
# or occasionally "512KiB / ...". Take the first token (the used side)
# and normalize the unit explicitly — naive unit-stripping would treat
# "3.0GiB" as 3 MB and silently miss a real leak.
mem_raw=$(docker stats --no-stream --format '{{.MemUsage}}' "$RUSTBGPD" 2>/dev/null \
    | awk -F'[ /]+' '{print $1}')
mem_mb=$(awk -v raw="$mem_raw" 'BEGIN {
    if (raw == "") { print ""; exit }
    n = raw + 0
    unit = raw; sub(/^[0-9.]+/, "", unit)
    if      (unit == "B"   || unit == "")    { mb = n / 1048576.0 }
    else if (unit == "KiB" || unit == "KB"  || unit == "kB") { mb = n / 1024.0 }
    else if (unit == "MiB" || unit == "MB"  || unit == "mB") { mb = n }
    else if (unit == "GiB" || unit == "GB"  || unit == "gB") { mb = n * 1024.0 }
    else if (unit == "TiB" || unit == "TB")  { mb = n * 1024.0 * 1024.0 }
    else                                     { mb = n }
    printf "%.1f", mb
}')
cpu_pct=$(docker stats --no-stream --format '{{.CPUPerc}}' "$RUSTBGPD" 2>/dev/null \
    | tr -d '%')
log "RR final snapshot — memory=${mem_mb:-?}MB cpu=${cpu_pct:-?}% (raw=${mem_raw:-?})"
# Soft gate: fail only at an absurd memory ceiling (indicates a leak),
# not the steady-state number, which is dominated by route tables.
if [ -n "$mem_mb" ]; then
    mem_int=${mem_mb%.*}
    if [ "${mem_int:-0}" -gt 2048 ]; then
        fail "RR memory exceeded 2 GB soft ceiling (${mem_mb}MB, raw=${mem_raw}) — possible leak"
    else
        ok "RR memory within soft ceiling (${mem_mb}MB, raw=${mem_raw})"
    fi
fi

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

rm -f "$MON_JSON" "$MON_LOG"

print_summary
