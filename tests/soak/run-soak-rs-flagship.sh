#!/usr/bin/env bash
# Soak: route-server flagship — 1000 real eBGP RS clients x 400 routes each
# against a bare-host rustbgpd, driven by the bench/scale/reloadstall engine.
#
# SOAK_NEIGHBOR_CHURN=1 also cycles a dynamic GR source and a controller
# FlowSpec rule after every reload. Off by default.
# Injections (both serialized by the engine, churn running throughout):
#   - a real SIGHUP policy-file reload every RELOAD_INTERVAL_SEC, each one
#     verified by the engine's generation-marker barriers and terminal
#     daemon SIGHUP outcome;
#   - a max-prefix trip/timed-restart cycle every TRIP_INTERVAL_SEC on the
#     designated member (stub 0, 127.1.0.1): announce over the configured
#     max_prefixes bound -> Cease teardown -> hold-down countdown -> the
#     daemon's one timed restart -> re-establish -> compliant re-announce,
#     with the runner asserting the daemon-side evidence chain per cycle
#     (exceeded counter, countdown via rbgp neighbor -j, re-establish bound,
#     headroom sanity).
#
# Precommitted gates: docs/soaks/soak-acceptance-gates.md (scenario 10).
# Analyzer: tests/soak/analyze-soak-rs-flagship.py.
#
# Usage:
#   bash tests/soak/run-soak-rs-flagship.sh                  # 24 h flagship
#   SOAK_PEERS=16 SOAK_ROUTES_PER_PEER=50 SOAK_SECONDS=300 \
#   RELOAD_INTERVAL_SEC=60 TRIP_INTERVAL_SEC=120 \
#   TRIP_RESTART_SECONDS=20 WARMUP_SEC=30 SAMPLE_INTERVAL=10 \
#   bash tests/soak/run-soak-rs-flagship.sh                  # smoke
# A short smoke exits 1: the slope gates need a full hour in the last quarter.
#
# Output: tests/soak/runs/soak-rs-flagship-<UTC>/
#   - samples.csv      one row per SAMPLE_INTERVAL
#   - soak.log         runner stdout/stderr
#   - cycles.log       reload + trip event/evidence lines
#   - rustbgpd.log     daemon JSON logs
#   - reloadstall.log  engine stdout/stderr (markers, csv records)
#   - management-plane-load.jsonl  bounded HTTP/CLI load evidence
#   - management-plane-load.log    load-driver stdout/stderr
#   - doctor-bundle.tar.gz         latest `rbgp doctor` support bundle
#   - doctor-report-NNNN.json      `rbgp --json doctor` report of each nonzero exit
#   - metrics-snapshots.txt.gz     full /metrics body every METRICS_SNAPSHOT_EVERY samples
#   - run.json         run metadata (analyzer input)
#   - verdict.json     analyzer verdict

set -euo pipefail

SOAK_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SOAK_SCRIPT_DIR/../.." && pwd)"

# --- Shape (flagship defaults; env-overridable for smokes) ---
SOAK_PEERS="${SOAK_PEERS:-1000}"
SOAK_NEIGHBOR_CHURN="${SOAK_NEIGHBOR_CHURN:-0}"
CHURN_ADDR=""
CHURN_ARGS=()
case "$SOAK_NEIGHBOR_CHURN" in
    0) ;;
    1)
        # The next stub after the static roster, matching stub_addr(n_peers).
        CHURN_ADDR="127.1.$((SOAK_PEERS / 200)).$((SOAK_PEERS % 200 + 1))"
        CHURN_ARGS=(--rs-neighbor-churn)
        ;;
    *) echo "SOAK_NEIGHBOR_CHURN must be 0 or 1" >&2; exit 2 ;;
esac
SOAK_ROUTES_PER_PEER="${SOAK_ROUTES_PER_PEER:-400}"
SOAK_SECONDS="${SOAK_SECONDS:-86400}"
RELOAD_INTERVAL_SEC="${RELOAD_INTERVAL_SEC:-1800}"
TRIP_INTERVAL_SEC="${TRIP_INTERVAL_SEC:-14400}"
SAMPLE_INTERVAL="${SAMPLE_INTERVAL:-30}"
# Bound all five controller calls together, including helper startup.
FLOWSPEC_TIMEOUT=5
if ((SOAK_NEIGHBOR_CHURN && SAMPLE_INTERVAL <= FLOWSPEC_TIMEOUT)); then
    ((SAMPLE_INTERVAL > 0)) || { echo "SAMPLE_INTERVAL must be positive" >&2; exit 2; }
    FLOWSPEC_TIMEOUT="$((SAMPLE_INTERVAL - 1)).5"
fi
WARMUP_SEC="${WARMUP_SEC:-300}"
CONTROL_SECS="${CONTROL_SECS:-30}"
TRIP_LIMIT_MARGIN="${TRIP_LIMIT_MARGIN:-50}"
TRIP_PREFIXES="${TRIP_PREFIXES:-64}"
TRIP_RESTART_SECONDS="${TRIP_RESTART_SECONDS:-120}"
TRIP_REESTABLISH_SEC="${TRIP_REESTABLISH_SEC:-300}"
# Engine-side session hold after a final-cycle trip, before the final
# ready/ack barrier, so the runner can collect the recovery evidence.
TRIP_FINAL_QUIESCE_SEC="${TRIP_FINAL_QUIESCE_SEC:-120}"
CONVERGE_CAP_SEC="${CONVERGE_CAP_SEC:-900}"
LISTEN_PORT="${LISTEN_PORT:-1790}"
# gen-scenario.py pins prometheus_addr to 127.0.0.1:9179.
readonly METRICS_PORT=9179
DESIGNATED_ADDR="127.1.0.1" # stub_addr(0) — the engine's designated member
MANAGEMENT_METRICS_INTERVAL_SEC="${MANAGEMENT_METRICS_INTERVAL_SEC:-1}"
MANAGEMENT_CLI_INTERVAL_SEC="${MANAGEMENT_CLI_INTERVAL_SEC:-5}"
# `rbgp doctor` is a whole-fleet triage sweep that also writes a support
# bundle, so it runs on its own slow schedule: this is a periodic assertion
# that the daemon's run context is still sane, not load.
MANAGEMENT_DOCTOR_INTERVAL_SEC="${MANAGEMENT_DOCTOR_INTERVAL_SEC:-600}"
MANAGEMENT_TIMEOUT_SEC="${MANAGEMENT_TIMEOUT_SEC:-5}"
# Retain the full /metrics body every Nth sample (0 disables). One body is
# about 4.4 MiB raw / 210 KiB gzipped at 1000 peers, so 10 keeps a 24 h run
# at 30 s sampling to 288 snapshots (about 60 MB compressed).
METRICS_SNAPSHOT_EVERY="${METRICS_SNAPSHOT_EVERY:-10}"

# Match reloadstall's base_prefix(idx) exactly for stub 1's first route:
# own_slice(1) starts at global index SOAK_ROUTES_PER_PEER. Stub 1 is stable
# while the designated stub 0 is deliberately withdrawn during trip cycles.
management_route_prefix() {
    local routes_per_peer=$1
    if [[ ! $routes_per_peer =~ ^[1-9][0-9]*$ ]]; then
        echo "SOAK_ROUTES_PER_PEER must be a positive decimal integer" >&2
        return 2
    fi
    # 20 + (idx >> 16) must remain an IPv4 octet. Compare as decimal text
    # before shell arithmetic so an oversized environment value cannot wrap.
    if ((${#routes_per_peer} > 8)) || \
        ((${#routes_per_peer} == 8 && 10#$routes_per_peer > 15466495)); then
        echo "SOAK_ROUTES_PER_PEER exhausts the reloadstall IPv4 base-prefix space" >&2
        return 2
    fi
    local index=$((10#$routes_per_peer))
    printf '%d.%d.%d.0/24\n' \
        "$((20 + (index >> 16)))" \
        "$(((index >> 8) & 255))" \
        "$((index & 255))"
}

if ! MANAGEMENT_ROUTE_PREFIX=$(management_route_prefix "$SOAK_ROUTES_PER_PEER"); then
    exit 2
fi
readonly MANAGEMENT_ROUTE_PREFIX

# --- Derived ---
TOTAL_PREFIXES=$((SOAK_PEERS * SOAK_ROUTES_PER_PEER))
RELOADS=$((SOAK_SECONDS / RELOAD_INTERVAL_SEC))
if ((TRIP_INTERVAL_SEC % RELOAD_INTERVAL_SEC != 0)); then
    echo "TRIP_INTERVAL_SEC must be a multiple of RELOAD_INTERVAL_SEC" >&2
    exit 2
fi
TRIP_EVERY=$((TRIP_INTERVAL_SEC / RELOAD_INTERVAL_SEC))
PLANNED_TRIPS=$((RELOADS / TRIP_EVERY))
MAX_PREFIXES=$((SOAK_ROUTES_PER_PEER + TRIP_LIMIT_MARGIN))
if ((TRIP_PREFIXES <= TRIP_LIMIT_MARGIN)); then
    echo "TRIP_PREFIXES ($TRIP_PREFIXES) must exceed TRIP_LIMIT_MARGIN ($TRIP_LIMIT_MARGIN) to breach" >&2
    exit 2
fi
if ((RELOADS < 1 || PLANNED_TRIPS < 1)); then
    echo "shape yields no reloads or no trips (reloads=$RELOADS trips=$PLANNED_TRIPS)" >&2
    exit 2
fi
if ((SOAK_PEERS < 16 || SOAK_ROUTES_PER_PEER < 2)); then
    echo "live recovery needs at least 16 peers and two routes per peer" >&2
    exit 2
fi
if ((TRIP_RESTART_SECONDS < 10)); then
    echo "TRIP_RESTART_SECONDS must be >= 10 so the 1 s countdown poll can observe it" >&2
    exit 2
fi
if ((TRIP_FINAL_QUIESCE_SEC < 30)); then
    echo "TRIP_FINAL_QUIESCE_SEC must be >= 30 (the final-trip evidence drain runs inside it)" >&2
    exit 2
fi
if [[ ! $METRICS_SNAPSHOT_EVERY =~ ^[0-9]+$ ]]; then
    echo "METRICS_SNAPSHOT_EVERY must be a non-negative integer (0 disables snapshots)" >&2
    exit 2
fi
OVERALL_CAP_SEC="${OVERALL_CAP_SEC:-$((SOAK_SECONDS + RELOADS * 300 + PLANNED_TRIPS * (TRIP_RESTART_SECONDS + TRIP_REESTABLISH_SEC + 300) + 3600))}"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="${RUN_DIR_OVERRIDE:-$SOAK_SCRIPT_DIR/runs/soak-rs-flagship-$RUN_ID}"
SAMPLES_CSV="$RUN_DIR/samples.csv"
SOAK_LOG="$RUN_DIR/soak.log"
CYCLES_LOG="$RUN_DIR/cycles.log"
RUN_JSON="$RUN_DIR/run.json"
RUSTBGPD_LOG="$RUN_DIR/rustbgpd.log"
RELOADSTALL_LOG="$RUN_DIR/reloadstall.log"
MANAGEMENT_LOAD_JSONL="$RUN_DIR/management-plane-load.jsonl"
MANAGEMENT_LOAD_LOG="$RUN_DIR/management-plane-load.log"
# One fixed path rewritten by every doctor attempt; a defaulted bundle name is
# timestamped and would leave one tarball per attempt in the run directory.
DOCTOR_BUNDLE="$RUN_DIR/doctor-bundle.tar.gz"
METRICS_SNAPSHOTS_GZ="$RUN_DIR/metrics-snapshots.txt.gz"
PROM_TMP="$RUN_DIR/.metrics.prom"

# shellcheck source=tests/soak/host-lock.sh
source "$SOAK_SCRIPT_DIR/host-lock.sh"
# shellcheck source=tests/soak/fd-headroom.sh
source "$SOAK_SCRIPT_DIR/fd-headroom.sh"
# shellcheck source=tests/soak/flagship-lifecycle.sh
source "$SOAK_SCRIPT_DIR/flagship-lifecycle.sh"

log() {
    printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

cycle_log() {
    printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >>"$CYCLES_LOG"
}

require_tool() {
    if ! command -v "$1" >/dev/null 2>&1; then
        log "ERROR: required tool '$1' not in PATH"
        exit 2
    fi
}

pid_running() {
    [[ -n ${1:-} ]] && kill -0 "$1" 2>/dev/null
}

terminate() {
    local pid=${1:-}
    [[ -n $pid ]] || return 0
    if pid_running "$pid"; then
        kill -TERM "$pid" 2>/dev/null || true
        for _ in $(seq 1 50); do pid_running "$pid" || break; sleep 0.1; done
        if pid_running "$pid"; then kill -KILL "$pid" 2>/dev/null || true; fi
    fi
    wait "$pid" 2>/dev/null || true
}

H_PID=""
MANAGEMENT_LOAD_PID=""
DAEMON_PID=""
SCEN=""
MEASURED_START_MONOTONIC=""
MEASURED_END_MONOTONIC=""
ENGINE_FINISH_RELEASE_MONOTONIC=""
RUN_INTERRUPTED=0

monotonic_now() {
    python3 -c 'import time; print(f"{time.monotonic():.9f}")'
}

canonical_management_timing() {
    python3 - "$MANAGEMENT_METRICS_INTERVAL_SEC" \
        "$MANAGEMENT_CLI_INTERVAL_SEC" "$MANAGEMENT_DOCTOR_INTERVAL_SEC" \
        "$MANAGEMENT_TIMEOUT_SEC" <<'PY'
import json
import math
import sys

try:
    values = [float(value) for value in sys.argv[1:]]
except ValueError:
    raise SystemExit(1)
if not all(math.isfinite(value) and value > 0 for value in values):
    raise SystemExit(1)
print(*(json.dumps(value, allow_nan=False) for value in values), sep="\t")
PY
}

validate_management_timing() {
    canonical_management_timing >/dev/null
}

stop_management_load() {
    local pid=${MANAGEMENT_LOAD_PID:-} rc=0 wait_tenths i
    [[ -n $pid ]] || return 0
    wait_tenths=$(python3 -c \
        'import math,sys; print(math.ceil((float(sys.argv[1]) + 2) * 10))' \
        "$MANAGEMENT_TIMEOUT_SEC")
    if pid_running "$pid"; then
        kill -TERM "$pid" 2>/dev/null || true
        for ((i = 0; i < wait_tenths; i++)); do
            pid_running "$pid" || break
            sleep 0.1
        done
        if pid_running "$pid"; then
            kill -KILL "$pid" 2>/dev/null || true
            rc=1
        fi
    fi
    wait "$pid" 2>/dev/null || rc=$?
    MANAGEMENT_LOAD_PID=""
    return "$rc"
}

cleanup() {
    local rc=$?
    trap - EXIT
    # Owned children already have their signal handlers. Ignore repeated
    # stop requests here so child and log-writer waits finish before marking.
    trap '' INT TERM
    set +e
    stop_management_load
    terminate "$H_PID"
    H_PID=""
    terminate "$DAEMON_PID"
    DAEMON_PID=""
    [[ -n $SCEN && -d $SCEN ]] && rm -rf "$SCEN"
    rm -f "$PROM_TMP"
    if ((rc != 0)); then
        log "FAILED rc=$rc — artifacts preserved in $RUN_DIR"
    else
        log "owned processes stopped; draining soak log"
    fi
    if ! finish_flagship_cleanup "$rc" "$RUN_INTERRUPTED"; then
        echo "ERROR: could not finish soak evidence; inspect the log and cleanup marker" >&2
        ((rc == 0)) && rc=1
    fi
    exit "$rc"
}

abort() {
    cycle_log "ABORT: $*"
    log "ABORT: $*"
    exit 1
}

ports_free() {
    local listeners
    listeners=$(ss -H -ltn) || return 1
    ! awk -v a=":${LISTEN_PORT}" -v b=":${METRICS_PORT}" '
        {if (substr($4,length($4)-length(a)+1)==a || substr($4,length($4)-length(b)+1)==b) used=1}
        END{exit !used}' <<<"$listeners"
}

# --- Metric extraction (names verified against crates/telemetry/src/metrics.rs) ---
prom_scrape() {
    curl -fsS --max-time 5 "http://127.0.0.1:${METRICS_PORT}/metrics" >"$PROM_TMP"
}

# Dynamic series disappear on removal. Keep the static fleet's exact flap
# budget, session floor and monotonic message count independent of that peer.
prom_sum() {
    awk -v n="$1" -v skip="${2:-}" '$0 ~ "^"n"[{ ]" {
        if (skip == "" || !index($1, "peer=\"" skip "\"")) s += $NF
    } END { printf "%.0f", s }' <"$PROM_TMP"
}

# Exact unlabeled gauge value (nan when absent).
prom_get() {
    awk -v n="$1" '$0 ~ "^"n"[{ ]" { print $NF; found=1; exit }
        END { if (!found) print "nan" }' <"$PROM_TMP"
}

# One peer+family-labeled post-policy (stage="accepted") max-prefix gauge
# value (nan when absent).
prom_peer_family() {
    awk -v m="$1" -v p="peer=\"$2\"" -v s="family=\"$3\"" -v t='stage="accepted"' '
        $0 ~ "^"m"\\{" && index($0, p) && index($0, s) && index($0, t) { print $NF; found=1; exit }
        END { if (!found) print "nan" }' <"$PROM_TMP"
}

# Append the current scrape body as one gzip member headed by a comment
# line, so families the CSV never extracts (histograms, per-peer gauges)
# reach the archive; `zcat` reads the members as a single stream. A failed
# append is rolled back to the prior length so a partial member cannot break
# every later read; a member cut short by a hard kill is not recovered.
prom_snapshot() {
    local before
    before=$(stat -c %s "$METRICS_SNAPSHOTS_GZ" 2>/dev/null || echo 0)
    # gzip is the writer and the last stage, so its status is the write
    # status; pipefail (set above) also surfaces a producer failure.
    if { printf '# snapshot %s elapsed_sec=%s\n' "$1" "$2"; cat "$PROM_TMP"; } |
        gzip -c >>"$METRICS_SNAPSHOTS_GZ"; then
        return 0
    fi
    if ((before == 0)); then
        rm -f "$METRICS_SNAPSHOTS_GZ"
    else
        truncate -c -s "$before" "$METRICS_SNAPSHOTS_GZ"
    fi
    return 1
}

tree_rss_mb() {
    ps -eo pid=,ppid=,rss= --no-headers | awk -v root="$DAEMON_PID" '
        {parent[$1]=$2; rss[$1]=$3} END {for (pid in parent) {p=pid
        while (p in parent && p != root && parent[p] != p) p=parent[p]
        if (p == root) total+=rss[pid]} printf "%.1f", total/1024}'
}

# Designated-member max-prefix state from the CLI: "<action> <remaining|null>".
designated_max_prefix_state() {
    timeout -k 1 5 "$RBGP" -s "unix://$SCEN/grpc.sock" -j neighbor "$DESIGNATED_ADDR" 2>/dev/null |
        python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
if isinstance(d, list):
    if not d:
        sys.exit(0)
    d = d[0]
r = d.get("max_prefix_restart_remaining_millis")
print(d.get("max_prefix_action", ""), r if r is not None else "null")' || true
}

# --- Trip evidence state machine (driven off engine log markers) ---
TRIP_N=""
TRIP_EXCEEDED_SEEN=0
TRIP_COUNTDOWN_SEEN=0
TRIP_TORN_SEEN=0
TRIP_REEST_SEEN=0
TRIP_HEADROOM_PENDING=0
TRIP_DEADLINE_EPOCH=0

trip_begin() {
    TRIP_N=$1
    TRIP_EXCEEDED_SEEN=0
    TRIP_COUNTDOWN_SEEN=0
    TRIP_TORN_SEEN=0
    TRIP_REEST_SEEN=0
    TRIP_HEADROOM_PENDING=0
    TRIP_DEADLINE_EPOCH=$(($(date +%s) + 60 + TRIP_RESTART_SECONDS + TRIP_REESTABLISH_SEC + 120))
    cycle_log "trip $TRIP_N announce_over $2"
}

trip_evidence_tick() {
    [[ -n $TRIP_N ]] || return 0
    if (($(date +%s) > TRIP_DEADLINE_EPOCH)); then
        abort "trip $TRIP_N evidence deadline exceeded (exceeded=$TRIP_EXCEEDED_SEEN countdown=$TRIP_COUNTDOWN_SEEN torn=$TRIP_TORN_SEEN reest=$TRIP_REEST_SEEN headroom_pending=$TRIP_HEADROOM_PENDING)"
    fi
    if ((TRIP_EXCEEDED_SEEN == 0)); then
        if prom_scrape; then
            local exceeded
            exceeded=$(prom_sum bgp_max_prefix_exceeded_total)
            if ((exceeded >= TRIP_N)); then
                TRIP_EXCEEDED_SEEN=1
                cycle_log "trip $TRIP_N exceeded_total=$exceeded"
            fi
        fi
    fi
    if ((TRIP_COUNTDOWN_SEEN == 0 && TRIP_REEST_SEEN == 0)); then
        local state action remaining
        state=$(designated_max_prefix_state)
        if [[ -n $state ]]; then
            read -r action remaining <<<"$state"
            if [[ $remaining != null && -n $remaining ]]; then
                TRIP_COUNTDOWN_SEEN=1
                cycle_log "trip $TRIP_N countdown_ms=$remaining action=$action"
            fi
        fi
    fi
    if ((TRIP_HEADROOM_PENDING == 1)); then
        if prom_scrape; then
            local usage limit headroom
            usage=$(prom_peer_family bgp_max_prefix_usage "$DESIGNATED_ADDR" aggregate)
            limit=$(prom_peer_family bgp_max_prefix_limit "$DESIGNATED_ADDR" aggregate)
            headroom=$(prom_peer_family bgp_max_prefix_headroom "$DESIGNATED_ADDR" aggregate)
            if [[ $usage == "$SOAK_ROUTES_PER_PEER" && $limit == "$MAX_PREFIXES" ]]; then
                cycle_log "trip $TRIP_N complete usage=$usage limit=$limit headroom=$headroom"
                TRIP_N=""
                TRIP_HEADROOM_PENDING=0
            fi
        fi
    fi
}

handle_line() {
    local line=$1
    if [[ $line =~ ^reload\ ([0-9]+)\ SIGHUP\  ]]; then
        cycle_log "reload ${BASH_REMATCH[1]} issued"
    elif [[ $line =~ ^reloadstall_csv,([0-9]+), ]]; then
        local round=${BASH_REMATCH[1]}
        cycle_log "reload $round complete"
        if ((SOAK_NEIGHBOR_CHURN)); then
            timeout --signal=KILL "$FLOWSPEC_TIMEOUT" \
                python3 -u "$SOAK_SCRIPT_DIR/rs_flowspec_cycle.py" "$RBGP" "unix://$SCEN/grpc.sock" |
                while IFS= read -r step; do
                    cycle_log "churn $round flowspec $step" || exit 1
                done || abort "reload $round FlowSpec controller cycle failed"
        fi
    elif [[ $line == "churn "* || $line == live_* ]]; then
        cycle_log "$line"
    elif [[ $line =~ ^FAIL:\ reload\ ([0-9]+)\ (.*)$ ]]; then
        abort "reload ${BASH_REMATCH[1]} failed: ${BASH_REMATCH[2]}"
    elif [[ $line =~ ^trip\ ([0-9]+)\ announce_over\ (wall_us=[0-9]+) ]]; then
        trip_begin "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
    elif [[ $line =~ ^trip\ ([0-9]+)\ torn_down\ (wall_us=[0-9]+) ]]; then
        TRIP_TORN_SEEN=1
        cycle_log "trip ${BASH_REMATCH[1]} torn_down ${BASH_REMATCH[2]}"
    elif [[ $line =~ ^trip\ ([0-9]+)\ reestablished\ (wall_us=[0-9]+) ]]; then
        TRIP_REEST_SEEN=1
        cycle_log "trip ${BASH_REMATCH[1]} reestablished ${BASH_REMATCH[2]}"
        if ((TRIP_COUNTDOWN_SEEN == 0)); then
            abort "trip ${BASH_REMATCH[1]} re-established before a hold-down countdown was observed"
        fi
    elif [[ $line =~ ^trip\ ([0-9]+)\ reannounced\ (wall_us=[0-9]+) ]]; then
        cycle_log "trip ${BASH_REMATCH[1]} reannounced ${BASH_REMATCH[2]}"
    elif [[ $line =~ ^trip\ ([0-9]+)\ complete\  ]]; then
        if ((TRIP_TORN_SEEN == 0 || TRIP_REEST_SEEN == 0 || TRIP_COUNTDOWN_SEEN == 0 || TRIP_EXCEEDED_SEEN == 0)); then
            abort "trip ${BASH_REMATCH[1]} completed with missing evidence (exceeded=$TRIP_EXCEEDED_SEEN countdown=$TRIP_COUNTDOWN_SEEN torn=$TRIP_TORN_SEEN reest=$TRIP_REEST_SEEN)"
        fi
        TRIP_HEADROOM_PENDING=1
    fi
}

SEEN_LINES=0
process_log() {
    local total
    total=$(wc -l <"$RELOADSTALL_LOG")
    ((total > SEEN_LINES)) || return 0
    local line
    while IFS= read -r line; do
        handle_line "$line"
    done < <(sed -n "$((SEEN_LINES + 1)),${total}p" "$RELOADSTALL_LOG")
    SEEN_LINES=$total
}

SCRAPE_FAILS=0
SAMPLE_ROWS=0
sample_row() {
    local elapsed=$1
    # Sessions are held open by the engine; once it exits (or if it exits
    # mid-scrape) a sample would record the harness's own teardown as
    # daemon un-health. Record a row only when the engine was alive on
    # both sides of the scrape.
    pid_running "$H_PID" || return 0
    local readyz code seconds ms
    readyz=$(curl -sS -o /dev/null --max-time 5 -w '%{http_code} %{time_total}' \
        "http://127.0.0.1:${METRICS_PORT}/readyz" 2>/dev/null) || readyz="000 0"
    read -r code seconds <<<"$readyz"
    ms=$(awk -v t="$seconds" 'BEGIN { printf "%.1f", t * 1000 }')
    if ! prom_scrape; then
        SCRAPE_FAILS=$((SCRAPE_FAILS + 1))
        cycle_log "sample scrape failed (consecutive=$SCRAPE_FAILS)"
        if ((SCRAPE_FAILS >= 5)); then
            abort "metrics endpoint unreachable for $SCRAPE_FAILS consecutive samples"
        fi
        return 0
    fi
    SCRAPE_FAILS=0
    pid_running "$H_PID" || return 0
    # Keep each command substitution in its own command. Bash 5.2 can fail
    # to parse a signal trap while expanding several substitutions in one
    # printf; a stop request must still run the ordered cleanup below.
    local timestamp rss_mb intern_size established flaps messages_sent max_prefix
    local registration_wait
    timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ) || :
    rss_mb=$(tree_rss_mb) || :
    intern_size=$(prom_get bgp_rib_attr_intern_global_size) || :
    established=$(prom_sum bgp_peer_session_established "$CHURN_ADDR") || :
    flaps=$(prom_sum bgp_session_flaps_total "$CHURN_ADDR") || :
    messages_sent=$(prom_sum bgp_messages_sent_total "$CHURN_ADDR") || :
    max_prefix=$(prom_sum bgp_max_prefix_exceeded_total) || :
    registration_wait=$(prom_get bgp_rib_outbound_registration_pending_oldest_seconds) || :
    printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
        "$timestamp" \
        "$elapsed" \
        "$rss_mb" \
        "$intern_size" \
        "$established" \
        "$flaps" \
        "$messages_sent" \
        "$max_prefix" \
        "$code" \
        "$ms" \
        "$registration_wait" \
        >>"$SAMPLES_CSV"
    if ((METRICS_SNAPSHOT_EVERY > 0 && SAMPLE_ROWS % METRICS_SNAPSHOT_EVERY == 0)); then
        prom_snapshot "$timestamp" "$elapsed" || cycle_log "metrics snapshot append failed"
    fi
    SAMPLE_ROWS=$((SAMPLE_ROWS + 1))
    local avail_kib
    avail_kib=$(df -Pk "$RUN_DIR" | awk 'NR==2 {print $4}')
    if ((avail_kib < 5 * 1024 * 1024)); then
        abort "host disk below 5 GiB free (${avail_kib} KiB)"
    fi
}

start_management_load() {
    if [[ -e $MANAGEMENT_LOAD_JSONL || -e $MANAGEMENT_LOAD_LOG ]]; then
        abort "management-plane evidence path already exists"
    fi
    python3 "$SOAK_SCRIPT_DIR/management_plane_load.py" \
        --output "$MANAGEMENT_LOAD_JSONL" \
        --metrics-url "http://127.0.0.1:${METRICS_PORT}/metrics" \
        --rbgp "$RBGP" \
        --socket "unix://$SCEN/grpc.sock" \
        --peers "$SOAK_PEERS" \
        "${CHURN_ARGS[@]}" \
        --route-prefix "$MANAGEMENT_ROUTE_PREFIX" \
        --metrics-interval "$MANAGEMENT_METRICS_INTERVAL_SEC" \
        --cli-interval "$MANAGEMENT_CLI_INTERVAL_SEC" \
        --doctor-interval "$MANAGEMENT_DOCTOR_INTERVAL_SEC" \
        --doctor-bundle "$DOCTOR_BUNDLE" \
        --timeout "$MANAGEMENT_TIMEOUT_SEC" \
        >"$MANAGEMENT_LOAD_LOG" 2>&1 &
    MANAGEMENT_LOAD_PID=$!
    for _ in $(seq 1 50); do
        if grep -q '"record":"start"' "$MANAGEMENT_LOAD_JSONL" 2>/dev/null; then
            log "management-plane load started pid=$MANAGEMENT_LOAD_PID"
            return 0
        fi
        pid_running "$MANAGEMENT_LOAD_PID" || break
        sleep 0.1
    done
    local rc=0
    wait "$MANAGEMENT_LOAD_PID" 2>/dev/null || rc=$?
    MANAGEMENT_LOAD_PID=""
    abort "management-plane load failed before its start record (rc=$rc)"
}

write_run_json() {
    local tmp="$RUN_JSON.tmp" measured_start=null measured_end=null
    local management_timing management_metrics_interval management_cli_interval
    local management_doctor_interval management_timeout
    if ! management_timing=$(canonical_management_timing); then
        abort "management-plane intervals and timeout are no longer valid"
    fi
    IFS=$'\t' read -r management_metrics_interval management_cli_interval \
        management_doctor_interval management_timeout <<<"$management_timing"
    [[ -n $MEASURED_START_MONOTONIC ]] && measured_start=$MEASURED_START_MONOTONIC
    [[ -n $MEASURED_END_MONOTONIC ]] && measured_end=$MEASURED_END_MONOTONIC
    {
        echo "{"
        printf '  "run_id": "%s",\n' "$RUN_ID"
        printf '  "git_head": "%s",\n' "${SOURCE_COMMIT:-unknown}"
        printf '  "peers": %d,\n' "$SOAK_PEERS"
        printf '  "live_rounds": %d,\n' "$RELOADS"
        printf '  "routes_per_peer": %d,\n' "$SOAK_ROUTES_PER_PEER"
        printf '  "total_prefixes": %d,\n' "$TOTAL_PREFIXES"
        printf '  "soak_seconds": %d,\n' "$SOAK_SECONDS"
        printf '  "sample_interval_sec": %d,\n' "$SAMPLE_INTERVAL"
        printf '  "warmup_sec": %d,\n' "$WARMUP_SEC"
        printf '  "reload_interval_sec": %d,\n' "$RELOAD_INTERVAL_SEC"
        printf '  "trip_interval_sec": %d,\n' "$TRIP_INTERVAL_SEC"
        printf '  "planned_reloads": %d,\n' "$RELOADS"
        if ((SOAK_NEIGHBOR_CHURN)); then
            echo '  "neighbor_churn": true,'
        fi
        printf '  "planned_trips": %d,\n' "$PLANNED_TRIPS"
        printf '  "trip_every": %d,\n' "$TRIP_EVERY"
        printf '  "max_prefixes": %d,\n' "$MAX_PREFIXES"
        printf '  "trip_limit_margin": %d,\n' "$TRIP_LIMIT_MARGIN"
        printf '  "trip_prefixes": %d,\n' "$TRIP_PREFIXES"
        printf '  "trip_restart_seconds": %d,\n' "$TRIP_RESTART_SECONDS"
        printf '  "trip_reestablish_sec": %d,\n' "$TRIP_REESTABLISH_SEC"
        printf '  "trip_final_quiesce_sec": %d,\n' "$TRIP_FINAL_QUIESCE_SEC"
        printf '  "listen_port": %d,\n' "$LISTEN_PORT"
        printf '  "metrics_port": %d,\n' "$METRICS_PORT"
        printf '  "management_load_file": "management-plane-load.jsonl",\n'
        printf '  "management_metrics_interval_sec": %s,\n' "$management_metrics_interval"
        printf '  "management_cli_interval_sec": %s,\n' "$management_cli_interval"
        printf '  "management_doctor_interval_sec": %s,\n' "$management_doctor_interval"
        printf '  "management_timeout_sec": %s,\n' "$management_timeout"
        printf '  "management_route_prefix": "%s",\n' "$MANAGEMENT_ROUTE_PREFIX"
        printf '  "measured_start_monotonic": %s,\n' "$measured_start"
        printf '  "measured_end_monotonic": %s,\n' "$measured_end"
        printf '  "engine_finish_release_monotonic": %s,\n' "${ENGINE_FINISH_RELEASE_MONOTONIC:-null}"
        printf '  "nofile_soft": %s,\n' "$RUSTBGPD_NOFILE_SOFT_JSON"
        printf '  "designated_member": "%s"\n' "$DESIGNATED_ADDR"
        echo "}"
    } >"$tmp"
    mv "$tmp" "$RUN_JSON"
}

main() {
    mkdir -p "$RUN_DIR"
    trap cleanup EXIT
    trap 'RUN_INTERRUPTED=1; exit 130' INT
    trap 'RUN_INTERRUPTED=1; exit 143' TERM
    start_flagship_lifecycle
    acquire_rustbgpd_host_lock
    for tool in cargo curl awk python3 ss flock git ps df mktemp timeout; do
        require_tool "$tool"
    done
    # Before any daemon launch: the daemon inherits this shell's soft limit.
    require_fd_headroom || exit $?
    if ! validate_management_timing; then
        log "ERROR: management-plane intervals and timeout must be finite positive numbers"
        exit 2
    fi

    if ! ports_free; then
        log "ERROR: port $LISTEN_PORT or $METRICS_PORT is already in use — refusing to start (not killing unknown processes)"
        exit 75
    fi

    log "route-server flagship soak starting"
    log "  shape:            ${SOAK_PEERS} peers x ${SOAK_ROUTES_PER_PEER} routes (${TOTAL_PREFIXES} total)"
    log "  window:           ${SOAK_SECONDS}s nominal (${RELOADS} reloads @ ${RELOAD_INTERVAL_SEC}s, ${PLANNED_TRIPS} trips @ ${TRIP_INTERVAL_SEC}s)"
    log "  trip member:      $DESIGNATED_ADDR max_prefixes=$MAX_PREFIXES restart=${TRIP_RESTART_SECONDS}s"
    log "  output:           $RUN_DIR"

    export RELOADSTALL_FLAGSHIP=1
    # Only this script's own build names a commit; prebuilt binaries stay unknown.
    SOURCE_COMMIT=unknown
    if [[ -z ${SOAK_BIN_DIR:-} ]]; then
        log "building daemon + rbgp (--release) and reloadstall (--profile scale), locked"
        SOURCE_COMMIT="$(soak_source_commit)"
        (cd "$REPO_ROOT" && cargo build --release --locked --target-dir target -p rustbgpd -p rustbgpctl) \
            >"$RUN_DIR/build-root.log" 2>&1
        (cd "$REPO_ROOT" && cargo build --profile scale --locked --target-dir target -p reloadstall) \
            >"$RUN_DIR/build-reloadstall.log" 2>&1
    fi
    DAEMON="${SOAK_BIN_DIR:-$REPO_ROOT/target/release}/rustbgpd"
    RBGP="${SOAK_BIN_DIR:-$REPO_ROOT/target/release}/rbgp"
    HARNESS="${SOAK_BIN_DIR:-$REPO_ROOT/target/scale}/reloadstall"
    sha256sum "$DAEMON" "$RBGP" "$HARNESS" >"$RUN_DIR/binaries.sha256"

    # Fresh scenario per run, never reused; /tmp keeps the gRPC UDS under
    # the SUN_LEN path cap (see gen-scenario.py).
    SCEN="$(mktemp -d /tmp/rsfs.XXXXXX)"
    RELOADSTALL_NEIGHBOR_CHURN=$SOAK_NEIGHBOR_CHURN \
    GEN_TRIP_MAX_PREFIXES=$MAX_PREFIXES GEN_TRIP_RESTART_SECONDS=$TRIP_RESTART_SECONDS \
        python3 "$REPO_ROOT/bench/scale/reloadstall/gen-scenario.py" \
        "$SOAK_PEERS" "$SCEN" "$LISTEN_PORT" "$SOAK_PEERS" >"$RUN_DIR/generator.log"
    mkdir -p "$RUN_DIR/scenario"
    cp "$SCEN/config.toml" "$SCEN"/*.rpol "$RUN_DIR/scenario/"
    "$DAEMON" --check "$SCEN/config.toml" >"$RUN_DIR/daemon-check.log" 2>&1

    write_run_json

    [[ ! -e $RUN_DIR/engine-finish ]] || abort "engine finish evidence path already exists"
    "$DAEMON" "$SCEN/config.toml" >"$RUSTBGPD_LOG" 2>&1 &
    DAEMON_PID=$!
    log "daemon started pid=$DAEMON_PID"
    local ready=0
    for _ in $(seq 1 1200); do
        if curl -fsS --max-time 0.25 "http://127.0.0.1:${METRICS_PORT}/readyz" >/dev/null 2>&1; then
            ready=1
            break
        fi
        pid_running "$DAEMON_PID" || abort "daemon exited during startup"
        sleep 0.1
    done
    ((ready == 1)) || abort "daemon did not become ready within 120s"
    log "daemon ready"

    RELOADSTALL_NEIGHBOR_CHURN=$SOAK_NEIGHBOR_CHURN \
    RELOADSTALL_CYCLE_QUIESCE_SECS=$RELOAD_INTERVAL_SEC \
        RELOADSTALL_RELOAD_METRICS_ADDR="127.0.0.1:${METRICS_PORT}" \
        RELOADSTALL_TRIP_EVERY=$TRIP_EVERY \
        RELOADSTALL_TRIP_PREFIXES=$TRIP_PREFIXES \
        RELOADSTALL_TRIP_REESTABLISH_SECS=$TRIP_REESTABLISH_SEC \
        RELOADSTALL_FINAL_QUIESCE_SECS=$TRIP_FINAL_QUIESCE_SEC \
        RELOADSTALL_EVIDENCE_DIR="$RUN_DIR/engine-finish" \
        "$HARNESS" "$SOAK_PEERS" "$TOTAL_PREFIXES" "$LISTEN_PORT" "$DAEMON_PID" \
        "$SCEN/member.rpol" "$SCEN/gen-a.rpol" "$SCEN/gen-b.rpol" \
        "$RELOADS" "$CONTROL_SECS" "$SOAK_PEERS" >"$RELOADSTALL_LOG" 2>&1 &
    H_PID=$!
    log "engine started pid=$H_PID"

    local converge_deadline=$(($(date +%s) + CONVERGE_CAP_SEC))
    until grep -q '^converged (' "$RELOADSTALL_LOG" 2>/dev/null; do
        pid_running "$H_PID" || abort "engine exited before convergence"
        (($(date +%s) < converge_deadline)) || abort "convergence exceeded ${CONVERGE_CAP_SEC}s"
        sleep 1
    done
    log "engine converged; starting management-plane load"
    start_management_load
    MEASURED_START_MONOTONIC=$(monotonic_now)
    write_run_json
    log "sampling starts (interval=${SAMPLE_INTERVAL}s warmup=${WARMUP_SEC}s)"

    echo "timestamp,elapsed_sec,rss_mb,intern_size,established,flaps_total,msgs_sent_total,max_prefix_exceeded_total,readyz_code,readyz_ms,registration_pending_oldest_sec" >"$SAMPLES_CSV"
    local start_epoch now next_sample overall_deadline
    start_epoch=$(date +%s)
    next_sample=$start_epoch
    overall_deadline=$((start_epoch + OVERALL_CAP_SEC))

    while :; do
        if ! pid_running "$H_PID"; then
            abort "engine exited before final evidence acknowledgement"
        fi
        pid_running "$MANAGEMENT_LOAD_PID" || abort "management-plane load exited before engine"
        pid_running "$DAEMON_PID" || abort "daemon died mid-soak"
        process_log
        trip_evidence_tick
        if [[ -f $RUN_DIR/engine-finish/ready ]]; then
            # The engine holds every session until ack. Drain even an
            # already-running probe before allowing its final Cease fan-out.
            [[ -z $TRIP_N ]] || abort "final trip headroom evidence never settled"
            MEASURED_END_MONOTONIC=$(monotonic_now)
            if ! stop_management_load; then
                abort "management-plane load did not terminate cleanly"
            fi
            pid_running "$H_PID" || abort "engine exited while draining management-plane load"
            ENGINE_FINISH_RELEASE_MONOTONIC=$(monotonic_now)
            write_run_json
            printf 'ack\n' >"$RUN_DIR/engine-finish/ack"
            break
        fi
        now=$(date +%s)
        if ((now >= next_sample)); then
            sample_row $((now - start_epoch))
            next_sample=$((now + SAMPLE_INTERVAL))
        fi
        ((now < overall_deadline)) || abort "overall watchdog cap ${OVERALL_CAP_SEC}s exceeded"
        sleep 1
    done

    local hrc=0
    wait "$H_PID" || hrc=$?
    H_PID=""
    ((hrc == 0)) || abort "engine exited non-zero: $hrc"
    write_run_json
    log "engine and management-plane load completed cleanly; running analyzer"

    terminate "$DAEMON_PID"
    DAEMON_PID=""

    python3 "$SOAK_SCRIPT_DIR/analyze-soak-rs-flagship.py" "$RUN_DIR" \
        --output "$RUN_DIR/verdict.json"
    log "soak complete: verdict in $RUN_DIR/verdict.json"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
