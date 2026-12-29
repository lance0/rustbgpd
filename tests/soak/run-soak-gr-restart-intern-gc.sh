#!/usr/bin/env bash
# Soak: GR-restart → EoR → stale-clear → gc_intern_table cycle.
#
# Repeatedly restarts FRR's bgpd to drive rustbgpd through the
# Graceful Restart state machine: session down → stale-mark →
# reconnect → EoR → stale-clear → gc_intern_table. Samples RSS and
# the bgp_rib_attr_intern_global_size Prometheus gauge each cycle to prove
# the interned-attribute table does not grow across restart cycles
# (the leak class fixed in #603 and unsoaked at HEAD until now).
#
# Prerequisites:
#   docker build -t rustbgpd:dev .
#   containerlab deploy -t tests/soak/soak-gr-restart-intern-gc.clab.yml
#
# Usage:
#   SOAK_SECONDS=600 bash tests/soak/run-soak-gr-restart-intern-gc.sh   # 10-min smoke
#   SOAK_HOURS=6   bash tests/soak/run-soak-gr-restart-intern-gc.sh     # 6h dry run
#   bash tests/soak/run-soak-gr-restart-intern-gc.sh                    # 6h default
#
# Output: tests/soak/runs/soak-gr-restart-<UTC>/
#   - samples.csv      one row per sample interval
#   - soak.log         harness stdout/stderr
#   - cycles.log       per-restart-cycle log
#   - rustbgpd.log     rustbgpd daemon log copied from inside the container
#   - run.json         run metadata

set -euo pipefail

SOAK_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SOAK_SCRIPT_DIR/../.." && pwd)"
TOPOLOGY="${TOPOLOGY:-$REPO_ROOT/tests/soak/soak-gr-restart-intern-gc.clab.yml}"

SOAK_HOURS="${SOAK_HOURS:-6}"
SOAK_SECONDS="${SOAK_SECONDS:-$((SOAK_HOURS * 3600))}"
SAMPLE_INTERVAL="${SAMPLE_INTERVAL:-30}"
RESTART_INTERVAL_SEC="${RESTART_INTERVAL_SEC:-300}"
WARMUP_SEC="${WARMUP_SEC:-120}"
CLEANUP="${CLEANUP:-0}"

TOPO="${TOPO:-soak-gr-restart}"
RUSTBGPD="${RUSTBGPD:-clab-${TOPO}-rustbgpd}"
FRR="${FRR:-clab-${TOPO}-frr}"
RUSTBGPD_IP="${RUSTBGPD_IP:-10.0.0.1}"
FRR_IP="${FRR_IP:-10.0.0.2}"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="${RUN_DIR_OVERRIDE:-$SOAK_SCRIPT_DIR/runs/soak-gr-restart-$RUN_ID}"

SAMPLES_CSV="$RUN_DIR/samples.csv"
SOAK_LOG="$RUN_DIR/soak.log"
CYCLES_LOG="$RUN_DIR/cycles.log"
RUN_JSON="$RUN_DIR/run.json"
RUSTBGPD_LOG="$RUN_DIR/rustbgpd.log"

# shellcheck source=tests/soak/host-lock.sh
source "$SOAK_SCRIPT_DIR/host-lock.sh"
# shellcheck source=tests/interop/scripts/source-id-guard.sh
source "$REPO_ROOT/tests/interop/scripts/source-id-guard.sh"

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

require_container() {
    if ! docker inspect "$1" >/dev/null 2>&1; then
        log "ERROR: container '$1' not found; deploy $TOPOLOGY first"
        exit 2
    fi
}

daemon_running() {
    docker exec "$RUSTBGPD" sh -c 'cat /proc/[0-9]*/comm 2>/dev/null' \
        | grep -x rustbgpd >/dev/null
}

# The soak topology launches the container with `cmd: sleep infinity`;
# start the daemon explicitly. Idempotent so a re-run against a live
# topology does not double-start it.
ensure_daemon_running() {
    if daemon_running; then
        return 0
    fi
    log "rustbgpd not running in $RUSTBGPD; starting"
    # Redirect into the file the log stream tails: a detached exec's
    # stdout is otherwise discarded and rustbgpd.log stays empty.
    docker exec -d "$RUSTBGPD" sh -c \
        '/usr/local/bin/start-rustbgpd.sh >>/var/log/rustbgpd.log 2>&1'
    for _ in $(seq 1 10); do
        if daemon_running; then
            return 0
        fi
        sleep 1
    done
    log "ERROR: rustbgpd failed to start within 10s"
    return 1
}

prom_scrape() {
    local ip
    ip=$(docker inspect --format \
        '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' \
        "$RUSTBGPD" 2>/dev/null | awk '{print $1}')
    [ -z "$ip" ] && return 0
    curl -sfm 5 "http://${ip}:9179/metrics" 2>/dev/null || true
}

prom_extract_required() {
    local text="$1" metric="$2"
    # Empty scrape (daemon/exporter unreachable) → nan, which the
    # analyzer rejects. A successful scrape missing the series → 0:
    # the GR gauges are lazily registered and legitimately absent
    # from /metrics until the first GR event, so 0 is their true
    # value — recording nan there false-reds the whole run.
    if [ -z "$text" ]; then
        printf 'nan'
        return
    fi
    awk -v m="$metric" '
        $0 ~ "^"m"( |\\{)" { print $NF; found=1; exit }
        END { if (!found) { print 0 } }
    ' <<<"$text"
}

# Sum all per-peer series of a labeled gauge from a scraped /metrics blob.
prom_extract_sum() {
    local prom="$1" name="$2"
    awk -v n="$name" '
        $0 ~ "^"n"[{ ]" { s += $NF; found=1 }
        END { if (!found) print "nan"; else printf "%d", s }
    ' <<<"$prom"
}

container_rss_mb() {
    docker exec "$RUSTBGPD" sh -c '
        pid=$(pidof rustbgpd 2>/dev/null || true)
        if [ -n "$pid" ] && [ -r "/proc/$pid/status" ]; then
            awk "/^VmRSS:/ { printf \"%.3f\", \$2 / 1024.0 }" "/proc/$pid/status"
        fi
    ' 2>/dev/null || true
}

frr_established_seen() {
    docker exec "$FRR" vtysh -c "show bgp neighbors $RUSTBGPD_IP json" 2>/dev/null \
        | grep '"bgpState":"Established"' >/dev/null
}

frr_bgpd_running() {
    docker exec "$FRR" sh -c 'cat /proc/[0-9]*/comm 2>/dev/null' \
        | grep -x bgpd >/dev/null
}

wait_established() {
    local timeout=${1:-90}
    log "Waiting for BGP session to reach Established (timeout ${timeout}s)..."
    for i in $(seq 1 "$timeout"); do
        if frr_established_seen; then
            log "BGP session established after ${i}s"
            return 0
        fi
        sleep 1
    done
    log "ERROR: BGP session did not reach Established within ${timeout}s"
    return 1
}

restart_frr_bgpd() {
    local elapsed=${1:?} cycles=${2:?} active=nan stale=nan prom
    cycle_log "restarting FRR bgpd"
    # Kill only bgpd; watchfrr restarts it. Never use frrinit.sh
    # stop/start here: it kills the FRR container's PID 1, docker
    # (restart policy: always) bounces the container, and the clab
    # veth is destroyed on both sides with no exec re-run — the
    # topology is unrecoverable after that. Same mechanism as the
    # M16 interop smoke.
    docker exec "$FRR" killall -9 bgpd >/dev/null
    for _ in $(seq 1 30); do
        prom=$(prom_scrape) || prom=""
        active=$(prom_extract_required "$prom" bgp_gr_active_peers)
        stale=$(prom_extract_required "$prom" bgp_gr_stale_routes)
        if awk "BEGIN {exit !($active > 0 && $stale > 0)}" 2>/dev/null; then
            sample_row "$elapsed" "$cycles"
            break
        fi
        sleep 1
    done
    awk "BEGIN {exit !($active > 0 && $stale > 0)}" 2>/dev/null ||
        { log "ERROR: GR active/stale evidence not observed"; return 1; }
    # watchfrr normally restarts bgpd within ~5s, but it permanently
    # abandons a daemon after repeated kills (observed: 4 restarts,
    # then no further attempt), which a multi-hour soak always
    # reaches. Supervise the restart ourselves: give watchfrr 10s,
    # then drive it explicitly. wait_established stays the gate.
    for _ in $(seq 1 10); do
        frr_bgpd_running && break
        sleep 1
    done
    if ! frr_bgpd_running; then
        cycle_log "watchfrr did not restart bgpd; restarting explicitly"
        docker exec "$FRR" /usr/lib/frr/watchfrr.sh restart bgpd >/dev/null 2>&1 || true
    fi
    wait_established 60
    for _ in $(seq 1 30); do
        prom=$(prom_scrape) || prom=""
        active=$(prom_extract_required "$prom" bgp_gr_active_peers)
        stale=$(prom_extract_required "$prom" bgp_gr_stale_routes)
        if [ "$active" = "0" ] && [ "$stale" = "0" ]; then
            sample_row "$elapsed" "$cycles"
            cycle_log "FRR bgpd restart completed"
            return 0
        fi
        sleep 1
    done
    log "ERROR: GR active/stale evidence did not clear"
    return 1
}

run_analyzer() {
    python3 "$SOAK_SCRIPT_DIR/analyze-soak-gr-restart.py" "$RUN_DIR" --output "$RUN_DIR/verdict.json"
}

write_run_json() {
    {
        echo "{"
        printf '  "run_id": "%s",\n' "$RUN_ID"
        printf '  "git_head": "%s",\n' "$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
        printf '  "soak_seconds": %d,\n' "$SOAK_SECONDS"
        printf '  "sample_interval_sec": %d,\n' "$SAMPLE_INTERVAL"
        printf '  "restart_interval_sec": %d,\n' "$RESTART_INTERVAL_SEC"
        printf '  "warmup_sec": %d,\n' "$WARMUP_SEC"
        printf '  "rustbgpd_container": "%s",\n' "$RUSTBGPD"
        printf '  "frr_container": "%s",\n' "$FRR"
        printf '  "topology": "%s"\n' "$TOPOLOGY"
        echo "}"
    } >"$RUN_JSON"
}

start_log_stream() {
    docker exec "$RUSTBGPD" sh -c \
        'touch /var/log/rustbgpd.log; tail -n +1 -F /var/log/rustbgpd.log' \
        >"$RUSTBGPD_LOG" 2>&1 &
    RUST_LOG_PID=$!
}

stop_log_stream() {
    if [ "${RUST_LOG_PID:-}" ]; then
        kill "$RUST_LOG_PID" 2>/dev/null || true
        wait "$RUST_LOG_PID" 2>/dev/null || true
    fi
}

cleanup() {
    local exit_code=$?
    set +e
    stop_log_stream
    if [ "$CLEANUP" = "1" ]; then
        log "Destroying containerlab topology"
        containerlab destroy -t "$TOPOLOGY" --cleanup >/dev/null 2>&1 || true
    fi
    exit "$exit_code"
}

sample_row() {
    local elapsed=${1:?}
    local cycles=${2:?}
    local prom rss intern_size gr_active established
    prom=$(prom_scrape) || prom=""
    rss=$(container_rss_mb)
    intern_size=$(prom_extract_sum "$prom" bgp_rib_attr_intern_global_size)
    gr_active=$(prom_extract_required "$prom" bgp_gr_active_peers)
    local gr_stale
    gr_stale=$(prom_extract_required "$prom" bgp_gr_stale_routes)
    if frr_established_seen; then
        established=1
    else
        established=0
    fi
    printf '%s,%s,%s,%s,%s,%s,%s,%s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        "$elapsed" \
        "${rss:-nan}" \
        "$intern_size" \
        "$gr_active" \
        "$gr_stale" \
        "$established" \
        "$cycles" \
        >>"$SAMPLES_CSV"
}

main() {
    if [[ -e "$RUN_DIR/run.json" || -e "$RUN_DIR/samples.csv" || -e "$RUN_DIR/verdict.json" ]]; then
        log "ERROR: $RUN_DIR holds an older run"
        exit 2
    fi
    mkdir -p "$RUN_DIR"
    exec > >(tee -a "$SOAK_LOG") 2>&1
    acquire_rustbgpd_host_lock
    trap cleanup EXIT INT TERM HUP
    require_tool docker
    require_tool curl
    require_tool awk
    require_container "$RUSTBGPD"
    require_container "$FRR"
    check_lab_source_ids "$TOPO" "$RUSTBGPD" "$FRR" || exit 2
    ensure_daemon_running

    write_run_json
    start_log_stream

    log "GR-restart intern-gc soak starting"
    log "  duration:          ${SOAK_SECONDS}s"
    log "  sample interval:   ${SAMPLE_INTERVAL}s"
    log "  restart interval:  ${RESTART_INTERVAL_SEC}s"
    log "  warmup:            ${WARMUP_SEC}s"
    log "  output:            $RUN_DIR"

    wait_established 90

    log "Warmup: waiting ${WARMUP_SEC}s for initial convergence"
    sleep "$WARMUP_SEC"

    echo "timestamp,elapsed_sec,rss_mb,intern_size,gr_active_peers,gr_stale_routes,bgp_established,restart_cycles" >"$SAMPLES_CSV"

    local start_epoch end_epoch next_sample next_restart cycles
    start_epoch=$(date +%s)
    end_epoch=$((start_epoch + SOAK_SECONDS))
    next_sample=$start_epoch
    next_restart=$start_epoch
    cycles=0

    sample_row 0 "$cycles"

    while [ "$(date +%s)" -lt "$end_epoch" ]; do
        now=$(date +%s)
        if [ "$now" -ge "$next_restart" ]; then
            restart_frr_bgpd "$((now - start_epoch))" "$cycles"
            cycles=$((cycles + 1))
            next_restart=$((now + RESTART_INTERVAL_SEC))
        fi
        if [ "$now" -ge "$next_sample" ]; then
            local elapsed=$((now - start_epoch))
            sample_row "$elapsed" "$cycles"
            next_sample=$((now + SAMPLE_INTERVAL))
        fi
        sleep 1
    done

    local final_elapsed=$(( $(date +%s) - start_epoch ))
    sample_row "$final_elapsed" "$cycles"
    log "soak loop completed; $cycles restart cycles; final samples in $SAMPLES_CSV"
    run_analyzer
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
