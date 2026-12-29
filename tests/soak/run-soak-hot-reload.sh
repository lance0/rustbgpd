#!/usr/bin/env bash
# Soak: reloads, transactions and undo against one bare-host rustbgpd.
#
# The driver, hot_reload_soak.py, starts one daemon and keeps it for the whole
# window. Clients with a shared table, a policy of their own, Add-Path, a
# dataset policy, VPNv4, FlowSpec and EVPN sessions stay connected to it while
# SIGHUP reloads, config apply, confirm, abort, confirm timeouts, rollbacks,
# dataset refreshes and refused edits run in random order from a seed. After
# each round every client is compared with a fresh daemon on the saved config.
#
# Precommitted gates: docs/soaks/soak-acceptance-gates.md (scenario 2).
# Analyzer: tests/soak/analyze-soak-hot-reload.py.
#
# Usage:
#   bash tests/soak/run-soak-hot-reload.sh                    # 24 h
#   SOAK_SECONDS=600 GAP_SEC=2 SAMPLE_INTERVAL=10 \
#   bash tests/soak/run-soak-hot-reload.sh                    # smoke
# A short smoke exits 1: the slope gate needs a full hour in the last quarter.
#
# SEED picks another order of operations. DRIVER_ARGS passes more options to
# the driver, for example --plant route for a run that must fail.
#
# Output: tests/soak/runs/soak-hot-reload-<UTC>/
#   - events.jsonl     every operation, client event, session loss, quiet point and finding
#   - probe.jsonl      waits of an unrelated client and of /readyz
#   - samples.csv      memory and counters, one row per SAMPLE_INTERVAL
#   - metrics.prom     the last scrape
#   - rustbgpd.log, soak.log, run.json, verdict.json

set -euo pipefail

SOAK_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SOAK_SCRIPT_DIR/../.." && pwd)"

SOAK_SECONDS="${SOAK_SECONDS:-86400}"
SAMPLE_INTERVAL="${SAMPLE_INTERVAL:-60}"
GAP_SEC="${GAP_SEC:-20}"
SEED="${SEED:-$(date -u +%Y%m%d)}"
for knob in SOAK_SECONDS SAMPLE_INTERVAL GAP_SEC SEED; do
    if [[ ! ${!knob} =~ ^[1-9][0-9]{0,8}$ ]]; then
        echo "$knob must be a positive decimal integer" >&2
        exit 2
    fi
done
# The slowest pace that still passes; the gates document derives it.
ROUND_LIMIT_SEC=$((20 * GAP_SEC + 180))

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="${RUN_DIR_OVERRIDE:-$SOAK_SCRIPT_DIR/runs/soak-hot-reload-$RUN_ID}"
SOAK_LOG="$RUN_DIR/soak.log"

# shellcheck source=tests/soak/host-lock.sh
source "$SOAK_SCRIPT_DIR/host-lock.sh"
# shellcheck source=tests/soak/fd-headroom.sh
source "$SOAK_SCRIPT_DIR/fd-headroom.sh"
# shellcheck source=tests/soak/flagship-lifecycle.sh
source "$SOAK_SCRIPT_DIR/flagship-lifecycle.sh"

DRIVER_PID=""
DRIVER_GROUP=""
WORK=""
RUN_INTERRUPTED=0

log() {
    printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

cleanup() {
    local rc=$?
    trap - EXIT
    trap '' INT TERM
    set +e
    # The driver stops its daemons on SIGTERM. One that hangs gets 20 seconds.
    if [[ -n $DRIVER_PID ]]; then
        kill -TERM "$DRIVER_PID" 2>/dev/null
        for _ in $(seq 1 200); do kill -0 "$DRIVER_PID" 2>/dev/null || break; sleep 0.1; done
    fi
    # A driver that was killed leaves its daemons and its probe behind.
    [[ -n $DRIVER_GROUP ]] && kill -KILL -- "-$DRIVER_GROUP" 2>/dev/null
    [[ -n $DRIVER_PID ]] && wait "$DRIVER_PID" 2>/dev/null
    [[ -n $WORK && -d $WORK ]] && rm -rf -- "$WORK"
    ((rc == 0)) || log "FAILED rc=$rc — artifacts preserved in $RUN_DIR"
    if ! finish_flagship_cleanup "$rc" "$RUN_INTERRUPTED"; then
        echo "ERROR: could not finish soak evidence; inspect the log and cleanup marker" >&2
        ((rc == 0)) && rc=1
    fi
    exit "$rc"
}

run_analyzer() {
    python3 "$SOAK_SCRIPT_DIR/analyze-soak-hot-reload.py" "$RUN_DIR" --output "$RUN_DIR/verdict.json"
}

main() {
    if [[ -e $RUN_DIR/events.jsonl || -e $RUN_DIR/probe.jsonl ||
        -e $RUN_DIR/samples.csv || -e $RUN_DIR/run.json || -e $RUN_DIR/verdict.json ]]; then
        echo "error: $RUN_DIR holds an older run" >&2
        exit 2
    fi
    mkdir -p "$RUN_DIR"
    trap cleanup EXIT
    trap 'RUN_INTERRUPTED=1; exit 130' INT
    trap 'RUN_INTERRUPTED=1; exit 143' TERM
    start_flagship_lifecycle
    acquire_rustbgpd_host_lock
    require_fd_headroom || exit $?

    log "building daemon + rbgp (--release), locked"
    SOURCE_COMMIT="$(soak_source_commit)"
    (cd "$REPO_ROOT" && cargo build --release --locked --target-dir target -p rustbgpd -p rustbgpctl --bin rustbgpd --bin rbgp) \
        >"$RUN_DIR/build.log" 2>&1
    sha256sum "$REPO_ROOT"/target/release/{rustbgpd,rbgp} >"$RUN_DIR/binaries.sha256"
    cat >"$RUN_DIR/run.json" <<EOF
{
  "run_id": "$RUN_ID",
  "git_head": "$SOURCE_COMMIT",
  "seed": $SEED,
  "soak_seconds": $SOAK_SECONDS,
  "gap_sec": $GAP_SEC,
  "round_limit_sec": $ROUND_LIMIT_SEC,
  "sample_interval_sec": $SAMPLE_INTERVAL,
  "driver_args": "${DRIVER_ARGS:-}",
  "nofile_soft": $RUSTBGPD_NOFILE_SOFT_JSON
}
EOF

    # A short path keeps the gRPC socket under the limit for its name.
    WORK="$(mktemp -d /tmp/hot-reload.XXXXXX)"
    log "hot-reload soak starting: seed $SEED, ${SOAK_SECONDS}s, output $RUN_DIR"
    # The driver gets a process group of its own, for the cleanup.
    # shellcheck disable=SC2086 # DRIVER_ARGS is a list of options.
    setsid python3 -u "$SOAK_SCRIPT_DIR/hot_reload_soak.py" --run-dir "$RUN_DIR" --bin "$REPO_ROOT/target/release" \
        --work "$WORK" --seconds "$SOAK_SECONDS" --seed "$SEED" --gap "$GAP_SEC" --sample "$SAMPLE_INTERVAL" \
        ${DRIVER_ARGS:-} &
    DRIVER_PID=$!
    DRIVER_GROUP=$DRIVER_PID
    local rc=0
    wait "$DRIVER_PID" || rc=$?
    DRIVER_PID=""
    log "driver exited with $rc; running analyzer"
    run_analyzer
    ((rc == 0)) || exit "$rc"
    log "soak complete: verdict in $RUN_DIR/verdict.json"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
