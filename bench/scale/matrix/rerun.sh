#!/usr/bin/env bash
# Rerun kit for the IXP route-server matrix: preflight, pinned builds, every
# daemon in rotated order, and one results table. It wraps run-matrix.sh (one
# cell) and headline/summarize.py (the table); see
# docs/how-to/rerun-ixp-matrix.md for the hardware, the per-daemon tuning and
# the limits.
#
# Usage: rerun.sh [--smoke] [--preflight-only] OUT_DIR
#
#   OUT_DIR           results directory, outside this checkout. Running the
#                     same command again resumes: legs with a result are kept,
#                     whether they finished or not. Interrupted and INVALID
#                     legs run again; the first attempt moves to set-aside/.
#                     Changed settings, sources or builds are refused.
#   --smoke           50 clients x 20,000 routes on a laptop. It checks the
#                     pipeline; its numbers must not be compared with anything.
#   --preflight-only  check the host and exit
#
# Knobs (env): DAEMONS="rustbgpd bird openbgpd gobgp"  RUNS=2 (smoke: 1)
#   HARNESS_TIMEOUT_SECS=7200 (smoke: 600)   time limit for one leg
#   RSS_LIMIT_GIB=   daemon memory limit; default is 60% of available memory,
#                    at most 100
#   BIRD_THREADS=8   GEN_BIRD_TABLE_OPTIONS=   GEN_BIRD_CHANNEL_OPTIONS=
#   RUSTUP_TOOLCHAIN=1.100.0   CARGO_BUILD_JOBS=
set -euo pipefail

REPO=$(cd "$(dirname "$0")/../../.." && pwd)
MATRIX=$REPO/bench/scale/matrix
BIRD_VERSION=3.4.1
# From https://bird.nic.cz/download/bird-3.4.1.tar.gz
BIRD_SHA256=7f56164eead51c2d16aea85cef784376e13fb58afd167587027e91e401b38209
GOBGP_VERSION=4.13.0 # checksum: .github/pinned-archives.sha256
OPENBGPD_IMAGE=openbgpd/openbgpd@sha256:8f4b44f25796beaecb72ab7f099a3914961ac444a9de094ffca6a4614e741412
RUST_PIN=1.100.0
# Unique per run, so the cleanup can never reach another run's containers.
PREFIX=rbgp-rerun-$$
PORT=1790

# Print one leg's outcome as `RESULT<TAB>LAST_MILESTONE`. A leg that did not
# finish names the limit it reached; it is never dropped from the table. The
# harness exits 3 when its own sender fell behind, which says nothing about the
# daemon, so that leg is INVALID and not a failure of the daemon.
leg_outcome() {
    local cell_dir=$1 status rc reached reason='' log=$1/reloadstall.log inputs
    status=$(cat "$cell_dir/status" 2>/dev/null) || status=''
    reached=$(grep -aE '^(established|converged|reload [0-9]+ completion_s:|flap [0-9]+ (withdraw|reannounce)_s:)' \
        "$log" 2>/dev/null | tail -n1) || reached=''
    if [ "$status" = pass ]; then
        printf 'finished\t%s\n' "$reached"
        return
    fi
    rc=$(sed -n 's/^fail rc=\([0-9]*\) .*/\1/p' <<<"$status")
    if [ "$rc" = 3 ]; then
        reason=$(grep -a '^INVALID: ' "$log" | tail -n1) || true
        printf '%s\t%s\n' "${reason:-INVALID: see the leg log}" "${reached:-no session milestone}"
        return
    fi
    inputs=$(jq -c .workload.inputs "$cell_dir/provenance.json" 2>/dev/null) || inputs='{}'
    case $rc in
        124 | 137) reason="time limit of $(jq -r .HARNESS_TIMEOUT_SECS <<<"$inputs") s for the leg" ;;
        99) reason="daemon memory limit of $(jq -r .RSS_LIMIT_GIB <<<"$inputs") GiB RSS" ;;
        '') reason='the leg was interrupted' ;;
        *)
            reason=$(grep -aE 'FAIL|STALLED|failed|timed out|panicked' "$log" 2>/dev/null | tail -n1 | cut -c1-200) || true
            reason=${reason:-"runner error rc=$rc; see the leg log"}
            ;;
    esac
    # `|` would split a Markdown table cell.
    printf 'DID NOT FINISH: %s\t%s\n' "${reason//|//}" "${reached:-no session milestone}"
}

if [ "${1:-}" = --self-test-outcome ]; then
    [ "$#" -eq 2 ] || exit 2
    leg_outcome "$2"
    exit
fi

usage() {
    sed -n '/^# Usage/,/^set /{/^set /d;s/^# \{0,1\}//;p}' "$0" >&2
    exit 2
}
SMOKE='' PREFLIGHT_ONLY='' OUT=''
for arg in "$@"; do
    case $arg in
        --smoke) SMOKE=1 ;;
        --preflight-only) PREFLIGHT_ONLY=1 ;;
        -*) usage ;;
        *)
            [ -z "$OUT" ] || usage
            OUT=$(realpath -m "$arg")
            ;;
    esac
done
[ -n "$OUT" ] || usage

if [ -n "$SMOKE" ]; then
    MODE=smoke PEERS=50 PREFIXES=20000 RELOADS=2 CONTROL=5 FLAP=5 ROUNDS=1
    MIN_CPUS=4 MIN_MEM_GIB=8 RUNS=${RUNS:-1}
    HARNESS_TIMEOUT_SECS=${HARNESS_TIMEOUT_SECS:-600}
else
    MODE=full PEERS=700 PREFIXES=400400 RELOADS=4 CONTROL=30 FLAP=50 ROUNDS=3
    MIN_CPUS=32 MIN_MEM_GIB=64 RUNS=${RUNS:-2}
    HARNESS_TIMEOUT_SECS=${HARNESS_TIMEOUT_SECS:-7200}
fi
MIN_DISK_GIB=20
BIRD_THREADS=${BIRD_THREADS:-8}
read -r -a DAEMON_LIST <<<"${DAEMONS:-rustbgpd bird openbgpd gobgp}"
seen_daemons=' '
for daemon in "${DAEMON_LIST[@]}"; do
    case $daemon in rustbgpd | bird | openbgpd | gobgp) ;; *) echo "unknown daemon: $daemon" >&2; exit 2 ;; esac
    case "$seen_daemons" in
        *" $daemon "*) echo "duplicate daemon: $daemon" >&2; exit 2 ;;
    esac
    seen_daemons+="$daemon "
done
[[ $RUNS =~ ^[1-9][0-9]*$ && $HARNESS_TIMEOUT_SECS =~ ^[1-9][0-9]*$ ]] || {
    echo 'RUNS and HARNESS_TIMEOUT_SECS must be positive integers' >&2
    exit 2
}
mem_available_gib() { awk '/^MemAvailable:/ {print int($2 / 1048576)}' /proc/meminfo; }
# A resumed run keeps the memory limit it started with.
[ -n "${RSS_LIMIT_GIB:-}" ] || RSS_LIMIT_GIB=$(sed -n 's/^rss_limit_gib=//p' "$OUT/manifest.txt" 2>/dev/null) || true
if [ -z "${RSS_LIMIT_GIB:-}" ]; then
    RSS_LIMIT_GIB=$(($(mem_available_gib) * 6 / 10))
    [ "$RSS_LIMIT_GIB" -le 100 ] || RSS_LIMIT_GIB=100
    [ "$RSS_LIMIT_GIB" -ge 1 ] || RSS_LIMIT_GIB=1
fi
if command -v rustup >/dev/null; then export RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-$RUST_PIN}; fi

FAILURES=0
bad() {
    echo "  REFUSED  $1" >&2
    echo "           fix: $2" >&2
    FAILURES=$((FAILURES + 1))
}
warn() { echo "  warning  $1" >&2; }

# Read-only: the kit never changes a sysctl, a limit or the network. It says
# what to set and stops.
preflight() {
    local cmd cpus mem dir docker_root='' free governors name port listeners rust hard
    echo "preflight ($MODE shape: $PEERS clients x $PREFIXES routes)"
    [ "$(uname -sm)" = 'Linux x86_64' ] ||
        bad "this host is $(uname -sm)" 'use an x86_64 Linux host; the pinned GoBGP archive is linux/amd64'
    for cmd in docker git jq python3 cargo rustc protoc cc make flock ss timeout sha256sum; do
        command -v "$cmd" >/dev/null ||
            bad "$cmd is not installed" 'see "What the host needs" in docs/how-to/rerun-ixp-matrix.md'
    done
    cpus=$(nproc)
    [ "$cpus" -ge "$MIN_CPUS" ] ||
        bad "$cpus usable CPUs, need $MIN_CPUS" 'use a larger host; the harness and the daemon share these CPUs'
    mem=$(mem_available_gib)
    [ "$mem" -ge "$MIN_MEM_GIB" ] ||
        bad "$mem GiB of memory available, need $MIN_MEM_GIB" 'free memory or use a larger host'

    if command -v docker >/dev/null; then
        if ! docker_root=$(timeout -k 5 30 docker info --format '{{.DockerRootDir}}' 2>/dev/null); then
            docker_root=''
            bad 'the Docker daemon is not reachable' 'start Docker and add your user to the docker group'
        else
            timeout -k 5 30 docker buildx version >/dev/null 2>&1 ||
                bad 'docker buildx is missing' 'install the Docker buildx plugin'
            local names
            names=$(timeout -k 5 30 docker ps -a --filter 'name=^/rbgp-rerun-' --format '{{.Names}}') ||
                bad 'cannot list matrix containers' 'check the Docker daemon'
            for name in $names; do
                bad "the container $name exists" "wait for the run that owns it, or docker rm -f $name if a killed run left it"
            done
        fi
    fi
    dir=$OUT
    while [ ! -d "$dir" ]; do dir=$(dirname "$dir"); done
    [ -w "$dir" ] || bad "cannot write to $dir" 'pass an OUT_DIR you own'
    for dir in "$REPO" "$dir" "$docker_root"; do
        [ -n "$dir" ] || continue
        free=$(df -Pk "$dir" 2>/dev/null | awk 'NR == 2 {print int($4 / 1048576)}') || free=''
        [ -z "$free" ] || [ "$free" -ge "$MIN_DISK_GIB" ] ||
            bad "$free GiB free on the filesystem of $dir, need $MIN_DISK_GIB" 'free disk space'
    done
    case $OUT/ in
        "$REPO"/*) bad 'OUT_DIR is inside the checkout' 'pass a directory outside it; untracked files change the recorded source identity' ;;
    esac
    [ -z "$(git -C "$REPO" status --porcelain 2>/dev/null)" ] ||
        warn 'the checkout has local changes; every result records the tree as dirty'
    if command -v rustc >/dev/null; then
        rust=$(rustc -V 2>/dev/null | awk '{print $2}') || rust=''
        if [ -z "$rust" ]; then
            bad "Rust toolchain ${RUSTUP_TOOLCHAIN:-} is not installed" "rustup toolchain install ${RUSTUP_TOOLCHAIN:-$RUST_PIN} --profile minimal"
        elif [ "$rust" != "$RUST_PIN" ]; then
            warn "rustc $rust differs from the pinned $RUST_PIN"
        fi
    fi

    [ "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs ] ||
        bad 'cgroup v2 is not mounted at /sys/fs/cgroup' 'boot with the unified cgroup hierarchy'
    [ -r /sys/fs/cgroup/system.slice/memory.swap.peak ] ||
        bad "kernel $(uname -r) has no memory.swap.peak in its cgroups" 'use Linux 6.5 or later with the memory controller enabled'
    systemd-run --user --scope --quiet true >/dev/null 2>&1 ||
        warn 'no systemd user session: rustbgpd gets no cgroup memory peak (use a login shell, or loginctl enable-linger)'
    hard=$(ulimit -Hn)
    [ "$hard" = unlimited ] || [ "$hard" -ge 65536 ] ||
        bad "the hard open-file limit is $hard, need 65536" 'raise nofile in /etc/security/limits.conf and log in again'
    [ "$(cat /proc/sys/net/core/somaxconn)" -ge 1024 ] ||
        bad "net.core.somaxconn is $(cat /proc/sys/net/core/somaxconn), need 1024" 'sysctl -w net.core.somaxconn=4096'
    ip -4 route show default 2>/dev/null | grep -q . ||
        bad 'there is no IPv4 default route' 'add one; the OpenBGPD cell qualifies the synthetic next hops through it'
    listeners=$(ss -Hltn 2>/dev/null | awk '{print $4}') || listeners=''
    for port in "$PORT" 9179; do
        ! grep -qE "[:.]$port\$" <<<"$listeners" ||
            bad "TCP port $port is in use" "stop what listens there (ss -ltnp 'sport = :$port')"
    done
    [ "$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo)" = 0 ] ||
        warn 'swap is on: a leg whose container swaps has no valid memory peak'

    if [ -z "$SMOKE" ]; then
        governors=$(cat /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor 2>/dev/null | sort -u | paste -sd,) || governors=''
        [ "$governors" = performance ] ||
            bad "the CPU frequency governor is '${governors:-not exposed}'" 'cpupower frequency-set -g performance; a virtual machine that exposes no governor cannot run the full shape'
        awk '{exit !($1 < 2.0)}' /proc/loadavg ||
            warn "the load average is $(cut -d' ' -f1 /proc/loadavg); each leg waits up to 30 minutes for it to drop below 2.0"
    fi
    if [ "$FAILURES" -gt 0 ]; then
        echo "preflight: $FAILURES problem(s); nothing was started" >&2
        return 1
    fi
    echo "preflight: ok ($cpus CPUs, $mem GiB available; limits per leg: ${HARNESS_TIMEOUT_SECS}s, $RSS_LIMIT_GIB GiB daemon RSS)"
}
# Reserve the matrix ports and run names before preflight or any campaign file.
# A second matrix run is refused with 75, while unrelated shared-lock jobs coexist.
# shellcheck disable=SC1091 # REPO is resolved dynamically above
source "$REPO/tests/soak/host-lock.sh"
acquire_rustbgpd_matrix_lock || exit $?
preflight || exit 1
[ -z "$PREFLIGHT_ONLY" ] || exit 0

# Hold the shared host lock through the builds, so they cannot disturb another
# benchmark but can share the host with ordinary builds and checks. run-matrix.sh
# then takes the lock for each leg: exclusive for a full run, shared for smoke.
RUSTBGPD_HOST_LOCK_MODE=shared
acquire_rustbgpd_host_lock || exit $?

# One directory holds one campaign: one shape, one set of legs, one source tree
# and one set of generator and harness inputs. run-matrix.sh would also read
# these two knobs, which would give rustbgpd alone another workload.
unset CHANGED_PEERS PROBE_PREFIXES
source_hash() {
    {
        git -C "$REPO" rev-parse HEAD
        git -C "$REPO" diff HEAD --binary --no-ext-diff
        (cd "$REPO" && git ls-files -z --others --exclude-standard | xargs -0r sha256sum)
    } | sha256sum | cut -d' ' -f1
}
manifest() {
    echo "mode=$MODE peers=$PEERS prefixes=$PREFIXES reloads=$RELOADS control=$CONTROL flapped=$FLAP flap_rounds=$ROUNDS"
    echo "runs=$RUNS daemons=${DAEMON_LIST[*]}"
    echo "commit=$(git -C "$REPO" rev-parse HEAD) bird=$BIRD_VERSION gobgp=$GOBGP_VERSION openbgpd=$OPENBGPD_IMAGE"
    echo "source=$(source_hash)"
    echo "bird_threads=$BIRD_THREADS worker_threads=${RUSTBGPD_WORKER_THREADS:-} harness_timeout_secs=$HARNESS_TIMEOUT_SECS"
    echo "rss_limit_gib=$RSS_LIMIT_GIB"
    echo "inputs=$(jq -ncS 'env | with_entries(select(.key | test("^(GEN_|RELOADSTALL_)")))')"
}
# The binaries and images that the legs run.
builds() {
    local image id
    (cd "$REPO" && sha256sum target/release/rustbgpd target/release/rbgp target/scale/reloadstall) || return 1
    for image in "${IMAGES[@]}"; do
        id=$(timeout -k 5 30 docker image inspect --format '{{.Id}}' "$image") || return 1
        echo "$id  $image"
    done
}
same_campaign() { # RECORD CMD
    diff "$OUT/$1" <("$2") >&2 || {
        echo "$OUT/$1 no longer matches (< recorded, > now); restore it, or use a new OUT_DIR" >&2
        exit 2
    }
}
mkdir -p "$OUT"
exec {OUT_LOCK_FD}>"$OUT/.lock"
flock -n "$OUT_LOCK_FD" || {
    echo "another run is using $OUT" >&2
    exit 75
}
if [ -e "$OUT/manifest.txt" ]; then
    same_campaign manifest.txt manifest
elif [ -d "$OUT" ] && [ -n "$(find "$OUT" -mindepth 1 ! -name .lock -print -quit)" ]; then
    echo "$OUT is not empty and has no manifest.txt; use a new OUT_DIR" >&2
    exit 2
fi
mkdir -p "$OUT/legs"
manifest >"$OUT/manifest.txt"
[ -z "$SMOKE" ] || echo 'pipeline check at a reduced shape; not a measurement' >"$OUT/SMOKE"

ulimit -n 65536
unset CARGO_TARGET_DIR RUSTFLAGS
step() { # LABEL LOG CMD...
    local label=$1 log=$2
    shift 2
    echo "$label (log: $log)"
    "$@" >"$log" 2>&1 || {
        echo "FAILED: $label" >&2
        tail -n 20 "$log" >&2
        exit 1
    }
}
wants() { [[ " ${DAEMON_LIST[*]} " == *" $1 "* ]]; }
BIRD_IMAGE=localhost/rustbgpd-rerun/bird:$BIRD_VERSION
GOBGP_IMAGE=localhost/rustbgpd-rerun/gobgp:$GOBGP_VERSION
IMAGES=()
! wants bird || IMAGES+=("$BIRD_IMAGE")
! wants gobgp || IMAGES+=("$GOBGP_IMAGE")
! wants openbgpd || IMAGES+=("$OPENBGPD_IMAGE")
build_all() {
    local gobgp_sha256=''
    if wants gobgp; then
        gobgp_sha256=$("$REPO/.github/scripts/archive-pin.sh" \
            "gobgp_${GOBGP_VERSION}_linux_amd64.tar.gz") || exit 1
        [ -n "$gobgp_sha256" ] || {
            echo "archive pin missing or invalid: gobgp_${GOBGP_VERSION}_linux_amd64.tar.gz" >&2
            exit 1
        }
    fi
    step 'build rustbgpd' "$OUT/build-rustbgpd.log" \
        cargo build --release --locked -p rustbgpd -p rustbgpctl -p rs-config-render
    step 'build the harness' "$OUT/build-harness.log" \
        cargo build --profile scale --locked -p reloadstall
    rustc -Vv >"$OUT/toolchain.txt"
    ! wants bird || step "build BIRD $BIRD_VERSION" "$OUT/build-bird.log" docker build \
        -f tests/interop/Dockerfile.bird3 --build-arg "BIRD_VERSION=$BIRD_VERSION" \
        --build-arg "BIRD_SHA256=$BIRD_SHA256" -t "$BIRD_IMAGE" tests/interop
    ! wants gobgp || step "build the GoBGP $GOBGP_VERSION image" "$OUT/build-gobgp.log" docker build \
        -f tests/interop/Dockerfile.gobgp-v47 --build-arg "GOBGP_VERSION=$GOBGP_VERSION" \
        --build-arg "GOBGP_SHA256=$gobgp_sha256" \
        -t "$GOBGP_IMAGE" tests/interop
    ! wants openbgpd || step 'pull OpenBGPD' "$OUT/pull-openbgpd.log" docker pull "$OPENBGPD_IMAGE"
}
cd "$REPO"
# A resumed run uses the recorded builds: building an image again can change its
# ID even from the same inputs.
if [ -e "$OUT/builds.txt" ]; then
    same_campaign builds.txt builds
elif [ -n "$(find "$OUT/legs" -mindepth 1 -print -quit)" ]; then
    echo "missing builds.txt for existing legs; restore it or use a new OUT_DIR" >&2
    exit 2
else
    build_all
    builds >"$OUT/builds.tmp"
    mv "$OUT/builds.tmp" "$OUT/builds.txt"
fi
flock -u "$RUSTBGPD_HOST_LOCK_FD"
exec {RUSTBGPD_HOST_LOCK_FD}>&-

# What a reader needs to judge the result; no host name or user name.
{
    uname -srm
    lscpu | grep -E '^(Model name|CPU\(s\)|Thread|Core|Socket|NUMA node\(s\))' || true
    grep -E '^(MemTotal|SwapTotal)' /proc/meminfo
    timeout -k 5 30 docker version --format 'Docker {{.Server.Version}}'
    head -n1 "$OUT/toolchain.txt"
    for key in net/core/somaxconn net/ipv4/tcp_rmem net/ipv4/tcp_wmem net/ipv4/tcp_mem; do
        echo "${key//\//.} = $(cat "/proc/sys/$key")"
    done
    cat "$OUT/builds.txt"
} >"$OUT/environment.txt"

cleanup() {
    trap '' INT TERM
    timeout -k 5 30 docker rm -f "$PREFIX-bird" "$PREFIX-obgpd" "$PREFIX-gobgp" >/dev/null 2>&1 || {
        case $? in
            124|137) echo "Docker cleanup timed out; check for remaining containers with prefix $PREFIX." >&2 ;;
        esac
    }
    rm -rf "/tmp/$PREFIX-"{rustbgpd,bird,openbgpd,gobgp}
}
trap cleanup EXIT
trap 'exit 130' INT TERM

export N_PEERS=$PEERS TOTAL_PREFIXES=$PREFIXES RELOADS CONTROL_SECS=$CONTROL PORT BIRD_THREADS
export RSS_LIMIT_GIB HARNESS_TIMEOUT_SECS COMPETITOR_GENERATION=rerun MATRIX_NAME_PREFIX=$PREFIX
export MATRIX_SMOKE=$SMOKE RUSTBGPD_TOOLCHAIN_MEMENTO=$OUT/toolchain.txt
export RUSTBGPD_HOST_QUIET_TIMEOUT_SECS=${RUSTBGPD_HOST_QUIET_TIMEOUT_SECS:-1800}
LEGS=()
for ((run = 1; run <= RUNS; run++)); do
    for ((i = 0; i < ${#DAEMON_LIST[@]}; i++)); do
        daemon=${DAEMON_LIST[$(((i + run - 1) % ${#DAEMON_LIST[@]}))]}
        for scenario in s2 s3; do
            leg=matrix-$scenario-r$run-$daemon
            LEGS+=("$leg")
            dir=$OUT/legs/$leg
            flap='' rounds=''
            [ "$scenario" = s2 ] || flap=$FLAP rounds=$ROUNDS
            if [ -s "$dir/$daemon/status" ] && ! grep -qE '^fail rc=(3|130|143) ' "$dir/$daemon/status"; then
                # The runner rechecks a pass against the live build and inputs
                # before skipping it. Do not trust a restored status alone.
                if grep -qx pass "$dir/$daemon/status"; then
                    FLAPSTORM=$flap FLAP_ROUNDS=$rounds ARTIFACTS_DIR=$dir \
                        bash "$MATRIX/run-matrix.sh" "$daemon" {OUT_LOCK_FD}>&- || {
                        echo "$leg: could not verify retained provenance" >&2
                        exit 2
                    }
                fi
                echo "$leg: already has a result, kept"
                continue
            fi
            if [ -e "$dir" ]; then
                mkdir -p "$OUT/set-aside"
                mv "$dir" "$OUT/set-aside/$leg.$(date +%s)"
            fi
            # A long run can outlive an edit or a rebuild of the checkout.
            same_campaign manifest.txt manifest
            same_campaign builds.txt builds
            echo "$leg: running"
            rc=0
            FLAPSTORM=$flap FLAP_ROUNDS=$rounds ARTIFACTS_DIR=$dir \
                bash "$MATRIX/run-matrix.sh" "$daemon" {OUT_LOCK_FD}>&- >"$OUT/$leg.log" 2>&1 || rc=$?
            if [ ! -s "$dir/$daemon/status" ]; then
                echo "$leg: the runner stopped before the leg started (rc=$rc); fix the cause and run the same command again" >&2
                tail -n 5 "$OUT/$leg.log" >&2
                exit "$((rc ? rc : 1))"
            fi
            echo "$leg: $(cat "$dir/$daemon/status")"
        done
    done
done

have_table=no
if python3 "$REPO/bench/scale/headline/summarize.py" "$OUT" --out "$OUT/summary" >"$OUT/summarize.log" 2>&1; then
    have_table=yes
else
    # No table is normal when no daemon finished. A reported pass with
    # incomplete measurements must not be published as a finished leg.
    for leg in "${LEGS[@]}"; do
        if grep -qx pass "$OUT/legs/$leg/${leg##*-}/status"; then
            tail -n 3 "$OUT/summarize.log" >&2
            exit 2
        fi
    done
fi
{
    if [ -n "$SMOKE" ]; then
        echo '# SMOKE TEST: NOT A MEASUREMENT'
        echo
        echo "This run used $PEERS clients and $PREFIXES routes without a quiet host. It shows that"
        echo 'the kit works here. Do not compare its numbers with each other or with a published result.'
    else
        echo '# IXP route-server matrix rerun'
    fi
    echo
    echo "Shape: $PEERS clients x $PREFIXES IPv4 routes. Time limit per leg: ${HARNESS_TIMEOUT_SECS} s."
    echo "Each leg's provenance.json records its memory limit."
    echo
    echo '| Leg | Result | Last milestone |'
    echo '|---|---|---|'
    for leg in "${LEGS[@]}"; do
        IFS=$'\t' read -r result reached < <(leg_outcome "$OUT/legs/$leg/${leg##*-}")
        echo "| $leg | $result | ${reached:--} |"
    done
    echo
    echo 'An INVALID leg says nothing about its daemon: the harness fell behind its own schedule.'
    echo 'Run the same command again on a quieter host to repeat only those legs.'
    echo
    echo 'The table below counts finished legs only.'
    echo
} >"$OUT/RESULTS.md"
if [ "$have_table" = yes ]; then
    # That line is about hand-picked exclusions, which the kit never makes.
    sed '/^Excluded legs: none\.$/d' "$OUT/summary/report.md" >>"$OUT/RESULTS.md"
else
    {
        echo 'No table: the extractor reported'
        echo
        tail -n 3 "$OUT/summarize.log"
    } >>"$OUT/RESULTS.md"
fi
{
    printf '\n## Host\n\n'
    sed 's/^/    /' "$OUT/environment.txt"
} >>"$OUT/RESULTS.md"
echo
cat "$OUT/RESULTS.md"
echo "results: $OUT/RESULTS.md"
