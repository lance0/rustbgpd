#!/usr/bin/env bash
# rerun.sh must refuse an undersized host before it starts anything, and must
# report a leg that did not finish together with the limit it reached. A run
# must keep to its own containers, build under the shared host lock, keep the
# exclusive lock for a full run's legs only, and refuse to resume another
# campaign's results.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
kit=$root/bench/scale/matrix/rerun.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export RUSTBGPD_MATRIX_LOCK=$tmp/matrix.lock

outcome() { # EXPECTED STATUS LOG
    local got
    rm -rf "$tmp/cell"
    mkdir "$tmp/cell"
    [ -z "$2" ] || printf '%s\n' "$2" >"$tmp/cell/status"
    printf '%s\n' "$3" >"$tmp/cell/reloadstall.log"
    echo '{"workload":{"inputs":{"HARNESS_TIMEOUT_SECS":"600","RSS_LIMIT_GIB":"9"}}}' >"$tmp/cell/provenance.json"
    got=$("$kit" --self-test-outcome "$tmp/cell")
    [ "$got" = "$1" ] || { printf 'want: %s\n got: %s\n' "$1" "$got" >&2; exit 1; }
}
when=2026-01-01T00:00:00Z
up='established 50/50 in 1.0s'
outcome $'finished\treload 2 completion_s: p50=1' pass "$up"$'\nreload 2 completion_s: p50=1'
outcome $'DID NOT FINISH: time limit of 600 s for the leg\t'"$up" "fail rc=124 $when" "$up"
outcome $'DID NOT FINISH: time limit of 600 s for the leg\t'"$up" "fail rc=137 $when" "$up"
outcome $'DID NOT FINISH: daemon memory limit of 9 GiB RSS\tno session milestone' "fail rc=99 $when" ''
outcome $'DID NOT FINISH: STALLED a/b\t'"$up" "fail rc=1 $when" "$up"$'\nSTALLED a|b'
outcome $'DID NOT FINISH: runner error rc=1; see the leg log\t'"$up" "fail rc=1 $when" "$up"
outcome $'INVALID: writes left a gap\t'"$up" "fail rc=3 $when" "$up"$'\nINVALID: writes left a gap'
outcome $'DID NOT FINISH: the leg was interrupted\tno session milestone' '' ''

# One CPU is too few for either mode; the refusal says what is needed.
mkdir "$tmp/bin"
printf '#!/bin/sh\necho 1\n' >"$tmp/bin/nproc"
printf '#!/bin/sh\nexit 1\n' >"$tmp/bin/docker"
chmod +x "$tmp/bin/nproc" "$tmp/bin/docker"
for mode in '' --smoke; do
    need=32
    [ -z "$mode" ] || need=4
    if PATH="$tmp/bin:$PATH" "$kit" ${mode:+"$mode"} "$tmp/out" >"$tmp/log" 2>&1; then exit 1; fi
    grep -Fq "REFUSED  1 usable CPUs, need $need" "$tmp/log"
    grep -Fq 'nothing was started' "$tmp/log"
    [ ! -e "$tmp/out" ]
done

# Membership churn keeps the shorter of the explicit timeout and its own cap.
limit_fn=$(sed -n '/^harness_timeout_limit() {/,/^}/p' "$root/bench/scale/matrix/run-matrix.sh")
[ -n "$limit_fn" ]
for case in '60:1000:60' '2000:1000:1000' ':1000:1000' '1000:1000:1000'; do
    IFS=: read -r explicit cap want <<<"$case"
    got=$(HARNESS_TIMEOUT_SECS=$explicit bash -c "$limit_fn"$'\n'"harness_timeout_limit $cap")
    [ "$got" = "$want" ] || { echo "timeout $case: got $got" >&2; exit 1; }
done

# The kit builds the images the runner and the verifier expect.
python3 - "$root" <<'PY'
from pathlib import Path
import re
import runpy
import subprocess
import sys

root = Path(sys.argv[1])
kit = (root / "bench/scale/matrix/rerun.sh").read_text()
runner = (root / "bench/scale/matrix/run-matrix.sh").read_text()
pins = dict(re.findall(r"^(BIRD_VERSION|GOBGP_VERSION|OPENBGPD_IMAGE)=(\S+)", kit, re.M))
built = {
    "bird": f"localhost/rustbgpd-rerun/bird:{pins['BIRD_VERSION']}",
    "gobgp": f"localhost/rustbgpd-rerun/gobgp:{pins['GOBGP_VERSION']}",
    "openbgpd": pins["OPENBGPD_IMAGE"],
}
verifier = runpy.run_path(str(root / "bench/scale/matrix/verify-provenance.py"), run_name="verifier")
assert verifier["COMPETITOR_GENERATIONS"]["rerun"] == built
pins_text = (root / ".github/pinned-archives.sha256").read_text()
assert f"gobgp_{pins['GOBGP_VERSION']}_linux_amd64.tar.gz" in pins_text
resolve = "competitor_image_ref() {" + runner.split("competitor_image_ref() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
for cell, image in built.items():
    out = subprocess.run(
        ["bash", "-c", f"{resolve}COMPETITOR_GENERATION=rerun competitor_image_ref {cell}"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert out == image, (cell, out, image)
PY

# GoBGP generations are complete files that differ only in policy, and the BIRD
# tuning hooks reach the config.
gen=$root/bench/scale/reloadstall
python3 "$gen/gen-gobgp-scenario.py" 201 "$tmp/gobgp" >/dev/null
cmp "$tmp/gobgp/gobgpd.conf" "$tmp/gobgp/gen-a.conf"
sh -n "$tmp/gobgp/reload.sh"
grep -Fxq 'cli neighbor all softresetout' "$tmp/gobgp/reload.sh"
[ "$(sed -n 's/.*communities-list = \["\(.*\)"\].*/\1/p' "$tmp/gobgp/gen-b.conf")" = 65400:2000 ]
python3 - "$tmp/gobgp" <<'PY'
from pathlib import Path
import sys
import tomllib

a, b = (tomllib.loads((Path(sys.argv[1]) / f"gen-{g}.conf").read_text()) for g in "ab")
assert len(a["neighbors"]) == 201
assert a["neighbors"][200]["config"] == {"neighbor-address": "127.1.1.1", "peer-as": 64712}
assert a["neighbors"] == b["neighbors"] and a["global"] == b["global"]
assert a["policy-definitions"] != b["policy-definitions"]
assert a["defined-sets"] != b["defined-sets"]
PY
GEN_BIRD_TABLE_OPTIONS='export settle time 1 ms 2 ms;' GEN_BIRD_CHANNEL_OPTIONS='import table on;' \
    python3 "$gen/gen-bird-scenario.py" 1 "$tmp/bird" 1790 8 /etc/bird rerun >/dev/null
grep -Fxq 'ipv4 table master4 { export settle time 1 ms 2 ms; };' "$tmp/bird/bird.conf"
grep -Fxq '        import table on;' "$tmp/bird/bird.conf"

# Drive the kit's own control flow in a stub checkout: only the host checks, the
# compilers, Docker and the runner are replaced.
fake=$tmp/fake
mkdir -p "$fake/bench/scale/matrix" "$fake/bench/scale/headline" "$fake/tests/soak" \
    "$fake/.github/scripts" "$tmp/stubs"
sed 's/^preflight || exit 1$/:/' "$kit" >"$fake/bench/scale/matrix/rerun.sh"
if cmp -s "$kit" "$fake/bench/scale/matrix/rerun.sh"; then exit 1; fi
cp "$root/tests/soak/host-lock.sh" "$fake/tests/soak/"
cat >"$fake/.github/scripts/archive-pin.sh" <<'EOF'
#!/bin/sh
if [ -n "${STUB_ARCHIVE_PIN_FAIL:-}" ]; then
    echo "archive pin missing or invalid: $1" >&2
    exit 1
fi
if [ -n "${STUB_ARCHIVE_PIN_EMPTY:-}" ]; then
    exit 0
fi
echo sum
EOF
cat >"$fake/bench/scale/headline/summarize.py" <<'EOF'
import os, pathlib, sys
if os.getenv("STUB_BAD_LOG"):
    sys.exit("missing measurement")
out = pathlib.Path(sys.argv[-1])
out.mkdir(exist_ok=True)
(out / "report.md").write_text("stub table\n")
EOF
printf 'target/\n' >"$fake/.gitignore"
# Each stub logs whether the host lock is free, shared or exclusively held.
cat >"$tmp/stubs/log-lock" <<'EOF'
#!/bin/sh
if flock -n "$RUSTBGPD_HOST_LOCK" true; then state=free
elif flock -s -n "$RUSTBGPD_HOST_LOCK" true; then state=shared
else state=exclusive
fi
echo "$1 $state $2" >>"$STUB_LOG"
EOF
cat >"$tmp/stubs/cargo" <<'EOF'
#!/bin/sh
log-lock build
mkdir -p target/release target/scale
echo "${STUB_BUILD:-one}" | tee target/release/rustbgpd target/release/rbgp >target/scale/reloadstall
EOF
cat >"$tmp/stubs/docker" <<'EOF'
#!/bin/sh
case $1 in
    build | pull) log-lock build ;;
    image) echo "${STUB_IMAGE:-sha256:one}" ;;
    rm)
        if [ -n "${STUB_MARKER:-}" ]; then
            touch "$STUB_MARKER.cleanup"
            while [ ! -e "$STUB_MARKER.continue" ]; do sleep 0.05; done
        fi
        shift 2; for name; do echo "rm $name" >>"$STUB_LOG"; done ;;
esac
EOF
printf '#!/bin/sh\necho rustc 1.100.0\n' >"$tmp/stubs/rustc"
cat >"$fake/bench/scale/matrix/run-matrix.sh" <<'EOF'
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
source "$REPO/tests/soak/host-lock.sh"
if [ -n "${MATRIX_SMOKE:-}" ]; then
    RUSTBGPD_HOST_LOCK_MODE=shared
else
    unset RUSTBGPD_HOST_LOCK_MODE
fi
acquire_rustbgpd_matrix_lock || exit $?
acquire_rustbgpd_host_lock || exit $?
if grep -qx pass "$ARTIFACTS_DIR/$1/status" 2>/dev/null; then
    grep -Fxq "${STUB_IMAGE:-sha256:one} $FLAPSTORM $FLAP_ROUNDS" "$ARTIFACTS_DIR/$1/identity"
    exit $?
fi
log-lock leg "$MATRIX_NAME_PREFIX"
mkdir -p "$ARTIFACTS_DIR/$1"
if [ -n "${STUB_MARKER:-}" ]; then
    : >"$STUB_MARKER"
    while :; do sleep 1; done
fi
[ -z "${STUB_EDIT:-}" ] || echo edited >>bench/scale/headline/summarize.py
echo "${STUB_IMAGE:-sha256:one} $FLAPSTORM $FLAP_ROUNDS" >"$ARTIFACTS_DIR/$1/identity"
echo "${STUB_STATUS:-pass}" >"$ARTIFACTS_DIR/$1/status"
EOF
chmod +x "$tmp/stubs"/* "$fake/.github/scripts/archive-pin.sh" "$fake/bench/scale/matrix/rerun.sh"
git -C "$fake" init -q
git -C "$fake" add .
git -C "$fake" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false \
    commit -q --no-verify -m stub
export RUSTBGPD_HOST_LOCK=$tmp/host.lock RUSTBGPD_MATRIX_LOCK=$tmp/matrix.lock STUB_LOG=$tmp/stub.log
stub_kit() { # OUT [VAR=VALUE...]
    local out=$1
    shift
    : >"$STUB_LOG"
    env PATH="$tmp/stubs:$PATH" RUNS=2 DAEMONS='bird gobgp' "$@" \
        "$fake/bench/scale/matrix/rerun.sh" --smoke "$out" >"$tmp/log" 2>&1
}
refused() { # REASON OUT [VAR=VALUE...]
    local reason=$1 rc=0
    shift
    stub_kit "$@" || rc=$?
    if [ "$rc" != 2 ] || ! grep -Fq "$reason" "$tmp/log"; then
        echo "not refused ($reason, rc=$rc): $*" >&2
        cat "$tmp/log" >&2
        exit 1
    fi
    if grep -q '^leg ' "$STUB_LOG"; then exit 1; fi
}
stub_kit "$tmp/run" || { cat "$tmp/log" >&2; exit 1; }
# Smoke takes only the shared host lock, for builds and legs.
[ "$(grep -c '^build shared' "$STUB_LOG")" = 4 ]
[ "$(grep -c '^leg shared' "$STUB_LOG")" = 8 ]
if grep -Eq '^(build (free|exclusive)|leg (free|exclusive))' "$STUB_LOG"; then exit 1; fi
# The cleanup removes this run's names only, and no two runs share a name.
first=$(sed -n 's/^leg shared //p' "$STUB_LOG" | sort -u)
[ "$(wc -l <<<"$first")" = 1 ]
[ "$(grep -c "^rm $first-" "$STUB_LOG")" = 3 ]
[ "$(grep -c '^rm ' "$STUB_LOG")" = 3 ]
stub_kit "$tmp/other"
[ "$(sed -n 's/^leg shared //p' "$STUB_LOG" | sort -u)" != "$first" ]
# A full run shares the lock for builds and keeps it exclusively for its legs.
: >"$STUB_LOG"
env PATH="$tmp/stubs:$PATH" RUNS=1 DAEMONS='bird gobgp' \
    "$fake/bench/scale/matrix/rerun.sh" "$tmp/full" >"$tmp/log" 2>&1 || {
    cat "$tmp/log" >&2
    exit 1
}
[ "$(grep -c '^build shared' "$STUB_LOG")" = 4 ]
[ "$(grep -c '^leg exclusive' "$STUB_LOG")" = 4 ]
if grep -Eq '^(build (free|exclusive)|leg (shared|free))' "$STUB_LOG"; then exit 1; fi
# A missing archive pin stops before any build and never reaches docker.
for mode in STUB_ARCHIVE_PIN_FAIL STUB_ARCHIVE_PIN_EMPTY; do
    : >"$STUB_LOG"
    rc=0
    env PATH="$tmp/stubs:$PATH" "$mode=1" RUNS=2 DAEMONS='bird gobgp' \
        "$fake/bench/scale/matrix/rerun.sh" --smoke "$tmp/nopin" >"$tmp/log" 2>&1 || rc=$?
    [ "$rc" = 1 ]
    grep -Fq 'archive pin missing or invalid: gobgp_4.13.0_linux_amd64.tar.gz' "$tmp/log"
    [ ! -s "$STUB_LOG" ]
done
# An exclusive holder (a full run or soak) refuses smoke before anything is
# built or written.
rc=0
flock "$RUSTBGPD_HOST_LOCK" env PATH="$tmp/stubs:$PATH" \
    "$fake/bench/scale/matrix/rerun.sh" --smoke "$tmp/busy" >"$tmp/log" 2>&1 || rc=$?
[ "$rc" = 75 ]
[ ! -e "$tmp/busy" ]
# A shared holder (hostlock run) does not block smoke.
rc=0
flock -s "$RUSTBGPD_HOST_LOCK" env PATH="$tmp/stubs:$PATH" RUNS=2 DAEMONS='bird gobgp' \
    "$fake/bench/scale/matrix/rerun.sh" --smoke "$tmp/alongside" >"$tmp/log" 2>&1 || rc=$?
[ "$rc" = 0 ]
grep -Fq 'leg shared ' "$STUB_LOG"
# A matrix reservation refuses wrapper and direct runs before either touches
# the first run's ports, containers or output; a shared host lock still allows
# an unrelated job to coexist.
: >"$STUB_LOG"
rc=0
flock "$RUSTBGPD_MATRIX_LOCK" env PATH="$tmp/stubs:$PATH" RUNS=2 DAEMONS='bird gobgp' \
    "$fake/bench/scale/matrix/rerun.sh" --smoke "$tmp/reserved" >"$tmp/log" 2>&1 || rc=$?
[ "$rc" = 75 ]
grep -Fq 'held by another matrix run' "$tmp/log"
[ ! -e "$tmp/reserved" ]
[ ! -s "$STUB_LOG" ]
rc=0
flock "$RUSTBGPD_MATRIX_LOCK" env RUSTBGPD_HOST_LOCK="$RUSTBGPD_HOST_LOCK" \
    RUSTBGPD_MATRIX_LOCK="$RUSTBGPD_MATRIX_LOCK" ARTIFACTS_DIR="$tmp/direct-art" \
    bash "$root/bench/scale/matrix/run-matrix.sh" rustbgpd >"$tmp/log" 2>&1 || rc=$?
[ "$rc" = 75 ]
grep -Fq 'held by another matrix run' "$tmp/log"
[ ! -e "$tmp/direct-art" ]

# So is a results directory that another run is using: the lock is checked
# and the manifest stays intact before settings are compared.
before=$(sha256sum "$tmp/run/manifest.txt" | cut -d' ' -f1)
rc=0
flock "$tmp/run/.lock" env PATH="$tmp/stubs:$PATH" RUNS=1 DAEMONS='bird gobgp' \
    "$fake/bench/scale/matrix/rerun.sh" --smoke "$tmp/run" >"$tmp/log" 2>&1 || rc=$?
[ "$rc" = 75 ]
grep -Fq 'another run is using' "$tmp/log"
[ "$(sha256sum "$tmp/run/manifest.txt" | cut -d' ' -f1)" = "$before" ]
mkdir "$tmp/fresh"
: >"$tmp/fresh/.lock"
rc=0
flock "$tmp/fresh/.lock" env PATH="$tmp/stubs:$PATH" RUNS=2 DAEMONS='bird gobgp' \
    "$fake/bench/scale/matrix/rerun.sh" --smoke "$tmp/fresh" >"$tmp/log" 2>&1 || rc=$?
[ "$rc" = 75 ]
grep -Fq 'another run is using' "$tmp/log"
[ ! -e "$tmp/fresh/manifest.txt" ]
[ ! -e "$tmp/fresh/legs" ]

# The same campaign resumes without building or repeating a leg.
stub_kit "$tmp/run"
if grep -Eq '^(build|leg) ' "$STUB_LOG"; then exit 1; fi
[ "$(grep -c 'already has a result, kept' "$tmp/log")" = 8 ]
# Root records alone cannot vouch for a restored leg.
identity=$tmp/run/legs/matrix-s3-r1-bird/bird/identity
mv "$identity" "$identity.saved"
echo "sha256:foreign 5 1" >"$identity"
refused provenance "$tmp/run"
mv "$identity.saved" "$identity"
mv "$tmp/run/builds.txt" "$tmp/run/builds.saved"
refused builds.txt "$tmp/run" STUB_IMAGE=sha256:two
if grep -q '^build ' "$STUB_LOG"; then exit 1; fi
mv "$tmp/run/builds.saved" "$tmp/run/builds.txt"
refused 'missing measurement' "$tmp/run" STUB_BAD_LOG=1
if grep -q 'finished' "$tmp/log"; then exit 1; fi
# INVALID and signal-interrupted legs are set aside and run again.
for status in "fail rc=3 $when" "fail rc=130 $when" "fail rc=143 $when"; do
    leg=matrix-s2-r1-bird
    printf '%s\n' "$status" >"$tmp/run/legs/$leg/bird/status"
    rm -rf "$tmp/run/set-aside"
    : >"$STUB_LOG"
    stub_kit "$tmp/run"
    [ "$(grep -c 'already has a result, kept' "$tmp/log")" = 7 ]
    [ "$(grep -c '^leg ' "$STUB_LOG")" = 1 ]
    find "$tmp/run/set-aside" -maxdepth 1 -type d -name "$leg.*" | grep -q .
done
# A timeout leg is a final result and stays kept.
printf 'fail rc=124 %s\n' "$when" >"$tmp/run/legs/matrix-s2-r1-bird/bird/status"
: >"$STUB_LOG"
stub_kit "$tmp/run"
[ "$(grep -c 'already has a result, kept' "$tmp/log")" = 8 ]
if grep -Eq '^(build|leg) ' "$STUB_LOG"; then exit 1; fi

# A run stopped with Ctrl-C exits 130, removes its own names, and leaves the
# unfinished leg for the next run to set aside and repeat.
: >"$STUB_LOG"
rm -f "$tmp/started"
# A shell with a controlling terminal starts background jobs with SIGINT
# ignored; setsid preserves that and a shell cannot trap an ignored signal.
setsid env --default-signal=INT PATH="$tmp/stubs:$PATH" RUNS=1 DAEMONS=bird \
    STUB_MARKER="$tmp/started" \
    "$fake/bench/scale/matrix/rerun.sh" --smoke "$tmp/interrupted" >"$tmp/log" 2>&1 &
pid=$!
for _ in $(seq 1 100); do [ -e "$tmp/started" ] && break; sleep 0.05; done
[ -e "$tmp/started" ]
kill -INT -- "-$pid"
for _ in $(seq 1 100); do [ -e "$tmp/started.cleanup" ] && break; sleep 0.05; done
[ -e "$tmp/started.cleanup" ]
kill -INT -- "-$pid"
touch "$tmp/started.continue"
rc=0
wait "$pid" || rc=$?
[ "$rc" = 130 ]
[ "$(grep -c '^rm rbgp-rerun-' "$STUB_LOG")" = 3 ]
[ ! -s "$tmp/interrupted/legs/matrix-s2-r1-bird/bird/status" ]
: >"$STUB_LOG"
env PATH="$tmp/stubs:$PATH" RUNS=1 DAEMONS=bird \
    "$fake/bench/scale/matrix/rerun.sh" --smoke "$tmp/interrupted" >"$tmp/log" 2>&1 || {
    cat "$tmp/log" >&2
    exit 1
}
[ "$(grep -c '^leg ' "$STUB_LOG")" = 2 ]
find "$tmp/interrupted/set-aside" -maxdepth 1 -type d -name 'matrix-s2-r1-bird.*' | grep -q .
# Another set of legs, input, limit, build or source is another campaign.
refused manifest.txt "$tmp/run" RUNS=1
refused manifest.txt "$tmp/run" RUSTBGPD_WORKER_THREADS=4
refused manifest.txt "$tmp/run" DAEMONS=bird
refused 'duplicate daemon: bird' "$tmp/dup" DAEMONS='bird bird'
refused manifest.txt "$tmp/run" GEN_MRT=1
refused manifest.txt "$tmp/run" RELOADSTALL_GTSM=1
refused manifest.txt "$tmp/run" RSS_LIMIT_GIB=1000
# The worker-thread setting is part of the campaign.
stub_kit "$tmp/threads" RUSTBGPD_WORKER_THREADS=4 || { cat "$tmp/log" >&2; exit 1; }
grep -Fq 'worker_threads=4' "$tmp/threads/manifest.txt"
: >"$STUB_LOG"
stub_kit "$tmp/threads" RUSTBGPD_WORKER_THREADS=4
if grep -Eq '^(build|leg) ' "$STUB_LOG"; then exit 1; fi
refused manifest.txt "$tmp/threads" RUSTBGPD_WORKER_THREADS=8
refused builds.txt "$tmp/run" STUB_IMAGE=sha256:two
echo two >"$fake/target/scale/reloadstall"
refused builds.txt "$tmp/run"
echo one >"$fake/target/scale/reloadstall"
echo '# edit' >>"$fake/bench/scale/headline/summarize.py"
refused manifest.txt "$tmp/run"
git -C "$fake" checkout -q .
touch "$fake/untracked"
refused manifest.txt "$tmp/run"
rm "$fake/untracked"
# An edit during a run stops it before the next leg.
rc=0
stub_kit "$tmp/edited" STUB_EDIT=1 || rc=$?
[ "$rc" = 2 ]
[ "$(grep -c '^leg ' "$STUB_LOG")" = 1 ]

# Run the real driver directly in the stub checkout. The native daemon,
# sampler and harness all sleep until stopped. Docker records detached state.
scale=$fake/bench/scale
mkdir -p "$scale/reloadstall"
cp "$root"/bench/scale/{host-quiet,provenance,cgroup-memory}.sh "$scale/"
cp "$root"/bench/scale/matrix/{run-matrix.sh,verify-provenance.py} "$scale/matrix/"
touch "$scale"/reloadstall/gen-{,bird-,obgpd-,gobgp-}scenario.py
for stub in "$fake/target/release/rustbgpd" "$fake/target/scale/reloadstall" "$scale/matrix/rss-sampler.sh"; do
    cat >"$stub" <<'EOF'
#!/bin/sh
echo $$ >"$ARTIFACTS_DIR/${0##*/}.pid"
exec sleep 90
EOF
    chmod +x "$stub"
done
printf '#!/bin/sh\nexit 1\n' >"$tmp/stubs/systemd-run"
chmod +x "$tmp/stubs/systemd-run"
printf 'rustc stub\nhost: stub\nrelease: stub\n' >"$tmp/memento"
cat >"$tmp/stubs/docker" <<'EOF'
#!/bin/sh
case $1 in
    image) printf 'sha256:%064d\n' 0 ;;
    run)
        [ "$5 $6 $7" = "--network=host --ulimit nofile=65536:65536" ] || exit 1
        case $4 in
            *-bird) [ "${10} ${11} ${12}" = "sha256:$(printf '%064d' 0) bird -f" ] || exit 1 ;;
        esac
        touch "$ARTIFACTS_DIR/$4.running"
        if [ -n "${FAIL_RUN:-}" ]; then
            touch "$ARTIFACTS_DIR/lost-reply"
            exit 1
        fi ;;
    inspect) echo "$CONTAINER_PID" ;;
    rm) rm -f "$ARTIFACTS_DIR/$3.running" ;;
    *) exit 1 ;;
esac
EOF
PATH="$tmp/stubs:$PATH" python3 - "$tmp" "$scale/matrix/run-matrix.sh" <<'PY'
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

tmp, driver = map(Path, sys.argv[1:])
for cell, sig in (("rustbgpd", signal.SIGINT), ("bird", signal.SIGTERM),
                  ("openbgpd", signal.SIGINT), ("gobgp", signal.SIGINT)):
    out = tmp / cell
    prefix = f"mx-{os.getpid()}"
    name = "obgpd" if cell == "openbgpd" else cell
    state = out / f"{prefix}-{name}.running"
    with subprocess.Popen(["sleep", "90"]) as external:
        env = dict(os.environ, MATRIX_SMOKE="1", MATRIX_NAME_PREFIX=prefix,
                   ARTIFACTS_DIR=str(out), RUSTBGPD_TOOLCHAIN_MEMENTO=str(tmp / "memento"),
                   CONTAINER_PID=str(external.pid), COMPETITOR_GENERATION="rerun")
        runner = subprocess.Popen(["env", "--default-signal=INT", "bash", driver, cell],
                                  env=env, start_new_session=True)
        try:
            children = [out / "reloadstall.pid", out / "rss-sampler.sh.pid"]
            if cell == "rustbgpd":
                children.append(out / "rustbgpd.pid")
            deadline = time.monotonic() + 15
            while not all(p.exists() and p.stat().st_size for p in children):
                assert runner.poll() is None and time.monotonic() < deadline, cell
                time.sleep(.05)
            if cell != "rustbgpd":
                assert state.exists()
            if sig == signal.SIGINT:
                os.killpg(runner.pid, sig)  # Ctrl-C reaches the foreground group.
            else:
                runner.send_signal(sig)  # A supervisor may signal only the driver.
            status = runner.wait(timeout=15)
            assert not state.exists() and external.poll() is None, state
            for pid in children:
                assert not Path(f"/proc/{int(pid.read_text())}").exists(), pid
            assert status == 128 + sig, status
        finally:
            try:
                os.killpg(runner.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            external.kill()
            external.wait(timeout=5)
            runner.wait(timeout=5)
            shutil.rmtree(f"/tmp/{prefix}-{cell}", ignore_errors=True)

# A detached run can start the container and lose the reply.
out = tmp / "failed-start"
try:
    subprocess.run(["bash", driver, "bird"], check=True, timeout=10,
                   env=dict(env, ARTIFACTS_DIR=str(out), FAIL_RUN="1"))
    assert (out / "lost-reply").exists()
    assert (out / "bird/status").read_text().startswith("fail rc=1 ")
    assert not (out / f"{prefix}-bird.running").exists()
finally:
    shutil.rmtree(f"/tmp/{prefix}-bird", ignore_errors=True)
PY
echo 'matrix rerun kit: ok'
