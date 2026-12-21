#!/usr/bin/env bash
# Run from the workspace root. Check all jobs even if one verdict changes.
set -euo pipefail
version=1.7.4
sha=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
cache=${XDG_DATA_HOME:-$HOME/.local/share}/rustbgpd
jar=${TLA2TOOLS_JAR:-$cache/tla2tools-$version.jar}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [[ ! -f $jar && -z ${TLA2TOOLS_JAR:-} ]]; then
    mkdir -p "$cache"
    curl -fsSL "https://github.com/tlaplus/tlaplus/releases/download/v$version/tla2tools.jar" -o "$work/tools.jar"
    echo "$sha  $work/tools.jar" | sha256sum --check
    mv "$work/tools.jar" "$jar"
fi
echo "$sha  $jar" | sha256sum --check
jar=$(realpath "$jar")
src=$PWD/formal/paced-work
cp "$src"/{PacedWork,Progress}.{cfg,tla} "$work/"
cd "$work"
run_tlc() {
    timeout 90s java -Xmx512m -XX:+UseParallelGC -cp "$jar" tlc2.TLC \
        -workers 1 -cleanup -config "$1.cfg" "$2" >"$1.log" 2>&1
}
check() {
    local status=0
    run_tlc "$@" || status=$?
    if (( status )); then
        cat "$1.log"
        echo "FAIL: $1 (TLC exit $status)"
        failed=1
    else
        echo "PASS: $1"
        grep 'states generated' "$1.log"
    fi
}
reject() {
    local status=0
    sed "$2" "$src/PacedWork.tla" >PacedWork.tla
    cp PacedWork.cfg "$1.cfg"
    run_tlc "$1" PacedWork || status=$?
    if [[ $status != 12 ]] || ! grep -Fxq "Error: Invariant $1 is violated." "$1.log"; then
        cat "$1.log"
        echo "FAIL: expected $1 counterexample (exit 12), got $status"
        failed=1
    else
        echo "Counterexample: $1"
    fi
}
# Progress.cfg has one temporal property, Completes. Require a cycle, not
# just a failed process, and flag an unexpected proof for model review.
expect_cycle() {
    local status=0
    run_tlc "$1" Progress || status=$?
    if [[ $status != 13 ]] ||
        ! grep -Fxq 'Error: Temporal properties were violated.' "$1.log" ||
        ! grep -Eq '^Back to state [0-9]+:' "$1.log"; then
        cat "$1.log"
        echo "FAIL: expected $1 Completes cycle (exit 13), got $status"
        failed=1
    else
        echo "Known counterexample: $1 (Completes)"
    fi
}
failed=0
check PacedWork PacedWork
reject DirtyAge 's/^Redirect(n) == .*/Redirect(n) == 1/'
reject Classified 's/^      \[\] j = "replay" -> {"refresh"}/      [] j = "replay" -> {}/'
reject FallbackRecorded 's/Note(\(\[s EXCEPT !\.phase = "whole".*\]\),why)/\1/'
cp "$src/PacedWork.tla" .
for job in first replay pcb reload departure; do
    cp Progress.cfg "$job.cfg"
    echo "CONSTANT Focus = \"$job\"" >>"$job.cfg"
    case "$job" in
        first|replay|pcb) expect_cycle "$job" ;;
        reload|departure) check "$job" Progress ;;
    esac
done
exit "$failed"
