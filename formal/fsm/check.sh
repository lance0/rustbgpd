#!/usr/bin/env bash
# Run from the workspace root. Never run a downloaded jar before checking it.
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
cp formal/fsm/Session.{cfg,tla} "$work/"
run_tlc() {
    (cd "$work" && timeout 60s java -Xmx512m -XX:+UseParallelGC -cp "$jar" \
        tlc2.TLC -workers 1 -cleanup -config Session.cfg Session) >"$work/$1.log" 2>&1
}
run_tlc model || { cat "$work/model.log"; exit 1; }
grep -E 'Model checking completed|states generated|Finished in' "$work/model.log"
sed -n 's/^"FSM \(.*\)"$/\1/p' "$work/model.log" | LC_ALL=C sort -u >"$work/edges"
FSM_VECTORS="$work/edges" cargo test --locked -p rustbgpd-fsm --lib -- --ignored --exact model::replay_tlc_edges | tee "$work/replay.log"
grep -q '^test result: ok. 1 passed;' "$work/replay.log"

# Each edit targets a fresh copy. A parse error, timeout or unrelated
# violation is not a counterexample to the named invariant.
reject() {
    local status=0
    sed "$3" formal/fsm/Session.tla >"$work/Session.tla"
    run_tlc "$1" || status=$?
    # TLC 1.7.4 returns 12 for a safety violation. A timeout can happen
    # after the diagnostic, while TLC is still writing the trace.
    if [[ $status != 12 ]] || ! grep -Fxq "Error: Invariant $2 is violated." "$work/$1.log"; then
        cat "$work/$1.log"
        echo "$1: expected $2 counterexample (exit 12), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $1 ($2)"
}
# Before FSM 0.15.0 a TCP loss could leave ConnectRetry armed in Idle.
reject leaked-retry Released '/p = "idle" -> Teardown/s/$/ \\o (IF e = "loss" THEN <<"+R">> ELSE <<>>)/'
reject early-update Handshake '/s.phase = "open_confirm" /s/e = "keepalive"/e \\in {"keepalive", "update"}/'
reject missing-open Handshake 's/<<"-R", "open", "+H"/<<"-R", "+H"/'
reject missing-keepalive Handshake 's/<<"keepalive">> \\o (IF e = "zero"/(IF e = "zero"/'
reject missing-close Released 's/<<"close", "change">>/<<"change">>/'
reject no-promotion CandidateHeld '/^Promote ==/s/{"idle", "connect", "active"}/{"idle"}/'
reject early-send CandidateHeld 's/IF candidate \//IF FALSE \//'
reject keep-both OneWinner 's/IF i # keep THEN Idle/IF i # keep THEN conn[i]/'
reject miss-open-sent OneWinner '/^Collision ==/s/\\in Live$/\\in (Live \\ {"open_sent"})/'
reject miss-open-confirm OneWinner '/^Collision ==/s/\\in Live$/\\in (Live \\ {"open_confirm"})/'
