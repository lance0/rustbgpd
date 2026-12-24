# shellcheck shell=bash
# Shared by the formal/*/check.sh scripts, which run from the workspace root
# with `set -euo pipefail`. Set `model` to a path without its extension, such
# as formal/fsm/Session, then source this file.
# Never run a downloaded jar before checking it.
version=1.7.4
sha=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
cache=${XDG_DATA_HOME:-$HOME/.local/share}/rustbgpd
jar=${TLA2TOOLS_JAR:-$cache/tla2tools-$version.jar}
# shellcheck disable=SC2154 # Set by the sourcing script.
module=${model##*/}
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
cp "$model".{cfg,tla} "$work/"

# run_tlc LOG [TIMEOUT [WORKERS [OPTION...]]]. TLC unpacks its standard modules
# into the Java temporary directory, so concurrent runs must not share one.
run_tlc() {
    (cd "$work" && timeout "${TLC_TIMEOUT:-${2:-60s}}" java -Djava.io.tmpdir="$work" -Xmx"${TLC_HEAP:-512m}" -XX:+UseParallelGC -XX:ParallelGCThreads=2 \
        -cp "$jar" tlc2.TLC -workers "${3:-1}" -cleanup -config "$module.cfg" "${@:4}" "$module") >"$work/$1.log" 2>&1
}
# shellcheck disable=SC2120
# check_model [TIMEOUT [WORKERS]]
check_model() {
    run_tlc model "$@" || { cat "$work/model.log"; exit 1; }
    grep -E 'Model checking completed|states generated, .* 0 states left|Finished in' "$work/model.log"
}
# reject NAME INVARIANT SED: each edit targets a fresh copy of the module and
# its configuration. A parse error, timeout or unrelated violation is not a
# counterexample to the named invariant. Only that invariant is checked, so
# another one cannot hide it by failing first.
reject() {
    local status=0
    for ext in cfg tla; do sed "$3" "$model.$ext" >"$work/$module.$ext"; done
    sed -i "/^INVARIANT /{/ $2\$/!d}" "$work/$module.cfg"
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
