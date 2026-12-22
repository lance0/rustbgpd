#!/usr/bin/env bash
# Run from the workspace root. ASPA_SEED selects another set of cases.
set -euo pipefail
seed=${ASPA_SEED:-1}
cases=30000
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
PATH=$PATH:$HOME/.elan/bin
command -v lake >/dev/null || {
    echo "lake is required: install elan, https://github.com/leanprover/elan" >&2
    exit 127
}
# From the project directory, so elan reads its pinned toolchain.
# A warning fails the build, which includes any use of `sorry`.
(cd formal/aspa && lake build --wfail && lake env lean Axioms.lean) | tee "$work/proofs.log"
[[ $(grep -c 'axioms' "$work/proofs.log") == $(grep -c '^#print axioms' formal/aspa/Axioms.lean) ]]
axiom='(propext|Classical\.choice|Quot\.sound)'
if grep 'depends on axioms' "$work/proofs.log" |
    grep -vE "axioms: \[$axiom(, $axiom)*\]\$"; then
    echo "unexpected axiom" >&2
    exit 1
fi

vectors() {
    formal/aspa/.lake/build/bin/vectors "$seed" "$@" >"$work/cases"
}
replay() {
    ASPA_VECTORS="$work/cases" cargo test --locked -p rustbgpd-rpki --test aspa_model -- \
        --ignored --exact replay_lean_cases --nocapture >"$work/replay.log" 2>&1
}
vectors "$cases"
replay || { cat "$work/replay.log"; exit 1; }
grep -E 'checked|^test result' "$work/replay.log"
grep -q "^checked $cases cases" "$work/replay.log"
grep -q '^test result: ok. 1 passed;' "$work/replay.log"

# Each class must hold at least 1% of the cases, so that none is empty.
echo "Cases for each verdict, and pairs of neighboring ASes for each outcome:"
awk -v least=$((cases / 100)) '
    {
        reason = ""
        if ($7 == "invalid")
            reason = $8 != "-" ? " by the ramps" : $3 == "-" ? " (empty path)" : $3 ~ /set/ ? " (AS_SET)" : " (neighbor AS)"
        n[$6 " " $7 reason]++
        count = $5 == "-" ? 0 : split($5, pair, ",")
        for (i = 1; i <= count; i++)
            pairs[$6 " " (i % 2 ? "up " : "down ") substr(pair[i], length(pair[i]))]++
    }
    END {
        for (d = 1; d <= 2; d++) {
            direction = d == 1 ? "upstream" : "downstream"
            split("valid,unknown,invalid by the ramps,invalid (empty path),invalid (AS_SET),invalid (neighbor AS)", class, ",")
            for (c = 1; c <= 6; c++) {
                key = direction " " class[c]
                printf "  %-34s %6d\n", key, n[key]
                if (n[key] < (c <= 3 ? least : 1)) bad = 1
            }
            split("up P,up N,up U,down P,down N,down U", class, ",")
            for (c = 1; c <= 6; c++) {
                key = direction " " class[c]
                printf "  %-34s %6d\n", key, pairs[key]
                if (pairs[key] < least) bad = 1
            }
        }
        exit bad
    }' "$work/cases" || { echo "a class is too small" >&2; exit 1; }

# A changed spec must disagree with Rust in the listed directions. A replay
# that stops for another reason is not a detected difference.
reject() {
    local mutation=$1 direction
    shift
    vectors 10000 "$mutation"
    if replay || ! grep -q 'the Rust verdict differs from the Lean spec' "$work/replay.log"; then
        cat "$work/replay.log"
        echo "$mutation: expected a difference" >&2
        exit 1
    fi
    for direction in "$@"; do
        grep -q "^checked .*\"$direction\": [1-9]" "$work/replay.log" || {
            cat "$work/replay.log"
            echo "$mutation: no difference in $direction cases" >&2
            exit 1
        }
    done
    echo "Rejected: $mutation ($(sed -n 's/^checked .*differed {\(.*\)}$/\1/p' "$work/replay.log" | tr -d '"'))"
}
# Behavior of earlier versions of rustbgpd.
reject upstream-only downstream
reject unset-skips-neighbor-check upstream
reject empty-valid {up,down}stream
# Other changes.
reject rs-client-checks-neighbor upstream
reject downstream-skips-neighbor-check downstream
for mutation in set-as-sequence no-compression unattested-passes unattested-fails last-hop swapped-hop; do
    reject "$mutation" {up,down}stream
done
for mutation in short-down-ramp strict-sum far-down-ramp; do
    reject "$mutation" downstream
done
