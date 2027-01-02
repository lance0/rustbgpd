#!/usr/bin/env bash
# Run from the workspace root. BESTPATH_SEED selects another set of cases.
set -euo pipefail
seed=${BESTPATH_SEED:-1}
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
(cd formal/bestpath && lake build --wfail && lake env lean Axioms.lean) | tee "$work/proofs.log"
[[ $(grep -c 'axioms' "$work/proofs.log") == $(grep -c '^#print axioms' formal/bestpath/Axioms.lean) ]]
axiom='(propext|Classical\.choice|Quot\.sound)'
if grep 'depends on axioms' "$work/proofs.log" |
    grep -vE "axioms: \[$axiom(, $axiom)*\]\$"; then
    echo "unexpected axiom" >&2
    exit 1
fi

vectors() {
    formal/bestpath/.lake/build/bin/vectors "$seed" "$@" >"$work/cases"
}
replay() {
    BESTPATH_VECTORS="$work/cases" cargo test --locked -p rustbgpd-rib --lib -- \
        --ignored --exact manager::tests::bestpath_model::replay_lean_cases --nocapture \
        >"$work/replay.log" 2>&1
}
vectors "$cases"
replay || { cat "$work/replay.log"; exit 1; }
grep -E 'checked|^test result' "$work/replay.log"
grep -q '^test result: ok. 1 passed;' "$work/replay.log"
echo "Pairs decided by each step (ORR off, ORR on):"
awk '$1 == "pair" { if ($5 == "eq") $6 = "tie"; n[$6, $4]++; code[$6] }
    END { for (c in code) printf "  %-22s %7d %7d\n", c, n[c, 0], n[c, 1] }' "$work/cases" | LC_ALL=C sort

# A changed spec must disagree with Rust on the listed record kinds. A replay
# that stops for another reason is not a detected difference.
reject() {
    local mutation=$1 kind
    shift
    vectors 3000 "$mutation"
    if replay || ! grep -q 'Rust selection differs from the Lean spec' "$work/replay.log"; then
        cat "$work/replay.log"
        echo "$mutation: expected a difference" >&2
        exit 1
    fi
    for kind in "$@"; do
        grep -qE "$kind: checked [0-9]+, differed [1-9]" "$work/replay.log" || {
            cat "$work/replay.log"
            echo "$mutation: no difference in $kind records" >&2
            exit 1
        }
    done
    echo "Rejected: $mutation ($(sed -n 's/^\(.*\): checked .*differed \([1-9][0-9]*\).*/\1 \2/p' "$work/replay.log" | paste -sd, | sed 's/,/, /g'))"
}
# Each exchange of two neighboring decision steps, configured/least-preferred to path ID/handle.
for step in {0..13}; do
    reject "swap:$step" "unicast pair"
done
# The other setting of rank_by_validation.
reject ranking unicast\ {pair,select,update}
# Arrival order in place of the endpoint, path identifier and handle.
reject arrival {unicast,vpn,labeled}\ {pair,select,update}
