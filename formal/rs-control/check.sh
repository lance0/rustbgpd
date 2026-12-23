#!/usr/bin/env bash
# Run from the workspace root. RS_CONTROL_SEED selects another set of cases.
set -euo pipefail
seed=${RS_CONTROL_SEED:-1}
committed=crates/rib/src/manager/tests/rs_control_vectors.txt
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
PATH=$PATH:$HOME/.elan/bin
command -v lake >/dev/null || {
    echo "lake is required: install elan, https://github.com/leanprover/elan" >&2
    exit 127
}
# From the project directory, so elan reads its pinned toolchain.
# A warning fails the build, which includes any use of `sorry`.
(cd formal/rs-control && lake build --wfail && lake env lean Axioms.lean) | tee "$work/proofs.log"
[[ $(grep -c 'axioms' "$work/proofs.log") == $(grep -c '^#print axioms' formal/rs-control/Axioms.lean) ]]
axiom='(propext|Classical\.choice|Quot\.sound)'
if grep 'depends on axioms' "$work/proofs.log" |
    grep -vE "axioms: \[$axiom(, $axiom)*\]\$"; then
    echo "unexpected axiom" >&2
    exit 1
fi

vectors() {
    formal/rs-control/.lake/build/bin/vectors "$@"
}
vectors 1 272 >"$work/committed"
cmp "$work/committed" "$committed" || {
    echo "$committed is not current: write it with 'vectors 1 272'" >&2
    exit 1
}
replay() {
    RS_CONTROL_VECTORS="$work/cases" cargo test --locked -p rustbgpd-rib --lib -- \
        --exact manager::tests::rs_control_model::rust_agrees_with_lean_cases --nocapture \
        >"$work/replay.log" 2>&1
}
vectors "$seed" 100000 >"$work/cases"
replay || { tail -n 40 "$work/replay.log"; exit 1; }
grep '^checked .* cases, differed 0$' "$work/replay.log"
grep -q '^test result: ok. 1 passed;' "$work/replay.log"

# Each class must have cases, so that none is tested by accident only.
awk '
    function has(list, tag) { return index("," list ",", "," tag ",") }
    {
        on = $1; rs = $2; peer = $3; low = peer % 65536
        n[on ? "sent with " $9 " prepends" : "session with the feature off"]++
        if (!on) next
        none = has($4, "0:" rs) || has($5, rs ":0:0")
        deny = has($4, "0:" peer) || has($5, rs ":0:" peer)
        allow = has($4, rs ":" peer) || has($5, rs ":1:" peer)
        if (none && allow && !deny) n["nobody except this client"]++
        if (deny && allow) n["announce and do not announce"]++
        if (none && $4 != "-" && $5 != "-") n["announce to no one, both forms present"]++
        if (peer > 65535 && has($4, "0:" low)) n["low 16 bits of a 4-byte client"]++
        if (rs > 65535 && has($4, "0:" rs % 65536)) n["low 16 bits of a 4-byte route server"]++
        if (rs > 65535 && peer < 65536 && has($4, "0:" peer)) n["0:PEER with a 4-byte route server"]++
        if (has($4, "0:0") || has($5, rs ":1:0")) n["target AS 0"]++
        if (rs == 65535 || peer == 65535) n["AS 65535"]++
        if (rs == peer) n["client in the AS of the route server"]++
        if ($6 == "-" && $9 ~ /^[1-3]$/) n["prepend to an empty path"]++
        if ($4 != $7 || $5 != $8) n["tags changed by export policy"]++
        count = split($4, tag, ",")
        for (i = 1; i <= count; i++) for (j = 1; j < i; j++) if (tag[i] == tag[j]) { n["duplicate community"]++; next }
    }
    END {
        for (class in n) printf "  %-42s %6d\n", class, n[class]
        # 5 verdicts and 13 more classes.
        classes = 0
        for (class in n) if (n[class] >= 100) classes++
        exit classes != 18
    }' "$work/cases" >"$work/classes" || { cat "$work/classes"; echo "a class is too small" >&2; exit 1; }
LC_ALL=C sort "$work/classes" | sed 's/sent with x prepends/not sent            /'

# A changed spec must disagree with Rust. A replay that stops for another reason
# is not a detected difference.
for mutation in announce-wins truncated-client truncated-route-server \
    standard-needs-2-byte-route-server largest-count staged-tags-decide tags-stay ignore-off; do
    vectors "$seed" 10000 "$mutation" >"$work/cases"
    if replay || ! grep -q 'Rust differs from the Lean spec' "$work/replay.log"; then
        tail -n 40 "$work/replay.log"
        echo "$mutation: expected a difference" >&2
        exit 1
    fi
    echo "Rejected: $mutation ($(sed -n 's/^checked //p' "$work/replay.log"))"
done
