#!/usr/bin/env bash
# Run from the workspace root. `lean` is the elan launcher, which selects the
# version in lean-toolchain, or that version itself.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp formal/wire/{Contracts.lean,Vectors.lean,lean-toolchain} "$work/"
PATH=$PATH:$HOME/.elan/bin
version=$(sed 's/.*:v//' formal/wire/lean-toolchain)
run_lean() { (cd "$work" && LEAN_PATH=$work timeout 120s lean "$@"); }
run_lean --version | tee "$work/version"
grep -q "version $version," "$work/version"

run_lean -DwarningAsError=true -o Contracts.olean Contracts.lean >"$work/proofs.log" || { cat "$work/proofs.log"; exit 1; }
cat "$work/proofs.log"
# A `sorry` or a new axiom would appear here.
results=$(grep -c '^#print axioms' formal/wire/Contracts.lean)
axiom='(propext|Classical\.choice|Quot\.sound)'
standard="^'Wire\.[A-Za-z_]*' depends on axioms: \[$axiom(, $axiom)*\]$"
[[ $(grep -Ec "$standard" "$work/proofs.log") == "$results" && $(wc -l <"$work/proofs.log") == "$results" ]] ||
    { echo "unexpected axioms or output" >&2; exit 1; }

run_lean -DwarningAsError=true --run Vectors.lean >"$work/vectors"
echo "Vectors: $(wc -l <"$work/vectors"), distinct: $(sort -u "$work/vectors" | wc -l)"
cut -d' ' -f1 "$work/vectors" | sort | uniq -c
WIRE_VECTORS="$work/vectors" cargo test --locked -p rustbgpd-wire --test lean_contracts -- --ignored |
    tee "$work/replay.log"
grep -q '^test result: ok. 1 passed;' "$work/replay.log"

# Each edit breaks the model or a contract in a fresh copy. The first Lean error
# must be in the theorem that covers the edited part.
reject() {
    local line theorem status=0
    sed "$3" formal/wire/Contracts.lean >"$work/Mutant.lean"
    ! cmp -s "$work/Mutant.lean" formal/wire/Contracts.lean || { echo "$1: edit matched nothing" >&2; exit 1; }
    run_lean Mutant.lean >"$work/$1.log" 2>&1 || status=$?
    if [[ $status != 1 ]]; then
        cat "$work/$1.log"
        echo "$1: expected a proof failure (exit 1), got exit $status" >&2
        exit 1
    fi
    line=$(sed -n 's/^Mutant\.lean:\([0-9]*\):[0-9]*: error.*/\1/p' "$work/$1.log" | sort -n | head -1)
    theorem=$(head -n "${line:-0}" "$work/Mutant.lean" | sed -n 's/^theorem \([A-Za-z_]*\).*/\1/p' | tail -1)
    if [[ $theorem != "$2" ]]; then
        cat "$work/$1.log"
        echo "$1: expected an error in $2, got '$theorem'" >&2
        exit 1
    fi
    echo "Rejected: $1 ($2)"
}
# Before 0.29.0 the decoder took wider operands for both components.
reject multi-octet-dscp format_agrees 's/| 11 => some ⟨true, \[1\], 0x3f⟩/| 11 => some ⟨true, [1, 2, 4, 8], BitVec.allOnes 64⟩/'
reject multi-octet-fragment format_agrees 's/| 12 => some ⟨false, \[1\], .*/| 12 => some ⟨false, [1, 2], 0xffff⟩/'
reject dscp-high-bits format_agrees 's/| 11 => some ⟨true, \[1\], 0x3f⟩/| 11 => some ⟨true, [1], 0xff⟩/'
# Without the length, `IsClean` can split the octets differently from `IsPairs`.
reject unclean-split reserved_dscp_bits_unclean '/^structure IsCleanPair/,/^$/{/^  length :/d}'
reject first-and-bit isPair_iff 's/⟨!first \&\& op \&\&\& 0x40/⟨op \&\&\& 0x40/'
reject long-prefix decodePrefix_iff 's/if l.toNat > w ∨ rest.length < n/if rest.length < n/'
reject host-bits netmask_getMsbD 's/(w - len)) - 1#w)$/(w - len - 1)) - 1#w)/'
reject equal-as-count reconstruct_valid 's/if asCount asPath < asCount as4Path/if asCount asPath ≤ asCount as4Path/'
reject lost-confed-suffix discardConfed_eq 's/| \.confed _ :: rest => discardConfed rest/| .confed _ :: _ => []/'
reject aggregator-mismatch reconcile_valid 's/a.asn != asTrans/false/'
