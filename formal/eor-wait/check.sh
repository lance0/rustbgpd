#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/eor-wait/EorWait
# shellcheck source=formal/tlc.sh
source formal/tlc.sh
cases=crates/rib/src/manager/tests/eor_sources/model_cases.txt
formal/eor-wait/cases.sh | cmp - "$cases" || {
    echo "$cases is not current: write it with formal/eor-wait/cases.sh" >&2
    exit 1
}

for run in roster overlap families refresh mutual host rule; do
    echo "End-of-RIB wait: $run"
    sed "s/Run = .*/Run = \"$run\"/" "$model.cfg" >"$work/$module.cfg"
    check_model 120s 2
done

control() {
    reject "$1-$2" "$3" "/^CONSTANT /{s/Run = .*/Run = \"$1\"/;s/Omit = .*/Omit = \"$2\"/;}"
}
control roster old RoutesFirst
control roster listed RoutesFirst
control overlap listed RoutesFirst
control families partly RoutesFirst
control roster survivor RoutesFirst
control roster released RoutesFirst
control roster freeze SelectionResumes
control roster cutoff RoutesFirst
control families data RoutesFirst
control families reload StartupWait
control refresh dirty RefreshProgress
control overlap repeat Once
control roster timeout Eventually
control mutual cycle NoCycle
control mutual receiver NoCycle
control host carry RemovedGone
control rule carry RemovedGone

model=formal/eor-wait/EorFlowSpec
module=${model##*/}
cp "$model".{cfg,tla} "$work/"
for run in flowspec deleted-rule mutual-flowspec; do
    echo "End-of-RIB wait: $run"
    sed "s/Run = .*/Run = \"$run\"/" "$model.cfg" >"$work/$module.cfg"
    check_model 120s 2
done
control flowspec fs-unicast RoutesFirst
control flowspec fs-val RoutesFirst
control flowspec fs-grace RoutesFirst
control flowspec wake-sel Eventually
control flowspec wake-src Eventually
control flowspec wake-val Eventually
control flowspec wake-deadline Eventually
control flowspec timeout Eventually
control deleted-rule fs-kept RemovedGone
control mutual-flowspec cycle NoCycle
control mutual-flowspec receiver NoCycle
control mutual-flowspec fs-receiver NoCycle

sed 's/Omit = "none"/Omit = "sibling"/' "$model.cfg" >"$work/$module.cfg"
status=0
run_tlc sibling || status=$?
if [[ $status != 13 ]] || ! grep -Fxq 'Error: Action property SiblingGate is violated.' "$work/sibling.log"; then
    cat "$work/sibling.log"
    exit 1
fi
echo 'Counterexample: sibling (SiblingGate)'
