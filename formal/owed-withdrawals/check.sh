#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/owed-withdrawals/OwedWithdrawals
# shellcheck source=formal/tlc.sh
source formal/tlc.sh

for run in moves private siblings reload hold; do
    echo "Owed withdrawals: $run"
    sed "s/Run = .*/Run = \"$run\"/" "$model.cfg" >"$work/$module.cfg"
    check_model 120s 2
done

# The first three restore shipped behavior. Check the settled receiver as
# well as the earlier loss of its withdrawal record on a move.
control() {
    reject "$2" "$3" "/^CONSTANT /{s/Run = .*/Run = \"$1\"/;s/Omit = .*/Omit = \"$2\"/;}"
}
control hold hold HeldRemoval
control moves force CaughtUp
control moves move CaughtUp
control moves move Recorded
control moves force-move CaughtUp
control moves barrier AnswerComplete
control reload repair BuildReady
control reload departure DepartureApplied
control reload premature BuildReady
control moves projection AnswerComplete
control private empty-answer AnswerComplete
control hold early HeldRemoval
control hold learned HeldRemoval
control siblings sibling Recorded
control private overflow Recorded
