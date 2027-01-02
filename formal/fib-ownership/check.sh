#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
dir=formal/fib-ownership
model=$dir/FibTables
# shellcheck source=formal/tlc.sh
source formal/tlc.sh

# Two TLC runs at a time. Job control gives each its own process group, so an
# interrupted recipe stops them.
set -m
stop() {
    for job in $(jobs -rp); do kill -- "-$job" || true; done
    rm -rf "$work"
}
trap stop EXIT
pids=()
start() {
    while (($(jobs -rp | wc -l) >= 2)); do wait -n || true; done
    "$@" &
    pids+=($!)
}

# run_tlc NAME MODULE CFG-EDIT, in a directory of its own.
run_tlc() {
    mkdir "$work/$1"
    sed "$3" "$dir/$2.cfg" >"$work/$1/$2.cfg"
    cp "$dir/$2.tla" "$work/$1/"
    if [[ $2 == Capacity ]]; then cp "$model.tla" "$work/$1/"; fi
    (cd "$work/$1" && timeout --foreground "${TLC_TIMEOUT:-300s}" java -Djava.io.tmpdir="$work/$1" -Xmx1g -XX:+UseParallelGC \
        -XX:ParallelGCThreads=2 -cp "$jar" tlc2.TLC -workers 4 -cleanup -config "$2.cfg" "$2") >"$work/$1/log" 2>&1
}
# accept NAME MODULE CFG-EDIT [ACTION...] fails if an ACTION is never taken.
accept() {
    local log=$work/$1/log
    run_tlc "$1" "$2" "$3" || { cat "$log"; echo "$1: failed" >&2; exit 1; }
    for action in "${@:4}"; do
        grep -Fq "\"REACHED $action\"" "$log" || { echo "$1: $action is never reached" >&2; exit 1; }
    done
    echo "Passed: $1, $(grep -Eo '[0-9]+ distinct states' "$log" | tail -1), $(grep -Eo 'Finished in .* at' "$log")"
}
# reject NAME MODULE PROPERTY RULE [CFG-EDIT] removes the rule and checks only
# that property. A parse error, timeout or other violation is not a
# counterexample. TLC 1.8.0 returns 12 for an invariant.
reject() {
    local status=0 log=$work/$1/log
    run_tlc "$1" "$2" "/^INVARIANT/{/ $3\$/!d};${5-};s/Dropped = {}/Dropped = {\"$4\"}/" || status=$?
    if [[ $status != 12 ]] || ! grep -Fxq "Error: Invariant $3 is violated." "$log"; then
        cat "$log"
        echo "$1: expected $3 counterexample (exit 12), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $1 ($3)"
}

settles='/^INVARIANT/d;s/^CHECK_DEADLOCK/PROPERTY Settles\n&/'
all='s/"edit"}/"edit", "skip", "defer"}/'
events() { echo "s/Budget = 3/Budget = 5/;s/Events = .*/Events = {$1}/"; }
# Restart cases choose their own budget and event kinds.
hold_cfg() { echo "s/Budget = 3/Budget = $2/;s/Events = .*/Events = {$1}/"; }

start accept tables FibTables 's/Budget = 3/Budget = 4/' \
    Start Recover Crash NoDump Plan NoSave EndPass Change Reload Edit Applied Rejected Ambiguous Publish Undo \
    Stop Drain Stopped Route Other add replace remove refused lost unsent
start accept tables-incomplete-dumps FibTables "$all" Skip Defer
start accept tables-stop-after-skip FibTables "$(events '"route", "other", "stop", "skip", "crash"')" Skip Drain
start accept tables-lost-after-skip FibTables "$(events '"route", "other", "lost", "skip", "crash"')" Skip lost
start accept tables-settle FibTables "$settles"
start accept tables-delta FibTables 's/Events = .*/Events = {"route", "other", "stream"}/' \
    Start Plan EndPass Delta DeltaEnd Invalidate Stream-gap Stream-overrun Stream-alias Stream-drift \
    Other RecoverFull add replace remove
start accept tables-delta-replies FibTables 's/Events = .*/Events = {"route", "refused", "lost", "stream"}/' \
    Start Plan Delta DeltaEnd refused lost unsent RecoverFull
start accept tables-delta-stop FibTables 's/Events = .*/Events = {"route", "stop", "crash", "stream"}/' \
    Start Crash Stop Drain Stopped Delta DeltaEnd
start accept tables-stream-refusal FibTables \
    's/Budget = 3/Budget = 4/;s/Events = .*/Events = {"edit", "route", "refused", "stop", "stream"}/' \
    FullContinues DrainContinues
start accept discards Discards '' \
    Start Crash NoDump Dump Skip NoSave EndPass Reap Stop Drain Stopped Route Other install remove refused lost unsent
start accept discards-settle Discards "$settles"

# Per-route protocol: live and offline edits keep the previous rows and replace
# their protocol, crashes keep prior and attempted values, and foreign rows with
# our protocol number stay foreign.
protocol_cfg() { echo "s/Budget = 3/Budget = $2/;s/Events = .*/Events = {$1}/"; }
start accept tables-protocol-switch FibTables \
    "$(protocol_cfg '"protocol", "route", "change", "crash"' 4)" \
    Start Change ChangeCustom ChangeDefault Crash CrashProtocol CrashProtocolApplied Plan ProtocolOp OnlineProtocolOp \
    add replace remove
start accept tables-protocol-edit FibTables \
    "$(protocol_cfg '"protocol", "route", "crash", "edit"' 3)" \
    Start Crash Edit Reload ReloadCustom Plan OfflineProtocolOp OnlineProtocolOp ProtocolOp replace
start accept tables-protocol-other FibTables \
    "$(protocol_cfg '"protocol", "route", "other", "stop"' 3)" \
    Start Other Route Plan add replace remove Stop Drain Stopped

# The Linux main table: another program's route for the prefix at another
# metric keeps ours out, also while a restart hold would keep it.
start accept tables-main FibTables \
    's/Budget = 3/Budget = 4/;s/Events = .*/Events = {"main", "route", "other", "crash", "stop", "refused", "lost", "no-dump"}/' \
    Start Crash Stop Drain Route Other OtherMetric OtherLeaves Plan add replace remove refused lost
start accept tables-main-restart FibTables \
    "$(hold_cfg '"main", "route", "other", "crash", "eor", "restart"' 4)" \
    Start Crash Route Eor OtherMetric OtherLeaves Plan add remove
start reject main-route-not-withdrawn FibTables Converged yield-in-main \
    "$(hold_cfg '"main", "route", "other"' 2)"

# Restart hold: matching rows survive a crash, withdrawals wait for EOR or
# the absolute limit, demand writes at once, a missing row is not repaired
# without demand, a prepared stop keeps routes, a reboot voids the receipt,
# and an ordinary stop still drains. Focused event sets keep the runs small.
start accept tables-restart-eor FibTables \
    "$(hold_cfg '"route", "crash", "eor", "restart"' 4)" \
    Start Crash Route Plan EndPass Eor add replace remove
start accept tables-restart-limit FibTables \
    "$(hold_cfg '"route", "crash", "limit", "restart"' 5)" \
    Start Crash Route Plan EndPass Expire add replace remove
start accept tables-restart-missing FibTables \
    "$(hold_cfg '"route", "other", "crash", "restart"' 4)" \
    Start Crash Other Route Plan EndPass add remove
start accept tables-restart-stop FibTables \
    "$(hold_cfg '"route", "crash", "stop", "prepare", "restart"' 3)" \
    Start Crash Stop Drain Stopped PreparedStop Plan EndPass
start accept tables-restart-reboot FibTables \
    "$(hold_cfg '"route", "crash", "reboot", "restart"' 3)" \
    Start Crash Reboot Route Plan EndPass
start accept tables-restart-replay-withdraw FibTables \
    "$(hold_cfg '"route", "crash", "restart"' 4)" \
    Start Crash RouteBest Plan EndPass RouteNone RemoveReplayed remove
# A best path that the table rejects waits too, until End-of-RIB or until an
# accepted one has come first.
start accept tables-restart-unprojected FibTables \
    "$(hold_cfg '"route", "crash", "eor", "restart", "project"' 5)" \
    Start Crash RouteUnprojected Plan EndPass Eor RemoveRejected remove
# A table edited before the next start of a prepared restart: its rows are
# found by table id and metric, and withdrawn if the table is gone.
start accept tables-restart-prepared-edit FibTables \
    "$(hold_cfg '"route", "other", "edit", "prepare", "restart"' 4)" \
    Start Recover PreparedStop Edit KeptEdited KeptGone Plan EndPass add replace remove
# A released receipt keeps its original deadline and does not hold an
# unreplayed owned route again after a second crash, even when a conflicting
# alias blocks the withdrawal. Demand or leaving the map still clears it.
start accept tables-restart-released-receipt FibTables \
    "$(hold_cfg '"route", "other", "crash", "eor", "restart", "receipt"' 6)" \
    Start Crash Route Other Eor Plan EndPass BlockedWithdraw RestartReleasedKept
start accept tables-restart-receipt-clear FibTables \
    "$(hold_cfg '"route", "crash", "eor", "restart", "receipt"' 4)" \
    Start Crash Route Eor Plan EndPass add remove ReceiptClearedOnBest ReceiptClearedOnGone

start accept staged-capacity Capacity ""
start reject receipt-as-slot Capacity WithinLimit count-staged
start reject clean-pass-not-counted Capacity WithinLimit count-clean-pass
start reject two-missing-rows-for-one-slot Capacity WithinLimit one-slot-for-each
start reject left-out-row-lends-its-slot Capacity WithinLimit no-lent-slots
start reject old-record-put-back Capacity NoOldRecord repair-only-seen

# Shipped bugs.
start reject table-route-left-out-of-a-dump FibTables RowsRecorded read-again "$all"
start reject table-deleted-unseen FibTables WithdrawShown withdraw-shown "$all"
start reject missing-route-forgotten-at-a-stop FibTables RowsRecorded keep-missed "$all"
start reject missing-route-shown-installed FibTables HonestStatus report-missing "$all"
start reject nexthop-object-claimed FibTables KeepsForeign skip-nexthop-objects "$all"
start reject one-of-two-equal-keys FibTables RowsRecorded keep-equal-keys "$all"
start reject stop-behind-an-open-dump FibTables CleanStop free-the-socket "$all"
start reject table-change-not-finished FibTables RowsRecorded finish-table-change "$all"
start reject removed-family-not-read FibTables RowsRecorded dump-removed-family "$all"
start reject one-edit-drops-every-table FibTables RowsRecorded compare-each-table "$all"
start reject installed-before-recorded FibTables RowsRecorded save-before-install "$all"
start reject discard-left-out-of-a-dump Discards RowsRecorded read-again
start reject discard-released-beside-a-foreign-row Discards RowsRecorded foreign-proves-nothing
start reject discard-deleted-unseen Discards KeepsForeign delete-only-shown
start reject discard-adopted-by-marker-alone Discards KeepsForeign adopt-by-receipt
start reject discard-installed-before-recorded Discards RowsRecorded save-before-install

# Per-route protocol faults.
start reject protocol-diff-ignores-protocol FibTables Converged diff-compares-protocol \
    "$(protocol_cfg '"protocol", "route", "change"' 2)"
start reject protocol-delete-ignores-protocol FibTables KeepsForeign delete-names-protocol \
    "$(protocol_cfg '"protocol", "route", "other"' 3)"
start reject protocol-record-drops-protocol FibTables RowsRecorded receipt-records-protocol \
    "$(protocol_cfg '"protocol", "route", "change"' 2)"
start reject protocol-ahead-drops-attempted FibTables RowsRecorded ahead-records-attempted-protocol \
    "$(protocol_cfg '"protocol", "route", "change"' 2)"
start reject protocol-resolve-wrong FibTables RowsRecorded resolve-matches-protocol \
    "$(protocol_cfg '"protocol", "route", "change", "crash"' 3)"
start reject protocol-stale-delete FibTables RowsRecorded delete-uses-recorded-protocol \
    "$(protocol_cfg '"protocol", "route", "change"' 3)"
start reject protocol-number-claims-row FibTables KeepsForeign record-decides-ownership \
    "$(protocol_cfg '"protocol", "route", "other"' 2)"

# Made-up faults for the other rules.
start reject any-next-hop-deleted FibTables KeepsForeign delete-names-next-hop "$all"
start reject changed-row-kept FibTables HonestStatus release-changed-row "$all"
start reject foreign-row-replaced FibTables KeepsForeign keep-foreign-rows "$all"
start reject lost-reply-believed FibTables Converged lost-reply-is-unknown "$all"
start reject lost-reply-never-settled FibTables RowsRecorded settle-lost-reply "$all"
start reject unsent-install-stays-recorded FibTables KeepsForeign drop-unsent "$(events '"route", "refused", "crash", "other"')"
start reject table-change-without-record FibTables RowsRecorded change-needs-receipt "$(events '"route", "change", "no-save", "crash"')"
start reject missing-leftover-shown-installed Discards HonestStatus report-shown-leftover
start reject wanted-discard-released Discards RowsRecorded install-decides
start reject discard-lost-reply-believed Discards RowsRecorded lost-reply-is-unknown

# Made-up fault: delta writes while the kernel notification proof is broken.
start reject delta-skipped-continuity FibTables Converged skip-continuity "$(events '"route", "stream"')"

# Restart hold faults.
start reject restart-deletes-held FibTables NoHeldRemoval hold-withdrawals \
    "$(hold_cfg '"route", "crash", "restart"' 3)"
start reject restart-repairs-missing FibTables NoHeldRepair hold-keeps-missing \
    "$(hold_cfg '"route", "other", "crash", "restart"' 4)"
start reject restart-extends-deadline FibTables HoldBounded restart-extends-deadline \
    "$(hold_cfg '"route", "crash", "restart"' 4)"
start reject restart-reboot-keeps-receipt FibTables RebootVoids reboot-keeps-receipt \
    "$(hold_cfg '"route", "crash", "reboot", "restart"' 3)"
start reject restart-prepared-stop-drains FibTables PreparedStopKeeps prepared-stop-drains \
    "$(hold_cfg '"route", "prepare", "restart"' 2)"
start reject restart-drain-ignores-hold FibTables CleanStop drain-ignores-hold \
    "$(hold_cfg '"route", "crash", "stop", "restart"' 3)"
start reject restart-hold-blocks-demand FibTables Converged hold-writes-demand \
    "$(hold_cfg '"route", "crash", "restart"' 3)"
start reject restart-replay-withdraw-held FibTables Converged replay-ends-hold \
    "$(hold_cfg '"route", "crash", "restart"' 4)"
start reject restart-rejected-ends-hold FibTables NoHeldRemoval rejected-is-no-answer \
    "$(hold_cfg '"route", "crash", "restart", "project"' 3)"
start reject restart-kept-by-signature FibTables RowsRecorded kept-rows-by-table-id \
    "$(hold_cfg '"route", "edit", "prepare", "restart"' 3)"
start reject restart-receipt-cleared-early FibTables ReleasedKept keep-released-receipt \
    "$(hold_cfg '"route", "other", "crash", "eor", "restart", "receipt"' 5)"

for pid in "${pids[@]}"; do wait "$pid"; done
