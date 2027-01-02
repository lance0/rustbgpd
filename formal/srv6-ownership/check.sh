#!/usr/bin/env bash
# Run from the workspace root. Each mutation starts with the original files.
set -euo pipefail
dir=formal/srv6-ownership
model=$dir/Edge
# shellcheck source=formal/tlc.sh
source formal/tlc.sh

accept() {
    module=$1
    model=$dir/$module
    cp "$model".{cfg,tla} "$work/"
    echo "Checking $module"
    check_model 150 4
    for action in "${@:2}"; do
        grep -Fq "\"REACHED $action\"" "$work/model.log" || {
            echo "$module: missing action $action" >&2; exit 1;
        }
    done
}
seed() {
    reject "$1" "$2" "/^PROPERTY /d;s/Dropped = {}/Dropped = {\"$1\"}/"
}

# A liveness rule: only PROPERTY is checked and must fail.
stall() {
    for ext in cfg tla; do cp "$model.$ext" "$work/"; done
    sed -i "/^INVARIANT /d;/^PROPERTY /{/ $2\$/!d};s/Dropped = {}/Dropped = {\"$1\"}/" "$work/$module.cfg"
    local status=0
    run_tlc "$1" || status=$?
    if [[ $status != 13 ]] || ! grep -Fxq "Error: Temporal property $2 was violated." "$work/$1.log"; then
        cat "$work/$1.log"
        echo "$1: expected $2 counterexample (exit 13), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $1 ($2)"
}

accept Edge Reload Undo Stop Crash OfflineEdit Restart Close Reserve TornReserve Discard AddSid Announce \
    ReserveImport AddImport Withdraw Ack DeleteImport ForgetImport DeleteSid ForgetSid
seed handoff Exclusive
seed readback PublishedOnlyWithSid
seed ack Acknowledged
seed close SessionsClosed
seed imports ClaimsCoverRows
seed complete-first ClaimsCoverRows
stall empty-is-unsent Settles

accept Removal
stall probe-edited RedSafe
stall withdraw-gone RedSafe
# The old early return when release of a previous retirement fails.
stall withdraw-first RedWithdraws
stall independent RedInstalls

accept Sid
seed verify OwnedOnly
seed unresolved IdentityRetained
seed known OwnedOnly
seed exact OwnedOnly
seed confirm-sid SidRecorded

accept Replay
for rule in keep-on-unknown keep-survivor expire-survivor check-source match-binding handle-overrun handle-drift sweep-on-fail; do
    seed "$rule" Converged
done
seed promote-retry NothingStuck
seed unknown-new Authorized
seed forget-expiry ExpiredStaysExpired
seed undo-preserves-expiry ExpiredStaysExpired

accept Receipt Start Recover Crash Other Revoke Prepare Check Exact Missing Mismatch Ambiguous \
    Request ok refused lost add replace delete Settle Retry Landed Unchanged Gone RemoveOnly CleanupStart CleanupSnapshot \
    CleanupRecover CleanupDelete CleanupForget CleanupRetain CleanupDone
for rule in shape-check stamp-shape proof-before-write; do seed "$rule" KeepsForeign; done
for rule in reserve-before-write hold-receipt-until-delete ambiguous-is-error keep-ambiguous-slots lost-not-ok \
    read-after-lost; do
    seed "$rule" RowsRecorded
done
seed named-verify NamedProof
seed confirm-import RowsRecorded
for rule in matchonly-check conflict-retain cleanup-ambiguity; do seed "$rule" RetainsEvidence; done
seed release-after-cleanup-delete CleanComplete
seed matched-only CleanupEnabled

accept Device
seed keep-index Clean
seed stamp NoTakeover
seed recorded-index NothingStuck

accept Generation
seed receipt-before-add KernelReceipt
seed readback PublishedVerified
seed ack-before-delete OldKeptUntilSafe
seed grace-before-delete OldKeptUntilSafe
seed one-old AtMostOneOld
seed serialize KnownSids
seed free-address PublishedVerified
seed lost-gives-way NothingStuck
seed former-holds-only-itself NothingStuck
