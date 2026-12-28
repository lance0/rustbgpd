#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/session-fifo/Fifo
source formal/tlc.sh

# The README classifies every command, and the reads it lists are the ones
# the control head answers.
handle=crates/transport/src/handle.rs
head=crates/transport/src/session/shared_group.rs
# shellcheck disable=SC2016 # Markdown code spans
names='`[A-Z][A-Za-z]+`'
sed -n '/^pub enum PeerCommand {/,/^}/p' "$handle" | grep -oE '^    [A-Z][A-Za-z]+' | tr -d ' ' | sort >"$work/variants"
sed -n '/fn serve_control_head(/,/^    }/p' "$head" | grep -oE 'PeerCommand::[A-Z][A-Za-z]+' | sed 's/.*:://' | sort >"$work/eligible"
sed -n '/^| Class |/,/^$/p' formal/session-fifo/README.md >"$work/table"
grep -oE "$names" "$work/table" | tr -d '\140' | sort | diff "$work/variants" -
grep '^| Eligible' "$work/table" | grep -oE "$names" | tr -d '\140' | sort | diff "$work/eligible" -
echo "Command table matches $(wc -l <"$work/variants") variants"

check_model 300s 2
for action in Step Precheck Postcheck Receive EncodeSlice AdmissionExpires DrainStep DrainReceive \
    EndClose RunHeld TakeLive AdmissionPull AdmissionWake AdmissionEnds ReplayEnds Exited \
    RibSends PeerReads Reconnect Send CallerLeaves; do
    grep -Fq "\"REACHED $action\"" "$work/model.log" || { echo "$action is never reached" >&2; exit 1; }
done
for config in Guards Liveness; do
    cp "formal/session-fifo/$config.cfg" "$work/Fifo.cfg"
    echo "$config:"
    check_model 300s 2
done

# Exercise live and deferred refreshes without adding ticket states to the large runs.
refresh='
    s/^NEXT Next$/NEXT RefreshNext/
    s/^    Callers = .*/    Callers = {"refresh", "replay"}/
    s/^INVARIANT NothingAfterClose$/&\nINVARIANT NoRefreshAfterWithdrawal/
'
sed "$refresh" "$model.cfg" >"$work/Fifo.cfg"
echo "Refresh timeout:"
check_model
reject refresh-after-timeout NoRefreshAfterWithdrawal \
    "$refresh"'/x = "refresh"/s/ \/\\ x \\notin q.gone//'

# Shipped bugs. A shared encode inside a close drain answered reads queued
# behind that close, and a held CloseForGracefulRestart did not end owned work.
# The first fix for the second one stopped for a withdrawn close as well.
reject read-in-close-drain ReadsFollowBarriers 's/IF closing THEN Q ELSE Judged(Poll)/Judged(Poll)/'
reject unlisted-close CloseEndsOwnedWork '/^MustStop(q)/s/Closes/(Closes \\ {"restart"})/'
reject withdrawn-close OnlyCloseEndsOwnedWork '/^MustStop(q)/s/(Closes \\ q.gone)/Closes/'

# Made-up faults for the other rules.
reject read-on-arrival ReadsFollowBarriers \
    's/IF Dropped(q, x) THEN Discard(taken, {x})/IF Servable(q, x) THEN Serve(taken, x)/'
reject live-before-held BarriersInOrder '/^Quiet ==/s/ \/\\ held = <<>>//; /^INVARIANT ReadsFollow/d'
reject send-after-close NothingAfterClose 's/^Emits == .*/Emits == TRUE/'
reject refresh-after-close NothingAfterClose 's/x = "refresh" \/\\ up/x = "refresh"/'

# TLC 1.8.0 returns 13 for a temporal violation. The liveness configuration
# has several properties; each of these runs checks only the named one.
starve() {
    local status=0
    sed "$3" $model.tla >"$work/Fifo.tla"
    { grep -v '^PROPERTY' formal/session-fifo/Liveness.cfg; echo "PROPERTY $2"; } >"$work/Fifo.cfg"
    run_tlc "$1" 300s 2 || status=$?
    if [[ $status != 13 ]] || ! grep -Fxq "Error: Temporal property $2 was violated." "$work/$1.log"; then
        cat "$work/$1.log"
        echo "$1: expected $2 counterexample (exit 13), got exit $status" >&2
        exit 1
    fi
    echo "Counterexample: $1 ($2)"
}
starve unbounded-reads OutboundProgress \
    's/THEN "postcheck" ELSE "loop"/THEN "postcheck" ELSE IF held'"'"' = <<>> THEN "precheck" ELSE "loop"/'
starve no-writer-deadline OutboundProgress '/<<AdmissionExpires>>_vars)/d'
starve no-replay-deadline ControlProgress '/<<AdmissionEnds>>_vars)/d'
starve no-close-deadline WaitsEnd '/<<EndClose>>_vars)/d'
