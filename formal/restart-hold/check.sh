#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/restart-hold/RestartHold
# shellcheck source=formal/tlc.sh
source formal/tlc.sh

for focus in unicast flow both resend; do
    echo "Restart hold: $focus"
    sed "s/Focus = .*/Focus = \"$focus\"/" "$model.cfg" >"$work/$module.cfg"
    if [[ $focus == resend ]]; then echo 'PROPERTY DebtKept' >>"$work/$module.cfg"; fi
    check_model 180s 2
done

# Offer the marker before the initial table can be released.
reject early-marker MarkerLast 's/~Held(r) \/\\ a.queue = {}/a.queue = {}/'
# Lose the withdrawal for a writer that missed the pre-hold replacement.
reject full-writer RemovedGone 's/Omit = "none"/Omit = "owed"/'
# Keep only unicast across a GR flap.
reject missing-rule RemovedGone 's/Focus = "unicast"/Focus = "flow"/;s/Omit = "none"/Omit = "flow-carry"/'
# Keep outright removals, but forget an unread replacement of either kind.
for focus in unicast flow; do
    reject "unread-$focus" RemovedGone \
        "s/Focus = \"unicast\"/Focus = \"$focus\"/;s/Omit = \"none\"/Omit = \"replacement\"/"
done
# Protect a departed source just because its winner is frozen, or remove a
# learned replacement that the client actually read and the source still offers.
reject frozen-winner RemovedGone 's/Omit = "none"/Omit = "live-check"/'
reject read-rule LearnedKept 's/Focus = "unicast"/Focus = "flow"/;s/Omit = "none"/Omit = "protect"/'
# Drop a learned rule because its source sent it again inside the hold.
reject sent-again LearnedKept 's/Focus = "unicast"/Focus = "flow"/;s/Omit = "none"/Omit = "sent-again"/'
# Forget the selected rule when a second source stops selection again, after a
# collision survivor's refresh had let it resume.
reject second-hold LearnedKept 's/Focus = "unicast"/Focus = "flow"/;s/Omit = "none"/Omit = "again"/'
# A stale carry must not withdraw a rule injected again while disconnected.
reject reinjected InjectedKept '/^Export(r, p, k) ==/{n;s/THEN r.local\[k\]/THEN IF k \\in p.carry THEN "absent" ELSE r.local[k]/;}'
# A missing envelope makes the queue look empty even after release.
reject lost-table MarkerLast 's/!.queue = delta \\cup remove/!.queue = remove/'
# A forced resend that arrived during the hold must wake even on a clean peer.
reject clean-force ForceWoken 's/Focus = "unicast"/Focus = "resend"/;s/Omit = "none"/Omit = "clean-force"/'
# A held change must not mark a clean peer caught up while it owes another family.
reject strand-debt DebtOutlivesHold 's/Focus = "unicast"/Focus = "resend"/;s/Omit = "none"/Omit = "strand-debt"/'
# PrepareRestart: a parameterless small run, sequential with the runs above.
# Keep its work directory and TLC workers to itself.
(
    model=formal/restart-hold/PrepareRestart
    # shellcheck source=formal/tlc.sh
    source formal/tlc.sh
    echo "Prepare restart: marker"
    check_model 60s 1
    # Keep routes without a visible final marker after a late failure.
    reject keep-without-marker LateFailure \
        's/prepared_at_stop \/\\ written \/\\ renewed/prepared_at_stop/'
    # Count a postrename directory-sync error as written, and as renewed.
    reject visible-initial VisibleSuccess \
        's/written == initial \\in Visible/written == initial = "ok"/'
    reject visible-renew VisibleSuccess \
        's/renewed == renew \\in Visible/renewed == renew = "ok"/'
    # A failed check must leave the earlier preparation cleared.
    reject failed-check-keeps-old FailedCheckClears \
        "/^PrepareFail ==/,/^$/s/\\/\\\\ prep' = \"none\"/\\/\\\\ prep' = prep/"
    reject cancel-keeps-old CancelClears \
        "/^Cancel ==/,/^$/s/\\/\\\\ prep' = \"none\"/\\/\\\\ prep' = prep/"
    reject stop-keeps-old StopClears \
        "/^StopSignal ==/,/^$/s/\\/\\\\ prep' = \"none\"/\\/\\\\ prep' = prep/"
    # Shutdown RPC and an expired preparation must not keep routes.
    reject rpc-honors KeptNeedsSignal \
        "s/prepared_at_stop' = FALSE/prepared_at_stop' = (prep = \"prepared\")/"
    reject expired-honors PreparedAtStop \
        "s/prepared_at_stop' = (prep = \"prepared\")/prepared_at_stop' = (prep # \"none\")/"
)
