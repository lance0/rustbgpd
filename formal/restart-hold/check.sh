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
