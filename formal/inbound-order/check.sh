#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/inbound-order/InboundOrder
source formal/tlc.sh
check_model 90s 2
for action in add drop bulk down up eor refresh send detach restart promote \
    bulk-pass down-pass up-pass eor-pass refresh-pass detach-pass restart-pass promote-pass twice \
    paid-head loaded-head; do
    grep -Fq "\"REACHED $action\"" "$work/model.log" || { echo "$action never reached" >&2; exit 1; }
done

# Check one observable at a time. A final table alone misses a suppressed
# withdrawal, a transient winner, or an UPDATE delivered during a hold.
without() {
    reject "$1" "$2" "s/Omit = \"none\"/Omit = \"$1\"/; s/Depth = 3/Depth = ${3:-2}/"
}
without peer PerPeer
without own-reset Inbound
without overlap History
without reset-table History
without supplier History
without hold History
without departure History
without left Fenced
without paid LaneQuiet 2
without loaded LaneQuiet 2
without headpass HeadPriority 2
without head HeadService 3
without position Position 3
without credit Paid 3
without marker Outbound
without answer Outbound

# The second model: messages that wait beside the queue during a table build.
(
    model=formal/inbound-order/WaitingInput
    source formal/tlc.sh
    check_model 180s 2
    for action in add drop refresh begin end eor down up second \
        refresh-waits down-waits add-passes-request eor-passes-request down-passes-request \
        add-passes-end eor-passes-end refresh-shared; do
        grep -Fq "\"REACHED $action\"" "$work/model.log" || { echo "$action never reached" >&2; exit 1; }
    done
    without() {
        reject "$1" "$2" "s/Omit = \"none\"/Omit = \"$1\"/; s/Depth = 4/Depth = ${3:-3}/"
    }
    without request PerPeer
    without boundary PerPeer
    without return PerPeer
    without writer Answered
    without cohort Answered
    without deferral Release
    without strict Flow
)
