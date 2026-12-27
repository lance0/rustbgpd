#!/usr/bin/env bash
# Run from the workspace root.
set -euo pipefail
model=formal/evpn-port-blocks/Ports
# shellcheck source=formal/tlc.sh
source formal/tlc.sh
whole='/^CONSTANT Kind/s/flood/whole/'
for kind in flood whole; do
    echo "Block kind $kind:"
    sed "/^CONSTANT Kind/s/flood/$kind/" "$model.cfg" >"$work/Ports.cfg"
    check_model 600s 2
    for action in Read 'Write answered' 'Write lost' 'Write vanished' 'Write held' Stop \
        'Restore answered' 'Restore lost' Crash Start Role Move Recreate Other; do
        grep -Fq "\"REACHED $action\"" "$work/model.log" || { echo "$action is never reached" >&2; exit 1; }
    done
done

# Past bugs. A port that moved to another bridge was opened there, in a pass
# or at a clean stop.
elsewhere='s/sn.at = r.at/Shown(sn)/'
reject moved-flood OnlyOurs "$elsewhere"
reject moved-whole OnlyOurs "$whole; $elsewhere"
reject moved-stop OnlyOurs 's/LET r == Forget(m, snap)/LET r == m/'
# A suppressed port that left and rejoined its bridge kept flooding.
reject rejoined Blocks '/^Rewrite(r, sn) ==/{n;s/Kind = "flood"/FALSE/}'
# One refusal was final, also of a write to a port just outside its bridge.
once='s/^SlowRetry(r, sn) == .*/SlowRetry(r, sn) == r/'
reject one-refusal Blocks "$once; s/^CONSTANT Attempts = 2/CONSTANT Attempts = 1/"
# So was a real refusal, although the port had since joined its bridge anew.
reject refused-flood Blocks "$once"
reject refused-whole Blocks "$whole; $once"
# An incomplete link list counted as proof that a port is gone.
reject incomplete Releases 's/IF sn.full \/\\ ~Same(r, sn) THEN Clear/IF ~Same(r, sn) THEN Clear/'
# A trunk that must flood for another VLAN was reported as Ready.
reject split-ready HonestReady 's/sn.want = "split" \\\/ ~Settled/~Settled/'
# An incomplete list ended the report of a known failure.
reject hidden-failure HonestReady 's/unknown \/\\ r.fail/FALSE/'
# Flags that another program set to the right value did not count.
reject others-flags ReadySettles 's/\\\/ r.known = desired/\\\/ FALSE/'
# An incomplete list then started a failure for such a port again.
reject flapping Steady 's/Latest(@, sn)/Latest("none", sn)/'
# Without the port's flags in the list, a failed block was not reported, neither
# at once nor for a segment that returned before the next try.
reject failed-write HonestReady 's/Settled(r, d, .*res)/(IF sn.full \\\/ sn.flags THEN & ELSE TRUE)/'
reject failed-before HonestReady 's/Settled(r, d, .*res)/(IF sn.full \\\/ sn.flags \\\/ res # "held" THEN & ELSE TRUE)/'
# The next read was planned before the failure was recorded.
reject late-read ReadSoon '/^Soon(/s/after.fail/before.fail/'
# A port outside any segment stayed blocked after a restart.
reject restart Opens 's/IF r.conf # d \\\//IF (r.conf # d \/\\ ~(r.conf = "none" \/\\ d = "open")) \\\//'

# Made-up faults.
# The planner cannot grant itself permission to change a different bridge.
reject foreign-plan OnlyOurs '/^Desired(sn) ==/{n;s/sn.at = Foreign/FALSE/;}'
# Whole port, a block without a reply: the older entry stays, with its old
# bridge and state.
reject lost-block Releases "$whole; "'s/old == IF res = "lost" THEN .*/old == prior/'
reject lost-is-done Releases 's/\[\] OTHER -> "lost"$/[] OTHER -> "yes"/'
reject stop-from-memory OnlyOurs 's/sent == \/\\ snap.full \/\\ (/sent == \/\\ (/'
reject stop-forgets-lost CleanStop 's/(r.conf = "block" \\\/ r.unc)/(r.conf = "block")/'
reject failure-stays ReadySettles 's/unknown \/\\ r.fail/r.fail/'
reject hidden-starts Steady 's/\\\/ unknown \/\\ r.fail/\\\/ unknown \/\\ (r.fail \\\/ ~Shown(sn))/'
# The same, but only while a write is without a reply.
reject hidden-lost Steady 's/\\\/ unknown \/\\ r.fail/\\\/ unknown \/\\ (r.fail \\\/ (r.unc \/\\ ~Shown(sn)))/'

# Not a fault: the documented window between the last read and the write.
reject allowed-window NoWindow 's/^INVARIANT OnlyOurs/INVARIANT NoWindow/'
