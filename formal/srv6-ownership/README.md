# SRv6 ownership

Run `just check-srv6-ownership` from the workspace root. The suite checks
local VPN publication and Linux route ownership, not packet delivery. Each
module explores a separate projection of the same owner. They are not a
single product state space.

| Module | What the check covers |
| --- | --- |
| Edge | Two tables, each with one SID, local VPN key and remote prefix. Reload, table swap, undo, stop, crash, an incomplete SID receipt, offline edits and restart. |
| Removal | A permanent withdrawal, import drain or SID verification failure in blue. Red must still withdraw and release if it stays removed, and start if it stays configured. An edited red must withdraw on loss of its SID or its local prefix while blue is stuck. |
| Device | The VRF device disappears but the import via the underlay survives. Crash after SID deletion, then remove the VRF offline or create it again with another index. |
| Sid | Orphan SID cleanup with missing, offline, conflicting or unreadable kernel state. |
| Receipt | One prefix, two route shapes, a distinguishable competing writer and up to two slots per shape. Lost replies, refusal, ambiguous rows and orphan recovery. |
| Replay | One recovered import, two candidate SIDs and two bindings. Grace expiry, source loss, drift, retry and undo after a partial drain. |

`Edge` starts empty or fully installed. The budget allows three external
events, enough for a reload, crash and offline edit. Writes to the kernel
and changes to durable evidence are separate steps. A crash loses the RIB
and pending replies but not those writes. A withdrawal acknowledgement is
from the local RIB, not a peer. Orderly shutdown waits for session close
before deleting imports or SIDs. A failed read or unconfirmed close can
stall cleanup. `Settles` assumes fair work, eventual answers, stable devices
and a finite number of edits and failures. `Removal` checks progress under a
permanent fault separately, without a budget on edits. New claims wait
only for the previous owner of the same service.

Live device failure differs from planned removal. The owner can delete a
local SID immediately after withdrawal. The last SID **receipt** still has
to identify the interface for import cleanup. `Device` checks this boundary
separately from the ordered drains in `Edge`. A new interface in the table
neither hides nor extends what the recorded index proves. `Replay` tracks an
expired survivor within a running process; a fresh process can start a new
recovery interval. Undo is a new plan, not a copy of old kernel state.
On a new binding the source starts unknown. A matching recovered tunnel can
stay until the first answer, but that state cannot authorize a new tunnel.
An interrupted check on the same binding preserves the previous answer.
A SID that the VRF table hides counts as unreachable in `Replay`. A recovered
import that would hide a SID goes like one whose source was lost.
A SID stays in use as long as a kernel row may have it, so a covering import
waits for that row's removal as it would for a route to its own SID.

A SID receipt without its whole content proves that no add was sent. `Edge`
charges such a failure to the event budget and expects the name to go again.

`Receipt` requires a cleanup step at every stage, including the return
from a clean or retained result. With a proven interface and no matching
stamp, recovery clears the old slots and skips deletion. `Device` and
`Replay` check that work remains possible until settled or blocked on an
operator decision. `Sid` requires eventual cleanup under stable conditions
and weak fairness.

A live request without a reply leaves the process running. `Receipt` keeps
the slots of both rows until a read shows which row exists. A receipt file
that fails its checks stops additions, not the removal of an installed row.

`Receipt` and `Sid` allow a successful first list to omit a live row.
The confirmation represents two further reads. At least one must show
a stable row. If Linux skips it in all three, cleanup can lose its receipt.

The model treats full route shapes and receipt stamps as distinct values.
It assumes intact synchronized writes and a single daemon holding the lock.
It cannot identify an identical external replacement. The competing writer
can change a row between operations, not between final verification and the
kernel request, or during a cleanup snapshot and its deletes. Linux does not
provide atomic compare-and-delete here. The model does not prove scheduling
latency, bound table size in production, or cover torn import slots or host
reboot.

The runner checks the normal configurations with four workers. It then drops
one named guard per run and requires the intended counterexample, including
the TLC exit code. `withdraw-first` restores the failure where retrying a
stuck SID prevented the next withdrawal. `keep-index` loses the identity
needed after a crash. `unknown-new` lets an unknown source authorize a new
tunnel; `Authorized` records any such write. The source inventory is in
`functions.txt`.

A future planned restart could freeze `plan` and `rows` in `Edge`, then use
`phase` to distinguish a committed handoff from ordinary shutdown. Neither
step nor any assertion about a forwarding flag is modeled here.
