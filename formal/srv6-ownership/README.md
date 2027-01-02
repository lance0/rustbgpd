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
| Generation | One table and device moving between disjoint SID generations. Receipt before add, readback, VPN replacement, RIB acknowledgement, grace, one old generation, undo, serialized edits, loss of the published generation, a former one that cannot be removed, crash orphan cleanup. |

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

`Generation` overlaps two disjoint SID generations on one table, device and
source address. Each new SID receipt is durable before its add and every new
SID is read back before the VPN key is replaced in place. The old generation
stays installed until the RIB acknowledges the replacement and grace has
elapsed; a slow acknowledgement is not hidden by an expired timer. There is
at most one old generation. A newer edit abandons an uncommitted candidate;
otherwise it waits until grace has ended. An undo does not wait: the old
generation is complete, so it is published again and the other one retires.
A generation without users is former and is removed on its own. One that
cannot be removed (`jam`) delays only an edit that needs its addresses. A
published generation whose routes vanish is withdrawn and gives way to the
candidate. `inuse` records which old generation still needs its routes,
independently of what the owner releases. The model does not cover an edit
that gives an old address another behavior, which ends grace early, or an
outside deletion of an old SID, which the owner adds again until the RIB has
acknowledged the replacement. After a crash, receipts can name two
interfaces of one table. Imports start on the new one only after the old
ones have gone, so the one that matches a kernel row owns the book. The
receipt format does not change. A crash loses publication, timer and
readback state while receipts and kernel rows survive; startup drains every non-desired row
through the existing orphan cleanup before recovering and publishing the
desired generation. `Settles` assumes fair work and finitely many edits and
crashes.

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
tunnel; `Authorized` records any such write. In `Generation`,
`receipt-before-add` and `readback` fail `KernelReceipt` and
`PublishedVerified`; `ack-before-delete` and `grace-before-delete` fail
`OldKeptUntilSafe`; `one-old` fails `AtMostOneOld`; `serialize` fails
`KnownSids`; `free-address` fails `PublishedVerified`; `lost-gives-way` and
`former-holds-only-itself` fail `NothingStuck`. The source inventory is in
`functions.txt`.

A future planned restart could freeze `plan` and `rows` in `Edge`, then use
`phase` to distinguish a committed handoff from ordinary shutdown. Neither
step nor any assertion about a forwarding flag is modeled here.
