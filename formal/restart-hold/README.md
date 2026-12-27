# What a client keeps during a planned restart

`just check-restart-hold` runs [RestartHold.tla](RestartHold.tla) with TLC.
It needs Java and uses the [shared runner](../tlc.sh). This is the sending
side of Graceful Restart. The [retention model](../gr/README.md) checks the
receiving side.

A writer accepted a replacement for a blackhole route. Did the client read
it before the connection ended? The RIB cannot tell. The model keeps three
views separate: current candidates, rows admitted to the writer, and rows
the client actually read. An update changes only the named keys. A client
that keeps stale routes on disconnect clears the ones it has not refreshed
when it reads End-of-RIB.

## Histories

Two clients share a unicast key and a FlowSpec key. The first can lose
writer capacity and recover it at any time. The second can drop with a
single unread envelope, keep or discard its routes, then return. It can
flap again before it reads the replay. A read returns credit and runs the
next retry. The first client reads immediately whenever it has capacity.

Selection can stop after both clients have received routes, when a startup
source registers. It can resume while the marker still waits for a collision
survivor's refresh, and stop again for another source. The last waiter or a
timeout releases both. A separate replay grace window can expire before or
after release. It holds the marker but not the table.
The model checks four finite state spaces, with no limit on history length:

- Vary the unicast route, leaving a FlowSpec rule injected throughout.
- Vary the FlowSpec rule, leaving the unicast route injected throughout.
- Vary both injections and their learned backups independently. The same
  lease can expire for both keys in one step. Here the first client reads
  immediately throughout. The second can still block on an unread envelope.
- In `resend`, a clean neighbor requests a forced resend after enrollment
  but before release finishes. The release can finish or a new hold can
  interrupt it. One family can owe rows, with or without a refused send that
  marks the neighbor for a resync, while the other family enters a new hold.
  TLC checks whether those rows can go out without waiting for that hold to
  end.

The first two runs include a learned backup and two values of the injection.
An injection wins when present. Delete and expiry of the current lease have
the same effect. Either can be followed by another injection. A source can
withdraw its route, or send it again unchanged, at any time. The comments
in the model name the corresponding functions under
[`crates/rib/src/manager`](../../crates/rib/src/manager/).

## Checks

Check each client separately as soon as it has read its queue and any
retry has drained. A blocked client cannot hide an error at the other one.

- `RemovedGone`: the client no longer has a deleted injection. Only a
  **stale** row can qualify for the [documented exceptions](../../docs/reference/known-issues.md).
  A live alternative at the prefix protects unicast. A learned FlowSpec
  rule protects a stale match only if the ended session advertised it and
  it remains selected. A rule waiting for selection does not qualify.
- `InjectedKept`: the client has the current value of every live injection,
  including one injected again while the client was away.
- `ReplayComplete`: after release and grace expiry, the drained client has
  read the marker and holds exactly the selected table, with no stale rows.
- `MarkerLast`: at marker admission, neither receiver still waits for a current route or carries an extra live one. The helper has no queued table update alongside the marker.
- `LearnedKept`: the second client, once it read a learned FlowSpec rule,
  keeps it for as long as the source offers it and no injection displaces
  it. This holds while the client stays connected, after a flap, and when
  the source sends the rule again during the hold.
- `SpareKept`: the continuously injected sibling stays present across
  individual reads, including when the other key still has work queued.
- `ForceWoken`: a forced resend requested during a selection hold marks the
  connected helper dirty when the hold ends, even when the helper is clean.
  A peer that was already dirty is not the only path.
- `DebtOutlivesHold`: a family that helper still owes cannot be masked by the
  partial caught-up mark while a new hold covers the other family. The owed
  family stays sendable until it is sent. `DebtKept` checks that only a
  send can remove the debt, and that it leaves the debt of a held family and a
  forced resend for the end of the hold.

The script also requires counterexamples. It removes the withdrawal for a
refused replacement, omits FlowSpec from the helper record, and forgets an
unread replacement in each family. Other faults mistake a frozen winner
for a live candidate, withdraw a learned replacement the helper read,
drop a learned rule that is sent again, forget the selected rule when a
second source stops selection again, or skip a live injection on reconnect.
Two more send End-of-RIB too soon: one ignores the hold and the other
loses the table update, so the queue looks empty. Two break resend scheduling:
one wakes a forced resend only for an already dirty helper, and one sets the
partial caught-up mark when a held change reaches a clean helper that is still
owed another family.
A timeout or a different failure does not count.

The two families share gate transitions and a marker in this model. It
collapses a successful table pass into one envelope, assumes both clients
can receive both keys, and stays below the helper record limit. A learned
route has one source and one value, so a changed rule or a second source is
left to the unit tests. The `resend` run adds a per-family hold and
models its forced resend and sendable debt on the second client; it does not
model rows, pages, a dataset or policy evaluation, and its new hold does not
create a second marker. It does not check Add-Path, policy filtering, ORF,
lease ownership, packet encoding, or progress when a writer never drains.

The daemon sends the withdrawals that a returning client is owed in pages;
here they are one step. Its marker also waits for route sources that may still
send routes. The [End-of-RIB model](../eor-wait/README.md) covers that wait,
and which sources owe a table at all. Not modeled: IPv4 withdrawals over a
link-local session without Extended Next Hop have no encoding and wait for
another session (`helper_withdrawal_mode`).

## Where the rules come from

Only our documentation requires `InjectedKept`, `SpareKept`, `LearnedKept`, `ForceWoken`, `DebtOutlivesHold` and the stale-row exceptions to `RemovedGone`.

| Rule | Source |
|---|---|
| `ReplayComplete`, `MarkerLast` | RFC 4724 §4.1 and §4.2 |
| `RemovedGone` | RFC 4271 §9.1.3 for the withdrawal. The exceptions are only in our own [known issues](../../docs/reference/known-issues.md) |
| `InjectedKept`, `SpareKept` | Our own documentation only: [ADR-0141](../../docs/adr/0141-injection-owner-lease.md), and the RFC notes for [FlowSpec](../../docs/reference/rfc-notes.md#injected-flowspec-during-selection-deferral) and [unicast](../../docs/reference/rfc-notes.md#injected-unicast-during-selection-deferral). Sending injected routes during the hold departs from RFC 4724 §4.1 on purpose |
| `LearnedKept` | Our own documentation only: the RFC notes for FlowSpec |
| `ForceWoken` | Our own documentation only: the resolved [known issue](../../docs/reference/known-issues.md) for a resend during a restart release, and [RIB lifecycle](../../docs/reference/rib-lifecycle.md#session-comes-up). Tests: `a_force_arriving_after_enrollment_retries_on_the_dirty_ring`, `immediate_orf_mid_stage_is_handed_to_the_resync_tick` |
| `DebtOutlivesHold` | Our own documentation only: the resolved [known issue](../../docs/reference/known-issues.md) for a dataset refresh during a restart hold, and [RIB lifecycle](../../docs/reference/rib-lifecycle.md#session-comes-up). Tests: `a_held_change_leaves_the_owed_table_of_the_other_family`, `a_held_change_leaves_rows_owed_after_a_send_in_the_hold` |
