# A policy reload on a private table

A client without an update group can receive changes while it waits for its
policy reload to reach the first page. Walking those changes is not the same
as walking the table. Conversely, the table no longer contains the prefixes
that disappeared while the client waited.

Run `just check-private-reload` from the repository root. This optional check
uses Bash, Java and the [shared runner](../tlc.sh), one worker at a time.
The [model](PrivateReload.tla) checks the repaired rules by default. Two
switches reproduce the orders of an earlier version of the pages; this is a
model check, not an execution of the daemon.

## What the client can observe

- `MarkerOrdered`: [RFC 4724 §§4.1–4.2](https://www.rfc-editor.org/rfc/rfc4724#section-4.1)
  puts End-of-RIB after the initial updates. The helper removes stale routes
  at that marker. Count only fresh announcements. At grace release, `due`
  records the live prefixes. A withdrawal removes a prefix from that set;
  changing a path in place does not. At admission the marker must follow
  every surviving prefix that the policy now permits. Later arrivals need
  not precede it. This is the [catch-up rule](../../docs/reference/rib-lifecycle.md#receiver-falls-behind).
- A peer refresh is a separate obligation. [RFC 7313 §4](https://www.rfc-editor.org/rfc/rfc7313#section-4)
  requires the initial End-of-RIB before BoRR and a full replay before EoRR.
  The [answer](../../docs/reference/rib-lifecycle.md#refresh-orf-and-rt-constrain)
  waits for discovery. One envelope represents the remaining withdrawals,
  BoRR, all current exports (even unchanged ones) and EoRR. `MarkerOrdered`
  checks the repeated set and resulting table against the view at admission.
- `Honest`: [reload status](../../docs/reference/operations.md#configuration-reload-sighup)
  promises admission, not a completed socket write. Whenever neither dirty
  nor aged, applying the queued message to the client must leave no denied
  prefix. A permitted route that just lost its source is ordinary update work.
- `Exact`: with no delivery work and an empty queue, the client must hold
  exactly the live, permitted prefixes. [RFC 4271 §9.1.3](https://www.rfc-editor.org/rfc/rfc4271#section-9.1.3)
  requires a withdrawal for a previously advertised route now excluded.
  `wire` changes only on reads or disconnect. The sender compares against
  its own `sent`, never `wire`. Omitting a withdrawal leaves the route there.

## Runs and counterexamples

Each run starts just after a [private policy change](../../docs/reference/rib-lifecycle.md#policy-or-config-change).
One unicast family, one path per prefix, one writer slot. A full slot blocks
admission, not input. Age records the first pending generation, not seconds.

| Run | Choices |
|---|---|
| `grace` | A helper lacks one newly permitted prefix. Three more can arrive. An earlier runnable client owns discovery until `OurTurn`; the helper can drain the log meanwhile. |
| `withdraw` | Three advertised prefixes become denied. Two can disappear at any time. The last keeps the final discovery page populated. |
| `sweep` | Three newly permitted prefixes, arbitrary withdrawals, insertions and rewrites, and grace release at any turn. |
| `moves` | Two newly denied prefixes, the same source changes, grace, peer refresh, another policy or undo, group admission and teardown. A two-key page can leave its second key owed. |

`EarlyMarker` alone: while the earlier client scans, log X and Y. Read X,
then append Z. Reading Y reaches the original end short of the new head.
Sweep Z in key order. `Covered` lets the free marker through on retry even
though the helper has not discovered the untouched prefix. The repair keeps
the marker behind discovery and starts its walk afresh after a rewind.

`EarlyClean` alone: remove P and Q before their pages. Admit the withdrawal
of surviving R and read it. The next visit closes the scan **and** admits
P's withdrawal. It clears the age with Q still held and not queued. The
repair keeps the age for the keys outstanding at close (`cut`). Admission
or a successful comparison showing no change discharges a key. Moving it
past the old log end does not. New unrelated changes do not extend the cut.
The daemon keeps no such set: `unsettled` ends with a walk of the log like
that of the marker, from the close of the scan. That covers the cut, so the
age can end later than here, never earlier.

Three other controls must break `Exact`: skip the rewind on replacement,
lose the admitted baseline on joining a group, or retire the moving log head
instead of the frozen sweep epoch. Each control requires its own invariant
violation and exit 12. A timeout or parse failure fails the check.

## Implementation map and limits

[Function list](functions.txt), paths relative to `crates/rib/src/manager/`:

| Action | Implementation |
|---|---|
| `Init`, `Replace` | `distribution/mod.rs` installs the policy. `outbound_owing.rs` starts or restarts the scan without discarding prior debt. |
| `Page`, `Close` | `../loc_rib.rs` walks live prefixes. `drain_owing_bounded` pairs discovery with one peer step. Keyed leftovers go before another page or the cursor. |
| `Change`, `Ordered`, `Sweep` | `OwedRows::touch`, `after`, `sweep` and `owing_cursor_step` in `outbound_owing.rs`. `log` is the unread suffix in last-change order. The ordered walk remembers which entries precede its anchor. The sweep pins the cursor, bounds the key range on its first page and retires only entries still in its epoch. |
| `Expire`, `MarkerFree`, `Serve` | `eor_grace.rs`, `eor_hold.rs` and `owing_family_settled` distinguish a free marker from a resync. `route_refresh.rs` can absorb remaining debt after discovery. |
| `Pending` | `unsettle` and `private_reload_since` in `outbound_owing.rs`, read by `outbound_convergence` in `mod.rs` and `outbound_resync_state` in `queries.rs`, not the advertised-count flag. |
| `Join`, `Disconnect` | `update_groups/membership.rs` transfers admitted keys to dirty recovery. `drop_peer_owing` cancels the old session's work. |

`Progress` says that either input changes state infinitely often or the
pages, log, recovery, markers and queue eventually stay finished. This
assumes weak fairness of `Work`, including reads, grace release and the
earlier client's turn. Disconnect is input, not a required escape. With input
forever there is no such guarantee: even a reader can keep taking X while
rewrites move Y behind it before each ordinary step. The marker sweep has a
fixed key bound, but that does not empty a changing log.

The runs omit threshold padding, hash bucket moves, timing, path attributes,
multiple families, selection and ORF holds, limits, evictions, reconnect,
restart-budget exhaustion, a source that leaves during the reload and dataset
updates. An update that comes during a walk needs another one before the age
ends, and End-of-RIB does not wait for that one.
[`private_reload.rs`](../../crates/rib/src/manager/tests/private_reload.rs)
tests both. They collapse credit and writer space into one
slot, skip unchanged padding, and treat group recovery as one diff. See
[update groups](../update-groups/README.md) for shared delivery and
[paced work](../paced-work/README.md) for shared builds and scheduling.
