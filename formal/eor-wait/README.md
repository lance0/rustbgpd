# End-of-RIB after a planned restart

A helper can reconnect before the neighbor that supplied its routes. If we
send End-of-RIB for an empty table, the helper discards those stale routes.
They come back only when the source sends them again.

Run `just check-eor-wait` from the workspace root. This optional check uses
Bash, Java and the [shared TLC runner](../tlc.sh). It checks a model of
the daemon's source wait. The [restart hold model](../restart-hold/README.md)
checks the more detailed writer and injection histories.

## Two clocks, two decisions

The selection gate starts dormant. Only a startup source can arm it.
Once armed it waits for current sessions,
not absent peers. After it releases, a late source can send routes right
away. Only the marker toward a helper still waits for that source.

`waiting` starts with the eligible GR sources for each family at startup.
It only shrinks. Adding a neighbor or family by reload cannot extend it.
Removing a family from a missing neighbor keeps the same neighbor identity
and does not shorten the wait. Its next OPEN can rule the family out. A return
with Restart State set, without GR or without negotiating the family rules
the source out. The families in its own GR capability do not matter: they say
which routes we keep when *it* restarts, not which tables it sends. RFC 4724
§4.1 exempts only Restart State and a missing GR capability. A source that
lists nothing (`helper`) or leaves a negotiated family out (`lists-ip`) thus
still owes End-of-RIB for every negotiated family and holds back both
selection and our marker, in the daemon as in the model. A current
session's End-of-RIB finishes that family's wait for the source. Neither
exclusion nor completion is undone by a flap.

A second session of a source can replace the first and then drop
(`Failback`). The surviving session lost the rows it had sent and is asked
for an enhanced refresh. Its own End-of-RIB can arrive before that refresh
and ends nothing: `End` then stands for the end of the refresh. The survivor
can drop during it, or survive another collision. A refresh that is refused
or never answered is a history without `End`, which `Deadline` finishes.

The refresh holds back our End-of-RIB but not selection. If the gate is still
armed, it stays armed until the refresh ends, while selection resumes once no
other session owes its table. A new session that owes one stops selection
again. If selection was released before the collision, only the source wait
remains.

`Limit` removes missing sources 30 seconds after process start. A source
already sending a table keeps its place. If it drops before finishing,
it can return before the limit, but a drop after the limit ends its wait.
`Deadline` ends the whole wait, including selection and replay grace, except
for pending FlowSpec validation, which `GraceEnd` ends. `Deadline` can come
first, coincide with the limit (same result), or follow it. The clock
records expiry events, not wall time spent processing queued input.

Deletion removes a source. Disabling it ends its session but leaves a missing
entry until the limit. A disabled neighbor can be enabled again. A new or
dynamic neighbor can use a deleted slot without inheriting its wait. A new
helper still benefits from the wait for the other sources.

## What TLC checks

Each run explores a finite graph to exhaustion, with no event-count limit.
A row is a distinct key per source and family. The model observes one
writer at a time: no receiver can read another receiver's outbound markers.

| Run | Observation |
| --- | --- |
| `roster` | Two sources, a separate helper, either return order, missing peers and repeated flaps. |
| `overlap` | The first source also receives the second's routes. It never receives its own. |
| `families` | One source and a helper, unicast and FlowSpec together. A reload can remove FlowSpec while the source is missing. |
| `refresh` | A dual-stack source and an added helper, with or without a missing IPv4 source. Either family can finish first. The writer can refuse data and the helper can request both tables again. |
| `mutual` | Two speakers return with Restart State set. Each also has a missing neighbor. Neither should need a timer to send to the other. |
| `host`, `rule` | A helper can read an injected host route or FlowSpec rule, disconnect, and return after deletion or reinjection. Replay grace can end before or after the source wait. |
| `flowspec` | `[flowspec] validation = "rfc9117"` (`EorFlowSpec.tla`): a unicast source (optional in the startup roster), a FlowSpec source and a FlowSpec-only client (helper or plain). Covers unicast coupling, async validation, withdrawals, cover loss and marker wakeups, but not two armed gates together. |
| `deleted-rule` | `flowspec`, with an injected rule that the helper reads and that is deleted while it is away. |
| `mutual-flowspec` | Two speakers return with Restart State set while both validate FlowSpec under RFC 9117, exchanging unicast and FlowSpec with an optional missing source and pending local validation. Neither may need a timer to send either marker. |

- `RoutesFirst` checks the receiver's fresh rows immediately before the
  marker. It also catches a later announcement from a still-awaited source
  to an already marked helper. This second check catches the empty-table
  case even though no row was available when the marker went out.
- `SelectionResumes` requires some source with an eligible OPEN while
  selection is frozen. It excludes a survivor's refresh but does not check
  that the table is still owed: `End` leaves the OPEN mode unchanged.
- `Once` detects a second initial marker. Each session starts with fresh
  marker debt. Disconnect cancels that session's undelivered debt.
- `Eventually` checks one successful service, not eventual delivery. Once
  the holds clear, or at `Deadline` in `EorWait` and `GraceEnd` in
  `EorFlowSpec`, draining the data with room for a marker must leave the
  family marked. FlowSpec also requires a wakeup for an owed marker.
  The check puts no bound on failed attempts or time until service.
- `RosterOnly` checks each transition: opening or closing a helper outside
  the source roster leaves selection unchanged, even before any source opens.
- `StartupWait` checks that editing the missing source leaves its FlowSpec
  entry in place until the next OPEN, deletion or timeout.
- `RefreshProgress` checks one successful retry. A request waits for its
  own initial marker. Once the writer has caught up on every family it can
  send, it answers requests for finished families even if another family
  is still dirty behind a selection gate.
- `NoCycle` offers both speakers a turn in either order, without advancing
  time. The incoming selection exclusion and outgoing helper test matter
  independently.
- In `EorWait`, `RemovedGone` inspects the receiver **before** the marker
  sweeps stale keys. Connected clients need a withdrawal, as do reconnecting
  helpers served during a hold. In `EorFlowSpec` it checks only that the
  sender keeps the deletion while the marker is owed and held. Service
  clears the record without checking delivery of a withdrawal.

`SiblingGate` checks that opening or closing the unicast source leaves the
FlowSpec gate alone and vice versa. With both sources on the roster, open
unicast first. Dropping all empty gates here loses the dormant FlowSpec
gate before its source can arm it. The `sibling` control must violate this
action property (exit 13). `classify_session` skips unrelated waiters.

Within the startup wait, `waiting` tracks source obligations separately
from the tables the model waits for (`Awaited`). `RoutesFirst` can thus
detect a table wrongly ignored because of the source's GR family list.

The controls remove the source hold (the behavior before the wait existed),
rule a source out by an empty GR family list (`listed`) or for a family its
list leaves out (`partly`), so that its table follows our marker, let a
survivor's own End-of-RIB end the wait (`survivor`), forget the wait for a
survivor if selection was already released (`released`), stop selection for
its refresh (`freeze`), cut off a slow sender
at 30 seconds, skip data, repeat a marker, ignore the restart deadline, wait
on a restarting peer in each direction, and lose each kind of carried
deletion. Two more prune a family at reload and make every dirty peer wait
for resync before answering a refresh, even when only its sibling family is
held. In `EorFlowSpec.tla`, twelve more controls drop the unicast coupling
(`fs-unicast`), drop the pending-validation hold (`fs-val`) or only its
grace after the restart window (`fs-grace`), leave out each marker wakeup
(`wake-sel`, `wake-src`, `wake-val`, `wake-deadline`), ignore the restart
deadline (`timeout`), forget a deleted injected rule while only unicast
holds the marker (`fs-kept`), or wait on a restarting peer in selection,
route sources, or validation (`cycle`, `receiver`, `fs-receiver`). Each must
violate its named invariant with TLC exit 12. A timeout or a different error
fails the check.

## Replay in the RIB

The [replay test](../../crates/rib/src/manager/tests/eor_sources/model_cases.rs)
puts random histories of this model through the RIB. After each event it
compares, for each family, whether selection is held, how many End-of-RIB
markers the receiver's session got, and whose routes it has. It is an ordinary
`cargo test` and needs no TLC.

[cases.sh](cases.sh) writes the
[histories](../../crates/rib/src/manager/tests/eor_sources/model_cases.txt):
125 of 12 events for each of `roster`, `overlap` and `families`. After a change
to the model, write that file again:

```sh
formal/eor-wait/cases.sh >crates/rib/src/manager/tests/eor_sources/model_cases.txt
```

`just check-eor-wait` fails while the file is not current. To replay others,
such as 5000 per run with seed 7, set `EOR_WAIT_CASES` to the absolute path of
a file from `formal/eor-wait/cases.sh 5000 12 7`.

A difference means that the model or the RIB is wrong. The replay can't tell
which, and it can't see a rule that is wrong in both. An invariant that does
not take the daemon's rule for granted, such as `RoutesFirst`, has to find
that. [EorCases](EorCases.tla) lets the RIB finish its work after each event,
so an event during a paged release, a full writer or a refresh request is
not covered. Only the three runs above are replayed. IPv6 unicast stands
for FlowSpec in `families`; the replay does not exercise `EorFlowSpec`.

Conditional advertisements are not modeled. Their wait uses the same hold,
deadline and wakeups as FlowSpec validation, and has a test with random
histories in the
[RIB](../../crates/rib/src/manager/tests/eor_sources/conditions.rs).

## Where the rules come from

Only our documentation defines the startup roster, helper wait limits, validation grace and which injections bypass the hold.

| Rule | Source |
|---|---|
| `RoutesFirst` | RFC 4724 §§4.1–4.2: a helper deletes at End-of-RIB what is still stale. RFC 8955 §6, revised by RFC 9117 §4.1, requires validation against unicast routes, not a marker hold or its extra 10 seconds. |
| `SelectionResumes` | RFC 4724 §4.1. That selection does not wait for a neighbor without a session: our own [ADR-0141](../../docs/adr/0141-injection-owner-lease.md#amendment-wait-for-re-established-gr-peers-2026-10-27) only |
| `Once` | RFC 4724 §2 defines the marker; uniqueness per session and family is an internal check. |
| `NoCycle` | RFC 4724 §4.1 exempts a peer that restarts too. The model requires both sides to send on successful offers without a timer. |
| `RefreshProgress` | RFC 7313 §4: no BoRR before End-of-RIB. Answering on the first successful retry once sendable families catch up is a model bound. |
| `RemovedGone` | RFC 4271 §9.1.3. Which injected routes pass the hold: our own ADR-0141 only |
| `RosterOnly`, `StartupWait`, the 30 seconds, disabled and deleted neighbors, FlowSpec marker hold | [Wait for returning neighbors](../../docs/reference/configuration.md#planned-restart-wait-for-returning-neighbors) |
| The deadline | RFC 4724 §4.1 for selection. That it also ends the wait for sources and the [grace window](../../docs/reference/configuration.md#planned-restart-end-of-rib-grace-window): our own documentation only |
| `Eventually` | Internal consistency; no outside source |

## What this model assumes about others

The model gives no evidence for these. If one is false, routes can be lost
although every check passes.

- **A helper keeps our stale routes for as long as we withhold End-of-RIB.**
  RFC 4724 §4.2 lets it stop at its own timer: 360 seconds by default in FRR
  10.7.1, 300 documented for Junos. Evidence: a lab run with FRR 10.7.1 and a
  30-second window. Longer windows, including the default 120 seconds, and
  other helpers: none.
- **30 seconds is long enough for a missing source to return.** Evidence:
  none. In a lab run where the clients returned one per second, those that
  came after our End-of-RIB had lost routes.
- **Stale routes survive our reconnect.** RFC 4724 §4.2 has the helper drop
  a family at once if our OPEN does not set its Forwarding State bit, and we
  clear that bit for families with a kernel installer
  (`apply_local_gr_restart_state`). For those the wait saves nothing.
  Evidence for the other families: the same FRR run.
- **A source worth waiting for sends a GR capability.** One without it is not
  waited for (`plain`), so its routes can follow our End-of-RIB and be
  missing at helpers until then. GoBGP sends none by default; OpenBGPD's
  manual documents it as on by default. Evidence that such sources return
  early enough: none.

## Correspondence and limits

All Rust paths below are relative to `crates/rib/src/manager/` unless noted.

| Model | Rust operation |
| --- | --- |
| `Init`, `Open`, `Close` | `planned_restart` in the workspace `src/main.rs` builds the rosters; `eor_grace_config` builds grace windows. `peer_lifecycle.rs` registers and retires sessions. `eor_sources.rs` updates each family. |
| `Reload` | `src/peer_manager/reconcile.rs` and `lifecycle.rs` replace the actor but keep the RIB slot. The missing source gets no deletion event. |
| `Request`, `Refuse`, `Retry` | `route_refresh.rs::refresh_rides_resync` uses `update_groups.rs::selection_partial_caught_up` to distinguish outstanding data from a peer waiting only for a sibling gate. |
| `Selection`, `Release` | In `selection_deferral.rs`, `classify_session` skips families whose roster lacks the peer, and `evaluate_family` never releases an unarmed gate. |
| `Announce`, `End` | `mod.rs` accepts current-session input, processes the table and selection transition, then completes the source. |
| `Failback` | `fail_over_registration` in `peer_lifecycle.rs`, with `Awaited::Refresh` in `eor_sources.rs` and `await_collision_failback_refresh` in `selection_deferral.rs`. |
| `Limit`, `Deadline`, `ReplayComplete` | `expire_eor_sources`, `expire_eor_holds`, selection expiry and `eor_grace.rs`. Replay completion changes grace only. |
| `ValidateDone`, `WithdrawFlow`, `WakeFlow` | `flowspec_validation.rs` (`flowspec_validation_pending_for`, `flowspec_validation_eor_held`, `release_settled_flowspec_validation_eor`, `sync_flowspec_validation`, `process_flowspec_validation_chunk`), `eor_hold.rs::flowspec_validation_unicast_family`, `selection_deferral.rs::complete_selection_family`, `selection_deferral/unicast_release.rs::begin_release_markers`, `eor_sources.rs::change_eor_sources`, and `mod.rs::expire_eor_holds`. In `EorFlowSpec`, `Deadline` ends the source and selection holds and `GraceEnd` the validation hold 10 seconds later; `EorWait` has no validation and needs no grace. |
| `Data`, `Marker` | `peer_lifecycle.rs` flushes carried deletions. `eor_hold.rs` tests the holds on each offer, sends after the data and retires the obligation. |

A service stands for ordered delivery, not one actor turn or TCP write. The
model covers a collision in one step, only for a source and only for one
that supports enhanced refresh; without it a survivor is not waited for. It
omits interface rebinding, simultaneous writers competing for credit,
retained inbound routes after a drop, ORF, RT-Constrain, policy, Add-Path
and the carry limit. It counts initial markers separately from refresh
answers. A retry represents an entire enhanced refresh response, not the
individual packets or timer scheduling. The model starts after startup
filtering and uses one grace flag in the injection runs, not per-family
controller deadlines. A source drop removes its row. Local and received keys
do not collide here. The restart hold model covers replacement at the same
key, unread envelopes and the documented candidate exceptions. Neither model
guarantees delivery to a permanently blocked writer or after shutdown.
