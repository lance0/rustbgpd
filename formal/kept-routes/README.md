# Replaying the routes a neighbor sent

`just check-kept-routes` runs [KeptRoutes.tla](KeptRoutes.tla) with TLC. It
needs Java and uses the [shared runner](../tlc.sh). It takes about five minutes
with the default of 8 runs at a time, one worker each; `TLC_WORKERS` sets
another number.

With `retain_pre_policy` a session keeps the routes its neighbor sent, and
runs them through import policy again when the policy, a dataset, or the RPKI
or ASPA data change. `[rpki] local_revalidation` keeps a smaller set for a change of data.
The replay is paged. Between two pages the session goes on with everything
else: updates, another change, a refresh, a disconnect. The model puts each
of them between any two pages.

One page holds one route. The model compares the neighbor's current routes,
the kept routes and the accepted routes, each with the policy that made it.

## Shapes

| Shape | What it varies |
|---|---|
| `local` | No Route Refresh, three routes, room for two: policy and data changes, overflow, session loss, the setting turned off |
| `marked` | Enhanced route refresh: windows, timeouts, a marker that waits for the RIB, the setting turned on late, Graceful Restart |
| `families` | Two families, one of which can overflow |
| `validation` | Only `local_revalidation`, with a bound on rejected routes |
| `validation-timeout` | With retention off, the manager withdraws the first request at timeout. The session retries both families with plain Route Refresh |
| `busy`, `busy-refresh` | A validation pass finds the session in a turn: it times out and leaves one owed refresh however many changes arrive, and a reconnect drops the debt. The second shape turns retention off and asks the peer for its routes |
| `switch`, `switch-marked` | Both settings, `retain_pre_policy` turned on and off, without Route Refresh and with enhanced route refresh |
| `block`, `block-plain`, `block-marked`, `block-set` | A limit with `"block"`: no Route Refresh, plain and enhanced route refresh, and the setting turned off beside an overflow |
| `block-paths`, `siblings`, `siblings-marked` | `"block"` with Add-Path: paths of one prefix, a limit on paths, and room that a refresh makes |
| `block-warning` | `"block"` with a limit on paths becomes `"warning"`, which lifts it |
| `block-return` | `"block"` becomes `"warning"` and `"block"` again, maybe before the withheld routes had their turn. There is a received-prefix limit as well |
| `block-overflow` | `"block"` becomes `"warning"`, and one more route drops the kept ones, maybe before the withheld routes had their turn |
| `block-stop` | `"block"` becomes `"shutdown"` alone, with a limit on paths |
| `block-queue` | More withheld routes than a page |
| `received` | `"block"` with a received-prefix limit as well |
| `stop`, `stop-time`, `stop-edit` | A limit with `"shutdown"`: an aggregate over two families, the deadline, and edits of the limit or its action alone |
| `stop-edit-marked` | An edit of the limit alone while the peer has yet to answer a policy change |
| `stop-marked`, `stop-plain`, `stop-restart`, `stop-set` | `"shutdown"` when the peer has to send some of the routes again |
| `stop-paths`, `stop-paths-marked` | `"shutdown"` with a limit on paths. In the second one the peer answers a policy change |
| `stop-switch`, `stop-switch-paths` | `"block"` becomes `"shutdown"` with the policy. The second one has a limit on paths, and an open refresh |
| `stop-validation` | `"shutdown"` with only `local_revalidation`. The data may change again before the session is told of the first change |
| `stop-dataset`, `stop-dataset-first`, `stop-dataset-paths` | `"shutdown"` when a dataset changes as well as the data, and the peer has to send the routes again. In the second one the data of one of two families can change before it does. The third one has a limit on paths |
| `stop-reads` | `"shutdown"` when only the second policy reads the validation data. `retain_pre_policy` is on |
| `stop-forgets` | `"shutdown"` with only `local_revalidation` when the second policy does not read the data: the kept routes go, and start again with the first policy |
| `steady`, `steady-families` | The data never stop changing. In `steady` updates never stop either |
| `stop-steady` | The policy and the data never stop changing |

## Checks

The accepted routes and the store:

- `Exact`: when nothing is on its way, the accepted routes are what the current
  policy and data accept of the neighbor's current routes, as in a new session.
  There are three exceptions. A change of data on a session with neither whole
  input nor Route Refresh is only reported. A `"block"` limit leaves routes
  out, and which ones depends on the order. Without Route Refresh, a route that a
  received-prefix limit left out comes back only when the neighbor sends it.
- `DataApplied`: the first exception applies only if the store lacks routes
  that the change needs.
- `NoneBack`: at every step, no route that the neighbor withdrew, or did not
  re-send in a refresh, is accepted.
- `WholeIsWhole`, `ShortIsShort`: a family called complete holds what the
  neighbor sent. One that a received-prefix limit cut short lacks only that.
- `RestartCurrent`: while the neighbor is away, no route retained for Graceful
  Restart shows an older policy.
- `Bounded`, `ShortQueue`, `NoDouble`: the store and the queue of lookups stay
  in bounds, and nothing is queued that a walk has yet to reach. With only
  `local_revalidation` the bound is on rejected routes.
- `SettingApplied`: a setting turned off leaves no store once work is done.
- `Reaches`: a policy change reaches every accepted route.
- `OneDebt`: a session owes at most one refresh, however many changes find it
  busy.
- `FreshDebt`: any debt a session holds belongs to its current connection.
  `Exact` and `DataApplied` wait for a turn to end and for an owed refresh to
  be taken.

A limit with `"block"`:

- `FreeSlot`: when nothing is on its way, a route is withheld only if a limit
  is reached, or if the route is not kept and the peer cannot be asked for it.
- `EpisodeRight`: the reported episode is open while a kept route is withheld. If
  the family is complete, it is closed otherwise. It ends with its limit.

A limit with `"shutdown"`:

- `FairStop`: no session stops while its accepted count is within the limit.
  Nor does one whose kept paths all have room under the limit on paths.
- `NoOrderStop`: no session stops if all that the policy and data accept fits.
  This has three exceptions. The deadline passed before the replay was done. For
  a kept path over the limit on paths that is no reason: only the end of the
  replay counts.
  The store lacks routes that a change of data needs. Or the accepted routes fit
  only without those that wait for the peer to send them again: a new route can
  come first, as the peer chooses the order. A route that only validation data
  refuse, which the session has yet to be told of, is not one of those. Nor is one
  that a dataset refuses after a change during a replay, or that waited for the
  peer when the replay began.
- `NoEarlyStop`: if a policy comes during a replay and the peer has to send some
  of the routes again, no session stops over what was accepted by then, before
  the peer has answered or the deadline has passed.
- `Within`: without an allowance, no more is accepted than the limit, and with
  one, no more than it adds.
- `LimitMet`: when nothing is on its way, the count is within the limit, and no
  path is kept over the limit on paths. Two kinds of routes may stay above the
  limit until the deadline: those that were accepted when a policy came during a
  replay, and those above a limit that came down together with the policy. This
  holds only if the peer was asked for a family of that limit, also once it has
  answered.
- `OneDeadline`: a replay has one deadline, whatever changes meanwhile, also if
  only the limit does. After it the replay gets no allowance.
- `HoldEnds`, `Ends`: a replay raises the limits only after a change and only
  while kept routes wait to be evaluated. This ends also if the peer is asked
  for its routes and does not answer. There is one exception: after a policy
  starts to read validation data, the first route over the limit starts one
  replay, however late it comes.
- `Expires`: no neighbor stays above its limit for ever, even if the policy and
  the data never stop changing. The deadline alone brings the count within the
  limit or stops the session, also if no replay ever runs.

The script also requires that each unusual state is reached, such as an
overflow during a walk, a failed change that is rolled back, or a deadline that
passes during a replay. `Goals` in the model lists them.

## Where the rules come from

RFC 9324 §§4 and 5 are the source for keeping the received routes and evaluating
them again after an RPKI change. Only our documentation specifies policy,
dataset and ASPA replay, store guarantees, fallbacks, restart handling and limits.
See
[`retain_pre_policy`](../../docs/reference/configuration.md#keep-pre-policy-routes-retain_pre_policy)
and [`local_revalidation`](../../docs/reference/configuration.md#local-re-evaluation-rfc-9324).

| Rule | Source |
|---|---|
| `NoneBack` | RFC 4271 §3.1 for a withdrawn route, RFC 7313 §4 for one that a refresh does not bring again |
| `Exact` | RFC 9324 §§4 and 5 for an RPKI change; configuration reference for the other changes |
| `WholeIsWhole`, `ShortIsShort`, `SettingApplied`, `Bounded`, `Reaches` | Configuration reference. The fairness assumptions are internal |
| `RestartCurrent` | [Import replay and graceful restart](../../docs/reference/reload-matrix.md#import-replay-and-graceful-restart) |
| `EpisodeRight` | [Peer max-prefix exceeded](../../docs/reference/operations.md#peer-max-prefix-exceeded) |
| `FreeSlot`, `FairStop`, `NoOrderStop`, `NoEarlyStop`, `Within`, `LimitMet`, `OneDeadline`, `HoldEnds`, `Ends`, `Expires` | Configuration reference. The deadline is five minutes there |
| `DataApplied`, `ShortQueue`, `NoDouble` | Internal consistency; no outside source |
| `OneDebt`, `FreshDebt` | [`bgp_validation_import_refreshes_total`](../../docs/reference/operations.md#rpki--aspa-validation) for the one-request slot and its clearing on reconnect |

## Controls

The script puts back defects the code once had, or that were found while the
limits were being built, and expects each to fail:

| Fault | Defect |
|---|---|
| `lost-replay` | Overflow dropped routes that waited for a new policy, and the session went on |
| `one-refusal` | One family that could not be refreshed kept the next from its replay |
| `lost-tail` | A timeout waiting for the first family's reply left the second family's refresh unsent and its validation result stale |
| `busy-drop` | A validation pass that timed out on a busy session left no owed refresh, so the change was lost |
| `busy-many` | Each timeout on a busy session added its own retry instead of filling one slot |
| `clear-late` | Clearing the slot at the end of service erased a new change that arrived during the retry |
| `keep-debt` | A reconnect kept the refresh owed by the connection before it |
| `late-off` | The setting turned off stayed in force after an overflow ended the work |
| `revived` | A route whose refresh had ended without it counted as a replacement |
| `capped` | A rejection withheld by the path limit left the route it replaced |
| `whole-early` | A family was called complete during a refresh or its sweep |
| `long-queue` | Lookups went on queueing during a walk of the whole table |
| `starve` | Each change of data sent a running walk back to its start |
| `split` | A policy ran under the previous policy's limit |
| `late-gap` | `retain_pre_policy` turned on over `local_revalidation` kept changes of data from being applied |
| `keeps-claim` | A family still counted as cut short only by a limit after its rejected routes were dropped |
| `early-end` | An episode was reported as over while routes were still withheld |
| `sibling-early` | A withheld path was queued although the walk had yet to reach it |
| `window-room` | Paths that a refresh removed at its end left their room unused |
| `room-stop` | A session stopped over a path that had room again and only waited for its turn |
| `early-paths` | At the deadline a session stopped over a waiting path that the current policy or data would refuse |
| `switch-hold` | `"block"` that became `"shutdown"` during a replay got no allowance |
| `renew` | A later change moved the deadline |
| `edit-renews` | An edit of the limit alone dropped the allowance of routes that were still over it, and the next check started another five minutes |
| `second-allowance` | A replay whose deadline had passed got another allowance |
| `joint-aggregate` | A policy and limit edit after the deadline did not check the aggregate limit |
| `peer-open` | A replay stayed open while a peer was asked for its routes, and a peer with plain Route Refresh never ended it |
| `stale-table` | A finished change of data still counted as open, so a later route leak got an allowance |
| `newest-table` | A finished change counted for newer data that the session had yet to be told of |
| `early-table` | A change left to the peer counted as done before the peer was asked |
| `late-data` | A change that the store could not take was not applied when a refresh completed the store, so a later route leak got an allowance |
| `swept-first` | Ended routes that a sweep had yet to remove kept the older data for a family's next first route, so a later route leak got an allowance |
| `ask-table` | A request for an older change counted for data that the session had yet to be told of |
| `forget-table` | The same, but only for a request that follows a change of policy |
| `keep-dataset` | A request for a changed dataset did not count for it, so a later route leak got an allowance |
| `no-room` | Paths over the limit stayed out when `"warning"` lifted it |
| `lost-withheld` | `"warning"` gave withheld routes room, and an overflow dropped them before their turn without asking the peer |
| `dropped` | A policy came in the middle of a replay, and the session stopped before the peer had answered |
| `still-reads` | The same, but only for a policy that left the kept routes in place |
| `empty-last` | A family without routes was the last to be replayed, nothing settled the limits, and routes above the aggregate limit stayed until the deadline |
| `short-end` | `"block"` that returned did not report its withheld routes if a received-prefix limit had left others out |
| `extra-awaited` | Accepted routes that a replay refused during a refresh went over the bound on rejected routes |
| `capped-left` | A path over the path limit was not evaluated with a new policy that the peer answers |
| `capped-data` | The same for a new dataset |
| `capped-switch` | The same for a policy that brought `"shutdown"`, as nothing held the limits yet |
| `paths-only` | Of the routes that the peer was asked for during a replay, only paths over the path limit were evaluated with a new dataset |
| `stay-left` | A replay after a change of data ended without the routes that the peer was asked for before, because of a dataset |
| `deadline-paths` | After the deadline a kept path stopped the session when its turn came, although a later turn would have made room |

`capped-left`, `capped-data`, `capped-switch` and `paths-only` also leave out the
later rule that `stay-left` removes: at the end of a replay it makes up for them.

These remove a rule in the same way: `partial` (an incomplete family is not
replayed), `replay-waiting` (a route that waits to be re-sent is skipped),
`no-restart` (a new policy starts a walk over), `extra-reject` (the bound on
rejected routes is exact), `late-edit` (an edit of the limits alone settles the
reported episode), `outlasts` (an episode ends with its limit), `path-edit`
(one that brings `"shutdown"` judges the waiting paths), `told-first` (before a
stop, routes are evaluated with data the session has yet to be told of),
`first-hold` (a later change raises the allowance), `skip-waiting` (a refused
route is withdrawn even if a refresh has yet to re-send it), `one-turn` (free
slots bring withheld routes back) and `all-free` (one page at a time).

## Action map

| Model | Code |
|---|---|
| `Keep`, `OverflowOne`, `OverflowAll` | `inputs_before_first_route`, `update_validation_retention`, `held`, `insert`, `omit`, `overflow_family`, `overflow_all` in [validation_retention.rs](../../crates/transport/src/session/validation_retention.rs) |
| `Whole`, `Short`, `Covers`, `CoversData` | `gap`, `lacks_only_withheld`, `retained_input_covers`, `retained_input_settles`, `covers_validation` |
| `Owe` | `refresh_unicast_after_overflow`, `reset_for_lost_replay` |
| `Walk`, `Restart`, `WalkAll`, `Enqueue`, `Look` | `start_walk`, `restart_walks`, `walk_all`, `enqueue`, `scan_page` |
| `Queue`, `Pass`, `Chunk`, `Offer` | `queue_withheld`, `walk_page`, `take_chunk`, `refuse_awaited`, `advance_revalidation`, `offer_siblings`, `queue_offered` |
| `Turn`, `SettleStore` | `advance_retention`, `sweep_page`, `begin_retention_turn` |
| `Capped`, `Hold`, `HoldQueued`, `HoldForReplay`, `Told`, `Unjudge`, `Recap`, `EvaluateLeft` | `capped_family`, `hold_import_limits`, `hold_limits_for_queued_replay`, `hold_limits_for_replay`, `judge_again`, `import_replay_left_to_peer`, `await_replay_request`, `accepted_routes_can_close`, `evaluate_left_to_peer` |
| `InUse` | `evaluate_with_tables_in_use`, after a request to the peer and at the end of a refresh |
| `Room`, `Widened`, `Inherit`, `Reduce`, `Reconcile`, `Enforce`, `Final`, `SettleReplay`, `Expire` | `path_cap`, `walk_capped`, `set_inherited_excess`, `reduce_import_replay_excess`, `reconcile_max_prefix_modes`, `enforce_prefix_limits`, `enforce_limits_after_replay`, `settle_import_allowance`, `expire_import_allowance` in [session/mod.rs](../../crates/transport/src/session/mod.rs) |
| `Begin`, `End`, `Late` | `begin_refresh_accounting`, `end_refresh_accounting` in [refresh_accounting.rs](../../crates/transport/src/session/refresh_accounting.rs), `begin_refresh`, `end_refresh` |
| `Marker`, `Admit` | `on_rib_admission` in [inbound.rs](../../crates/transport/src/session/inbound.rs), `refresh_boundary_held` |
| `Announce`, `Resend`, `Withdraw`, `Unsafe`, `Evaluate`, `Forget` | `process_decoded_update`, `path_receive_admission`, `block_over_limit_announcements` |
| `Change`, `Install`, `Relimit` | `UpdateImportPolicy`, `UpdateRuntimeConfig`, `install_import_limits` in [commands.rs](../../crates/transport/src/session/commands.rs), `apply_retention_rule`, `allow_import_replay_excess`, `enforce_path_limit_now` |
| `Request`, `Finish` | `answer_route_refresh`, `replay_retained_family`, `SoftResetTarget::send` in [lifecycle.rs](../../src/peer_manager/lifecycle.rs), `reset_unrefreshable_restore` in [policy.rs](../../src/peer_manager/policy.rs) |
| `Validate`, `Deliver`, `Tell` | `ValidationRefreshQueue` in [main.rs](../../src/main.rs), `revalidate_import_validation_dependents`, `revalidate_import`, `refresh_validation_dependent` in [policy.rs](../../src/peer_manager/policy.rs) |
| `Request` from `waiting` | `refresh_validation_dependent` signals `owed_import_refresh` after withdrawal; `settle_owed_import_refresh` in [commands.rs](../../crates/transport/src/session/commands.rs) takes the retry |
| `Occupy`, `Release` | A session turn that keeps validation commands out (`run_loop` in [session/mod.rs](../../crates/transport/src/session/mod.rs)) |
| `SettleOwed` | `settle_owed_import_refresh` in [commands.rs](../../crates/transport/src/session/commands.rs), `PeerHandle::owed_import_refresh` in [handle.rs](../../crates/transport/src/handle.rs), and the Established path in [fsm.rs](../../crates/transport/src/session/fsm.rs) that empties the slot |
| `Contents` | `DatasetHandle::refresh_batch` in [datasets.rs](../../crates/policy/src/datasets.rs), `prepare_dataset_dependents`, `settle_dataset_dependents` |
| `Set`, `Widen`, `TurnOff`, `Narrow` | `set_retain_pre_policy`, `apply_retention_rule`, `set_rule` |
| `Lose`, `Down`, `Return` | `execute_actions` and the Established path in [fsm.rs](../../crates/transport/src/session/fsm.rs), `finish_connection` in [handle.rs](../../crates/transport/src/handle.rs) |

## Bounds

Two to four routes, two policies, two or three kinds of route and a page of one
route. Except in the steady shapes, each run allows at most one to three
updates and one or two changes of each other kind. `steady` has one family and
`steady-families` has no updates. The deadline is one tick of a clock that may
stop, so a run says nothing about real times.

The sweep removes any one ended route in place of a page. A refresh that times
out counts what was not re-sent as gone. In `validation-timeout` the model
assumes that commands get a reply, except for the first reply: it combines
withdrawal and pickup of the retry in one step and checks the families
refreshed, not when the session takes the retry or how it combines several
changes. In `busy` a validation pass that reaches a session in a turn times
out at once. `SettleOwed` takes the slot and starts a full replay or asks
the peer for every family. TLC must reach a second timeout before `Release`
ends that service turn. Each run allows two changes and one reconnect. The model
assumes that the RIB has room again at some time.

It leaves out:

- several updates handled between two checks of the allowance, and one update
  with many routes. One that withdraws a family's last route and announces
  another is a withdrawal and then an announcement here, which is the order in
  the code. Data that change while an update is evaluated are left out too
- a lookup that finds only ended routes and ends in the same page. It opens no
  allowance in the code. Here a page holds one route, so each lookup waits for
  the next turn. A session test covers this
- the grace period of the deadline while input waits for the RIB
- a received-prefix limit with `"shutdown"`, and what `"warning"` reports
- an edit that adds, removes or changes a received-prefix limit, and one
  together with a limit on paths, which then counts refused paths as well
- an aggregate limit that is lowered alone, which acts from the next update on
- an action that an edit of the limits alone changes from `"warning"` to
  `"shutdown"`, with more paths accepted than the limit
- a limit per family for both families at once, and one that counts other
  address families
- RPKI and ASPA changing on their own: there is one kind of validation data. An
  ASPA change on an iBGP session is no change
- a dataset and a policy that change in one operation, and a dataset change that
  is taken back
- a dataset change while a peer that came back by graceful restart has yet to
  send its End-of-RIB. It runs over the routes the peer sent since
  (`retained_input_settles`). No shape combines the two
- a refresh that an operator asks for
- how a busy session's validation pass races the end of its turn: the pass
  either runs or times out as a whole. Nor does it model a validation command
  queued behind the session's other commands, how many Route Refresh frames a
  family request becomes, or an owed request taken during a held marker or
  while the manager is still asking the session for something else
- an owed request that asks every family for its routes although the kept
  routes can be checked locally. The daemon sends it for a policy or dataset
  change whose own refresh is still owed. That request also does all
  that the retry in the model does
- attribute groups and chunks that mix routes, and dampening
- limits together with parked refresh markers or an overflow of the validation
  rule's bound. An overflow ends an allowance before the peer has answered. It
  takes new routes during the replay, or refused ones of the other family or of
  further paths, to close a session that way. Two new routes are enough if the
  limit and the bound on rejects are both full
  ([validation_retention.rs](../../crates/transport/src/session/validation_retention.rs))
