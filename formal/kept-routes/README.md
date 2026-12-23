# Replaying the routes a neighbor sent

`just check-kept-routes` runs [KeptRoutes.tla](KeptRoutes.tla) with TLC. It
needs Java and uses the [shared runner](../tlc.sh).

With `retain_pre_policy` a session keeps the routes its neighbor sent, and
runs them through import policy again when the policy or the RPKI or ASPA data
change. `[rpki] local_revalidation` keeps a smaller set for a change of data.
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
| `limit`, `limit-none` | A limit with `"block"`, with and without Route Refresh |
| `stop` | A limit with `"shutdown"` |
| `validation` | Only `local_revalidation`, with a bound on rejected routes |
| `switch`, `switch-marked` | Both settings, `retain_pre_policy` turned on and off, without Route Refresh and with enhanced route refresh |
| `steady`, `steady-families` | A policy change while the data never stop changing. In `steady` updates never stop either |
| `fix-…` | The planned fixes, see below |

## Checks

- `Exact`: when nothing is on its way, the accepted routes are what the current
  policy and data accept of the neighbor's current routes. There are two
  exceptions. A change of data on a session with neither whole input nor Route
  Refresh is only reported. A `"block"` limit may leave a route out.
- `NoneBack`: at every step, no route that the neighbor withdrew, or did not
  re-send in a refresh, is accepted.
- `WholeIsWhole`: a family called complete holds what the neighbor sent.
- `RestartCurrent`: while the neighbor is away, no route retained for Graceful
  Restart shows an older policy.
- `Bounded`, `ShortQueue`: the store and the queue of lookups stay in bounds.
  With only `local_revalidation` the bound is on rejected routes.
- `SettingApplied`: a setting turned off leaves no store once work is done.
- `FairStop`: a limit stops no session whose accepted count is within it.
- `Reaches`: a policy change reaches every accepted route.

The script requires that the unusual states are reached: overflow during a
walk, a walk that runs again, a failed change that is rolled back, a refresh
during a walk, a waiting marker, a sweep beside a replay, a partial family.

It also puts back defects the code once had, and expects each to fail:

| Fault | Defect |
|---|---|
| `lost-replay` | Overflow dropped routes that waited for a new policy, and the session went on |
| `one-refusal` | One family that could not be refreshed kept the next from its replay |
| `late-off` | The setting turned off stayed in force after an overflow ended the work |
| `revived` | A route whose refresh had ended without it counted as a replacement |
| `capped` | A rejection withheld by the path limit left the route it replaced |
| `whole-early` | A family was called complete during a refresh or its sweep |
| `long-queue` | Lookups went on queueing during a walk of the whole table |
| `split` | A policy ran under the previous policy's limit |
| `starve` | Each change of data sent a running walk back to its start |

`partial`, `replay-waiting`, `no-restart` and `extra-reject` remove a rule in
the same way: an incomplete family is not replayed, a route that waits to be
re-sent is skipped, a new policy starts a walk over, and the bound on rejected
routes is exact.

## Known counterexamples

Without Route Refresh, three properties do not hold for the present code when
the session has a limit on accepted routes. During a replay the previous
policy's routes still use the slots that the new policy's routes need. The
script expects these counterexamples:

- `FreeSlot`: `"block"` withholds a route and forgets it. When the slot is
  free, nothing brings the route back.
- `DataApplied`: the withheld route leaves the family incomplete, so the next
  change of RPKI or ASPA data is not applied.
- `NoOrderStop`: `"shutdown"` stops a session although all that the new policy
  accepts fits the limit.

`DataApplied` also fails in `switch`. With `local_revalidation` a session holds
all that a change of data needs. Turning `retain_pre_policy` on marks it
incomplete, because the other refused routes are missing. Without enhanced
route refresh it stays so until the session resets, also after the setting is
turned off, and without Route Refresh changes of data are then not applied.
`fix-switch` and `fix-switch-marked` go on using such a store for changes of
data.

The other `fix-…` shapes check a planned fix for limits. When a fix is in the
code, give the other shapes the same rules and drop its known counterexamples.

- A withheld route stays in the store. Free slots feed it to the lookups, a
  page at a time, after every change of the count.
- While work is queued, `"shutdown"` acts at the limit plus the accepted count
  at the last change, or at an earlier such bound if that was higher. One
  normal check follows when the work is done. The replay deadline ends this
  early.
- A walk withdraws a refused route even if a refresh has yet to re-send it.

If the store itself is lost to an overflow or to the setting, a session
without Route Refresh gets no withheld route back, as today.

`OutKept`, `HoldBound` and `LimitMet` check the withheld routes, the higher
bound and the check at the end. The faults `fixed-hold`, `first-hold`,
`skip-waiting`, `one-turn` and `all-free` each leave out one part. Two passes
over the store, removals first, are not used: they need the same parts and add
restart rules of their own.

## Action map

| Model | Code |
|---|---|
| `Keep`, `OverflowOne`, `OverflowAll` | `insert` and `omit` ([validation_retention.rs:666](../../crates/transport/src/session/validation_retention.rs#L666)), `overflow_all`, `overflow_family` (`:416`) |
| `Whole`, `Covers` | `gap` (`:463`), `retained_input_covers` (`:1575`) |
| `Owe` | `refresh_unicast_after_overflow` (`:1627`), `reset_for_lost_replay` (`:1323`) |
| `Walk`, `Restart`, `WalkAll` | `start_walk` (`:885`), `restart_walks` (`:892`), `walk_all` (`:796`) |
| `Enqueue`, `Look` | `enqueue` (`:777`), `scan_page` (`:808`) |
| `Pass`, `Chunk` | `walk_page` (`:901`), `take_chunk` (`:937`), `advance_revalidation` (`:1244`) |
| `Turn`, `Settle` | `advance_retention` (`:1231`), `sweep_page` (`:519`), `begin_retention_turn` (`:1177`) |
| `Begin`, `End`, `Late` | `begin_refresh`, `end_refresh` (`:977`), [refresh_accounting.rs:84](../../crates/transport/src/session/refresh_accounting.rs#L84), `:178`, `:252` |
| `Marker`, `Admit` | `on_rib_admission` ([inbound.rs:1724](../../crates/transport/src/session/inbound.rs#L1724)), `refresh_boundary_held` (`refresh_accounting.rs:417`) |
| `Announce`, `Resend`, `Withdraw`, `Unsafe`, `Evaluate`, `Forget` | `process_decoded_update` (`inbound.rs:2932`), `update_validation_retention` (`validation_retention.rs:1348`) |
| `Limits`, `Evaluate` | [session/mod.rs:1721](../../crates/transport/src/session/mod.rs#L1721), `:1857`, `:1919`, `:2076` |
| `Change`, `Install` | `UpdateImportPolicy` ([commands.rs:2216](../../crates/transport/src/session/commands.rs#L2216)), `install_import_limits` (`:183`) |
| `Request`, `Finish` | `answer_route_refresh` (`commands.rs:379`), `SoftResetTarget::send` ([lifecycle.rs:5043](../../src/peer_manager/lifecycle.rs#L5043)), `reset_unrefreshable_restore` ([policy.rs:4915](../../src/peer_manager/policy.rs#L4915)) |
| `Validate`, `Deliver` | `ValidationRefreshQueue` ([main.rs:2105](../../src/main.rs#L2105)), `revalidate_import_validation_dependents` (`policy.rs:6503`), `revalidate_import` (`validation_retention.rs:1138`) |
| `Set`, `Widen`, `Leave`, `Narrow` | `set_retain_pre_policy` (`validation_retention.rs:1522`), `apply_retention_rule` (`:1487`), `set_rule` (`:377`) |
| `Relimit`, `Expire` | `UpdateRuntimeConfig` (`commands.rs:2354`), the timer in `session/mod.rs:4110` |
| `Lose`, `Down` | [fsm.rs:2095](../../crates/transport/src/session/fsm.rs#L2095), `finish_connection` ([handle.rs:1905](../../crates/transport/src/handle.rs#L1905)) |

## Bounds

Two or three routes, two policies, two attribute values and a page of one
route. Except in the two steady shapes, each run allows at most one to three
updates and one or two changes of each other kind. `steady` has one family and
`steady-families` has no updates.

The sweep removes any one ended route in place of a page. A refresh that times
out counts what was not re-sent as gone. The model leaves out Add-Path beyond
the one case in `capped`, the received-prefix limit, attribute groups and
chunks that mix routes, dampening, and other address families. A limit is not
combined with overflow, session loss or Graceful Restart, except in
`fix-block-local`. It assumes that commands get a reply and that the RIB has
room again at some time.
