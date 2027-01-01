# Which RIB inputs may pass the queue head?

Run `just check-inbound-order` from the workspace root with Java, Bash and
GNU coreutils. [The shared runner](../tlc.sh) checks the TLA+ tools 1.8.0
jar against its pinned hash. The first run needs curl unless `TLA2TOOLS_JAR`
points to a local copy. This is a local TLC check, not a Rust replay.

[InboundOrder](InboundOrder.tla) gives each arrival a number. One RIB
processes it immediately. The other parks it, then chooses between FIFO,
the first eligible small UPDATE and work on a running departure. More
input can arrive between steps. At every empty queue with no job, compare
both received tables (including stale bits), the Loc-RIB and the stable
client's table. For example, if a stale winner goes away at End-of-RIB
and a second source then announces the prefix, the client must see the
withdrawal. Comparing only the last winner would miss that error.

[WaitingInput](WaitingInput.tla) is a second, smaller model for messages
that wait [beside the queue](#messages-that-wait-beside-the-queue) while a
table build owns the actor. The same command runs both.

## What the checks mean

- `History` compares changes per prefix, including withdrawals, with one
  message per distribution window. Repeating a row is not a change. The
  relative order of different prefixes can change. In the daemon a wider
  window can also coalesce intermediate changes. The [Rust oracle](../../crates/rib/src/manager/tests/inbound_overtake_oracle.rs)
  checks that case separately.
- `PerPeer` compares each session's sequence of admitted numbers with the
  corresponding prefix of the FIFO sequence. `Inbound` compares the sender's
  paths and stale set at every sweep and the rows left afterwards.
- `Outbound` lets the client's initial marker become due at any cut. When
  it goes out, the received rows must match a fresh selection over admitted
  input. A refresh sends a full image before its basic End-of-RIB. Its
  answer can include an UPDATE that passed the request. It must cover the
  table at dispatch, not the one at arrival. Queued work alone does not
  hold a marker. `Tables` also checks the number of answers at rest.
- `Position` keeps the remaining arrival numbers in order. `HeadService`
  allows one ordinary pass, then requires the head at the next ordinary
  admission, even if the last pass was during departure. `Paid` allows one
  extra pass per 16,384 completed input slots, retired keys or receiver-keys
  during a job. A pass spends the whole balance. FIFO dispatch of an
  independent head costs no such credit. `Fenced` checks admission against
  the job's original keys even after the source loses its last path.
  The model covers unicast. In the daemon, EVPN and VPN pages can follow in
  the same job. They own no unicast key, so its fence ends with the unicast
  pages. An EVPN or VPN UPDATE of another peer passes every page the same way
  as an `Independent` head: it shares no unicast key with the job. Parked VPN,
  EVPN or FlowSpec routes without unicast rows have no visible key, so a small
  UPDATE of another session passes them as it passes a bulk message for other
  keys. The daemon closes the lane while FlowSpec validity reads unicast paths.

- `LaneQuiet` forbids a message from passing if it holds fleet rows or
  its epoch has more than 16 unfinished rows. `HeadPriority` forbids
  passing an admissible small head that satisfies the same priority rule.
  `Across` and `Independent` still apply even when the head has no
  priority. `Paid` counts departure credits, not fleet rows.

The bound counts **admissions**, not polls or milliseconds. Inspections,
queries and failed attempts that put the same head back spend no admission.
Each page consumes one item and each dispatch removes one message. With
finite input only the drained state can loop; TLC checks for deadlock.

## Where the rules come from

This covers both models.

| Rule | Source |
|---|---|
| `Tables`, `History`, `PerPeer` | RFC 4271 §3.1: a later route of a session replaces the earlier one. Which input may pass which: our own documentation only, the [primary queue](../../docs/reference/rib-lifecycle.md#overview) |
| `Answered` | RFC 2918 §4 and RFC 7313 §4: the answer is the whole table |
| `Outbound` | RFC 4724 §4.1 and §4.2 for the marker, RFC 2918 §4 for the refresh |
| `Release` | RFC 4724 §4.1 |
| `HeadService`, `Paid`, `LaneQuiet`, `HeadPriority` | Our own documentation only: the primary queue and the fleet input bound |
| `Inbound`, `Position`, `Fenced`, `Flow` | Internal consistency; no outside source |

## Action map

Paths below are in [the RIB manager](../../crates/rib/src/manager/). The
mapping is manual. The overtake tests live in `tests/inbound_overtake.rs`.

| Model | Rust |
|---|---|
| `Msg`, `PaidMsg`, `LoadedMsg`, `Priority` | `ingest_budget.rs`: `IngestPermit::holds_fleet_rows`, `IngestPermit::epoch_unfinished`; `parked_primaries.rs`: `priority_peer` |
| `Arrive`, `Across`, `Candidate` | `parked_primaries.rs`: `classify`, `Ahead::could_pass`, `Ahead::passes`, `priority_peer`, `read_ahead`, `decide_tail` |
| `CanPass`, `Dispatch`, `Admit` | `mod.rs`: `take_overtake`, `drain_primary_unit`, `run_actor`, `admit_fifo`; `parked_primaries.rs`: `priority_peer`, `small_head`, `take_candidate`, `admitted`, `put_classified` |
| `Apply`, `Complete`, `Publish` | `mod.rs`: `handle_update`, `traced_route_chunk`; `peer_lifecycle.rs`: `handle_peer_up`, `handle_peer_down`; `route_refresh.rs`: `handle_route_refresh_request`, `resolve_end_of_rib_with_readiness` |
| `Best` | `../best_path.rs`: `stale_tier`, for the rank of long-lived stale paths |
| `Begin`, `Independent` | `source_departure.rs`: `install_source_departure`, `SourceDeparture::independent_routes`, `SourceDeparture::owns_no_key_of`; `graceful_restart.rs`: `RetentionPages::source_left` |
| `Page`, `Finish` | `source_departure.rs`: `poll_source_departure_unit`, `select_departure_input_page`, `advance_source_departure`; `graceful_restart.rs`: `retention_page` |
| `Send`, refresh answer | `eor_hold.rs`: `eor_holds`, `settle_eor_now`, `finish_source_departure_markers`; `route_refresh.rs`: `handle_route_refresh_request` |

## Bounds and exceptions

Two unicast senders, one possible BGP-LS supplier and one stable client.
Two visible prefixes. Long-lived stale paths lose to all others; a path kept
in an ordinary restart keeps its rank. A wins ties except at the client when
the supplier makes B closer. Six starts cover one path, an ordinary and a
long-lived stale path, competing paths, topology and a selection gate that can arm
on A's return. TLC explores up to three arrivals from `Inputs` and four
six-message orders with arbitrary service between arrivals. They cover
repeated passes of one head, reconnect, partial replay and stale sweep.
One job detaches a table, marks it stale, or removes a `NO_LLGR` path on
promotion. Each page represents a full credit's work, including one page
outside the visible prefixes. Selection and delivery of a page are atomic.

A small message has one row (Rust admits up to 16). Its classification is
an input: paid, free with more than 16 unfinished rows in its session
epoch, or quiet (other free or unmetered input). The model does not count
permits or simulate their return. It samples one classification per message,
not changes while parked. Both classes without priority can be passed just
like bulk messages, which have one visible key. An inbound refresh reply
is ordinary route input. Refresh uses the large-table case (at least 10,000 prefixes
including background routes); below that threshold it stays FIFO. The
model rechecks eligibility at every seam, so it can also try orders lost
to a one-time parking decision, a read budget or a missed opportunity.
It omits the hash index, queue capacity, timer cutoffs, staged session
context, competing jobs (the second model has one), writer backpressure and transport. A refresh is
one complete answer, not a coalesced cohort or a request during a hold.

**No outbound prefix limit.** With one free slot, admitting y before x can
change which route the client gets permanently. The daemon disables the
lane for any such limit. Conditional advertisements and RFC 9117 FlowSpec
validation also couple different prefixes and are excluded. Selection
holds are included: the lane closes even before the gate arms, and release
is atomic here. Other families, Add-Path, policy changes, session collisions
and the details of best-path ranking are outside this check.

[The recipe](check.sh) requires examples of ordinary and paged passes,
including two passes of the same head and a quiet candidate passing both
kinds of busy small head. The negative runs remove each priority check
(`paid`, `loaded`, `headpass`) and the other rules one at a time.
Each negative run must violate its named invariant with TLC exit 12. A
parse error, timeout or failure of a different property fails the recipe.

## Messages that wait beside the queue

An operator's policy change for A waits for a paged table build. A session
end or a refresh from A must run after that change, but need not hold up
other input. The reference applies the change and then every arrival at
once. The other machine keeps up to two such messages in an ordered window
and lets later input pass them. After the commit they return to the front
of the queue. Both A and B send routes, refresh, finish their tables,
disconnect and return. A can also open and close a refresh window. An
operator's resend (`OperatorRefreshOutbound`) waits on the same request path
as a peer refresh: `owe_operator_refresh` defers per-family answers with
Enhanced Route Refresh, and `handle_refresh_peer_outbound` forces the resend
otherwise. The model's single refresh message covers either source.

- `Tables` compares the received tables, stale sets, policy, selection gate
  and both clients' tables when everything has settled.
- `PerPeer` allows one exception to a session's own order: its routes and
  End-of-RIB may pass its own waiting refresh. The first model has no such
  exception, because there a refresh never leaves the queue.
- `Answered` requires every answer to A to show the new policy. An answered
  refresh takes in the other client's refresh behind it only if that one
  need not wait.
- `Release` forbids opening a restart's selection gate while a waiting
  session end would start its peer over.
- `Flow` requires that a route at the head never waits for the build unless
  its own session has ended. A strict per-session order fails it.

| Model | Rust |
|---|---|
| `Decision` | `first_group_order.rs`: `primary_intake_for`, `intake_for`, `reload_route_intake`, `ordered_peer`, `applies_before_writer`, `marker_passes_retained_end`, `holds_earlier_input_of`, `first_group_writer_affects_peer`; `intake.rs`: `resend`, `waits_beside_fifo` |
| `Dispatch` with `shared` | `route_refresh.rs`: `take_refresh_cohort`; `first_group_order.rs`: `parked_head_applies` |
| `Waiting`, `writer` | `first_group_build.rs`: `first_group_pending_writer` |
| `Commit` | `first_group_order.rs`: `take_first_group_deferred_intent` |

TLC explores four arrivals with a build of two pages. In half of the runs
the reload builds its own table, which admits only routes. In half, a second
change for another client keeps the window waiting after the first commit.
The table is one visible prefix for A and two for B. The window holds two
messages where Rust holds eight. The model leaves out a full window that
also holds policy commands, an armed timer (which runs the window in
place), outbound prefix limits and the routes a build repairs.
