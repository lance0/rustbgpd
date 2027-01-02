# RIB lifecycle

> **Document class: REFERENCE.**

Follow a session and its routes through the RIB, stage by stage, and see which path each session shape takes and how much of it has been measured.

The RIB is one task. It owns every received route, the best paths and
everything advertised, and it does one thing at a time. So the useful
question about any operation is: how long is the longest single turn, and
what waits behind it? The answer depends on the shape of the session. This
page gives it per shape and per stage.

It was written for v0.84.0. Later changes updated the sections they touched;
the [policy](#policy-or-config-change) and [restart](#restart) sections were
last checked in full against v0.87.0.
rustbgpd is public alpha overall; nothing here is a compatibility promise.
The [stability guide](stability.md) says which route-server and
route-reflector surfaces carry the narrow v1 contract and which families
(EVPN beyond scoped reflection, VPN FlowSpec, the Linux dataplane) stay
alpha. If this page and the code disagree, the code is right.

## Shape by stage

Read a row for your session shape. Each cell names the longest unit of work
at that stage.

- **paced**: the work is split into bounded turns *and other peers' updates
  run between them*. A named test or a public receipt shows it.
- **bounded turns**: the work is split into turns, and readiness probes are
  answered between them, but other peers' updates stay queued until the
  whole operation (or the stated part of it) finishes. Splitting work into
  turns is not the same as admitting unrelated input.
- **one turn**: one RIB turn that grows with the table (or with the routes
  of the peer or receiver involved). Every peer's updates, operator reads
  and timers wait behind it. Readiness probes are still answered at
  checkpoints inside it.
- **not measured**: no public receipt covers this shape at this stage. The
  path is from the code; its duration is unknown.

Turn sizes named on this page (1,024 routes, 8 or 16 members, 20 ms) are
strides and budgets checked between units of work, not hard caps. A turn
finishes the unit it is in, and one unit can be a whole table.

| Shape | [Session comes up](#session-comes-up) | [Steady state](#steady-state) | [Receiver falls behind](#receiver-falls-behind) | [Refresh, ORF, RTC](#refresh-orf-and-rt-constrain) | [Policy change](#policy-or-config-change) | [Restart](#restart) | [Session ends](#session-ends) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Plain unicast, grouped | Table build **paced** ([receipt](../perf/first-group-build-registration-2026-11.md)); initial table **paced** from 10,000 routes | Read gate and window bound the input ahead of another peer's update, not one pass | Resync **paced** from 10,000 routes | **one turn** per request; queued requests share it | At most 1,024 prefixes switch between permitted and denied: **bounded turns**, updates held until the inventory is sealed. Otherwise one shared turn; an eligible destination table is built in pages first | **paced** between batches; input held inside a batch | Selection **paced** above 1,024 unicast slots, otherwise one turn. Large fanout **paced** |
| Group-shareable export policy | Single-best unicast table build and initial table **paced** | As plain | As plain | As plain | As plain | As plain; not measured with policy | As plain. Policy shape not measured |
| Route-server control, single best | Table build **paced**, with the first client's control index; initial table **paced** from 10,000 routes, also for each client of a rejoining cohort | As plain; not measured | As plain; not measured | As plain; not measured | As plain; not measured | As plain; not measured | As plain; not measured |
| BGP Role `route_server` or `provider` | As the same client without a role; not measured | As plain; not measured | As plain; not measured | As plain; not measured | As plain; not measured | As plain; not measured | As plain. Role shape not measured |
| BGP Role `route_server_client`, `customer` or `peer`, which can withhold a route | Table build and initial table together in **one turn**; not measured | As plain; not measured | Resync **one turn**; not measured | As plain; not measured | Clean cohort and occupied-destination shared batch as plain if nothing is OTC-blocked; paged reload build and cold shared batch always refused; not measured | As plain; not measured | As plain. Role shape not measured |
| Route-server per-client best | Cold eBGP unicast group build with a shared export policy or none, and with no role or with `route_server` or `provider`, and initial table **paced**; with a policy that reads the client's address, ASN, peer group or neighbor set, private and **paced** from 10,000 routes | Window; per-client ranking not measured | eBGP, also with a shared export policy: as plain. Not measured | One turn per request, never shared | A cohort's table is built in pages from 10,000 routes, then committed in **one turn**; other members **paced** by command | **paced** between batches, as plain; a crowded prefix alone | Selection **paced** above 1,024 unicast slots, otherwise one turn. Quiet delivery can use larger pages when all receivers are grouped |
| Kept private: ORF | Initial table **one turn**, at the first ROUTE-REFRESH; not measured | Window; work grows with receivers | **paced** row cursor; fallback resync one turn | One turn per request | Members **paced** by command. From 10,000 routes, the unicast table of a client without an update group before and after goes out in **pages** behind the command, one client after the other; otherwise a whole-table resync each. Not measured | **paced** row cursor | Large fanout **paced**. Private single-best measured |
| Kept private: Add-Path send, ORR vantage, a policy that reads the client, conditional advertisement, slow-peer isolation | Initial unicast table **paced** from 10,000 routes, also with per-client best and while a restart holds one of two unicast families; with an outbound prefix limit, **one turn**. Measured at 400,000 routes only for a policy that reads the client | As ORF | As ORF; not measured with several paths | One turn per request | As ORF | As ORF; not measured with several paths | Large fanout uses narrow key pages for Add-Path. Not measured |
| Dual-stack (IPv4 and IPv6 unicast) | As its row above; one table holds both families | As its row above | As above, per family | Per family | As its row above | Each family released separately | Selection as its row above; separate unicast pages per AFI |
| Unicast plus EVPN or VPN | Grouped single-best reflector clients with unicast and VPN, optionally RT-Constrain: unicast **paced** from 10,000 routes, VPN and RT-Constrain one turn each. Unicast of a client that is kept private as in that row. Any other unicast table beside VPN or EVPN **one turn**. Large private EVPN and single-best VPN **paced**; grouped VPN **one turn**. Empty RT interest skips private VPN and EVPN inventories | EVPN fanout in **bounded turns**; later input waits for it | EVPN and private VPN **paced** cursor; grouped VPN: member resync one turn | One turn; RT change walks the group VPN table | Grouped single-best reflector clients with unicast and VPN, optionally RT-Constrain: the unicast destination table in **pages** from 10,000 routes, VPN compared in the shared last turn. Otherwise members **paced** by command. Not measured | Unicast as plain; VPN and EVPN selection one turn, private rows by cursor | Large unicast fanout **paced**. EVPN and VPN selection and fanout **paced**. Last member's group output **paced**, including VPN and per-client best paths, unless the group owns EVPN routes |
| Labeled unicast | Fresh single-best table **paced** from 10,000 routes without outbound prefix limits; otherwise one turn | One message at a time; not measured | **paced** cursor per AFI; fallback resync one turn | One turn; not measured | Members **paced** by command; not measured | Selection one turn; rows by cursor; not timed | Labeled routes in teardown turn. Not measured |
| Group member holding a private family | With at most 1,024 FlowSpec rules and no other family: unicast **paced**, rules sent as the pages start. Large private EVPN and labeled unicast as above. Otherwise the private family is built in the initial-table turn | Private family staged per receiver | EVPN, labeled, FlowSpec or BGP-LS cursor; far behind: a capture of the group table. FlowSpec beside a unicast resync: as when the session comes up | As the family's row | Members **paced** by command; not measured | Private family follows from the resync ticks | By family. Large unicast and FlowSpec fanout **paced** |

How to read the rows:

- **Grouped** sessions share one staged table per update group. A session
  is grouped when its export result is the same as its group's for every
  route: same export-chain content, eBGP or iBGP and reflector-client
  status, role, RFC 1997 community handling, per-client best, LLGR
  families, shared families (IPv4 and IPv6 unicast, VPNv4 and VPNv6) and
  whether RT-Constrain was negotiated
  ([`GroupKey`](../../crates/rib/src/manager/update_groups.rs)).
  RT-Constrain is not a shared family: its rows stay private to each
  session, grouped or not (`owing_family_in_scope` in
  [`outbound_owing.rs`](../../crates/rib/src/manager/outbound_owing.rs)).
  When an RT-Constrain client connects with no Route Targets, the RIB
  skips its private VPN and EVPN inventories. A new VPN update group
  still builds its shared table at registration. The client receives no
  VPN routes until it requests them. A returning client with retained
  interest receives matching routes without a new request.
- **Kept private** sessions hold their own unicast Adj-RIB-Out although
  their families could be shared. The classifier
  ([`classify_update_group`](../../crates/rib/src/update.rs)) keeps a
  session out of every group, in this order of precedence, when:
  - its export policy reads the peer (peer-context policy);
  - it sends Add-Path (its own row, because it holds several paths per
    prefix);
  - it has per-client best together with VPN or RT-Constrain (per-client
    best on unicast alone is grouped: its own row);
  - it has an ORR vantage (optimal route reflection);
  - it negotiated receiving an Address-Prefix ORF (kept private for the
    session even before a filter is installed or after a reset clears it);
  - it has conditional advertisements attached.

  Slow-peer isolation is decided at run time, not by the classifier: with
  `slow_peer_isolation` set, a group member flagged slow is taken out of
  its group and kept private until the flag clears (`group_key_without_chain_id`
  in [`membership.rs`](../../crates/rib/src/manager/update_groups/membership.rs)).
  All of these read the kept-private row.
- **Group member holding a private family** is a different case: a session
  that shares unicast with its group while it also negotiated a family the
  RIB never shares. EVPN, labeled unicast, FlowSpec, BGP-LS and
  RT-Constrain rows are always held per receiver, even for a group member.
  Groups share IPv4 and IPv6 unicast and VPN.
- Most row-cursor tests use single-path private receivers. An Add-Path
  receiver takes the same cursor, keyed by prefix; one that is sent every
  path of a prefix takes one prefix (VPN: one key) a step in the labeled
  and VPN tests. The pages of its unicast initial table are the exception:
  they hold up to 1,024 prefixes. No Add-Path cursor has been timed.
- Rows combine. A dual-stack route-server client with export policy reads
  the export-policy row (and the per-client-best row if that is set), with
  the dual-stack row for what is per family.

What backs each **paced** and **bounded turns** mark:

- *Comes up, plain unicast.* The
  [first-group build receipt](../perf/first-group-build-registration-2026-11.md),
  and the work counts in tests named under
  [Session comes up](#session-comes-up). At 1M routes, during the first
  policy-free plain-unicast group build, unrelated UPDATE latency fell from
  2,209 ms to 0.60 ms. The same receipt times the single-turn initial
  replay for that policy-free shape. The group-shareable export-policy row
  uses the work-count and synchronous-result tests described below. The
  paged replay is backed by those work counts and is not timed.
- *Comes up, Add-Path send.* `an_add_path_first_table_reads_one_page_per_step`
  in [`tests/add_path_first_table.rs`](../../crates/rib/src/manager/tests/add_path_first_table.rs)
  counts the candidate paths each step of the drain reads: at most one page of
  1,024 prefixes, at 4,096 and 8,192 routes and with 8 and 32 clients joining
  together. An actor poll runs steps until about 20 ms are spent, so it can
  read several pages. A resync tick has two lanes, owed rows and resyncs. Each
  can take a page even when the time is spent, for two in all with any number
  of clients. Work counts, not timings.
- *Steady state.* The read-gate test named under
  [Steady state](#steady-state) and the window thresholds. It bounds the
  input ahead of another peer's update, not the cost of one pass, so the
  cell is not marked paced.
- *Falls behind, row cursor.* `a_whole_family_debt_drains_in_bounded_steps`,
  `a_step_is_at_most_one_chunk_of_keys` and
  `a_cursor_drain_is_charged_and_takes_no_operation` in
  [`tests/owed_row_cursor.rs`](../../crates/rib/src/manager/tests/owed_row_cursor.rs);
  for EVPN, `an_evpn_debt_drains_in_bounded_steps` in
  [`tests/owed_evpn_cursor.rs`](../../crates/rib/src/manager/tests/owed_evpn_cursor.rs);
  for labeled unicast,
  `a_labeled_release_drains_in_steps_of_one_chunk_charged_and_unlatched` in
  [`tests/owed_labeled_cursor.rs`](../../crates/rib/src/manager/tests/owed_labeled_cursor.rs);
  for VPN, `a_vpn_release_drains_in_steps_of_one_chunk_charged_and_unlatched`
  in [`tests/owed_vpn_cursor.rs`](../../crates/rib/src/manager/tests/owed_vpn_cursor.rs);
  for FlowSpec, `flowspec_cursor_drains_in_chunks_charged_with_one_marker`
  in [`tests/outbound_owing/flowspec_cursor.rs`](../../crates/rib/src/manager/tests/outbound_owing/flowspec_cursor.rs);
  for BGP-LS, `bgpls_cursor_drains_in_charged_pages_before_one_marker`
  in [`tests/outbound_owing/bgpls_cursor.rs`](../../crates/rib/src/manager/tests/outbound_owing/bgpls_cursor.rs).
  Work counts, not timings. The cursor runs from the resync tick, and route
  input is served between ticks.
- *Policy change, clean cohort: bounded turns.*
  [ADR-0105](../adr/0105-grouped-export-policy-transition.md) and its
  [receipt](../perf/prestaged-transition-inventory-2026-10.md): 700 peers
  with export policy, 400,400 prefixes. The receipt measured an
  attribute-only change. The path also takes a change that switches at most
  1,024 prefixes in total between permitted and denied, within the limits
  under [Policy or config change](#policy-or-config-change). While the
  transition is pending
  the actor serves readiness at every poll and a bounded number of reads
  between the polls before commit. Route input waits until the inventory is
  sealed; unicast updates can then run between polls, while session
  changes, timers and resync work
  stay queued until the commit finishes or the transition falls back
  (`run_actor` in [`manager/mod.rs`](../../crates/rib/src/manager/mod.rs);
  `an_update_at_a_sealed_seam_reaches_the_outside_receiver_before_the_next_poll`
  in [`clean_transition_wire_order.rs`](../../crates/rib/src/manager/tests/work_scaling/clean_transition_wire_order.rs)).
- *Policy change, members paced by command.*
  `paced_reload_matches_the_per_peer_reference_with_route_chunks_between_steps`
  and `paced_budget_admits_exactly_while_the_predicted_turn_fits` in
  [`tests/evpn_policy_pacing.rs`](../../crates/rib/src/manager/tests/evpn_policy_pacing.rs).
  Ordering and work counts on an EVPN shape; no timing for any shape.
- *Restart, grouped unicast and per-client best.* The tests named under
  [Restart](#restart). Work counts; no public timing.
- *Restart, private receivers.* The selection-release entry in
  [known issues](known-issues.md): 150 private receivers, 150,000 rows, in
  the transport harness, each receiver carrying one family; the longest
  unrelated-peer gap was 0.46–0.52 s for unicast and 0.38–0.40 s for EVPN
  (94 s and 86 s for one turn before the fix).
- *Session ends.* The [departure tests](../../crates/rib/src/manager/tests/source_departure.rs)
  admit an independent UPDATE between pages for grouped unicast, private
  unicast and FlowSpec.
  `grouped_source_departure_bounds_input_visits_through_exact_delivery`
  there bounds the source slots visited per page.
  The [departure receipt](https://github.com/lance0/rustbgpd/pull/3933)
  measures private single-path convergence at 150 receivers × 37,000 routes.
  The initial teardown turn and the limits on admission are described under
  [Session ends](#session-ends).

### Worked example: a route-server client joins a 1M-route table

A single-best route-server client negotiates IPv4 and IPv6 unicast,
uses route-server controls and a shared export policy, and has either no
local role or the role `route_server`. It reaches Established with a million
best routes in the Loc-RIB and no restart hold.

1. **Registration is queued.** If the group already exists, the client
   can use its table. Otherwise it waits for the shared build slot.
2. **The first client builds the table in pages.** The RIB evaluates
   the export policy and indexes the original control communities on
   each page. It repairs changed keys before publishing the table. Other
   peers' updates can run between pages.
3. **The client receives its initial table in pages.** The RIB skips
   the client's own routes and any routes its controls suppress. It sends
   End-of-RIB for each family. A per-client-best session also gets its
   table this way, with or without an export policy. A client whose policy
   reads its own address, ASN, peer group or neighbor set shares no group
   table. Its own table also goes out in pages from 10,000 routes, unless it
   has an outbound prefix limit or waits for its ORF: then it goes out in one
   turn, and other peers' updates wait for it. See
   [Session comes up](#session-comes-up) for other fallback cases.
4. **From then on it is a group member.** A changed prefix is evaluated
   once for the group, not once per client.

What has been measured, and at what shape:

- The shared replay: 50 simultaneous rejoins on a 700-member IPv4 route
  server with 400,400 prefixes, group table already built
  ([receipt](../perf/join-cohort-converged-rejoin-2026-10.md)).
- New members joining a 702-member dual-stack route server with export
  policy and 200,200 prefixes per family: a pass against a 60-second
  complete-export limit, not a turn-length measurement
  ([receipt](../perf/ixp-membership-churn-qualified-2026-09.md)).
- The paced build, for the plain shape only: one iBGP route-reflector client,
  IPv4 unicast, no export policy, at 400,000 and 1,000,000 routes in an
  in-process harness
  ([receipt](../perf/first-group-build-registration-2026-11.md)). The
  initial table after the build was still one turn of 1.3–1.4 s at one
  million routes.
- Nothing public at one million routes for a client with export policy,
  a role or per-client best.

## Overview

```mermaid
flowchart TD
    S["Peer sessions"] -->|"route input, read gate"| P["Primary queue"]
    A["API and operator reads"] --> Q["Query and readiness lanes"]
    P --> R["RIB actor, one task"]
    Q --> R
    R --> I["Adj-RIB-In, one per peer"]
    I --> L["Loc-RIB, best paths"]
    L --> G["Update group tables, shared"]
    L --> O["Private Adj-RIB-Out, one per receiver"]
    G --> C["Outbound channel, one per session"]
    O --> C
    C --> W["Session writer and TCP"]
```

Sessions and the API feed one actor through separate queues; the actor
owns the received routes, the best paths and both kinds of advertised
table, and hands updates to each session over a bounded channel.

- **Primary queue.** Route input, session up and down, End-of-RIB,
  refresh requests and commands, served in arrival order. One bounded
  channel of 4,096 entries in production (only a test override changes
  it).
  - **One exception: a small UPDATE may pass queued session work.** When
    50 members flap at once, their session ends, bring-up messages and
    tables queue ahead of everyone else's input, and each one fans out to
    the whole roster. A unicast-only UPDATE of at most 16 routes from
    another session may be admitted ahead of them, one at each seam: between
    two queued messages, and between two key pages of a paced departure.
    `bgp_rib_inbound_overtake_total{seam}` counts them.
    A small UPDATE that uses shared fleet units stays in line. A table
    refresh can send thousands of these replies. Keeping them together
    lets the RIB distribute their changes in batches. An independent
    UPDATE using a free place can pass them if its session has at most
    16 unfinished rows, including that UPDATE, when the RIB checks it.
    The two free places can come back while a refresh is still running.
  - **What it may pass:** another session's bring-up, teardown, unicast
    route messages, VPN, EVPN or FlowSpec routes that come without unicast
    routes, IPv4 or IPv6 unicast End-of-RIB, and context staged
    before registration. An UPDATE never passes its own session's messages
    or an earlier UPDATE for any of its prefixes. It also waits behind a
    session-up, session-down or End-of-RIB if that peer holds one of those
    prefixes or any BGP-LS route. A context change on a registered session
    also blocks it, for example when a family becomes sendable and exports
    its table and End-of-RIB. BGP-LS counts
    because optimal route reflection can rank every prefix by it. A session's
    own updates and every prefix's updates therefore keep their arrival
    order; two sessions' updates for different prefixes may not.
  - **A deleted neighbor's cleanup.** Deleting a neighbor queues its final
    cleanup behind its session-down. Such an UPDATE may pass that cleanup
    under the same rules as a session-down: not if the neighbor holds one of
    its prefixes, or has routes for one still to be withdrawn. It waits about
    as long as it would if the neighbor were only disabled. An UPDATE that
    names a prefix still to be withdrawn stays in the queue, and later
    independent UPDATEs may pass it.
  - **Queued refresh requests.** At 10,000 or more unicast prefixes in the
    Loc-RIB, one such UPDATE may also pass other peers' queued IPv4 or IPv6
    unicast ROUTE-REFRESH requests, even for the same family. It may pass
    independent route input with them, but not session changes or End-of-RIB.
    The next turn goes to the queue head, which may answer a whole refresh cohort.
    This exception does not apply between departure pages or below 10,000
    prefixes. An UPDATE with more than 16 rows still waits behind the requests.
  - **What closes the lane:** End-of-RIB for any other family, other refresh
    messages, an ORF update, labeled unicast, RT-Constrain or BGP-LS routes,
    a policy change, an injected route, a query,
    any other message kind, a due
    stale-route or hold timer that is draining the input queued before its
    deadline. During a first-group build the lane opens only for a single-best
    join still scanning its unpublished table, without a waiting writer or
    retained commands. The scan repairs changes before publication.
  - **Configurations that keep strict arrival order in this lane:** a defined
    conditional advertisement, because one prefix then gates another's
    export; any configured outbound prefix limit, because unrelated prefixes
    then compete for a receiver's capped slots in arrival order; and RFC
    9117 FlowSpec validation, because a rule's feasibility depends on
    covering and more-specific unicast prefixes. The lane also stays closed
    while a planned restart's selection deferral may still hold a family,
    from before it arms until release finishes. This rule covers only the
    lane for small UPDATEs. What passes a message that waits for a table
    build has [its own rules](#session-ends). A unicast End-of-RIB can
    remove stale routes without naming them, so the actor checks the sender's
    received routes even when only one family is restarting.
  - **The trade:** the small UPDATEs served between queued departures each
    cost one distribution pass, so in a 50-member simultaneous flap on a
    700-member server the withdrawals reach surviving members later at the
    median: about 1.1 times with ordinary traffic and about 1.6 times under
    a steady stream of small UPDATEs
    ([measurement](https://github.com/lance0/rustbgpd/pull/3987)). The
    departure rule below bounds the number of these passes per departure,
    not their wall-clock cost.
  - **Bounds:** after each such UPDATE the queue's head is admitted before
    the next one, so queued work always advances. A paced departure lets one
    pass per 16,384 receiver-keys of its own completed pages, as the first
    work of an actor poll. Beyond the head, the actor reads at most 512 messages per
    opportunity and parks up to 1,024 in all. That fits 113 nine-message
    reconnects (including End-of-RIB) and the small UPDATE. Route hashes and
    table lookups share a 32,768-operation budget per opportunity; checks
    that do not fit wait for the next one. The actor indexes at most 65,536
    parked routes. It holds a message that would cross that limit without
    indexing it, and nothing passes it.
- **Query, summary and readiness lanes.** Operator reads have their own
  lanes ([ADR-0132](../adr/0132-operator-read-path.md)). The readiness
  lane is also served at checkpoints inside long turns, so a liveness or
  readiness probe is answered while route updates wait.
- **Resync tick.** A timer that retries receivers whose channel was full
  and delivers owed rows. It fires 10 ms after some receiver has owed
  rows the tick can run, or an ORR client whose writer has room waits for a
  resync, including when a slower one-second deadline was
  already armed, and every 10 ms while such a backlog remains. That is how
  the RIB notices returned credit, which arrives without a message. The end
  of a restart release also brings the next tick to within 10 ms
  ([Restart](#restart)). Other
  retry work waits one second; an End-of-RIB a full writer refused is
  offered again one second after the first outstanding refusal, on its own
  timer ([Restart](#restart)). A tick checks a 20 ms budget between units of work. That is a
  budget, not a bound: each kind of work takes at least one unit per tick,
  and one unit can be a whole-table resync of one receiver. Test:
  `owed_keys_follow_returned_credit_within_one_backlog_tick` in
  [`tests/outbound_owing.rs`](../../crates/rib/src/manager/tests/outbound_owing.rs).
- **Background owners.** A paced group build, a restart release (between
  its batches) and a policy pre-stage each take alternate turns with the
  primary queue. During a [large source departure](#session-ends), only an
  independent unicast UPDATE, or an EVPN or VPN UPDATE of another peer, at the
  head of that queue can pass between pages.

The loop is `run_actor` in
[`manager/mod.rs`](../../crates/rib/src/manager/mod.rs). The
[architecture page](../explanation/architecture.md#runtime-model) shows
where this actor sits among the daemon's other tasks.

## Session comes up

```mermaid
flowchart TD
    U["Session reaches Established"] --> W["Large, busy table: wait for queued input"]
    U -->|"small or quiet RIB"| J
    W --> J["Register"]
    J -->|"grouped"| E["Join update group"]
    J -->|"private"| V["Own table: in pages at 10,000+ routes, one turn with a prefix limit or ORF"]
    E --> F["First member: build group table"]
    E -->|"later member or queued joiner"| T
    F --> N["Eligible single-best or per-client-best unicast: paced turns. Other shapes: in the replay turn"]
    N --> T["Replay group table: eligible at 10,000+ routes or when a sparse group spans more than one page"]
    T --> X["End-of-RIB per family"]
    V --> X
```

A new session registers at once on a quiet or small RIB. On a large busy
one an ordinary registration waits behind queued input: for a bounded number
of turns if its table goes out in pages, otherwise until a turn finds no
input queued. A session
eligible for the paced build (single-best unicast or eBGP per-client best,
first member of its group)
is deferred on any large RIB, busy or quiet, and builds the group table
in paced turns that run between queued input. A later member skips the
build. Every session then gets its table, in pages if it takes the paged
replay or the paged private unicast table below and otherwise in one turn; for a
first member that did not take the paced build, that is the same turn as the
build.

**Registration.** The transport sends `PeerUp` with the negotiated families
and the session's outbound channel. `register_active_session` in
[`peer_lifecycle.rs`](../../crates/rib/src/manager/peer_lifecycle.rs)
decides between three cases:

- *Inline.* A Loc-RIB under 10,000 routes, or a quiet actor, completes
  the registration in the `PeerUp` turn.
- *Ordinary deferred registration.* With at least 10,000 routes and
  queued work, the registration is queued. Queued registrations complete
  one at a time when no route batch or primary input is waiting. Input that
  never pauses cannot hold back a client whose table goes out in pages: a
  ready group table (the paged replay below) or a private IPv4 or IPv6
  unicast table of its own (the paged private table below). After
  every 64 registration turns that find input queued, the oldest such client
  registers at the next turn with no route batch open. One client registers
  per 64 turns, so a large fleet that reconnects under such input still joins
  slowly. A client whose table goes out in one turn has no such bound, because
  that turn would hold the queued input. It waits for a turn that finds no
  input queued. Settings that cause a one-turn table include the BGP Roles
  `route_server_client`, `customer` and `peer` for a client in an update
  group, an outbound prefix limit, ORF, and most families other than IPv4 and
  IPv6 unicast. A client with its own table pages it when it is otherwise
  eligible, including with a blocking BGP Role or per-client best, and while a
  restart selection hold covers one of its two unicast families. With ORR, its
  registration turn runs one shortest-path calculation if no other client uses
  its vantage, and none otherwise. The first ORR client also builds the
  link-state topology. That work grows with the BGP-LS table, not with the
  route table or the number of vantages. Such a private client waits for a
  pause with an outbound prefix limit, until its first ROUTE-REFRESH opens its
  ORF gate, during a restart selection hold unless the hold covers only one of
  its two unicast families, or with any other negotiated family except an empty
  FlowSpec table. It also waits if the gate of one of its unicast families can
  still close, because no neighbor that the family waits for has connected yet,
  and while the release of one runs. A client that leaves loses its place and
  the next one takes the turn. A new session or export policy is used as it
  stands when the client registers. Tests:
  [`join_wait.rs`](../../crates/rib/src/manager/tests/first_group_build/join_wait.rs).
- *Cold paced build.* A session eligible for the paced build below (with
  at least 10,000 routes in the Loc-RIB) is deferred even when the actor
  is quiet, and its build does not wait for the queue to empty: one
  waiting session is examined per busy turn, so the build starts and
  advances between queued input, and a second cold group can start and
  finish after the first (`advance_busy_first_group` in
  [`first_group_build.rs`](../../crates/rib/src/manager/first_group_build.rs);
  test `busy_primary_fifo_allows_successive_cold_groups_to_start_and_finish`
  in
  [`tests/first_group_build.rs`](../../crates/rib/src/manager/tests/first_group_build.rs)).
  One table is built at a time. Sustained input therefore does not hold
  back the start and progress of these builds; input that outruns a build
  still postpones its join (below).

**Group or private.** The session's negotiated state and export chain are
classified. A groupable session joins the group with its key, creating it
if needed. Any other session keeps its own Adj-RIB-Out.

**First member of a group.** The group has no table yet.

- *Paced build.* `defer_first_group_registration` in
  [`membership.rs`](../../crates/rib/src/manager/update_groups/membership.rs)
  admits a session that negotiated only IPv4 or IPv6 unicast, or these and
  FlowSpec while the RIB has at most 1,024 FlowSpec rules, with an
  optional group-shareable export policy. A single-best reflector client
  can instead negotiate VPNv4 or VPNv6 alongside unicast, with or without
  RT-Constrain. The RIB stages the current VPN winners once, in the turn
  that publishes the completed unicast table. A per-client-best session must
  be eBGP. Both profiles allow route-server controls
  and the BGP Roles `route_server` and `provider`, whose sessions only add
  the RFC 9234 attribute to what they send. The roles `route_server_client`,
  `customer` and `peer` can withhold a route that carries the attribute.
  Replay pages do not keep the record of withheld routes, so those sessions
  are refused.
  It also refuses any family still inside a restart selection hold, except
  one unicast family beside the other. The pages then carry the live family and skip the routes of the
  waiting one, apart from injected routes that the hold lets pass.
  [`first_group_build.rs`](../../crates/rib/src/manager/first_group_build.rs)
  then builds the table privately. Each turn visits at most 1,024 Loc-RIB
  hash buckets or repairs at most 1,024 keys that changed behind the walk,
  and route input takes the turns in between. The table is published only
  when complete, so no joiner sees part of it.
  - *Keys changed behind the walk.* They wait in a repair log of 4,096
    keys. While the log is more than half full, every build turn repairs
    instead of walking (`take_registration_page` in
    [`loc_rib.rs`](../../crates/rib/src/loc_rib.rs)). When a single-best
    build has the registration turns to itself, it follows at most one route
    chunk of 1,024 keys. Replacing, withdrawing or flapping existing prefixes
    slows that walk without stopping it. A paged source departure or graceful-restart
    expiry gives the active build one private discovery or repair page after
    each retirement page, and after each route chunk of an UPDATE admitted
    during the departure. The build never registers a client, joins a group,
    publishes its table, or starts a replay while the departure runs. A
    completed scan stays unpublished with its repair scan active until the
    departure ends, including when two graceful-restart or LLGR peers share
    one expiry cutoff. A ready member replay does not consume the build's
    page, and private departure pages do not spend the ordinary lag budget
    that hands the slot to a waiting command or seals its commit frontier.
    The first ordinary page after the departure checks that budget and any
    scan rewinds that added up in the meantime.
    Per-client-best builds do not take these private departure pages:
    their candidate ranks wait for the departure, and a large departure can
    overflow their repair log and restart the build. A single unpaced unit
    that changes more than 4,096 best routes at once still overflows the log:
    the partial table is retired, 1,024 slots a turn, and the build starts
    again. A single-best build can restart three times for the same waiting
    session. After a fourth overflow, for example when a peer repeatedly
    refreshes and removes a large table, that session switches to one-turn
    registration at a route-batch boundary. Building the table and sending
    the initial replay in that turn can delay updates and reads for all
    peers. The count belongs to the session, not the group: another waiting
    member can start a build with its own allowance.
    A build that ends because its first client no longer fits the pages also
    counts, for example when the route count keeps falling below 10,000 and
    coming back while a client with IPv4 and VPN waits.
    While about a page of routes changes in almost every turn, the repair log
    does not overflow, but the build cannot finish. If no other work waits
    for it, its first client waits until that ends.
    An RPKI validation walk uses its own paced pages; in the tested
    5,000-route build shape it did not overflow the build.
  - *Second route reflector.* An iBGP neighbor of a reflector that is not a
    client gets the routes of clients only. Each page reads that from the
    route's source. A source whose session is replaced can keep its routes
    and return with another role, and no route change reports that. The
    published tables are updated in that turn. An unfinished build starts
    again and counts `first_group_build/source_changed`. It shares the three
    restarts of a waiting session with the overflows above, and the fourth
    change leads to one-turn registration. A policy change of such a neighbor
    still builds its table in one turn. Tests:
    [`reflector_pair.rs`](../../crates/rib/src/manager/tests/first_group_build/reflector_pair.rs).
  - For a policy build, the repair log keeps the first displaced winner of
    each queued key. The builder uses it to correct private term-hit counts
    before publishing. A change to the founder's export policy, a referenced
    dataset generation change, or an ambiguous evaluation-error history sends
    the founder through synchronous registration. Error history is ambiguous
    when a repair supersedes an error or several errors make the last
    reported error depend on scan order.
    [The registration oracle](../../crates/rib/src/manager/tests/first_group_build/policy_oracle.rs)
    compares the staged routes, denials and policy counters with synchronous
    registration. [The work-count test](../../crates/rib/src/manager/tests/first_group_build/policy_work.rs)
    records the construction work within each actor poll.
  - *Per-client best.* The group ranks candidates within each prefix across
    turns and prepares the first member’s route-server control index as it
    goes. A change to a lower-ranked path can change a client’s export even
    when the Loc-RIB winner stays the same. Such changes queue a fresh ranking
    before the group is published. The build ranks about 128 candidate paths
    per turn, which can be a dozen prefixes or part of one. An export policy
    counts against the same budget: it runs once for each path that the
    ranking reads until it has a winner and a runner-up, so a prefix whose
    paths are all denied costs all of them. Recording and removing its denied
    paths is spread over turns as well. When input changes a prefix that was
    ranked, the policy runs again for its paths. Unlike the single-best build,
    this one does not take the first run off the hit counters, so a policy
    term can count a route more than once.
    [Random histories](../../crates/rib/src/manager/tests/first_group_build/per_client_best_policy.rs)
    compare these tables with a one-turn build. The build ranks few prefixes per
    turn, so sustained input can overflow its repair log. After one
    overflow restart, a second overflow completes the member through the
    one-turn build and replay at a route-batch boundary even while input
    stays queued. A crowded prefix whose partial rank input discards twice is
    ranked whole in one turn, at the cost of that prefix's candidates. That
    forced rank checks every path of that one prefix in one step and is not
    split across turns. It counts against the turn's budget, so the next
    such prefix waits for another turn. On one shared machine at commit `76ec3a12b`, 700
    clients each offering 1, 8 or 1,024 paths for the same prefix took about
    0.36, 1.19 and 152 ms. The 1,024-path case needs very many paths for one
    prefix (every donor at the default Add-Path receive cap); these are
    indications, not a bound, and the highest configurable receive limit was
    not measured. The
    completed group replays to the member in pages (see the initial table
    below). If any registered peer already uses control communities, the
    paged build indexes tagged rows even for a transparent first member.
    Otherwise it skips that cost: the first controlled client to join that
    group later still scans the table in one turn. With an index, a new
    member checks entries naming it or its route server and those suppressing
    announcements to everyone. If every row does so, the member's count
    still takes a full pass in its registration turn.
  - Tests: `registration_finishes_discovery_and_repairs_under_continuing_changes`
    and `registration_coalesces_repairs_and_invalidates_on_the_first_excess_key`
    in [`loc_rib.rs`](../../crates/rib/src/loc_rib.rs) bound a turn's work;
    `imports_during_unpublished_build_reach_both_joiners_before_eor` in
    [`tests/first_group_build.rs`](../../crates/rib/src/manager/tests/first_group_build.rs)
    shows updates installing during a build;
    `multi_chunk_messages_never_restart_the_cold_build`,
    `joiner_registers_during_a_multi_chunk_stream_of_any_length`,
    `actor_finishes_first_group_build_during_withdraw_reannounce_stream`, and
    `actor_finishes_first_group_build_after_sustained_new_prefix_growth_stops`
    in [`tests/first_group_build/sustained_feed.rs`](../../crates/rib/src/manager/tests/first_group_build/sustained_feed.rs)
    count turns, work, and restarts under sustained multi-chunk streams on
    16,384 routes. `flapping_source_keeps_one_first_build_without_overflow`
    and `gr_expiry_over_4096_stale_routes_keeps_the_first_build` in
    [`tests/first_group_build/large_events.rs`](../../crates/rib/src/manager/tests/first_group_build/large_events.rs)
    keep the build on one attempt through 5,000-route source departures.
  - Measured: at 1M routes, during the first policy-free plain-unicast
    group build, unrelated UPDATE latency fell from 2,209 ms to 0.60 ms.
    That measurement covers construction for a session without export policy
    ([receipt](../perf/first-group-build-registration-2026-11.md): one
    iBGP route-reflector client, IPv4 unicast, in-process harness, one
    concurrent UPDATE).
  - *Sustained growth.* A feed that
    keeps adding new prefixes grows the Loc-RIB shards and can rewind the
    active shard's cursor on resize, postponing the first client's table
    (and that of clients waiting for the same group) until the growth stops.
    Every further doubling needs twice as many new prefixes. A maximum-prefix
    limit bounds it only when every contributing peer has one whose action
    stops accepting routes: limits are off by default, and `warning` keeps
    accepting. A lone founder with nothing else waiting
    leaves route input and timers flowing; once growth stops, the build
    finishes with exact routes and one End-of-RIB per family.
  - *Changes to existing routes.* A joining client can reach Established
    but still be waiting for its first table and End-of-RIB. The delay
    does not cause the client to receive a wrong route. Two patterns can
    keep the RIB busy even when the table stays the same size:
    - Clients that join a published group share turns with route input. The
      more of them join together, the fewer changes per second fill each
      client's turns with repairs: 24 clients took no End-of-RIB at 60,000
      changes/s, and 100 clients none at 30,000. A client that the changes
      hold back now gets a catch-up turn, which sends up to eight pages before
      the next change is read, and End-of-RIB does not wait for changes that
      come after the table (see Initial table, below). This lets clients end
      while the changes go on. A client that falls 64 pages behind the others
      leaves their scan and works out its pages alone. With 100 clients at
      30,000 changes/s on a busy machine, runs without that took a few
      seconds. In others the last client had its full table after 40 to 55 s,
      or up to 77 clients had no End-of-RIB after 90 s. Every catch-up turn
      delays the other peers' updates by that much. The first build for
      another group takes its turns between those of the clients.
    - With per-client best, changing a path that loses in the Loc-RIB can
      still force the RIB to rank a prefix again for the client. After
      discovery, a first member with no competing claim on the build slot
      gets priority after 64 build turns with repairs queued. At a route
      batch boundary, the RIB can defer other peers’ updates and other
      registrations for up to 1,024 build turns. Each turn spends at most
      128 candidate work units, including heap comparisons, projection and
      retirement. There are no forced ranks during those turns. The RIB
      still yields and serves operator reads between turns. Timers and
      source departures keep their usual priority.
      [Actor tests](../../crates/rib/src/manager/tests/first_group_build/pcb_work.rs)
      deliver the first table and End-of-RIB while two prefixes with 128
      or 1,024 paths each keep changing. More work can outlast the burst.
      If it does, the RIB gives queued updates the next turn and resumes
      normal sharing for at least 1,024 build turns before that build
      gets another burst. A first member of another group starts its own
      build, which can take a burst after its own 64 turns.
      This bounds the pause, not the time to join under arbitrary churn.

    Once the changes slow enough for the RIB to catch up, a first member
    that they still hold back receives the rest of its table and End-of-RIB.
    The rates above come from actor tests, not from live sessions, and
    depend on the host.
- *One-turn build.* Every other grouped session takes `ensure_group_table`:
  a walk of the whole Loc-RIB that stages every family the group owns.
  That includes grouped sessions whose role can withhold routes
  (`route_server_client`, `customer`, `peer`) and
  any session that also negotiated VPN, EVPN or another non-unicast family,
  except FlowSpec with at most 1,024 rules and the reflector clients with VPN
  that the paced build admits. It runs inside the registration
  turn: `install_registration_state` reaches it through `join_group`, and
  the initial table below follows without the actor returning to its
  queues (`complete_deferred_registration`). Other peers wait for the
  build and the replay together. Not measured for those shapes.

**Initial table.** `send_initial_table` replays the group table (or, for a
private receiver, walks the Loc-RIB). Except for the paged tables below,
it commits the result in one turn:
its own turn after a paced build, the registration turn otherwise. It is
a whole-table operation: one per peer at a time, not charged against the
receiver's row credit ([`outbound_credit.rs`](../../crates/rib/src/outbound_credit.rs)).
That turn reads the tables of the families the session is sent. For a
private receiver without a paged unicast table it also lists the unicast
prefixes of the Loc-RIB and of every Adj-RIB-In, even if the session did not
negotiate unicast, for example a VPN-only session.
End-of-RIB for each family follows its routes, in the same turn unless a
hold delays it (ORF below; selection, RT-Constrain and grace holds under
[Restart](#restart)).

- *Labeled unicast.* From 10,000 labeled routes across IPv4 and IPv6,
  a fresh client reads at most 1,024 Loc-RIB buckets per step, separately
  for each negotiated family. This also applies to a member of a VPN
  group. RT-Constrain neither delays nor restarts the labeled table.
  Each step spends the client's row credit. Changes behind the scan
  follow the pages, then End-of-RIB, then any pending Route Refresh.
  Labeled Add-Path send, outbound prefix limits at registration and
  recovery with prior state keep the one-turn path.
- *Private EVPN and single-best VPN.* From 10,000 routes in either
  negotiated table, a fresh receiver reads at most 1,024 Loc-RIB buckets
  per step. This also applies when the first Route Target arrives after
  an empty RT-Constrain join. The receiver spends row credit and retries
  a refused page. Each family catches up on changes and withdrawals
  before its End-of-RIB. A refresh waits for the table; a new session
  discards the old position. A regroup or a change that requires a full
  resync uses the rows already admitted to the writer. Grouped VPN,
  VPN Add-Path, outbound prefix limits and recovery with prior state
  keep the one-turn path. So do both tables of a client that is owed other
  routes besides labeled unicast when it joins or first asks for a Route Target, for example one
  whose own unicast table goes out in pages (below), and the EVPN table of a
  client with grouped VPN. The unicast table of a grouped single-best
  reflector client with VPN goes out in pages as described below. Any other
  unicast table beside VPN or EVPN still runs in one turn.
- Queued joiners of one plain group share a replay: up to 64 registrations
  complete in one turn from one payload (`take_join_cohort`). Per-client
  best groups and sessions with Add-Path, ORF, ORR or conditional
  advertisement do not share. A joiner that takes the paged replay below,
  including a route-server client with RFC 7947 controls, registers in its
  own turn instead, so a rejoining cohort of such clients is paged member
  by member.
- Measured: the shared replay at 700 IPv4 route-server members and 400,400
  prefixes ([receipt](../perf/join-cohort-converged-rejoin-2026-10.md)).
  A full-table ROUTE-REFRESH replay of one family, which uses the same
  group replay, held the actor for 231–246 ms (fix arm; base 211–227 ms)
  at 700 route-server peers and 400,400 IPv4 prefixes
  ([receipt](../perf/route-refresh-readiness-2026-10.md)).
- Measured for the plain shape: at the receipt's commit, before the paged
  replay, the initial table of one IPv4 session with no policy was one
  poll of 1.33–1.38 s at 1,000,000 routes (candidate; ABBA means
  1,356.233 ms candidate, 1,418.116 ms parent) and ABBA means of
  420.284 ms (candidate) and 449.802 ms (parent) at 400,000 routes
  ([receipt](../perf/first-group-build-registration-2026-11.md),
  in-process harness). The paged replay for this shape is not timed.
- Paged replay: a member of a single-best or per-client-best group joining
  a table of at least 10,000 routes receives it in pages of about 1,024 keys,
  with other peers' updates between pages. The same shape rules as the paced
  build above apply, including refusing blocking BGP Roles
  (`route_server_client`, `customer` and `peer`). Below that threshold, the same replay applies when an
  existing group has vacant slots and more than 1,024 slots in total. A
  large withdrawal can leave such a group with very few live routes.
  A client can also negotiate global or VPN FlowSpec for IPv4 or IPv6
  alongside unicast if the Loc-RIB holds at most 1,024 FlowSpec rules in both
  scopes together. It gets the rules in one update when its pages start, and
  its End-of-RIB for FlowSpec goes out with the one for unicast, as in a
  one-turn table. If its writer has no room for the rules, or for a rule that
  changes later, that End-of-RIB waits for them. They go out before the next
  page, at most 1,024 at a time, and pages and such rules then take turns, so
  neither can hold the other back however long the routes go on changing. A
  receiver that validates rules against its unicast routes (RFC 8955, section
  6, and RFC 9117) holds the rules before those routes and checks them again as
  the routes arrive. A rule that changes later, also between two pages, uses
  normal FlowSpec delivery. The same applies to a resync, which also withdraws
  the rules that are gone. With more rules, in the Loc-RIB or already sent to
  the client, the table or the resync goes out in one turn, counted
  `ineligible_shape`. If the number passes 1,024 during the
  pages, they go on, unless something asks for the whole table again. A paged
  group build ends then and counts `first_group_build/source_changed`. The
  table then goes out in one turn if there are still too many rules. Otherwise
  the build starts again, with the same limit of three restarts. Tests:
  [`flowspec_client.rs`](../../crates/rib/src/manager/tests/first_group_build/flowspec_client.rs)
  and [`owed_rules.rs`](../../crates/rib/src/manager/tests/first_group_build/owed_rules.rs).
  For a single-best reflector client with unicast and VPN, from 10,000
  unicast routes, the first member and later joiners each get the current
  VPN table in one turn before the unicast pages. With RT-Constrain, the
  client's private RT-Constrain table (including the local default) goes
  first, and so does its End-of-RIB unless something else holds it. The VPN
  turn uses the client's interest then, including any interest retained
  across a restart. Empty interest sends no VPN routes. VPN End-of-RIB waits
  for the peer's RT-Constrain End-of-RIB or the 60-second cap when
  membership is not yet known, not for unicast. If the cap passes while
  a restart selection hold keeps RT-Constrain, VPN End-of-RIB comes before
  the routes of targets that the client asked for in the hold; they follow
  its release. A client with a family that
  a restart selection hold may still hold gets its available families in one
  turn. Recovery of a client with VPN is always a one-turn resync. It
  replaces the pages if a turn starts when the client was sent more than
  1,024 routes that are not in the group's shared replay index (it can be
  older than the client's session), if changes come faster than the pages,
  or if an outbound prefix limit that withheld routes is removed.
  Unicast End-of-RIB follows the pass over the table and the changes that were
  queued when the pass ended. Changes behind those belong to later updates
  (RFC 4724, section 2), so a client whose writer is slower than the input
  gets End-of-RIB too. A family that something else held at that moment, such
  as a selection hold, waits for the changes queued once that hold has ended.
  The replay itself ends when no change is left, at a route-batch
  boundary. A plain single-best member receives queued changes in order.
  Once it has spent eight writer turns on those changes, new changes
  use the scan's key repairs. The existing queue drains first, then the
  member resumes discovery and receives the current rows for repaired keys.
  A page that sends the last repair can also end the replay, so changes that
  arrive between any two turns do not hold it open.
  A member's scan takes a page of its pass after at most four pages of
  repairs, but changes that never pause could still fill every page after the
  pass. A member is owed a catch-up turn when its scan holds more than half
  of the longest repair log, or when only repairs were left for four of its
  pages. Once a shared scan has offered a member its whole table, even its
  first turn can be a catch-up. At the next boundary between route batches,
  the first member in the queue that is owed one sends up to eight pages
  in one turn, and ends if nothing is left. The turn starts no page after
  20 ms. If the member had already been offered its whole table and still
  did not end, it keeps its place and the next input slot. After 64 pages
  in such turns of one scan it takes the one-turn resync (counted as
  `lag`). Pages that other joiners put into the shared log before the turn
  do not count, but each turn counts at least one page. A turn that the
  client's full writer cuts short does not count. A turn that fills the
  writer with the last page it may
  send does. A client whose writer fills earlier in every turn therefore keeps
  its replay, one of 64, until the changes slow down.
  A per-client-best member's slot also follows its runner-up, and
  a route-server client's slot follows its own RFC 7947 view of the
  candidates: suppression and the prepend and scrub rewrite. Both can change
  without a new best path, for example when an export policy hides a
  changed control community. Every such change during the join repairs that
  key from the member's current slot. Each page also counts the fallback
  rows a per-client-best route-server client's slot searched, so a page of
  crowded prefixes spreads across turns. When the replay loses track of the
  member's changes (more than about 4,096 changed keys during the join, a
  change outside its scan, a selection release, or a forced outbound
  refresh without an ORF filter), it rewinds into a paced reconcile instead
  of a one-turn resync: it starts its own pass through the group table in
  prefix order, so neighboring routes with equal attributes can share an
  UPDATE. The same page limit and rules for refused routes and table growth
  apply as on the shared scan below, with one difference: the prefixes that
  the member's encoder refused are copied once, in one turn, when the pass
  leaves the table, and are then read in pages. They include those of
  routes that are gone, whose refusal ends. The pass then skips the Loc-RIB,
  unless it left the table early. It checks each current row against
  what the member was sent, then sweeps the member's
  admitted keys in pages to withdraw those the table no longer holds.
  If one unicast family leaves the startup hold
  while the other is still going out in pages, the release sends the missing
  routes first. The rescan then skips every row that the client already has
  in its current form, in both families. While the client's queue has room,
  a route change goes out at once and the rescan skips that row too.
  Otherwise the RIB notes the changed key and the rescan sends the row again.
  If more than about 5,000 keys are noted, or a delivery fails, the rescan
  sends every row again. End-of-RIB follows the complete
  table, once. A replay that rewinds more than 8 times (repair-log overflows, or
  dirty marks and refreshes arriving faster than its rescan finishes) takes
  one resync instead (counted as `lag`), so the repair log stays capped and
  the join completes. A policy reload can redirect a partial unicast
  replay to an already published group. The move counts against the same
  rewind limit. The member reconciles in pages against the routes its
  current writer accepted, then sends End-of-RIB. If more than a page
  of accepted keys lie outside the original replay index, the ordinary
  resync finishes the job instead.
  Other regroups and a lost admitted-key proof still take the resync,
  at the 10 ms backlog cadence,
  and so does a dirty mark from another path that the member's resync could
  not reconcile either (see Group member, below); otherwise the replay
  reconciles that resync. Tests:
  [`reconcile.rs`](../../crates/rib/src/manager/tests/first_group_build/initial_member_replay/reconcile.rs).
  A joiner
  that would be paged, including the founder of a group built while it
  waited, waits in the registration queue while 64 paged joins are in
  progress, or while their admitted-key proofs leave no room for its table
  in the 512 MiB proof budget, until one of them ends. Joiners of one
  group whose table has not been replaced share one set of proof keys,
  filled by one walk of the group table and charged to the budget once;
  each adds a mask of one bit per key and the keys it admitted that the
  shared set lacks. A joiner that arrives while that set is still in use
  shares it too, unless an earlier member finished with more than one such
  key per 16 in the set: it then starts a new one. The joiners that share
  a set also share one scan and one log of its pages and of the keys
  changed behind it, so the table is scanned once however many of them
  join. The scan reads the group table in prefix order, so neighboring
  prefixes with equal attributes share UPDATEs. While a joiner that reconciles
  has recorded routes that its encoder refused, each pass then reads the
  Loc-RIB for the keys that have no row in the group table. If input adds
  rows ahead of the scan until a pass has read a quarter more than the table held at its
  start, the pass leaves the table there and reads the rest from the
  Loc-RIB. A page none of whose keys a joiner holds, or that has a changed
  key it is owed, goes to it as rows resolved once for all of them. Rows of
  a changed page that it has already are sent again unchanged. Keys that
  carry an RFC 7947 control community for the route server's ASN are still
  resolved per joiner. A change to a row drops the resolved rows of the
  pages that hold its key, not of the others. Many small messages that
  change prefixes all over the table can therefore still cost every turn a
  page of work. A
  late joiner starts at the scan's position and completes when the scan
  comes back around to it. The scan keeps going until it has made a full
  pass for every joiner, even if the client taking new pages now needs
  only repairs. Each joiner works through the log at its own
  writer's pace; one that falls 64 pages behind the newest, or whose scan
  overflows its 4,096 changed keys, leaves the shared scan and rescans on
  its own in pages (the reconcile above), so a stalled peer does not hold
  the others back. A client that keeps reading, but whose queue of 4,096
  messages is full again in every turn while routes keep changing, can stay
  in its pages without a limit. It gets its routes and End-of-RIB, late but
  correct. A ROUTE-REFRESH that it sends is not answered until the pages
  end. It also keeps one of the 64 slots, so 64 such clients at once
  would make later joiners wait. Waiters start in
  arrival order: behind one waiting for budget, no later joiner starts even
  if its smaller table would fit. A joiner does not wait when no paged join
  is in progress, when its table would not fit even after every paged join
  ends (whatever the free slots), or when its replay would be refused for
  another reason (a dirty receiver, a configured outbound prefix limit, a
  pending ORF); a refused replay sends its table in one turn, without taking
  the queued joiners into that turn. A leader that cannot be paced at all,
  such as one whose policy build fell back, does not take a paceable joiner
  into its turn either; a joiner whose own paced replay would be refused
  still shares that turn. A session or profile change ends a wait that no
  longer applies. If the last waiting client disconnects or changes policy,
  the RIB frees the unused table in pages, also while input stays queued. It
  first waits for any other table that is being built, prepared for a policy
  change or retired. If an export dataset changes after the group table
  is complete but before its first member joins, the RIB removes the old
  table from lookup before acknowledging the refresh. This includes
  a completed policy preparation awaiting discard, even when no managed
  peer still uses the dataset. The RIB frees the old tables in pages
  under one shared budget. The next joiner builds from the current policy.
  While a joiner waits, nothing is sent to it and no replay
  starts for it: an export-policy change or reload makes it register later
  under the new policy, a ROUTE-REFRESH is answered by the table it waits
  for, an ORF update is refused (a paceable joiner negotiated none), and a read
  of its Adj-RIB-Out shows nothing advertised without waking the queue.
  Each wait is logged at debug level with its cause. An outbound
  prefix limit applied during the join is checked against the routes
  admitted so far, and later pages meet it at commit. Tests:
  [`per_client_best.rs`](../../crates/rib/src/manager/tests/first_group_build/initial_member_replay/per_client_best.rs)
  compares the paged table with the one-turn join under churn, source
  departure, flap, regroup and overflow, for per-client-best and
  single-best route-server clients;
  [`member_replay_work.rs`](../../crates/rib/src/manager/tests/first_group_build/member_replay_work.rs),
  [`pcb_work.rs`](../../crates/rib/src/manager/tests/first_group_build/pcb_work.rs)
  and
  [`rs_cohort_work.rs`](../../crates/rib/src/manager/tests/first_group_build/rs_cohort_work.rs)
  count each poll's replay work.
- Paged private unicast table: a client keeps its own IPv4 and IPv6 unicast
  table when it has Add-Path send, an RFC 9107 ORR vantage, an export policy
  that reads the client (its address, ASN, peer group or neighbor set), or
  conditional advertisements, or while slow-peer isolation keeps it out of its
  update group. From 10,000
  routes that table goes out in pages of up to 1,024 prefixes, ending earlier
  at the next prefix boundary once candidate paths gathered reach the shared
  16,384-candidate page budget. If a restart selection hold covers one of the
  client's two unicast families, the pages carry the live family and the
  injected routes that the hold lets pass. The release sends the rest of the
  held family, and that family's End-of-RIB follows it. An actor poll
  sends pages for about 20 ms, then other neighbors' updates get a turn: such
  an update can wait for two polls, about 40 ms, however many clients join. The client
  owes the table as a receiver that fell behind does
  ([Receiver falls behind](#receiver-falls-behind)): each page is an ordinary
  update charged to its row credit. Changes to the table wait in the shared
  change log and follow the last page. End-of-RIB follows those. Other families go out in the registration turn.
  Clients that join together are served in join order: the oldest one that
  can take rows gets the next page. One that stops reading is passed over
  until it reads again. Clients that owe other routes keep their turns.
  A client that waits for its first page cannot fall behind the change log,
  unless a route change was already denied for it or blocked by its role.
  Raising or removing an outbound prefix limit during the join keeps the
  table paged. If the limit withheld routes, the scan starts over and skips
  unchanged paths the client already has. After a raise, the limit still
  shows as blocking until the scan finishes without withholding routes.
  Limit, export-policy, conditional-advertisement, and ORR topology changes
  share a budget of eight restarts.
  If an operator's outbound refresh
  is already resending pages, it finishes that pass before the scan
  starts over. The repair does not repeat the refresh. If the pages fill
  a limit set again during the join, the client stays at that limit without
  another resend after End-of-RIB. Once the scan has finished, a raise or
  removal can still require a one-turn replay. For a family sent with
  Add-Path on an up-to-date session without an outbound route filter, that
  replay skips unchanged paths whether End-of-RIB is pending or already sent.
  A ROUTE-REFRESH is answered after End-of-RIB. An export-policy change, a
  condition that starts or stops an advertisement, a
  BGP-LS topology change affecting an ORR client's vantage, or another resync
  of the client starts the pages over and sends its other families at once.
  A slow-peer flag that is set or cleared leaves the pages as they are while
  the client keeps its own table for any reason. After the first table, such a
  flag causes no resync either: nothing is evaluated or sent, and a client that
  is behind still gets what it is owed. When a change lets the client
  join an update group, the rest of the table goes out in one turn. So does
  every whole resync after the first table, except that an export-policy
  change uses the same pages for a client that already has its table
  ([Policy or config change](#policy-or-config-change)). Test:
  [`slow_mark_own_table.rs`](../../crates/rib/src/manager/tests/slow_mark_own_table.rs).
  An operator's outbound refresh also starts the pages over, and sends
  the rows of earlier pages again. A page follows each of these resyncs if
  the client's queue still has room, so changes that arrive ahead of every
  page do not hold the table back. With a queue of one message, a family that
  every resync sends again would take that room until the changes stop;
  sessions have 4,096. A unicast family that becomes sendable meanwhile,
  such as IPv6 when a reload adds its
  next hop, joins the pages. The table goes out in one turn instead after eight
  such restarts, after a resync of a client that got an outbound prefix limit,
  still owes a resync that a restart selection hold of another family keeps open,
  got a family that waits for its ORF, or got one of which it already holds
  more than 1,024 prefixes (a ROUTE-REFRESH ahead of the resync can send them),
  when the client falls behind the cap of the change log, or when inserts moved
  the Loc-RIB's buckets under one pass of the scan 64 times. An unfinished
  outbound refresh is part of that turn.
  `bgp_rib_paced_fallback_total` counts each one. A client with an outbound
  prefix limit, one whose table waits for its ORF, or one that joins in a
  restart selection hold without a live unicast family beside the held one,
  still gets it in one turn. Tests:
  [`add_path_first_table.rs`](../../crates/rib/src/manager/tests/add_path_first_table.rs),
  [`orr_and_held_first_table.rs`](../../crates/rib/src/manager/tests/orr_and_held_first_table.rs),
  [`own_policy_first_table.rs`](../../crates/rib/src/manager/tests/own_policy_first_table.rs).
- Not measured: the paged private unicast table of an Add-Path, ORR,
  conditional or slow client, the paged initial table's turn
  length at one million routes for a per-client-best member or a rejoining
  route-server cohort, and the
  initial table at one million routes
  for any shape outside the paged replay.

## Steady state

```mermaid
flowchart TD
    A["Peer sends UPDATE"] --> B["Session decodes, applies import policy"]
    B --> C{"1,536 of its routes unfinished in the RIB?"}
    C -->|"yes"| D["Stop reading the socket until 1,024"]
    C -->|"no"| E["Primary queue, bulk session input within 16,384 shared units"]
    D --> E
    E --> F["Adj-RIB-In and best path, 1,024 routes a chunk"]
    F --> G["Window closes, one distribution pass"]
    G --> H["Group: stage once per prefix"]
    G --> I["Private: stage per receiver, charge credit"]
    H --> J{"Channel has room?"}
    I --> J
    J -->|"yes"| K["Session encodes and writes"]
    J -->|"no"| L["Receiver owes rows, resync tick retries"]
```

Each session's input is gated at the socket, installed in chunks, and
distributed once per window to groups and private receivers; a receiver
that cannot take an update is retried by the resync tick.

**Read gate.** A session charges every route it sends to the RIB against
its own budget and stops reading its socket at 1,536 unfinished routes,
resuming at 1,024 (`IngestBudget::gate_closed` in
[`ingest_budget.rs`](../../crates/rib/src/ingest_budget.rs),
[ADR-0078](../adr/0078-inbound-rib-backpressure.md)). The gate closes
after the message whose routes reach 1,536, and a message already read is
not held for the session budget, so one peer's burst puts under 1,536
routes plus that message (of any size) ahead of another peer's update, not
the whole burst. With 1,200-route messages that is two messages, the workload of
`unpaced_burst_leaves_at_most_two_messages_ahead_of_another_source` in
[`tests/ingest_budget.rs`](../../crates/transport/src/session/tests/ingest_budget.rs).

All sessions also share 16,384 units of queued route input
(`FLEET_INGEST_ROUTES` in
[`ingest_budget.rs`](../../crates/rib/src/ingest_budget.rs)).
A message takes one unit per route, at least 16 and at most the whole bound, and returns them when the RIB
has finished it. A decoded message waits for its units in arrival order, and
its session stops reading meanwhile (`cause="fleet_budget"` in
`bgp_inbound_rib_backpressure_total`). Unicast input above 1,536 routes is
sent in chunks of about that size, never splitting a prefix; other families
are not split. An UPDATE of 1 to 16 routes takes no units while fewer than
two of its session's earlier free ones are unfinished.

An ORF update counts as the whole budget, so a session has one unfinished
at a time. The 1,536-route bound holds for ordinary reads. Two paths
process frames past a closed gate, and those frames can be UPDATEs: while the gate stays
closed, each hold-timer expiry that finds a complete frame admits that one
frame, for at most eight consecutive expiries (`MAX_GATE_HOLD_ADMISSIONS`);
and when the peer closes or the connection fails behind unread input,
every frame already in the read buffer is processed before the TCP
failure, once per connection (`end_unread_connection` in
[`fsm.rs`](../../crates/transport/src/session/fsm.rs)). The shared bound
limits the bulk input that many peers bursting at once can queue, not the
time to apply it. Input that does not come from a session is not gated.

**Install and select.** A message's routes enter the peer's Adj-RIB-In in
chunks of 1,024, and best path is recomputed for the affected prefixes.
Reads and the readiness lane are served between chunks.

**Distribution window.** Unicast route input already queued is coalesced
into one window. The window stops taking messages when the next queued
message is not unicast route input, the queue is empty, or it holds 256
messages, 4,096 routes or 1,024 distinct prefixes, or is 5 ms old
([`DistributionWindowLimits`](../../crates/rib/src/manager/distribution/mod.rs)).
These are thresholds tested after each whole message, not maxima: the
message that crosses one is finished first, so a single 1,200-prefix
UPDATE makes a 1,200-prefix window
(`each_window_bound_splits_queued_input` in
[`tests/distribution_window.rs`](../../crates/rib/src/manager/tests/distribution_window.rs)
shows a three-route threshold producing four-route windows). There is one
exception: past these limits a window still takes chunks of a split large
UPDATE that are already queued and, once it holds a chunk, UPDATEs of at most
16 routes, as long as it stays within 16,384 routes (`SPLIT_WINDOW_ROUTES`,
same file as the limits). The thresholds limit how much input is
coalesced, not the work or duration of the pass. The window ends with one distribution pass over its affected prefixes. EVPN
and FlowSpec input never joins a window; VPN and labeled unicast arrive as
their own messages. Each of those is distributed message by message.

**Groups.** For each group and changed prefix the export gates and policy
run once. Members get the shared result, each less its own routes
([ADR-0099](../adr/0099-update-groups-v2.md); encode sharing in
[ADR-0109](../adr/0109-update-group-shared-encode.md); per-client best in
[ADR-0126](../adr/0126-shared-group-per-client-best.md)).

**ORR topology rebuild.** A BGP-LS topology change rebuilds the optimal route
reflection topology and recomputes the shortest paths for each vantage in one
actor step (`recompute_orr_owned` in
[`manager/mod.rs`](../../crates/rib/src/manager/mod.rs);
`OrrTopology::build_with_checkpoint` and `spf_with_checkpoint` in
[`orr.rs`](../../crates/rib/src/orr.rs)). The rebuild is not split across
turns. On one shared machine at commit `76ec3a12b` (median of three rebuilds,
about three links per router), it took 0.7–1.2 ms at 100 routers, 3–7 ms at
500 routers, and 18–22 ms at 2,000 routers with 1–8 vantage points, reaching
27–30 ms at 2,000 routers and 32 vantage points. It grows with the number of
BGP-LS routes and with routers times vantage points; reading the BGP-LS
attributes was most of the time. These are indications, not a bound.
Up to 32 BGP-LS UPDATEs next to each other in the queue share one rebuild
(`ORR_REBUILD_COALESCE_MAX`). The rebuild marks the clients of each changed
vantage dirty, and the [resync tick](#receiver-falls-behind) then resyncs
them, one client per tick.

**Private receivers.** The same pass stages each private receiver in turn,
so its cost grows with receivers times changed rows. Two known
private-receiver waits remain on main.

- *EVPN fanout: bounded turns, not one turn.* An inbound EVPN chunk is
  committed to every private receiver. Once the 20 ms flush budget is
  spent the fanout parks at a receiver boundary and the next turn serves
  the next receivers (`recompute_and_distribute_evpn_paced` in
  [`distribution/evpn.rs`](../../crates/rib/src/manager/distribution/evpn.rs);
  test `evpn_inbound_fanout_parks_at_receiver_boundaries` in
  [`tests/evpn.rs`](../../crates/rib/src/manager/tests/evpn.rs)). Readiness
  is served between those turns. Later route chunks and messages, from
  every peer, still wait until every receiver has the chunk, so the wait
  of an unrelated update grows with receivers
  ([known issues](known-issues.md)).
- *Trie growth: one turn.* A unicast advertised table moves memory in
  proportion to its size when its prefix index doubles: 4 bytes per trie
  cell and 16 bytes per node slot
  ([`adj_rib_out.rs`](../../crates/rib/src/adj_rib_out.rs)). That cost has
  a work count in a unit test and no timing.

**Credit and channel.** An update toward a private receiver is admitted
only while the receiver's unsent private rows are under its credit: a
daemon-wide 16,777,216 units divided among registered peers, between 8,192
and 1,048,576 each. A row costs one unit; a FlowSpec rule costs more as its
match grows ([ADR-0145](../adr/0145-flowspec-outbound-credit.md)). A refused
or full channel never blocks the RIB. The receiver is marked as owing and
the resync tick retries it ([Receiver falls behind](#receiver-falls-behind)).

**Wire.** The session builds UPDATEs from the handed-over routes
(AS_PATH, NEXT_HOP, the negotiated encodings) and its writer sends them.
The writer's queued bytes are bounded
([receipt](../perf/writer-byte-budget-2026-11-07.md)).

What the steady-state cell in the matrix rests on: the read gate test above
and the window thresholds. They bound the input queued ahead of another
peer's update. They do not bound the time of one pass or of one
table-growth step, so the cell is not marked paced. No public receipt
times an unrelated peer's wait for the plain grouped shape. The bulk-input
wait in [known issues](known-issues.md) comes from timed runs at one
route-server shape (700 clients with export policy, 400,400 IPv4
prefixes) and is over the 50 ms target.

## Receiver falls behind

```mermaid
flowchart TD
    A["Update for a receiver"] --> B{"Family shared with its group?"}
    B -->|"yes, channel full"| D["Receiver dirty"]
    B -->|"no, cursor family, credit or channel spent"| F["Owe the keys, stay clean"]
    F -->|"set past a quarter of the table"| G["Row cursor, 1,024 keys a step"]
    G -->|"too far behind the list"| D
    D -->|"eligible grouped unicast, 10,000+ routes"| P["Paced reconcile: rescan and sweep in pages"]
    D -->|"otherwise"| H["Resync tick: whole table, one receiver a unit"]
```

The diagram covers unicast, labeled unicast, VPN and EVPN. Global and
VPN FlowSpec, BGP-LS and BGP-LS VPN skip the per-receiver key set and start at the row cursor
on the first refusal. A cursor family the receiver holds
privately is recorded as owed and sent later in charged steps. An eligible
grouped unicast member with a large table is reconciled in pages (group
member, below). Any other member that misses a shared update, or a receiver
too far behind, is resynced whole by the resync tick. Only RT-Constrain
still drains as one family-scoped resync outside the row credit.

**Shared or private.** What happens depends on whether the receiver holds
the family in its own Adj-RIB-Out (`owing_family_in_scope` in
[`outbound_owing.rs`](../../crates/rib/src/manager/outbound_owing.rs)).
IPv4 and IPv6 unicast and VPN are private for a receiver outside every
update group and shared for a group member. Labeled unicast, EVPN,
FlowSpec, BGP-LS and RT-Constrain are private for every receiver.

**Owed keys.** Before a pass stages a private family toward a receiver it
reads the receiver's row credit and channel (`owing_gate`). When either is
spent the pass stages nothing: for a cursor family it records which keys
the receiver is owed, and for RT-Constrain it owes
the whole family. Either way the receiver stays clean, with no resync and
no group capture. The resync tick drains the set once credit returns,
staging each key from current state by diff against what the receiver
holds, so a key that changed twice is sent once, at its newest state.
While a family owes anything, later passes stage nothing for it: they add
its keys to the set, or log them in the shared list under a cursor. Test:
`owed_keys_follow_returned_credit_within_one_backlog_tick` in
[`tests/outbound_owing.rs`](../../crates/rib/src/manager/tests/outbound_owing.rs).

**Row cursor.** A family whose owed set outgrows a quarter of the family's
Loc-RIB plus the receiver's advertised table (at least 64 keys), or that a
selection release owes whole, moves to a row cursor. Each family has
one list, shared by every receiver, of the keys passes
carried since the oldest debt began, in the order they last changed. A
receiver holds a position in it. A step sends the next keys after the
position, at most 1,024 and no more than its free credit, as an ordinary
update charged against the credit. A change behind the position puts
the key back on the list for another visit.

**End-of-RIB during catch-up.** A receiver need not wait for changes
to stop. Once the other holds lift, it reads up to the end it saw on
its first step. If changes have moved that end, it makes one more pass
in key order so a route that keeps changing cannot escape the first
table. The marker follows that table. Newer versions can arrive in
ordinary updates after the marker. With a fixed set of keys this takes
at most two passes, not counting waits for credit, writer space or
another hold. A client that keeps changing its route-target membership
(RTC) can refill its private set of EVPN changes. Its EVPN marker still
waits for that set to drain. A quiet table takes one pass. Tests under
[what backs each paced mark](#shape-by-stage) count work and check
wire content, not elapsed time.

**FlowSpec.** IPv4 and IPv6 each have separate global and VPN lists.
A step stops at 1,024 rules or when the next complete rule brings it to
or above the free credit, whichever comes first. Large rules cost more
on withdrawal as well as announcement. During selection deferral a
separate position lets local changes and withdrawals through without
skipping held changes at release. Route Refresh sends outstanding
changes before its own markers.

**BGP-LS.** SAFIs 71 and 72 have separate lists. Each key costs one row.
A restart selection hold pauses the affected walk. At release the list
also gets unchanged winners, so a receiver that joined during the hold
gets a complete table. Route Refresh sends the outstanding changes before
its own markers. See the [BGP-LS cursor tests](../../crates/rib/src/manager/tests/outbound_owing/bgpls_cursor.rs).

**Operator replay.** `rbgp neighbor PEER replay-out` sends outstanding
unicast changes before the full tables and terminal End-of-RIBs. The
RIB checks for readiness probes every 1,024 keys it copies from the
owed set and the rest of the cursor. Other UPDATEs still wait for the
replay to finish.

**Whole-family drain.** RT-Constrain still drains as one
family-scoped resync per receiver under an operation latch,
not charged against the credit: one RIB turn that grows with the family's
table ([known issues](known-issues.md)).

**Eviction.** Each list has a cap of twice its peak plus 4,096 keys. The
peak is the most keys one pass has accounted for while a cursor was held:
the family's Loc-RIB after the pass plus the keys the pass carried, so the
rows a pass withdrew still count. For a FlowSpec source departure,
the pass includes every changed rule in that family, even when delivery
takes several pages. The peak returns to zero when the list is freed
(`OwedRows::peak` in
[`outbound_owing.rs`](../../crates/rib/src/manager/outbound_owing.rs)).
A pass that carries every key of an N-key table (an EVPN selection
release logs its whole inventory, for example) sets a peak of 2N, so the
cap is then at least 4N + 4,096 keys, not 2N + 4,096. A receiver with
more than the cap after its position is evicted from the cursor
(`cap_owed_rows`). No single pass accounts for
more than the peak, so one large withdrawal, a peer loss or a selection
release does not cause it; fresh keys rotating through the table past a
receiver that has stopped reading, or reads more slowly than the table
turns over, do. An evicted receiver is resynced as a whole peer and
counted in `bgp_rib_outbound_owing_fallback_total`.

- An ungrouped receiver is marked dirty in the pass, with no table walk
  (`a_stalled_vpn_receiver_is_evicted_in_the_pass_and_rebuilt_one_a_tick`
  in [`tests/owed_vpn_cursor.rs`](../../crates/rib/src/manager/tests/owed_vpn_cursor.rs)).
  A unicast table of 10,000 routes or more is then resynced in pages. They
  first withdraw what the receiver holds and the table no longer has, since
  the lost log can have named it, and then compare the table. A second
  eviction before the end sends the table in one turn.
- A group member evicted from an EVPN, labeled, BGP-LS or FlowSpec cursor waits
  clean. The resync tick marks it dirty and captures what its group sent it, for one
  such receiver per tick and never in the pass
  (`a_labeled_eviction_of_group_members_walks_no_group_table_in_its_turn`
  in [`tests/owed_labeled_cursor.rs`](../../crates/rib/src/manager/tests/owed_labeled_cursor.rs)).
- Neither is rebuilt inside a selection hold of an EVPN, BGP-LS or labeled family
  it is sent; its resync follows the release. A FlowSpec hold alone does
  not delay recovery: local rules and withdrawals go out during the hold.
  Received rules wait for release, then drain from a fresh inventory.

**Shutdown.** The daemon waits up to five seconds for the RIB to try to
queue withdrawals before asking sessions to close. That one deadline
includes queue admission, any wait behind a departure or first group
build, and the withdrawal pass. If the wait expires or the RIB drops
the reply, the daemon logs a warning and continues shutdown. The reply
does not confirm delivery to the peer.

The RIB makes one attempt per receiver and family (`owing_close_flush`).
An evicted receiver has no list position, and one that recovers in
pages may not have reached every old row, so the RIB
compares the rows it was sent with what it should have now, and withdraws
the difference, FlowSpec first
(`begin_close_withdraws_flowspec_owed_to_an_evicted_group_member` in
[`tests/outbound_owing/close_eviction.rs`](../../crates/rib/src/manager/tests/outbound_owing/close_eviction.rs)).
A receiver waiting for a full resync (marked dirty) can also miss a
FlowSpec withdrawal without losing its list position. Shutdown checks
each such receiver's sent FlowSpec rules once, including VPN FlowSpec.
A group member that lost its position but stayed clean can skip that
check if its remaining record shows no FlowSpec changes pending.

For a group member already resending unicast in pages, shutdown compares
the keys admitted to its writer with the routes the member can still
receive. It queues missing routes' withdrawals behind any page already
queued, without waiting for that page or sending the rest of the table.
This covers a withdrawal even before the first page of `refresh-out` or
a graceful shutdown resend. Until the resend finishes its first pass,
the RIB also checks whether each retained route still fits the writer's
message limit. It withdraws a route that the shutdown community makes
too large. After the first pass, it checks only the routes that changed
since the resend sent them. A resend that restarts begins its first pass
again. The comparison walks the member's saved keys, including positions
it no longer holds. No further resync pages start after the close flush,
even if the writer returns credit. A route change that arrives while the
sessions drain goes straight to the member's writer, as it does for a
member without a resend. If that writer is full, the RIB repeats the
comparison once it has room and sends the withdrawals it missed; a
missed announcement is not sent again
(`close_withdraws_a_route_the_stopped_resend_can_no_longer_send` in
[`grouped_resync/clean_force.rs`](../../crates/rib/src/manager/tests/first_group_build/initial_member_replay/grouped_resync/clean_force.rs)).

The RIB batches message-size checks but still walks each receiver's
saved keys in one turn. With 400,000 IPv4 routes per receiver and 64
attribute sets, a shared-host shutdown test before the first page took
1.06 seconds for eight pending resends and 7.97 seconds for 63. In the
latter case the daemon's five-second wait can expire before the RIB
queues withdrawals for the last receivers. The refresher waits for up
to eight completions at once, but a timeout leaves the resend running.

The work in this turn grows with the sum of the sent tables checked,
not the number of rules in the Loc-RIB. There is no row limit for
FlowSpec. The 4,096-row limit below counts live routes, not hash buckets:
after a large table shrinks, walking a nonempty labeled, VPN, EVPN, BGP-LS or
FlowSpec table can still visit empty buckets. The comparison stops when
the channel is closed or full, and a refused family is not tried again.
These withdrawals are not sent, and the receiver drops the
routes when its session closes, or keeps them as stale if it negotiated
graceful restart:

- any that the receiver's full channel refuses, or that its session closes
  too early to deliver;
- any family's, for a receiver under a policy reload hold, which admits
  nothing until the reload settles;
- any family's, for a receiver with an EVPN recovery reset pending;
- unicast, labeled unicast, VPN, EVPN, BGP-LS and RT-Constrain withdrawals
  missed by a dirty receiver without an eviction, unless recorded separately
  as owed keys.
  Those tables can require a full resync against shared group state or
  routes still under selection. Shutdown does not run that resync;
- unicast, labeled unicast, VPN, BGP-LS or EVPN, for an evicted receiver that was
  sent more than 4,096 rows of that table (both IP versions or both BGP-LS SAFIs together),
  except the owed keys a group member kept when it was evicted;
- a family's other than FlowSpec, while a selection hold covers that family.
  The withdrawal of a local blackhole route is exempt and still goes out;
- unicast, for an evicted receiver, while a unicast release is still
  publishing;
- RT-Constrain, for a receiver evicted outside a group, or for
  one that still has a whole-table update queued or being sent.

Owed rows that cannot drain for a reason other than credit or channel
space (a missing encoder, EVPN recovery, a selection gate) are dropped,
and the receiver is marked dirty and resynced as a whole peer, counted in
`bgp_rib_outbound_owing_fallback_total`.

**Group member.** A shared family has no owed set. A member whose channel
cannot take a group update is marked dirty, and the group keeps what the
member missed. The resync tick then resends the member its table as a diff
against what it holds.

- An eligible grouped unicast member resyncs through the same paced
  reconcile as the initial replay when the Loc-RIB or the member's
  retained advertised table has at least 10,000 routes. The same shape
  check applies (`paced_shape`), so blocking BGP Roles are refused. The tick
  enrolls the member. The reconcile rescans the table in pages against the keys the member
  was sent, then sweeps those keys in pages to withdraw what the table no
  longer holds. A resync owes no End-of-RIB of its own. If the member
  already owed one, it follows the rescan, the sweep and the changes that
  were queued by then, as for an initial table. The reconcile itself ends
  when no change is left. Until then the member's Adj-RIB-Out listing is
  refused, and it counts in `bgp_rib_outbound_dirty_peers`. A full writer
  parks the reconcile at its cursor without a new dirty mark, and another dirty mark
  restarts the rescan, as a dirty mark the tick finds on it does; more than
  8 rewinds take one resync counted `lag`. Tests:
  [`grouped_resync.rs`](../../crates/rib/src/manager/tests/first_group_build/initial_member_replay/grouped_resync.rs).
- Any other member is resent its table in one whole-table operation
  outside the credit. When the live Loc-RIB or retained advertised proof has at least 10,000 entries,
  `bgp_rib_paced_fallback_total` counts these refusals under
  `grouped_resync`. Reasons include a shape whose initial table is not paged,
  a lost admitted-key proof, an outbound prefix limit, a regroup that still
  owes withdrawals, or 64 paced replays already running. A reconcile that
  falls back after it starts counts once. A selection hold is not counted.

**Graceful shutdown and `refresh-out`.** A graceful shutdown toggle or
`rbgp neighbor PEER refresh-out` resends even unchanged routes. A peer with
Enhanced Route Refresh gets `refresh-out` as the answer to a
[ROUTE-REFRESH](#refresh-orf-and-rt-constrain) for each negotiated family
except those awaiting the peer's first ORF or plain ROUTE-REFRESH. The
rest of this section is about the toggle, and about `refresh-out` to any other
peer. For a settled, writable unicast group member eligible for the paged resync
above, the RIB first records the keys the member holds, then resends in
pages. The first step can still walk the whole group table. Other peers'
updates can run between pages. A route that no longer fits after adding
the graceful shutdown community is withdrawn. There is no new End-of-RIB.
A single-family resend scans the group's own slots, including holes, and
tracks changes for that family. Recovery after a rewind or a group move
can still scan the full Loc-RIB. Repeating unchanged pages does not
restart an unrelated advertised-route listing.

`refresh-out` acknowledges acceptance, not delivery. Even a healthy
member counts as a pending resync while its paged resend runs.
The toggle returns after the sessions acknowledge it. Its background
refresher submits one request at a time. It waits for up to eight
accepted replays at once, each for at most five seconds. When all eight
waits are active, the next request waits for any one to finish. A full
channel, session teardown or handoff to recovery ends a wait early.
A timeout logs the neighbor without canceling the resend. Stalled replays
still occupy RIB slots. Direct refreshes leave the last of 64 slots and
room for one full receiver record for new sessions. When either would
run out, the refresh uses the whole-table path and increments
`bgp_rib_paced_fallback_total` for `grouped_resync` with reason
`replay_cap` or `proof_budget`.

A mixed-family group member or one with an outbound prefix limit still uses the whole-table path.

For a client outside an update group, also a sole neighbor, the unicast
part of the resend goes out in the [pages of a policy reload](#policy-or-config-change)
from 10,000 routes. Other families go out in one turn. The clients take
turns in the order of their requests, and a client gets most route changes
of that time after its last page. Another request starts the pages over, up
to eight times. The next one goes out in one turn (`reload_build/lag`). A
client with an outbound prefix limit, with an outstanding ORF gate, in a
restart selection hold of routes it was sent, or with withdrawals left from
a group move gets one turn (`reload_build/ineligible_shape`). A smaller
table does too, uncounted.

`replay-out` is a separate operation.

Before an ordinary pass changes a group's unicast table, it records the
previously admitted keys for clean members whose writers are full. For one
eligible member without route-server controls, the RIB can mark all keys
in the group's recovery index and subtract that member's own routes. Building
the first index still visits the whole table. A later member can reuse it
without a table walk while another proof holds it and no keys have changed.
If the member's input no longer proves every exclusion, the RIB checks the
old table instead.

Two or more eligible members of the same group share two table walks.
Each mask excludes the member's own routes and any rows suppressed toward
it by route-server controls.
Per-client-best groups, VPN rows, members with an outbound prefix limit or
exact export rejections, and members needing a separate baseline can still
require an individual capture. With 8 or 32 eligible members, the test
counted two visits per group row. Copying masks and recording exclusions
still cost work per member. [Grouped capture tests](../../crates/rib/src/manager/tests/work_scaling/cohort_capture.rs)
and [work-count receipt](https://github.com/lance0/rustbgpd/pull/3932).

Route changes, validation changes, GR and LLGR sweeps, and End-of-RIB
leave the resync of dirty grouped members and dirty ORR clients to the
resync tick, and record withdrawals the grouped members missed. A route
change can still send its own delta to a waiting ORR client whose writer has
room. Explicit recovery retries the receivers affected by the
operation. A policy replacement retries its affected peers before replying.
A refresh retries the requester. An RT-Constrain change retries the
receiver whose membership changed, if it was behind. An ORR change retries nobody at once: it
marks the clients of each changed vantage dirty for the tick, which fires
every 10 ms while such a client's writer has room. An unrelated dirty member
waits for the tick, normally about one second after it went dirty. A full
writer can leave even a retried member pending. [Recovery scope tests](../../crates/rib/src/manager/tests/work_scaling/unrelated_resyncs.rs)
and [policy retry contract](../adr/0105-grouped-export-policy-transition.md).

**The resync tick.** Owed-key drains, deferred refresh answers and dirty
receivers share one 20 ms poll budget per tick, and each lane takes at
least one unit before it checks the budget. Dirty receivers are taken one
per unit, round-robin from where the last tick stopped, and a unit always
finishes, so one unit can be a whole table (`resync_dirty_peers` in
[`manager/mod.rs`](../../crates/rib/src/manager/mod.rs)). A unit
that resyncs an evicted receiver, an ORR client or a receiver still dirty
when its policy reload hold ended also ends the tick, so queued input runs
before the next one.
A receiver whose channel has closed is dropped without a resync.

When an owed-key drain runs out of time with more receivers ready,
queued input gets up to one flush budget before the drain resumes.
The RIB checks timers and serves reads between input units. It yields
before sending the next batch of owed routes, not after each UPDATE.

- Measured before the cursor: on v0.83.0 a whole unicast send to one
  receiver was one turn of 278–632 ms at 150,000 rows, and recovery after
  credit ran out was 54.9 s at 150 receivers × 190,000 rows in a single
  untimed run ([known issues](known-issues.md)).
- Not measured on main: recovery time at any receiver count, for any
  family, and the length of one group member's resync.

## Refresh, ORF and RT-Constrain

A ROUTE-REFRESH answer, an ORF change and a route-target membership change
each resend part of a table to one receiver. Each that sends anything is
one whole-family or whole-table operation in one turn (its own turn, or a
later one when it is deferred), and compatible queued refreshes of one
plain group share a replay. A ROUTE-REFRESH answer goes out in one step for
every kind of client, including route-server members, per-client-best
clients, Add-Path send clients and EVPN peers, and is not counted in
`bgp_rib_paced_fallback_total`.

**ROUTE-REFRESH.** A request for one family (RFC 2918, or RFC 7313
enhanced refresh) is answered in the turn that takes it unless one of
the deferrals below applies (`handle_route_refresh_request` in
[`route_refresh.rs`](../../crates/rib/src/manager/route_refresh.rs)):

- A small UPDATE that passes a queued request can change the routes in
  the answer. The receiver gets the change before the replay, or the
  replay settles any changes still owed. Once the answer starts, no
  UPDATE can interrupt it. Conditional advertisements, outbound prefix
  limits and RFC 9117 validation keep arrival order across the daemon,
  as does a restart while selection can still be held.
- The answer replays the family, from the group table for a member that
  shares it and from the Loc-RIB for a private receiver. Before the
  refresh markers it sends the changes still owed, including withdrawals.
  For unicast, labeled unicast, VPN and EVPN, the RIB checks for readiness
  probes every 1,024 keys as it copies the receiver's owed keys and the
  rest of its cursor. FlowSpec does the same every 1,024 rules. These
  checks do not split the answer into pages or let another UPDATE run.
  The catch-up and the answer share one operation, not charged against
  the credit. With enhanced refresh, the replay sits between BoRR and
  EoRR. At EoRR the receiver purges what the answer did not repeat. A
  private receiver's answer evaluates the current export policy, so it
  can find a route that the policy no longer permits, for example after a
  dataset change the RIB has not yet applied. The answer withdraws that
  route, so the receiver's Adj-RIB-Out stays what the receiver holds
  (`refresh_before_a_dataset_evaluation_leaves_every_record_true` in
  [`tests/refresh.rs`](../../crates/rib/src/manager/tests/refresh.rs)).
- A plain grouped VPN refresh with no withdrawals need not copy the
  client's previous routes. If a route no longer fits, the RIB withdraws
  it only if the client could still hold it.
- Queued IPv4 or IPv6 unicast requests from members of one plain group,
  next to each other in the primary queue, share one replay: up to 64
  answers from one payload (`take_refresh_cohort`). A per-client-best
  group, a different family, a repeated peer or anything else in the
  queue between them ends the cohort, among other conditions. Measured:
  200-peer IPv4 route reflector, 400,000 prefixes
  ([receipt](../perf/shared-route-refresh-2026-10-11.md)); a one-family
  replay held the actor for 231–246 ms (fix arm; base 211–227 ms) at 700
  route-server peers and 400,400 IPv4 prefixes
  ([receipt](../perf/route-refresh-readiness-2026-10.md)).
- The answer waits, and is sent later by the resync tick or the release,
  in these cases: the family is inside a selection hold for this peer
  (after release); registration is still deferred (after the initial
  End-of-RIB); the receiver was evicted from a cursor or owes a held
  rebuild (after its resync); or it is a dirty receiver with no record of
  what it was admitted whose resync would withdraw routes of the
  requested unicast or VPN family. In the last case the withdrawals go
  out first, then BoRR and EoRR, so no withdrawal names a route the
  receiver already purged (`grouped_refused_proof_refresh_settles_withdrawal_before_eorr`
  in [`tests/update_groups.rs`](../../crates/rib/src/manager/tests/update_groups.rs),
  `grouped_vpn_refresh_settles_refused_proof_withdrawal_before_eorr` in
  [`tests/vpn.rs`](../../crates/rib/src/manager/tests/vpn.rs)).
- Any other receiver, dirty or clean, is answered in the request's own
  turn only if the answer can be admitted then: its channel has room, no
  whole-table operation toward it is still live, and the family's
  initial End-of-RIB, when one is owed, has been admitted first (RFC 7313
  §4 allows no BoRR before it). Otherwise the answer is queued, nothing
  is built for it, and the resync tick retries it once the channel
  drains or the operation ends (`retry_deferred_refreshes`, same file).

`refresh-out` to a peer that advertised Enhanced Route Refresh (capability
70) skips families still waiting for the peer's first ORF or plain
ROUTE-REFRESH. It queues the other negotiated families for a later resync
tick. A released latch pulls the tick forward, but an answer that finds a whole-table
operation still live waits for a later tick, at up to the ordinary 1 s retry
interval. The tick answers all due families in one turn unless a selection
hold, missing admission proof, owed End-of-RIB, another deferral above, or a
full writer holds one back. Several peers that wait for an answer are served
in turn, and other input is taken between the ticks. Unlike requests that
arrive together, they do not share one read of the group's table. An
unanswered request of the peer and a repeated command share one answer
(`owe_operator_refresh` in
[`distribution/mod.rs`](../../crates/rib/src/manager/distribution/mod.rs)).

**ORF.** A session that negotiated receiving an Address-Prefix ORF is kept
private for the life of the session, even before any filter is installed or
after a reset clears it (RFC 5291, RFC 5292). A pushed ORF update is applied in one turn
(`handle_peer_orf_update` in
[`distribution/mod.rs`](../../crates/rib/src/manager/distribution/mod.rs)).
With When-to-refresh `IMMEDIATE`, once the family's initial End-of-RIB has been
sent and no selection hold applies, the RIB answers only that family through
the route-refresh path (emitting `BoRR` and `EoRR` for Enhanced Route Refresh
peers, and keeping a routes-only answer without a trailing End-of-RIB for peers
without Enhanced Route Refresh), including when a malformed entry resets that
family's list. Before the family's initial End-of-RIB, under a selection hold,
or when a reset occurs without `IMMEDIATE` (a malformed entry with `DEFER`, or
an unknown When-to-refresh value), the RIB resyncs a registered receiver as a
whole peer in the same turn. `DEFER` installs the filter for
later changes and sends nothing. A family for which the peer negotiated
sending ORFs is withheld at session start until its first plain or
`IMMEDIATE` refresh (RFC 5291 §6). Its End-of-RIB depends on the peer:

- An ordinary ORF peer gets the family's End-of-RIB at once, after an
  empty initial table, so a client that never sends ROUTE-REFRESH still
  sees one (`non_gr_orf_peer_keeps_immediate_initial_eor` in
  [`tests/orf.rs`](../../crates/rib/src/manager/tests/orf.rs)).
- A graceful-restart restarter, or a peer whose ended session was a GR
  helper and so may still hold our routes stale, would delete those routes
  at that marker (RFC 4724). Toward it the marker is held behind the table
  the refresh sends (`orf_initial_eor_follows_table` in
  [`manager/mod.rs`](../../crates/rib/src/manager/mod.rs)), for at most 60
  seconds per session: at that cap each family the peer has not refreshed
  gets its End-of-RIB without a table
  (`never_refreshing_helper_gets_the_eor_at_the_cap` in
  [`tests/orf_helper_initial_eor.rs`](../../crates/rib/src/manager/tests/orf_helper_initial_eor.rs)).
  A selection, RT-Constrain or grace hold can still delay it after that.

**RT-Constrain.** All accepted RT-Constrain routes from a peer set its
[route-target membership](rfc-notes.md#rfc-4684--rt-constrain-membership-matching),
including paths that lost best-path selection. After the route input
that changed them, outside an
RT-Constrain selection hold, the RIB rebuilds the membership
(`rebuild_rtc_membership_and_restage_vpn` in
[`manager/mod.rs`](../../crates/rib/src/manager/mod.rs)); an unchanged
membership does nothing. A changed one is applied in the same turn:

- A member of a group that stages VPN gets one walk of its group's VPN
  table. Before its first VPN turn this changes only the wanted view.
  Afterwards the client gets the difference between the old and new
  filters, with no policy evaluation
  (`apply_rtc_membership_delta_to_grouped_member` in
  [`update_groups.rs`](../../crates/rib/src/manager/update_groups.rs)).
  Its EVPN rows, which stay private, are compared in the same turn. A
  member that still owes a selection-release resync is also marked dirty,
  since the delta cannot settle the families the release skipped. The keys
  that the member was sent are copied only when the send is refused.
- Any other receiver has its VPN and EVPN rows, and no others, compared
  with what it was sent. The difference goes out as ordinary updates
  within the free credit, and the rest is owed by key
  (`a_target_change_reads_and_sends_no_unicast_row` in
  [`tests/rtc_change.rs`](../../crates/rib/src/manager/tests/rtc_change.rs)).
- While a labeled first table is open, a change of interest can still
  update VPN and EVPN without interrupting the labeled pages. If the VPN
  table of the client is still going out too, its own pages start over, at
  most 64 times, and other clients read nothing twice. Otherwise
  a receiver getting a whole table in pages takes a whole-peer resync,
  as does a receiver that is dirty or waiting for selection or its release
  (`settled_for_membership_change` in
  [`outbound_owing.rs`](../../crates/rib/src/manager/outbound_owing.rs),
  `an_rt_constrain_change_mid_walk_resyncs_the_private_receiver` in
  [`tests/owed_vpn_cursor.rs`](../../crates/rib/src/manager/tests/owed_vpn_cursor.rs)).
- The first interest of a receiver with no VPN or EVPN rows yet starts
  those tables in pages, from the size at which other first tables do.

Not measured: a refresh, ORF or membership change at one million routes,
for any shape.

## Policy or config change

An export-policy change moves sessions between update groups, because the
export chain is part of a group's identity. The peer manager hands the
changed sessions to the RIB, which moves them by one of three paths. A
dataset refresh (re-evaluating existing export policies after a prefix or
ASN list changes without replacing the chain) does not take any of these
paths: it always re-evaluates and distributes in one turn
(`handle_reevaluate_peer_export_policies` in
[`update_groups.rs`](../../crates/rib/src/manager/update_groups.rs)).

- **Clean cohort: paged comparison and commit.** A clean, unicast-only, single-best
  cohort of at least two replacements (unless resuming a partially committed
  pair) moves as one transaction split into actor polls
  ([ADR-0105](../adr/0105-grouped-export-policy-transition.md);
  [receipt](../perf/prestaged-transition-inventory-2026-10.md), 700 peers,
  400,400 prefixes). Clean means grouped to grouped across one pair of
  groups, with no dirty member, Add-Path, per-client best, ORF,
  RT-Constrain, VPN or other private family, and no route blocked by a
  role's OTC check in either group. Up to 1,024 prefixes in total can
  switch between permitted and denied if no moving client has an outbound
  prefix limit. For a newly permitted route, the old denial must match
  the current best route's source peer and input path ID. For a new
  denial, the old advertisement must match the source peer, and the
  current best route must match both the source peer and the input path
  ID. Clients receive announcements under the new rules and
  withdrawals only for routes they held under the old rules, including
  split horizon and route-server control. A new denial generates one
  event per client except the source. Renaming the policy keeps the
  denial history and counts new evaluations under the new name.
  When only the next-hop action changes, the RIB compares the old and new
  wire forms once per route for clients with the same encoding settings.
  It checks each client's message size limit even when it sends nothing.
  Each client receives only changed routes, never its own routes. For
  example, adding next-hop self can change reflected routes but leave
  locally originated routes unchanged. The group can share one pattern
  of changed and unchanged rows alongside clients that need all or none.
  Two different mixed patterns, or a changed set that also needs
  route-server control rules, send the cohort to the fallback before
  any client moves.
  An outstanding encoding refusal prevents a
  clean move. Once a policy move or resync settles a denied
  prefix for a client with no remaining route to advertise, the earlier
  refusal no longer blocks that client's next reload.
  The RIB checks the new denial table against the old group. If the
  new table exceeds the scan limit, the old table can still prove an
  unchanged set. The scan covers at most 16,384 routes. A check above
  this bound or a withdrawal without a matching denial sends the cohort to one of the
  paths below. A poll works in strides of 1,024 routes or eight
  members and keeps taking strides until a nominal 20 ms budget is spent,
  so several strides can run in one poll
  (`commit_flush_uses_full_poll_budget_before_parking` in
  [`tests/update_groups.rs`](../../crates/rib/src/manager/tests/update_groups.rs)).
  The strides are not caps on a poll. The RIB installs each client's
  route-server control index in one step. If the RIB cannot use
  a prepared inventory, it compares destination slots in pages under the fence.
  A new destination group reads the Loc-RIB in pages, one per poll.
  When routes change during or after preparation, the RIB repairs the saved inventory
  before admitting more route input. Each poll spends at most 1,024 units
  on log buckets, removals, row moves and additions combined. A large net
  increase beyond the reserved space adds about one fenced poll per
  1,024 saved rows to move them into larger buffers.
  Readers still see the old policy until commit.
  After a planned restart, a dual-stack group can take this path while
  one unicast family still waits for End-of-RIB. The other family must
  have finished selection. The waiting family must have no selected or
  staged routes, and only its marker may be outstanding. A client with
  a retained record of sent routes needs a complete live table and an
  unchanged set of advertised prefixes. Route-server control and pending
  repairs still rule out this shortcut. The waiting family sends its
  table and marker at release under the policy then in effect.
  The last commit poll settles pending End-of-RIB markers and helper-stale
  withdrawals for the movers. The RIB
  answers readiness at every poll and a bounded number of reads between
  polls before commit. Route input waits while the destination is staged and
  its inventory is built. Once that inventory is sealed, queued unicast-only
  UPDATEs can run between polls (`admit_clean_transition_seam` in
  [`distribution/mod.rs`](../../crates/rib/src/manager/distribution/mod.rs)):
  - Peers outside the two groups get the change at once. Members of the two
    groups get it after the last commit envelope, or before the reply if the
    transition falls back. When a classified single-group transition with a
    prepared destination falls back before commit, the RIB drops its transition
    proof and logs, applies any owed updates to the kept table, and hands that
    table's batch ID to the fallback path to settle once; a closed reply, an
    evicting client, or shutdown retires it in pages. Pre-classification or
    mixed-profile fallbacks, partial tables, and mismatched batch IDs do not
    hand the table over and discard it instead.
  - At most 1,024 prefixes can be owed to the two groups this way. An UPDATE
    that does not fit closes the lane for the rest of the transition,
    counted as
    `bgp_rib_paced_fallback_total{job="clean_transition",cause="scan_repair_limit"}`.
  - Session changes, refreshes, End-of-RIB, policy and prefix-limit
    commands, timers and resync work still wait for the commit or the
    fallback, with everything queued behind them.
  - The lane stays closed while a conditional advertisement is defined,
    FlowSpec validation is enabled, a selection deferral may hold a family,
    or a member of either group is dirty, has a refused exact export or has
    an outbound prefix limit.
- **Shared cohort in an authoritative batch.** When a reload or rollback
  moves one group to a new destination and the Loc-RIB holds at least
  10,000 winners, the RIB can build the destination across several turns.
  The movers must use one ranking, single best or per-client best, and send
  the same unicast families: IPv4, IPv6, or both. They share one scan and
  one page budget. This paged build always refuses blocking BGP Roles
  (`route_server_client`, `customer` and `peer`) and an iBGP non-client on a
  route reflector (`reload_build_pair` in
  [`membership.rs`](../../crates/rib/src/manager/update_groups/membership.rs)).
  Clients can also send FlowSpec or VPN FlowSpec if the
  Loc-RIB and each client's advertised table each have at most 1,024 rules
  across those families. The RIB checks that limit again at commit. It
  evaluates the current rules under the new policy for each client and
  queues them after the unicast changes in the same turn. If the writer
  cannot take both, the client keeps its old policy until its own turn.
  The commit turn evaluates every rule for every client, so its time grows
  with clients times rules. As an indication, 64 clients with 1,024 rules
  each (about 64,000 evaluations) took 100 ms with a policy of 100 community
  statements on a busy machine. A second reload or a restore that arrives
  before a client's session has taken the rules of the first one from its
  queue moves that client on its own.
  Single-best reflector clients that share unicast and VPN, with or without
  RT-Constrain, can use the build as well, but not with FlowSpec or another
  private family. Only the unicast table is built in pages. The commit turn
  reads both VPN tables once and sorts their rows by route targets. It then
  compares each distinct RT-Constrain interest with each distinct set of route
  targets, up to 6,400,000 times. Its time grows with VPN routes, and with
  interests times sets. The turn also measures the messages of the new VPN
  routes once for each distinct wire encoding, about 60 to 70 ms for 100,000
  routes. An encoding includes the local address of the session, so clients
  that connect to one loopback pay once. Clients that want the same routes
  share one list, and each session skips the routes it is the source of. The
  turn stops adding
  lists once they take as much memory as the rows of the old and new unicast
  and VPN tables together. A client that would need another list or comparison
  keeps its old policy until its own command
  (`authoritative_cohort/ineligible_shape`). So does a client that is behind,
  has a refused route or has no room in its queue, whether at the start or by
  the commit; the others use the pages. A client left out for want
  of room or for a refused VPN route takes no part of the memory limit, but its
  interest counts as compared. Each client that moves also
  reads the RT-Constrain table once. All of them together read no more rows
  there than those tables have, or 10,000 if that is more; the others also wait
  for their own command. A family that a restart selection hold may still hold
  rules out the paged build for these clients
  ([`mixed_work.rs`](../../crates/rib/src/manager/tests/first_group_build/authoritative_reload/mixed_work.rs)).
  A hold on FlowSpec alone still keeps back learned rules. A possible
  unicast selection hold rules out this build unless
  one unicast family is already waiting with no selected routes and the
  other is live. Any groupable export policy chain qualifies regardless of
  its number of policies, terms, sets, datasets or attribute actions. If a
  dataset that the new policy uses changes during the build, or evaluation
  hits more than one error, the build retires its private table and falls
  back (`reload_build/policy_evaluation`). A change to a dataset that only
  the old policy uses does not stop it.
  The RIB skips absent peers. Both the paged commit and its fallback hand
  members whose session closed or was replaced back to the remaining-members
  path below. The same applies to members with an outbound prefix limit or
  a paced reconcile at the start. A new member that finishes its initial
  replay during the build can share the delta only on a successful paged
  commit, on the same session and writer, with no outstanding changes,
  refresh, refusal or End-of-RIB. At least one member that was caught up at
  acceptance must also reserve its delivery. Otherwise the joiner stays on
  the old policy until its own command. A fallback still hands it back.
  If no original member qualifies when the RIB checks the source before
  reserving deliveries, the build is abandoned
  (`reload_build/source_changed`)
  (`a_joiner_does_not_make_the_build_synchronous` and
  `fallback_commits_hand_the_joiner_back` in
  [`reload_joiner.rs`](../../crates/rib/src/manager/tests/update_groups/reload_joiner.rs)
  and its `direct` module).
  Each construction page visits at most 1,024 Loc-RIB buckets and repair
  keys combined. A per-client-best page also ranks every candidate path of
  each prefix it visits. When it reads new prefixes, it therefore ends before
  the one that would take it past 16,384 candidate paths, but reads at least
  one. A page that repairs changed prefixes has no such limit, so that it
  keeps up with the input. It can take longer than 20 ms when most of these
  prefixes have 32 paths or more and the policy denies most of them. A changed
  losing path is repaired like a changed winner. If more than 4,096 changed rows
  wait for repair, the build frees its table in pages and starts over, at
  most three times; the next overflow commits in one turn. The queue waits
  while the table is freed. It then also waits for the new scan if a session
  end or refresh request is waiting. Other peers' UPDATEs can install
  under the old policy between pages, also while a refresh request or another
  peer's session end waits. A retained session end still precedes later
  UPDATEs from that peer. Retained policy and family changes also keep their
  place ahead of later UPDATEs. Affected neighbor summaries retain their command-entry
  values while unrelated neighbor summaries stay live. A member still in its
  initial replay or a paced reconcile therefore reports the route count it had when the build
  started, which can be lower than the routes it has since been sent, and
  `prefixes_sent_pending` does not flag it. General RIB reads
  wait for commit. The RIB accounts for changed winners before publishing
  the destination. Each page also compares the rows it built with the old
  table, and one page of rows that input changed in the old table since, or
  routes that the old policy denied since. The commit starts only once both
  are used up, and takes the finished comparison without reading the tables
  ([`tests/pcb_reload/comparison.rs`](../../crates/rib/src/manager/tests/pcb_reload/comparison.rs)).
  If the comparison no longer fits the tables, one turn compares them again
  and counts the cause under `reload_build`. Each page also encodes the routes
  it compared, for the first client in the batch that has an encoder (with VPN
  routes, the first one that is also not behind and has no refused route), and
  keeps the length of the longest message. The last turn compares only that
  length with the limit of every client that encodes in the same way. If it
  does not fit one of them, or a route could not be encoded, the last turn
  encodes the whole table once more and counts `reload_build/proof_state`. If
  the table fits the first client but not a later one, the later one costs a
  second pass, which is not counted again.
  The message can be of a route that has changed since, so only a client for
  which a route is too long at that time stays behind. The clients after it try
  that route first, so one that is too long for many clients does not cost each
  of them a pass over the table. Clients that encode in
  another way, for example with 2-byte AS numbers, cost one more pass over the
  table for each such encoding in the last turn, which is not counted. The
  same is true of the routes that control communities change for some clients.
  The routes that only one client gets are sent as the pages built them. They
  are copied only for a client that a selection hold or a refused route sets
  apart. Membership changes and outbound commit still run in one shared turn,
  which also completes the counters of permitted and denied routes. The batch
  replies after the turn finishes.
  The group's table holds each path that the policy denies once, with a number
  that rises with every new denial. Each client has one number per family: it
  had a `route_policy_filtered` event for every denied path up to that number.
  If the events of a change fit one page for all clients, they go out in the
  same turn. Otherwise the clients read what they are owed from the table, one
  page per turn, in turn with route input, and clients at the same place read
  together. Pages go in turn to the clients nearest the start of the table and
  to the oldest pass, so new sessions do not hold back a client that waits. A
  page holds 1,024 rows and events and reads at most 16,384 denied paths, or
  all denied paths of one route for one client if those are more. A pass tells
  denials up to the newest one at its start and ends at the last denied route of
  that time, so steady input cannot hold it back, and later ones follow live or
  in the next pass. A pass covers IPv4 and IPv6. A page waits until the input
  that is being distributed together has gone out: normally at most 256
  messages, 1,024 prefixes or 5 ms, and up to
  16,384 routes for the parts of a large UPDATE. While input never stops, there
  is thus one page for each such batch, and the events of a very large change
  can take minutes: 70 clients that are denied 400,000 routes each need about
  27,000 pages. They come out faster when the input pauses. A path that is
  permitted or withdrawn before its page gets no event. No reload waits for
  these pages. If the pages of a reload compared the two tables, a path that
  both deny keeps its number, and a moving client keeps its number and its
  place. Otherwise, as when it joins a group with other clients, it reads the
  new table from the beginning and skips each path that it was told of before
  the move and that both tables have denied since. For that it remembers the
  last two tables that it left. The denied paths of a table whose last client
  has left stay in memory until no client needs them, and are then freed in
  pages, beside the events. Each takes about 100 bytes per denied route. Clients
  that move together share these tables. This matters if every client has a
  policy of its own and two policy changes follow each other before the pages
  are through: with 150 such clients and 400,000 denied routes each, 300 old
  tables take about 12 GB beside the 6 GB of the tables in use. During a
  restart, a denied local route of a family that is still held back keeps the
  old tables of its clients until the routes of that family go out. An event can
  repeat after a third move before the pass ends, for a path that the old group
  permits before the pass reaches it, and after a selection hold, which keeps
  events back until it ends. A new session starts with nothing told. A full
  writer or a due resync has no effect on these events for a client in a group.
  A client without one, such as an Add-Path client or one that left its group
  because it is slow, has a record of its own and is told only when its writer
  takes the update. A client that leaves its group for a table of its own writes
  its own record of the denied paths in that turn, and a group that it joins
  later skips the paths in it
  ([`tests/pcb_reload/denials.rs`](../../crates/rib/src/manager/tests/pcb_reload/denials.rs)).
  An occupied destination already has its table. A later batch of the same
  clients shares it, unless a dataset that either policy reads has changed
  since the tables were last evaluated. While route selection of one of
  their families is held, no table of a policy that reads a dataset is shared
  this way: a changed dataset reaches the held rows in the release. An
  authoritative batch adopts a prepared table handed over from a classified single-group clean
  fallback instead of rebuilding it, retiring an emptied source table in pages
  when the whole cohort moves together; the paced per-member walk also adopts
  that table when the batch hands all members back (for example, after
  conflicting next-hop comparisons or an all-deferred limited batch).
  Mixed-profile or pre-classification
  authoritative fallbacks return no prepared table so the peer manager discards
  it in pages before the authoritative batch. If another cohort
  finishes its initial replay while the batch waits for a joining peer's
  table, the batch reuses that table and builds only the missing destinations.
  The peer manager splits a policy-reload batch by update-group membership
  before sending the authoritative command, so each command carries one
  group's members; ungrouped members go last in one batch. A rollback
  reuses those answers, without asking again, to restore one old group per
  command in the same order, so a group that had already moved goes back
  before the refused one. Members whose group the reload never learned go back
  together after the others. Such a command, or a member whose group changed
  after the peer manager asked, can still give a batch that spans groups. For
  such a batch, and below 10,000 winners, one turn
  builds any missing destination table, compares the tables and commits the
  members (`apply_batched_group_transition` in
  [`distribution/mod.rs`](../../crates/rib/src/manager/distribution/mod.rs)).
  A cohort that cannot move together, such as one that also sends another
  family, joins the remaining members below.
  A whole per-client-best group moving to one
  new chain can still share one payload
  and skip per-member resync
  (`batched_authoritative_pcb_cohort_commits_in_one_shared_transition` in
  [`tests/update_groups.rs`](../../crates/rib/src/manager/tests/update_groups.rs)).
  With route-server controls, a client named by a suppression tag shares
  the winning routes too, and receives its own correction for each route
  whose alternative changed. The turn looks up at most as many tagged routes
  as both tables hold, counted over all clients. Clients past that limit take
  the remaining-members path; so does a named client that selection deferral
  holds or that has an exact-export refusal. An announce-to-none tag counts
  toward every client, so many of them can still send most clients back.
  Those clients keep their old policy until their own command, even below
  10,000 winners. A blocking BGP Role (`route_server_client`, `customer` or
  `peer`) always refuses a cold shared destination
  (`cold_shared_inventory_eligible` in
  [`policy_transition.rs`](../../crates/rib/src/manager/update_groups/policy_transition.rs))
  and a speculative per-client-best build. An OTC-blocked route in either
  group, or a policy that replaces a winner with one carrying different
  control tags, sends the whole group back even for an occupied destination.
  If alternative paths carry communities, that last case is found only when
  the finished table is compared. The table then retires in pages and the
  first of the remaining members builds it again.
  The clean transition still excludes per-client best.
  [`tests/pcb_reload/pages.rs`](../../crates/rib/src/manager/tests/pcb_reload/pages.rs)
  changes routes, clients, policy and limits between the pages and compares
  every client with a fresh one.
- **Remaining members, paced by command.** Every other changed member
  (ungrouped, still in its initial replay or a paced reconcile, per-client
  best outside a shared cohort, with an outbound prefix limit, held by a
  selection deferral that cannot prove the member holds its group's rows, or
  sending EVPN, VPN outside a paged build, labeled unicast, FlowSpec or BGP-LS)
  is handed back, and the peer
  manager applies them a few per command (`walk_paced_export_policies` in
  [`policy.rs`](../../src/peer_manager/policy.rs)). A command takes as
  many members as are predicted to fit 250 ms and always at least one;
  each member's move is a resync of its whole table, so one heavy member
  can exceed the budget. Other RIB work, route input included, runs
  between commands
  (`paced_reload_matches_the_per_peer_reference_with_route_chunks_between_steps`
  in
  [`tests/evpn_policy_pacing.rs`](../../crates/rib/src/manager/tests/evpn_policy_pacing.rs)).
  Not measured at any stated scale.
- **Clients without an update group, in pages.** A client with a policy that
  reads its address, ASN, peer group or neighbor set, with Add-Path send, with
  an ORR vantage, or with conditional advertisements has a unicast table of
  its own. From 10,000 routes, its command installs the policy, sends the
  other families, and replies. The unicast table follows in the pages of the
  [paged private unicast table](#session-comes-up), one client after the
  other in command order. Each page compares up to 1,024 prefixes with what
  the client was sent and sends the difference. Input from other peers and
  later commands run between the pages. Until its pages are through:
  - The client can still hold routes that the new policy denies. It counts
    as a pending outbound resync, so `rbgp config last-reload` reports
    `converging`, and an injected route shows `outbound_resync`. That lasts
    until the withdrawals of routes that left the table before a page
    reached them are sent too. A change that arrives during the client's
    first table counts in the same way. If dataset updates keep coming
    faster than a slow client can follow, it stays `converging` until they
    slow down. Its End-of-RIB does not wait for them: a route that a dataset
    update permits after the pages read the table can follow End-of-RIB. The
    list of advertised routes shows what the client was sent, and explain
    already answers with the new policy.
  - The last client waits for all clients ahead of it. In a test with
    400,000 IPv4 routes and no other input, 16 clients took 12 to 21 seconds,
    and 33 to 38 seconds with Add-Path (two paths per prefix). It takes longer
    beside steady input, because pages and input take turns: 19 to 21 and 83
    seconds with 5,000 changed prefixes per second. `rbgp doctor` can warn
    after 60 seconds although the pages go on.
  - The pages of one turn are packed into UPDATE messages together. The client
    gets somewhat more messages than from a one-turn reload: 5 to 10 percent
    more in a test with 400,000 IPv4 routes and 300 sets of path attributes.
  - A client that waits for its first page gets route changes under the new
    policy at once. Between its pages, a client gets them after the last page.
  - A ROUTE-REFRESH is answered after the last page, and so waits for the
    clients ahead as well.
  - A client that does not read is passed over until it reads again.
  - Denials are recorded with the pages. A path that two policy changes permit
    and deny again before its page gets no second `route_policy_filtered`
    event.
  - Lowering or adding an outbound maximum in a later command counts the
    routes that the client still holds, and is rejected if they are more.
  - Another policy change or an undo starts the pages over, up to eight times.
    The next one goes out in one turn (`reload_build/lag`).
  - If the daemon stops, it closes the session without withdrawing what the
    pages did not reach.

  A client goes out in one turn, counted as `reload_build/ineligible_shape`, if
  it has an outbound prefix limit, waits for its ORF, is held by a restart
  selection hold (other than one of a single unicast family that it was sent
  nothing of), still owes a resync, or is apart from its update
  group only because it is slow. So does, uncounted, a client that leaves or
  joins an update group with the change. Joining one
  between the pages counts `reload_build/group_changed`. Tests:
  [`private_reload.rs`](../../crates/rib/src/manager/tests/private_reload.rs).

During shared replacement and rollback, the RIB builds the set of denied
prefixes only if a prepared peer needs it. If all source keys survive in
the destination, it skips the reverse source walk for withdrawals. Equal
table lengths alone do not establish that the keys survived. On 8 and 32
singleton groups with distinct chains and surviving keys, the two denial
iterators and the reverse walk each visited zero rows in both directions.
[Reload work counts and controls](https://github.com/lance0/rustbgpd/pull/3922).

During a synchronous replacement or restore, the RIB portion of a neighbor
list or detail read reports command-entry values for the named peers and
members of their source and prospective destination groups. Other peers
report current values at a checkpoint that can read the RIB. A list can
therefore combine observations from different times. A group comparison
reads both memberships from one view. General RIB queries wait behind the
command. With singleton source groups and empty destinations, one move
captured one neighbor row at 8, 32 and 128 distinct chains. An occupied
destination also contributes its members. [Read contract](../adr/0132-operator-read-path.md)
and [summary capture receipt](https://github.com/lance0/rustbgpd/pull/3934).

The [reload matrix](reload-matrix.md) says which configuration changes
reach this path and which reset sessions instead.

## Restart

After a planned restart the RIB holds route selection until its restarting
peers send End-of-RIB or the deferral timer expires (RFC 4724), then
releases each family. IPv4 and IPv6 unicast release in batches of at most
1,024 prefixes, each delivered to 16 group members a step
(`one_release_poll_admits_only_a_bounded_page_of_group_members` in
[`tests/paced_selection_release.rs`](../../crates/rib/src/manager/tests/paced_selection_release.rs)).
Route input and timers are admitted between batches, not while a batch
is being delivered
(`input_queued_mid_release_precedes_the_last_batch_and_its_marker`, same
file).
During delivery the RIB can answer one independent query at each service
check, such as a peer-group lookup. A queued change or a read waiting
for a complete view can still hold up later queries. Advertised-route
pages wait for the batch to finish even when the caller accepts a release
in progress.

The release runs ahead of the preparation of an export policy change, so
the preparation can time out after 5 seconds. The RIB then frees the
discarded table, at most one page of 1,024 rows for each release step
outside a delivery. The policy change that follows waits for that cleanup,
not for the whole family to finish releasing.

A grouped client that connects before the first awaited source can
receive End-of-RIB for an empty table before the hold starts. Another
client can connect while the release is running. The RIB keeps a sorted
record of the routes each of them was sent, and merges each page of new
keys into it. The merge uses only the slots already reserved for those
keys.
Clients whose record is empty or has at most 1,024 routes when a family's
release starts share one list of its keys. Each client's record is one bit per
key of the list, and the client notes the routes it had before itself. The list
has room for the prefixes known at that time. When the other unicast family is
released later, its keys get a second list, and each client's record grows by
one bit per key of that list. A client that was sent more than 1,024 routes
before the first release records the keys itself. So do an Add-Path client, and
any client for a key outside the lists, such as a route injected while its
family was held.

A grouped client with only unicast families and no Add-Path that connects
or reconnects during the release can join both lists while they still exist.
Its bits start clear, even for pages that went out before it connected.
Only routes sent to the new session set bits. A list exists only as long as
some client uses it. If a list is gone or the client has no room for its
bits, the client records those keys itself. If a released family has more than
1,024 routes and no list any more, the client joins no list at first: clients
that connect together then share one record of their first table.
The limit for one client (64 MiB) counts the larger of its two lists, not
both, besides what the client records itself. The limit for the daemon
(512 MiB) counts each list once, however many clients share it. A list is
freed when its last client is done with it. The second list also stays while
the first one does: if only clients without the second family are left, it is
freed, and stops counting toward the daemon limit, when they are done too.

A client that connects while the release is running gets the rest of the
release with the other clients. It still owes what went out before it
came. The end of the release wakes the resync tick, and each tick starts
one such client. With a table of 10,000 routes or more, the client then
gets only the routes that it lacks, in the pages of an initial replay, and
its End-of-RIB behind them. It takes one of the 64 replay slots. With all
of them taken it waits until a replay ends, which wakes the tick, and no
fallback is counted. A smaller
table goes out in one turn. So does the table of a client that a paged
resync refuses: for example one with an outbound prefix limit, with a role
that withholds routes per client (OTC), with address families besides IPv4
and IPv6 unicast on the session (other than FlowSpec with at most 1,024
rules), or with both unicast families while the other one is
also going out or none of the neighbors it waits for has connected yet. The
same applies while a family of the session has gone out but still waits for a
neighbor's route refresh after a session collision. If the other family is
only held for a connected neighbor, the pages go out beside it. A large table
that goes out in one turn is counted in `bgp_rib_paced_fallback_total` with
`job="initial_replay"`.

The ticks follow each other every 10 ms while another waiting client has
room in its writer and does not wait for a slot, so 100 clients take about
one second more than the work itself. The same holds for the clients of a
policy change that had to pause in a release. A client whose writer is full waits for a later tick, at the
ordinary one-second interval, and does not hold back the others. If the
family starts to wait again, the clients that are left get their routes
after the next release. A route refresh that a client asked for during the
release is answered from the same tick. So is one that waited for End-of-RIB
in any family: sending the marker wakes the tick.

A resend (`refresh-out`, a graceful shutdown toggle or an immediate ORF
change) that arrives during a release waits for its end. If the family still
waits for a neighbor's route refresh after a session collision, the ordinary
resync tick sends it. Before that, the last turns of the release record what
each waiting member of a group was sent, one member a turn, because that reads
the group's table. If another restarting neighbor starts the hold again before
the release is finished, the tick sends the resend without the routes that are
held again.

A hold that begins while clients are connected, also after a finished
release, records what every member of a group was sent. It does so in the one
turn that starts the hold, because the routes may change in the next.
Members of a group share the walks of its table. A member still has its own
walk if it has an outbound prefix limit, takes VPN routes, has routes that its
encoder refused, or gets its own best path while a BGP Role can withhold
routes. That turn therefore still grows with the number of such members times
the size of the table. Tests:
[`tests/selection_deferral_two_families/late_joiners.rs`](../../crates/rib/src/manager/tests/selection_deferral_two_families/late_joiners.rs)
and
[`tests/resend_at_release_end.rs`](../../crates/rib/src/manager/tests/resend_at_release_end.rs).

Best-path selection normally spends at most 1,024 steps per call. If the
walk discards eight partial selections across its prefixes, each subsequent
call may finish one prefix beyond that budget. The extra work depends on the
paths and announcer entries for that prefix. Each new walk starts its own
discard count. End-of-RIB still follows the family's outstanding delivery.

Fresh prefixes that keep arriving in ascending order ahead of the release
walk postpone the post-release End-of-RIB and late joiners, even at a
constant route count, so a per-peer prefix limit does not bound it. Those
new routes are still selected and sent, and the release finishes with exact
routes and End-of-RIB once the input stops. Replaced, withdrawn and
flapping routes do not postpone it.

A per-client-best group releases the same way on main. Its prefixes are
ranked in bounded steps, staged together as one group delta, and sent to
16 members a step. A stage holds prefixes of one batch and closes at
2,048 work units, one for each prefix and one for each of its denied or
control-community-suppressible candidates, so a batch with no such
candidate is one message and a batch that carries them is several. A
prefix with more than 128 denial and fallback rows is the exception: it
keeps the older path and is released on its own. The evidence is work
counts and exact-table checks in tests; there is no public timing
receipt:

- `a_per_client_best_release_batch_is_not_paged_by_prefix_times_member`,
  `a_denial_heavy_per_client_best_batch_is_staged_in_bounded_parts` and
  `per_client_best_release_matches_the_ranking_for_every_client` in
  [`tests/paced_selection_release.rs`](../../crates/rib/src/manager/tests/paced_selection_release.rs).
  The first pins that a per-client-best batch holds input for no more
  polls than an ordinary group's batch plus its ranking steps.
- `a_stage_closes_when_its_work_reaches_the_cap`,
  `one_release_poll_examines_one_page_of_candidates_across_prefixes` and
  `crowded_fallback_and_denial_lists_release_exact_tables` in
  [`tests/paced_selection_release/per_client_best_release.rs`](../../crates/rib/src/manager/tests/paced_selection_release/per_client_best_release.rs).

**Private receivers.** A receiver that holds a released family in its own
Adj-RIB-Out is owed the family whole instead of being staged in the
release, so its rows go out from the resync tick: by row cursor for
unicast, labeled unicast, VPN, EVPN, BGP-LS and FlowSpec, and as one
operation per receiver for RT-Constrain
([Receiver falls behind](#receiver-falls-behind)). Measured for unicast
and EVPN: 150 private receivers, 150,000 rows, each receiver carrying one
family, in the transport harness. The longest unrelated-peer gap was
0.46–0.52 s for unicast and 0.38–0.40 s for EVPN (94 s and 86 s for one
turn before the fix; the selection-release entry in
[known issues](known-issues.md)).

**Other families.** Labeled unicast, VPN, EVPN, FlowSpec, BGP-LS and
RT-Constrain release in one turn per family: the release recomputes the
family's held routes and stages a group-owned VPN table in that turn
(`recompute_released_selection_family` in
[`selection_deferral.rs`](../../crates/rib/src/manager/selection_deferral.rs)).
Each update group evaluates a VPN route once if its winner changed, or if the
hold recorded it because the route or an export input changed. If the hold
recorded more than its limit (1,000,000 routes or 64 MiB of keys across all
families), each group evaluates the whole family.
That turn still grows with receivers × rows for the pending resync of a
dirty or forced receiver without an ORR vantage (the tick resyncs dirty and
forced ORR receivers, one per tick), the candidate scan of an Add-Path, ORR
or per-client-best receiver, and a deferred ROUTE-REFRESH answer. Not
measured.

**End-of-RIB after a release.** A released family other than unicast
sends its markers across turns, in peer order: the release turn makes the
first offers, then each 10 ms tick has eight receiver visits shared by
all marker work: refused markers due for retry, rebuilt RT-Constrain
memberships (at most two visits a tick), released families and EVPN
waiters (`service_marker_release_backlog` in
[`eor_hold.rs`](../../crates/rib/src/manager/eor_hold.rs)). With no
other marker work, the last of N receivers is visited about
N/8 × 10 ms after the release, or N/2 × 10 ms for rebuilt RT-Constrain
memberships. Those are scheduling estimates, not delivery deadlines:
visits taken by other marker work, rows still owed ahead of a marker and
a writer that refuses it all delay it further. A marker that a full
writer refuses is offered again one second after the first outstanding
refusal, in a pass that offers each session once and takes its visits
from the same eight a tick (half of them while released markers also
wait). While a refused marker is ready for retry, other private families
on that session queue their changes instead of taking the next writer
slot. They resume after the retry succeeds or a new hold blocks the marker.
Unicast markers follow the paced unicast release above. Tests, in which every
receiver gets one marker per family and none before its rows: `vpn_release_448`,
`rebuilt_rtc_memberships_448` and
`refused_release_markers_448_drain_at_the_backlog_cadence_once_due` in
[`tests/eor_hold/marker_cadence.rs`](../../crates/rib/src/manager/tests/eor_hold/marker_cadence.rs),
on a paused clock: they pin cadence and order, not wall-clock time. One
visit can still replay a whole family.

Not measured: a restart release with export policy, with Add-Path, or of
any family other than unicast, at any stated scale.

## Session ends

```mermaid
flowchart TD
    A["Session end"] --> B{"Build holds a policy change for this peer?"}
    B -->|"yes"| C["Wait in the ordered window"]
    C --> D{"End type"}
    B -->|"no"| D
    D -->|"graceful restart"| R["Keep routes stale"]
    D -->|"ordinary loss"| E["Remove peer state, select replacement paths: in pages for a large unicast-only source"]
    E -->|"large non-GR unicast or FlowSpec fanout"| F["Deliver a page to its receivers"]
    F --> G["Check the next input before another page"]
    E -->|"other fanout"| H["Distribute in teardown"]
```

A session end can wait behind a policy change for the same peer. Once
teardown starts, the RIB removes the source and selects replacement paths.
For a large unicast-only source it selects them in pages, across actor turns.
A large ordinary unicast or FlowSpec departure can also deliver those
changes across actor turns.

**Which end.** A plain `PeerDown` removes the peer's routes. A graceful
restart end keeps them as stale and starts the restart timer instead
([architecture](../explanation/architecture.md#graceful-restart-receiving)).
An end from a session that a newer session of the same peer replaced is
discarded, and an end of the active session while a second live session
remains fails the registration over to the survivor
(`handle_peer_down` and `classify_session_teardown` in
[`peer_lifecycle.rs`](../../crates/rib/src/manager/peer_lifecycle.rs)).

**Entry into graceful restart.** Entry marks the source's retained unicast
routes stale, with a readiness checkpoint per table slot. It also deletes
routes that an earlier restart left stale, unless the ended session signaled a
graceful end or the family can still become long-lived stale. Ordinary GR changes neither a route's rank nor its equal-cost
membership. The RIB copies the stale flag to the stored winner without
selecting paths or preparing new advertisements. When the neighbor sends
back the same path, the RIB clears the flag the same way. This applies to
all families, including when a client receives more than one path.

BMP Loc-RIB monitoring still needs the winner's status and keeps the full
selection pass. So does a pending or active selection hold for every family
except IPv4 and IPv6 unicast, because it must record which routes to
reconsider at release. For the unicast routes of a source that enters graceful
restart there is nothing to reconsider: the flag is copied to the frozen
winner, and the release reads the flags of the live paths when it selects. If
the release has a selection in progress, which can hold a copy of a path from
before the entry, that prefix is selected again. A route that the neighbor
sends back during the hold goes through selection. During an RPKI or ASPA validation walk,
a returning unicast route also goes through selection. Otherwise, the walk
updates a retained route's verdict when it reaches that route. An ASPA
check needs the [stored source context](aspa-conformance.md#received-path-and-import-policy).
These checks can change selection while the peer is down. They do not
rerun the disconnected peer's import policy.

The RIB still selects and distributes changes when entry deletes a path,
when a path is missing at End-of-RIB, or when the restart timer expires.
A unicast family that goes straight to long-lived staleness (restart time
zero) needs selection at promotion, not at the preceding mark.

A unicast prefix that is not selected again sends no best-changed route
event. The FIB still reads its candidates again to pick up the new flags.
EVPN route events and the EVPN dataplane snapshot still follow the flag.

For a source with at most 1,024 physical unicast slots, all of this happens
in one turn. For a larger table, that turn only starts the departure job
described below. The job goes through the source's table in prefix order, in
pages of at most 1,024 paths. A page that selects prefixes again also reads at
most 16,384 candidate paths of all peers for them. Each page marks its routes
stale, deletes the ones an earlier restart left, selects the prefixes whose
result changes and is delivered before the next begins. A page takes whole
prefixes, so one with more paths than that has a page of its own. No read sees
a half-marked table, because reads of the family and of the neighbor's state
wait for the last page, which also sets `bgp_gr_stale_routes`. Routes that go
straight to long-lived staleness take that state, and leave if tagged
`NO_LLGR`, in their page. The same pages
promote a table whose restart timer ends while the source is still away. What
may run between two pages is listed under *What a live departure job holds*.
In particular:

- An UPDATE that shares a prefix with the source's table waits until the job
  ends, also when the page of that prefix is past or keeps its result.
  Later UPDATEs of the same peer wait behind it; independent ones of other
  peers may pass it.
- A new session of the source, its End-of-RIB and a second restart wait in
  queue order. The restart and long-lived timers start in the first turn, and
  one that falls due during the job runs after it.
- The source's advertised-route tables are freed by the same job.
- An outbound prefix limit does not turn the pages off. An UPDATE that runs
  between two pages can take a client's last free slot before the page that
  has a backup route for it, as it can when a session ends without a restart.
  The client never exceeds its limit, and gets the backup when a slot frees.
  While the family is being released, a client at its limit gets no withheld
  route, so it can hold fewer routes until the release ends.

A larger table still runs in one turn, and is counted once in
`bgp_rib_paced_fallback_total{job="source_departure"}`, when another job
holds the slot (`slot_busy`), when a selection hold keeps it from selecting in
pages (`selection_release`, see below), and as `ineligible_shape` in these
cases: the source has routes that are not unicast (or, for EVPN, VPN and labeled
unicast, has had any), or in a unicast family that is not retained; conditional
advertisement or FlowSpec validation is configured; a new session registers
before the old one has ended; or the restart timer ends after the source has
returned. Without long-lived graceful restart, that last case counts
`selection_release` if a selection hold also keeps the table from the pages.

**During a selection hold or release.** The pages run beside the release of a
family. They also run beside a unicast family whose selection is held, if the
Loc-RIB has no route of that family. The source can have some, also on the same
session as routes of a released family: they go through the same pages, which
select and send nothing for them. If the source is the last neighbor that the
family waits for, and its session or its own End-of-RIB ends the wait, the hold
goes on until the last page and ends in the turn of that page. The release then
selects each prefix once, without the routes that left. If the time of such a
hold is over between two pages, it still ends with the last one, and no other
work comes before. This holds for every use of the pages: a restart, a restart
timer or long-lived stale time that ends, the End-of-RIB below, and a source
whose routes leave with its session. A page reads, for each of its prefixes, the
paths of all sources and whether the family is held. Neither the release nor a
timer runs between two pages, and what could end or start a hold, change a
policy or a limit, or change one of the source's prefixes waits in queue order
for the last page. So no page sees another hold than the first one did. A prefix
that the release was still selecting is selected again.

A source takes one step, counted as `selection_release`, in four states:

- No neighbor that a family waits for has connected yet.
- The Loc-RIB already has a route of a unicast family that waits, such as an
  injected blackhole.
- A unicast family waits only for a neighbor's route refresh after a session
  collision, while it is released or later. A client at its outbound prefix
  limit gets no withheld route until the refresh ends, so pages that withdraw
  first would leave it with fewer routes until then.
- A family other than IPv4 and IPv6 unicast waits.

A restart that only sets flags runs in pages in these states too. It does so if
BMP Loc-RIB monitoring is off, each unicast family with routes enters the
restart phase, and no route from an earlier restart is deleted. Its pages
select, stage and send nothing, and run beside a hold or a release of any
family.

In all cases a release finishes the page it has open and waits for the last page
of the source. What arrives between two pages follows *What a live departure
job holds*: the source's return, another session's end, a joining or leaving
client, a policy reload and the End-of-RIB that ends another family's hold wait
in queue order for the last page.

**End-of-RIB after a restart.** The source is back and has announced its
table again. For a source with more than 1,024 physical unicast slots, its
IPv4 or IPv6 unicast End-of-RIB runs in the same job. Each page removes the
routes of that family that are still stale, re-selects and delivers their
prefixes, and leaves the rows that came back alone: their UPDATE already
settled them. If every route came back, there is no page. What the job
holds is the same as for the restart, with these differences:

- Only the family of the End-of-RIB is held. Best-path lookups of the other
  unicast family are answered between the pages. An UPDATE that shares a prefix
  of either family with the source's table still waits.
- The source is a receiver too, and can be sent another peer's path for a
  prefix it no longer announces.
- The family's wait for End-of-RIB, its long-lived deadline, the restart timer
  and the retention metrics end with the last page. A timer that falls due
  during the job runs after it and finds nothing left to remove.
- An UPDATE, a route refresh, a session end or another End-of-RIB from the
  source waits in queue order.

The End-of-RIB of a larger table still takes one turn, and is counted, for the
same causes: `slot_busy`, `selection_release`, and `ineligible_shape` when the
source has routes of a family other than IPv4 and IPv6 unicast (or, for EVPN,
VPN and labeled unicast, has had any) or when conditional advertisement or
FlowSpec validation is configured. The End-of-RIB of any other address family
always takes one turn, and so does a family that a new session no longer lists.

Tests:
[`restart_entry.rs`](../../crates/rib/src/manager/tests/restart_entry.rs),
[pages](../../crates/rib/src/manager/tests/restart_entry/pages.rs),
[during a release](../../crates/rib/src/manager/tests/restart_entry/during_release.rs),
[random histories of both families](../../crates/rib/src/manager/tests/selection_deferral_two_families/random/restarting_source.rs),
[End-of-RIB](../../crates/rib/src/manager/tests/restart_entry/pages/end_of_rib.rs) and
[events between pages](../../crates/rib/src/manager/tests/restart_entry/oracle/events.rs).

**The teardown turn.** A `PeerDown` with no surviving session ends any
GR or LLGR retention immediately, even if the peer reconnected but has not
sent End-of-RIB. A restart that leaves no family to retain follows the same
path. The RIB detaches the source's Adj-RIB-In and removes its outbound
state and group membership. For a source with more than 1,024 physical
unicast slots, the actor visits up to 1,024 slots per poll, including
vacancies. It selects a prefix after visiting its last path and distributes
that page before selecting the next one. The detached prefix index identifies
conflicting UPDATEs until delivery completes, then retires in pages as well.
Ordinary route reads, session changes, and End-of-RIB stay ordered behind
the departure.

**VPN and EVPN routes of the source.** They follow the last unicast page in the
same job, first VPN, then EVPN. The job also starts for a source without unicast
routes once its table of one of them has more slots than one page. A page is
8,192 divided by the number of outbound peers, at least 16 and at most 256
routes. If every client that gets VPN routes is grouped, a VPN page is 65,536
divided by that number, at least 16 and at most 1,024 routes, because a group
evaluates a route once for all members. Each group evaluates every route, so the
page is also at most 8,192 divided by the number of groups. It is smaller if
clients have many encoding refusals to look up. All paths of a VPN prefix leave
in one page. Each page is selected and sent as if the source had withdrawn its
routes.

An EVPN turn ends between two clients once it has used 2.5 ms, and the next turn
goes on with the next client. A single client is never split, so a client whose
export policy takes longer than that for one page gets a turn of its own. A VPN
page has no such limit in time. With clients outside a group it evaluates up to
8,192 routes (16 per client with more than 512 clients) in one turn, which takes
long only if their export policies are very long. The same limit holds for
groups, also if each has a single client.

- *Other families.* FlowSpec, labeled and RT-Constrain routes have no pages of
  their own. Up to 1,024 of them together leave the RIB in the turn that starts
  the job. Labeled and RT-Constrain withdrawals are sent in that turn, FlowSpec
  withdrawals in pages before those of all other routes. A usual PE has a few
  RT-Constrain routes beside its VPN routes. Removing them changes no other
  client's VPN routes: a client's filter comes from the RT-Constrain routes that
  this client sent.
- *Order.* Ethernet A-D, inclusive multicast and Ethernet segment routes (Types
  1, 3 and 4) are withdrawn first, because remote routers fail over a whole
  segment or service on them. The job looks for them in turns of at most 8,192
  slots. MAC/IP and prefix routes (Types 2 and 5) follow in the order of the
  source's hash index. The clients' indexes hash alike, so one page reads
  neighboring entries in each of them.
- *Input between pages.* EVPN and VPN UPDATEs of other peers can pass, one per
  page and also between the unicast pages, even if they change a route the
  source had. Such a route is selected
  from all remaining sources at once, and its own page then changes nothing. An
  UPDATE that carries FlowSpec routes, or EVPN routes together with unicast
  routes, waits.
- *Reads.* EVPN and VPN reads wait for the last page. On a router with its own EVPN
  instances the first EVPN route change makes the local EVPN tasks read the
  table, so that read and everything queued behind it wait for the rest of the
  job, as they waited for the single turn before.
- *Restart timers.* When every route of the source is stale and expires
  together, the same pages remove them. If only a part expires, the sweep takes
  one turn.

Both ordinary teardown and entry into graceful restart detach the receiver's
private advertised routes, pending regroup baseline, OTC records and exact
export rejections. When the last member disconnects, the same job frees
the group's unicast and VPN tables, including per-client best paths,
fallback paths and OTC records. If the last member was behind, the RIB
first clears the group's shared lists of pending unicast and VPN withdrawals
in one pass, outside the page budget. Reflectors keep EVPN output
private. Output replaced during collision or failover still retires in
one turn.

Detached rows become inaccessible immediately. Terminal teardown also frees
export-policy denial history. A restart that retains a family keeps that
history and marks eligible input routes stale. Restart timers run during
cleanup, but the RIB processes expiry, reconnects, End-of-RIB and ordinary
route reads only after cleanup finishes.

Small teardowns can finish in the same poll. Across all sessions, the actor
releases at most 1,024 entries per poll from those tables, including
individual denied Add-Path keys. The existing departure job carries any
remaining tables into later polls, after it has delivered the peer's routes.
An empty table adds no page unless its retained storage outlasts the current
poll's allowance. Each page in the job adds one `source_departure_private`
observation to the actor work histogram. Cleanup in the teardown poll adds
none. An unrelated unicast update can pass between pages. Sparse standard hash
tables can still require a long scan of empty buckets or a large backing
allocation to be freed in one poll.

**What a live departure job holds.** The rules are the same whether the job
delivers routes, frees private tables or does both.

| Work | While the job is live |
|------|-----------------------|
| Readiness queries | Answered between polls and at checkpoints |
| Unicast-only UPDATE from another peer | Can pass between pages if it shares no prefix with the job. A job that owes no unicast prefix checks no rows |
| EVPN or VPN UPDATE from another peer, without unicast or FlowSpec routes | Can pass between pages |
| FlowSpec, labeled, RT-Constrain or BGP-LS UPDATE, or one that shares a unicast prefix with the job | Waits at the head of the queue for the whole job. Later UPDATEs wait behind it, except that a small unicast UPDATE can pass unicast, VPN, EVPN and FlowSpec routes under the rules of the [primary queue](#overview) |
| Installed export-chain reads | Can be served between pages |
| Best-path lookups and explanations that name no receiver | Can be served between pages unless the job holds the prefix's family. A job that only frees private tables holds no family |
| Other operator reads and summaries | Wait |
| Graceful-restart, LLGR, refresh-window and selection-deferral timers | Wait and keep their original deadlines. The attribute-GC timer also waits. If an admitted UPDATE triggers collection or a job finishes delivering routes, a small, unsplit table is swept immediately. For a split table, either trigger requests a sweep that runs in pages after the job ends |
| End-of-RIB hold and conditional-advertisement timers | Run only if their expiry sends nothing |
| Dirty resync, owed rows, initial replays, and first-group registration or publication | Wait, except that an active single-best first-group build gets one private discovery or repair page after each retirement page and each route chunk of an admitted UPDATE. Per-client-best builds wait for the departure and can be restarted by a large one |
| End-of-RIB for the job's families | If the job delivers routes, waits until it ends, including any private pages after the last withdrawal. A job that only frees private tables holds no family, but marker retries still wait |
| Session changes, commands and other primary messages | Stay in queue order behind the job. A small UPDATE can pass the departing neighbor's own deletion cleanup |

This hold has no fixed time limit, but the job cannot starve. Its detached
or retained tables cannot grow, and each private page except the last spends all 1,024
units. At a seam between pages, the job admits at most one independent UPDATE
from the head of the queue and applies all of its route chunks. If the job
has unicast keys, it first checks that UPDATE at 16 rows per poll. One small
UPDATE can also pass a held head for every 16,384 units of completed work.
The total hold therefore depends on the peer's input and receivers, the size
of its detached storage and the UPDATEs admitted between pages.

For a peer that had an Adj-RIB-In, the actor writes an INFO event,
`physical source departure setup poll`, with `phase="finish"` once all of
its synchronous or paged cleanup has completed, including the private tables.
A peer with no Adj-RIB-In writes no event, whatever the size of its outbound
tables. The `peer` identifies the retired source.
`end_epoch_us` timestamps the end of the owning actor poll in Unix
microseconds. `elapsed_ns` measures the entire poll. `remaining_rows`
is zero and `multiple` reports whether several sources completed in that
poll. Receivers observe their final withdrawals and negotiated markers on
their own session writers.

In a selection hold after a planned restart, a teardown runs in pages under the
conditions named under *During a selection hold or release* above. Sources with
BGP-LS routes or with more than 1,024 FlowSpec, RT-Constrain and labeled routes
together (including retained labeled storage), conditional advertisement and
FlowSpec validation still need synchronous selection.
During cleanup of 1,230,000 keys on a hosted VM,
unicast readiness checkpoints were under 2 ms apart and in-process replies
arrived within 50 ms. The corresponding VPN figures were under 10 ms and
within 82 ms. These figures cover cleanup only.
[Teardown implementation](../../crates/rib/src/manager/peer_lifecycle.rs)
and [cleanup receipt](../perf/peer-teardown-cleanup-readiness-7ff33596-2026-10-16.md).

A client keeps a record of each route it was refused at export. A departure
that delivers in pages ends the records of the source's routes. For a client
with more than 1,024 records, each page looks up its prefixes that have no
route left, so a route with a backup costs no lookup. The other
clients' records are read after the last page, up to about 1,024 per turn.
A page or batch that read records ends its turn, however fast it was.
The pages look up nothing while a selection hold is active, when the source
had FlowSpec, labeled or RT-Constrain routes, since no page covers all of
those, or if it would cost more than a page allows. The limit is 4,096 lookups
per prefix: one for each large client and each path ID up to the highest one
refused since the daemon started. For VPN prefixes that is the highest one of
VPN and labeled routes, for the others the highest one of unicast routes. An
UPDATE between two pages can raise it above the limit. In all these cases
each turn after the last page reads all records of one large client, and the
departure counts one `ineligible_shape` unless it already counted a fallback.
Records of EVPN and VPN routes that leave in pages end with their page or after
the last one, by the same rule. If a source leaves in one turn, the records of
its routes outside the unicast and FlowSpec families end in that turn, which
reads every client's records if the source had such routes.

**Delivery after source loss.** Paged source input also pages delivery. For other sources the actor adds the counts of affected
unicast prefixes and FlowSpec keys and multiplies by the outbound peer count
at teardown. When the product exceeds 256 and no other departure is active,
it distributes those families in pages. Smaller fanouts and a teardown
during an active departure use synchronous distribution. EVPN and VPN routes have
the pages described above. BGP-LS, labeled unicast and RT-Constrain routes leave
in one turn. This
threshold applies to ordinary loss outside graceful restart.
[Admission and page sizing](../../crates/rib/src/manager/source_departure.rs).

- With an UPDATE waiting at the head of the primary queue, ordinary private
  unicast, ranked unicast and FlowSpec pages take up to 16 keys. Plain
  groups without private receivers can stage up to 256 keys. An independent
  UPDATE can run between pages under the rules above, never partway through
  delivery of a page.
- With both plain groups and private receivers, take the smaller of 16,384
  divided by the whole roster and 1,024 divided by the family's private
  receiver count. Round down and keep the result between 16 and 256 keys
  per page. An already inspected, unfenced head or a refusal
  lookup caps that width at 16. If the queue was empty at setup and the
  mixed keys could fit in one page, the actor checks the queue again
  before opening that page.
  Private delivery takes at most 16 keys and eight receivers at a time,
  including for Add-Path. These are keys, not a limit on paths. Each plain
  group stages the whole page. Mixed rosters with ranked groups, private
  per-client best, resolved private ORR and private-only Add-Path keep
  the 16-key page limit.
- With an empty queue or a head known to conflict, the actor can run
  consecutive delivery units for a nominal 10 ms. Once a unicast page is
  open, a waiting, unfenced UPDATE ends the loop after each step that walks
  receivers. It cannot run until the page closes. Dirty, forced, owing or
  helper-stale receivers stop the loop but do not by themselves narrow a
  mixed page. The actor yields when the page closes. The budget drops to
  2.5 ms once a unit delivers FlowSpec rules, or unicast prefixes to a
  client outside an update group that has an export policy, or to one for
  which policy denied one of these prefixes. A private unicast or FlowSpec
  unit that has run for 2.5 ms also stops before its next client. If the pages
  belong to a restart, the end of a stale timer, an End-of-RIB, or a deleted
  or replaced session, the actor runs one unit per turn.
- A quiet private unicast or FlowSpec page takes 65,536 divided by the
  receiver count, with a minimum of one key and a maximum of 256. A quiet
  page for plain groups alone takes up to 1,024 keys. If every receiver of
  the family is grouped and at least one group uses per-client best, the
  quiet limit is the smaller of 8,192 divided by the roster size and 256
  divided by the number of per-client best groups, but at least 16 prefixes.
  Each such group ranks the page for itself, so with 16 or more of them
  pages stay at 16.
  [Actor tests](../../crates/rib/src/manager/tests/source_departure.rs).
- An empty staging buffer for policy-filtered candidates needs no forced
  checkpoint around allocation or release. Owned buffers and nonempty
  filtered work keep those checkpoints. In the 150-receiver, 37,000-route
  private-unicast departure, the measured change took convergence from
  3.05 s to 2.54 s against the preceding paced implementation. The
  single-turn departure before pacing was faster: 2.54 s is about 1.24
  times its duration, down from about 1.50 times. The test with eight private receivers
  holds the forced allocation checkpoint count flat from 256 to 1,024
  prefixes per receiver. Grouped unicast and private FlowSpec have separate
  measurements. A dual-stack route server with export policy remains unmeasured.
  [Checkpoint evidence and convergence receipt](https://github.com/lance0/rustbgpd/pull/3933).

**When the end itself waits.** A paced table build can hold a session end
or a request to resend a client's table behind an export-policy change:

- A policy change that needs the table under construction is parked until
  the table is ready. A session end for a peer that change names must run
  after it, and so must a ROUTE-REFRESH from it or a forced resend to it:
  the answer has to show the new policy. Each of them is kept in an ordered
  window of at most eight commands, session ends and resend requests, and
  runs after the policy change commits
  ([`first_group_order.rs`](../../crates/rib/src/manager/first_group_order.rs)).
  They also wait there while a reload builds its own table in pages.
- While a session end waits, unicast, labeled-unicast, VPN and EVPN route
  input from other peers passes it. So does another peer's IPv4 or IPv6
  unicast End-of-RIB, unless a planned restart may still defer route
  selection or a reload is building its own table. FlowSpec, BGP-LS and
  RT-Constrain input, the End-of-RIB of other families, operator reads on
  the primary queue, commands, session-up messages and the same peer's
  later messages all wait for the rest of the build. Another peer's session
  end or resend request joins the window behind it.
- While only a resend request waits, the same client's routes and
  End-of-RIB pass it too, because the answer covers the table at the time
  it is sent. The client's session end and its other resend requests wait
  behind it in order. Its refresh boundaries (BoRR and EoRR), a new session
  and changes to its export settings hold the queue.
- At an outbound prefix limit, what passes a waiting resend request or
  session end can also take a free slot first, as if it had arrived first.
  Which prefix gets the slot can therefore differ. The client never exceeds
  its limit, and a slot that is still free goes to a blocked prefix.
- After the commit, resend requests with nothing but session ends behind
  them go back to the front of the queue. There, refreshes from one update
  group share one walk of its table, and on a large table a small UPDATE can
  pass the ones not answered yet. A refresh answered during the build never
  takes in one that has to wait.
- The queue is held completely, as before, when a ninth message for the
  window arrives or when a stale-route or refresh timer falls due. Messages
  that already wait then run before the expiry. The queue is also
  held from the moment passing input has kept the build's repair log more
  than half full on 64 build turns of one attempt, until the build
  commits (`BEHIND_TURNS_BEFORE_SEAL` in
  [`first_group_build.rs`](../../crates/rib/src/manager/first_group_build.rs)),
  and after an overflow restarts the build. Even if repairs keep up, the
  waiting writer holds the queue once table growth has forced it to rescan
  64 pages of the current build. If a policy change needs a different
  destination, the initial build gives up its slot instead. Each count
  adds up over one attempt. A live command waits for the partial table
  to retire. For a plain policy-free build, divide the number of staged
  slots (including holes) by 1,024 and round up to get the number of
  cleanup turns. These are build turns, not elapsed time or turns spent
  processing other input.
  In the tested shape, an UPDATE of 16,378 routes (16 route
  chunks of 1,024) keeps the log past half for 13 turns, so four back to
  back fit the budget and five spend it. That is not the largest UPDATE:
  an Extended Message of 65,534 bytes can withdraw 21,837 distinct /16
  prefixes (three bytes each), which is 22 chunks. Such a message keeps the
  log past half for longer, so fewer fit the budget; that shape is not
  measured.
  Under input that does not stop, a test on 16,384 routes pins the hold
  to start within 256 turns
  (`input_outrunning_the_build_behind_a_retained_session_end_seals_the_lane`
  in
  [`tests/first_group_build.rs`](../../crates/rib/src/manager/tests/first_group_build.rs)).
  The same bound applies when only a resend request waits.
- While the end waits the peer's routes stay selected and advertised.
  If the caller abandons a queued authoritative replacement for another
  destination before acceptance, the next build turn releases its
  reservation even during cleanup. Already admitted route chunks finish,
  then the queue replays in order, skipping the abandoned command.
  Cleanup keeps the build slot. An accepted reload still runs to completion.
- Tests: `unrelated_update_passes_a_session_end_that_waits_for_the_cold_build`,
  `only_plain_route_input_from_another_peer_passes_a_retained_session_end`
  and `full_window_holds_the_ninth_session_end_at_the_head` in
  [`tests/first_group_build.rs`](../../crates/rib/src/manager/tests/first_group_build.rs),
  and
  [`held_input.rs`](../../crates/rib/src/manager/tests/first_group_build/held_input.rs).
  [A formal model](../../formal/inbound-order/README.md) checks the order.
- A periodic primary-queue read (BMP statistics, EVPN dataplane queries)
  still holds the queue behind a waiting session end, and so does a mass
  disconnect during a build, which exceeds the window of eight. On a loaded
  lab host with 400,000 routes, a held queue kept an unrelated UPDATE
  waiting for one to five seconds.

### What paced source departure and reload builds hold

A large source departure or an accepted export-policy reload build splits its work into pages, but neither has a limit in seconds. Page limits bound one poll, not the job's length. While a source departs, summary reads can wait until the departure ends; gaps of about 10 seconds were measured in a large lab.

A mixed departure holds one plain group stage at a time, with up to 240 more keys and their payloads than a 16-key stage, not a separate copy for every receiver.

| Source departure | While the job is live |
| --- | --- |
| Still answered | Readiness between polls. Between pages, eligible installed-chain reads can pass; best-path lookups and receiver-free explanations can pass for families the job does not hold, subject to pending teardown and expiry ordering. One unrelated unicast UPDATE, or an EVPN-only or VPN UPDATE from another peer, can pass between pages (including unicast pages). |
| Waits | Session changes, commands, other reads and summaries, resyncs, replays, first-group registration and publication, End-of-RIB markers, and timers that would send anything. Graceful-restart, LLGR, refresh-window and selection timers keep their original deadlines. An active single-best first-group build still gets one private discovery or repair page after each retirement page and after each admitted route chunk; per-client-best builds wait for the departure and can be restarted by a large one. |

| Accepted reload build | While the job is live |
| --- | --- |
| Still answered | Readiness. Affected peers and members of touched groups retain acceptance-time summaries; unrelated summaries stay live. Ordinary unicast UPDATEs from other peers apply under the old policy between pages. Initial replays, resyncs and marker retries can progress before the build starts holding the queue for commit. |
| Waits | General reads, session changes, incoming End-of-RIB, refresh and policy commands, and commit. Up to eight session ends and resend requests wait beside the queue and let UPDATEs pass; the others hold it. Before the build holds the queue for commit, a due timer can fire between pages. Once it holds the queue, only non-sending End-of-RIB hold and conditional-advertisement expiry can run; graceful-restart, LLGR, refresh and selection expiry wait. |

Turns grow with the table and receiver count. Source departure input pages visit up to 1,024 source slots or conflict keys and end after about 16,384 candidate paths; private pages spend up to 1,024 retirement units; delivery width depends on receiver shape and queue pressure. A departure retirement page may also include one private single-best first-group discovery or repair page, which never registers, publishes or starts a replay; per-client-best builds wait for the departure and can be restarted by a large one. A reload build construction page visits at most 1,024 physical Loc-RIB buckets or repair keys, and input during the build can add repair pages. Its final inventory comparison, membership changes and outbound commit run together without paging in one turn that grows with the table size and the number of clients. Expect duration proportional to these counts, not a fixed timeout.

## Invariants

The RIB keeps these across every stage. Each is pinned by tests; none of
them bounds how long a turn takes.

- **A group table is never visible while partly built.** A paced build
  publishes its table only when complete
  (`imports_during_unpublished_build_reach_both_joiners_before_eor` in
  [`tests/first_group_build.rs`](../../crates/rib/src/manager/tests/first_group_build.rs)).
- **End-of-RIB follows its routes.** A family's marker never leaves
  before the rows it covers, owed rows and cursor steps included, and is
  never left ready but unsent: test builds check that after every actor
  turn and resync tick, apart from the few tests of the tick's own
  fallback that turn the check off (`assert_eor_settled` in
  [`eor_hold.rs`](../../crates/rib/src/manager/eor_hold.rs)). The cursor
  tests check first-table coverage at the marker and convergence after
  later updates.
- **A receiver never blocks the RIB.** A full channel or spent credit
  becomes owed keys, a cursor position or a dirty mark; delivery resumes
  from the resync tick
  (`owed_keys_follow_returned_credit_within_one_backlog_tick` in
  [`tests/outbound_owing.rs`](../../crates/rib/src/manager/tests/outbound_owing.rs)).
- **Every receiver converges to the table a fresh session would get.**
  Three differential oracles check it for the operations they generate,
  driving real managers with random operations:
  grouped against private distribution
  ([`tests/update_groups_oracle.rs`](../../crates/rib/src/manager/tests/update_groups_oracle.rs)),
  finite stalled channels against unbounded ones
  ([`tests/stalled_receiver_oracle.rs`](../../crates/rib/src/manager/tests/stalled_receiver_oracle.rs)),
  and a selection hold against a reference model
  ([`tests/selection_deferral_oracle.rs`](../../crates/rib/src/manager/tests/selection_deferral_oracle.rs)).
  A [TLA+ model](../../formal/update-groups/README.md) checks the records
  that update groups keep for this.
- **A withdrawal names a route the receiver holds.** The update-group
  oracle checks it in every interval, and the refresh tests named under
  [Refresh, ORF and RT-Constrain](#refresh-orf-and-rt-constrain) check it
  across a refresh.
- **Owed state is exact.** With VPN rows owed through a release and a
  resume, a test checks the owing index, both VPN lists and every clean
  receiver's debt against full scans after every actor turn
  (`a_vpn_release_and_resume_through_the_actor_loop_keep_the_owed_index_exact`
  in [`tests/owed_vpn_cursor/actor.rs`](../../crates/rib/src/manager/tests/owed_vpn_cursor/actor.rs)).
- **Shared work is not repeated per member.** A burst of session ends
  does work linear in the group's size
  (`peer_down_burst_work_is_linear` in
  [`tests/work_scaling.rs`](../../crates/rib/src/manager/tests/work_scaling.rs)),
  and a per-client-best release batch is not paged by prefix times member
  (`a_per_client_best_release_batch_is_not_paged_by_prefix_times_member`
  in [`tests/paced_selection_release.rs`](../../crates/rib/src/manager/tests/paced_selection_release.rs)).
- **One peer's burst puts a bounded amount ahead of another's update.**
  A session stops reading at 1,536 unfinished routes and reads again at
  1,024 (`IngestBudget::gate_closed`), so a bursting source has under
  1,536 routes plus one message ahead of another source's update. With the
  test's workload of 1,200-route messages that is two messages
  (`unpaced_burst_leaves_at_most_two_messages_ahead_of_another_source` in
  [`tests/ingest_budget.rs`](../../crates/transport/src/session/tests/ingest_budget.rs)).
  This is the bound for ordinary reads. Past a closed gate, hold-timer
  expiries admit at most eight frames, one per expiry, and a connection
  end processes the frames already in the read buffer once; either can
  carry UPDATEs (see the read gate under [Steady state](#steady-state)).
