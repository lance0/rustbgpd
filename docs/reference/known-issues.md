# Known Issues

> **Document class: REFERENCE.**

Check known issues and their current workarounds.

Tracked issues and limitations. Updated as bugs are discovered and
resolved.

---

## Open issues

- **A withdrawn route can stay best after a planned restart.** A neighbor
  with `graceful_restart = false` can supply the best route before rustbgpd
  starts waiting for another neighbor's End-of-RIB. If the first neighbor
  withdraws the route or disconnects during the wait, `rbgp rib` still shows
  it as best, even if another path is available. Clients that received the
  route keep it. If you install routes in the kernel, traffic can still go
  to the old next hop. The wait ends when the remaining neighbors finish
  sending routes or the [restart window](configuration.md#planned-restart-window)
  expires (by default, 120 seconds after shutdown). **What to do:** if the
  first neighbor supports graceful restart, enable it for that neighbor
  before the planned restart.

- **Route reads can time out while rustbgpd waits after a planned restart.**
  This is rare. Once every awaited neighbor has sent End-of-RIB, rustbgpd
  selects its routes in steps. If another neighbor joins the wait before the
  last step, for example after a session collision, `rbgp rib` and other route
  reads time out until that neighbor is done or the
  [restart window](configuration.md#planned-restart-window) expires. The kernel
  route sync reads in the same way, so installed routes stay as they are for
  that time, even if a next hop is gone. BGP sessions and received updates are
  not affected.

- **Some slow-peer isolation moves hold the RIB for a whole table.** With
  `slow_peer_isolation = true` and at least 10,000 routes in the Loc-RIB,
  a caught-up eBGP unicast peer in a single-best group with no locally
  originated routes or export-policy denials leaves and rejoins its group
  in pages, and other peers' updates run between pages. Other moves, such
  as an iBGP peer's, and moves that fall back resync the peer's whole
  table in one RIB turn each way. Updates to other peers wait for that
  turn. A peer that keeps its own table for another reason, such as Add-Path
  send, does not move and has no such resync. At that table size,
  `bgp_rib_paced_fallback_total{job="grouped_resync"}` counts these moves
  with their cause. Leave isolation off (the default) to keep slow-peer
  detection without these moves. See
  [Slow peers](operations.md#slow-peers-detection-and-isolation).

- **A restarted neighbor can retain routes from more than one
  session.** If an import change requires separating those routes outside
  unicast, rustbgpd can report an unconfirmed withdrawal rather than remove
  a newer session's routes. Check the affected routes after replay or
  retention expiry. An ordinary policy edit retries at the next import
  commit. An unconfirmed withdrawal at generation commit, during final
  SIGHUP snapshot adoption, after a configuration transaction has persisted
  or during its rollback stops the daemon for recovery. Restart it before
  another change. See
  [Import replay and graceful restart](reload-matrix.md#import-replay-and-graceful-restart).

- **Reloads can produce transient readiness failures.** `/readyz` and
  `GetHealth` share one 200 ms core-actor deadline, and either can fail during
  a policy reload; observed `/readyz` HTTP latency can also exceed that
  deadline. Each probe queries the peer manager and the RIB concurrently, so a
  slow answer from one does not spend the other's budget. On the peer-manager
  side, `/readyz` sends a ping and `GetHealth` counts Established peers from
  the state each session publishes; neither queries a session, so neither
  waits on sessions writing a reload's new exports. The peer manager answers
  both on its dedicated readiness lane, including while it waits on the RIB
  during reload settlement, graceful-restart bursts and full RIB mailboxes.
  The RIB serves its readiness lane at checkpoints inside its long owned
  operations, for example each receiver boundary of private EVPN
  distribution, BGP-LS and RT-Constrain distribution, the route-refresh
  End-of-RIB sweep, and peer regroup and teardown turns. The probe
  listener runs on its own thread.
  Both actors still run on the daemon runtime, so saturated runtime workers,
  or actor work that runs past the deadline between readiness checkpoints,
  can still fail a probe. The 200 ms deadline is unchanged, and these changes
  do not remove the underlying scheduling delay.
  On the [v0.80.1 route-server flagship soak](../soaks/soak-rs-flagship-24h-2026-10-26.md),
  1 of 147 `rbgp doctor` runs failed `daemon.healthy` when the peer-manager
  probe missed its deadline just after a reload commit. The
  [2026-10-28 run](../soaks/soak-rs-flagship-24h-2026-10-28.md) of the same
  shape on untagged main, which has the concurrent probe halves but predates
  the session-free Established count, had 147 of 147 `doctor` runs `ok` and no
  bad `/readyz` samples. The
  [v0.81.0 run](../soaks/soak-rs-flagship-24h-2026-11-01.md), which includes
  the session-free Established count, had the same result: 147 of 147
  `doctor` runs `ok` and no bad `/readyz` samples. Two clean runs are
  consistent with the fix, not proof of it. The
  [v0.82.0 run](../soaks/soak-rs-flagship-24h-2026-11-08.md) had no bad
  `/readyz` samples; one of its 147 `doctor` runs hit the runner's 5 s timeout
  during a reload and left no report, so the slow component is not known. The
  [2026-12-20 24-hour run](../soaks/soak-rs-flagship-24h-2026-12-20.md) on
  untagged main `aa38905a8` had no bad `/readyz` samples and 147 of 147
  `doctor` runs `ok`; its one-hour v0.88.0 release-build run had no bad
  `/readyz` samples and 7 of 7 `doctor` runs `ok`.
  `bgp_readiness_probe_failures_total{reason}` names the failing component.
  Timing instrumentation supports investigation but does not establish that
  the underlying delay is fixed.
  The [operator probe contract](operations.md#http-probes) distinguishes
  instantaneous responses from consumer hysteresis. The
  [route-server soak policy](../soaks/soak-acceptance-gates.md#readiness-acceptance-and-kubernetes-probes)
  permits isolated breaches while retaining them as evidence; they do not
  automatically block release when all agreed acceptance gates pass.

- **Work toward private receivers can run as one long RIB turn.** A private
  receiver is one not served by a shared update group, for example every
  EVPN receiver and peers using Add-Path or ORF. While such a turn runs,
  every peer's updates wait behind it.
  - Selection release, v0.83.0 and earlier: an RFC 4724 selection release
    toward private receivers ran as one RIB turn that grew with receivers ×
    rows: 94 s for unicast and 86 s for EVPN at 150 receivers × 150,000
    rows, each receiver carrying one family, in the transport harness
    (production RIB and transport, in-process, over loopback). Fixed in
    v0.84.0 for that shape: the longest gap seen by an unrelated peer was
    0.46–0.52 s for unicast and 0.38–0.40 s for EVPN, at the cost of a 9.7%
    higher memory peak for unicast.
  - Other End-of-RIB hold releases, v0.83.0 and earlier: replay grace
    window expiry and replay-complete, route-target-membership releases and
    the ORF cap sent each private receiver's owed families inside the
    releasing turn, without reading outbound credit, so the work grew with
    receivers × rows. Fixed in v0.84.0: these releases send only
    the End-of-RIB markers whose table is complete, and the resync ticks
    deliver each owed family, one family of one receiver per step, after
    reading that receiver's credit. The evidence is work counts in
    unit-level tests, not timings. RT-Constrain still goes out as one
    operation; see below.
  - Ordinary UPDATE bursts, v0.83.0 and earlier: 150,000 routes sent at
    once as ordinary UPDATEs toward 150 private receivers delayed an
    unrelated peer's updates by 27–34 s in single untimed harness runs on a
    shared host. The burst was many short units served in arrival order:
    the session queued all of it ahead of the other peer's update. On main
    after v0.83.0 a session stops reading its socket while 1,536 routes it
    already sent are unfinished in the RIB
    ([ADR-0078](../adr/0078-inbound-rib-backpressure.md)), so the other
    peer's update waits behind at most about 1,536 route entries per
    bursting source (reading resumes at 1,024). The limit counts route
    entries, not messages: at roughly 1,000 routes per UPDATE it is about
    two messages and two distribution passes, while a source sending
    one-route UPDATEs can have 1,536 messages queued, which the RIB's
    distribution window (256 messages, 4,096 routes, 1,024 distinct
    prefixes or 5 ms)
    works through in six or more smaller passes for unicast and one message
    at a time for other families. The evidence is a count in unit-level
    tests (at most two 1,200-route burst messages queued ahead of another
    source) and untimed reduced-shape harness runs, not a timed measurement
    at 150 receivers. The wait still
    grows with the number of sources bursting at once, and route input
    that does not come from a session is not bounded this way.
  - Paced EVPN bursts, still in v0.84.0: at one 1,024-route UPDATE per 500 ms
    toward 150 private receivers an unrelated peer's update waited up to
    4.6 s (about 0.4 s for unicast), in a single untimed harness run. The
    session bound above does not change it: the wait is inside one inbound
    message, where every receiver's EVPN table grows at the same row
    counts. At 150,000 routes, [three growth points](../perf/rib-pacing-waits-2026-12.md#private-evpn-receivers)
    coincided with single-message processing times of 1.0, 1.9 and 4.8 s.
  - Whole-family sends of IPv4 and IPv6 unicast, v0.83.0 and earlier: a
    receiver that was owed a released family, or whose owed keys exceeded
    the keyed threshold (a quarter of its table), was sent the whole family
    as one operation that was not charged against the outbound credit. Each
    such send was one table-sized RIB turn, 278–632 ms at 150,000 rows, and
    recovery after credit exhaustion past the threshold was one table walk
    per receiver: 54.9 s at 150 receivers × 190,000 rows, in a single
    untimed run. Fixed in v0.84.0: the receiver is sent the
    routes that changed since it began to owe the family, at most 1,024 per
    step, and each step is an ordinary update charged against its credit.
    The evidence is work counts in unit-level tests, not timings. A
    ROUTE-REFRESH answer or an operator replay for a family still owed sends
    the remainder as one operation, as before. So does the fallback for a
    receiver that falls behind while new routes keep replacing old ones (it
    has stopped reading, or reads more slowly than the table turns over)
    for one to three tables' worth of prefixes not seen since it began to
    owe the family (three after a selection release, whose update carries
    the whole table): it is resynced as a whole peer and counted in
    `bgp_rib_outbound_owing_fallback_total`. That resync is one whole-table
    operation outside the outbound credit, in one RIB turn that grows with
    the table; only the resync tick runs it, one receiver per unit, and no
    update pass does. One large withdrawal, a peer loss or a selection
    release does not cause it. Every receiver that far behind is marked in
    the same update pass. While they are resynced, the other receivers'
    steps still run on every tick, but for about 20 ms per resync, so their
    tables arrive more slowly, not later than the resyncs. A ROUTE-REFRESH
    from a receiver waiting for that resync is answered after it, behind
    the initial End-of-RIB, with its BoRR and EoRR. Until then the list of
    changed routes such a receiver holds back is, between updates, at most
    twice the most routes one update accounted for plus 4,096 (two to four
    times the family's table), and the routes of one update more while that
    update runs. At a modeled 126 bytes a route (two ordered-map entries at
    their worst node fill, not a daemon measurement) that is about 38 MB at
    150,000 routes when updates are small against the table and 76 MB after
    a selection release, and 253 MB and 505 MB at 1,000,000 routes. A
    receiver's own owed routes, kept when they exceed the keyed threshold,
    stay owed until all are sent: updates that arrive meanwhile go to the
    shared list, and the End-of-RIB follows both.
  - EVPN whole-family sends toward private receivers, fixed in v0.84.0:
    EVPN owed whole (after a selection release, or past the keyed
    threshold) is sent as unicast is, from a shared list of the route keys
    that changed, at most 1,024 per step, each step an ordinary update
    charged against the receiver's credit, with the End-of-RIB after the
    last step. The evidence is work counts and wire content in unit-level
    tests; no timed run at 150 receivers × 150,000 routes has been made.
    The fallback for a receiver that falls behind is the unicast one. For
    a receiver that is also a member of an update group, the resync tick
    first walks that group's table twice to record what the member was
    sent, for one such receiver per tick and never in the update pass.
    A receiver that fell behind and was evicted by the owed-row cap or
    cursor overflow is not rebuilt inside an EVPN selection hold; its
    resync follows the release, and until that release a later resync, an
    operator soft refresh or a peer route refresh for that receiver stays
    unserved for every family (bounded by the selection-deferral timeout:
    the largest `gr_restart_time` among planned-restart neighbors, default
    120 s, measured from process start). A receiver resynced inside the
    hold for another reason while it holds EVPN rows (or a private EVPN
    recovery proof) still gets its EVPN rebuild after the release, with
    zero held EVPN key visits during the hold and any missed pre-hold EVPN
    withdrawal delivered before EVPN End-of-RIB, while later resyncs,
    operator soft refreshes and peer route refreshes for its other
    families continue to be served inside the hold.
    An EVPN family owned by an update group, and a receiver in a private
    handoff, keep the recovery path and its complete feed.
  - Labeled-unicast whole-family sends, fixed in v0.84.0:
    IPv4 and IPv6 labeled unicast owed whole are sent as EVPN is, from one
    shared list per address family, at most 1,024 prefixes per step, each
    step charged against the receiver's credit, with the End-of-RIB after
    the last step. A receiver that is sent every Add-Path path of a prefix
    takes one prefix per step. Every receiver holds these families
    outside its update group, so the fallback and the in-hold rule are
    EVPN's: a receiver that fell behind, or one resynced inside a
    labeled-unicast selection hold while it holds routes of the held
    family, is resynced as a whole peer after the release (every family
    it is sent, with a capture of its group's table for a group member),
    one receiver per tick. The evidence is work counts and wire content in
    unit-level tests; no timed run has been made.
  - VPN whole-family sends, fixed in v0.84.0: VPNv4 and VPNv6
    owed whole are sent as unicast is, from one shared list per address
    family of route distinguisher and prefix keys, at most 1,024 per step,
    each step charged against the receiver's credit, with the End-of-RIB
    after the last step. A receiver that is sent every Add-Path path of a
    key takes one key per step. A private VPN receiver that falls
    behind uses unicast's fallback; a group member that shares VPN is
    resynced as a whole peer in one turn. When a receiver's RT-Constrain
    membership changes, rustbgpd compares and sends only VPN and EVPN routes
    (using a membership-delta walk for a VPN group member); only a receiver
    that is behind, waiting for a restart to finish, or still receiving a table
    in pages is resynced as a whole peer. The evidence is
    work counts and wire content in unit-level tests; no timed run has
    been made.
  - FlowSpec recovery now uses [charged cursor steps](rib-lifecycle.md#receiver-falls-behind)
    for global and VPN rules. Refresh and replay remain whole operations.
  - BGP-LS and BGP-LS VPN also use charged cursor steps for catch-up.
    A Route Refresh still takes one operation.
  - RT-Constrain owed whole still goes
    out as one operation per receiver that is not charged against the
    outbound credit, in one RIB turn that grows with the family's table.

- **One UPDATE can hold the route table for more than 100 ms toward an
  Add-Path client if its prefixes have very many paths.** For each prefix that
  an UPDATE changes, rustbgpd compares all paths that an Add-Path send client
  can get, in one step for the whole UPDATE. Other route changes and route
  reads wait; readiness probes do not. On one lab host, with 1,000,000 IPv4
  paths from one neighbor and one Add-Path send client, a withdrawal of one
  path from each of 500 prefixes with 1,000 paths took about 150 ms (one
  4,096-byte UPDATE). An Extended Message that withdrew paths of 8,000
  prefixes with 100 paths each took about 250 ms, and with 10 paths each
  about 40 ms. The host was busy, so read these figures as orders of
  magnitude. A client without Add-Path send does not cause this wait. To
  shorten it, set `add_path.receive_max` on the neighbors that send many
  paths.

- **Bulk unicast input delays an unrelated UPDATE past the 50 ms target at
  one measured route-server shape.** On v0.86.0 the longest wait in the
  bulk window was 468 ms in one run, and later main measures about the
  same. The earlier measurements were 131 ms in one run on release
  candidate `0413cfd82` (v0.85.0) and 115–123 ms over five runs on main
  `7d24a5ac3` (untagged, after v0.84.0). The rise in v0.86.0 comes from
  bounding small UPDATE envelopes in the shared ingest queue, described in
  the reload entry below. In untimed runs on later main, a quieter sender
  (one UPDATE in flight, one every 250 ms) waited at most 111–130 ms in
  this window. The project's target is under 50 ms, so this is a miss, not
  a pass. Each figure is a run's worst wait, not a typical one.
  All runs used one lab host and the skewed pacing-window workload in
  the [reload-stall harness](../../bench/scale/reloadstall/README.md): 700
  route-server clients and a base table of 400,400 IPv4 prefixes in total
  (not per client), plus the extra prefixes sent as bulk input. The bulk
  window covers ordinary unicast announcements, their withdrawals and the
  interval between them; on the release candidate the maximum fell in the
  announcements. A route-server session outside the 700 sent the
  unrelated UPDATEs. Each wait ran from just before an UPDATE was sent
  until another session outside the 700 received it or a newer one.
  On this path, new prefixes can make in-memory hash tables grow. Growing
  the index of announcing peers moves all its entries in one step. The
  selected-route table moves about 1/16 of its entries per step once split,
  so those steps also grow with the table. This growth has not been proven
  to explain the whole wait.
  There is no known workaround. These results do not cover other client
  counts, table sizes, address families, hardware or versions. This entry
  does not cover reloads. See the [bulk-window maxima](../perf/rib-pacing-waits-2026-12.md#bulk-input-and-policy-reloads).

- **Policy reloads can delay unrelated route updates even when readiness
  stays responsive.** With 700 route-server clients and 400,400 IPv4
  prefixes, a quiet unrelated sender's worst wait per reload window ranged
  from 29.1 to 72.8 ms, within its target of **95 ms or less**. A busy
  sender issuing one UPDATE every 20 ms waited about 190–260 ms on the
  same runs. That sender waits for ingest credit; its result is report-only.
  Each figure is a run's worst send-to-witness wait in one reload window,
  not a typical wait or a bound for other workloads.

  The [reload-stall harness](../../bench/scale/reloadstall/README.md)
  keeps at most one quiet UPDATE in flight. The sender waits for the
  witness to receive it, then waits another 50–100 ms before sending the
  next. Five runs on `7ba0b6690` used the default 75 ms gap, with 200,000
  prefixes from the first source and two reloads per run. Each reload
  window had 15–18 quiet samples.

  Two v0.86.0 fixes explain the busy sender's longer waits. Answering
  route-refresh requests during shared export encoding makes the RIB
  handle refresh answers while the encode is still running. Bounding the
  shared ingest queue makes a source with more than two small UPDATE
  envelopes outstanding wait for credit behind bulk and refresh work.
  That metering accounted for about three quarters of the busy sender's
  reload wait. In one v0.86.0 run its two windows measured 310 and 317 ms.
  After reload pre-staging began yielding on the RIB's flush budget, the
  first window measured 216–234 ms against 298–371 ms on the parent;
  the second ranged from 45 to 254 ms.

  The [earlier measurements](../perf/rib-pacing-waits-2026-12.md#bulk-input-and-policy-reloads)
  used the busy sender, not the quiet probe: 45 and 60 ms in one run on
  `0413cfd82` (v0.85.0 release candidate), and 49.9–64.0 ms on `7d24a5ac3`.
  When every client's export policy changed, the whole-reload maximum on
  `373b9ff18` was 52.6 ms (21.5 ms inside the transition fence), down from
  341–363 ms per reload on `afbcac6b6`. These results cover one lab host
  and this shape, not other client counts, table sizes, address families,
  hardware or versions.

- **A policy reload just after a large neighbor goes down holds other updates
  until its routes are gone.** The reload waits for that cleanup, and every
  route update behind it waits too. With one IPv4 neighbor leaving and four
  receivers, the longest wait of an unrelated update was 52 ms at 10,000
  routes, 580 ms at 100,000 and 3.1 s at 500,000. Sessions stayed up and
  `/readyz` answered within 12 ms. If the reload starts before the neighbor
  goes down, other updates keep moving. v0.90.4 behaves the same way.
  **What to do:** after a neighbor with a full table drops, give the daemon a
  few seconds before you reload policy.

- **A burst of peers negotiating unicast and FlowSpec can delay other
  updates during initial replay if the RIB holds FlowSpec rules.** Eligible
  single-best group clients now [receive unicast in pages](rib-lifecycle.md)
  for first tables and resynchronizations when the RIB (and, on resync, the
  client's sent table) holds at most 1,024 FlowSpec rules, with the FlowSpec
  rules sent in one update when the pages start; above 1,024 rules, replay
  takes one step and `bgp_rib_paced_fallback_total` counts `ineligible_shape`.
  Private clients (Add-Path, ORR, or own export policy) also receive unicast
  in pages. If one connects while route updates are queued and the RIB holds
  FlowSpec rules, its first table waits for a gap in the queue. The earlier
  [99–107 ms wait](../perf/rib-pacing-waits-2026-12.md#unicast-and-flowspec-join)
  for an unrelated UPDATE on `bdc880276` was for 32 joiners, 10,000 IPv4
  routes and no rules. It does not measure the paged path.

- **Moving clients between export policies can delay other groups.** At
  32 sessions, eight movers and 12,288 IPv4 routes, the worst wire wait
  when moving into a new group was 24–31 ms with the outbound-limit fix
  released in v0.85.0, against 51–61 ms on the earlier `8bc2a8e53`. Moving one
  limited client per command costs time on cold moves (149 ms with the
  fix vs 140 ms on main, cold forward without the startup hold) and
  memory on restore. One client's
  move can still span its whole table. The [policy-move measurements](../perf/rib-pacing-waits-2026-12.md#policy-moves-with-limited-clients)
  do not qualify larger tables or fleets where every client has a limit.

- **A link-local GR helper that reconnects without Extended Next Hop can
  keep a deleted IPv4 blackhole until End-of-RIB.** On a scoped link-local
  session, rustbgpd cannot send IPv4 withdrawals without that capability.
  If the helper reconnects again with Extended Next Hop while selection
  or replay grace still holds End-of-RIB, rustbgpd retries the withdrawal.
  Otherwise the helper clears the stale route at IPv4 End-of-RIB.
  IPv6 withdrawals still work without a local IPv6 next hop, including
  when the helper negotiates Add-Path.
  A helper that had Add-Path and reconnects without it can also keep the
  deleted route until End-of-RIB, because the new session cannot name the
  old path ID.

- **A GR helper can keep a deleted RTBH whose prefix still has another
  route until End-of-RIB.** This applies after a planned restart, when a
  receiver that is a Graceful Restart helper flaps while End-of-RIB toward
  it is held by
  [selection deferral](configuration.md#graceful-restart-rfc-4724), the
  [wait for returning neighbors](configuration.md#planned-restart-wait-for-returning-neighbors)
  or the [replay grace window](configuration.md#planned-restart-end-of-rib-grace-window).
  RFC 4724 §4.2 has the helper keep the ended session's routes stale until
  our End-of-RIB. rustbgpd carries the ended session's RTBH and host
  (deferral-exempt) keys to the next session and, while End-of-RIB toward
  the helper is held by one of these three,
  withdraws each one that was deleted and whose prefix has no other route
  if the session can carry the withdrawal.
  It deliberately does not withdraw a deleted RTBH whose prefix still has
  another candidate: a local route, or one received from another peer.
  Queued updates are discarded when a session ends, so the RIB cannot
  tell whether the helper holds the stale RTBH at that key or an ordinary
  route that was never replaced; withdrawing it could remove a route the
  helper rightly keeps. A candidate still counts if export policy or a
  route-server control community suppresses it for this client. Once the
  last candidate disappears, a shared table entry withheld from this client
  does not prevent withdrawal. A permitted ordinary route replaces the stale
  blackhole when the helper processes it at the same key. If no replacement
  reaches that key, the helper clears the stale blackhole at the family's
  End-of-RIB and keeps the routes refreshed during replay.
  Selection release distributes routes while the grace window still holds
  End-of-RIB, so an exportable replacement normally reaches the helper at
  release, or in the resync ticks right after it for a receiver outside an
  update group. The RTBH stays until End-of-RIB only while no replacement is
  advertised at its key: the candidate is denied by this peer's export
  policy, or is still held by selection deferral or by the ORF gate on the
  family's table (below), or, toward an Add-Path receiver, the replacement
  is advertised with a different path ID and the stale RTBH keeps its own.
  These holds on End-of-RIB end at the latest of selection release, the end
  of the wait for returning neighbors and the end of the grace window. A
  further hold can outlast them:
  when the new session negotiated Outbound Route Filtering (RFC 5291) for
  the family, its initial End-of-RIB also waits for the table that the
  peer's first ROUTE-REFRESH unlocks, for up to 60 seconds after the
  session comes up. A session that reconnects at t=10 s, with selection
  released at t=20 s and grace ending at t=30 s, can therefore have that
  End-of-RIB held until t=70 s. A family whose ROUTE-REFRESH has already
  arrived keeps its End-of-RIB behind that refresh's table, even past the
  60 seconds. No carried key of the family is withdrawn while the ORF gate
  holds its table, or after selection, the wait for neighbors and grace
  have all ended, so in
  that tail a deleted RTBH not yet withdrawn stays until End-of-RIB. The end
  of a hold is not transmission: the released End-of-RIB is queued behind
  earlier updates to the peer, and a full outbound queue, a pending resync
  or a table the resync ticks still owe the peer after a selection release
  can delay it further. Prompt revocation is therefore not guaranteed when
  an operator deletes such an RTBH during the hold: the end of the grace
  window is not a withdrawal deadline, and rustbgpd sets no deadline of its
  own for the RTBH to leave the helper. It leaves when a replacement is
  advertised at its key, when End-of-RIB reaches the helper, or when the
  helper's own stale-route timer expires, if it runs one (RFC 4724 §4.2
  makes that timer optional). The grace window is at most
  `gr_eor_grace_time` (`--check` warns above 240 seconds; the schema
  maximum is 4095). Tracking is
  limited to 65,536 carried keys per helper peer, and 65,536
  withdrawn or replaced keys per peer; keys past that limit are
  not recorded, so a deleted RTBH among them stays at the helper until
  its family's End-of-RIB. IPv4 and IPv6 share the per-helper allowance.
  A large recheck or cleanup takes several turns. All helpers share a
  budget of 1,024 keys per turn. Other neighbors' updates can run between
  pages. If the hold ends first, End-of-RIB clears any stale rows still
  waiting for withdrawal. A shutdown while these turns are still running drops
  the withdrawals not sent yet: the client keeps those rows stale until the
  next process sends End-of-RIB.
  Injected FlowSpec rules use the same tracking and allowance. A deleted or
  expired rule is withdrawn even when a received rule has the same match: the
  received rule then follows at selection release, as for a client that
  stayed connected. There is one exception. If rustbgpd queued a learned
  replacement before the disconnect, the helper may hold either rule.
  While that replacement remains selected and may go to the helper, rustbgpd
  leaves the stale rule in place until it can send the replacement or
  End-of-RIB. Otherwise rustbgpd withdraws the stale rule during the hold.
  Keys still carried from an earlier session keep their place in the
  allowance. The room left goes first to the routes that rustbgpd still
  advertised when the session ended (unicast before FlowSpec), then to the
  withdrawn or replaced ones. At the limit, even a route that was still
  advertised can be left out.
  Mitigations: keep `gr_eor_grace_time` short; an RTBH controller that
  replaces a blackhole with an ordinary route at the same prefix should
  expect the old RTBH to stay at a flapped helper until that replacement is
  advertised to it, or until End-of-RIB when it is not.
  `rbgp rib --prefix P advertised PEER --explain` shows what rustbgpd now
  advertises for the prefix, or why it is held; the helper's own stale-route
  view shows whether it still holds the RTBH.
  FRR with `soft-reconfiguration inbound` on the session ignores the
  withdrawal: after a session loss it accepts one only for a prefix received
  again on the new session (seen with FRR 10.7.1). Such a helper keeps the
  deleted unicast route until End-of-RIB. FlowSpec rules are not affected,
  because FRR drops them when the session goes down.

- **A route source that drops while route selection waits or resumes after a
  planned restart can hold the RIB for a long time.** In v0.90.1 and earlier
  versions this affects every source with more than 1,024 unicast routes that
  keeps them through Graceful Restart: all of its prefixes are then checked
  against export policy again in one step. The step grows with the source's
  routes, the policy statements and the number of update groups: about 8 s for
  100,000 routes, 10,500 statements and one group on a busy machine. Sessions
  stay up and `/readyz` stays 200, but updates from other neighbors wait for
  the step and for part of the remaining release. Look for `slow RIB actor
  turn` with `kind` `peer_lifecycle` in the log and
  `bgp_rib_paced_fallback_total{job="source_departure",cause="selection_release"}`.
  It ends by itself, so do not restart the daemon.

  In v0.90.2 the RIB works through the source's table in pages in this state
  too, but only to mark its routes stale. From v0.90.3 it also does so when
  the routes leave or change rank: when the source drops without Graceful
  Restart or drops again, when a restart timer or a long-lived stale time ends,
  at the End-of-RIB of the source that is back, and with BMP Loc-RIB monitoring.
  That includes the last source that a family waits for: its pages come first,
  and then the family is released. Unless a restart only marks routes stale, one
  step remains while:

  - no neighbor that a family waits for has connected yet;
  - the RIB has already selected a route of a unicast family that waits, for
    example a blackhole route that was injected through the API;
  - a unicast family waits only for a neighbor's route refresh, because two
    sessions of that neighbor collided;
  - a family other than IPv4 and IPv6 unicast waits, for example FlowSpec or
    EVPN.

  These steps are counted as above. A source with BGP-LS routes or with more than
  1,024 labeled, FlowSpec and RT-Constrain routes together, conditional
  advertisements or RFC 9117 FlowSpec validation takes one step with or without a
  planned restart, counted as `ineligible_shape` in any other state. So does the
  start of Graceful Restart, or a unicast End-of-RIB after it, for a source that
  also has routes that are not unicast.
  [Session ends](rib-lifecycle.md#session-ends) lists all such cases.

- **Some forced outbound resends beside a waiting family still take one step.**
  After a planned restart, while one unicast family still waits for End-of-RIB,
  a forced resend (for example `rbgp gshut`) runs in one step for clients that
  keep a record of sent routes until the wait ends. The other clients get it in
  pages. If the wait ends in the middle of these pages and the client has got
  more than 1,024 new routes since they began, the resend starts again in one
  step, and the client can get some routes twice.
  `bgp_rib_paced_fallback_total{job="grouped_resync",cause="group_changed"}`
  counts this.

- **Many clients that join together can wait long for their first table while
  many routes keep changing.** The RIB then sends the changes and the tables in
  turns, and clients that fall too far behind the others no longer share the
  work. The last routes of the table are late then, not only End-of-RIB. With
  100,000 routes and 100 clients on a busy machine, all clients had the full
  table after 2 to 3 s at up to 10,000 changes per second. At 20,000 to 30,000,
  the last one had it after 40 to 55 s. In other tests at 30,000, where the
  same 4,096 routes kept changing, some runs took a few seconds, and in the
  worst one only 23 clients had End-of-RIB after 90 s. Some clients can wait
  until the changes slow down. It ends then at the latest, and the tables are
  right, so do not restart the daemon.
  `bgp_rib_paced_fallback_total{job="initial_replay"}` rises with the causes
  `cohort_lag`, `scan_repair_limit` and `lag`. If you can, connect fewer
  clients at a time: at 30,000 changes per second, 32 clients took up to 16 s,
  and 8 clients less than 1 s. In v0.90.0, none of the 100 clients got
  End-of-RIB within 60 s at that rate, because it waited until the changes
  slowed down.

  A client whose connection takes changes more slowly than they arrive now gets
  End-of-RIB too, once it has the table and the changes that were queued by
  then. Until the changes slow down, it stays
  one of at most 64 clients that get their first table in pages. If the send
  queue of a client in an update group fills in every turn while routes keep
  changing, its ROUTE-REFRESH can wait indefinitely for the pages to finish,
  even after End-of-RIB. If all 64 slots stay busy this way, later clients can
  wait for a slot too. A client that waits for End-of-RIB still uses its own
  timer. See
  [first tables](rib-lifecycle.md#session-comes-up).

- **An injected route also goes to the client that is its next hop.** When you
  inject an IPv4 or IPv6 unicast route (`rbgp rib add`, `AddPath`) whose next
  hop is the address of an iBGP peer or a route-server client, that client gets
  the route too, with its own address as next hop.
  [RFC 4271 §5.1.3](rfc-notes.md#513--next_hop-attribute) forbids this. FRR,
  GoBGP 4 and BIRD with `gateway direct` treat such a route as withdrawn. A
  client that looks up next hops recursively, as BIRD does by default on iBGP
  sessions, can keep it as unreachable. It then drops traffic for the prefix,
  even if it has a less specific route that works. **What to do:** withhold the
  route from that client, before you inject it, in one of these ways:

  - **Export policy of that client only.** Deny local routes with its address
    as next hop:

    ```toml
    [policy.definitions.not-to-itself]
    [[policy.definitions.not-to-itself.statements]]
    action = "deny"
    match_route_type = "local"
    match_next_hop = "192.0.2.22"

    [[neighbors]]
    address = "192.0.2.22"
    remote_asn = 65001
    route_reflector_client = true
    export_policy_chain = ["not-to-itself", "shared-export"]
    ```

    A neighbor's chain replaces the chain of its peer group and the global one,
    so repeat the policies it had (`shared-export` here). The client gets an
    update group of its own; the others stay together and keep their shared
    policy reload. Don't put `route.next-hop == peer.address` into a policy that
    many clients share: it takes all of them out of their update groups, and
    every policy reload then works through each client separately.
  - **Control community, for route-server clients.** Add `0:ASN`, or the large
    community `RS:0:ASN`, to the injected route, where `ASN` is the AS of that
    client and `RS` that of the route server. The clients stay in one update
    group. The route is then withheld from every client in that AS. This needs
    [`rs_control_communities`](configuration.md#route-server-control-communities-rfc-7947-232--rfc-8195-rs_control_communities),
    which is on by default for route-server clients.

  A copy that the client already has is withdrawn. Unless the client uses
  Add-Path or per-client best, it gets no other path for the prefix instead.

- **A policy edit or reload on a busy session can still fail-stop the daemon
  in two cases.** When a session does not take a policy change within 500 ms,
  rustbgpd normally withdraws the change, keeps the prior policy, and rejects
  the edit or reload so the operator can retry. The daemon still fail-stops if
  a neighbor had already switched to the new policy and then fails to take the
  old one back during rollback, or if a peer-group edit or sequential reload
  changes both import and export policy on a neighbor whose session accepts
  only the import policy before timing out. To avoid the second case, change
  the import policy and the export policy in separate edits.

## Resolved

- **EVPN could skip L3 neighbors without the ownership stamp after a restart
  (affected: v0.38.0 to v0.90.4).** During an L3 neighbor install, a temporary
  IPv6 error such as an MTU drop below 1280 can return `EINVAL` for the
  stamped write. When the unstamped retry succeeded, rustbgpd disabled
  stamping for the rest of the run, so that neighbor and later ones had no
  `proto bgp` mark, and the restart adoption sweep skipped them. rustbgpd now
  restores the stamp after the unstamped retry and disables stamping only if
  a second stamped write also fails. On an affected version, check
  `ip -d neigh show dev <l3vxlan>` for rows without `proto bgp`, verify
  ownership independently, and remove only rows that are not another
  controller's; upgrading does not adopt unstamped rows left by an earlier run.

- **`rbgp config last-reload` could report `converged` too early.** From
  v0.82.0 through v0.90.4, a dataset change could leave a VPNv4 or VPNv6
  update or withdrawal waiting for a client outside the update groups
  without showing pending work. Check the VPN routes on the client.

  For unicast (v0.90.0 to v0.90.4), this happened when an export policy or a dataset
  changed while a client that rustbgpd serves outside the update groups still
  got a first table of 10,000 routes or more, or when a dataset changed while
  such a client was behind on reading. These clients use Add-Path,
  `orr_vantage`, `conditional_advertisements`, `slow_peer_isolation` or a policy
  that reads the client. `rbgp neighbor ADDRESS` then showed no `Outbound
  Resync: pending` either. The client could still hold routes that the new
  policy denies; they were withdrawn with the rest of its first table. It now
  counts as pending until then. The same happened to a client in an update group
  when a dataset changed during such a first table (affected: v0.85.0 to
  v0.90.4). It also happened to a client in an update group when its export
  policy changed while the [restart window](configuration.md#planned-restart-window)
  held a family: the client kept the denied routes until the hold ended
  (affected: v0.85.0 to v0.90.4). On an affected version, use
  `rbgp rib --prefix PREFIX advertised ADDRESS` to check what the daemon
  recorded as sent. The listing can return `FAILED_PRECONDITION` during
  a hold or while the client still needs changes or withdrawals. Check
  the client's own table to verify receipt.

- **A resend during a restart release could wait until the end of the restart
  window (affected: v0.84.0 to v0.90.4).** After a planned restart, a session
  collision of a restarting neighbor can let rustbgpd send an address family
  before the wait for that neighbor is over. A resend asked for in the last
  steps of that, with `rbgp neighbor ADDRESS refresh-out`, by a graceful
  shutdown toggle or by a client's prefix filter (ORF), waited until the
  [restart window](configuration.md#planned-restart-window) ended. So did one
  that was asked for before another restarting neighbor connected and stopped
  those steps. A client with a table of its own (Add-Path send, ORR or an export
  policy that reads the client) could also miss that family's routes for the
  same time.

- **A dataset refresh during a restart hold could keep back a client's other
  table until the end of the restart window (affected: v0.84.0 to v0.90.4).**
  After a planned restart, session collisions can let rustbgpd send IPv4 and
  IPv6 before the wait for the restarting neighbors is over. A client with a
  table of its own gets them one after the other. If another restarting neighbor
  connected in between, so that the first family had to wait again, and a
  dataset refresh changed a route of that family for the client, the client got
  the second family only when the
  [restart window](configuration.md#planned-restart-window) ended. A slow client
  that already had both tables could wait in the same way for changes of the
  other family, withdrawals included. Seen in tests with clients that send
  prefix filters (ORF) or have an ORR vantage.

- **Traffic to an EVPN Type 5 prefix with an ESI was lost at a Linux VTEP
  (affected: v0.40.0 to v0.90.1; now refused).** A rustbgpd VTEP installed
  such a prefix, for example from a sender with `overlay_index_mode = "esi"`,
  and no drop counter rose. Its packets went out with the L3VNI and the MAC in
  the route (`overlay_index_mac`). A Linux VTEP drops them unless that MAC is
  its own Router MAC; RFC 9136 section 4.3 asks for the VNI of the Ethernet A-D
  per EVI route. rustbgpd now keeps the route in the BGP table and reflects it,
  but does not install it, and counts it in `evpn_ip_vrf_remote_prefix_drops`
  with the reason `unsupported_esi_overlay_index`. A route for the same prefix
  without an ESI is installed. On the sender, use
  `overlay_index_mode = "interface_less"`. `"gateway_ip"` works too if the
  receiver runs v0.90.1 or later.

- **A new client could wait forever for its first table after a policy reload or
  rollback (affected: v0.84.0 to v0.90.2).** This needs a table of at least 10,000
  routes and a reload, timeout or rollback that changes the export policy of two or
  more clients. If only one of them is connected and it leaves, or the change is
  undone, before it takes the new table, no other table can be built. From then on,
  a client that needs a new table of its own gets no routes, and the RIB task uses a
  full CPU core. Changing a single neighbor does not cause this. Fixed in v0.90.3.
  On an older version, restart the daemon if this happens.

- **A policy reload soon after one that changed very many routes can wait
  (affected: v0.90.1 and v0.90.2).** This is mostly an undo of a reload that denied
  most routes. From v0.90.3 the update group keeps this record once, so the reload
  no longer waits for it. The times below were measured with v0.90.1.
  After an export policy reload denies routes to clients of an update group, or
  allows them again, the RIB updates a record for every such route and client in
  the background. The next reload that gives these clients another policy
  starts only when the records are complete. Until then the clients keep the
  routes they have, and other neighbors' updates go on. In tests with 70 clients
  and 400,000 denied routes, the records took 44 to 54 seconds. The deny was
  taken back 5 seconds after it was sent, three times with each version:

  | | v0.90.0 | v0.90.1 |
  |---|---|---|
  | All clients have their routes again, counted from the deny | 36 to 40 s | 49 to 67 s |
  | Longest wait of another neighbor's update | 28 to 30 s | 2.6 to 3.1 s |

  In v0.90.1 the deny reaches all clients within seconds, so most of them are
  also without the routes for longer than in v0.90.0. An undo sent 75 seconds or
  more after the deny had arrived took about 5 seconds. The wait grows with the
  number of changed routes times the number of clients, so ordinary policy
  changes hardly notice it. A reload that waits for more than 2 minutes fails,
  and the clients keep the policy they have. **What to do:** before you reload a
  policy that could deny most routes, see what it would remove with
  [`rbgp policy compare`](../how-to/explain.md). If a reload failed this way,
  send it again.

- **After a planned restart and a policy change, clients could miss most routes
  of one address family (affected: v0.90.1).** This needs about 100 clients with
  IPv4 and IPv6 in one update group and a million routes. Each client had at
  least one route before the first family was released, such as an injected
  blackhole or a route from a neighbor that nobody waits for, and the group's
  export policy changed during the wait. The clients then missed most routes of
  the released family until the other family was released too. The daemon ran
  out of space to record what it sent to them. From v0.90.2, clients that had
  at most 1,024 routes by then share this record; for the others, the limit
  above still applies.

- **A client without a sent-route record could get the same routes many times
  while an address family waited after a restart (affected: v0.90.1).** The
  daemon had no space left to record what it sent to the client, and one family
  was already released. The client then got all routes of its released families
  again after each change of a VPN route while IPv4 or IPv6 unicast waited, of
  an IPv4 or IPv6 route while a VPN family waited, or of a local blackhole
  route of the waiting family that is not a host route. The routes were right,
  but this cost CPU time and bandwidth until the last family was released.

- **Clients that joined during a planned restart could hold the RIB for a long
  time (affected: v0.90.0 and v0.89.1).** In v0.90.0 this affects clients with
  both IPv4 and IPv6 from 10,000 routes, while one family still waits but
  already has a route: an injected blackhole or host route, or one from a
  neighbor that nobody waits for. In v0.89.1 it also happens without such a
  route. Each first table then goes out in one step. With 400,000 IPv4 routes,
  20 clients held up other work for about 10 s and 100 clients for about 31 s;
  `rbgp health` fails after 30 s. It ends by itself, so do not restart a daemon
  that runs one of these versions. After a planned restart on v0.90.0, inject
  such routes only when `bgp_selection_deferral_active` is 0 for their family.
  Newer versions send these tables in pages.

- **Clients with Add-Path or ORR that joined during a planned restart could
  hold the RIB for a long time (affected: v0.90.3 and earlier versions).** This
  concerns clients that are sent several paths per prefix or have an
  `orr_vantage`, and use both IPv4 and IPv6, from 10,000 routes, while one
  family still waits. Each first table then goes out in one step, and other
  work waits for it; `rbgp health` fails after 30 s.
  `bgp_rib_paced_fallback_total{job="initial_replay",cause="ineligible_shape"}`
  rises. It ends by itself, so do not restart the daemon. Newer versions send
  these tables in pages.

- **After a planned restart, some clients could get no updates for one address
  family while the other still waited (affected: v0.90.0 and v0.89.1).** This
  concerns clients with both IPv4 and IPv6 in a shared update group. The daemon
  must run out of space to record what it sent to them, which happens with
  about 70 clients and 400,000 routes. When the wait for one family ends first,
  these clients got none of its new routes, changes or withdrawals until the
  wait for the other family ended too, by End-of-RIB or after
  `gr_restart_time` (120 seconds by default). Meanwhile the daemon built the
  whole table for each of them again and again, which also slowed down the
  other clients. The tables were right once both waits had ended.
  To see it, look during the restart for a rise of
  `bgp_update_group_recovery_fallback_total{cause="daemon_limit"}` or
  `{cause="peer_limit"}`, together with a steady rise of
  `bgp_outbound_commit_refusals_total{reason="selection_gate"}` for a client.
  On these versions, a neighbor that is down for long and still expected makes
  the wait last for the whole time.

- **A client could keep a withdrawn route when its first table stopped early
  (affected: v0.90.0).** After a planned restart, this can happen to a client
  with both IPv4 and IPv6 that connects while one family still waits for
  End-of-RIB. The daemon must run out of space to record what it sent to the
  client while the client's first table is still going out, and a neighbor of
  the waiting family must connect again at that moment. The daemon-wide limit
  of 512 MiB is reached with about 70 such clients and 400,000 routes. A route
  withdrawn while the table was going out can then stay at the client until its
  session resets.
  On v0.90.0, if
  `bgp_update_group_recovery_fallback_total{cause="daemon_limit"}` or
  `{cause="peer_limit"}` rose during the restart, compare a client's table with
  `rbgp rib advertised ADDRESS`, and run `rbgp neighbor ADDRESS reset` for a
  client that has more routes. Versions before v0.90.0 are not affected.

- **Clients that connected during a restart release got their routes one per
  second (fixed in v0.90.1).** After a planned restart, the daemon first
  waits for its neighbors and then sends out the routes of each family. In
  v0.90.0, a client that connected while those routes were going out got the
  rest of its table and End-of-RIB only later: one second after the end for
  the first client, two seconds for the second, and so on. With 32 such
  clients the last one waited 34 seconds. A route refresh that a client asked
  for in that time was answered up to one second late. Clients whose export
  policy changed during the wait could be served as slowly, if their part of
  the release had to pause. No route was wrong or lost. Versions from v0.84.0
  have the same code. There is no setting that avoids it.

- **An EVPN Type 5 route with a Gateway Address could break ordinary Type 5
  routes from the same VTEP (fixed in v0.90.1).** In v0.90.0, v0.89.1 and
  older versions this affects a VTEP that receives both kinds for one IP-VRF
  from one VTEP. A sender with `overlay_index_mode = "gateway_ip"` sends both:
  the Gateway Address for routes with a next hop, and ordinary routes for its
  connected subnets. The MAC of the gateway host could replace the Router MAC
  of that VTEP, and the ordinary prefixes then lost their traffic. The prefix
  with the Gateway Address lost its traffic too, because it went out with the
  L3VNI and not with the VNI of the gateway's Type 2 route. On these versions,
  advertise all prefixes without a Gateway Address
  (`overlay_index_mode = "interface_less"`, the default). An upgrade replaces
  the kernel entries of all prefixes that it installs. Newer versions refuse a
  prefix with a Gateway Address or an ESI that needs an entry of an ordinary
  prefix with another value (`router_mac_conflict` in
  `evpn_ip_vrf_remote_prefix_drops`). The old kernel route of such a prefix
  is removed about 8 minutes after the start, with other unused kernel entries,
  or later if other IP-VRF kernel writes keep failing.

- **A stop could withdraw routes from neighbors that keep them through a
  restart (fixed in v0.90.1).** In v0.90.0 and v0.89.1, this affects
  neighbors with notification graceful restart (RFC 8538), shown as
  `Notification GR: true` in `rbgp neighbor <addr>`, on a daemon with more than
  64 neighbors. A stop closes 64 sessions at a time. A neighbor that was still
  up could be sent withdrawals for the routes of neighbors that had just been
  closed. It then had no such route during the restart, unless it had another
  path. The routes came back once rustbgpd was up again and had them from their
  neighbors, so there is nothing to clean up. In our test, 100 neighbors
  announced one route each, and in each run 8 to 13 of the 20 other neighbors
  lost one route. Before a planned restart on these versions, move traffic that
  must not be interrupted to another router.

- **Clients that connected early after a planned restart could wait minutes for
  a full table (fixed in v0.90.1).** In v0.90.0 and v0.89.1, this affects
  clients that connect before the first neighbor that rustbgpd waits for is
  back. They get their routes when the wait ends, and the time grows faster
  than the table: with 70 clients on one shared policy it took about 30 s at
  100,000 routes and 6 to 8 minutes at 400,000. Clients that connect after that
  neighbor got 400,000 routes in about 24 s. The tables are right in the end and
  `rbgp health` stays fast, so do not restart a daemon that runs one of these
  versions. Newer versions no longer sort all previously sent routes again for
  each batch; 400,000 routes took about 18 s in the same test.

- **One dynamic neighbor in our own AS could make every reload fail (affected:
  v0.90.0 and older).** This needs `honor_graceful_shutdown` or
  `honor_blackhole` in `[global]`, and a connected client in our own AS that
  came in through a `[[dynamic_neighbors]]` range with `remote_asn = 0`, the
  default. If the client does not support Route Refresh, any reload that changes
  a neighbor, group or policy is refused as a whole with
  `policy_preflight_rejected` and the client's address, even when the change has
  nothing to do with it. If it does support Route Refresh, the reload works but
  removes the honor rule from this client. A route it tagged
  `GRACEFUL_SHUTDOWN` then gets its normal preference back, and one tagged
  `BLACKHOLE` can be sent on to other neighbors. The rule returns when the
  client connects again.
  On these versions, give such clients a range with `remote_asn` set to the local
  AS. They then never get the rules, as any iBGP neighbor. A reload that adds
  the range is refused too while the client is connected, so run
  `rbgp neighbor ADDRESS disable` first, reload, and then
  `rbgp neighbor ADDRESS enable`.

- **After a policy reload, a route-server client's advertised count
  (`prefixes_sent`) could be too high (affected: v0.90.0).** This concerns
  clients with `per_client_best` that use control communities. A reload can
  move some clients of a group first and the others a moment later. If another client
  tagged a route to withhold it between the two moves, a client that moved
  later could be counted as having that route. For this, its own route had to
  be the best one for the prefix. The count was one too high for each such
  prefix until that prefix changed again. The routes sent were right.

- **A client could stay without a route after a route refresh between two
  policy changes (fixed in v0.90.1).** In v0.90.0 and v0.89.1, this needs a
  client outside an update group whose export policy reads a dataset. A dataset
  change denies a route, and the client asks for a route refresh in the moment
  before rustbgpd applies the change to it. The answer leaves the route out, so
  a client with Enhanced Route Refresh (RFC 7313) drops it, but rustbgpd still
  counts it as sent. If a later change permits the route again before the
  withdrawal has gone out, for example because the client reads slowly, or if
  the reload is undone, the route is not sent. `rbgp rib advertised ADDRESS`
  lists it all the same. This affects every address family except FlowSpec. On
  these versions, `rbgp neighbor ADDRESS refresh-out` sends the client its
  routes again.

- **After a planned restart, a client could keep VPN routes of a route target
  that it had given up (affected: v0.87.0 to v0.90.3).** This needs a client
  with IPv4 and IPv6 unicast and VPN routes with RT-Constrain in a shared
  update group, and a daemon that ran out of space to record what it sent to
  the client, which happens with about 70 clients and 400,000 routes. While one
  unicast family and the VPN family waited for End-of-RIB and the other unicast
  family did not, the client gave up a route target, for example because a VRF
  was removed. It then kept the VPN routes of that target after the wait. They
  stayed even when their source withdrew them, and neither
  `rbgp neighbor ADDRESS refresh-out` nor a policy change took them away. A PE
  normally does not use such routes, because no VRF imports them, but it keeps
  them in memory. If the source still announced them, they left when the client
  asked for the route target again and gave it up again. Otherwise only a
  session reset removed them. To find such routes on these versions, compare the VPN routes on the client with
  `rbgp rib advertised ADDRESS`. If only the client has them, run
  `rbgp neighbor ADDRESS reset`.

- **After a planned restart, a client could keep a route that a dataset change
  denied, or that was withdrawn behind a blackhole (affected: v0.90.0; older
  versions were not tested).** This needs a client with both IPv4 and IPv6 in a
  shared update group, and a daemon that ran out of space to record what it
  sent to the client, which happens with about 70 clients and 400,000 routes.
  While one family waited for End-of-RIB, one of two things happened to a
  learned route that the client already had. Either a refreshed dataset made
  its export policy deny the route, or a blackhole was injected for the same
  prefix, export policy, Only to Customer or a control community kept the
  blackhole from the client, and the learned route was then withdrawn or lost
  to the blackhole. The client still had the route after the wait. A policy
  reload or `rbgp neighbor ADDRESS refresh-out` did not take it away. It left
  when the prefix was announced and withdrawn again, or when the session reset.
  A client with Enhanced Route Refresh can also drop it by asking for its
  routes again. On v0.90.0, refresh datasets and inject such blackholes only
  when `bgp_selection_deferral_active` is 0 for both families. If one of these
  was done earlier, look at `bgp_update_group_recovery_fallback_total`. If it
  rose during the restart with the cause `daemon_limit`, `peer_limit` or
  `allocation_failure`, look for the denied or blackholed prefix on the client
  and in `rbgp rib --prefix PREFIX advertised ADDRESS`. If only the client has
  it, run `rbgp neighbor ADDRESS reset`.

- **After a planned restart, a deleted blackhole could stay at a client until
  the wait for returning neighbors ended (affected: v0.90.0 and v0.88.0;
  releases between them were not tested).** Three things had to come together.
  A client was connected before the
  [wait](configuration.md#planned-restart-wait-for-returning-neighbors) began
  for its address family, such as a client without Graceful Restart. A policy
  reload then sent it an injected blackhole that its old policy denied. The
  blackhole was deleted, or its lease lapsed, during the wait. The withdrawal
  went out only when the wait ended, at the latest with the restart window. If
  the client's record of sent routes ran out of room during the wait, the
  route could stay until the prefix was announced again or the session reset.
  In v0.90.0 that could also happen without a policy reload, to a client that
  asked for its routes again during the wait. Until the withdrawal, the
  advertised count still had the route, but the advertised route list and the
  export dispositions did not. Any other blackhole that reached the client by
  its injection was withdrawn at once. FlowSpec rules were not affected. In the
  opposite case, where reloads replaced a denied blackhole by a learned route,
  the withdrawal of that route could go out before the wait ended.

- **A client that had fallen behind could wait for a route refresh until the end
  of a planned restart (affected: v0.88.0 to v0.90.1).** If the export policy
  changed while one address family
  [waited for its neighbors](configuration.md#planned-restart-wait-for-returning-neighbors),
  and the client's full queue then refused an update, a route refresh got no
  answer and a raised or removed outbound prefix limit sent no more routes
  until the last family was released. New changes still went out, and the
  client's routes were right after the wait.

- **A dynamic neighbor's old route could stay in use after a reconnect although
  rustbgpd refused the new version (fixed in v0.90.1).** In v0.90.0 and
  v0.89.1, this affects neighbors from `[[dynamic_neighbors]]` that use graceful
  restart, lose their connection and come back. If such a neighbor announces a
  route again and a prefix limit with `max_prefix_action = "block"`, import
  policy or the check for our own AS in the path refuses it, the route from
  before the reconnect stays in use with its old next hop. It goes at the
  neighbor's End-of-RIB, normally the end of its first table. Without one it
  stays until `gr_stale_routes_time` ends (360 s by default), and longer with
  long-lived graceful restart. A configured neighbor is affected only if its
  new session crashes while it comes up or just after
  (`bgp_session_task_crashes_total`).
  Neighbors that set the Restart State bit when they come back are not
  affected. On these versions, `rbgp neighbor ADDRESS reset` removes the old
  route, but it also interrupts the neighbor's other routes for a moment.

- **After a planned restart, neighbors could drop received FlowSpec rules for
  a while (affected: v0.90.0 and older, only with
  `[flowspec] validation = "rfc9117"`).** FlowSpec End-of-RIB could reach a
  Graceful Restart helper before the received rules, because those are
  checked against the unicast routes and these were not back yet. The helper
  then deleted the rules it had kept and filtered nothing for them until
  rustbgpd sent them again. FlowSpec End-of-RIB now waits for the unicast
  routes and the check, at most until 10 seconds after the
  [restart window](configuration.md#planned-restart-wait-for-returning-neighbors)
  ends. Rules added through the API were not affected: on these versions, have a
  controller add the rules you cannot do without through the API right after the
  start.

- **After a planned restart, a helper that uses Outbound Route Filtering could
  lose its routes for a moment (affected: v0.90.0 and older).** With Outbound
  Route Filtering (RFC 5291), rustbgpd sends no routes until the peer's first
  ROUTE-REFRESH. End-of-RIB did not wait for that request on the helper's
  first session after the restart. It could arrive before any route, and the
  helper then deleted the routes it had kept. A helper that came back after
  the [30-second wait](configuration.md#planned-restart-wait-for-returning-neighbors)
  was affected most. End-of-RIB now follows the routes, or goes out 60 seconds
  after the session comes up if no ROUTE-REFRESH arrives.
- **After a planned restart, a helper with conditional advertisements could
  lose the routes they control (affected: v0.90.0 and older).** A condition
  applies `settle_time` after its first observation, 5 seconds by default.
  Until then its routes are held back, but End-of-RIB was not. The helper then
  deleted the routes it had kept, and got them again seconds later. With
  `settle_time = 0` this happened only when the condition was in the other
  address family and its neighbor returned after the others. End-of-RIB toward
  such a helper now waits for the condition, at most until the
  [restart window](configuration.md#planned-restart-wait-for-returning-neighbors)
  ends. In older versions, `settle_time = 0` helps if the condition is in the
  same family as the routes.
- **A stop longer than `gr_restart_time` counted as a cold start although
  neighbors with long-lived graceful restart still kept the routes (affected:
  v0.90.0 and older).** End-of-RIB then went out within a second of the start.
  The neighbor deleted every route whose source had not returned yet, and got
  it again later. Routes at neighbors without LLGR were gone by then in any
  case. A stop now counts as a planned restart for `gr_restart_time` plus
  `llgr_stale_time`, and End-of-RIB waits within the
  [restart window](configuration.md#planned-restart-window). During an upgrade
  from v0.90.0 or older, a stop that lasts longer than `gr_restart_time` still
  starts cold, because the older version does not record the longer time. In
  older versions, set `gr_restart_time` above the longest
  expected stop, up to 4095 seconds. The neighbor then prefers the stale
  routes for longer too.

- **An ordinary stop could leave a panic report (fixed in v0.90.1).** In
  v0.90.0 and older, the last log lines of a stop, after `rustbgpd exiting`,
  can be a panic with the text
  `A Tokio 1.x context was found, but it is being shutdown`. A report with the
  same text can be in `<runtime_state_dir>/crash/`, even if the log does not
  show the panic, and `rbgp doctor` reports `crashes.recent` FAIL. Nothing is
  lost: the sessions are closed, the restart state is saved, and the exit code
  is 0. You can delete a report with this text.

- **A restarting neighbor's routes lost to every other route (fixed in
  v0.90.1).** In v0.90.0 and older, routes kept by Graceful Restart rank below
  all fresh routes, before LOCAL_PREF and AS_PATH are compared. If another
  neighbor has the same prefix, clients switch to its route when the session
  drops, and back when the restarted neighbor announces the prefix again.
  `rbgp rib --prefix P --explain` then gives `stale_preference` as the reason.
  On these versions, expect the two switches when you plan a restart. Newer
  versions keep the normal rank until the routes become long-lived stale.

- **The daemon could refuse to start after a confirmed `[[fib_tables]]`
  change (fixed in v0.90.1).** In v0.90.0 and v0.89.1, a confirmed
  transaction that changes only `[[fib_tables]]` is accepted even if a dataset
  file was edited, or a symlink to a policy or dataset file was moved, without a
  reload. If the daemon then stops before you confirm, the next start fails with
  `external-source manifest does not match the retained history snapshot`. On
  these versions, reload with SIGHUP before you apply, and leave the files alone
  until you have confirmed. If the start fails, put the earlier files or symlink
  back and start again. Newer versions refuse such a transaction.

- **A neighbor that dropped twice could lose routes in spite of long-lived
  graceful restart (fixed in v0.90.1).** In v0.90.0 and v0.89.1, if it drops
  again before its End-of-RIB, the routes it had not sent again are withdrawn at
  once, unless `rbgp neighbor ADDRESS` shows `Notification GR: true`. They return
  when the neighbor sends them again; do not reset the session. If the long-lived
  time ends while the neighbor sends its routes after a second drop, old routes
  can also stay until End-of-RIB or until `gr_stale_routes_time` ends.

- **An RPKI or ASPA change could close a session that was within its prefix
  limits (fixed in v0.90.1).** In v0.90.0 this can happen with
  `max_prefix_action = "shutdown"` (the default) if you use
  `[rpki] local_revalidation` or `retain_pre_policy`, which are off by default:
  when the import policy or a dataset that it uses changes before the session is
  done with the RPKI or ASPA change, when the RPKI or ASPA change comes before
  the peer has sent its routes again for a policy or dataset change, when
  `retain_pre_policy` was just turned on, or when a session with
  `add_path.receive_max` has more than 65,536 rejected routes. In the last case a
  path can also get lost; `rbgp neighbor ADDRESS refresh-in` asks for it again.
  With `retain_pre_policy`, routes above the limit can also get in for a short
  time. On v0.90.0, leave more room in the limits or set
  `max_prefix_action = "block"` (not possible together with `max_prefixes` or
  `max_prefix_restart_seconds`). A closed session has `bgp_max_prefix_latched` = 1; bring it back with
  `rbgp neighbor ADDRESS enable`.

- **A dynamic neighbor could miss its timed restart after a prefix limit stop
  (fixed in v0.90.1).** In v0.90.0 this needs a rare sequence: a confirmed
  transaction deletes a static neighbor that an operator had disabled, a dynamic
  neighbor connects from the same address before you confirm, and a later change
  that removes `max_prefix_restart_seconds` is undone. Bring the neighbor back
  with `rbgp neighbor ADDRESS enable`.

- **A confirmed transaction could not be undone while a neighbor's interface was
  missing (fixed in v0.90.1).** In v0.90.0 and v0.89.1, the abort or timeout
  fails if the transaction edited or deleted a neighbor with an IPv6 link-local
  address and its `interface` is gone by then. The unconfirmed change stays
  active, and `rbgp config status` shows `abort_failed` or `auto_revert_failed`.
  Bring the interface back and run `rbgp config abort ID` again, or restart the
  daemon, which starts with the earlier config.

- **Raising an outbound prefix limit could leave a client above it for a moment
  (fixed in v0.90.1).** In v0.88.0 to v0.90.0, this needs a slow client
  whose sent routes rustbgpd could not record (`peer_limit`, `daemon_limit` or
  `allocation_failure` in `bgp_update_group_recovery_fallback_total`), a first
  `max_prefixes_out_*` for it, and a raise before the client caught up. The next
  update to the client corrects it. On these versions, wait until
  `rbgp neighbor ADDRESS` no longer shows `usage=unknown` before you raise the
  limit.

- **With EVPN Type 5 routes from two PEs for one prefix, the kernel route could
  point to the wrong PE (fixed in v0.90.1).** This affects a VTEP with
  `[[evpn_ip_vrfs]]` when both PEs use their own RD, in v0.90.0, v0.89.1 and
  older versions. LOCAL_PREF and the other best-path steps were ignored, and the
  choice could change when unrelated routes were added. If one PE was down and
  its route was long-lived stale, the kernel route could stay on that PE until
  the long-lived stale time ended, although the other PE worked. On these
  versions, let only one PE advertise the prefix, or accept only one of the
  routes in the import policy. Newer versions use the
  [best-path order](../how-to/evpn-vtep-setup.md#several-type-5-routes-for-one-prefix).

- **With a primary and a backup static route, the EVPN Type 5 route carried the
  backup's gateway (fixed in v0.90.1).** In v0.90.0, v0.89.1 and older
  versions this affects an IP-VRF with `overlay_index_mode = "gateway_ip"` that
  has two routes for one prefix with different metrics. The kernel uses the
  lowest metric, but rustbgpd advertised the gateway of the highest one. Remote
  VTEPs then sent the traffic to the backup, or could not resolve the prefix if
  the backup host was not known. On these versions, keep only one route per
  prefix in the VRF, or use `overlay_index_mode = "interface_less"`.

- **Entries of a removed EVPN instance could stay on a detached VXLAN device
  without a warning (fixed in v0.90.1).** In v0.90.0, this happens if the
  device is taken off its bridge before the reload that deletes or moves the
  instance. Traffic can go to the old VTEP once you attach it again. Newer
  versions try again and warn, but cannot always remove the entries, so on every
  version reload first and detach the device afterward. For a device that is
  detached already, see
  [Remote MACs left in an old bridge VLAN](../how-to/evpn-vtep-troubleshooting.md#remote-macs-left-in-an-old-bridge-vlan).

- **A client could keep a route withdrawn during the End-of-RIB window
  after a planned restart (affected: v0.89.1).** Fixed in v0.90.0. In v0.89.1, this could happen
  when many clients share one update group, a reload allows more routes, and
  one of those routes is withdrawn in the short window while End-of-RIB is
  still going out to the clients. If a client kept such a route, reset its
  session.

- **A new client could receive routes from before a dataset refresh
  (fixed in v0.89.0).** From v0.85.0 through v0.88.0, this
  could happen when a dataset changed after the RIB finished a shared
  export table that used it but before the first client joined. The
  refresh could report success yet the next client could receive a newly
  denied route or miss a newly allowed one, even if the original client
  had disconnected.
  For a new group built in pages, this requires at least 10,000 selected
  unicast routes and a single-best client eligible for paged replay.
  The client waits if all 64 replay slots are busy, if active replays
  leave too little proof budget, or if an earlier client is already
  waiting for that budget. A table prepared for an export policy change
  can also be reused before its discard reaches the RIB. That case does
  not require a full replay queue.
  **Workaround:** If the affected client is the group's only member, reset
  its BGP session after the refresh and initial replay finish. Reconnecting
  rebuilds the table. A ROUTE-REFRESH alone replays the old table. Resetting
  just one member of a shared group does not force a rebuild.

- **Disabling or deleting a Notification GR peer left its routes stale
  (resolved in v0.84.0).** In v0.83.0 and earlier, with the RFC 8538 N bit
  negotiated, a neighbor disable, administrative down (`admin_down`),
  neighbor deletion or administrative reset sent a plain Cease, so both
  speakers kept each other's routes as stale for the restart time and any
  long-lived stale time, although RFC 8538 §5.1 maps these events to Hard
  Reset. These events now send Cease / Hard Reset wrapping the original
  subcode, and neither side retains routes. Daemon shutdown still sends the
  plain Cease and retains routes, by design, because the daemon is expected
  to restart. On v0.83.0 and earlier, expect a disabled or deleted
  Notification GR peer's routes to remain until the stale timers expire.

- **MRT snapshot per-entry attribute clones (resolved).** Ordinary IPv4/IPv6
  `TABLE_DUMP_V2` and EVPN `RIB_GENERIC` encoding borrow route attributes and
  reuse one attribute-encoding scratch buffer across entries. The separate
  output-buffer growth fix is recorded in the
  [July 2026 allocation receipt](../perf/mrt-snapshot-allocation-2026-07.md).
  EVPN encoding still builds a temporary NLRI buffer per record; this does not
  synthesize or clone its path attributes.

- **Fleet policy stats can time out during reload (resolved).** The
  route-server flagship soak, which runs `rbgp policy stats --direction both`
  every 5 s through 48 serialized SIGHUP reloads, passed `management_failures`
  with the gate unchanged on main `292c32b39`
  ([2026-09-26](../soaks/soak-rs-flagship-24h-2026-09-26.md)), the first build
  with owner-published counter reads
  ([ADR-0136](../adr/0136-owner-published-counter-reads.md)). All 17,551
  `policy stats` calls returned `ok`; the slowest took 1,099 ms end to end,
  and the daemon's staged collection took at most 25 ms. Peer validation,
  import counters and dataset status are read from the roster the peer
  manager publishes, and export counters from the roster the RIB manager
  publishes, so no stage waits for either actor. The
  [isolated reload cell](../perf/artifacts/policy-stats-owner-published-2026-09-26/README.md)
  on the same SHA, with 1,000 route-server peers of 400 IPv4 prefixes each,
  12 changed-policy reloads and the daemon on two dedicated cores, measured
  every capture stage under 1 ms, including calls inside the reload commit
  window, against up to 469 ms before ADR-0136; its slowest call took 229 ms
  end to end.
  Earlier builds: the soak passed on v0.70.0
  ([2026-09-14](../soaks/soak-rs-flagship-24h-2026-09-14.md), a pass under
  the current gates on reanalysis; the original on-host verdict failed a
  since-superseded metrics-cadence rule) and on the v0.71.0 tag
  ([2026-09-21](../soaks/soak-rs-flagship-24h-2026-09-21.md)), where the
  slowest `policy stats` read took 1969 ms, 31 ms under the deadline. On
  the v0.72.0 tag ([2026-09-24](../soaks/soak-rs-flagship-24h-2026-09-24.md))
  one of 17,556 `policy stats` calls returned `DEADLINE_EXCEEDED` inside a
  reload commit, its import stage exhausting the remainder of the deadline.
  The resolution is scoped to that evidence: one soak on one untagged main
  SHA, IPv4-only, at 1,000 peers × 400 prefixes on one virtualized host,
  plus the isolated cell at the same shape. It covers no release tag, no
  dual-stack soak has run, and it is not evidence for larger fleets, other
  placements or a more heavily loaded host. The contract is unchanged:
  `GetPolicyStats` shares one absolute 2 s deadline across peer validation,
  export counters, import counters, and dataset reads, and a call that
  exhausts it returns `DEADLINE_EXCEEDED` with no partial rows. A read can
  still wait for a Pending session publication, a busy counter or dataset
  error lock, runtime scheduling, or response delivery. If a fleet read does
  time out, check reload settlement before retrying it. Retrying an operator
  command does not turn a failed management-soak sample into a pass. See the
  [policy stats contract](api.md#policyservice).

- **700-member dual-stack reload acceptance completed (resolved).** All 13
  cells in the [final campaign](../perf/ixp-dualstack-final-campaign-2026-09.md)
  passed supplemental gate v3, including two complete 700-member campaigns
  across both family mixes and policy shapes. Five cells retain their original
  gate v2 failures for classified cleanup TCP-refusal warnings; the receipt
  preserves those results and the earlier failed runs. This scoped acceptance
  does not replace the separate qualifying 24-hour management-load soak.

- **Add-Path export explain covers exact candidates (resolved).** For
  negotiated IPv4/IPv6 unicast Add-Path send, `ExplainAdvertisedRoute` and
  `rbgp rib --prefix <cidr> advertised <peer> --explain` accept an explicit
  Adj-RIB-In source peer/path ID (including ID 0), then report its outbound path
  ID and the Adj-RIB-Out state at that ID. This selector applies to
  unicast, not VPN or labeled routes.

- **Large community duplicates normalized (resolved).** Per RFC 8092,
  received duplicate values are silently removed and locally constructed
  duplicates are removed again at encode. Both boundaries retain first-seen
  order with expected linear work; flags, distinct-value order, and malformed
  length handling are unchanged.

- **Implicit IPv4 prevents IPv6-only peers (resolved).** Per RFC 4760
  §8, IPv4 unicast was implicitly added whenever it was not explicitly
  negotiated via the MultiProtocol capability, so a peer could not be
  made genuinely IPv6-only. The `disable_ipv4_unicast` neighbor /
  peer-group option now suppresses that fallback and excludes IPv4
  unicast from the advertised MultiProtocol capability; a session whose
  family intersection ends up empty is rejected with OPEN error /
  Unsupported Capability (2/7), matching FRR. Configs that set the flag
  while the effective `families` resolve to IPv4 unicast only are
  rejected at load. Proven against FRR in the M64 interop job.

- **IPv6 link-local next-hop preserved (resolved).** `MP_REACH_NLRI`
  with a 32-byte next-hop (global + link-local per RFC 4760 §3 / RFC
  2545) is decoded, stored on `Route` / `EvpnRibRoute`, re-emitted by
  the BGP UPDATE encoder, and round-trips through MRT
  `TABLE_DUMP_V2` exports as a 33-byte reduced-form attribute value
  (NH-Len=32 + 16-byte global + 16-byte link-local). The link-local
  part is re-emitted only on the interface where it was learned; see
  [Link-Local Next Hop limits](limitations.md#transport-and-session-features).

- **Native gRPC mTLS (resolved).** TCP listeners terminate TLS
  in-process via tonic + rustls with the aws-lc-rs provider, TLS 1.3 only.
  Configure via three TOML keys
  on `[global.telemetry.grpc_tcp]`: `tls_cert_file` (server identity),
  `tls_key_file` (server private key), `tls_client_ca_file` (CA used
  to verify client certificates). All three are required together —
  partial config is rejected at config load. The validation path
  also reads each PEM file at config load / `--check` time and
  rejects missing, unreadable, empty, non-PEM, or wrong-kind files
  (e.g., a key path swapped with a cert path) before the daemon
  starts. Both `--check` modes also run startup credential staging, rejecting
  invalid certificate/key content, mismatched cert/key pairs, and client CA
  bundles rejected by rustls without binding listeners. This checks the files
  at that moment; it does not prove client trust or hostname matching. A
  positive `tls_expiry_warning_seconds` adds expiry warnings; the default `0`
  disables warnings. [Expiry visibility](operations.md#native-grpc-certificate-expiry)
  does not add date-based startup rejection or imply an effective bundle cutoff.
  Unix socket listeners use file permissions and can also require a bearer
  token through `grpc_uds.token_file`.

- **BMP drop / replay Prometheus counters (resolved).** Four new
  `bmp_*` counters surface what was previously only `tracing::warn!`
  output: `bmp_source_drops_total{peer, reason}` covers the
  PeerSession→BmpManager mpsc fill, `bmp_collector_drops_total
  {collector, phase, reason}` covers live fan-out and bounded Loc-RIB
  dump failures, `bmp_replay_attempts_total{collector}` counts
  manager-side bootstrap attempts, and `bmp_control_event_drops_total
  {collector, kind, reason}` surfaces connection-phase control events
  that fail to reach the manager.
  Operators can now alert on BMP loss without a log scraper.

- **CLI gRPC integration tests added (fixed).** `rbgp` now has
  mock-server integration tests covering health, global, neighbor add,
  and soft-reset command-to-RPC paths over both TCP+token and UDS.

- **Hot reconnect loop on persistent OPEN rejection (fixed).** When a peer
  consistently rejected OPENs (e.g., ASN mismatch), auto-reconnect fired
  `ManualStart` immediately as a synchronous follow-up, causing 29K+ cycles
  in 10 seconds. Fixed by introducing a deferred reconnect timer that waits
  `connect_retry_secs` (default 5s) before reconnecting. TCP-level connection
  refusals use the separate fast-retry / exponential-backoff path. Repeated
  OPEN rejection doubles the Idle reconnect wait from `connect_retry_secs`
  up to 300 s. Discovered
  during malformed OPEN interop testing against FRR.

- **Unknown NOTIFICATION codes mapped to Cease (fixed).** The wire decoder
  silently converted unrecognized NOTIFICATION error codes to `Cease`,
  losing the original byte. Fixed by adding `Unknown(u8)` variant to
  `NotificationCode`. See ADR-0011.

- **EVPN Type 2 MAC+IP origination (resolved).** Gate 7b+2 (v0.16.0)
  added the parallel `AF_INET` / `AF_INET6` `RTNLGRP_NEIGH`
  subscription that correlates ARP/ND-suppression bindings with
  bridge FDB learns. The `LocalMacIpOriginator` task originates
  MAC+IP Type 2 under the FRR-style replace model — `IpAdded`
  upgrades a MAC-only Type 2 to MAC+IP, the last `IpRemoved`
  downgrades back. Predicated on `bridge link set ... neigh_suppress
  on` per the kernel snooping path. ADR-0055 §7 + ADR-0056.

- **EVPN sticky / static MAC anti-spoof config (resolved).** v0.17.0
  added the operator-facing `[[evpn_instances]].sticky_macs` schema
  (a list of MAC addresses to originate with the RFC 7432 §15.2
  sticky bit set). The originator consults the list on every
  observed local MAC and propagates the sticky flag through
  `OriginationAction::Inject` into the Extended Community on the
  wire. SVI MAC origination follows the same list when
  `advertise_svi_mac = true`. ADR-0056.

- **Single task per peer (resolved).** The peer session task no longer
  owns the TCP write half. A dedicated writer task per peer (ADR-0051,
  commits `9675ecb` → `bcd2e0d` → `56c7527`) holds the `OwnedWriteHalf`
  with a bounded bulk channel + unbounded priority channel; the
  session task encodes BGP messages and enqueues bytes. TCP write
  back-pressure can no longer park the session's `select!`. Pending
  outbound envelopes now pause at writer capacity; sustained admission
  stalls expire with `Cease/8` (Out of Resources) and a clean BGP session
  restart instead of silent drops. The original writer split was validated by the
  M33 1h soak: 0 drops, 0 flaps, memory flat at 83 MB, slope 0.50 MB/h
  under sustained 1k rps EVPN churn.

- **Commit-confirmed config transactions now survive a daemon restart
  (resolved).** The confirm timer and the pre-commit rollback snapshot used to
  be held in memory only, so a restart inside the confirm window left the
  already-committed candidate live (confirmed-by-restart) and the auto-revert
  never fired. The daemon now publishes the pre-commit config snapshot to
  `<runtime_state_dir>/commit-confirm-v3-prior.toml` plus
  `commit-confirm-v3-metadata.json`, with the config-adjacent
  `<config>.commit-confirm-locator.json` as the sole boot authority, before the
  candidate commits; a restart that finds a live locator reverts to the
  recorded prior snapshot at boot — regardless of remaining confirm time, since
  the confirming session died with the old process (NETCONF RFC 6241 §8.4
  cancel-on-session-loss semantics) — saving the unconfirmed candidate aside
  as `<config>.unconfirmed-<16 hex digits>`. The suffix comes from the
  metadata digest, not the confirm ID. Torn or unusable v3 state refuses boot naming the
  files, as does a retired locator-free
  `<runtime_state_dir>/commit-confirm-journal.json` or retired v2 locator —
  each is left untouched, and only rustbgpd v0.64.0 can recover it. Proven by
  SIGKILL-mid-window real-binary tests
  (`tests/commit_confirm_binary.rs`). See ADR-0076 Decision 6 amendment.

- **Implicit LOCAL_PREF/MED policy defaults (resolved).** Policy matches now
  apply the BGP implicit defaults when these attributes are absent: 100 for
  `LOCAL_PREF` and 0 for `MED`. Routes that rely on those defaults therefore
  match `match_local_pref_ge/le` and `match_med_ge/le` consistently with routes
  carrying the equivalent explicit attribute values.

- **Typed catalog deletion preconditions (resolved).** Policy and peer-group
  deletion paths now return the typed `CatalogMutationError::StillReferenced`
  variant when an object remains in use. The gRPC API maps that variant to
  `FAILED_PRECONDITION` without coupling behavior to error-message text.

- **Peer-supplied eBGP LOCAL_PREF handling (resolved).** A `LOCAL_PREF`
  received from an eBGP peer is ignored before policy evaluation, explain-cache
  capture, Adj-RIB-In storage, and best-path selection. iBGP `LOCAL_PREF` and
  values set by import policy remain effective, while byte-exact pre-policy BMP
  monitoring retains the original wire UPDATE, including the peer-supplied
  attribute.

- **DHAT import-decision owner matching (resolved).** A profiling-instrument
  defect found during the explain-cache memory campaign
  (`docs/perf/explain-cache-opt-in-2026-07.md`); it never affected daemon
  behavior. The classifier now requires an actual `ImportDecisionCache` owner
  rather than any generic type mentioning its module. The unrelated
  `RejectedRouteStore` no longer enters the cache bucket, and the
  disabled-cache capture reports exactly zero there. The explain-cache receipt
  retains its per-row semantic table because policy-context clones allocated
  in the inbound path have no cache owner in their allocation stack.

- **Current demangled RIB owner matching (resolved).** A second
  profiling-instrument defect from the same campaign, with no effect on daemon
  behavior. Owner markers accept the optimized `<Type>::method` spelling
  emitted by current Rust toolchains, so group, Loc-RIB, Adj-RIB-In,
  prefix-trie, daemon-core, and per-peer Adj-RIB-Out allocations no longer
  collapse into `RIB other`.

- **Stripped DHAT capture diagnostic (resolved).** The third
  profiling-instrument defect from the same campaign, with no effect on daemon
  behavior. A live allocation with an empty frame stack now fails with an
  actionable message requiring a symbolized `release-prof` build and
  explicitly rejecting the stripped release profile. For all three, the
  retained derivatives were reclassified from unchanged normalized stacks and
  per-stack byte counts.

## Limitations (by design, not bugs)

- **A reflector keeps a route whose next hop left the IGP.** Best-path
  selection does not check whether a next hop resolves
  ([RFC 4271 §9.1.2.1](rfc-notes.md#9121--route-resolvability-condition)).
  If BGP stays up, both reflectors can keep advertising only the
  unreachable path indefinitely. After a silent crash, the hold timer
  can delay failover and graceful restart can extend the wait. FRR and
  BIRD reflectors switched unicast paths when their IGP lost the exit,
  but not when a default or static route still resolved the next hop.
  Before replacing both reflectors, [test Add-Path and multihop
  BFD](../cookbook/route-reflector.md#prepare-for-the-failure-of-an-exit).
  A next-hop check is planned after 1.0, without a date.

- **An export-policy change can finish after the reload returns.** With
  at least 10,000 unicast routes, eligible clients outside update groups
  receive changes in pages. They can keep routes the new policy denies
  while they wait. New dataset changes can keep a slow client pending.
  Check `rbgp config last-reload` and `rbgp neighbor ADDRESS`. Even
  `converged` does not confirm receipt. Check the client's table. See
  [policy changes](rib-lifecycle.md#policy-or-config-change).

- **VPN and labeled export explain cannot select an Add-Path result.**
  When the family negotiated Add-Path send, `ExplainAdvertisedRoute`
  returns `FAILED_PRECONDITION` and the CLI exits 1. Use
  `rbgp rib vpn advertised PEER` or `rbgp rib labeled advertised PEER`.

- **An outgoing connection can still delay a reconnect.** A neighbor that
  opened the old connection itself can replace it as soon as its new OPEN is
  valid. When rustbgpd opened the old connection, a new inbound OPEN can
  replace it once our OPEN has had no answer for five seconds. If the
  neighbor already sent its OPEN there but not its KEEPALIVE and our BGP
  identifier is the higher one, its new connection gets Cease 6/7 until
  the negotiated hold timer of the old one ends. With zero negotiated hold
  time, only TCP ends that wait: [keepalive probes](rfc-notes.md#hold-time-floor)
  take about two minutes on Linux, and unacknowledged data takes longer.
  If both connections are live but slow, each speaker can keep a different
  one and both connections can close.
  Check the TCP connection before resetting the peer.

- **The first TCP-AO key on an existing unauthenticated dynamic range
  needs a restart.** The range keeps accepting unauthenticated sessions
  after SIGHUP. Check `[[dynamic_neighbors]].tcp_ao` in the pending restart
  fields. A change of the range, or of addresses in it, from TCP MD5 to
  TCP-AO requires a restart. SIGHUP refuses the whole file.

- **A running FIB table cannot pass to a new IP-VRF in one reload.**
  Move or remove the FIB table first. Add the IP-VRF in a second reload.
  If the daemon started without an IP-VRF, the first one needs a restart.
  A table can go back to the FIB in one reload, unless the change of the
  IP-VRF itself needs a restart. Then make both changes with a restart.

- **ASPA revalidation and scoped route lookups share a process limit.**
  The daemon remembers up to 65,535 route source contexts, including the
  default. Each distinct combination of neighbor ASN, local BGP role and
  (for a scoped neighbor) interface uses one entry. Disconnecting or
  deleting a neighbor does not free it. Existing combinations still work
  when the table fills.

  On the first combination that does not fit, rustbgpd logs
  `route source context table is full` once. For these new combinations,
  ingress still checks ASPA, but the RIB keeps the stored verdict when
  cache data changes. A path can still count as `Valid` after a provider
  authorization is withdrawn. Policy matching and, with `[rpki]
  rank_by_validation`, best-path selection read that stored verdict. Routes
  from affected IPv6 link-local neighbors also lack the source interface, so
  scoped selectors miss them.

  **What to do:** restart the daemon to clear the table and relearn the
  routes. A session reset alone does not free entries. If the active
  combinations exceed the limit, split the neighbors across daemon
  processes. See [ASPA re-evaluation](aspa-conformance.md#received-path-and-import-policy).

- **A new RTBH route can reach a peer in recovery fallback only at the end of
  selection deferral.** This needs an active RFC 4724 selection deferral in
  an IPv4 or IPv6 unicast family the peer negotiated, a peer in update-group
  recovery fallback with a `peer_limit`, `daemon_limit` or
  `allocation_failure` cause, and a new RTBH route in that family that is
  either a non-host prefix after this daemon has advertised the peer routes
  learned from other neighbors in that family, or a host route after this
  daemon has advertised the peer a host route learned from another neighbor
  in that family. The RIB cannot prove the peer does not already hold a route
  at that prefix, so it waits for the release rather than risk a wrong
  update; the RTBH route arrives late, never wrong. `rbgp doctor` names the
  case on the peer's `outbound_resync` check. Any new RTBH route can also wait
  for such a peer, without that note, after the RIB sends it a change the RIB
  cannot count.

  Other changes can also wait if you change export policy during the hold
  and the client's sent-route record cannot grow. The RIB keeps the record
  to withdraw routes the new policy denies. A new RTBH host route, or the
  withdrawal of another route together with an announcement that needs more
  space, can wait through the remaining selection window and the sweep of old
  routes. A deleted RTBH route does not wait for that: its withdrawal goes out
  as soon as the client can take it, or once a release of the other address
  family that is still running has ended. Until the hold ends and the old
  routes are swept, such a client can still keep an RTBH route that a second
  policy change denies while its outbound queue is full, and an injected host
  route that only loses its `BLACKHOLE` community can keep that community
  there. If the policy changes before the first family is released, the client
  can miss most routes of that family, or keep their old attributes, until the
  other family is released too. Clients without Add-Path that are up
  and have at most 1,024 routes when that release starts share one list of its
  routes, with room for about 1.7 million. A grouped unicast client without
  Add-Path that connects or reconnects during the release can join the list
  while another client still uses it. Clients without a list each note the
  routes themselves, with room for about 1 million for one client and 16
  million for all of them together.
  If the record names more than 1,024 routes to withdraw, a route refresh for a
  released family can get no answer, and new changes then also wait, until the
  last family is released. See
  [update-group recovery fallback](operations.md#update-group-recovery-fallback).

- **The advertised route count of a client without a sent-route record can be
  wrong while an address family waits after a restart.** The daemon had no
  space left for the record, as above. The count, also in metrics and in the
  CLI, can then be the one of the whole update group, with routes of the
  waiting family that the client was not sent. This can happen to a client that
  was up before the first family was released, or that has missed updates, for
  example because its outbound queue was full. It lasts until the last family
  is released and the client has been sent its routes; just before that send,
  other clients without the record can show such a count too. The routes that
  the client gets do not depend on this count. But a new or lower
  `max_prefixes_out_ipv4_unicast` or `max_prefixes_out_ipv6_unicast` is
  checked against it, so rustbgpd can refuse a limit that the client does not
  exceed.

- **An outbound prefix limit can show as blocking although no route is
  withheld.** If a client is exactly at `max_prefixes_out_*` and the withheld
  route goes away, `bgp_outbound_prefix_blocking` stays 1, `rbgp neighbor
  ADDRESS` still shows the family as blocking, `rbgp doctor` fails with "is
  intentionally withholding routes" (exit code 2), and the
  `BgpOutboundPrefixBlocking` alert stays on. The client has every route. It ends
  when the client loses a route or the limit is raised; in versions after
  v0.90.0, `rbgp neighbor ADDRESS refresh-out` ends it too.

- **After a failed neighbor add, live sessions can keep the outbound prefix
  maxima of the failed reload.** This needs a reload that changes TCP MD5,
  TCP-AO or `ttl_security` and cannot add or replace a neighbor, while a
  dynamic neighbor at that address already advertises more than its own
  `max_prefixes_out_*` value allows. rustbgpd does not withdraw routes to
  lower a maximum, so all live sessions keep the maxima from the file until
  they restart; new sessions get the right ones. Otherwise the previous maxima
  return at once. Look for `bucket="prefix_limit.activate"` in the log, fix
  the neighbor entry, and restart the affected sessions.

- **Required-family enforcement is local.** `required_families` lets rustbgpd
  require selected AFI/SAFIs from a peer's OPEN, but BGP has no symmetric
  standard capability that makes the remote implementation enforce rustbgpd's
  advertised set. Configure the equivalent policy on both ends. For example,
  BIRD supports `mandatory on` per channel. The [interoperability checks](../interop.md#tested-clients)
  leave it off in the rejection case so rustbgpd rejects the session.

- **RFC 9687 send hold timer is a per-write deadline, not the RFC's
  free-running timer.** The RFC models a `SendHoldTimer` restarted on
  every sent message; rustbgpd instead bounds each individual
  `write_all + flush` in the writer task by the configured
  `send_hold_time`. The deadline starts when the write starts, even if the
  kernel accepts some bytes. It cannot detect an idle, unreachable peer. For a negotiated
  `hold_time` of zero on Linux, [TCP keepalive](rfc-notes.md#hold-time-floor)
  checks the idle connection separately. Changing the effective `send_hold_time`
  on reload resets the session. Send-hold expiry closes the socket
  without a NOTIFICATION (optional under §4.3).

  On an ordinary close, the writer stops taking bulk frames after 250 ms
  and sends the closing NOTIFICATION. If a write is still pending 450 ms
  from the start of the close, the writer closes the socket without writing
  anything after a possibly partial frame, even with `send_hold_time = 0`.
  See [RFC 9687 implementation notes](rfc-notes.md#rfc-9687--send-hold-timer).

- **BMP Adj-RIB-In/Adj-RIB-Out streams have no automatic table dump on
  collector (re)connect.** A collector that connects mid-life receives
  the cached Peer Up replay but no synthesized Route Monitoring dump of
  those views: the RFC 8671 post-policy Adj-RIB-Out stream
  (`monitor = ["rib_out_post"]`) starts at the next outbound UPDATE,
  exactly as the pre-policy Adj-RIB-In stream has always started at the
  next inbound UPDATE. The RFC 9069 Loc-RIB view
  (`monitor = ["loc_rib"]`) does NOT share this gap — it performs a
  dump of IPv4 and IPv6 unicast, VPNv4 and VPNv6 on each connection, with
  End-of-RIB per family. A best route too large to encode becomes a
  withdrawal, even during the dump. Watch
  `bmp_loc_rib_source_drops_total{reason="encode_error"}`. A backward
  clock step can also omit a route, as described below.
  The client writes the complete Peer Up bootstrap before it
  drains that connection's fresh live queue; the manager defers the Loc-RIB
  dump until the client confirms that bootstrap write. Thus disconnected or
  prior-generation bytes cannot leak into the new session. If Loc-RIB dump
  admission, reply, or delivery fails before its terminal EoRs,
  buffered live Loc-RIB rows are discarded and that view stays
  suppressed until the next reconnect rather than being released as
  an incomplete snapshot. The same fail-closed reconnect occurs if more than
  8,192 live rows accumulate during bootstrap or the dump; TCP EOF invalidates
  the incomplete BMP session before a new generation starts fresh. For a route
  reflector the post-policy Loc-RIB is the view most dump consumers actually
  want. Rib-out dump synthesis was
  evaluated and deliberately deferred: `AdjRibOut` stores post-policy
  routes *before* transport stamping, so a synthesized dump would miss
  the session-side attribute rewrites (`ORIGINATOR_ID`/`CLUSTER_LIST`
  on reflection, GShut community, LLGR §4.6 form) and not be
  byte-faithful to what was advertised; pre-policy Adj-RIB-In is
  unreconstructable post-import (`retain_pre_policy` keeps IPv4 and IPv6
  unicast routes, but BMP does not read them). Connect before BGP sessions establish for
  automatic complete boundaries. For established IPv4/IPv6 unicast sessions,
  [explicit outbound replay](api.md#replay-one-peers-unicast-routes-with-terminal-eors)
  can create a new outbound boundary for eligible collectors. It reannounces
  routes on the live BGP session; require terminal BMP EoRs, not just a
  successful scheduling response. If the BMP queue fills before the first
  Peer Up, collectors can see a normal Peer Up followed by an incomplete
  table. No Peer Down warns them about the skipped updates. A session that
  ends before Peer Up reaches the queue is invisible to collectors. Monitor
  `bmp_source_drops_total` for losses and `bmp_stream_diverged` for a pending
  Peer Up or reset. A lost route mirror **after** Peer Up triggers a synthetic
  Peer Down/Peer Up reset so collectors discard the incomplete live view.
  A reset with reason 2 and FSM code 0 can therefore occur without a BGP
  flap. If a session disappears before it can queue Peer Down, the BMP
  manager sends that same Peer Down itself. Connections stay open.
  A lost live Loc-RIB change does close the connections of `loc_rib`
  collectors. One that also monitors an Adj-RIB view loses that view too.
  See [rebuilding the view](operations.md#bmp-collector-unreachable).
  The per-collector fan-out queue remains non-blocking
  (`bmp_collector_drops_total`); a full or closed queue automatically fences
  only that collector generation. The client closes TCP without BMP
  Termination and retries after one second, which per RFC 7854 discards all
  state and replays Peer Up; a configured Loc-RIB view then gets a new
  EoR-closed dump. Alert on repeated resets through that counter.

- **A backward clock step before a BMP reconnect can hide a Loc-RIB route.**
  The dump excludes routes with an install time later than the start of the
  connection. A route installed before the clock correction can therefore be
  missing even after End-of-RIB. Once the clock has caught up, reconnect to
  request another table dump. Clock recovery alone does not resend the route.

- **RFC 8326 receiver gating is scoped to non-confederation topologies.**
  When `[global] honor_graceful_shutdown = true`, the implicit chain-
  tail demotion rule fires only on EBGP peers. The current EBGP gate
  compares the configured `remote_asn` with the local ASN; clients of an
  accept-any dynamic range always count as EBGP.
  The rule sets `LOCAL_PREF` to zero. A draining path can still win:
  LLGR staleness, and validation when `[rpki] rank_by_validation` is set, come
  first, and another path can also have zero preference. Check the selected
  paths and the traffic shift before disabling the session.
  This is correct for traditional EBGP/iBGP topologies (which is all
  rustbgpd supports today). RFC 5065 support is rejected under the
  current roadmap. If a future recorded decision revives confederations,
  support must include an explicit `is_external_neighbor()` helper that
  understands sub-AS topology as a prerequisite. The conditional
  requirement remains tracked under "RFC 8326 confederation gating" in
  `docs/project/roadmap.md`.

- **RFC 8326 initiator toggle does not persist across daemon restart.**
  `rbgp gshut --neighbor X` (or `rbgp gshut --all --yes` for every peer)
  flips a runtime bool on `ManagedPeer`
  + the corresponding session, and triggers a RIB refresh so the
  community appears on the wire. The toggle survives session flaps
  and collision-replaces during the daemon's lifetime, but is lost
  on daemon restart by design (RFC 8326 is a maintenance-window
  action, not steady-state config). Operators running planned
  maintenance that includes a daemon restart should re-issue the
  `gshut` command after the daemon comes back. If you want
  permanent GShut behavior, write it into export policy as
  `set_community_add = ["GRACEFUL_SHUTDOWN"]` instead.

- **RFC 7999 BLACKHOLE FIB discard has first-slice guardrails only.**
  `[global] honor_blackhole = true` plus
  `[global] install_blackhole_discard = true` now installs Linux kernel
  blackhole routes for accepted EBGP best routes carrying `BLACKHOLE`,
  but the authorization model is intentionally narrow: EBGP + import
  policy acceptance + host-prefix-only by default. V1 declines a second FIB
  allow-list in favor of accepted import and peer-group policy. Optional
  actor-wide active and token-bucket install limits are available, but their
  edits are restart-required and pinned across SIGHUP; per-peer limits remain
  a follow-up. Crash recovery is receipt-backed, with
  identical marker replacement at a receipted prefix the value-identity limit.
  M41 covers install/remove; M62 covers crash recovery and the unreceipted
  proto-bgp negative. See ADR-0060/0079.

- **ADR-0061 general FIB crash recovery is exact-match only.**
  `[[fib_tables]]` route installs use `RTPROT_BGP`, but that marker is not
  rustbgpd-specific; FRR and BIRD can install indistinguishable rows in the
  same table and metric. rustbgpd now persists daemon-owned rows to
  `<runtime_state_dir>/fib-owned.json` and reloads that file after crash,
  `SIGKILL`, or OOM. Recovery is deliberately conservative: the row's
  `[[fib_tables]]` entry must have an unchanged signature and the live kernel
  row must still be `RTPROT_BGP` with the exact next-hop rustbgpd recorded. Rows absent
  from the file and rows with changed config are preserved and reported as
  `foreign_route_exists` rather than adopted by protocol alone. Rows with
  persisted owned-state that drifted are reported once as `owned_route_drifted`.
  If the route remains desired on a later pass, the same live row is then
  reported as ordinary foreign state after ownership is released.
  One exception: the file records both table sets of the latest runtime table
  change. After a restart, the daemon withdraws the matching recorded rows of
  a table that is in only one of the two sets and that the config no longer
  has. If neither set was empty and the config has no tables at all, it leaves
  the routes in the kernel. See
  [table retirement](configuration.md#fib_tables).

- **After a crash, the next start removes the installed FIB routes before
  the neighbors have sent theirs.** The routes in `[[fib_tables]]` stay in the
  kernel while the daemon is down. The first pass after the start compares
  them with a route table that is still empty and removes the recorded ones.
  They return as the neighbors send their tables again. In a test with 350
  routes and a neighbor that was ready at once, they were missing for about
  0.2 seconds. With a full table, the gap includes loading and installing it.
  - A default route or a less specific route from another source can carry
    the traffic in between.

- **`systemd-networkd` can delete the installed FIB routes.** Set
  `ManageForeignRoutes=no` on hosts that run it. See
  [`[[fib_tables]]`](configuration.md#fib_tables).

- **An interrupted FIB batch can make a foreign route look owned after a
  restart.** The general FIB and the blackhole worker each save their owned
  routes before every batch. If the daemon stops during a batch, or the last
  save fails, the saved list can name routes that were never sent. After a
  restart, a route that another program installed can match a saved entry
  and be treated as owned. The daemon may then delete it, but only while it
  still matches.
  - General FIB (`fib-owned.json`): the route must match the table ID,
    metric, prefix, next hop and `proto bgp`.
  - Blackhole (`blackhole-owned.json`): the route must match the prefix,
    table 254 (main), `proto bgp`, the blackhole type and the daemon's metric
    (0 for IPv4, 1024 for IPv6).
  - If another program on the same host writes `proto bgp` routes, give its
    routes a different table or metric from the general FIB entry. The
    blackhole worker always uses the main table and one metric for each
    address family, so change the other program's protocol or metric.
  - Linux keeps no other mark that tells the two routes apart. This is an
    accepted limit, not a planned fix. Two
    [models of route ownership](../../formal/fib-ownership/README.md) check
    the rules around it.

- **No DelayOpen timer.** RFC 4271 §8 optional. Not planned for v1.
- **gRPC listener shape is restart-required; credential bytes rotate on
  SIGHUP.** The listener *shape* — `address`, `max_tier`, the auth mode,
  and the configured `token_file` / `tls_cert_file` / `tls_key_file` /
  `tls_client_ca_file` / `tls_client_crl_file` **paths** — is fixed for the
  process. Adding, removing, or repointing any of those on `[global.telemetry.grpc_tcp]` does **not** take
  effect on SIGHUP; the live listener keeps its prior shape until the daemon is
  restarted, and reload emits an explicit `error!` log so the drift is visible.
  The credential *material* behind those unchanged paths does rotate: SIGHUP
  re-reads the bytes, validates the complete token / server identity / client
  CA / CRL for every listener, and, once the runtime config reload is acknowledged,
  atomically publishes one process-wide generation. A rejected or restored
  reload has no credential effect.
  Existing TLS connections and admitted streams continue; new TLS accepts and
  new bearer-authenticated RPCs use the new generation. If any file fails
  validation or staging, all listeners retain the last-known-good generation.
  A truncated but nonempty token can still pass validation. UDS listener config
  (`grpc_uds`) shape has the same restart-required semantics.

  Keep the old files until restart, even if the edited config drops the
  listener. If one disappears, other edits can take effect but the reload
  reports `known_partial` at `grpc_credentials.reload`. No listener rotates.
  Restore the file or restart. A missing file for an enabled listener in
  the edited config fails earlier, at `parse.preflight`. A certificate and
  key at the live paths can pass that check but fail to match at publication.
  See [credential reloads](operations.md#configuration-reload-sighup).

- **SIGHUP rollback covers only the generation route.** A candidate
  whose changes are static or interface-only `[[neighbors]]`,
  `[peer_groups]`, BFD member attachments, inline policy, conditional
  advertisements, `[policy.route_flap_dampening]`, `.rpol` content,
  `[policy.datasets]` contents or
  bindings, or outbound prefix maxima settles as one runtime generation: a later failure restores the prior
  config, policies, datasets, and sessions and rejects the reload with no
  partial result (a restore that cannot be proven recovery-fences the
  daemon). Sequential-route candidates — those without generation-class
  changes (for example `[[dynamic_neighbors]]`, EVPN runtime tables,
  `[[fib_tables]]`, or the honor knobs alone), and generation-class
  changes combined with TCP-AO rotation or an MD5/GTSM edit to a neighbor
  that stays configured while dataset contents, dataset bindings, and BFD
  attachments are unchanged — still halt at the
  first step failure with an authoritative known-partial receipt; the
  operator fixes the TOML and reloads again, and reverse replay of the
  successful steps is not implemented. Generation-class or dataset changes
  mixed with `[[dynamic_neighbors]]`, EVPN runtime tables, `[[fib_tables]]`,
  or `honor_graceful_shutdown` / `honor_blackhole` are rejected before any
  effect. So is a TCP-AO or listener MD5/GTSM candidate that also changes
  dataset contents or bindings, a BFD attachment, a config-file-only
  peer-group field, a conditional advertisement, an interface-only neighbor or
  `[policy.route_flap_dampening]`, or that changes policy alongside export
  settings (even on different peers), import policy alongside inbound prefix
  limits or `max_prefix_action` (even on different peers), or import policy
  alongside inbound route checks (`discard_path_attributes`,
  `accept_origin_validation_state`, or `next_hop_ownership`) on an affected
  peer or peer group. One edit of the same neighbor or peer group may change
  its import policy and these checks together. See
  [SIGHUP reload routes](reload-matrix.md#sighup-reload-routes).
- **First `[[fib_tables]]` entry and derived `cluster_id` route reflection
  require a restart.** Adding the first `[[fib_tables]]` entry to a daemon
  started without one requires a restart. Likewise, enabling route reflection
  at runtime by adding the first `route_reflector_client` without an explicit
  `[global].cluster_id` fails runtime RPC/transaction edits with
  `FAILED_PRECONDITION` and reports `[global].cluster_id (derived)` as
  restart-required on SIGHUP; set `[global].cluster_id` before starting or
  restart the daemon.
- **Injected routes support multiple paths via path_id.** `InjectionService`
  supports multiple injected routes per prefix using explicit `path_id`.
  Path ID 0 is the default path.
- **Some EVPN changes require a restart.** SIGHUP and the gRPC
  `EvpnService.ApplyEvpnRuntime` path
  both use the ADR-0063 coordinator for supported live shapes:
  L2VNI / Ethernet-Segment add/delete/redefine (including the first segment
  on a daemon started without one), IP-VRF add/delete/redefine (except the
  [first IP-VRF on a daemon started without one](configuration.md#evpn_ip_vrfs)),
  additive build-up, additive ES `member_vnis` expansion (adding L2VNIs that
  join an existing Ethernet Segment's member set in the same request, ADR-0063),
  atomic tenant teardown, `ip_vrf` relink, standalone and
  IP-VRF-linked L2VNI swaps, and decomposable mixed edits ordered as
  deletes -> redefines -> `ip_vrf` relinks -> adds. Unsupported dependency
  cycles fail closed without advancing the committed generation; a later
  primitive convergence failure stops after any earlier generations that
  already committed. Unrestored or unacknowledged effects pin the coordinator
  and increment `evpn_runtime_decomposed_fail_stops_total`; fully compensated
  steps preserve the prior committed model. SIGHUP fences a partial sequence
  even when the failing step was compensated.
  Restart to change an IP-VRF's L3VNI, device or table, or to add, remove
  or remap a VLAN-to-VNI binding on a startup-managed SVD. For a binding
  change, SIGHUP keeps the whole committed EVPN model and reports the
  affected mappings. `ApplyEvpnRuntime` refuses even a validation-only request.
- **`esi = "auto-lacp"` readiness is polled.**
  The bond's LACP partner is read every two seconds, so a partner change
  takes up to that long to re-originate the segment. `rbgp evpn es list`
  shows only applied segments; a NotReady segment's reason is in the
  `evpn_es_auto_esi_state` gauge, the `rbgp doctor` check
  `evpn.es.<interface>.auto_esi`, and the log. `reconverge_failed` means
  applying a change failed and is being retried; until it succeeds, the
  previous ESI binding and its routes may still be originated.
  While NotReady, local MACs on the segment's VNIs are advertised without an
  ESI. Type 2 (STP) derivation is not implemented. See
  [Auto-derived ESI](configuration.md#auto-derived-esi-lacp-type-1).
- **VLAN-aware bundle members remain single-homed.** A
  [`vlan_aware_bundle` row](configuration.md#vlan-aware-bundle-members)
  originates and imports Type 2 and Type 3 routes under its own Ethernet
  Tag. An `ip_vrf` binding is allowed only with the IP-VRF's
  `overlay_index_mode = "interface_less"`, using tag-zero Type 5 routes and
  a separate L3VNI. Linux SVI/VRF attachment remains operator-provisioned.
  Bundle members cannot join an Ethernet Segment, use locally assigned
  VNIs, or resolve incoming GW-IP or ESI overlay-index routes. A multi-homed
  Type 2 or an EAD-per-EVI route for a member is not programmed and is counted
  as `multihoming_unsupported`; a
  route under another tag counts as `ethernet_tag_mismatch`, and one whose
  route target and tag select a member under another VNI counts as
  `vni_mismatch`. These appear in `evpn_l2_remote_route_drops` and in the
  instance's `remote-route-drops` in `rbgp evpn instances`. A Type 5 route
  with a non-zero Ethernet Tag is not imported and is counted as
  `non_zero_ethernet_tag` in `evpn_ip_vrf_remote_prefix_drops`. Reflection of
  all these routes is unaffected. M118 qualifies decoded wire fields and local
  receive programming against GoBGP; the
  [M119 local receipt](../artifacts/interop/m119-evpn-bundle-vtep-20261010T124729Z/README.md)
  qualifies SR Linux 25.10.1 import, per-tag forwarding with fresh ARP, and
  withdrawal/restore isolation in a two-VTEP L2 fixture. The
  [M120 local receipt](../artifacts/interop/m120-evpn-bundle-irb-20261011T045852Z/README.md)
  qualifies member IRB against pinned SR Linux 25.10.1-399 with
  operator-provisioned SVIs, VRF attachments and L3 VXLAN devices.
  These local receipts do not establish hosted vendor qualification or scale
  results. EVPN VTEP behavior remains alpha. See
  [ADR-0092](../adr/0092-evpn-vlan-aware-bundle-service.md).
- **EVPN L3 write timeout pauses all EVPN L3 programming.** Each kernel reply
  to an EVPN L3 or nexthop write waits at most 2 seconds. An unanswered L3
  route, neighbor, or Router MAC write holds all EVPN L3 changes (L2 continues)
  until the write's state is settled, and after two dump intervals the optional
  `/dp-readyz` probe returns HTTP 503. Check the daemon log for
  `L3 write unanswered; holding all L3 changes` and verify kernel netlink
  health.
- **EVPN port-wide BUM flooding conflicts on shared VLAN-aware trunks.**
  Linux enables or suppresses BUM flooding on a whole bridge port rather than
  per VLAN. If two EVPN services on one trunk need different actions, the port
  stays flooded (so the CE can receive duplicate BUM frames) and
  `rbgp evpn instances` marks the service that should not flood `not-ready`
  with a reason starting with `BUM:`. On a suppressed port named as an
  Ethernet Segment `interface`, non-EVPN VLANs (such as VLAN 1) also lose
  flooded frames. Separate conflicting services or non-EVPN VLANs onto
  different bridge ports.
- **EVPN Type 5 VTEP dataplane limits.** Type 5 routes carrying an ESI overlay
  index (RFC 9136 §4.3) are not imported into `[[evpn_ip_vrfs]]` (dropped as
  `unsupported_esi_overlay_index`, still reflected in the RIB). Multiple Type 5
  routes for one prefix with different Route Distinguishers install only one
  next hop (no cross-RD ECMP). A Type 5 Router MAC moving to another single
  VTEP waits while another program holds a foreign neighbor entry naming that
  MAC (up to the 500 s adoption reap deferral after restart); remove the
  foreign neighbor entry to clear the wait.
- **Family scope is still limited.** MP-BGP supports AFI/SAFI negotiation,
  but rustbgpd currently implements IPv4/IPv6 unicast (AFI 1/2, SAFI 1),
  IPv4/IPv6 FlowSpec (AFI 1/2, SAFI 133), controller-originated VPN
  FlowSpec (AFI 1/2, SAFI 134), L2VPN/EVPN (AFI 25, SAFI
  70) RR-mode forwarding (ADR-0050, RFC 7432), BGP-LS / BGP-LS VPN
  (AFI 16388, SAFI 71/72) receive + reflection + API export (ADR-0077,
  RFC 9552; local topology production remains deferred), and VPNv4/VPNv6
  (AFI 1/2, SAFI 128) route-reflection (RFC 4364 / RFC 4659 —
  RR/controller-feed only, with Add-Path per RFC 7911; no VRF import or
  MPLS FIB install). Use a single label for reflection. rustbgpd stores
  multi-label VPN routes but withholds them from every peer, even without
  RT-Constrain. A multi-label replacement withdraws the previously
  advertised single-label copy. The reflector also supports
  RT-Constrain (AFI 1, SAFI 132) per RFC 4684 (strict per-peer VPN and
  EVPN reflection filtering with self-originated default membership,
  §3.2(i) local-AS client `ORIGINATOR_ID` and local-session next-hop
  rewriting, and the §6 End-of-RIB hold for VPN and EVPN, capped at
  60 seconds; §3.2(ii) non-client attribute-swap, eBGP RTC subtleties,
  and Add-Path remain deferred — see the ADR-0077 amendment). IPv4/IPv6 labeled-unicast
  (AFI 1/2, SAFI 4) per RFC 8277 is implemented RR-only — the label value
  and next hop are preserved, reserved label bits are cleared, and there
  is no label allocation, rewrite, or MPLS FIB install; a
  multi-label stack is stored but withheld from every peer, since
  rustbgpd does not advertise the Multiple Labels Capability
  ([RFC notes](rfc-notes.md#rfc-8277--label-stacks-on-labeled-unicast-and-vpn-routes)).
  Add-Path supports labeled unicast, VPNv4/v6 and ordinary IPv4/IPv6
  unicast, not BGP-LS, RT-Constrain, EVPN or FlowSpec. M79 is the GoBGP
  real-peer receipt (single-label reflection incl. a v6 next-hop over a
  v4 session, multi-label stack stored and withheld, relabel implicit
  replace, label-stack withdraw with zero session flap, GR window + EoR
  sweep). GR/LLGR stale
  preservation now covers all of these RR
  families (RFC 4724 helper retention + RFC 9494 two-phase LLGR, M77
  receipt), and the pre-existing unicast/FlowSpec/EVPN paths implement
  the same RFC-strict consecutive-restart deletion, End-of-RIB sweep
  of non-readvertised stale routes (RFC 4724 §4.1 / RFC 9494 §4.2), and
  the RFC 9494 §4.3 export restriction (LLGR-stale routes are withheld
  from eBGP peers that didn't advertise the LLGR capability; non-LLGR
  iBGP peers receive them per the §4.6 intra-AS exception with NO_EXPORT
  and LOCAL_PREF 0, LLGR_STALE community intact). IPv4/IPv6 VPN FlowSpec
  (AFI 1/2, SAFI 134) is opt-in controller origination only (ADR-0146):
  received VPN FlowSpec rules are decoded, counted, and discarded, never
  stored or reflected. Other families are not implemented.
- **Graceful Restart: no kernel forwarding-state preservation.** RFC 4724 is
  implemented as helper (receiving speaker) plus minimal restarting speaker
  (`R=1` after coordinated restart via marker file, ADR-0040). However,
  `forwarding_preserved` stays false for families with configured kernel
  installers because rustbgpd does not verify that kernel forwarding state
  survived the restart. Control-plane-only families advertise F=1 under the
  [role rules](rfc-notes.md#3--graceful-restart-capability).
  ADR-0061 FIB programming is opt-in and scoped; crash recovery re-owns only
  exact-match rows recorded in `fib-owned.json` (see the ADR-0061 entry
  above), and other crash-left rows are reported as foreign rather than
  adopted.
- **Graceful Restart: the restart-window gates do not wait for a family
  added during the window.** After a planned restart, selection-deferral
  waiters and End-of-RIB grace holds cover only the families configured at
  startup. A family added to a roster neighbor by a reload inside the restart
  window is selected and advertised at once when no gate exists for it, and
  its End-of-RIB may precede the peer's; when another neighbor's gate for it is
  active, the gate holds it but releases without the added peer's
  End-of-RIB. The peer did
  not have that family before the restart, so nothing stale is lost; the cost
  is transient churn. Make family edits after the
  [restart window](configuration.md#planned-restart-window) if that matters. See
  [operations](operations.md#graceful-restart) and the
  [ADR-0040 update](../adr/0040-gr-restarting-speaker.md#update-2026-12-07).
- **Route Refresh cannot be disabled.** rustbgpd always advertises
  capability 2. A peer can request a refresh for a negotiated family even
  if it did not advertise that capability. To request a refresh from the
  peer, rustbgpd requires the peer to have advertised it.
- **A peer that repeats Begin-of-RIB-Refresh can still cost a whole-table
  read.** Without an End-of-RIB-Refresh between them, a repeated marker costs
  only the routes announced since the previous one, up to 1,024 per family,
  repeats included. After more, the next marker reads all of the peer's routes
  in that family again. Like the read at the first marker, this is one step of
  the RIB, not divided into pages.
- **RTR over TLS or SSH is not supported.** RPKI cache (RTR) sessions are
  authenticated at the TCP layer only: per-cache `md5_password` (RFC 2385)
  or `tcp_ao` (RFC 5925) installed before connect. TCP-AO on RTR sockets is
  startup-only — the live successor installation, selection, and
  deprecated-key deletion that BGP neighbor keyrings get on SIGHUP does not
  apply; `[rpki]` changes require a restart. Encrypted RTR transports
  (RFC 8210 §9 TLS/SSH) are not implemented; tunnel the session for
  confidentiality.
- **Non-negotiated Add-Path NLRI is not detected.** If a peer violates
  negotiation and sends Add-Path-encoded NLRI for a family where Add-Path
  was not negotiated, the wire format is ambiguous — the 4-byte path ID
  can be misparsed as normal NLRI prefix encoding. Compliant peers will
  never do this. Check Add-Path negotiation in both directions for the
  affected family and correct the sender.
- **FlowSpec component types depend on the address family.** Use types
  1–12 for IPv4. IPv6 also accepts type 13 (Flow Label). A controller
  that submits an unsupported type gets `INVALID_ARGUMENT`. On the wire,
  an unknown type makes the rule malformed (RFC 8955 §4.2). Only the rule
  carries a length, so the decoder cannot skip to the next component.
  Dropping the constraint could widen the match. An unknown component
  in `MP_REACH_NLRI` resets the session. Check both peers' support before
  sending a new type.
- **A FlowSpec NLRI payload cannot exceed 4095 bytes.** The controller
  API rejects a longer rule with `INVALID_ARGUMENT` on add or delete.
  Check the encoded size, not the length of the request text. See the
  [component limits](api.md#withdraw-a-flowspec-rule).
- **MRT `originated_time` silently clamps to `u32::MAX`.** The MRT
  `TABLE_DUMP_V2` encoder clamps `originated_time` to `u32::MAX`
  instead of returning an error when the timestamp exceeds the 32-bit
  range. Correct per RFC 6396 wire format (field is 4 bytes) but will
  lose precision after 2106.
- **FlowSpec `encode_numeric_ops()` and `encode_bitmask_ops()` compute
  `end_of_list` from position and clear the first operator's `and_bit`.**
  Both encoders set `end_of_list` only on the last element (discarding
  non-canonical `end_of_list` flags on caller-constructed structs) and clear
  `and_bit` on index 0 per RFC 8955 §4.2.1.1 (which the decoders also clear
  on decode). This is safe for all normal use, but a decode→encode cycle
  normalizes a non-canonical leading `and_bit` rather than preserving it
  verbatim.
