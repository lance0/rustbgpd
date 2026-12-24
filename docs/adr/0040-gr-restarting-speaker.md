# ADR-0040: Graceful Restart — Minimal Restarting Speaker Mode

**Status:** Accepted
**Date:** 2026-03-04

## Context

rustbgpd already implements Graceful Restart helper mode (ADR-0024), so it
can preserve a restarting peer's routes. That still leaves a production gap:
when **rustbgpd itself** restarts, peers immediately withdraw its routes
unless we advertise restarting-speaker state (`R=1`) in our next OPEN.

The codebase does **not** own or verify the complete forwarding plane:

1. Opt-in unicast FIB integration exists, but it does not cover or prove the
   complete forwarding plane across every advertised family.
2. An optional shutdown checkpoint may persist eligible post-import-policy
   Adj-RIB-In views, but startup does not restore or adopt them (ADR-0104).
3. There is no crash-safe journal.

So a full RFC 4724 “forwarding state preserved” implementation would be
misleading today.

## Decision

Implement an honest restarting-speaker mode:

1. On coordinated daemon shutdown, rustbgpd writes a small restart marker
   file under `global.runtime_state_dir`.
2. On the next startup, if the marker is still valid, static peers restored
   from config advertise Graceful Restart with:
   - `restart_state = true`
   - `forwarding_preserved = false` for all families
3. The restart window is process-wide and expires at:
   - `now + max(gr_restart_time)` across GR-enabled static neighbors
   Marker v3 records this deadline against Linux `CLOCK_BOOTTIME`, together
   with the boot ID and current time-namespace identity/offset needed to
   prove that the next process is reading the same clock domain. It also
   retains a wall-clock deadline as a bounded compatibility fallback.
4. Dynamic peers added later via gRPC do **not** participate in that window.
5. Once the window expires, subsequent reconnects revert to normal
   `restart_state = false`.
6. On a marker-backed startup, freeze the complete GR-enabled static-peer
   roster before any session starts. Route selection is deferred separately
   for every locally supported family while a roster peer is still awaiting a
   session or its initial End-of-RIB. A family remains under a convergence/EoR
   hold until all roster peers are either:
   - bound to a current session that sends that family's End-of-RIB;
   - excluded because its OPEN omitted GR/the family or carried Restart State;
   - a collision-failback survivor whose post-failback enhanced refresh reaches
     its associated EoRR;
   - or the marker-bounded `Selection_Deferral_Timer` expires.
7. Adj-RIB-In continues ingesting while route selection is deferred. If only
   an `awaiting_refresh` collision survivor remains, rustbgpd stages the current
   Loc-RIB and permits route payloads, while route-refresh responses and EoR
   remain held. Ordinary release selects deferred route identities
   (withdrawals included) before EoR; the timer fallback recomputes an already
   staged collision-failback family before releasing its EoR.
8. Waiters are transport-generation stamped. An ordinary replacement re-arms
   its frozen roster entry, and an EoR from a predecessor or collision loser
   cannot release the gate. If collision resolution instead fails the
   registration back to the exact nonzero, unambiguous surviving session, that
   survivor enters `awaiting_refresh`: its EoR may already have been discarded
   while it was superseded, so an ordinary EoR cannot release it. Once the
   ordinary waiters finish, rustbgpd stages the complete current Loc-RIB but
   withholds downstream EoR and route-refresh responses. A post-failback BoRR
   arms the survivor waiter; only the matching peer EoRR declares convergence
   and releases the held markers. A local refresh timeout sweeps refresh-stale
   routes but is not peer completion. Peers without Enhanced Route Refresh use
   the original `Selection_Deferral_Timer` as the bounded fallback. Every other
   real waiter continues to gate the family.

This mode helps peers retain our routes briefly during a planned restart,
but makes **no claim** that rustbgpd preserved dataplane continuity.

ADR-0104 extends coordinated shutdown with an optional generation-bound
checkpoint publication. It deliberately does not change the startup behavior
or the `forwarding_preserved = false` contract defined here.

Marker v1 is wall-only and generationless; v2 is wall-only and
generation-bound; v3 carries a complete boottime clock domain and permits an
optional checkpoint generation. On Linux, coordinated shutdown publishes v3
when the complete domain can be sampled and represented. Sampling, checked
arithmetic, or serialization-domain failure publishes a complete v1/v2 marker
instead. Startup uses boottime only when the boot ID, current time-namespace
device/inode, and signed seconds plus nanoseconds offset all match. Legacy
markers, a missing live sample, or any mismatch use the wall deadline, always
clamped to the current configured maximum. Equal or past deadlines are
expired. After that one-time resolution the live timer remains process-local
`Instant` time; this decision does not claim suspend-inclusive behavior while
the new daemon is running.

## Consequences

- Planned restarts are less disruptive for operators running rustbgpd as a
  router or route server.
- The implementation is honest: peers see `R=1`, but never
  `forwarding_preserved = true`.
- Crashes and `SIGKILL` still behave like cold starts because no marker is
  written.
- `global.runtime_state_dir` creates a small, reusable home for future
  daemon-owned runtime state.
- This does **not** replace the helper-mode state machine in ADR-0024; it
  complements it.
- The current `Selection_Deferral_Timer` upper bound is the remaining
  coordinated-restart marker lifetime, derived from the maximum effective
  `gr_restart_time` across resolved static peers. This reuses the existing
  configurable planned-restart window rather than introducing a second
  startup-only duration knob.
- `rbgp neighbor <peer>` and its JSON output expose per-family active/released
  state, the queried peer's stamped waiter state, blocking waiter count,
  remaining time, and release reason. Prometheus exposes the same family gate
  and waiter gauges plus bounded release-reason and timeout counters.

## Update (2026-12-07)

Known limit of the frozen roster in Decision item 6: the per-family
selection-deferral gates and End-of-RIB grace holds are built once, at
startup, from the families each roster peer has configured at that moment.
A reload (SIGHUP, config transaction or gRPC) that adds a family to a roster
peer inside the restart window keeps the peer in the roster but makes it no
waiter for the new family and gives it no End-of-RIB grace hold there. If no
gate exists for that family, it is selected and advertised at once, and
rustbgpd's End-of-RIB for it can reach the peer before the peer's own
End-of-RIB. If another roster peer's gate for that family is active, the
gate's family-wide hold still applies to the added peer, but the gate does not
wait for it and can release before its End-of-RIB arrives.

This is accepted rather than fixed. The peer did not negotiate the family
with rustbgpd before the restart, so it holds no stale routes from us in that
family to lose; the effect is the transient churn of an ordinary new-family
bring-up. Operators who want the family converged under the gate make the
edit after the restart window closes (after the largest `gr_restart_time`
among planned-restart neighbors). The text above is kept as the original
decision.

## Update (2026-12-22)

End-of-RIB now waits for configured neighbors that have not returned. The
[startup selection amendment](0141-injection-owner-lease.md#amendment-wait-for-re-established-gr-peers-2026-10-27)
made the gate in Decision item 6 ignore a roster peer without a session, so a
helper that reconnected first got End-of-RIB before the source of its routes
was back and removed them (RFC 4724 §4.2). In a route-reflector lab with
FRR 10.7.1 and GoBGP 4.11.0 helpers and 400,000 routes, a source that returned
one second late left the helpers without its routes for 1.2 to 3.0 seconds.

After a marker-backed startup, End-of-RIB for a family toward helpers is held
until each GR-enabled static or interface-only neighbor without
`admin_down` has sent its own End-of-RIB, or is excluded as in item 6.
A neighbor without a session is waited for until 30 seconds after process
start, one with a session until the marker deadline. Selection, route payloads
and withdrawals are not held, nor is End-of-RIB toward a peer with Restart
State or for RT-Constrain. The 30 seconds are fixed, not a setting.

The accepted cost: when a configured neighbor does not return, a route that
was withdrawn during the outage, or that export policy now denies, stays at
the helpers for up to 30 seconds after the start instead of about one. Waiting
in the selection gate instead was rejected, because one absent neighbor would
again delay every route of the family.

## Update (2026-12-24)

The marker lifetime in Decision item 3, `now + max(gr_restart_time)`, did not
count long-lived graceful restart (RFC 9494), which keeps our routes at the
neighbors for `gr_restart_time + llgr_stale_time`. A longer stop started cold.
In a lab with FRR 10.7.1, `gr_restart_time = 10`, `llgr_stale_time = 120` and
a 15-second stop, End-of-RIB went out after 0.55 seconds and removed the
routes of a source that returned 10 seconds after the start.

The one value is now two, both over the same neighbors as before:

- The marker expires after the largest `gr_restart_time + llgr_stale_time` of
  one neighbor.
- After the start, the restart window lasts for the rest of that lifetime, but
  at most the largest `gr_restart_time`. A neighbor with `llgr_stale_time`
  counts with at least 30 seconds, the fixed limit for a neighbor that has not
  returned. The window bounds Restart State, selection deferral, the
  End-of-RIB waits and the marker file, so a long `llgr_stale_time` never
  lengthens any of them beyond those 30 seconds.

A start does not use up the marker. It stays until the window ends, so a crash
or a failed start before that is followed by another planned restart. This is
the earlier behavior, and it fits RFC 9494 §4.2: across restarts in a row, a
neighbor keeps the stale routes until its Long-Lived Stale Time ends, and an
early End-of-RIB from a cold start would delete them. The cost is one bounded
window per start.

Restart State is set in the long-lived phase too. RFC 4724 §4.1 requires it of
a speaker that has restarted, and RFC 9494 does not change that. It also tells
the neighbor not to wait for our End-of-RIB, so the two cannot wait for each
other.

The marker format is unchanged. An older daemon caps the rest of a longer
marker at its largest `gr_restart_time`, so a downgrade needs no step. Without
`llgr_stale_time` both values equal the old one.
