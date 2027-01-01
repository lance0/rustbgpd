# ADR-0079: Kernel-state crash-restart reconciliation via adoption sweeps

**Status:** Accepted
**Date:** 2026-06-10

> **Implementation note:** The general unicast FIB now records the installed
> route protocol (default 186) with the next hops. Protocol alone does not
> prove ownership. See [running beside zebra](../how-to/deployment.md#running-unicast-bgp-beside-frr-zebra).
> The marker-based sweeps below have not changed.

## Context

rustbgpd programs four kinds of Linux kernel state: unicast FIB routes
(ADR-0061/0066), RFC 7999 blackhole discard routes, EVPN L2 state
(single-dst FDB entries and ADR-0059 nexthop-group/FDB rows), and EVPN
symmetric-IRB L3 state (VRF routes, permanent neighbors, L3VXLAN FDB).
The unicast FIB and BLACKHOLE reconciler now survive an **unclean** restart
through private exact-value receipts. The remaining EVPN slices use kernel
markers and startup sweeps. Before these implementations, a crash could leave:

- a blackhole route installed for a since-ended attack keeps discarding
  the victim's traffic forever, invisible to every status surface, and
  the preflight rejects re-owning the still-desired row as
  `foreign_route_exists`;
- an L3 tenant route whose Type 5 was withdrawn while the daemon was
  down keeps steering traffic into a dead VXLAN tunnel;
- single-dst `extern_learn` FDB rows for moved/withdrawn MACs persist
  (the kernel deliberately never ages or flushes them — that is what
  `extern_learn` is for).

The kernel guarantees the *survival* of this state, not its cleanup:
`rtm_protocol` values ≥ `RTPROT_STATIC` are userspace ownership tags the
kernel ignores; `NDA_PROTOCOL` is the same convention for FDB/neigh;
`NTF_EXT_LEARNED` entries are exempt from GC (with one exception —
carrier-down flushes ext-learned *neighbor* entries, so state can also
go missing while the daemon is dead, not just stale).

Prior art (source-verified): both mature implementations reconcile by
**startup adoption sweep, not persisted files**. FRR zebra flags
kernel routes whose proto is in its set as self-routes at the startup
dump, keeps them forwarding, and `rib_sweep_table` reaps whatever no
client re-claimed — immediately by default, or after a deferral window
(`-K`, default 500 s) with a per-object "refreshed since startup"
exemption; its client-GR layer sweeps per-client on an explicit
update-complete signal. FRR extended exactly this pattern to EVPN
FDB/neigh in January 2026 (PR #19778), keyed on
`NTF_EXT_LEARNED + NDA_PROTOCOL`. BIRD's kernel protocol scans and
prunes own-proto (`RTPROT_BIRD`) routes, and gates the first prune on
initial-feed completion (`p->ready`) — convergence-gated reaping. Our unicast
FIB and BLACKHOLE JSON receipts are outliers; a
file has a structural blind spot a sweep does not: it can only describe
what the daemon last knew, so it drifts when the kernel itself mutates
(carrier-down neigh flush) and it quarantine-freezes on any signature
mismatch.

## Decision

**Crash-restart reconciliation uses the narrowest available ownership proof.**
EVPN uses startup marker sweeps with deferred reaping. BLACKHOLE rows require
both the kernel marker and the private `blackhole-owned.json` exact-prefix
receipt; marker identity alone is not authority.

Per subsystem, the ownership discriminator (all already written by our
install paths today):

| State | Marker | Status |
|---|---|---|
| Blackhole discard routes | Receipt prefix + `RTPROT_BGP` + `RTN_BLACKHOLE` (table main) | Implemented |
| EVPN L3 VRF routes | `RTPROT_BGP` + onlink, in a configured `[[evpn_ip_vrfs]]` `table_id` | Implemented |
| EVPN L3 neighbors | `NUD_PERMANENT` + `NTF_EXT_LEARNED` on managed L3VXLAN devices | Implemented |
| EVPN FDB (single-dst + L3VXLAN) | `extern_learn` on managed VXLAN devices (non-NHG; NHG-tagged rows already have the ADR-0059 drift sweep) | Implemented |

Sweep semantics, shared across subsystems:

1. **Adopt at startup**: dump kernel state, recognize authorized markers, treat
   matching objects as owned — they keep forwarding and they no longer
   block re-installation as "foreign".
2. **Re-claim is implicit**: the daemon re-installing the same identity
   refreshes/replaces the adopted object (FRR's uptime-exemption
   equivalent: anything re-claimed after startup is exempt from reaping).
3. **Reap only after reconvergence**: the sweep that removes
   adopted-but-unclaimed objects fires when the owning subsystem reaches
   its converged-intent point (the BIRD `p->ready` analog — e.g. the
   blackhole reconciler's first full desired-set pass; the EVPN actors'
   first committed intent publication), with a bounded deadline as
   backstop. Reaping at startup before BGP reconverges is the known
   traffic-gap failure mode and is explicitly not the default.
4. **Idempotent under repeated crash**: a second crash inside the deferral
   window re-adopts harmlessly. BLACKHOLE pending authority remains in its
   receipt until successful durable release and kernel removal.
5. **Handle missing as well as stale**: reconciliation must also
   re-install owned objects the kernel lost while the daemon was down
   (carrier-down neigh flush) — which the level-triggered reconcilers
   already do once ownership is adopted rather than refused.

For the EVPN L3 sweep specifically, re-claim required no diff change at
all: `compute_l3_diff` is purely desired-vs-owned and every L3 add
(`ip route replace`, neighbor replace, FDB replace) applies with
netlink replace semantics, so after a crash the empty owned state makes
the diff re-emit installs for everything still desired and the
re-install over the leftover row *is* the claim. The L3 reap also
orders its removals most-dependent first — routes before the neighbor
and L3VXLAN FDB resolution rows their forwarding depends on (the
inverse of the install pipeline's resolution-before-route ordering) —
so an unclaimed route never briefly forwards through torn-down
resolution state mid-reap.

The **unicast FIB keeps its persisted owned-state file** — it ships, it
works, and its value-match adoption discipline is stricter than a proto
sweep. Two refinements are folded into this decision: the owned-state
signature comparison becomes per-table and set-based — shipped:
previously any `[[fib_tables]]` edit across an unclean restart, even
stanza reordering, quarantined the whole file and froze stale routes
as `foreign_route_exists`; now only the edited or removed table's
routes drop out of ownership on offline edits (with a `.stale` evidence
copy preserved beside the still-live file), whereas after a runtime
table change a table unique to one recorded generation and absent from
the restarted config is withdrawn when its recorded value still matches
the kernel — and convergence of the unicast path onto the sweep model is
left as a future simplification, not a requirement.

### Operational hazards recorded (not solved here)

- **`RTPROT_BGP` is contested.** FRR zebra's `is_selfroute()` claims
  proto 186 as its own: a co-resident zebra will adopt and sweep
  rustbgpd's routes (immediately, in zebra's default mode). Likewise an
  operator's `ip route add ... proto bgp` is not BLACKHOLE authority without
  the private receipt. Replacing an exact receipted prefix with the same marker
  remains indistinguishable. Our configured-table+metric discipline scopes unicast
  FIB ownership; configured VRF table/device/onlink shape scopes EVPN L3
  ownership. Co-residency with another proto-186 daemon is unsupported
  and now documented as such.
- **`extern_learn` is likewise contested on the FDB side.** The FDB
  sweep's current discriminator is `extern_learn` on a VNI in our
  configured instance table — rows on unmanaged VNIs are never adopted
  or reaped — and the `NDA_PROTOCOL` ownership stamp (FRR's January 2026
  model) shipped as ADR-0082: required at L3 *neighbor* adoption
  (strict since the post-v0.38.0 flip; the
  `RUSTBGPD_EVPN_ADOPTION_ACCEPT_LEGACY` stamp-or-legacy escape hatch
  for skip-version upgrades was removed once the migration window
  closed — setting it now hard-errors at boot), prefer-mode on FDB
  until mainline kernels store the attribute for AF_BRIDGE rows.
- **systemd-networkd reaps "foreign" state** (`ManageForeignRoutes`,
  `ManageForeignNextHops` default to yes and have deleted other daemons'
  NHGs in the wild). Deployment docs must require `ManageForeign*=no`
  on rustbgpd hosts.
- **NHG reap cascades**: deleting one group can invalidate dependents
  mid-iteration; the existing ADR-0059 sweep's restart-after-delete
  discipline carries over to any new NHG-adjacent reaping.

## Consequences

- A crashed daemon no longer leaves permanent invisible kernel state:
  the scariest case (blackhole discarding production traffic with zero
  observability) becomes a bounded window ending at the
  post-reconvergence sweep.
- Sweeps add a startup kernel dump per subsystem — cheap, and the
  blackhole reconciler's presence checks are batched into one dump per
  pass at the same time (replacing today's one full-table dump per
  candidate per pass).
- Ship order: blackhole first (smallest surface, worst failure mode),
  then single-dst FDB (extends the existing drift sweep), then L3
  (largest). Each slice needs a kill-and-restart test proving
  stale-state reaping and still-desired re-adoption. All three slices
  have shipped. The FDB slice is proven by the M60 containerlab job
  (`test-m60-evpn-adoption-sweep.sh`, hosted `kernel-dataplane` CI):
  SIGKILL with the netns surviving, one MAC withdrawn while the
  daemon is down, restart with a short deferral via
  `RUSTBGPD_EVPN_ADOPTION_REAP_DEFERRAL_SECS` — still-desired row
  held continuously, unclaimed row reaped, foreign rows untouched.
  The L3 slice is proven the same way by the M61 containerlab job
  (`test-m61-evpn-l3-adoption-sweep.sh`, same workflow): two
  FRR-originated Type 5 prefixes over the M48 symmetric-IRB
  topology, one withdrawn while the daemon is down — the surviving
  VRF route plus the shared L3 neighbor / L3VXLAN FDB resolution
  rows held continuously, the unclaimed route reaped, foreign
  `proto static` route and non-`extern_learn` neighbor rows
  untouched, all six `evpn_l3_*` counters asserted. The blackhole
  slice is proven by the M62 containerlab job
  (`test-m62-blackhole-adoption-sweep.sh`, same workflow): two
  FRR-tagged RFC 7999 host routes installed as kernel discards over
  the M41 topology, one withdrawn while the daemon is down — the
  surviving discard held continuously, the unclaimed row surfaced as
  `adopted_pending_reap` then reaped after the deferral (shortened
  via `RUSTBGPD_BLACKHOLE_ADOPTION_REAP_DEFERRAL_SECS`). Receipt A+B, both
  unreceipted `proto bgp` and `proto static` negatives, exact adopted/reaped
  counters 2/1, and final receipt A are asserted.
- The per-table set-based unicast signature ends the
  quarantine-freeze-on-edit class without weakening the value-match
  adoption rule.

## Amendment (2026-12-12): adoption repeats until the cleanup deadline

Rule 1 adopted the EVPN rows from one kernel dump per process lifetime. Linux
can leave live rows out of a dump without reporting it, for example while
bridge ports come and go. A row that this one dump left out was never adopted
and stayed in the kernel for good. Reading again at once is not enough,
because two dumps in a row can leave out the same rows.

The single-destination, peer-sync and flood rows and the L3 rows are now
adopted in every reconcile pass until the cleanup deadline. The first adoption
sets the deadline, and later ones do not move it. Nothing is adopted after it,
so a row that every one of these dumps leaves out still stays.

This widens an existing limit. If another program writes a row with our marker
on a device or in a table that we manage, at any time before the deadline, the
daemon adopts the row and removes it at the deadline unless a route wants it.
Before, this applied only to rows that existed at startup. It includes MACs
that bridge hardware reports with `extern_learn` on a local port. A key at
which the daemon has already given up a row in this lifetime is left alone.
That includes a write whose reply was lost and at whose key another row stands
afterwards.
