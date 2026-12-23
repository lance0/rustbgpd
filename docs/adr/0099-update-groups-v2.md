# ADR-0099: Update groups v2 — per-family keying and RT-aware VPN emit

**Status:** Accepted — shipped across #685 (VPN group staging for non-RTC
groups, family-extended key) and #686 (per-member RT filter at emit +
the membership-delta path), closed by the source-flip channel-full fix
and the VPN scale receipt in this slice.
**Date:** 2026-07-03

An [accepted EVPN amendment](#amendment-2026-10-13-evpn-update-groups) follows
the original record. It is not implemented; the original record below describes
the shipped unicast/VPN design.

## Context

ADR-0098 shipped update groups for the unicast RR fanout and left the
other families on the per-peer path. The measured VPN shape at 256
clients repeated the unicast indictment: per-peer `stage_vpn_routes`
was 27.3% of flood CPU plus 40.2% in the per-peer commit (rrharness
vpnflood profile), 18.7 s single-shot convergence, and 8.2 GiB RSS —
a full VPN Adj-RIB-Out per (peer × identity). The v2 design report
(2026-07-03) resolved the four v1 deferrals: per-family keying,
RT-Constrain-filtered VPN, Add-Path send, per-vantage ORR.

## Decisions

1. **One group per peer; the single `GroupKey` gains the groupable
   family dimension.** `sendable_vpnv4`, `sendable_vpnv6`, and
   `rtc_negotiated` (sendable ∋ `(Ipv4, RtConstrain)`) join the key —
   there is NO per-(peer-set × family) membership. Dirty is per-peer
   (a `try_send` failure dirties every family at once), so split
   memberships would still need one coordinated resync spanning both
   groups; the single key reuses every v1 lifecycle seam (regroup
   baselines, tombstones, extra withdraws, gauges) unchanged. Group
   count scales with distinct family-mix configs, never with peer
   count. Sendable families are fixed at OPEN, so the new key
   components add no regroup triggers. VPN staged entries live in the
   VPN maps of the `AdjRibOut` substrate the group table already owns
   (`path_id` 0 only). Labeled-unicast, EVPN, FlowSpec, BGP-LS, and
   RTC's own SAFI-132 table stay per-peer verbatim (RTC's table is
   tiny; no receipt would justify grouping it).

2. **The RT filter is a per-member emit-time filter — not in the key,
   not a disqualifier.** In the key (option a), a PE fleet with
   distinct RT sets would shatter to one group per peer — exactly the
   pre-arc shape. As a disqualifier (option c), the flagship workload
   would be exempted. Option (b) is sound because `pass_m(route)` =
   no filter ∨ `Φ_m.matches_any(route.extended_communities())` is a
   **pure function of route content and the member's current
   membership** — never per-member history — so it composes with the
   group-level equality baseline. Filter *presence* is group-uniform
   (`rtc_negotiated` is in the key); Φ itself never enters the key.
   `RtcMembership::matches_any` (the 96-bit covering-prefix core) is
   REUSED at every seam — there is no second implementation of RTC
   matching semantics to drift.

3. **The Φ emit matrix and its invariant.** The VPN delta carries the
   full displaced route (`old`), not just its source — the RT decision
   on the displaced entry needs its extended communities. Per member:
   `had` = old exists ∧ old.peer ≠ m ∧ pass_m(old); `gets` = new
   exists ∧ new.peer ≠ m ∧ pass_m(new); emit `gets` → announce,
   `had ∧ ¬gets` → withdraw, else skip. The load-bearing invariant:
   **adv(m) = { e ∈ group VPN table : e.peer ≠ m ∧ pass_m(e) } under
   m's CURRENT Φ.** Staging emit preserves it when the table changes
   with Φ fixed; the membership-delta path restores it when Φ changes
   with the table fixed; the single-task manager never interleaves the
   two mid-pass. An oracle invariant checker recomputes adv(m) from
   manager state after every scenario step.

4. **Φ changes take a membership-delta path, not a restage.** Every
   `peer_rt_membership` mutation routes through ONE function
   (`set_rt_membership` — design risk 1). A changed Φ on a live
   VPN-grouped member triggers one walk of the group VPN table —
   old-Φ vs new-Φ per entry — emitting the member-scoped minimal
   RFC 4684 wire delta with ZERO policy evaluations and the table
   untouched (the table is a pure function of (Loc-RIB, group key); Φ
   is member state and cannot touch it by construction). This is
   wire-equivalent to the per-peer dirty restage and strictly cheaper.
   Ungrouped and non-VPN-grouped peers keep the per-peer restage.

## Verdicts on the remaining v1 deferrals

5. **Add-Path send: stays disqualified — per-member correction is
   unsound without per-member state.** The "skip own + stage N+1"
   emit was analyzed hard; where it breaks (design §3, recorded here
   so a v3 knows the bar):

   1. *Path-id assignment is a per-member rank sequence, not a shared
      one.* Per-peer assigns outbound `path_id = 1..=N` over its own
      filtered candidate list. A member whose own candidate holds
      shared rank k either (a) emits ids `{1..N+1}∖{k}` — a hole that
      diverges from the per-peer stream and renumbers *unchanged*
      routes whenever k moves between passes (wire churn the per-peer
      path never produces), or (b) renumbers per member —
      reintroducing the per-member O(deltas) clone cost AND breaking
      the group-table equality baseline (`(key, path_id)`-keyed
      equality at group level no longer corresponds to any member's
      advertised state, so group-level suppression emits wrong member
      deltas). Fixing (b) requires per-member advertised maps —
      deleting the memory win that is the point of grouping.
   2. *Exact withdraws are per-member history.* The "withdraw ids ≥
      next_rank ∪ stale 0" step reads the per-peer rib-out record;
      the group has no per-member id history and id sets differ per
      member. The fallback is over-withdrawing every pass on the hot
      path — a standing wire-parity violation, not the rare
      dirty-resync carve-out.
   3. *Ties are NOT the blocker*: the sort is stable and the
      comparator target-independent (ORR disqualifies), so
      filter-then-sort ≡ sort-then-filter within a pass; tie-order
      drift across passes exists per-peer today and only amplifies
      (1)/(2).
   4. *VPN Add-Path + RTC is categorically unsound for a shared
      list*: the RT gate runs per candidate inside the ranked loop,
      so member ranks depend on Φ_m — no shared ranking exists.
   5. *Benefit is small*: Add-Path send is the RR-mesh case — a
      handful of peers, not the 256/1000-client fanout the receipts
      indict.

   The honest v3 answer is "per-member path-id maps or nothing".

6. **Per-vantage ORR grouping: cut.** Mechanically it rides the
   existing machinery (vantage joins the key; the one member-exception
   — the vantage winner's own source takes second-best, ADR-0095
   Decision 5 — is soundly handled by staging top-2, since single-best
   keeps `path_id = 0` constant). It is cut because the win is bounded
   by peers-per-vantage (small in practice) while adding a second
   staged-table dimension whose memory scales with vantage count.
   **Un-defer trigger:** an operator running many peers per vantage.

## As-built deviations from the design report

- **Targeted heal instead of the blanket failing-Φ withdraw.** The
  design's §2.4 dirty-resync withdraw term ("every table key failing
  ¬pass_m") would put spurious withdraws on clean regroup one-shot
  diffs, which are held to exact-stream parity. Instead the Φ-write
  seam records exactly the keys leaving Φ into the member's
  `pending_extra_withdraws`; the Φ-aware resync retention drops any
  key that re-enters Φ before the resync runs. Same self-healing
  guarantee, exact where the design was blanket.
- **Counter semantics (extends the ADR-0098 carve-out).** The
  membership-delta path bumps permit counters only for newly-passing
  entries (replayed from staged labels); the per-peer restage would
  re-record evals for every still-passing key. Group VPN staging also
  records one eval per key regardless of Φ, where the per-peer path's
  RT gate precedes its policy eval. Totals are aggregates; the oracle
  compares streams and folded state, never counters, for these
  scenarios. Per-member `(vpnv4, vpnv6)` advertised counters — which Φ
  makes non-derivable from group source counts — are maintained
  incrementally at the emit seams, recomputed exact at
  join/resync-complete, and cross-checked by a debug-assert table
  recompute in tests.
- **Channel-full member-scoped withdraws (the slice-1 gap, fixed
  here).** A member-scoped withdraw whose delta still holds a table
  entry — the source-flip arm (member == new source, displaced old
  entry; unicast and VPN) and the VPN RT-mutation-out-of-Φ arm — is
  invisible to group tombstones, which only track table withdrawals.
  Lost to a full outbound channel, it previously stranded a stale
  route on that member until the next covering event. Fixed with the
  existing mechanism: the send-failure seams record the emission's
  member-scoped withdraw keys into that member's
  `pending_extra_withdraws` (`GroupStageOutput::member_scoped_withdraws`,
  `VpnGroupStageOutput::member_scoped_withdraws`); the resync
  retention guard drops any key the member should retain. Two oracle
  scenarios pin it (channel-full forced on exactly a source-flip
  delta, folded-state + invariant assertions; both failed before the
  fix).

## Consequences

Receipts (rrharness, same host, real transport sessions over loopback;
256-client numbers are 3-run medians from the slice PRs, 1000-client
numbers are 3-run medians from the close slice —
`docs/perf/scale-receipt-2026-07.md` has the full tables):

- **Uniform VPN flood (100k VPNv4, no RTC):** 256 clients 18.66 s /
  8227 MiB per-peer → 3.75 s / 492 MiB grouped (~5×, ~17×); 1000
  clients 12.60 s / 625 MiB measured vs ~73 s / ~31 GiB extrapolated
  per-peer (linear model, never measured).
- **Heterogeneous RTC (~10% Φ):** 256 clients 3.21 s / 1481 MiB →
  1.10 s / 482 MiB; 1000 clients 3.92 s / 636 MiB measured vs
  ~12.5 s / ~5.7 GiB extrapolated. Per-peer `stage_vpn_routes` falls
  50% → 3% of samples; the `matches_any` emit walk did not eat the
  win (option-(c) fallback never triggered).
- **Membership flip at scale (1000 clients, 100k staged):** one member
  widening/narrowing its Φ by one RT (1600 routes) emits the
  member-scoped delta fully decoded on that member's wire in ~15 ms /
  ~12 ms — zero policy evaluations, group table untouched.
- The per-member `matches_any` walk is the standing scale risk
  (O(RTs × entries) per member per pass); the upgrade path is a
  sorted-prefix/interval structure over the 96-bit space or
  membership-bucketed payloads, and the option-(c) key change stays
  one line away.
- Metrics are unchanged (membership is still one group per peer);
  `bgp_rib_adj_out_prefixes{afi_safi="vpn"}` for grouped members is
  synthesized from the group table under the member's Φ.

## Amendment (2026-10-13): EVPN update groups

**Status:** Accepted — design only; implementation and qualification are pending.
The amendment replaces the EVPN exclusion in decision 1 and clarifies the
shared parity contract. Other family exclusions and the original dated results
remain unchanged. This changes storage and distribution of existing EVPN routes,
not their support classification: Types 1–5 reflection, Type 6, VTEP, IRB,
multi-homing and Linux dataplane retain their respective contract boundaries.

### Reason to reopen

The [September fanout baseline](../perf/evpn-fanout-2026-09-05.md) measured
hundreds of receivers but did not attribute the cost. A subsequent exploratory
allocation study of revision `8e54da81e`, using release/jemalloc, a daemon-only
cgroup and two receiver counts at fixed route totals, attributed 96% of live
heap to the per-peer EVPN outbound maps. Each occupied hash bucket contains a
64-byte key, a 152-byte route and one control byte. Capacity rounding explained
the different measured slopes, approximately 286 and 383 bytes per delivery.
This is component attribution, not a qualified soak receipt, a production
envelope or a measured encode speedup.

One shared table removes the repeated route bodies and keys for equivalent
receivers. Replacing only the value with an `Arc` would shrink each slot but
retain one table per receiver and repeated policy/encoding work. Choose grouping;
do not first ship that intermediate storage design. Group count, dirty-member
history and encoding subsets determine the remaining cost, so neither a fixed
28 MB result nor a CPU improvement is promised by this amendment.

### A. One registry and one key

Extend the existing `UpdateGroupRegistry`, `GroupKey` and `GroupRibOut`; keep one
group membership per peer spanning its groupable families. Add `sendable_evpn`
for negotiated `(L2Vpn, Evpn)`. Retain all existing key dimensions: effective
export-chain **content**, eBGP target, RR-client status, local role, RFC 1997
interpretation, sendable unicast/VPN families, RTC negotiation, per-client-best
mode and the exact LLGR family set. The global cluster ID remains a shared
reflection input; a change must invalidate affected staging/encoding through
the existing reload and regroup seams.

The member's address and RT membership do not enter the storage key; they select
its view of the table. Router IDs remain metadata for existing reflection
attribute preparation. RD, MAC, ESI and VNI are route data, not group
dimensions. Transport encoding profiles form separate sharing cohorts; unequal
wire forms must never split or corrupt the RIB's desired table.

Keep existing fallback reasons: peer-context-dependent policy, negotiated
Add-Path send, ORR, ORF, conditional advertisements and slow-peer isolation.
Keep mixed EVPN per-client-best peers on the private path: both unicast-only
classifiers and the clean-policy-transition classifier must exclude EVPN until
their respective algorithms explicitly support it. Do not accidentally activate
a unicast runner-up or transition lane by adding just the new key bit.

Group the currently supported EVPN family, including preservation of existing
Type 6 values; do not introduce separate ownership by route type. Add-Path stays
disqualified under decision 5. This amendment adds no EVPN Add-Path capability,
new route type, origination behavior or stable surface.

### B. Export once, preserve the input to RTC

Stage each affected EVPN key once per group using the existing family-specific
gates and export evaluator. Equal chain names are insufficient: the interned
chain content and its effective fallback must agree. A chain matching destination
address, ASN or peer group remains ungrouped even if its content is identical.
Keep current gate order, Type 5 prefix matching, community rules, GR/LLGR behavior
and explicit next-hop policy actions. Group membership changes when these inputs
change; queued envelopes retain their captured profile and generation.

The group entry owns one post-policy route plus shared **pre-policy** RT match
input and source/reflection identity. The current EVPN RTC gate reads the received
route before export policy can add or remove RTs. Filtering the post-policy route
would therefore change behavior. Reuse the existing `RtcMembership::matches_any`
matcher, including Type 4 ES-Import handling; retain the old match input in a
displaced-entry delta, not a lookup into the already changed Loc-RIB.

Equality includes that match input, not just the post-policy bytes. For example,
an RT100-to-RT200 change under a policy that removes both RTs still withdraws the
key from an RT100-only member and announces it to an RT200-only member. Conversely,
an input-only change that leaves a member's eligibility and exported bytes equal
uses the existing private-path equality rule to avoid an extra event. Policy
denial records and counter residue belong once to the group; replay applies member
eligibility without a second policy evaluator or a full denial map per receiver.

### C. RTC stays a per-member filter

RTC negotiation stays in the key; the actual membership Φ stays outside it, as
permitted by [RFC 7432 §7.10](https://www.rfc-editor.org/rfc/rfc7432.html#section-7.10)
using [RFC 4684](https://www.rfc-editor.org/rfc/rfc4684.html). For a
staged entry `e`, define `eligible(m,e)` as the current source exclusion and RR
rules together with `Φ_m.matches_any(e.received_rts)`; without RTC, that last term
is true. The entry has already passed the group-uniform gates and policy.

| Choice | Stored route tables | Update and membership-change cost |
| --- | --- | --- |
| Split by exact Φ | Up to one table per member; identical memberships can share | Stage/policy/encode per distinct membership; membership changes regroup and rebuild a baseline |
| Per-member filter, chosen | One table per existing staging profile, independent of distinct Φ sets | Match affected entries per member; a Φ change scans the group table once for that member |

Per-member filtering does not guarantee a memory win for every RTC fleet. Compare
the sum of group-table capacities with the sum of private member-selected
capacities, including source-RT metadata and recovery residue. For example, 100
members each interested in one of 100,000 routes can have only 100 private rows,
while an unfiltered group table retains 100,000. Distinct export profiles multiply
that union cost. Keep RTC-negotiated EVPN on the existing private-family path
unless its no-regression qualification passes; qualified unicast/VPN grouping
remains enabled for the same peers. This family-ownership choice is fixed for the
activated/session profile, not switched by live table size. Non-RTC EVPN grouping
can ship first. Do not add an automatic cost heuristic or union-of-interest
staging in this amendment.

The chosen filter also does not remove O(members × affected keys) matching or all
per-member encoding. Matching cost depends on membership size. Reuse bounded
walks and readiness checkpoints; do not add an RT index or claim a latency
improvement without qualification.

At a table change with Φ fixed, use both displaced old and new entries:
`had = eligible(m,old)`, `gets = eligible(m,new)`. Announce a newly eligible or
changed exported value using the private path's suppression predicate; withdraw
only `had && !gets`; otherwise emit nothing.
At a Φ change with the table fixed, apply the same matrix with old/new Φ and no
policy evaluations. A source flip, input-RT change or membership change can require
a member withdrawal while the key remains in the group table. Record that exact
withdrawal duty in the existing member-scoped extra-withdraw machinery extended
to EVPN. Do not substitute blanket withdrawals of all nonmatching keys.

### D. Reflection and shared encoding

Keep today's EVPN eligibility: direct-source exclusion at member emit, the
existing client/non-client RR matrix, and receive-side originator/own-cluster
loop rejection. `ORIGINATOR_ID` is preserved when present; otherwise
`apply_reflector_attributes` supplies the source router ID and prepends
the local cluster ID once. There is no negotiated destination cluster ID to add
to the key or to substitute into `CLUSTER_LIST`. These are the existing
[RFC 4456 §§6, 8 and 10](https://www.rfc-editor.org/rfc/rfc4456.html#section-6)
semantics. A route supplied by RR-A with originator C can still be sent toward
client C, which rejects it on receive. Grouping adds no sender-side originator
exclusion; parity is against the current private path. Any additional sender-side
rule needs a separate all-family decision.

Prepare attributes through each receiver's `SessionExportProfile` before proving
byte equivalence. For equivalent receivers the resulting RR attributes for a
given route are identical; they are not stamped with the receiver's own ID.
Preserve the current emitted EVPN MP next-hop form; `prepare_evpn_candidate`
currently emits no IPv6 link-local companion, and grouping adds none. Reflection
does not replace the VTEP next-hop with the RR address; explicit export-policy
actions retain their existing semantics.

The current shared transport encoder is **unicast-only**, even though VPN already
shares RIB storage. Extend its existing envelope, encode-election cell, producer
guard, progressive publication and session cursor for EVPN; do not fork a second
registry or producer lifecycle. Share bytes only for proven-equal prepared
attributes, next-hop form and a common eligible NLRI subset. One usable cohort
includes a single source, identical received-RT match input and identical original
originator ID, preserving equal prepared reflection attributes; source and RTC
exclusion cannot select half a chunk.
Different subsets or wire forms use separate cohorts or ordinary encoding.
Capture the member filter at queue admission; an
encoder must not consult a later live Φ and reorder a membership transition.

Keep negotiated AS encoding, eBGP/route-server transforms, graceful-shutdown and
LLGR form, message ceiling and MP next-hop form in the byte-equivalence proof.
Standard-size chunks can serve extended-message peers, but packing is not a proof
of attribute identity. Withdrawals, refresh markers and EoR remain member-specific
cursor phases. Every member, including the producer, consumes shared chunks only
at its EVPN announce phase, after its withdrawal/BoRR phases. Advance only that
family's phase on success; failure restarts that family's announcements without
repeating completed withdrawals or markers. EoR/EoRR uses the same ordered bulk
queue after the member cursor, or its full ordinary fallback, finishes the covered
routes; a producer's `Complete` flag alone is insufficient. If preparation fails
or the elected producer is canceled, its existing terminal guard wakes followers;
ordinary encoding retains validation and teardown behavior. Never leave an
initialized sharing cell without a live
producer or a terminal result.

### E. Membership, admission and targeted recovery

A clean member's derived table view equals its admitted outbound state. Join
replays only that view; a clean regroup snapshots the old member view and diffs
it against the new one. Preserve old source/RTC inputs across that boundary.
The admitted projection includes the existing `peer_unexportable` exact-export
rejection overlay as well as source/RR/RTC eligibility. A desired entry
that fails this member's export probe is neither advertised nor retained for its
resync; counts and pending-withdraw retention use this same admissible projection.
When the last member leaves, retire the group and its shared metadata using the
existing bounded retirement path. Other SAFIs retain their private storage.

A shared table is desired state, not proof that every member accepted a delta.
Reserve the member's queue capacity before recording admission. A full channel
retains the pending duties and marks that member dirty; a closed channel stops
retry for that generation. Membership removal belongs to the generation-matched
PeerDown/GR/collision lifecycle owner, not an arbitrary closed-channel observation.
One stalled or departed member must not prevent healthy members from advancing,
and a failed reservation must not clear a withdrawal duty or mark the member
resynchronized. Reuse the existing dirty timer, shared tombstones,
member extras and regroup baseline lifecycle.

Tombstones alone are **not** permission to withdraw a key from every dirty member.
On the first missed admission, retain a bounded, transient set of that member's
actually admitted keys, captured from the prior clean view, old Φ and exact-export
rejection overlay before the missed batch's projection changes. Alternatively,
reconstruct that entire prior view using every displaced delta; current desired
state is insufficient. Extend the existing baseline/residue ownership rather
than creating a standing advertised route map. Successful admissions update
this key provenance until recovery
finishes, using only the actually admitted, member-filtered batches. Intersect
tombstones and extra duties with it, then retain a duty only when the current
member view does not contain the key. This targets the heal and also prevents
a stale failed withdrawal from removing a newly eligible route.

The first missed admission is not the only capture seam. A clean member's
refresh that leaves a terminal marker owed captures at the end of its own
actor turn; see the 2026-11-10 amendment.

A clean member's regroup between two owned groups does not capture before the
move. The pass that receives its feed captures afterwards, and only when the
admission was missed; see the 2026-11-16 amendment.

Do not discard this provenance during a dirty RTC change, repeated regroup or
source flip. The initial EVPN recovery key-provenance limits are **16 MiB per
peer** and **256 MiB daemon-wide**, enforced together as internal admission caps.
Charge reserved container capacity and metadata, including snapshot, regroup,
retired and temporary resize copies; retain the charge until memory is freed.
Reserve credits before allocation and recheck before growth, rather than limiting
only the number of live keys. These are proposed resource ceilings, not measured
safe route counts; qualify them on the quiet host before production activation.

If capturing or growing provenance would exceed either cap, or allocation fails,
request a generation-matched session reset through the existing recovery owner
with reason `recovery_provenance_exhausted`; never continue with guessed
withdrawals. Count each accepted reset request in a dedicated recovery-exhaustion
counter, with a fixed cause vocabulary (`peer_limit`, `daemon_limit`,
`allocation_failure`), and log one structured warning for that peer/generation
with the cause, attempted byte charge and both caps. A stale-generation request
must not reset its replacement. This is a session reset under resource pressure,
not transparent recovery. Key sets are not route-body copies, but many dirty peers
can still cost O(dirty members × routes); report retained/peak charges and reset
counts alongside the transient envelope during qualification.

Keep per-member admitted counts and key provenance; failed sends do not advance
them. Existing page versions still invalidate conservatively on projection,
policy, Φ and lifecycle changes, including failed admission; do not add a second
version ledger. A dirty group projection must not be presented as the current
advertised RIB. For grouped advertised reads, choose the family-query pattern of a
same-actor `FAILED_PRECONDITION` guard until resync settles, rather than recreating
private route bodies. This availability tradeoff is accepted: report temporary
unavailability rather than label desired state as admitted output. The
implementation still needs surface/fixture review. Clean views, filters, paging,
explain and BMP stat-17 use the same member projection and admitted counts. MRT
Adj-RIB-In snapshots and BMP's successfully written UPDATE feed remain unchanged.

### F. One parity contract and a closed recovery list

> Amended 2026-10-14: the shipped unicast/VPN conservative no-proof fallback is
> the sole named unknown-withdrawal exception. See the
> [bounded-proof amendment](#amendment-2026-10-14-bounded-unicastvpn-recovery-proofs)
> for its causes and limits; complete proofs and EVPN keep targeted withdrawals.

Unicast/VPN proofs may reuse a still-live older key universe after group contents
change. Each capture reconstructs actual OLD admission through member mask bits
and bounded sparse additions; desired membership or a cache hint alone proves
no admission. New keys still consume sparse storage per member. Private/regroup
captures can instead reserve bounded flat proofs. Group cache hints reset on
recreation; sharing across recreated groups remains unqualified.
Sharing an empty proof reserves its immediate sparse requirement before
attachment; refusal retries a fitting flat proof before the counted no-proof
fallback. The [snapshot-churn receipt](../perf/update-group-recovery-snapshot-churn-2026-10-14.md)
qualifies its recorded shapes, not arbitrary churn or general regroup scale.

Reuse also has a capture-cost gate. The
[capture-scan amendment](#amendment-2026-10-15-recovery-capture-scan-cost)
requires ordering costs in the measured phase, separate sorted/shuffled receipts
and a matched whole-system comparison; logical byte savings alone do not accept
the live unicast/VPN CPU trade.

The [slot-indexed capture receipt](../perf/update-group-recovery-slot-capture-scans-2026-10-15.md)
passes the approximately 1.5 times warm component target at its recorded source:
actual pure-unicast sharing takes 0.151–0.752 times flat, including 0.671–0.752
for shuffled OLD. VPN-negotiated groups select exact flat full-OLD proofs at
0.991–1.008 times the flat control; this is not a VPN sharing win. Six dormant
EVPN cells miss the cost target and EVPN ownership remains disabled.

The [slot-indexed selection amendment](#amendment-2026-10-15-slot-indexed-full-old-selection)
and [current component result](#amendment-2026-10-15-slot-indexed-component-cost-result)
keep cold pool cost, the unchanged flat-memory trade and matched whole-system
mass-dirty readiness/convergence plus an actual-release-candidate soak as open
qualification requirements. The earlier failed capture-cost amendments remain
historical evidence; the component pass does not waive those release gates.

The [wire-driven mass-dirty receipt](../perf/update-group-recovery-wire-mass-dirty-2026-10-15.md)
records the fixed protocol and four hosted attempts separately from those
component results. Its
[qualification amendment](#amendment-2026-10-15-wire-driven-mass-dirty-qualification)
preserves the scoped historical `a1854eee` UC no-refusal pass. All four later
`72549e20` cells are INVALID; full-matrix qualification and the actual
release-candidate soak remain open.

Use one definition for unicast, VPN and EVPN: outside the recovery paths below,
for every receiver and route key the **ordered sequence** of announces and
withdraws equals the per-peer path, with exact NLRI and prepared attribute bytes.
No additional event, withdraw/reannounce transient or same-key reorder is allowed.
Compare the final receiver state as well. EoR remains after the routes it covers.
UPDATE packing, batch boundaries and the relative order of different keys are
unconstrained. This replaces a literal message-stream interpretation of
"exact-stream parity"; it does not relax per-key temporal behavior.

Only these paths permit extra idempotent announcements and require end-state
parity instead of identical per-key event sequences:

| Recovery path | Why replay may differ |
| --- | --- |
| Dirty-peer resync after outbound queue deferral | The shared desired table advanced while that member missed admission; rebuild its current view and heal its recorded withdrawal duties |
| Peer reset or rejoin | A new session requires a fresh advertised baseline; GR/LLGR retained state is settled by the correctly ordered family EoR |
| Regroup interrupted by an already dirty member or failed admission | The retained old baseline and exact pending duties must converge to the new group view despite incomplete earlier delivery |
| Ordinary announce fallback after partial shared-encoder failure/cancellation | Previously sent identical announcements may repeat when the announce inventory restarts; completed withdrawals/markers must not restart |

**Amendment (slice 1b): private-family owed keys.**

[ADR-0145](0145-flowspec-outbound-credit.md) changes how much of that
credit a large FlowSpec rule spends, including on withdrawal.

When a receiver's outbound credit is exhausted, the RIB records an owed key for
a private (per-peer Adj-RIB-Out) family instead of staging it. It later stages
that key once, from current state. The owed key is the prefix or NLRI identity,
never a path ID.

An RFC 4724 selection release is a second source of owed state: it owes the
released family whole to every receiver that holds the family in its own
Adj-RIB-Out, and stages nothing toward those receivers in the release turn.
The owed-key drain then sends each receiver the family, by diff against its
admitted Adj-RIB-Out, with the family's End-of-RIB behind it. A family still
behind an RFC 5291 initial-advertisement gate is not owed; the peer's first
refresh answers with the whole table. A receiver that is dirty or forced at
the release is not owed either; its resync covers the family. The resync tick
reads a receiver's credit before it absorbs owed state for a waiting
End-of-RIB, so a receiver that has stopped reading delays only its own table
and marker. The selection-release replay remains for unicast and VPN group
members only.

The release sends only the released family's End-of-RIB, and only when that
family owes nothing: a receiver can be a group member for one family and hold
another in its own Adj-RIB-Out, and the release of the first does not absorb
the second. A ROUTE-REFRESH for a family still owed absorbs the owed table
into the answer's operation, sends the End-of-RIB that waited only for it,
and then the answer between BoRR and EoRR, because RFC 7313 section 4 allows
no BoRR before that End-of-RIB.

Every other release of an End-of-RIB hold (a grace window ending, the
RT-Constrain membership hold and its cap, the ORF cap, a pass that cancels a
family's last owed key) follows the same rule. It sends the markers whose
family owes nothing and stages no routes; a family the receiver is still
owed keeps its End-of-RIB for the drain. Grace windows share a deadline and
end together, so a release that absorbed would stage receivers times rows in
one turn, past the credit of a receiver that has stopped reading. Only the
drain step absorbs a family for its waiting End-of-RIB, after it has read
the receiver's credit, and one family per step: the family's table and its
End-of-RIB go out in one operation, and the receiver's next owed family
waits for a later step, which for a whole family runs once the session has
written that operation. An absorption that cannot be admitted for a reason
other than capacity turns the receiver over to a resync, which carries its
markers.

**IPv4 and IPv6 unicast owed whole: a row cursor.** A unicast family owed
whole is not sent as one operation, and no drain step absorbs it for a
waiting End-of-RIB. Each address family has one list, shared by every
receiver, of the keys that passes carried while any receiver owed the family
whole, in the order they last changed; a key that changes again moves to the
back. A receiver that owes the family whole holds one position in the list.
A drain step sends the next keys after it, at most 1,024 and at most what
the receiver's credit allows, by diff against its admitted Adj-RIB-Out, as
an ordinary envelope charged against that credit, with no operation latch.
The position moves once the envelope is admitted. A walk that spans turns
keeps this contract:

- *Current state only.* Each step stages by diff at that moment; a version
  superseded before its step is never built.
- *Coverage.* A key that changes behind the position is visited again. One
  that changes ahead is visited once, at its newer state. A key withdrawn
  during the walk is withdrawn if the receiver holds it and sends nothing
  otherwise. A key that returns to the state the receiver holds sends
  nothing. A second owe leaves the position where it is.
- *No interleaving.* While the receiver owes the family, a pass stages and
  marks nothing of it toward that receiver; the pass logs its keys in the
  list once, however many receivers hold a position.
- *Marker last.* The End-of-RIB leaves when the position has caught up with
  the list and the receiver's owed-key set is empty. The position lives
  until both hold: with the position at the end of the list and keys left
  in the set, the family is still owed whole, so passes go on logging their
  keys for the position and mark nothing in the set.
- *Session fence.* A flap, a regroup or a resync drops the position.
- *Charged.* A receiver that reads nothing is queued at most its credit plus
  one step.

A selection release starts the position at the end of the list, and the
release pass that follows carries every key with a candidate and every key
recorded during the hold. A set that outgrows its byte cap is kept: it stops
growing, drains ahead of the position in the same charged steps, and the
position starts at the end of the list. No table is walked to seed it,
because a row the receiver holds for a key that has left every table is
named only by that set. While it drains under a position the set is not
compacted and releases no capacity, since either would move a share of the
set in one step; it is freed when its last key leaves.

Inside a selection hold the position does not move. Steps read on from a
second position and send only the rows the hold exempts (local host and
BLACKHOLE routes, and the withdrawal of a local row the receiver holds); the
release reads the held rows again.

The list holds one entry per key, in two ordered maps (by sequence and by
key). A key that changes again moves its entry, so the list has no dead
entries and a step reads only the keys it sends. No call does list work
that grows with the table: logging a key moves one entry, and the maps have
no capacity to rehash or relocate. The list is trimmed behind the slowest
position, so a receiver that falls behind pins it. When a position leaves
(its receiver caught up, flapped or was evicted), the entries behind the
next slowest are dropped at most 4,096 per trim and two per key logged, on
the passes and resync ticks that follow, and it is empty some ticks after
the last position has left.

Its cap is twice the family's peak plus 4,096 keys, where the peak is the
most keys one pass has accounted for while any receiver held a position:
the family's Loc-RIB after the pass plus the keys the pass carried. One
value per address family, zero again when the list has emptied. The cap is
enforced after each pass's member loop, on what each position still has to
read: every receiver with more than the cap after its position is resynced
instead (the slice 1a path, counted by
`bgp_rib_outbound_owing_fallback_total`), all of them in that pass, with
one scan of the owing receivers and one trim however many are evicted. The
entries over
the cap are then behind every position and are dropped there, at most the
keys that pass logged. Entries an earlier trim left are the oldest, so
they go first: they neither delay an eviction nor cause one. So the list
holds at most the cap at the end of a pass, and inside a pass at most the
cap plus the keys that pass logged: three times the peak plus 4,096 keys.
A pass's withdrawals count toward the peak, so one large withdrawal, a peer
loss or a selection release that carries more keys than the released table
does not reach the cap. Fresh keys that keep rotating through the table past
a receiver that does not keep up do (a receiver that reads nothing, or one
that reads more slowly than the table turns over): after one to three
tables' worth of prefixes the list has not held before, one when passes are
small against the table and three when one pass carried the whole table,
as a selection release does.

Memory, modeled and not measured: an entry in each of the two ordered maps
at the worst node fill is about 126 bytes a key. At the cap that is about
38 MB at 150,000 routes when passes are small against the table and 76 MB
when one pass carried the whole table, as a selection release does; 253 MB
and 505 MB at 1,000,000 routes. Inside a pass the list may hold the keys of
that pass more.

That fallback is a whole-peer resync: one uncharged whole-table operation
per evicted receiver, a turn and a table copy that grow with the table. It
is paced, not bounded like a step. The pass that finds the list over its cap
builds nothing; it marks the receivers it evicts dirty (an EVPN receiver
that is a member of an update group is marked by the tick instead, see
below), and only the resync
tick builds their resyncs, one receiver per tick: the tick ends with that
unit whatever is left of its poll budget, so queued input runs before the
next receiver's. An ordinary pass leaves
such a receiver dirty, as it leaves one whose channel has no room, so no
pass builds a table for each evicted receiver. A unit that is refused (the
receiver has a live whole-table operation, or its channel is full) builds
nothing and is not a backlog: the tick keeps its ordinary interval, and the
release of what refused it wakes the tick. While evicted receivers wait,
the other receivers' steps still run on every tick, ahead of the fallback
unit, but for about one poll budget (25 ms) per unit: their drain is slowed
by the fallback wave, not stopped. The tick's units are not
drain steps and are not observed in
`bgp_rib_outbound_owed_drain_step_seconds`; they show in
`bgp_rib_actor_slice_seconds`.

A full outbound channel at a family's last step refuses only the
End-of-RIB: every owed row was admitted, so the receiver is not resynced
and the resync tick retries the marker alone.

**EVPN owed whole: the same row cursor.** EVPN held in a receiver's own
Adj-RIB-Out and owed whole uses the mechanism above with one list keyed by
EVPN route key: the same position per receiver, the same steps of at most
1,024 keys charged against its credit with no operation latch, the same
End-of-RIB rule, cap, eviction, paced fallback, deferred refresh answer and
bounded list maintenance. What differs is where the keys come from:

- *Mutations.* Each EVPN mutation logs the keys whose winner changed
  (payload changes under the same key and withdrawals included) once,
  after selection and before the receiver loop. The loop may park across
  turns, and its later slices log nothing again and skip a receiver that
  holds a position. A position that starts while the loop is parked (the
  receiver's set passed its byte cap, or a selection release) is at or
  past the parked keys, or they were never logged because no position
  existed: at that start the keys of the parked loop that has not yet
  reached the receiver join the receiver's own owed set. That is at most
  one inbound chunk of keys per start, after one scan of the receivers the
  loop still has to reach, and nothing while no loop is parked. A receiver
  whose table is built while the loop is parked (a registration, a
  resync) reads the Loc-RIB the mutation already changed.
- *Selection release.* The release starts the positions first, then logs
  its whole inventory once (every key any Adj-RIB-In holds, every key
  recorded during the hold, and the frozen Loc-RIB when that record
  overflowed) before selection leaves out the unchanged winners. A
  receiver that joined during the hold holds none of them, and no fan-out
  would carry them.
- *RT-Constrain.* A live membership change toward a receiver that holds
  VPN in a group and EVPN privately changes what it may be sent with every
  winner as it was, so no mutation logs it. With a position live, the keys
  of that restage (the EVPN Loc-RIB and what the receiver holds) join the
  receiver's own owed set, which drains ahead of the position in the same
  charged steps. Keys the position already read are visited again for
  that receiver alone; no other receiver reads them twice. These keys are
  not held to the set's byte cap: one membership change during a walk can
  make that receiver's set as large as the restage (up to the EVPN table
  plus what the receiver holds), marked in one turn of that size, until
  its steps drain it. Passing the cap there would mean the whole-table
  resync this mechanism replaces.
- *Kept set.* A receiver's owed keys survive the byte-cap flip and a
  following release, as for unicast: a withdrawal whose key has left every
  table is named nowhere else.
- *No hold exemption.* EVPN has no rows exempt from a selection hold, so
  a position does not move inside one.
- *Eviction of a group member.* A unicast position belongs to a receiver
  outside every update group; an EVPN position usually belongs to a member
  of one, which holds unicast or VPN in the group and EVPN privately.
  Marking a group member dirty captures what it was sent from the group's
  table, in two walks of that table, so a pass that evicted many members
  of one group and marked each would do members × rows of work in one
  turn. The evicting pass does not mark them: each keeps its debt, with a
  position no step reads and that holds no list entry, so
  EVPN passes still skip it and its End-of-RIB still waits, while its
  group's families keep flowing to it. The resync tick marks at most one
  such receiver per tick, the lowest whose unit could be admitted now (room
  in its channel, no whole-table operation still live), so a tick does at
  most one capture and one evicted receiver's whole-table unit, which
  covers the debt, and a receiver that cannot build holds no other. Inside
  an EVPN selection hold a resync enumerates no EVPN key, so no evicted
  receiver is marked or built there: each keeps its state and its eviction
  until the release, and its unit follows. The same holds for any
  receiver that is resynced inside the hold for another reason (a failed
  send, a policy change, a regroup) while it holds EVPN rows: that resync
  sends its other families and leaves its EVPN table to one unit after
  the release, because the release logs the Loc-RIB for the positions
  and a row only the receiver still holds is named nowhere in it. The
  release turn builds no table for it. Limitation: from that resync until
  the release, a later resync, an operator soft refresh or a peer route
  refresh for that receiver is not served for any family; each waits for
  the unit. The selection-deferral timeout bounds the wait: the largest
  `gr_restart_time` among planned-restart neighbors (default 120 s),
  measured from process start. What reaches such a receiver
  first is handled for that receiver alone: a session end or a regroup
  ends the debt (a regroup marks its own member dirty, as for any member
  that owes), an operator refresh marks it dirty and leaves the table to
  the tick, and a ROUTE-REFRESH waits for the resync. An EVPN receiver
  outside every group is marked by the evicting pass, as for unicast: that
  mark walks no table.

An EVPN family owned by an update group, and a receiver in a private
handoff, are outside owed-key management as before: they keep the recovery
path with its complete-feed proof, admission seal and terminal marker, and
never hold a position. Labeled unicast, VPN, FlowSpec, BGP-LS and
RT-Constrain owed whole still drain as one operation.

The step histogram records EVPN steps under scope `cursor` with the unicast
ones and carries no family label: the bound on a step's rows and credit
is the same for both, and a label would split every series for a
distinction that bound does not need. Step time is not the same: an EVPN
step commits into the receiver's EVPN Adj-RIB-Out map, which rebuilds as
it grows, so its longest steps are longer than a unicast step of the same
rows (seen in one untimed fixture run; the cause is read from the code,
not attributed by measurement).
Not measured: no timed run and no memory measurement of the EVPN list has
been made; an EVPN route key is larger than a prefix, so the modeled bytes
per key above do not carry over.

Three sends for a unicast family still owed stay outside this: a
ROUTE-REFRESH answer and an operator replay absorb the rest of the walk into
their own operation, as above, and the shutdown flush sends the withdrawals
behind the position without moving it. A refresh answer keeps this order:
the owed rows, the initial End-of-RIB if it waited for them, then the
answer between its BoRR and EoRR (RFC 7313 section 4 allows no BoRR ahead of
that End-of-RIB). A ROUTE-REFRESH from a receiver the cap evicted is not
answered in its own turn: the request stays pending behind the receiver's
resync, which sends the table and the initial End-of-RIB, and the answer
follows with its markers, once, in the same operation when the channel has
room and on a later tick otherwise. An operator refresh of an evicted
receiver also leaves the table to the tick. Labeled unicast, VPN, EVPN, FlowSpec,
BGP-LS and RT-Constrain owed whole keep the whole-family operation and its
absorption, a stated exception until they move to the same list.

Labeled unicast (IPv4 and IPv6) has since moved: each AFI has its own list
of prefixes, and every labeled pass logs the prefixes it selected among,
not only the changed winners, before it returns or fans out, so a
non-best change reaches an Add-Path or ORR receiver and a release reaches
a receiver that joined in the hold. Every receiver holds these families
outside its group, so the waiting state, the one-unit-per-tick rebuild
and the in-hold rule apply as they do for EVPN. No labeled fanout parks
across turns, so the parked-fanout hook is not used. Three inputs do
change one receiver's labeled export with every candidate unchanged: a
replacement of its export policy, a swap of a policy dataset, and a change
of its ORR topology. None of them goes through a labeled pass. Each
resyncs the receiver as a whole peer, which ends its cursor, so no
unlogged mark is needed either. VPN, FlowSpec, BGP-LS and RT-Constrain
still drain whole.

VPN (VPNv4 and VPNv6) has since moved as well: each AFI has its own list
of route distinguisher and prefix keys, and every VPN pass logs the keys it
distributes, not only the changed winners, at its entry and before it
returns, so a release of unchanged winners, a non-best change toward an
Add-Path or ORR receiver and a policy dataset re-evaluation (which forces
its keys with every winner unchanged) each reach a receiver's cursor. A
receiver holds VPN privately only outside every update group, so VPN
follows unicast rather than EVPN: the cap marks an evicted receiver dirty
in the pass with no table walk, no waiting state occurs, and a dirty
resync inside a VPN selection hold stays dirty for the held family by the
selection-partial rule, so no held VPN rebuild is recorded and an evicted
receiver's unit does not wait for a VPN hold. The two other inputs that
change one receiver's VPN export with every winner unchanged, an
RT-Constrain membership change and an ORR topology change, resync the
receiver as a whole peer, which ends its cursor. FlowSpec, BGP-LS and
RT-Constrain still drain whole.

Each owed key carries a *logged deferral*: a test-build record of (session,
receiver, AFI/SAFI, key). It opens when the key becomes owed. It closes when the
key is drained, absorbed or cancelled, or when a resync covers it.

Inside a logged deferral, for that (receiver, key) pair only:

- The receiver's per-key event sequence must be an ordered **subsequence** of
  the sequence an unbounded receiver sees over the same interval, and must end in
  the reference's state at the interval's close.
- An event is the key's announced row set, compared by NLRI and attributes,
  ignoring Add-Path path IDs.
- Intermediate values may be skipped, and a v1→v2→v1 change may produce no
  event.
- An event absent from the reference at that position fails. So does a repeat
  of the previous event.

Every other pair keeps this section's exact per-key equality and its "no
additional event" rule. That includes keys of the same receiver outside a
deferral, and every grouped member.

Withdrawals must name a path ID that this receiver currently holds, from its own
admitted stream, with the exact family. EoR, BoRR/EoRR and the replay terminal
follow every route of their operation, including the owed keys it absorbed.

The comparison is black-box, against an unbounded-receiver reference arm.
Staging stamps checked against the product itself are not evidence.

Even these paths forbid spurious withdrawals: withdraw only a key known to have
been admitted to that receiver and no longer retained, preserving its exact
family identity. A clean join/regroup, normal RTC change, source promotion, GR
stale replacement, route refresh or forced GShut replay is not an additional
exception; compare its events against the corresponding per-peer operation.
Exceptions do not excuse missing announcements, missing withdrawals, changed
attributes or premature EoR.

The shared oracle (`update_groups_oracle.rs`, also run by the fault corpus)
flattens unicast, VPN and EVPN RIB events by session, receiver, family and key.
It compares the ordered per-key sequences, the EoR, BoRR and EoRR barriers with
the per-key progress they cover, and folded receiver state. Every withdrawal
must remove a currently admitted key, including inside a recovery interval.
Inside a recovery interval, each announce must repeat the value it replaces or
equal the key's value when the interval ends. An intermediate value, or a
return to a replaced value, fails even when the end states match. The
steady-state per-client-best promotion exemption has been removed.

The oracle compares normalized routes and next-hop actions, not encoded bytes.
The transport shared-encoding tests give every member the same envelope. They
compare the elected encoder's and the shared follower's per-key NLRI and
attribute bytes with the private encoder's output, which shows encoder parity
only. The transport test `update_group_wire_parity` runs one scenario through
the real RIB manager twice, grouped and on the per-peer path, and encodes each
receiver's output in a real session. It compares ordered per-key NLRI and
attribute bytes and EoR coverage for IPv4 and IPv6 unicast and VPNv4, including
withdrawals and a pass that promotes routes from two sources with mixed
next-hop overrides. It covers that scenario, not the recovery paths above.
Preserve the original ADR's dated as-built history while correcting affected
shared recovery behavior before the EVPN classifier is enabled. An exception
must be named here, not inferred from a failing test.

### G. Implementation and qualification gates

After this amendment is reviewed and merged, implement in bounded slices with
regressions that fail with the relevant change removed:

The shared-oracle tightening in section F is a **separate v1 correctness slice**,
tracked and reviewed independently of EVPN storage and encoding. It owns unknown
withdrawals, tombstone over-withdraw, the folded-only promotion exemption and any
shipped unicast/VPN defects that the stronger oracle exposes. Its own PRs and
validation must settle those findings before EVPN production activation; do not
bury them in an EVPN rollout commit or alter the parity contract to obtain green
tests.

1. Extend the reviewed recovery machinery for EVPN with the bounded key
   provenance, counted/logged reset fallback and admitted views in section E;
   pin non-RTC dirty changes, repeated regroup and limit/allocation-failure
   behavior. Negotiated RTC EVPN stays private until OLD-membership capture and
   separate RTC qualification are complete.
2. Add EVPN staging/storage/member views behind the existing grouping classifier,
   with Type 1–6 identities, source flips, pre-policy RT changes under modifying
   policy, GR/LLGR, eligibility and no-op suppression coverage.
3. Extend shared encoding with final per-key byte/event comparisons, differing
   profiles/subsets, producer cancellation/failure, deferral and ordered EoR.
4. Qualify the candidate with relevant EVPN reflection and RR cluster-list legs,
   including
   M14/M100 and M123, pass on the exact head. Cover advertised API/CLI, paging
   invalidation, metrics and BMP surfaces; review any dirty-read status change
   against the maintained contract without changing the stable inventory here.
   Keep unqualified RTC EVPN on its private-family fallback.

Qualify recovery capture scans separately with same-revision shared and explicit
flat controls. Exercise live older universes, sparse OLD additions/removals and
owner-record scaling; count key visits and search comparisons in passes separate
from measured count/capture phases. Preserve refusals without reporting a ratio.
Materialize OLD inputs before timing and measure count and complete capture in
independent invocations. Credit rows describe logical daemon ledger reservation,
excluding input fixtures, allocator overhead and RSS.
These component receipts do not qualify complete-feed settlement, fleet regroup,
readiness, daemon memory or wire behavior.

Before activating grouping in main, repeat the fixed-route-total,
two-receiver-count memory cells with release,
jemalloc and a daemon-only cgroup with no swap. Record allocated/live and peak/
steady cgroup memory, group count, member metadata and dirty/regroup/encoding
residues. The one-group per-receiver route-storage slope must collapse; distinct
export profiles and heterogeneous RTC must not regress against the private path.

Add a **mass-dirty cell at the soak shape**: force most or all group members
dirty simultaneously, for example with a churn burst against throttled receivers.
Prove the overlap with the observed simultaneous dirty-member count, then remove
the throttle and verify every receiver converges under section F's recovery
contract. Require **zero `recovery_provenance_exhausted` resets**. Report retained
and peak recovery-provenance charge per peer and daemon-wide, including the
temporary capacity charged in section E. Size or revise the provisional
16 MiB / 256 MiB caps from this result with documented headroom before activation;
ordinary backpressure must not introduce fleet-wide session resets absent from
the matching per-peer control. A run that exceeds a cap and resets peers fails
qualification rather than establishing an acceptable recovery envelope.

Count execution-confirmed resets for every fixed cause: `peer_limit`,
`daemon_limit`, `allocation_failure`, `capture_unavailable` and
`admission_invariant`. A run with a capture or admission-invariant reset fails
qualification just as a cap-induced reset does; queue admission alone does not
prove that a reset executed.

Add a **whole-fleet policy-regroup cell at the same shape**. Prove that the
members actually move between groups and every receiver converges under section
F, preserving the per-key event contract for clean regroup. Require zero resets
for all five causes, report retained/peak charge and headroom, and verify that
settled members release their recovery duties and charge. An ordinary policy
edit must not retain a fleet of recovery proofs indefinitely.

Run convergence/readiness and soak-shape qualification on a quiet host. Correctness
and quiet-host resource gates must pass before production activation. Publish
the resulting operational envelope with its receipt, not an extrapolated or
loaded-host speedup. No runtime code, measurement, inventory or promotion change
is part of this design amendment.

## Amendment (2026-10-14): bounded unicast/VPN recovery proofs

The shipped unicast/VPN path has one named exception to section F's prohibition
on unknown withdrawals: **conservative recovery without a complete admitted-key
proof**. A peer enters this counted fallback when proof capture or growth fails
with `peer_limit`, `daemon_limit` or `allocation_failure`, or when a dirty resync
finds `missing_proof`. The exception prevents a failed export from silently
losing an owed withdrawal. It permits unknown withdrawals from retained
baselines, tombstones and member withdrawal duties, restricted to keys no longer
retained in the current member view. It does not permit withdrawing that entire
view, omitting owed withdrawals or announcements, changing attributes, or sending
EoR before the routes it covers. Fallback is sticky through recovery and is
cleared with the completed proof when that session becomes clean.

This is the legacy unicast/VPN fail-safe, not an additional steady-state
exception or permission for EVPN to guess withdrawals. Complete proofs retain
section F's targeted withdrawal rule. EVPN retains section E's counted,
generation-matched reset fallback and its independent activation gates. The
shared oracle must distinguish this explicitly forced legacy exception from
proof-backed recovery; ordinary recovery still rejects unknown withdrawals.

Unicast/VPN proofs share an immutable sorted key universe for a group generation.
Each member retains its own admission bits and bounded sparse additions; a key
in the universe alone proves nothing about that receiver. Capture populates only
the authoritative old member projection, and successful queue admissions update
that member's proof. Key-set changes invalidate the group's cache hint. A hint
owns no memory and cannot revive a released snapshot; the last referencing
member frees the snapshot. Regroup/private captures can instead reserve their
known cardinality directly in a flat proof.

Keep the internal **64 MiB per-peer / 512 MiB daemon** limits. The daemon charge
counts shared key storage once plus all reserved member masks, sparse additions,
pool and record capacities and temporary old/new allocation overlap. Each
referencing peer is conservatively charged the complete shared snapshot plus its
own storage and metadata. Retained entries remain a logical per-member count;
shared physical storage does not reduce that gauge. These charges exclude
allocator overhead, route bodies and other existing recovery residues, which
remain part of the separately measured cgroup envelope. Sharing targets dense
cohorts: a sparsely filtered member can reference a larger key universe than its
own flat proof, and new keys retain per-member sparse storage. A dense-cohort
receipt does not establish a memory improvement for every RTC/filter shape.

The prior sequential flat representation refused a fresh capture at 1,048,576
keys under the production peer limit because the next geometric allocation
charged both old and new capacities. Exact-cardinality reservation and shared
keys remove that particular full-table boundary; neither establishes a universal
safe route count. Mixed-family full-table proofs, later admitted additions,
allocation refusals and final-reference release require regression controls.
Qualify mass reevaluation and peer-down with matched off-box cgroup receipts
against the original parent and the bounded-flat implementation before accepting
the release memory envelope. Do not replace the earlier receipt or extrapolate a
modelled component charge into a whole-daemon memory claim.

## Amendment (2026-10-15): recovery capture scan cost

The shared unicast/VPN capture path is live; only EVPN group ownership remains
disabled. The [initial capture-scan receipt](../perf/update-group-recovery-capture-scans-2026-10-15.md)
found shared capture substantially slower than explicit flat capture. Its OLD
fixtures were sorted before timing. Live unicast slab iteration and VPN/EVPN
hash-map iteration do not promise sorted OLD keys, so a linear merge cannot
assume that ordering.

Order borrowed route references in a fallibly allocated temporary buffer before
shared capture. Charge its actual capacity and header throughout ordering,
universe attachment and proof population; free it before refunding credit or
retrying flat capture. Keep the existing peer and daemon limits. Allocation or
budget refusal for this optional buffer must leave flat capture available.
Sorted shape classification and population walk the universe monotonically;
generic unordered callers retain a safe bounded-search fallback. Sorting itself
remains O(n log n), and sparse OLD subsets may use binary lookup rather than
walking a much larger universe.

Requalify on fresh hosted runners with sorted and deterministically shuffled OLD
fixtures reported separately for every capture-scan profile. Complete capture
includes the production count traversal, temporary allocation, collection,
ordering, classification, reservation, population, sealing and buffer release.
Classification counters exclude sorting comparisons and do not establish an
O(n) bound for the complete operation. Preserve the initial receipt; a new
method needs its own source-pinned receipt.

The acceptance target is shared complete capture within approximately 1.5 times
flat, with no proof loss or refusal hidden from ratios. A component result alone
does not qualify release: compare whole-system mass-dirty readiness and
convergence with sharing enabled and disabled, and run the soak on the actual
release candidate. If the capture target is missed, review a size/churn sharing
gate or a return to flat unicast/VPN capture before release. The earlier
component and memory receipts do not waive this cost gate.

## Amendment (2026-10-15): capture-cost candidate not accepted

The [merge-capture receipt](../perf/update-group-recovery-merge-capture-scans-2026-10-15.md)
records unmerged candidate `7e9fbd30f36c826a64943781b1ced1001f98f183` in
hosted run 38670839102. Its six fresh profile/order campaigns completed all
36 cells and 144 legs with exact proofs, zero refusals and clean settlement.
That is evidence completeness, not acceptance of runtime cost.

Live OLD iteration is not guaranteed to be sorted. The candidate accounts for
borrowed-reference collection and sorting before linear classification and
population. Shared/flat complete-capture ratios reach 2.989 for shuffled
unicast and 6.691 for shuffled VPN; all 24 unicast/VPN cells miss the agreed
approximate 1.5 target. Sorting remains O(n log n). The earlier key-only,
presorted receipt is preserved and cannot establish an attributable absolute
speedup across these methods.

This candidate does not settle the live unicast/VPN capture cost. Review a
bounded sharing gate or exact-reserved flat full-OLD capture as a separate
CPU/memory decision. Keep the existing 64 MiB / 512 MiB limits and conservative
no-proof contract; do not hide fallback or raise caps to pass a comparison.
Matched whole-system mass-dirty readiness, receiver convergence and memory
evidence must exercise the selected path, followed by a soak on the actual
release candidate. EVPN ownership remains disabled under its existing gates.

## Amendment (2026-10-15): slot-indexed full-OLD selection

Pure-unicast groups retain the immutable sorted key universe and add one
immutable `u32` slab-slot-to-key-position index, built and charged with that
universe before publication. Both full capture and empty/incremental admission
supply the actual slab when creating a pure-unicast pool. Every slot hit checks
the exact current prefix and path ID; slot reuse, clearing and moved keys cannot
transfer admission. Old-version hints remain reusable across key-set churn.

Warm full capture makes two authoritative projection walks: sizing and
population. It allocates no per-member ordering buffer and performs no
per-member sort. Each walk permits at most 4,096 exact binary fallback lookups
for mismatched slots. On the next mismatch, sizing stops membership lookups,
finishes the actual count and selects exact flat storage for the second walk.
A successful indexed capture can therefore perform up to 8,192 fallback lookups
across its two walks. Missing-index hints select flat capture explicitly.

The pool index charges the historical slab span, including vacant slots, under
the unchanged 64 MiB per-peer and 512 MiB daemon budgets. All index/key/header
capacities and allocation overlap are admitted before allocation and released
only after storage is freed. Cold pool creation still sorts the shared keys and
builds the index once; report its complete cost separately from warm capture.
Sharing selection compares the actual reused-universe mask and sparse additions
with flat storage. Optional index/share refusal leaves authoritative flat capture
available; true flat refusal keeps the counted conservative withdrawal fallback.

Any group that negotiates VPN uses exact flat storage for its **whole** full
common OLD proof, including unicast rows, even when it currently has no VPN
routes. Private/regroup capture stays flat. This does not disable the separately
pinned incremental or empty-proof sharing operations. Concurrent flat captures
retain more per-peer memory and can reach the existing budgets earlier; growth
still charges replacement overlap and may enter conservative fallback.

This selects a candidate method, not a measured improvement or release verdict.
Preserve the dated failed-cost receipts. Qualify the new method with fresh,
source-pinned sorted/shuffled campaigns, the approximately 1.5-times flat cost
bar, matched whole-system readiness/convergence and memory evidence, and a soak
on the actual release candidate. EVPN ownership remains disabled.

## Amendment (2026-10-15): slot-indexed component cost result

The [slot-indexed capture receipt](../perf/update-group-recovery-slot-capture-scans-2026-10-15.md)
measures source `03ee2ad6d905df3c32e1537ccf3d1646de0d856c` in hosted run
38680284008. Six fresh sorted/shuffled profile campaigns completed 36 cells and
144 ABBA legs with exact OLD proofs, zero refusals and clean settlement. Actual
unicast slab sharing passes the approximately 1.5-times warm component bar at
0.151–0.752 times flat; shuffled unicast is 0.671–0.752. Negotiated VPN selects
exact flat at 0.991–1.008 times its flat control, not a sharing or memory gain.
Six dormant EVPN cells exceed 1.5 and do not qualify ownership or activation.

This closes the selected common-family component cost bar, not whole-system
qualification. Each leg has one anchor and one full capturing member; other
records are empty. Shuffled unicast cold anchor creation costs 739.603–818.664 ms.
Both warm arms use the same profile-selected cold-anchor policy: unicast shared,
VPN flat. The receipt supplies no attributable cold sharing-on/off ratio.
First-pool cost can still affect whole-system readiness. Logical credit is
separate from allocator, RSS and cgroup measurements; finite two-sample pairs
and 10 ms CPU ticks do not describe latency distributions.

Keep 64 MiB per-peer / 512 MiB daemon limits and the conservative no-proof
contract unchanged. VPN-negotiated and private/regroup full OLD captures retain
their flat-memory trade. Matched whole-system mass-dirty readiness, remote
receiver convergence and memory qualification, followed by the actual release
candidate's soak, remain pending. The previous key-only and sorted-merge
receipts remain unchanged and are not attributable absolute comparators or
pooled samples for this different method. EVPN ownership remains disabled.

## Amendment (2026-10-15): wire-driven mass-dirty qualification

**`a1854eee`: UC no-refusal PASS; other three INVALID. Full matrix UNQUALIFIED.** The
[method draft](../perf/update-group-recovery-wire-mass-dirty-2026-10-15.md)
records failed source `23fe8425b3b3b7783a44b180b37ec3af91974275`.
It includes the common-capture dedicated-readiness repair, exact operation-log
byte-range binding and complete top-level raw-file digest roster. Remote
publication verification and same-source local correctness/causal prerequisites
are complete. The full-unicast/full-VPN × 12-member no-refusal/24-member
cap-pressure campaign finished in failure as hosted run 38717584948. All four
original INVALID finalizers were reproduced by the frozen consumer. Each cell
stopped in flat leg 0/B: unicast on ordinary held-state snapshot deadlines, VPN
on actual readiness HTTP 503 after held proof/resume. No operation or leg
completed, and no candidate arm started. Partial samples provide no qualified
median, worst, cost, RSS or cgroup-memory comparison. The later `baf70825`
attempt is recorded separately below; old results cannot be relabeled as
new-source measurements.
Candidate and explicit-flat builds require
identical locked/default-feature commands in isolated targets and different
actual executable hashes. Measured cells fix three alternating-arm repetitions,
six legs per cell, with B then A in each. These are planned requirements, not
completed work in the invalid attempt. The derived local control evidence
records six healthy legs / twelve B/A folds around a genuine timestamp-only missing-age RED, exact
restoration and distinct actual daemon hashes. All local cost/RSS/clocks are
null; those controls do not qualify the 12/24-member matrix.

Keep configuration, policy and the preloaded dataset unchanged while wire
attributes alternate at the full 1,000,000 IPv4 / 230,000 IPv6 shape. Prove
actual all-member dirty overlap using two complete paused sweeps whose
conservative current-episode intervals have a common intersection across both
sweeps, bounded after writer drain and before resume. A source writer-drain
acknowledgement is not a RIB acknowledgement or remote convergence. Require each
member's post-resume dirty=true/force=false resync receipt and exact final wire
fold, validated online and retained as compact receipts rather than raw streams.
Readiness requires bracketed one-second probes, HTTP 200 within 250 ms
and no start gap above 1.25 s. Only measured no-refusal cells apply the median
and worst trigger-to-fleet-fold bar: candidate ≤ explicit-flat × 1.10 + 30 ms.
Pressure cells assess correctness/resources with the same absolute readiness
bar within a fixed 1,800-second leg deadline. No-refusal forbids all fallback,
including startup. Operational daemon_limit fallback is required in explicit-flat
and already-flat VPN pressure arms; indexed unicast pressure requires zero operation fallback deltas. Retain
all four fallback causes across all six monotonic sampling edges and compute
each operation delta from its own pre-operation baseline.

Preserve invalid A/B attempts and the failed small saturation trial as invalid
evidence. Retain the earlier valid full-shape unicast correctness-only controls
separately, with null published measurement clocks. The old bookkeeping-mutant
and restored normal-candidate HTTP 503 failures qualify neither the intended
causal control nor a normal run; logs do not prove the exact blocked frame.
The source-level cold-capture regression supports the dedicated-readiness repair,
not a new whole-system result. Keep the independent dataset acknowledgement
failure separate. The recorded `23fe8425` correctness-only controls completed;
the old hosted qualification and replay are INVALID. Next-source controls,
all four fresh cells and their replay are addressed separately below. Preserve
the external naive-bind EADDRINUSE caveat without inferring TIME_WAIT or counting it as RED.
No prior component sample, correctness-only control or invalid attempt supplies
a whole-system ratio. The existing admitted-key recovery proof caps, bounded
flat-memory trade and conservative no-proof contract remain unchanged. Actual release-candidate soak and EVPN
activation are not established; EVPN group ownership remains disabled.

### Recorded `baf70825` follow-up: qualification failed

Published source `baf7082560d2b8318cbe99e9fed8c1104b06f1bb` integrates the
[peer-budget repair](https://github.com/lance0/rustbgpd/pull/3169): check the
existing work budget after each complete dirty-peer distribution transaction,
withholding dirty-force flags with the same selected-peer boundary. Unrelated
force-only scheduling remains unchanged. A single peer replay and any enclosing
transition retain the existing stalled-operation detector.

The consumer retries only the exact exit-1, empty-stdout ordinary RIB snapshot
timeout. It retains a mandatory per-leg failure journal with closed vocabulary,
phase/peer/sequence/attempt counts, and validates row identity/group/state/dirty
age before later queries. The original query, leg and absolute readiness bars
remain unchanged; HTTP 503 and semantic failures cannot be retried into success.

New full-shape two-receiver controls complete six healthy legs / twelve B/A
folds around the timestamp-only causal RED and exact restored UC/VPN controls.
All four local review receipts are CLEAR, all fourteen owned processes reaped,
and all seven attempted-leg snapshot journals are empty. Zero local failures
do not exercise retry at the larger workload. All local timing/RSS/CPU-cost
fields are null; the separate v3 compact cannot replay raw packets or ownership.
Preserve the older control and invalid-attempt JSON bytes as history.

[Run 38728500056](https://github.com/lance0/rustbgpd/actions/runs/38728500056)
was dispatched at 2026-10-15T11:36:09Z with that exact head. All four jobs failed;
independent frozen replay reproduces all four INVALID finalizers. Only two of
24 required legs and four of 48 operations complete, all in UC flat arms.
Both UC candidate arms start but neither completes B; neither VPN leg completes.
There is no eligible median, worst, cost or memory comparison.

UC no-refusal fails on actual HTTP 503 with a logged 200 ms RIB probe timeout.
UC pressure and both VPN cells first fail on the native 250 ms readiness
checkpoint deadline. All ten ordinary snapshot errors match the closed retry
whitelist; later native failures still stop the run. VPN no-refusal's sampler
exit 1 and retained fixture are secondary cleanup evidence. Failed-leg final
resource/reaping/reset boundaries remain unavailable, not zero. The two completed
flat legs pass full frozen validation; UC pressure's cumulative withdrawals are
192 at B and 192 at A, meaning 192 new B and zero new A.

The [failure summary](../perf/artifacts/update-group-recovery-wire-mass-dirty-2026-10-15/invalid-hosted-baf-attempt.json)
retains four archive/source/binary pins and all 317 file digests. The earlier
controls and failed attempt stay byte-preserved and unpooled. The later
`a1854eee` repair and controls are recorded below without reassigning the failed
result. Whole-system release qualification remains held. Actual
release-candidate soak remains pending, the dataset acknowledgement defect is
separate, and EVPN ownership remains disabled.


### `a1854eee` local controls and recorded hosted source

Published source `a1854eee2f5b67d4a6198999f7e497e9ff9924fe` includes the
[primary-peer replay readiness repair](https://github.com/lance0/rustbgpd/pull/3171).
Its separate v4 controls complete six healthy two-receiver legs / twelve exact
B/A folds around a genuine timestamp-only causal RED and byte-identical restored
UC/VPN success. All fourteen local processes are reaped; all seven snapshot
journals are empty. The new [compact control summary](../perf/artifacts/update-group-recovery-wire-mass-dirty-2026-10-15/local-correctness-controls-v4.json)
binds default builds, distinct binaries and the 9,016-entry tracked input roster.
That roster is not an exhaustive list of compiler-opened/generated inputs.
The independent closure is CLEAR_LOCAL_CORRECTNESS_ONLY; local timing/RSS/cost
remain null. Earlier compact evidence stays immutable and unpooled.

At recorded main `594b0ceb30896c7a864b1a0d730df4051ef080d7`, the production,
protobuf, Cargo and inventory path scopes match `a1854eee`; harness/workflow
inputs differ. This is source evidence, not whole-tree or exact-main measurement.
The equality check refers only to that historical `594b` reference, not later
main such as `ed1d70d3a7363058ca73f300feff1af88d920dd8`.
[Run 38744510988](https://github.com/lance0/rustbgpd/actions/runs/38744510988)
completed at `a1854eee` with one valid cell and three INVALID cells, recorded below.

The later cleanup-only `987ed07828df2227f6ffd48ef9f4230cd689b2b3` changes only
the late wrapper EXIT handler and its tests. All other tracked files and wrapper
commands outside that handler match `a1854eee`; runtime, controller, native
stimulus and fixed bars are unchanged. Any accepted data keeps its actual
`a1854eee` source pin. The valid UC cell independently clears actual outer
invocation, frozen finalizer, job and cleanup/ownership checks; an early
`driver.exit=0` marker alone is never accepted. Other failed/incomplete boundaries
remain unavailable. The whole-system decision stays open, with actual
release-candidate soak pending and EVPN ownership disabled.


### Third hosted attempt: scoped UC pass, full matrix unqualified

The `a1854eee` run attempts ten of 24 required legs. Seven legs / fourteen
operations qualify; sixteen native folds are observed, with two belonging to
an ineligible UC-pressure candidate leg. Only UC no-refusal supplies its complete
six-leg / twelve-operation candidate/flat comparison at twelve receivers, each
with 1,000,000 IPv4 plus 230,000 IPv6 keys.

| UC no-refusal trigger-to-fleet-fold | Flat (s) | Candidate (s) | Ratio | Original limit (s) |
| --- | ---: | ---: | ---: | ---: |
| Median | 45.504123 | 43.305023 | 0.951673 | 50.084535 |
| Worst | 46.836414 | 44.428562 | 0.948590 | 51.550056 |

Both satisfy `candidate ≤ flat × 1.10 + 0.030 seconds`. Daemon-cgroup peaks
(maximum of three complete legs per arm) are 2,345,836,544 flat versus
1,972,015,104 candidate bytes. Held logical proof charge is 472,322,272 versus
46,127,368 bytes at the same 14,760,000 entries; logical credit is not allocated
bytes or attribution of the total cgroup peak. All 542 UC probes return 200,
maximum 45.264656 ms and gap 1.001071167 s, with complete operation brackets.
All four fallback causes remain zero including startup; validated complete-leg
caps/OOM/swap/cleanup pass. Five ordinary snapshot retries (four flat, one
candidate) are part of this observed protocol, not attributed CPU improvement.
Only the explicitly captured reset-disposition/inactive-EVPN metrics are zero;
no general all-family reset total is inferred.

UC pressure reaches candidate B/A native folds and readiness PASS, but its
sampler then raises `KeyError: VmRSS` and leaves exit/footer/fixture/raw-roster
requirements incomplete. The leg and cell remain INVALID; only its flat leg
qualifies. Both VPN cells fail initial flat/B on the native 250 ms readiness
deadline before the first fold. VPN no-refusal also has a secondary sampler
cleanup failure; pressure records no secondary cleanup error. No blocked stack
or proven runtime cause follows from those deadlines. Other three cell cost
and memory comparisons are unavailable.

The [third-attempt compact evidence](../perf/artifacts/update-group-recovery-wire-mass-dirty-2026-10-15/hosted-a185-attempt.json)
retains four API-linked archives, source/binary pins and all 497 raw-file hashes,
including valid per-leg data and failed/incomplete evidence. Earlier JSONs and
runs remain immutable and unpooled. Sampler/readiness follow-ups and fresh full
qualification remain open; no later fix is claimed here. Neither latest main,
actual release-candidate soak, dataset acknowledgement recovery nor EVPN
activation is qualified by the single-cell pass. Release qualification remains held.


### `72549e20`: four INVALID cells after reviewed fixes

The separate [recorded attempt](../perf/update-group-recovery-wire-mass-dirty-2026-10-15.md#recorded-72549e20-four-invalid-cells)
at `72549e20deb639cb75cd10cf28b46010dbd8bed8` leaves all four frozen cells INVALID.
Five legs were attempted; only one UC-pressure flat leg / two operations is
eligible. Six native folds exist, four in incomplete legs; no paired convergence,
cost or memory ratio qualifies. The compact preserves 296 raw-file hashes,
source/binary pins and actual failed completion statuses. The overall workflow
is CANCELLED while all four receipt jobs are FAILURE; logs do not establish a
cancellation initiator, delivered signal or exact instant.

UC post-fold sampler ownership guards lack mismatch operands; VPN no-refusal
has a native deadline followed by secondary sampler failure; VPN pressure's
compound source guard lacks the failing row. No underlying runtime cause or
precise failed source predicate is inferred. Nine strict ordinary snapshot
retries do not waive those failures or supply missing final boundaries.

The same-source V5 local controls separately clear six healthy two-receiver
legs / twelve folds, genuine timestamp-only causal rejection and restoration,
seven empty journals and fourteen reaped processes. Their timing/RSS/cost remain
null. Main `a04497026215ff6ee79543f2ba84e285bd92bb25` includes the reviewed
retirement/reservation and sampler fixes, but differs through later BGP-LS/ORR
production changes and qualification wiring. Its ordinary CI and bounded M122
witnesses are separate validation, not literal-tree, performance or RC equivalence.

All earlier data remain source-pinned and unpooled, including the historical
`a1854eee` single-cell pass. Full-matrix qualification and an actual identified
release-candidate soak remain required; the separate dataset acknowledgement
path and EVPN ownership-off boundary are not qualified here.


### `4dac2d09`: two unicast passes, VPN qualification still open

The separate [wire-driven receipt at `4dac2d09`](../perf/update-group-recovery-wire-mass-dirty-4dac2d09-2026-10-15.md)
records two complete UC cells and two INVALID VPN cells. UC no-refusal passes
its original `flat × 1.10 + 0.030 s` median/maximum bars at 0.950252/0.938036 times
flat. UC pressure passes correctness, availability and resource bars, but costs
**1.430931 times flat by median / 1.406350 by maximum**; those descriptive pressure
costs are not governed by the no-refusal relative bar. Candidate pressure holds
47,974,568 logical proof bytes versus flat's 511,684,448, with different bounded
proof coverage. Logical charge is not RSS or attribution of total cgroup memory.

Retain indexed shared pure-unicast proofs, supported by the component result and
this no-refusal comparison. VPN-negotiated groups retain exact flat full-OLD
proofs; both VPN cells fail initial flat/B on the unchanged 250 ms readiness
deadline before any fold. No underlying daemon cause or VPN cost/resource result
is established. Full qualification remains **UNQUALIFIED**, release remains held,
and an actual identified release-candidate soak is still required. EVPN ownership
stays disabled; the separate dataset acknowledgement path is not qualified.

The measured source remains `4dac2d09f661501ef476196c7b68d5ec3df2e1be`. All tracked
modes, types and Git blobs outside the ten qualification harness/workflow paths
match historical main `f95dd04df0eca75b1ccaefae060e68c557771d56`, not literal tree
or RC measurement equivalence. Local controls remain at their actual `123847d7` source.
All earlier dated amendments and evidence, including the four-attempt failed
receipt and `a1854eee` single-cell pass, remain unchanged and unpooled.

## Amendment (2026-10-16): shared VPN full-OLD capture

Exact flat full-OLD proofs for VPN-negotiated groups do not fit the unchanged
caps at full-table scale. A 1.23M-key flat proof charges about 39 MB, so the
512 MiB daemon limit holds about thirteen. In the full-VPN recovery-memory
cells the remaining members took the counted `daemon_limit` fallback, which
disqualifies the shape.

VPN-negotiated groups now use the same immutable group pool as pure-unicast
groups. The pool universe holds the group table's unicast and VPN keys. Its
`u32` index keeps the slab-slot section for unicast rows and appends an
open-addressed VPN section, at most two-thirds full and never full. A VPN row
hashes its exact route key and path ID, probes linearly, and accepts a position
only when the pool key at that position equals the row key; a miss is a sparse
addition. VPN rows therefore need no slot, binary search or slot-churn budget.
The index is built once with the pool and charged before allocation under the
unchanged 64 MiB per-peer and 512 MiB daemon limits. At 1.23M VPN keys it adds
about 7.4 MB to the shared pool. Empty and incremental admission for these
groups creates the same indexed pool.

The probe uses the RIB's documented FxHash tradeoff for peer-fed route keys.
The capture-scan harness still measures VPN as an explicit flat control, so
this amendment records no shared-VPN capture-cost result. Flat fallback,
conservative withdrawal and the receipt's disqualification rule are unchanged.
Private and regroup captures stay flat.

Each table also carries a VPN key-set version: a process-unique table id plus
a count of VPN key additions, removals and clears; replacing an existing
route's value keeps it. A pool records the version of the table it was built
from. While the versions match, every projected VPN row is a pool key, so the
shape pass counts VPN rows without probing, and a projection that covers all
pool VPN keys sets that whole bit range. A partial projection on a current
pool probes without additions; any version mismatch takes the exact probe path.

Group tables also log their last 4,096 VPN key-set changes; a full log or a
clear restarts it. A pool whose version the log still covers is treated as
current plus those changes: shape skips row probes and counts logged keys that
are present but not pooled as sparse additions, and a full projection sets the
pool's VPN range, clears logged removals and adds logged insertions. Partial
projections and uncovered gaps keep the exact probe path.

**Result: the common-family capture-cost bar passes with shared VPN capture.**
The [shared VPN capture-scan receipt](../perf/update-group-recovery-vpn-capture-scans-2026-10-16.md)
measures the production `vpn-pool-shared` path. At `ed597e86` every full-uc and
full-vpn cell is at or below 1.10× flat, in both OLD orders, with zero refusals;
full-vpn ranges 0.243–0.275×, older-sparse included. The first run at
`0d84eb98`, before the key-change log, is retained as FAIL: churned full-vpn
cells were 3.66–4.68×. This closes the component capture-cost question for
shared unicast and VPN recovery. Whole-system mass-dirty qualification and the
release-candidate soak are recorded separately. Changes beyond the 4,096-entry
log still take the exact probe path, and EVPN ownership remains disabled.

## Amendment (2026-10-26): shared VPN announce encoding

Clean VPN members whose source and RT-Constrain filters retain the complete
announcement inventory now share one `Arc` payload and progressive encode cell.
Members with a different view or unsettled recovery retain private payloads;
exact-export reconciliation detaches a changed view before transport can reuse
another member's chunks. Each member still admits its own withdrawals before
announcements and its terminal markers afterward.

The existing real-RIB-to-session wire comparison now includes VPNv6, VPN label
changes and a VPN source flip, with an explicit shared-VPN-envelope witness.
It compares each receiver's ordered per-key NLRI and prepared attribute bytes,
including the MP next hop and EoR coverage, against the forced-private run.
This is correctness coverage for that scenario, not scale qualification or
permission to enable EVPN ownership.

## Amendment (2026-10-26): dormant shared EVPN announce encoding

The dormant owned-EVPN path now reuses the progressive announcement encoder.
Clean members share one route payload and encode cell when they admit the same
changed inventory. Source-excluded views, retained recovery, complete feeds and
exact-export refusals remain private. The shared inventory is sorted once;
member-specific filtering detaches it, and retirement checkpoints release route
bodies cooperatively. Before reuse, transport checks the complete export
profile and that the envelope carries the same family payload allocation the
encoder bound at election, so a cell that reaches a different unicast, VPN or
EVPN inventory falls back to private encoding. It sends each member's
withdrawals first and keeps terminal markers last.
A failed or canceled producer wakes followers to complete private encoding.

The real-RIB-to-session socket comparison covers Types 1–5, IPv4 and IPv6 next
hops, source changes, label changes, withdrawals and EoR coverage. All three
peers originate and receive routes. It requires an actual shared-EVPN-envelope
witness in the owned run and none in the private control. Separate component
controls cover shared payload identity, member-local rejection, one-slot writer
ordering and cancellation after partial publication.

Production `owns_evpn` remains false. A constructor available only with
`bench-internals` enables a stable, initially empty non-RTC fixture; it rejects
late activation and creation of an owned destination after EVPN population.
It adds no daemon configuration, RPC or environment switch. RTC, Add-Path and
per-client-best exclusions remain in force. The fixture receipt reports actual
ownership, dirty state and recovery-ledger charge; logical charge is not RSS.

These are preparation and correctness controls. They establish no memory,
readiness, throughput or scale result. Full feeds still encode privately, so a
large initial feed is not an encode-once qualification. Production activation
still requires the separately accepted qualification and approval.

## Amendment (2026-11-02): dense slot IDs for EVPN recovery provenance

The EVPN recovery ledger replaces its shared key universes and per-member
sparse key copies with ledger-wide slot IDs. A mass-dirty attribution at the
150-receiver recovery shape found that 96.5% of the peak provenance charge was
per-member copies of keys added after the group's shared universe was built:
every member that captured against a stale universe stored its own 64-byte copy
of each churned key. Admission-time copies were negligible. Rebasing the
universe more often would bound only the capture term and keep a second
representation; this amendment removes the per-member copy instead.

**Representation.** The ledger owns one slot space. Each slot stores a key once,
with a holder count, and a hash index maps a key to its slot. Each recovery
record, primary or snapshot, holds its slots either as sorted slot IDs or as a
bitset over slot IDs, whichever is smaller, plus the slots pinned by an
outstanding admission reservation. Sorted IDs cost four bytes per key; a
bitset costs one bit per slot up to the record's highest slot. A record changes
back from a bitset only when sorted IDs would take at most half its size, so
its size cannot flap. The slot space belongs to the ledger, not to a group: a
retained proof survives regroup, group retirement, private capture and the
private-to-owned handoff without rebinding, and groups that stage the same keys
share their slots. Slot IDs never leave the ledger; proof views expose only key
membership, the admitted count and key iteration.

**Lifecycle.** Capture, admission and snapshot increment a slot's holder count
for each entry they add, and each reservation pin increments it once. Removing
an entry or dropping a pin decrements it. A slot whose count reaches zero leaves
the index and becomes free; only then can a later key reuse it. The holder count
covers every primary entry, snapshot entry and pin, so a key and its mapping
remain until every record that can reference the slot has released it, and
reuse cannot make an existing entry name a different route. A new key takes the
lowest free slot.

**Settlement.** When a record releases its holdings at finish or retirement,
the ledger settles the space: it frees the whole space when no slot is held,
trims free slots from the top, and, once at most a quarter of the remaining
slots are held, renumbers held slots into a dense prefix, preserving their
order, rewrites every record's entries, bitset and pins and the index, and
shrinks the space. A drained peak therefore returns its capacity even while a
slow member holds one of its highest slots. Settlement never runs inside
admission, so final application stays free of allocation; a withdrawal that
drains the space waits for the next finish or retirement. Renumbering and
shrinking are optional maintenance: a daemon-cap or allocation refusal leaves
the committed state unchanged. Renumbering costs one pass over the slots and the
index plus one over every record's entries, bitset words and pins. It offers
the readiness checkpoint at the ledger stride; a component probe at 1,500
members with large bitsets measured about 0.3 s in total with gaps of about
1 ms between checkpoints. It runs only after at least three quarters of the
slots have drained.

**Admission.** Reservation interns and pins each announced key the record has
not already admitted, then sizes the record for those slots. Final application
then only changes entries: it allocates nothing, and a release elsewhere cannot
free a slot it still needs. Every withdrawal must name an admitted slot, and
each newly admitted announcement must have been pinned. Application validates
the whole batch before it mutates, so an unknown or repeated withdrawal is
refused unchanged and still requests section E's reset. A key withdrawn and
announced in one batch remains admitted. Announcements stay sorted and unique,
so a repeated announcement is refused rather than sent twice. Withdrawals need
only be distinct; the emitter sorts them, and the ledger does not depend on it.
A proof's iteration order is slot order; callers that need key order sort their
own output. A clean member's refresh replay reserves and applies nothing: it
holds no proof to admit into (2026-11-10 amendment).

**Hashing.** Keys are chosen by peers. An unkeyed hash is invertible, so a peer
could build distinct keys that all reach one bucket and make each insert,
lookup, rebuild and delete probe the same run. The route maps accept that
exposure because hashbrown filters probes by tag and a prefix limit bounds a
peer's keys; this index, with linear probing and backward-shift deletion, would
turn it into quadratic work in a single non-yielding call. The slot index
therefore hashes with a per-space random `SipHash` key, which keeps every probe
chain expected constant length. Its own arrays remain exactly charged.

**Cost.** Capture walks the member's existing old projection once. Each key
costs one keyed hash, one lookup, an insert on first sight and an appended
entry, with no ordering of keys and no search of a universe; sealing sorts only
a result small enough to stay as sorted IDs. Membership tests, reservation and
application cost one lookup per key. Ledger loops over keys and slots, release,
renumbering and index rebuilds offer the readiness checkpoint at a fixed
stride. The manager passes its checkpoint through capture, sealing,
admission, finish and retirement, and snapshots take one too. No checkpoint
runs inside a comparison. Members that begin capture in the same owned pass
share one walk and one interning of the keys (2026-11-11 amendment).

**Accounting.** The daemon cap is unchanged and still provisional. The daemon
charge is exact for the ledger's own allocations: its header, record array,
each record's entries or bitset and pin capacity, and the slot space's keys,
holder counts, free bits and index. Growth, renumbering and shrinking charge new
storage beside the old before allocating and reconcile to the actual capacities
afterwards. A slot of capacity costs 76⅛ bytes: the key, its holder count, two
index buckets and a free bit. Each peer is charged its records' own storage plus
80 bytes, that cost rounded up, for every slot it holds through an entry or a
pin, which is the cost it would impose as the slot's only holder. Capacity above the held slots is charged to the
daemon, not to a peer; settlement returns it as slots drain. The
peer cap is 22 MiB. At 80 bytes per held key that admits at least 262,144 held
keys, including a capture's entry buffer, which the earlier 64-byte charge per
universe key allowed under 16 MiB. A lower ceiling would refuse every recovery
of a member holding between the two, and because an initial feed reserves
through the same path, that session would reset and reconnect in a loop.
Allocator overhead, route bodies and RSS remain separate qualification
surfaces. A clean member is charged its record only: a refresh that sends its
terminal markers allocates and charges nothing (2026-11-10 amendment).

**Evidence status.** Component tests pin retention across churn, finish and
snapshot; adversarial reuse with a retained snapshot, a pin and a slow holder;
exact accounting with bounded slot reuse under sustained churn; renumbering
after a skewed peak; renumbering with pins, snapshots, an open capture and both
representations live, in a fixed case and a seeded interleaving model; settlement
after, never inside, application; the most work between readiness checkpoints;
linear index work for keys built to collide under an unkeyed hash; and the cap
boundary. While the ledger has at most 512 slots and 64 records, test builds
recount it at the start of every public call and when it is dropped, so
manager-level flows run the same check; larger tests recount explicitly. A
deterministic differential drives owned and private managers through capture
under backpressure, recovery, a refresh replay, admission into a retained
proof, a renumbering settlement, churn and full withdrawal, and requires equal
routes and no withdrawal of an unheld route; the existing update-group and
selection-deferral oracles do not enable EVPN ownership. A synthetic probe at ten times the measured receiver
count checks the ledger peak against the qualification bar. These are component
results. They do not qualify the recovery memory envelope, readiness or replay
cost, and production EVPN ownership remains disabled until the mass-dirty and
replay qualifications pass on this representation. The differential's refresh
is deferred behind a blocked writer and answered for a dirty member, so it
still runs the proof cycle; the clean replay has its own evidence in the
2026-11-10 amendment.

## Amendment (2026-11-10): a clean member's refresh captures no proof

A ROUTE-REFRESH answer for an owned EVPN member captured the member's proof,
replayed its table through that proof, matched the proof against the projection
and released it, all in one actor turn. For a clean member that cycle proves
what section E already states: its admitted set is its eligible projection. An
attribution of a 20,000-row replay on a shared host put about 31 ms of a 52 ms
owned replay in that cycle, against about 29 ms for a private replay, and
removing the cycle in a diagnostic build closed the gap. Those are diagnostic
timings, not a qualification.

**Invariant.** A grouped EVPN member holds a Ready proof exactly while it is
dirty or owes a terminal marker (End-of-RIB or End-of-RIB-for-refresh); a
member with a pending reset recovers through that reset instead. Every other
member is clean: its admitted set equals its current eligible projection,
including the exact-export rejection overlay. The first missed admission and
the sparse renewals behind an owed marker already kept this for ordinary
deltas. This amendment makes the peer refresh keep it too.

**Clean replay.** A peer refresh for a clean member announces every row of the
group table that is eligible for the member, each with a fresh exact probe,
and withdraws nothing, because the peer holds nothing else. It captures no
proof and mints no completion receipt. A row the probe rejects was admitted
unless the overlay already listed it, so it is withdrawn in the same envelope
and leaves the admitted count; the probe result updates the overlay, which
keeps the admitted set equal to the projection. The replay's admission fence
is the clean state itself: the commit is refused unless the member is still
clean on the same session, channel and table stamp the walk read.

A member is clean only when all of these hold: it is not dirty; no reset is
pending; its recovery handle exists and is dormant; it has no completion
receipt; it owes no End-of-RIB; it has no unreleased private EVPN row; and the
group's projection is complete. Any other member, and every replay that is not
a peer refresh, takes the proof cycle unchanged.

**Section E: the second capture seam.** A refused commit sends nothing, so the
member's admitted set is unchanged and the dirty mark that follows captures it
as any first missed admission does. An admitted replay strips its terminal
markers from the data and sends them behind it in the same turn. If the writer
refuses them, or a hold keeps them back, they stay owed past the turn, and the
invariant requires a proof. The refresh tail captures it then, before the turn
ends. Nothing can stage the group table between the replay's walk and that
capture: the readiness checkpoints inside the turn answer only the read-only
readiness lane. The proof therefore equals the admitted set, the completion
receipt records the owed markers, and the member is in the state the proof
cycle leaves behind an owed marker. Later deltas renew it sparsely; the resync
tick retries the marker and never captures. If the markers leave in the
refresh turn, no proof ever exists.

**Refusal.** A capture the ledger refuses at this seam takes section E's reset
path: the member goes dirty behind a pending reset, and a receipt without a
proof releases no marker.

**Admission and accounting.** A clean replay makes no ledger call that
allocates: no capture, reservation, pin or application. The member's ledger
charge and peak do not move unless the tail captures. The admitted count is
maintained from the envelope as for an ordinary clean delta.

**Evidence status.** Unit tests pin: a clean refresh passes no capture
checkpoint and leaves the peer and daemon ledger usage, peaks included,
unchanged; its envelopes equal those of the proof cycle for the same member,
with and without a row the exact probe rejects; a refresh deferred for want
of an outbound slot does no work that grows with the table; a stale fence and
the selection gate refuse the commit with nothing sent and no receipt left; a
rejected row is withdrawn and a later accepted one announced, with the
admitted count following; a refused marker and a held marker each capture in
the refresh turn with the proof equal to the admitted set, and their retries
pass no capture checkpoint; a table change in the next actor message lands on
either outcome; a member that leaves its group before the marker retry keeps
its rows and marker debt through the private handoff; a ledger refusal at the
seam resets and sends no marker; and each condition of the clean definition
has a case that refuses the proofless replay. A member that already holds a
proof or marker debt still runs the proof match. These are component results
with EVPN ownership enabled in tests. The replay-cost and recovery-memory
qualifications have not been run on this change, and production EVPN ownership
remains disabled.

## Amendment (2026-11-11): members of one owned pass share the capture walk

The 2026-11-02 cost paragraph prices one member: its capture walks the group
table once and pays one keyed hash and one index lookup per key. An owned pass
begins a capture for every member that is dirty, forced or has a full writer
and holds no proof yet, before it stages the table. Each of those captures
walked the whole table, so N members beginning in one pass cost N walks and N
hashes of every key inside one actor turn. One diagnostic mass-dirty run at
150 members, not a qualification, saw an actor turn of more than a second in
which 69 members captured. The readiness lane was served throughout; every
other actor input waited.

**Shared walk.** For a member with no RT-Constrain filter and no exact-export
rejection, section E's eligibility has one term that depends on the member:
it does not receive the rows it sourced. The pass therefore walks the table
once for all such members. The walk checks the projection is complete, keeps
the rows the group's sessions may carry, interns each key once and records
its slot beside its source peer. Each member then takes every recorded slot
except those it sourced: its rows are counted, its entry buffer is reserved
once, their per-slot credit is taken once, and each row costs a holder count
and an entry. It is sealed before the next member appends. The walk still
runs before the batch's projection change, from the prior clean view.

**Fallback rule.** A member shares the walk only when all of these hold: its
capture would begin in this pass (its record is absent or dormant); it has no
RT-Constrain filter; and its exact-export rejection overlay is empty. Every
other member takes its own capture, unchanged, in the same pass. When fewer
than two members qualify, or fewer than two are left after registration, the
completeness check and the unreleased-private-row check, each takes its own
capture. A group that negotiated RT-Constrain does not own EVPN, so the
filter condition is a guard that matches the single capture's own filter; no
owned group reaches it today. A capture taken at any other seam (a late
refusal after staging, a refresh, a membership change) is one member's and is
unchanged.

**Result.** The shared walk seals for each member the proof one capture per
member seals: the same rows, with the same holder counts and the same 80
bytes charged per row. It does not promise the same representation, and so
not the same bytes of storage or the same answer from a cap a member sits
within those bytes of. Five things differ, none of them in the rows of a
proof:

- Slot IDs follow interning order: table order here, member by member
  before, and in either case the lowest free slot first. Sealing keeps a
  proof as a bitset when the bitset up to its highest slot is smaller than
  four bytes per row, and otherwise keeps the entry buffer. With N rows and
  a buffer of C entries (the power of two at or above N, at least 16), a
  sealed proof's storage is therefore at least the bitset over N slots, N / 8
  bytes rounded up to a 128-byte step, and at most 4 C bytes, in every
  numbering. Two numberings of the same rows can differ by up to 4 C less
  that bitset: under 8 bytes per row, beside the 80 charged per row. One
  sourced row is enough: with slots 0-127 free below another proof, a member
  capturing 128 of 129 new rows alone holds slots 0-127 in a 128-byte bitset,
  and through the shared walk holds 1-127 and one slot above the other
  proof, in a 512-byte buffer. Separate captures already depend on numbering
  in the same way, through member order and slot reuse. The peer and daemon
  caps meter the charge actually made, whichever representation it is.
- A member's own capture doubles its entry buffer as it goes, and the last
  doubling charges both buffers beside the slots held so far. With a record
  of R bytes and D bytes of bitset credited at sealing (zero for a proof
  that stays entries), its peak is R + max(46 C, 80 N + 4 C + D). The shared
  walk reserves the C entries once, so its peak is R + 80 N + 4 C + D. For
  equal D the two are equal unless N is within about 5% above C / 2, where
  the shared peak is lower by 46 C - (80 N + 4 C + D). A peer cap inside
  that gap refuses the member's own capture at the doubling and admits the
  shared one, which then seals a proof charged what its own capture retains
  under a cap that admits it.
- A member whose own peer cap refuses the capture is exhausted holding no
  row, whether the cap refuses its whole credit or, with every entry taken,
  its bitset at sealing. Its own capture stops at the cap holding the rows
  before it. Both reset the session, and nothing reads an exhausted record's
  rows.
- The daemon peak includes the slot list described below.
- If every sharing member exhausts its own credit, the slot space has grown
  for the whole table, and the rows nobody took are free again until the
  space next settles. Separate captures would have stopped growing it at the
  first refusal.

**Slot list.** The recorded slots live in one list inside the ledger call:
twelve bytes per table row, reserved once at the table's length, so it never
resizes. Section E charges reserved capacity, and this is charged to the
daemon, not to any peer, before it is allocated, and refunded before the call
returns. The list holds each slot it names, so a key no member has taken yet
cannot be reused under it; those holds are released before the call returns.
Slot IDs still never leave the ledger and no state outlives the call.

The list stays charged while each member appends and is sealed, so the daemon
total a member's entry buffer or bitset is checked against is larger than the
one its own capture would meet. A daemon-cap or allocator refusal met while
the list is charged therefore never exhausts a member. Wherever it lands (the
list itself, slot-space growth during the walk, or a member's own storage),
the walk stops sharing: members already sealed keep their proofs, the member
that met the refusal gives back the entries it had taken and their credit,
the list's holds and charge are released, and that member and every later one
take their own capture, which meets the cap without the list. Only a member's
own peer cap exhausts it, and the others complete.

**Withdrawal order.** A proof iterates in slot order, and callers that need
key order sort their own output. A replay that emits proof-derived
withdrawals without sorting them (the private handoff and the resync walk of
the admitted set) therefore puts them in slot order. The set of withdrawn
NLRI is identical; their order inside an UPDATE can differ from separate
captures, as it already could between two member orders. A grouped member's
commit sorts its withdrawals and is unaffected.

**Complete feeds for a full writer.** A member captured before staging
because its writer was full is not dirty yet, so the member loop reached it
with a retained proof and built it a complete feed, a second walk of the
table, whose commit was then refused for want of a writer slot. One
diagnostic run at 150 members attributed 643 ms of a 921 ms actor turn to 71
such builds, every one refused. The pass now asks first whether that commit
would be refused, with the commit's own checks in its order: the feed's seal,
with its receipt minted as the build mints it, is current; the member has an
export encoder; the member's delta is not empty, so the commit is not a
suppressed no-op; and the one-envelope operation the commit asks for is
refused because the channel has no room. When all hold, the pass counts the
refusal as the commit does, serves readiness as the commit's failure tail
does, and leaves the member as that refusal does: its proof retained, its
receipt minted, the member dirty for the resync that builds the feed once the
writer drains. In every other case it builds and commits as before; that
includes a member whose own delta is empty, whose empty feed commits without
a writer slot, and every refusal that is not the full writer. A receiver can
free a slot at any moment, so this is the refusal of a commit attempted now,
as the commit's own was.

**Readiness.** The shared walk takes the ingest readiness owner when none
holds the lane, as one member's walk does. It offers a checkpoint for every
table row visited by the completeness check and by the walk, and at the
ledger's stride of 64 while interning, while each member appends and while
the list's holds are released; allocations stay bracketed. The work between
two checkpoints is at most 64 appended entries. The member-boundary service
of the owned pass is unchanged.

**Evidence status.** Unit tests pin: from one starting state, the shared pass
and one capture per member leave identical proof keys, Ready state, per-peer
charge and peak, holder counts, slot usage and retained daemon charge, for a
group that includes members that sourced rows, a member with a rejection
overlay, a member that already holds a proof, rows the group may not reflect,
and a group whose sendable set gains RT-Constrain, where neither captures;
the daemon peak differs by no more than
the slot list; the ledger's index probes do not grow from 2 to 16 members
beginning in one pass, and do when sharing is disabled; the slot list is
charged while it lives and the daemon charge returns to its baseline; across
daemon caps from "the list fits" to "the whole walk fits", with the slot space
already grown so that each refusal lands on a member's entry buffer or
bitset, no member is exhausted, sealed members stay Ready, the refused
member's charge returns to its record alone, and every member ends with the
proof, charge and peak separate captures leave; one allocation refused at each
point of a three-member pass in turn (the list, slot-space growth, each
member's buffer growths and bitset) leaves every member Ready with no reset
pending; a peer cap every member exceeds exhausts each holding no row, and
so does one that admits a member's credit and refuses its bitset at sealing,
while the next member still captures; the
per-peer peak equals the formula above on both sides of the doubling band and
the retained charge is equal in both; a peer cap inside the band refuses a
member's own capture and seals the shared one at the same retained charge;
at 0, 1, 15, 16 and 17 rows the shared charge and peak equal the per-entry
capture's; on a fragmented slot space the shared walk and separate captures
seal the same rows in different representations, 384 bytes apart for one
sourced row, each within the storage bound above, and a peer cap one byte
under the shared need refuses the member holding nothing with no slot
leaked; a sharing member with an unreleased private row is refused
alone, an incomplete projection refuses every sharing member, and a single
member left after those checks takes its own walk; interning, each member's
appends and the release of the list's holds do at most 64 units of work
between two checkpoints; with no free slot below the new rows, two
numberings differ by no more than the bitset bytes covering a member's
sourced rows; and a pass over four members with full writers builds no complete
feed where it built four, with the same member state, receipt, refusal count
and table stamp and forced readiness services after the pass, and the same
envelopes, route bodies included, once the writers drain,
while a member whose delta is empty still builds and commits its empty feed.
The readiness regressions for refused owned passes hold with the walk's new
checkpoint count. These are component results with EVPN ownership enabled in
tests. The turn-length, cost and recovery-memory qualifications have not been
run on this change, and production EVPN ownership remains disabled.

## Amendment (2026-11-16): a clean member's regroup captures no proof

A member that moved between two owned EVPN groups captured a proof of its
actual OLD before anything moved, built its feed, and then, inside one commit,
reserved every key against that proof, counted the planned admission through
it, preflighted and applied the batch into it, matched the result against its
NEW projection and released it. For a clean member none of that decided what
was sent: its feed is the difference between its two eligible projections, and
the proof was built and released in one actor turn. One untimed, instrumented
attribution of an export-policy reload that moved 148 of 150 members, at 250
routes per client, put about 46% of each owned member's turn in that cycle:
about 13% in the capture and the rest in the commit-side passes. The private
path has no such work. Those are shares from a diagnostic build, not a
qualification.

**Rule.** Section E requires the proof at the first missed admission. The
regroup seam took it before it knew whether the admission would be missed. A
clean member's regroup now takes none unless its admission is missed. The
unicast cohort transition already works this way (only a member whose
envelope fails captures keys), and so does the clean refresh of the
2026-11-10 amendment.

**Eligibility.** All of these must hold when the member leaves OLD. Any other
member takes the proof cycle unchanged.

1. OLD owns EVPN, and NEW is an installed table that owns EVPN and has a
   valid stamp. An absent or deferred destination and a private destination
   are excluded. So is a destination still being prepared for a policy
   transition, which a join discards and rebuilds: only the join-time build
   makes a table own EVPN, so such a table never satisfies this condition.
2. The member is clean in OLD by the 2026-11-10 definition: not dirty, no
   reset pending, a dormant recovery handle, no completion receipt, no
   End-of-RIB owed for EVPN, and no unreleased private EVPN row.
3. Its commit can be attempted now: the channel has room, no whole-table
   operation of the member is live, it has an exact export encoder, EVPN
   selection is not deferred, and no selection gate holds the member's
   resync. The first four only avoid building a feed whose commit would be
   refused: without them the member captures after the pass instead of
   before the move, and the wire is the same. The last is different. A
   held member's commit salvages the withdrawals of exempt sources (a
   removed blackhole route, for one) from a batch the gate otherwise
   refuses, and that salvage needs the member's proof. Without this
   condition those withdrawals would wait for the next resync.
4. The caller hands the returned feed to a distribution pass in the same
   actor turn. Every seam that regroups and then distributes does: a policy
   replacement (single, batched or paced), slow-peer isolation, a family
   becoming sendable and a conditional-advertisement attachment change.
   Session registration drops the feed, so it always captures.

When either projection is incomplete no feed can be built. The member then
captures from OLD, which is still installed at that point, as it always did.

**Basis.** The feed is built exactly as before: it announces every row of NEW
that is eligible for the member and that the member did not hold with an
equal value, and withdraws every key of the member's OLD projection that NEW
does not give it. While it walks NEW it also records `fresh`: the announced
keys for which the member held no OLD value. The member's actual OLD is then
recoverable without OLD:

> actual OLD = (the rows of NEW eligible for the member, less `fresh`) plus
> the withdrawn keys.

A row the exact-rejection overlay hid in OLD was not held, so it is `fresh`
and gets a new probe, as section E already requires of a changed candidate.
`fresh` and the withdrawn keys ride on the feed's seal as its basis, for one
actor turn. The completion receipt is minted as before, which also keeps the
dirty mark that follows the move from capturing NEW as though it were OLD.

**Commit.** Three things change, and only for a commit whose seal carries a
basis:

- Prior admission is read from the basis: a withdrawn key was held, and an
  announced key was held unless it is `fresh`. That drives the admitted count
  and the exact-rejection reconcile, so a rejected candidate the member held
  is withdrawn in the same envelope and one it did not hold is only dropped.
- The admission reservation accepts the member although it is dirty, grouped
  and holds no proof. Any other commit for that member in the same turn is
  refused as before.
- Completion has no proof to match or release. It checks that the seal is
  still current, completes the receipt and settles it; the admitted count is
  the one maintained from the envelope.

A clean regroup therefore makes no ledger call that allocates: no capture,
reservation, pin or application. The member's charge and its peak do not move.

**Missed admission.** After its member loop, the pass that was handed the
feed settles every basis at one site. An admitted feed, or one proved a
no-op, needs nothing. In every other case nothing was sent: the commit was
refused, the pass skipped the member, or the feed was never attempted. The
member still holds actual OLD, and the pass captures it from the basis with
one walk of the member's NEW projection. That is the cost of the capture it
replaces, paid only by a member whose admission was missed. From there the
member is an ordinary dirty member with a Ready proof, and the resync heals
it as it heals any refused regroup.

**Why this is safe when the last leaver retires OLD.** The capture never
reads OLD. It reads NEW, which the member has joined and which therefore
cannot be retired, and the two key lists on the seal. NEW is still the table
the feed walked: only a staging changes a table, every staging moves its
stamp, and nothing stages between a regroup and the end of its pass. The
checkpoints inside that span answer only the read-only readiness lane; a
later member's join in the same turn builds only a table that does not exist
yet. The walk does not read the member's exact-rejection overlay, which only
that member's own admitted commit writes.

**Fences and reset.** The basis is used only while the member is on the same
session, channel and recovery handle, the handle is still dormant, the member
belongs to NEW, and NEW's stamp is the one the feed read. If any of these
fails there is no trustworthy withdrawal set, and the member takes section
E's reset through the admission-invariant path; it never continues with
guessed withdrawals. The same holds when:

- the ledger refuses the capture, which is the reset every refused capture
  takes;
- a proof appears under the feed. A staging of NEW captures its dirty members
  before it moves the table, and for this member that would capture NEW's
  rows. A seal with a basis is not current once its handle holds a proof, so
  the commit is refused and the member is reset;
- an admitted envelope's completion fails. The enqueue cannot be undone and
  no proof records what it admitted.

A terminal marker left owed at completion needs a proof past the turn.
Eligibility excludes it, and completion still handles it: it captures from
the member's NEW projection, exact rejection included, as the refresh tail
does.

**Invariant.** The 2026-11-10 invariant (a grouped member holds a Ready proof
exactly while it is dirty or owes a terminal marker) now has one bounded
exception. Between a clean member's regroup and the end of the pass that
received its feed, inside one actor turn, the member is dirty with a dormant
handle and an incomplete receipt. Every site that begins a capture for a
dirty member, and so relies on such a member already holding its proof, runs
in another actor message: a staging's capture of its dirty members, the owned
pass, the policy re-evaluation, a later regroup's capture before the move, a
refresh answer for a member that is not clean, and the refresh tail behind an
owed marker. The dirty mark's own capture is suppressed by the receipt, and
the captures that guard a clean member skip a dirty one. When the pass ends
the member is clean, holds a Ready proof, or has a pending reset.

**A feed that never reaches a pass.** Condition 4 is a promise by the caller,
and every caller keeps it. Debug builds refuse to drop an unsettled basis.
Were one lost anyway, the member would stay dirty with a dormant handle and
an incomplete receipt, its commits refused, until one of the sites above
began a capture for it and took NEW's projection for what it holds; keys of
OLD absent from NEW would then never be withdrawn. Those sites share one
entry, and that entry now refuses exactly this state (dirty, grouped, dormant
handle, receipt never completed) and resets the member instead. The state is
legitimate only inside the window, where the settling pass opens its capture
in the ledger directly. A receipt behind an owed marker is complete, and
every other dirty member holds its proof, so nothing else meets the refusal.
The same refusal covers a capture attempted inside the window.

**Admitted count.** The proof cycle re-based the member's admitted count on
its proof at every regroup. The proofless commit adds the envelope's delta to
the count the member already had, as an ordinary clean delta does. The two
agree because a clean member's count is the size of its admitted set; a count
that had drifted would now stay drifted across the regroup, where it used to
be corrected, and one that underflowed would refuse the commit and reset the
session. Debug builds assert the equality when a missed admission's proof is
sealed.

**Pacing.** A missed mover's capture runs after the member loop. Its time is
added to that member's share of the pass, which is what the paced walk reads
to size the next command, so the capture is budgeted like the member's other
pass work. The command it runs in is already admitted: if every mover of one
command misses, that command exceeds its prediction by their captures, the
same work the capture before the move used to add to the recompute.

**Accounting.** An admitted mover is charged its record only, throughout. A
mover whose admission is missed is charged for the same keys as before, from
the end of the pass rather than from before the move.

The basis itself is not charged to the ledger. It is two key lists, `fresh`
and a copy of the feed's withdrawals, held from the regroup to the end of the
pass. Their combined length is at most the number of keys on which the
member's OLD and NEW projections differ in membership, which the feed's own
uncharged announce and withdraw vectors already bound, and they live for one
paced command, for each mover of that command. Section E charges copies that
outlive an operation; these do not, like the feed they ride on. They are zero
when the two groups export the same keys.

**Evidence status.** Unit tests pin: each clean mover of a paced reload
passes no capture checkpoint, builds one feed and leaves the peer and daemon
ledger usage, peaks included, unchanged, equally for fleets of 8 and 32, and
the last mover retires OLD; for three members whose feeds hold a changed row,
a fresh key, a withdrawn key, a rejected row the member held and one it did
not, where one member has a rejection overlay and one sourced a row, the
envelopes, admitted counts and overlays equal those of the proof cycle; a
regroup with nothing to send completes with no envelope; for each of those
members, with the admission missed by a skipped member, a stale seal or the
selection gate, and with the mover both an early and the last leaver, the
proof captured from the basis equals a capture of OLD taken before the move,
nothing was sent, no reset is requested, and the resync withdraws only held
keys and ends on the member's NEW projection; a moved stamp resets with the
admission-invariant request and captures nothing; a proof captured under the
feed, by hand or by a staging of NEW, refuses the commit and resets; a ledger
refusal at the basis capture resets and sends no route or marker; an admitted
envelope whose completion fails resets and is not captured over; a marker
left owed captures the admitted set at completion; a commit without the seal
is refused in the regroup's own turn; each eligibility condition has a case
that refuses the proofless path and leaves exactly the state the capturing
seam leaves; and the seam that drops its feed captures an eligible member. Further tests
pin: three movers in one pass, for every subset whose admission is missed and
for a pass that skips them all, each end with their own actual OLD as proof
or clean on NEW, heal onto NEW and request no reset; a basis with 36 fresh
keys reconstructs actual OLD; a channel that closes inside the commit resets
at completion; a capture attempted inside the window, by a staging or
directly, is refused and resets; and a feed dropped before any pass resets at
the next staging, regroup or refresh answer with nothing captured and no EVPN
route or marker after. The work-count and envelope cases apply one mover per
command; the multi-mover case is the three-member one above.
These are component results with EVPN ownership enabled in tests. The
regroup-time and recovery-memory qualifications have not been run on this
change, and production EVPN ownership remains disabled.

## Amendment (2026-11-18) — resync during EVPN selection deferral

A dirty resync that completes during EVPN selection deferral records any
remaining EVPN rebuild separately. The receiver can receive subsequent
resyncs, operator soft refreshes and peer refresh answers for its unheld
families. When selection stages EVPN, the resync tick takes over the rebuild.
It diffs against the receiver's admitted rows before its EVPN End-of-RIB.
This supersedes the in-hold refresh limitation in the EVPN row-cursor amendment.

## Amendment (2026-11-23): fresh unicast members of one ordinary pass share the capture walks

The ordinary pass captures OLD before staging for every grouped member that
is clean, has no proof and has a full writer or is forced. Captured one by
one, each member walked the group table twice, so a route-server group whose
writers were all full paid two walks per member in one actor turn.

For a member of a group without per-client-best lanes or VPN rows, the group
projection has two member-dependent terms that read existing group state:
the rows it sourced, and, for an RFC 7947 control member, the rows in the
group's control index (`rs_tagged`) that suppress toward it. Such members now
share one capture of the group's member-independent projection: one walk
counts it and records each member's excluded rows, a second builds the base
mask once and marks each member's exclusions, and each member's mask is the
base minus its marks. Each member still owns its own record on the shared
indexed pool, charged as its own capture would be; the base mask is a charged
scratch released before the pass continues. A member with a regroup baseline,
an exact-export rejection, an outbound prefix limit or a control context the
index does not hold, and any member the shared pool cannot represent, takes
its own capture in the same pass. ORF, ORR and Add-Path send peers are never
grouped. A test oracle compares every shared proof with the member's own
projection. No timing qualification has been run on this change.

## Amendment (2026-12-18): charged FlowSpec recovery

The first refused pass starts a cursor before that pass logs its keys.
IPv4 and IPv6 global and VPN FlowSpec each have a separate shared list.
The key includes the route distinguisher for VPN rules. There is no
per-receiver rule set. A change moves the key to the tail. A receiver
behind the list cap takes the existing dirty recovery path.

A step reads at most 1,024 keys and stops after the rule that spends the
remaining [weighted credit](0145-flowspec-outbound-credit.md). It diffs
current selection against admitted rules and advances only on success.
The last step frees the family's End-of-RIB. During selection deferral,
local announcements and withdrawals use a separate position. Release
logs the full inventory, including unchanged winners, and resumes from
the ordinary position. Refresh and replay absorb the remainder inside
their own operation, before their markers.

This supersedes the whole-family FlowSpec recovery described above and
in ADR-0145. BGP-LS and RT-Constrain still drain whole.

## Amendment (2026-12-19): End-of-RIB under sustained changes

A waiting End-of-RIB covers the first table, not every later change.
This supersedes the requirement above that a cursor reach the current
end of its list before sending the marker. With repeated updates to
already sent keys, that end can move as fast as the receiver reads.

After the other holds lift, each receiver remembers the list head on
its first successful step. It reads in change order through that point.
This keeps the ordinary page count and avoids scanning old keys pinned
by slower readers when the table is quiet. If the receiver is still
behind, it walks the existing key index once in key order. A change
moves a key in sequence order but cannot move it past this walk.
The first page fixes the upper key so fresh keys above it cannot
extend the walk until the list cap evicts a receiver that still reads.

The sequence position stays fixed during the second pass. That keeps
every unsent key available to the walk and to a refresh or replay that
takes over. Each page visits at most 1,024 keys, including skipped keys,
and uses the same credit rules. A refusal advances nothing. The last
page advances the sequence position only to the head seen at the start
of the second pass. The marker still waits for any keys left unstaged.
Changes after that head remain ordinary debt, including changes to
keys the second pass already visited.

For a fixed set of N keys in the shared index and pages of S keys,
the two passes take at most `2 × ceil(N / S)` admitted cursor steps.
With variable credit or rule weights, each admitted step advances
past at least one entry, so the bound is `2 × N` steps. These are
work bounds, not deadlines. New keys, held work and refused sends are
separate. A new selection release starts coverage again. Eviction
still requires recovery, and a session change drops the walk.

## Amendment (2026-12-23): charged BGP-LS recovery

On the first refusal, BGP-LS and BGP-LS VPN start a cursor in separate
shared lists. Each entry identifies an opaque route, including its NLRI
type, route distinguisher if present, payload and path ID. Both indexes
share the payload bytes. A step reads at most 1,024 keys and no more
than the receiver's available row credit. It compares current winners
with admitted routes before advancing. The marker follows the same
coverage rule as for FlowSpec.

Selection deferral pauses the walk. Release logs the full inventory,
including unchanged winners for receivers that joined during the hold.
Route Refresh still absorbs outstanding changes before its answer.
This supersedes the whole-family BGP-LS operation above. RT-Constrain
keeps that operation.
