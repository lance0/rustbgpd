# ADR-0073: Import policy explain via per-session decision cache

**Status:** Accepted — retention default **reversed to opt-in**; see
[Reversal: retention is opt-in](#reversal-retention-is-opt-in)
**Date:** 2026-05-28

## Context

`rustbgpctl` already explains *export* decisions cleanly: RIB owns
both the candidate route and the export-policy chain (export-chain
evaluation is `evaluate_export_chain` in
`crates/rib/src/manager/distribution/mod.rs`, and `ExplainAdvertisedRoute`
assembly lives in `crates/rib/src/manager/distribution/unicast.rs`), and
the RPC surface hangs off the route-explain group at
`RibService.ExplainAdvertisedRoute` in `proto/rustbgpd.proto`.

There is no equivalent for **import**. The operator question
"why didn't this route come in?" cannot be answered today, because:

- Import policy is evaluated in the transport layer at
  the `evaluate_chain_with_attribution` call sites in
  `crates/transport/src/session/inbound.rs` (for example the IPv4
  unicast body path around line 1855). A denied route drops at that
  point and never reaches RIB. Existing tests pin this behaviour.
- Adj-RIB-In holds only **accepted, post-policy** routes; a
  re-evaluation against it can answer "what would current policy
  do to this prefix" but cannot reconstruct what happened to a
  prefix that was *rejected* on arrival.
- `bgp_policy_routes_total{peer,policy,direction,action}`
  counters answer "how many," not "which prefix and why."
- `PolicyEvaluation` (`crates/policy/src/engine.rs`) carries the action
  plus stable decision attribution: the configured denying member,
  `chain_default_permit` when a nonempty chain completes without rejection,
  or no label for an absent or empty chain. It is consumed and discarded at
  the eval site.

The denied case is the load-bearing one. An import-explain that
only answers for accepted routes is the wrong shape: it ships
something that *looks* like the answer but quietly fails on the
question operators ask most.

### Operator precedent

Adjacent stacks all expose deeper-than-RIB import visibility, all
gated on explicitly retained state:

| Stack | Surface | Default retention |
|---|---|---|
| FRR | `show bgp ... neighbors ...` separates accepted / received-pre-policy / advertised / filtered | filtered visibility opt-in |
| Junos | "hidden routes" retain import-rejected entries by default; `keep none` is the documented memory-saving knob | retained by default |
| Cisco IOS-XR | `received-routes` shows accepted + rejected; `routes` shows accepted-only | retained with soft-reconfiguration |
| OpenBGPD | unfiltered Adj-RIB-In only with `announce ... soft-reconfiguration` enabled | retained when opted in |

The shared theme: useful explain costs memory; make it bounded and
make the retention posture an explicit choice.

## Decision

Add a **per-session import-decision cache** in transport that
records every import-policy evaluation — permit and deny — at the
moment of evaluation, and serve a new `PolicyService.ExplainImportPolicy`
RPC that reads it.

### Framing — this is not durable event history

The cache is **bounded transport-session diagnostic state**, not
durable event history. It is process-local, in-memory, resets on
peer session reset, and resets on daemon restart. It deliberately
sits outside ADR-0072's durable event outbox to avoid re-litigating
SQLite retention, schema versioning, and operator-facing cursor
contracts for a surface whose load-bearing job is "answer the
operator's *current* question about why this prefix isn't here."
Operators who want durable cross-restart policy-decision history
will need a separate surface and a separate ADR — not a config
flag on this one.

### Cache shape

- **Owner:** per-session, in transport. Lives next to the existing
  per-peer state (peer label, metrics, policy handle).
- **Key:** `(AFI, SAFI, prefix, path_id)`. Path-ID is part of the
  key so Add-Path-enabled peers don't collapse multiple paths into
  one entry.
- **Value:** outcome (`PERMIT` / `DENY`), decision attribution from
  `PolicyEvaluation`, compact pre-policy policy-context
  fields, modifications applied, RPKI + ASPA validation state
  at eval time, `evaluated_at` timestamp, `policy_generation`. A
  `WITHDRAWN` tombstone is **lighter**: on withdraw the entry's
  pre-policy context and modifications are dropped, keeping only
  outcome + decision attribution + timestamp + generation. A churny
  announce/withdraw peer therefore can't fill the LRU with
  full-payload dead entries crowding out live decisions.
- **Write triggers:** every return from
  `evaluate_chain_with_attribution` on the **unicast** paths in
  `crates/transport/src/session/inbound.rs` — the IPv4 body path and the
  MP-unicast path — **gated on `[policy.explain].enabled`** (see below).
  Insert or replace under the key. The six other eval call sites (FlowSpec,
  EVPN, BGP-LS, MPLS-VPN, labeled-unicast, RT-Constrain) evaluate policy but
  never insert — the non-unicast families are out of scope for this ADR.
  Unicast withdrawals write a `mark_withdrawn` tombstone rather than an
  insert.
  When explain is disabled the gate is checked *before* the decision snapshot
  is built, so a disabled deployment pays one boolean per UPDATE and clones
  nothing.
- **Clear / replace triggers:**
  - newer UPDATE for the same key → replace
  - withdraw for the key → mark as `WITHDRAWN` (not `NOT_SEEN` —
    the distinction is operationally meaningful), dropping the
    stored attrs/mods as noted above
  - peer down / reconnect → flush the per-session table
  - new policy generation → lazy invalidation on read (stamp
    `STALE`); no eager scan
- **Enable flag:** `[policy.explain].enabled`, **default `false`**
  (see [Reversal](#reversal-retention-is-opt-in); it shipped `true`).
  This is the load-bearing performance control: the feature's cost
  is on the **write** side (every inbound UPDATE would otherwise
  clone the pre-policy policy-context fields and modifications per NLRI, even
  for denies, even when no operator will ever query). Gating the
  decision-build behind this flag means the default deployment pays a
  single boolean check per UPDATE, clones nothing, and allocates no
  cache; an operator who wants the surface turns it on.

  The flag is **global**. There is no per-peer or per-group override,
  so "leave it on but disable it for the hot full-table peers" is not
  a posture this design offers: the choice is on or off for the whole
  daemon, and `cache_size` is likewise one number applied to every
  session. That is what makes the cost multiply by session count, and
  it is the reason the default is off.
- **Bound:** a cap of **4096 entries per session** — one number
  applied to every session, not settable per peer — configurable via
  `[policy.explain] cache_size` (nested under the existing
  `[policy]` section per the convention already established by
  `[policy.definitions.filter]`). The bucket reads as *diagnostic
  retention*, not policy evaluation behaviour — flipping these knobs
  cannot change which routes get accepted. LRU eviction. A small
  secondary structure — a recent-eviction key set, lossy with
  false-positive-only semantics, capped at `EVICTION_TRACKER_CAPACITY = 512`
  entries per peer and allocated once at that capacity — lets a subsequent
  lookup return `EVICTED` rather than `NOT_SEEN`. (Superseded: see
  [Amendment (2026-09-29)](#amendment-2026-09-29-evicted-keys-are-remembered-exactly).)

  **What 4096 is and isn't.** 4096 targets **fabric / partial-table
  debugging** — a leaf-spine or route-reflector peer carrying
  hundreds to low-thousands of prefixes is fully observable. It is
  explicitly **not** sized for internet **full-table** retention: an
  eBGP edge peer carrying 100k+ prefixes will keep the cache
  saturated, so an explain query for an arbitrary prefix is a
  coin-flip between a real answer and `EVICTED`. This is not a bug —
  it is the bounded-state tradeoff — but it means **operators who
  want reliable full-table explain must raise `cache_size` to near
  their expected retained-prefix count and own the memory cost on
  every session, since the value is global** (each live entry holds a
  cloned policy-context snapshot). The
  earlier "mirrors the 4096-entry event ring" framing was a weak
  justification: event rings bound event volume over time, this
  bounds prefixes per peer — a different axis. 4096 is a deliberate
  fabric-scale starter default, not a derived full-table number.

### RPC surface

A new method on **`PolicyService`** (not RIB service) because the
source of truth is policy + session state, not the post-policy RIB:

```proto
rpc ExplainImportPolicy(ExplainImportPolicyRequest)
    returns (ExplainImportPolicyResponse);
```

Authorization tier: **`SensitiveRead`**, matching the existing
route-explain surfaces (`crates/api/src/authz.rs`).

Response carries one of eight outcomes:

| Outcome | Meaning |
|---|---|
| `PERMIT` | Cached entry, route was permitted |
| `DENY` | Cached entry, route was denied (the load-bearing case) |
| `NOT_SEEN` | Peer has never sent this prefix — no entry was ever recorded under this key. A prefix that was seen and then withdrawn returns `WITHDRAWN`, not `NOT_SEEN` |
| `WITHDRAWN` | Was permitted, withdrawn after; entry retained for visibility |
| `EVICTED` | Was in the cache; pushed out by the per-peer bound |
| `STALE` | Cached entry's `policy_generation` is older than current; result no longer represents current policy |
| `CACHE_DISABLED` | The daemon has `[policy.explain] enabled = false`, so no decisions are cached to consult (distinct from `NOT_SEEN`) |
| `NO_SESSION` | No live session with the neighbor |

The CLI renders `CACHE_DISABLED` and `NO_SESSION` as errors (nonzero
exit) rather than as answers.

Those eight outcomes are the answer surface, not the whole error surface: a
peer session that does not answer the bounded query in time returns gRPC
`DEADLINE_EXCEEDED` instead of any outcome
(`PeerHandle::explain_import_policy_timeout`). See docs/API.md.

The query is a **read** — it must not increment policy counters,
must not touch RIB, must not log a new policy decision.

### Generation stamping

Policy reload (SIGHUP soft-reset) is an existing surface. Without
generation stamping, a reload silently makes every cached entry
misrepresent current truth.

The generation counter is **session-local**, not a global policy-
registry counter — this is a correction to the original framing. A
global counter that bumped on *any* policy edit would mark a peer's
cached decisions `STALE` even when the edit touched an unrelated
peer's chain, producing false staleness. What `STALE` must actually
answer is "has the chain that evaluates *this session's* imports
changed since this decision was recorded?" — which is exactly the
session's own import-policy version. Each `PeerSession` holds a
`u64` bumped only when its effective import chain is hot-applied
(`PeerCommand::UpdateImportPolicy`). The cache stamps the value
current at evaluation time; the explain read compares to the
session's current value and returns `STALE` on mismatch. Session-
local is both more precise (no cross-peer false positives) and
keeps the whole feature inside the transport crate.

Lazy invalidation: no scan on reload, no rewrite of cached entries.
`STALE` is decided at read time. Operators who want a fresh decision
can clear-and-replay the peer (existing mechanism) or wait for the
peer to re-advertise.

### CLI

```
rbgp policy explain --neighbor X --prefix Y [--path-id N]
                    [--json]
```

Text render: outcome line, peer + prefix, decision attribution, pre-eval
summary, modifications, RPKI/ASPA, timestamp, policy generation. A nonempty
Permit says that no policy rejected the route; a Deny names its rejecting
member.
JSON render: every response field, machine-stable.

Add-Path semantics: when the peer negotiated Add-Path and
`--path-id` is omitted, the CLI returns all matching entries (JSON
array; text renderer flags the disambiguation).

The CLI infers AFI from the CIDR prefix; v1 supports IPv4 and IPv6 unicast
only, so there are no `--afi` / `--safi` flags.

### AFI/SAFI scope

IPv4 and IPv6 **unicast** only in this ADR. FlowSpec and EVPN have
different NLRI / route-key shapes (EVPN has per-route-type
discrimination) and need their own ADRs.

## Consequences

### Positive

- The operator question "why didn't this route come in?" gets an
  honest answer, for operators who turn the surface on.
- Symmetric with the existing export-explain surface: both questions
  are first-class.
- Generation stamping closes a footgun present even in the export
  surface today (an operator running `explain` immediately after a
  policy reload gets an answer that may not reflect current truth);
  the new surface establishes the pattern.
- Bounded, with explicit operator-visible eviction. No silent lies
  under churn.

### Negative

- New persistent state surface in transport, **off unless enabled**.
  When it is enabled the memory cost scales with session count ×
  cache size. The plan-stage estimate here was `peers × 4096 × ~256 B`;
  the post-implementation receipt instead models roughly **154 KiB fixed
  per session plus 587 B per retained entry** (see the Reversal below).
  It is the multiplication by session count — not the cost of one entry
  — that decides the outcome at route-server scale.
- A new contract operators will rely on. Future changes to the
  surface (outcome enum, field set, key shape) carry compatibility
  cost.

### Neutral

- The cache resets on daemon restart and on peer session reset.
  The first UPDATE per `(peer, prefix, path_id)` after the reset
  re-fills the entry. This is by design — see the "not durable
  event history" framing above — but worth restating: an explain
  query during the warm-up window after a restart will see
  `NOT_SEEN` for prefixes the peer has not yet re-advertised.
  Operators triaging restart-window incidents read this surface
  alongside the durable event outbox (ADR-0072), not in place of
  it.

## Reversal: retention is opt-in

**2026-07-25.** `[policy.explain] enabled` now defaults to **`false`**.
Both construction paths flipped together — the schema/serde default
that applies when a config file omits `[policy.explain]`, and
`TransportConfig::new`, which embedders reach without loading a config
file at all. Nothing else about the surface changed: an explicit
`enabled = true` behaves exactly as it did.

### Why

- **Explain is diagnostic state, not routing correctness.** Turning it
  off changes what the daemon can *tell* you, never what it *does*.
  Nothing in the import chain, best-path selection, or export path
  depends on it.
- **Its cost multiplies by peer count** — the defining scale dimension
  for an IXP route server, which is the deployment this project aims
  at. `cache_size` is per session, and the flag is global, so the bill
  is `sessions × retained entries`, not a fixed daemon overhead.
- **A 4096-entry cache cannot honestly promise full-table
  explainability anyway.** The original Bound section already said so.
  Default-on therefore bought a substantial standing memory cost while
  delivering only *partial* retention — a query against a full-table
  peer was already a coin-flip against `EVICTED`. Paying in full for a
  partial answer is the wrong default.
- **Operators who need it can make an informed
  memory-versus-observability choice.** The knob, the `CACHE_DISABLED`
  outcome, and the CLI's config hint were all already built, so the
  off state is a first-class, self-explaining state rather than a
  silent hole.

### Measured economics

Label at the point of use — these are three different kinds of number.

| Figure | Kind | Source |
|---|---|---|
| 373.5 MiB steady RSS returned at 1000 sessions × 400 routes | **computed from four measured runs** | Same config across the immediate default-on/default-off commits, [`explain-cache-opt-in-2026-07.md`](../perf/explain-cache-opt-in-2026-07.md) |
| 154 KiB fixed per session plus 587 B per retained entry | **computed model** | Solved from the same-binary 1000 × 400 and 100 × 5000 fleet shapes in that receipt |
| 2.44 MiB per saturated session | **computed** | Same-binary 100 × 5000 shape with every session at the 4096-entry ceiling |
| 2.4 GiB saturation ceiling at 1000 peers | **extrapolated** | `1000 × 2.44 MiB`; requires roughly 1000 ingress peers **each announcing at least 4096 distinct routes** and was never measured at that fleet size |

### Rejected alternative: a smaller default-on cache

Keeping the feature on with a much smaller `cache_size` reduces the
bill, but it makes eviction more aggressive and the feature *less*
trustworthy — more queries returning `EVICTED` for prefixes the peer is
actively announcing. A diagnostic surface that is usually wrong when
consulted is worse than one an operator knowingly enabled.

### What would reopen this

Default-on becomes defensible again once the cost stops multiplying by
session count without bound. Any of:

- a **global memory budget** for the cache, with eviction across
  sessions rather than a fixed per-session cap;
- **per-peer or per-group selection**, so retention is spent only on
  the sessions an operator is actually diagnosing;
- another design that bounds total retained explain state independently
  of how many sessions are established.

Absent one of those, the default stays off.

## Amendment (2026-09-29): evicted keys are remembered exactly

The Bound section and Decisions 1 and 3 describe a saturated cache as a
"coin-flip between a real answer and `EVICTED`". That was wrong. The
512-entry recent-eviction ring remembered only the latest 512 evicted
keys, so once a session had pushed more than `cache_size + 512` distinct
keys, every older evicted prefix answered `NOT_SEEN` — "the peer has not
advertised this prefix on this session". At the default 4096 and a
full-table peer of about 1M prefixes, roughly 995k announced prefixes
read as never advertised, and nothing on the reply, in metrics or in logs
showed that eviction had happened.

The ring is replaced by exact per-session evicted-key memory:

- Each evicted key is stored as a 64-bit fingerprint of `(AFI, SAFI,
  prefix)` under per-cache random keys; nonzero Add-Path identifiers sit
  in an ordered set beside that fingerprint, so an all-paths query names
  each evicted path and every operation stays logarithmic however many
  identifiers one prefix cycles through. A write for the key removes it,
  and it resets with the session.
- Errors need a 64-bit fingerprint collision (about `n² / 2^65` across
  `n` evicted keys).
- The memory grows only once eviction starts. Allocator-counted
  requested bytes are about 19 B per evicted key (18.9 MB at 1M keys)
  and 27–34 B per key with a nonzero Add-Path identifier. It is capped at
  `min(4 × cache_size, 2,097,152)` keys per session: about 310–550 KB at
  the default `cache_size = 4096`, and at most about 38 MB (or up to about
  72 MB if every key carries a nonzero Add-Path identifier) at the 2,097,152
  ceiling. This supersedes the outcome table above: after the first eviction
  that does not fit, the session returns `EVICTED` for every unknown key
  until reset. It still caches new decisions. With no path ID specified,
  it lists cached and remembered paths only, or a single `EVICTED` with ID
  zero if none match.
- Eviction is observable: `ExplainImportPolicyResponse` carries
  `cache_size` and `evictions_since_reset`, `rbgp policy explain` prints
  them, and `bgp_import_explain_cache_evictions_total{peer}` counts them.
  The count measures displacements, not distinct keys or overflow.

The corrected reading of the original wording: a query against a
saturated cache is a coin-flip between a real answer and `EVICTED`, and
that is now what the implementation delivers.

## Decisions baked in

The plan-stage research surfaced six knobs; a post-implementation
review added the enable flag (7). They are pinned here, not deferred:

| # | Question | Decision |
|---|---|---|
| 1 | Default per-peer cache size | **4096 entries**, a deliberate **fabric / partial-table** starter default (hundreds–low-thousands of prefixes fully observable). **Not** sized for internet full-table retention: a 100k-prefix peer keeps the cache saturated, so explain is a coin-flip vs `EVICTED`. Operators wanting reliable full-table explain raise `cache_size` toward their expected retained-prefix count for that peer and own the memory (each live entry holds a cloned policy-context snapshot). See the Bound section — the old "mirrors the event ring" justification is retracted (different axis). |
| 2 | Default-on retention | **Reversed — retention is opt-in.** Originally yes, contingent on the conservative payload + cap in (1). The contingency did not hold at the scale this project targets: the cost multiplies by session count and 4096 entries cannot honestly promise full-table explainability. See [Reversal](#reversal-retention-is-opt-in). |
| 3 | EVICTED tracker | **Yes**, kept compact: lossy recent-eviction key set / bloom-ish ring, false-positive-only. A wrong `EVICTED` is operationally better than a wrong `NOT_SEEN`. |
| 4 | Withdraw semantics | **`WITHDRAWN`**, retained as a **lighter** tombstone (attrs + mods dropped; outcome + decision attribution + timestamp + generation kept) until evicted / stale / session reset. Preserves the "never seen" vs "seen and removed" distinction without letting a churny peer crowd live decisions out of the LRU with full-payload dead entries. |
| 5 | Add-Path | Include `path_id` in the cache key and the response. CLI accepts optional `--path-id`. Without it, return all matching entries for the prefix (a clear multi-path response), never an arbitrary first hit. |
| 6 | Statement-level trace | **Shipped.** Originally deferred ("No in v1," decision attribution only); the per-statement trace later landed as `repeated ImportExplainStatementStep statements = 13` on `ImportExplainMatch` — the per-match element of the explain response, not the response message itself, whose fields stop at 6 (rendered by the CLI). It is **re-derived at query time** from the cached pre-policy context, **not** stored inside `PolicyEvaluation` — so the live import path records no extra statement-trace state and the out-of-scope item below (storage *inside* `PolicyEvaluation`) still holds. |
| 7 | Enable flag (added post-review) | **`[policy.explain].enabled`, default `false`.** The load-bearing perf control: the cost is on the write path (per-NLRI policy-context/modification clone on every UPDATE, denies included). The decision-build is gated on this flag, checked *before* any clone, so the default costs one boolean per UPDATE, stores nothing, and allocates no cache. The flag is **global** — no per-peer or per-group granularity. Shipped `true`; see [Reversal](#reversal-retention-is-opt-in). |

## Out of scope

- FlowSpec and EVPN AFI/SAFIs. Separate ADRs.
- Export-explain rework.
- Storing the statement-level policy trace *inside* `PolicyEvaluation`.
  (The statement-level trace itself shipped — see Decision 6 — but it is
  re-derived at query time from the cached pre-policy context, not stored
  on `PolicyEvaluation`.)
- Bulk "show every denied import for this peer" surface. v1 is
  point-query only. (A bulk enumeration surface later shipped as
  `PolicyService.ListRejectedRoutes` / `rbgp rib received --rejected` —
  backed by the separate `[policy.reject_retention]` store, not this
  cache; this ADR's point-query scope is unchanged.)
- Durable cross-restart import-decision history. The cache is
  process-local on purpose; if a durable bridge surfaces a real
  need, it gets its own ADR.

## Implementation sequencing

**Shipped as a single reviewable PR** (the transport cache, proto
surface, RPC, config, authz, the `rbgp policy explain` CLI, and
the IPv4 + IPv6 unicast write paths landed together). The work was
built in stages but is not split across PRs:

1. Transport cache + proto surface: per-session cache, write + clear
   sites, `ExplainImportPolicy` reading from the cache, session-local
   `policy_generation`, `[policy.explain].enabled` write-gating, lighter
   `WITHDRAWN` tombstones.
2. CLI + Add-Path semantics: `rbgp policy explain`, text + JSON
   renderers, AFI inferred from the prefix, all-paths vs `--path-id`.
3. (shipped in a later PR) Statement-level trace: `repeated
   ImportExplainStatementStep statements = 13` on `ImportExplainMatch`,
   re-derived at query time from the cached pre-policy context (not stored
   inside `PolicyEvaluation`) and rendered by the CLI.

## Anchors

- Eval call sites: `evaluate_chain_with_attribution` in
  `crates/transport/src/session/inbound.rs` — eight of them (body IPv4,
  FlowSpec, EVPN, BGP-LS, MPLS-VPN, labeled-unicast, RT-Constrain, and
  MP-unicast paths). Only the body-IPv4 and MP-unicast paths write the
  decision cache; see "Write triggers"
- `PolicyEvaluation`: `pub struct PolicyEvaluation` in
  `crates/policy/src/engine.rs`
- Export-explain reference: `evaluate_export_chain` in
  `crates/rib/src/manager/distribution/mod.rs` (assembly in
  `crates/rib/src/manager/distribution/unicast.rs`),
  RPC `RibService.ExplainAdvertisedRoute` in `proto/rustbgpd.proto`
- Existing import counters: `record_import_policy_eval` in
  `crates/transport/src/session/inbound.rs`
- Authz tier reference: `crates/api/src/authz.rs`
