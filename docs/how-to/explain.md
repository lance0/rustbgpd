# Explain route decisions

> **Document class: CURRENT.**

Find the `rbgp` command that explains each stage of a route decision.

For a missing prefix, first check [what we rejected](#filtered-routes),
then [which path won](#best-path-explain) and [what we advertised](#export-explain).

Every command below also takes `--json` for scripting and portal
backends.

The TUI exposes one focused part of this catalog: from a selected peer's detail,
press `r` to open the on-demand route explorer over the global unicast Best
table and the peer's Received, Advertised, and Rejected tables, with an exact
prefix filter. `Enter` on a Best row, or `e` with a typed or selected prefix,
explains the export decision for that prefix and peer: advertise/deny, ordered
gates and policy reasons, and modifications, including denials absent from
Adj-RIB-Out. It is not a live RIB feed and does not cover best-path comparison,
VPN, labeled-unicast, or source candidates; use the commands below for the full
catalog.

| Question | Command |
|----------|---------|
| Why was this path selected as best? | `rbgp rib --prefix <cidr> --explain` |
| Why did/didn't this prefix go to that peer? | `rbgp rib --prefix <cidr> advertised <peer> --explain`, or the same answer as `rbgp policy explain --neighbor <peer> --prefix <cidr> --direction export` |
| Which next hop is down, and how many routes depend on it? | `rbgp nexthop [<addr>] [--unreachable]` (add `--json` for scripting) |
| What did import policy decide for this prefix from that peer? (opt-in: `[policy.explain] enabled = true`) | `rbgp policy explain --neighbor <peer> --prefix <cidr> --direction import` |
| Which of a member's routes were filtered, and why? | `rbgp rib received <peer> --rejected` |
| What would this candidate policy do to the live RIB? | `rbgp policy test <file> --policy <name> --direction import` |
| Which routes would this export-policy change add, drop, or alter for a peer? | `rbgp policy compare <file> --neighbor <addr> --policy <name> --replace <member>` |
| Which policy terms are actually firing? (add `--all` to show zero-hit chains and terms) | `rbgp policy stats --direction both` |
| What would this config change touch? | `rbgp config diff <candidate.toml>` |

For operators coming from FRR/BIRD, the
[familiar command map](../../crates/cli/README.md#familiar-command-map)
translates the usual show-commands into these.

## SRv6 service candidates excluded from selection

A route with a semantically unusable applicable SRv6 Service TLV remains in
Adj-RIB-In but is excluded from selection and export. For unicast, run
`rbgp rib --prefix <cidr> --explain`; for EVPN, use an exact selector such as
`rbgp evpn explain ip-prefix --rd <rd> --prefix <cidr>`. Both report
`srv6_sid_invalid`; this is not an import-policy rejection. For VPN, run
`rbgp rib --prefix <cidr> --rd <rd> --explain` (same `srv6_sid_invalid`
candidate), or inspect accepted routes with `rbgp rib vpn received <peer>`.
See [the operator troubleshooting entry](../reference/operations.md#srv6-service-route-is-visible-but-cannot-be-selected)
for the distinction from malformed Prefix-SID handling and the
[canonical SRv6 contract](../reference/path-attribute-registry.md#srv6-service-eligibility).

<a id="best-path-explain--decisive-comparison-attribution"></a>
## Best-path explain

Run `rbgp rib --prefix PREFIX --explain` to compare the winner with each
alternative. SRv6-ineligible paths are excluded first. With
`[global.next_hop_tracking]`, a path whose watched next hop is known
unreachable ranks behind every path whose next hop is reachable or unknown.
A prefix in `[[networks]]` then keeps its local route. For the others, the LLGR
stale tier, the RPKI and ASPA checks when `rank_by_validation` is set, and
higher local preference before shorter AS path decide.

Best-path and export explanations infer IPv4 or IPv6 from the exact prefix.
An optional `--family` must be a matching IPv4/IPv6 unicast alias; conflicting
or unsupported families fail before connecting. `--rd` on `rib --explain`
selects the VPNv4/VPNv6 (RD, prefix) best-path explanation (it cannot be
combined with `--explain-peer`). The `--rd` and `--labeled` selectors on
`rib advertised --explain` choose VPN and labeled-unicast export explanations.

VPNv4/VPNv6 best-path explain uses the same decisive step names, order, and
compared-value text as unicast (`higher_local_pref`, `shorter_as_path`,
`lower_origin`, `lower_med`, `ebgp_over_ibgp`, `lower_originator_id`,
`lower_bgp_identifier`, `shorter_cluster_list`, `lower_peer_address`,
`lower_path_id`), plus the stale and next-hop steps: with
`[global.next_hop_tracking]`, `next_hop_unreachable` ranks a known-down next
hop behind every reachable or unknown one; `stale_preference` and
`llgr_stale_community` name the LLGR tiers. VPN selection has no
`configured_network`, RPKI, or ASPA step. Its response carries the canonical
`route_distinguisher` (CLI JSON adds `route_distinguisher` when non-empty);
route rows carry the same next-hop, stale, label-agnostic path attributes.
During restart selection deferral, explain shows only the VPN path still
selected in the Loc-RIB, even if its source withdrew it. If there was no
selected path, the query returns `NOT_FOUND`. Check `rbgp rib vpn received
<peer>` for updates waiting for selection.
RFC 4684 RT-Constrain filters a destination's export, not best-path selection:
to see whether an RT filter hides a path from a peer, run
`rbgp rib --prefix <cidr> advertised <peer> --explain --rd <rd>` and read the
`rt_membership` rung (`rt_membership_miss` when hidden).

Why did this path win? Every losing candidate is annotated with the
decisive comparison step (`only_path`, `configured_network`, `higher_local_pref`,
`shorter_as_path`, `lower_origin`, `lower_med`, ... down to
`lower_peer_address` and the same-peer Add-Path identity tie
`lower_path_id`; when two live handles of one neighbor share an endpoint
and path ID, the detail names the handle tie while the machine reason stays
`lower_peer_address`) and the compared values behind it, plus its
equal-cost multipath classification. The RFC 4271 §9.1.2.2 step (f)
identifier comparison reports as `lower_originator_id` when both routes
carried ORIGINATOR_ID and as `lower_bgp_identifier` when at least one
side was compared by its advertising peer's BGP Identifier (RFC 4456 §9
substitution); it precedes `shorter_cluster_list`, and a locally
originated route, which has no BGP Identifier, wins it against any
session-learned route (detail `bgp_identifier local < ...`).
`configured_network` means that the prefix is in
[`[[networks]]`](../reference/configuration.md#networks). Every local route for
such a prefix wins over every received one: the configured route (detail
`config vs ebgp`) and also an injected one (`injected vs ebgp`). A route this
speaker holds LLGR-stale, or one that arrived carrying the `LLGR_STALE`
community, is least preferred (RFC 9494 §4.3/§4.4). When that decides the
comparison, `stale_preference` means this speaker holds the loser LLGR-stale.
`llgr_stale_community` means the received community alone put it last, even
if the route is also GR-stale. With `[global.next_hop_tracking]`, a known-down
next hop loses before that tier (RFC 9494 §5 leaves resolvability in force),
and `next_hop_unreachable` names the loser; the detail reads
`next_hop <address> unreachable`. A reachable LLGR-retained path therefore
beats a fresh path whose next hop is down. If every path for the prefix is
down, the ordinary ladder still picks one and it can be advertised; unknown
next hops rank with reachable. This is an opt-in ranking, not an RFC 4271
§9.1.2 exclusion. With `[rpki] rank_by_validation`,
`rpki_preference` and `aspa_preference` name the validation steps, where only
Invalid ranks below the other states. Without `LLGR_STALE`, ordinary GR-stale
routes keep their normal rank and report no stale reason.

`rbgp rib`, `rbgp rib received` and the VPN best and received listings mark a
down next hop as `(unreachable)` in human output when the daemon reports it.
JSON route rows, best-path explain rows and `ExplainBestPath` candidates
include `next_hop_unreachable` as an optional boolean only when tracking is
enabled: `false` is neutral (reachable, unknown or untracked) and `true` is
known down. Advertised and pre-policy rows omit it because they are not
locally ranked. This example has no RTR cache:

```console
$ rbgp rib --prefix 203.0.113.0/24 --explain
Best-path explanation for 203.0.113.0/24
Best route: peer=10.0.0.2, next_hop=10.0.0.2, as_path=[65002]
  ASPA unknown
Selected:   only path for this prefix
No candidates
```

With competing paths, the candidate table lists each loser with its
`Reason` / `Detail` (e.g. `local_pref 100 < 200`) and multipath
eligibility. `--json` returns the same as `best_reason`,
`best_reason_detail`, and a `candidates[]` array.

Scope the explanation to one peer with `--explain-peer <addr>`. For an
Add-Path sender, candidates the peer would actually receive get their
outbound path ID and filtered candidates remain at 0. Without Add-Path send,
a zero ID says nothing about filtering. For a peer with a
resolved RFC 9107 ORR vantage, the command instead selects and compares the
best route from that client's vantage and prints the effective `ORR vantage`:

```console
$ rbgp rib --prefix 203.0.113.0/24 --explain --explain-peer 10.0.0.7
Best-path explanation for 203.0.113.0/24
Scope:      peer 10.0.0.7 (Add-Path send_max=0)
ORR vantage: 10.0.0.7
Selected:   orr_interior_cost (orr_cost 12 < 40) vs runner-up
```

The `orr_interior_cost` reason is emitted only when vantage interior cost
is decisive. Its detail prints both costs; `unreachable` means the vantage
has no known cost to that next hop and therefore ranks it last. A non-ORR peer,
an unresolved vantage, or an explanation without `--explain-peer` retains
the ordinary global Loc-RIB ladder.
For VPNv4/VPNv6, pass the RD and the inner prefix:

```console
$ rbgp rib --prefix 10.1.0.0/24 --rd 65000:1 --explain
Best-path explanation for RD 65000:1 10.1.0.0/24
Best route: peer=198.51.100.2, next_hop=198.51.100.2, as_path=[65002]
Selected:   higher_local_pref (local_pref 200 > 100) vs runner-up
```

Details: [OPERATIONS.md](../reference/operations.md#explain-a-best-path-decision).

## Next-hop state

With `[global.next_hop_tracking]`, or a `[[fib_tables]]` entry with
`resolve_via_table`, run `rbgp nexthop [ADDR] [--unreachable]` to see next-hop
state before comparing path ranks. A tracked row has no `table_id` and counts
observed candidate paths across unicast and VPN; a recursive-resolver row has
its resolver `table_id` and counts dependent projected routes in that table.
Tracking and FIB programming cannot be enabled together. A forwarding router
can show the same address in several resolver tables.

If a route moved, run `rbgp nexthop ADDR` on the reflector for the losing
next hop. Compare the gateway, interface index and metric with the Linux
route. `loss_pending` means the kernel no longer shows a usable route but
selection still treats the exit as reachable. A confirming read must start
at least 200 ms after the loss was seen. Losses seen within 200 ms of one
another can extend the hold to 400 ms. `recovery_pending` means the route
is back but the exit still ranks as unreachable for about five seconds.

`--unreachable` keeps only entries in
state `unreachable`; `--json` follows every page and prints `tracking_enabled`
and `entries`. With tracking off, the command prints
`Next-hop tracking: disabled` and still lists recursive-resolver entries.
Passing `ADDR` also prints up to eight dependent prefixes per entry. See
[List next-hop state](../reference/api.md#list-next-hop-state).

<a id="export-explain--the-full-gate-ladder-from-the-real-export-body"></a>
## Export explain

Check `rbgp rib --prefix PREFIX advertised PEER` for the committed export.
Add `--explain` to see where the current decision stops. A matching export
filter alone does not prove an advertisement. Neither the dry run nor the
advertised table proves receipt: check the other router for that.

The peer must be registered for outbound updates. A peer that is down or whose
outbound registration is still pending returns `NOT_FOUND`
(`not found: peer not registered for outbound updates`).

```console
$ rbgp rib --prefix 203.0.113.0/24 advertised 10.0.0.2 --explain
Advertise: 203.0.113.0/24 to 10.0.0.2
Update group: 3 (shared staging; split horizon applied per member)
Route peer: 10.0.0.9
Route type: external
Next hop:   10.0.0.9
Gate ladder (live evaluation order):
  [pass] best_route     best route was learned from an eBGP peer (Loc-RIB best from 10.0.0.9)
  [pass] split_horizon  route did not originate from the target peer
  [pass] rr_reflection  iBGP split-horizon / RFC 4456 reflection rules permit this route
  [pass] family         peer negotiated ipv4 unicast
  [pass] llgr           route is not LLGR-stale
  [n/a ] orf            peer installed no Outbound Route Filter
  [n/a ] conditional_advertisement no conditional advertisement attached
  [pass] export_policy  export policy "chain_default_permit" permitted this route
  [n/a ] otc            RFC 9234 OTC egress suppression does not apply to this local role
  [pass] adj_rib_out    prefix not yet advertised to this peer — would announce
Reasons:
- ebgp_route: best route was learned from an eBGP peer
- policy_permitted: export policy "chain_default_permit" permitted this route
```

This is the ladder for a plain single-best peer (no ORR vantage, Add-Path
send, or per-client best); addresses and the group ID are illustrative. The
rung set and order depend on the peer's selection shape. An ORR, Add-Path, or
per-client-best peer runs `family` and `orf` first, then `best_route` for its
own candidate, then `split_horizon`, `rr_reflection`, `llgr`,
`conditional_advertisement`, `export_policy`, `otc`, and `adj_rib_out`. Rungs
that only appear when they stop a route are placed by when they are
evaluated: `no_advertise`, `no_export`, and `rs_control` run after `llgr`
(and `orf`, on the single-best ladder) and before
`conditional_advertisement`; `no_advertise` runs again after `export_policy`
for a policy-added NO_ADVERTISE. The Add-Path `add_path_send_max` limit runs
after `export_policy`, on the policy-compacted rank walk, and before `otc`.

For unicast, check the next hop as well as the decision. The text output
flags an IPv4-mapped next hop on an IPv6 advertisement. If the session
sends it unchanged, the
[receiver may discard it](../cookbook/route-server.md#failure-modes).
In the other direction, if `exact_export_rejected` stops an IPv4 route
with an IPv6 next hop, check the receiver's Extended Next Hop capability
and the daemon log. A missing capability produces
`ipv4_requires_extended_next_hop`; other encoder limits can stop export too.

For per-client best, each candidate suppressed before ranking has its own
reason. If none survive, the ladder stops at the gate that suppressed the
best of those paths, such as `rs_control` or `no_export`. If policy denies
the remaining paths, `per_client_none_exportable` distinguishes those denials
from the paths policy never saw.

For per-client best, a higher-ranked candidate can pass export policy and
still be skipped because it carries OTC. The explanation identifies the
rejected candidate and the eligible alternate selected for that member.
The `conditional_advertisement` rung always sits immediately before
`export_policy`; it stops a route with `conditional_advertisement_suppressed`
or `conditional_advertisement_eval_error` while an attached
[conditional advertisement](../reference/configuration.md#conditional-advertisements)
withholds it. A denial shows `[STOP]` at the gate that
held the route back, with per-term policy attribution for `.rpol` chains.
After staging and the exact-wire check, unicast export explain applies the
peer's outbound prefix limit. A net-new prefix held at capacity ends with
`[STOP] outbound_prefix_limit`, code `outbound_prefix_limit_reached`, and
detail naming the family, limit, and current usage. When the candidate stops
earlier at another gate, such as an export-policy denial, gRPC still reports
the full limit in `prefix_admission`. A missing required export policy can
also block the whole prefix. `rbgp -j` prints `prefix_admission` in the same
shape as a `gates` entry and omits it when neither check blocks admission
or the daemon predates the field. The text output uses a prefix-wide stop
to suppress the Add-Path hint. A prefix already
admitted can still change at capacity. Grouped peers use their own admitted
advertised view, so explain agrees with `rbgp rib advertised <peer>`.

The daemon can briefly not know which routes a peer holds. This happens when a
grouped peer's outbound queue was full for a send or its receiver closed
before peer teardown, and no pre-regroup baseline is held. Until the next
resync is accepted, unicast export explain and `rbgp rib advertised <peer>`
both fail with `FAILED_PRECONDITION`. They do not report the group's intended
routes as already advertised.

`rbgp rib advertised <peer>` also fails while the resync still owes
withdrawals for routes that no table lists, for example after a peer left its
update group with a full queue. This applies to peers outside a group and to
peers that hold a baseline for other routes. Explain fails too if the peer's
`Recovery Fallback` is set. Otherwise it answers, but can show a route as not
yet advertised although the peer holds it.

The refusal is transient: retry once the peer's queue drains and the resync
completes, or a new session registers. In all other cases, both commands read
a regrouped peer's baseline until the resync replaces it.

`--rd <rd>` explains the VPNv4/VPNv6 (RD, prefix) ladder including the RFC 4684
RT-Constrain membership gate; `--labeled` explains the RFC 8277
labeled-unicast ladder. If the peer negotiated Add-Path send for that family,
the command returns an error instead of guessing which paths would pass.
Rung-by-rung semantics:
[OPERATIONS.md](../reference/operations.md#explain-an-export-decision-why-diddidnt-route-x-go-to-peer-y).

When RFC 8212 enforcement (`[global] ebgp_requires_policy`) is on and this
eBGP peer has no explicit operator export policy, the ladder stops at
`export_policy` with the `rfc8212_missing_export_policy` code rather than
`policy_denied`: the route was not rejected by a policy, there is no policy.
The import side is labeled the same way — `rbgp policy explain` annotates the
reserved chain's default-action line. Neither name can belong to an operator
policy; both are refused at config load. See
[CONFIGURATION.md](../reference/configuration.md#ebgp_requires_policy--rfc-8212-explicit-policy-on-ebgp).

For a negotiated unicast Add-Path send peer, add the paired
`--source-peer <addr> --source-path-id <id>` flags to answer the same question
for one exact Adj-RIB-In candidate (including inbound ID 0). The source
identity is echoed separately from the outbound `path_id`. The sender
assigns that ID independently of the inbound ID. Don't sort by it: a path
can keep its ID when its rank changes, and a replacement BLACKHOLE path
can take the previous discard path's ID. A candidate stopped before ID
assignment or beyond `send_max` shows 0. A later OTC or exact-wire denial
keeps the attempted ID, so read the decision to see whether the path passed.
Omit the flags to explain the selected candidate.

Without the source flags, the explanation covers one selected candidate only:
the per-vantage ORR winner for an ORR peer, otherwise the Loc-RIB best (a
per-client-best peer without Add-Path send explains its first permitted
candidate). That is not a verdict on every path the peer can receive. With
Add-Path send negotiated, live export ranks candidates and can still send
another path after the explained one stops, even when the effective cap is
one; a `[STOP]` on the best candidate does not by itself mean the prefix is
withheld. When `add_path_send_max` is nonzero and the selected candidate
stops, the text output points to `--source-peer` and `--source-path-id`
to explain the other candidates. A path denied by export policy uses no slot.
The hint is absent if a missing required export policy or the outbound
prefix limit blocks all paths for this prefix. At a send cap of one, the
hint is also absent if OTC or the session's wire encoder rejects the best
path: that path keeps the only slot.
You can also list all ranked candidates and their outbound path IDs with
`rbgp rib --prefix <cidr> --explain --explain-peer <peer>`.

<a id="orr-why-two-clients-received-different-winners"></a>
### ORR client differences

For an ORR client, the advertised-route explanation ranks the same
split-horizon/RR-eligible candidates as live distribution, using that target's
resolved vantage:

```console
$ rbgp rib --prefix 203.0.113.0/24 advertised 10.0.0.7 --explain
ORR vantage: 10.0.0.7
ORR candidates (per-vantage best first):
- 192.0.2.2 next-hop 10.0.2.1 cost=12 (selected)
- 192.0.2.1 next-hop 10.0.1.1 cost=40
```

In JSON, `orr_vantage` identifies the applied vantage,
`orr_candidates` contains the per-vantage ranking, the `best_route` gate
uses code `orr_vantage_best`, and the reasons include
`orr_interior_cost` when cost broke the tie. With
`orr_vantage = "peer_address"` on a dynamic-neighbor range, each client
resolves to its own address; different clients can therefore select different
winners for the same prefix. Run the advertised explanation once per client,
then use `--explain-peer <client>` for the candidate-by-candidate comparison.
Without a source selector, this advertised explanation reports the per-vantage
winner alone. If that winner is stopped, an ORR peer without Add-Path send
receives no path, but an ORR peer with Add-Path send negotiated can still
receive a lower-ranked candidate, even when the effective cap is one; use
`--source-peer` and `--source-path-id` to inspect each candidate.

<a id="import-explain--the-per-session-decision-cache"></a>
## Import explain

To find the rule that rejected a member's prefix, run
`rbgp policy explain --neighbor PEER --prefix PREFIX --direction import`.
This reads the recorded decision without changing policy. A dry run on
accepted routes cannot explain a route that never entered the RIB. If you
have a recording instead, [check the import offline](offline-import-check.md).

This one is **opt-in**. It is backed by a bounded decision cache held
**per session**, so its memory cost multiplies by peer count, and a
stock daemon does not pay it. Add to the config, reload, and let the
session re-establish:

```toml
[policy.explain]
enabled = true
```

```console
$ rbgp policy explain --neighbor 10.0.0.2 --prefix 10.10.1.0/24 --direction import
import policy explain — peer 10.0.0.2 prefix 10.10.1.0/24 (policy generation 3)
  permit
    decision: no policy rejected; chain default permit
    statements:
      [0] policy customer-in(200) term customer-routes permit  match: guard route.prefix in customers  set: local_pref 100 -> 200
        term rpki-guard: route.rpki == invalid => reject [not matched]
        term customer-routes: route.prefix in customers => set local-pref 200; accept [matched]
```

For a Permit, `chain_default_permit` means a nonempty chain completed without
any member rejecting the route; it is not the name of the last member. An
absent or genuinely empty chain remains `inline`. JSON and protobuf responses
retain the machine-stable `matched_policy: "chain_default_permit"`; a Deny
always keeps its actual named member (including an operator policy that happens
to use that spelling), or `inline` for an anonymous member.

Outcomes are `permit` / `deny` / `withdrawn` / `not_seen` / `evicted`
/ `stale`; a disabled cache or missing session errors distinctly
instead of pretending `not_seen` — against a daemon that has not
enabled the cache, `rbgp policy explain` names the two config lines
above and exits nonzero. `--path-id` narrows to one Add-Path identity.

A withdrawal clears the path from `rib received --rejected` but leaves a
cached `deny` available to explain why the route was never accepted. If one
UPDATE withdraws and announces the same prefix and path ID, explain shows
the new decision.

If you see `statements: superseded by a dataset change`, the peer has not
yet supplied a new decision for this path since a policy dataset changed.
The permit or deny and policy name still describe the earlier evaluation.
JSON includes `trace_superseded_by_dataset: true` in this case.

`cache_size` (default 4096) is **per session**, and both settings are
global — there is no per-peer or per-group override. At the default
size retention is **partial-table**: if a peer announces more than 4096
distinct prefixes, a query for an older prefix may return `evicted`
instead of a decision. The answer ends with the session's eviction count
and `cache_size`.
Once the session runs out of space to remember evicted keys, even a prefix
the peer never sent returns `evicted` instead of `not_seen` until reset.
Without `--path-id`, the list can then omit evicted paths. If no path matches,
an `evicted` result with path ID 0 does not mean the peer sent path 0.
`cache_size` is not a byte limit. The default cache measured about 370 B
per entry including the index with one prefix, four ASNs, four communities
and no edits per UPDATE. With one prefix per near-full UPDATE, community
values alone can take about 16.5 MB per session for 4,096-byte messages
or 268 MB for Extended Messages. Batching prefixes shares the communities
and AS path within an UPDATE. Consecutive identical policy edits also
share storage; different results can each retain a full removal list.
Add about 19 B per evicted key (27–34 B
with a nonzero Add-Path identifier), capped at `min(4 × cache_size, 2,097,152)`
keys per session (about 310–550 KB at the default `cache_size = 4096`, up to
about 38–72 MB at the 2,097,152 ceiling).
The `cache_size` ceiling is 2,097,152, and zero acts as one. Raise it
toward a peer's retained decision count when you need fuller answers.
Details:
[CONFIGURATION.md](../reference/configuration.md#import-decision-explain-policyexplain)
and
[OPERATIONS.md](../reference/operations.md#explain-an-import-decision-adr-0073).

<a id="the-filtered-route-view--rejected-routes-retained-with-reasons"></a>
## Filtered routes

The route-server member-support question — "you're eating my
routes, which ones and why?" — without knowing a prefix in advance.
The daemon retains rejected inbound routes per session
(`[policy.reject_retention]`, bounded LRU) with a canonical reason
token:

```bash
rbgp rib received 198.51.100.2 --rejected
```

The route-server starter rejects this documentation prefix even before
the first RTR transfer:

```text
Prefix                 PathId   Reason             Detail                                   Next Hop           RPKI       ASPA       AS Path
--------------------------------------------------------------------------------------------------------------------------------------------
203.0.113.0/24         0        policy_reject      reject-special-purpose:reject-non-global 198.51.100.2       not_found  unknown    64501
```

Reason tokens: `policy_reject`, `otc_route_leak`,
`next_hop_ownership`, `as_path_loop`, `rr_loop`,
`treat_as_withdraw`. The same rows back a looking glass via the
[birdwatcher adapter](../../examples/birdwatcher-adapter/README.md),
which maps each token to an Alice-LG-matchable large community. The
member-support workflow around this view is in the
[route-server cookbook](../cookbook/route-server.md#member-support-the-filtered-route-view).

## The support-ticket workflow

"Member AS64501 says their prefix isn't visible." Stop at the first
step that explains the result. Use the member's actual prefix:

<!-- rbgp-cli-conformance -->
```bash
# 1. Is the session even up, and are we retaining anything from them?
rbgp summary
rbgp rib received 198.51.100.2 --rejected

# 2. Rejected with a reason token? Get the statement-level why.
rbgp policy explain --neighbor 198.51.100.2 --prefix 203.0.113.0/24 --direction import

# 3. If RPKI drove the decision, inspect the current complete-table verdict
#    and its bounded effective covering-VRP evidence.
rbgp rpki validate 203.0.113.0/24 64501

# 4. Accepted but another member doesn't see it? Walk the export ladder
#    toward that member (either spelling; both need a peer registered for
#    outbound updates, and the second needs no policy.explain config).
rbgp rib --prefix 203.0.113.0/24 advertised 198.51.100.3 --explain
rbgp policy explain --neighbor 198.51.100.3 --prefix 203.0.113.0/24 --direction export

# 5. Accepted but lost best-path selection? See what beat it.
rbgp rib --prefix 203.0.113.0/24 --explain
```

Each step either answers the ticket or names the exact gate, term, or
comparison to look at next.

## Related introspection surfaces

| Surface | What it answers |
|---------|-----------------|
| `rbgp policy test <file> --policy <p> --direction <d>` | Read-only dry run of a *candidate* policy against the live RIB: accepted/rejected/modified counts, term hits, per-attribute before/after diffs ([rpol-language.md](../reference/rpol-language.md)) |
| `rbgp policy compare <file> --neighbor <addr> --policy <p> [--replace <member>]` | Read-only comparison of a candidate chain with the chain installed for one peer (export; `--direction import` needs routes kept from before import policy): newly rejected, newly accepted and attribute-changed routes, with exact counts and capped samples ([rpol-language.md](../reference/rpol-language.md#comparing-a-candidate-with-the-installed-export-chain)) |
| `rbgp policy check <file>` | Offline parse/typecheck plus the file's in-language `test` blocks — no daemon needed |
| `rbgp policy stats --direction import\|export\|both` (alias `counters`) | Live per-term hit counters: which policy terms actually fire |
| `rbgp config diff <candidate>` / `rbgp config plan <candidate>` | What a config change would touch, each field annotated hot-applied / session reset / restart required ([OPERATIONS.md](../reference/operations.md#config-diff-dry-run-reload)) |
| `rbgp diff advertised --against <snapshot>` | Live Adj-RIB-Out vs a recorded snapshot — the shadow-cutover gate ([ribdiff.md](ribdiff.md)) |
| `rbgp doctor` | Red/green triage checks plus a redacted support bundle ([OPERATIONS.md](../reference/operations.md#support-bundles-and-triage-checks-rbgp-doctor)) |

### A route won although it is RPKI or ASPA invalid

Selection ignores validation state unless `[rpki] rank_by_validation` is set.
When paths differ in RPKI state or in whether ASPA is Invalid, and the setting
is off, `rbgp rib --prefix P --explain` prints:

```text
Validation: paths differ in RPKI or ASPA state; selection ignores it ([rpki] rank_by_validation is off)
```

JSON carries the setting as `rank_by_validation`. To keep Invalid routes out,
reject them in an import policy; see [validation
states](../reference/configuration.md#validation-states).

### Check ASPA evidence

`rbgp rib --prefix P --explain` prints the recorded ASPA state (`valid`,
`invalid` or `unknown`) below the winner and each candidate. An older daemon
that supplies no state gets no line. For `invalid`, the CLI also prints the
customer and excluded provider, or `no proven hop`.
JSON uses `aspa_state` on each route, with `best_aspa_invalid_hop` and
`candidates[].aspa_invalid_hop`.
See [Explain a best-path
decision](../reference/operations.md#explain-a-best-path-decision).

For an ASPA rejection shown by `rbgp rib received PEER --rejected`, use
`rbgp rpki aspa CUSTOMER_ASN` to inspect the reported customer's merged
provider set. To check the path against today's data, run
`rbgp rpki verify-path --role ROLE --neighbor-asn ASN "AS_PATH"` with the
receiving speaker's local role and effective neighbor ASN. This recomputes a
hypothetical eBGP-unicast verdict; it does not replay the historical import
snapshot or the complete import-policy decision. The
[API contract](../reference/api.md#aspa-provider-and-path-diagnostics) describes
limits and the difference between unavailable and empty data.
