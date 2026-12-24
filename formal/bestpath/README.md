# Best-path model

Run `just check-bestpath` from the repository root to check the proofs about the [decision order](BestPath/Spec.lean) in Lean and replay its generated cases through `rustbgpd-rib`. This is a local check, not a CI gate. It takes about a minute once the Rust tests are built.

Use [elan](https://github.com/leanprover/elan), Bash, GNU coreutils, awk and the workspace Rust toolchain. `lean-toolchain` pins Lean 4.36.0, which elan downloads once. The project uses only the core library. Set `BESTPATH_SEED` to a number to replay another set of cases.

## Model

The model covers IPv4 and IPv6 unicast, VPN and labeled unicast. Each step maps a route to a key, the lower key wins, and the first step whose keys differ decides:

| Step | Lower key |
|---|---|
| Least preferred | LLGR-stale or carrying `LLGR_STALE`; ordinary GR-stale ranks with fresh |
| RPKI (unicast) | Valid, then NotFound, then Invalid |
| ASPA (unicast) | Valid and Unknown together, then Invalid |
| `LOCAL_PREF` | Higher value; absent is 100 |
| `AS_PATH` | Fewer ASNs; an `AS_SET` is one, absent is 0 |
| `ORIGIN` | IGP, EGP, Incomplete; absent is Incomplete |
| MED | Lower value between any two routes; absent is 0 |
| Session type | eBGP, then iBGP and local routes together |
| Interior cost | Known before unknown, then lower. Only for a client with a resolved `orr_vantage` |
| Identifier | Local routes, then lower `ORIGINATOR_ID`, or the neighbor's BGP Identifier without one |
| `CLUSTER_LIST` | Shorter; absent is 0 |
| Endpoint | IPv4 before IPv6, lower address, no interface first, then interface name by bytes |
| Path identifier | Lower received Add-Path identifier |
| Handle | For two live handles of one endpoint after the path identifier, lower immutable handle order |

Ordinary graceful-restart stale state leaves the route in the normal tier, so it ties with a fresh route and reaches the same later tie-breaks. The stale flag stays on the route for retention, export gates and metrics. Locally LLGR-stale routes and routes carrying `LLGR_STALE` stay least preferred, and two least-preferred routes fall through to the remaining steps. Other implementations [differ](../../docs/reference/rfc-notes.md#stale-ranking-placement) on ordinary stale routes.

No configuration option changes this order. There is no `always-compare-med` or deterministic-MED option because MED is always compared. A unicast or VPN route that carries SRv6 service SIDs but no usable one is removed before the comparison.

## Where the rules come from

| Rule | Source |
|---|---|
| Least preferred | [RFC 9494](https://www.rfc-editor.org/rfc/rfc9494) §4.3 and §4.4. For the rank of an ordinary GR-stale route: §4.2, by which Graceful Restart does not affect route preference |
| RPKI | Our own documentation only: [design](../../docs/explanation/design.md). RFC 6811 §5 leaves the use of the validation state to local policy |
| ASPA | draft-ietf-sidrops-aspa-verification-34 §5.7 for the equal rank of Valid and Unknown. The draft recommends that an Invalid route is not eligible at all. Ranking it last instead is our own choice: [ADR-0148](../../docs/adr/0148-aspa-preference-parity.md) |
| `LOCAL_PREF` | [RFC 4271](https://www.rfc-editor.org/rfc/rfc4271) §9.1.1 and §9.1.2. The default of 100 is only in our own documentation |
| `AS_PATH`, `ORIGIN` | RFC 4271 §9.1.2.2 a and b. The values for an absent attribute are our own choice |
| MED | RFC 4271 §9.1.2.2 c, but only between routes from one neighboring AS. Comparing it between all routes is our own choice: [design](../../docs/explanation/design.md) |
| Session type | RFC 4271 §9.1.2.2 d. Local routes together with iBGP: our own documentation only |
| Interior cost | RFC 4271 §9.1.2.2 e, and RFC 9107 for the cost from `orr_vantage`. All other clients skip the step, which is our own choice |
| Identifier, `CLUSTER_LIST` | RFC 4271 §9.1.2.2 f and [RFC 4456](https://www.rfc-editor.org/rfc/rfc4456) §9. Local routes first: our own [RFC notes](../../docs/reference/rfc-notes.md#9122--decision-process-tie-breaking) only |
| Endpoint | RFC 4271 §9.1.2.2 g for the lower address. IPv4 before IPv6, and the interface name: our own documentation only |
| Path identifier, handle | Our own documentation only: [design](../../docs/explanation/design.md) |
| One order for all routes, whatever arrives first | Internal consistency; no outside source |

## Proofs

[Proofs.lean](BestPath/Proofs.lean) uses no `sorry` and only Lean's standard axioms (`propext`, `Classical.choice`, `Quot.sound`), which the recipe checks:

- `cmp_total_preorder`, `order_total_preorder`: the comparison is reflexive, total and transitive.
- `cmp_stale_neutral`, `best_stale_neutral`: changing either route's ordinary GR-stale flag leaves every comparison and selection unchanged.
- `stale_tie_break_matches_fresh`: a GR-stale route and a fresh route that tie above the final tie-break resolve by the same endpoint, path identifier and handle steps as two fresh routes.
- `least_preferred_loses`, `llgr_stale_loses`, `llgr_community_loses`, `least_preferred_tie_falls_through`: locally LLGR-stale and received `LLGR_STALE` routes lose at the first step to normal routes, while two least-preferred routes continue to the remaining tie-breaks.
- `tie_same_identity`: two routes tie only when they share an endpoint, a path identifier and a handle.
- `final_tie_break`, `lower_address_wins`, `lower_path_id_wins`, `lower_handle_wins`: when every earlier step ties, the endpoint decides, then the path identifier, then the stable handle of two live handles on one endpoint.
- `best_isBest`, `isBest_tie`, `best_order_independent`: selection returns a minimum, all minima tie, and permuting distinct candidates selects the same route.
- `challenge_isBest`, `challenge_eq_full_scan`: after an UPDATE that leaves the stored best alone, comparing it with the changed paths selects what a full scan selects.
- `run_distinct`: a history of UPDATEs leaves distinct candidates if no UPDATE announces a path twice.

One theorem records what does not hold:

- `same_as_med_is_cyclic`: comparing MED only between routes from one neighboring AS, which RFC 4271 section 9.1.2.2 describes and rustbgpd does not do, lets three routes beat each other in a cycle. Comparing MED between all routes avoids that.

`superseded_handles_order` records the replacement behavior: a superseded session
and its successor on one endpoint order by the immutable handle after the path
identifier, so the lower handle wins in either arrival order.

## Replay

[Vectors.lean](Vectors.lean) writes 30,000 cases, 10,000 per family, with the answers of the spec. The routes of a case start as copies of one route and each redraws up to three attributes from two to six values, so most comparisons reach a late step. The [Rust test](../../crates/rib/src/manager/tests/bestpath_model.rs) checks:

- each pair of routes in both directions, with and without interior costs, and for unicast the reported reason;
- a one-shot `LocRib` recompute over the candidates in two orders;
- the Loc-RIB best after each of two to eight UPDATEs per case, received through `RibManager`. An UPDATE withdraws, replaces and announces paths of one neighbor, so the shortcuts that keep or challenge the stored best run too.

The recipe then changes the spec and requires a difference from Rust: each of the thirteen exchanges of neighboring steps, and arrival order in place of the final tie-break. Generated routes include ordinary GR-stale, locally LLGR-stale, received `LLGR_STALE`, and combined stale states, so both tier neutrality and LLGR least preference are replayed.

The proofs are about the model. The replay is what connects it to Rust, and it samples. It does not cover FlowSpec, EVPN, BGP-LS and RT-Constrain selection, ECMP grouping, per-client and Add-Path ranking, the paged selection after a restart, in-place stale marking, or a session whose handle no longer resolves. Existing Rust tests cover those separately.
