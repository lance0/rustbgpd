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
