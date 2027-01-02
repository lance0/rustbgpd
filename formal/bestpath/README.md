# Best-path model

Run `just check-bestpath` from the repository root to check the proofs about the [decision order](BestPath/Spec.lean) in Lean and replay its generated cases through `rustbgpd-rib`. CI runs it weekly, not on pull requests. It takes about a minute once the Rust tests are built.

Use [elan](https://github.com/leanprover/elan), Bash, GNU coreutils, awk and the workspace Rust toolchain. `lean-toolchain` pins Lean 4.36.0, which elan downloads once. The project uses only the core library. Set `BESTPATH_SEED` to a number to replay another set of cases.

## Model

The model covers IPv4 and IPv6 unicast, VPN and labeled unicast. Each step maps a route to a key, the lower key wins, and the first step whose keys differ decides:

| Step | Lower key |
|---|---|
| Configured (unicast) | Local routes for a prefix in `[[networks]]`, then all others |
| Stale tier | Normal (including ordinary GR-stale) first, then LLGR-stale or carrying `LLGR_STALE` |
| RPKI (unicast, only with `rank_by_validation`) | Valid before Invalid. For one prefix and VRP table, all paths are NotFound or none are. |
| ASPA (unicast, only with `rank_by_validation`) | Valid and Unknown together, then Invalid |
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

`order` takes `[rpki] rank_by_validation` as a parameter. When it is off, the two validation steps are not in the list, so the states cannot affect any comparison.

There is no `always-compare-med` or deterministic-MED option because MED is always compared. Before selection, `eligible` excludes unicast and VPN routes with no usable SRv6 service SID when SIDs are present (RFC 9252 §7). It takes `srv6Usable` as input, not a SID to validate.

## Where the rules come from

Only our documentation specifies the RPKI ranking, cross-AS MED comparison, local defaults and final path ID and handle order.

| Rule | Source |
|---|---|
| Configured | Our own [documentation](../../docs/reference/configuration.md#networks) only. FRR, BIRD and GoBGP prefer every local route. |
| Stale tier | [RFC 9494](https://www.rfc-editor.org/rfc/rfc9494) §§4.2–4.4. Applying the community rule even without advertising LLGR is a [local choice](../../docs/reference/rfc-notes.md#stale-ranking-placement). |
| RPKI | RFC 6811 §5 leaves the use of the validation state to local policy, and RFC 8481 §5 forbids it without operator configuration: [ADR-0149](../../docs/adr/0149-opt-in-validation-ranking.md) |
| ASPA | draft-ietf-sidrops-aspa-verification-34 §5.7 for the equal rank of Valid and Unknown. The draft recommends that an Invalid route is not eligible at all. Ranking it last instead is our own choice: [ADR-0148](../../docs/adr/0148-aspa-preference-parity.md) |
| `LOCAL_PREF` | [RFC 4271](https://www.rfc-editor.org/rfc/rfc4271) §9.1.1 and §9.1.2. The default of 100 is only in our own documentation |
| `AS_PATH`, `ORIGIN` | RFC 4271 §9.1.2.2 a and b. The values for an absent attribute are our own choice |
| MED | RFC 4271 §9.1.2.2 c, but only between routes from one neighboring AS. Comparing it between all routes is our own choice: [design](../../docs/explanation/design.md) |
| Session type | RFC 4271 §9.1.2.2 d. Local routes together with iBGP: our own documentation only |
| Interior cost | RFC 4271 §9.1.2.2 e and RFC 9107 §3.1 for the vantage. §3.1.1 addresses unavailable final metrics to recursive next hops. Ranking every unknown cost last and skipping the step without a resolved vantage are local choices. |
| Identifier, `CLUSTER_LIST` | RFC 4271 §9.1.2.2 f and [RFC 4456](https://www.rfc-editor.org/rfc/rfc4456) §9. Local routes first: our own [RFC notes](../../docs/reference/rfc-notes.md#9122--decision-process-tie-breaking) only |
| Endpoint | RFC 4271 §9.1.2.2 g for the lower address. IPv4 before IPv6, and the interface name: our own documentation only |
| Path identifier, handle | [Design](../../docs/explanation/design.md). RFC 7911 §2 assigns no preference to a path identifier. |
| Arrival-independent winner | [Design](../../docs/explanation/design.md) for distinct identities. The preorder and stored-best shortcut are internal consistency checks. |

## Proofs

[Proofs.lean](BestPath/Proofs.lean) uses no `sorry` and only Lean's standard axioms (`propext`, `Classical.choice`, `Quot.sound`), which the recipe checks:

- `cmp_total_preorder`, `order_total_preorder`: the comparison is reflexive, total and transitive.
- `cmp_stale_neutral`, `best_stale_neutral`: either route's ordinary GR-stale flag can change without affecting comparison. Setting the flag uniformly across a list preserves the winner with that flag updated.
- `stale_tie_break_matches_fresh`: a GR-stale route and a fresh route that tie above the final tie-break resolve by the same endpoint, path identifier and handle steps as two fresh routes.
- `best_validation_neutral`: with `rank_by_validation` off, any change of any candidates' RPKI and ASPA states leaves the same route selected.
- `validation_ranks_before_local_pref`: with it on, a Valid route beats an Invalid one with a higher `LOCAL_PREF`; with it off, it loses.
- `least_preferred_loses`, `llgr_stale_loses`, `llgr_community_loses`, `least_preferred_tie_falls_through`: locally LLGR-stale and received `LLGR_STALE` routes lose to normal routes unless they are marked as local routes of a `[[networks]]` prefix, while two least-preferred routes continue to the remaining tie-breaks.
- `listed_wins`, `configured_best_is_local`: while a prefix has a configured route, only a configured or injected route can be best. `marking_only_configured_is_cyclic` shows three routes that would form a cycle if the injected route did not share the mark.
- `tie_same_identity`: two routes tie only when they share an endpoint, a path identifier and a handle.
- `final_tie_break`, `lower_address_wins`, `lower_path_id_wins`, `lower_handle_wins`: when every earlier step ties, the endpoint decides, then the path identifier, then the stable handle of two live handles on one endpoint.
- `best_isBest`, `isBest_tie`, `best_order_independent`: selection returns a minimum for a nonempty list, all minima tie, and permutation preserves the winner when each (handle, path ID) identifies one route.
- `challenge_isBest`, `challenge_eq_full_scan`: the stored route must be an eligible minimum before the UPDATE and its identity must be untouched. Challengers must include every eligible announcement and only live, eligible routes after the UPDATE. The result is a minimum; with distinct identities after the UPDATE it equals the full scan's winner.
- `run_distinct`: starting empty, each (handle, path ID) still identifies one route if no UPDATE announces different routes for that identity.

One theorem records what does not hold:

- `same_as_med_is_cyclic`: a pairwise comparator that skips MED across neighboring ASes can cycle on three routes. This is not a counterexample to the set elimination procedure in RFC 4271 §9.1.2.2.

`superseded_handles_order` gives an example of two handles on one endpoint with the same path ID: the lower handle wins in either arrival order.

## Replay

[Vectors.lean](Vectors.lean) writes 30,000 cases, 10,000 per family, with the answers of the spec. Within each family the cases alternate between the two settings of `rank_by_validation`, each replayed through a manager with that setting. The routes of a case start as copies of one route and each redraws up to three attributes from two to six values, so most comparisons reach a late step. The [Rust test](../../crates/rib/src/manager/tests/bestpath_model.rs) checks:

- each pair in both directions, with and without ORR costs, and the forward reason for unicast;
- a one-shot `LocRib` recompute over the final candidates in both orders, without ORR;
- the global Loc-RIB winner after each of two to eight UPDATEs per case through `RibManager`, using the configuration message and injection commands for local routes.

The replay uses IPv4 prefixes even for IPv6 peers. Every nonempty AS path uses only AS 65001, so the replay cannot distinguish always comparing MED from skipping it between two different neighboring ASes.

In Rust, `recompute_best_after_announce` rereads the unicast winner from Adj-RIB-In and compares the announcing peer's best eligible path, rescanning if that peer owns the winner. `challenge_vpn` and `challenge_labeled` compare only surviving changed paths against the stored winner when its identity is untouched. The proofs assume the shortcut's inputs; they do not verify how Rust supplies them.

Each of fourteen adjacent step swaps must change at least one unicast pair result. Answering each case for the other setting of `rank_by_validation` must change unicast pair, selection and UPDATE results. Replacing the endpoint, path ID and handle with arrival order must change pair, selection and UPDATE results in all three families. These changes affect replay answers, not the proofs.

The model has no step for an unreachable next hop, which Rust ranks before all of these.

The proofs are about the model. The replay is what connects it to Rust, and it samples. It does not cover FlowSpec, EVPN, BGP-LS and RT-Constrain selection, ECMP grouping, per-client and Add-Path ranking, the paged selection after a restart, in-place stale marking, or a session whose handle no longer resolves. Existing Rust tests cover those separately.
