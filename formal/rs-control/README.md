# Route-server control community model

Run `just check-rs-control` from the repository root to check the proofs about [control communities](RsControl/Spec.lean) in Lean and replay the spec's cases through `rustbgpd-rib`. This is a local check, not a CI gate. It takes about a minute once the Rust tests are built. The ordinary `cargo test` replays a [small committed set](../../crates/rib/src/manager/tests/rs_control_vectors.txt) and needs no Lean.

Use [elan](https://github.com/leanprover/elan), Bash, GNU coreutils, awk and the workspace Rust toolchain. `lean-toolchain` pins Lean 4.36.0, which elan downloads once. The project uses only the core library. Set `RS_CONTROL_SEED` to a number to replay another set of cases.

## Model

The question is which client of a route server receives a route, with how many prepends, and which communities are left on it. `RS` is the route server's AS number and `PEER` the client's:

| Request | Standard | Large |
|---|---|---|
| Do not announce to `PEER` | `0:PEER` | `RS:0:PEER` |
| Announce to no one | `0:RS` | `RS:0:0` |
| Announce to `PEER` | `RS:PEER` | `RS:1:PEER` |
| Prepend 1, 2 or 3 times toward `PEER` | | `RS:101:PEER`, `RS:102:PEER`, `RS:103:PEER` |
| Prepend 1, 2 or 3 times toward everybody | | `RS:101:0`, `RS:102:0`, `RS:103:0` |

A "do not announce" for the client always suppresses. Otherwise "announce to no one" suppresses, unless an "announce to" names the client. Otherwise the client receives the route. The largest prepend count for the client applies, or without one the largest count for everybody. Control prepends repeat the announcing member's leftmost ASN from before export policy; those copies come first, followed by any export-policy prepend and then the original path. When there is no announcing ASN (an empty path or an `AS_SET` first segment), nothing is prepended.

A standard community has two halves of 16 bits, and AS numbers are compared whole. A form exists when the AS numbers inside it fit: with a 4-byte route server, `0:PEER` still works for a 2-byte client. `rs-config-render` uses the same rule. The changed rule `standard-needs-2-byte-route-server` drops every standard form there, and the replay must reject it.

## Where the rules come from

All rules come only from our own documentation, the [route-server cookbook](../../docs/cookbook/route-server.md#member-set-control-communities). The spec is written from it, not from the Rust code. No RFC defines this matrix. The [RFC notes](../../docs/reference/rfc-notes.md#rfc-7947-232--rfc-8195--route-server-control-communities) say how it relates to RFC 7947 and RFC 8195.

## Proofs

[Proofs.lean](RsControl/Proofs.lean) uses no `sorry` and only Lean's standard axioms (`propext`, `Classical.choice`, `Quot.sound`), which the recipe checks. The theorems hold for every set of communities and every AS number unless stated:

- `only_large`, `only_standard`, `only_mixed`: "announce to nobody except X" reaches exactly the clients in X, in either form and with both together. `nobody_except` says what other tags on the route can change: only a "do not announce" for a client in X, or an "announce to" for another one.
- `deny_wins`: a "do not announce" for a client wins over every other tag.
- `everybody_except`: without "announce to no one", exactly the clients with a "do not announce" are left out.
- `standard_large_agree`: replacing each standard community by its large form changes nothing for any client, in any mix.
- `standard_names_one`, `large_names_one`: a tag that names one AS changes nothing for a client with another AS number.
- `wide_client`, `wide_route_server`: no standard community names a 4-byte client, also not one with the same low 16 bits, and only `0:RS` concerns it. With a 4-byte route server, the only standard form left is `0:PEER`.
- `foreign_tags`: tags of another administrator do nothing.
- `order_independent`, `order_and_duplicates`: neither the order of the communities nor a duplicate matters.
- `own_count_wins`, `global_count`, `no_count`, `at_most_three`: the prepend rule, and never more than three.
- `delivered_path`: the client sees the staged path behind copies of the member's own AS number from before export policy.
- `export_prepend_order`: the cookbook's example with both mechanisms puts the control copies before the export-policy prepend.
- `delivered_tags`, `requests_are_scrubbed`, `delivered_asks_nothing`: no control community reaches the client, every other one stays, and nothing that is left asks for anything.
- `untagged_unchanged`, `off_is_transparent`: a route without control communities is not changed, and neither is any route on a session with `rs_control_communities` off.

Two exceptions are in the statements:

- For a client in the AS of the route server, `0:RS` also reads as `0:PEER`, so it can't be overridden, while `RS:0:0` can (`own_as_differs`). rustbgpd refuses such a route-server client, but accepts `rs_control_communities` on another iBGP session.
- The well-known range `65535:*` is never removed. A route server with the reserved AS number 65535 would act on `65535:PEER` and leave it on the route.

## Replay

[Vectors.lean](Vectors.lean) writes every combination of the six suppression tags and of the six prepend tags for one client, and then pseudo-random cases: 272 in the committed file, 100,000 in the recipe. They include AS 0 as a target, AS 65535, 4-byte clients and route servers with tags for their low 16 bits, duplicates, contradicting tags, both forms together, and tags that export policy adds or removes. The recipe prints how many cases are in each class and fails if one has fewer than 100.

The [Rust test](../../crates/rib/src/manager/tests/rs_control_model.rs) compares the announce decision, the prepend count, the same decision from the group index and from the reload projection, and the path and communities of the rewritten route. It also checks that a route classified as untagged needs no decision. The generated routes carry no export-policy prepend, so the replay keeps `memberAsn` equal to the path's first ASN; the [daemon test](../../crates/rib/src/manager/tests/rs_control.rs) `control_prepend_repeats_member_not_export_policy_asn` covers the combination with export policy.

The recipe then changes one rule of the spec at a time and requires a difference from Rust. It also changes `prependMember` in a scratch copy to use the staged path's first ASN and requires `delivered_path` to fail.

The proofs are about the model. The replay is what connects it to Rust, and it samples. Not covered:

- which route is a candidate, and what a client receives when its best route is suppressed (`per_client_best`, Add-Path, ORR);
- the callers: that each export path passes the tags from before export policy and the client's own AS number;
- a path that starts with an `AS_SET`, which rustbgpd does not prepend to (the model represents it as `memberAsn := none`, but the generated cases have no `AS_SET` path);
- forms that the cookbook does not list. `RS:1:0` and `0:0` ask for nothing, and are removed. Extended communities are not read.
- export-policy prepends in the replay; see the daemon test named under Replay.
