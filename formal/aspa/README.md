# ASPA path verification model

Run `just check-aspa` from the repository root to check the proofs about [ASPA path verification](Aspa/Spec.lean) in Lean and replay the spec's cases through `rustbgpd-rpki`. This is a local check, not a CI gate. It takes a few seconds once the Lean project and the Rust test are built.

Use [elan](https://github.com/leanprover/elan), Bash, GNU coreutils, awk and the workspace Rust toolchain. `lean-toolchain` pins Lean 4.36.0, which elan downloads once. The project uses only the core library. Set `ASPA_SEED` to a number to replay another set of cases.

## Where the rules come from

The spec is written from the text of [draft-ietf-sidrops-aspa-verification-34](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-aspa-verification-34), not from the Rust code:

| Section | In the spec |
|---|---|
| 5.2 | `compressed`: the path without consecutive duplicates, AS(1) is the origin and AS(N) the most recently added AS |
| 5.3 | `authorized`: "Provider+", "Not Provider+" or "No Attestation" for a customer and a provider |
| 5.4 | `upRamp` and `downRamp`: the maximum and minimum ramp lengths |
| 5.5, 5.6 steps 1 to 3 | `wellFormedPath`: an empty path, another most recently added AS than the neighbor, or an `AS_SET` is Invalid. An RS-client does not check the neighbor AS on a session with an RS |
| 5.5, 5.6 steps 4 to 6 | `verifyRamps`: Invalid if the maximum ramps are shorter than the path together, Unknown if the minimum ramps are, otherwise Valid. The down-ramps are 0 for an upstream path |
| 5.5, 5.6 | `Relation.direction`: downstream for a route from a provider, upstream for all others |

Only our [documentation](../../docs/reference/aspa-conformance.md#validation-procedures-draft-ietf-sidrops-aspa-verification-34) specifies which invalid hop to report and the default without a configured role: upstream with the neighbor-AS check. The verifier also skips that check when the neighbor ASN is unknown, which happens for a peer known only as `AS_TRANS` (ADR-0049); the model has no absent-neighbor input.

## Proofs

[Proofs.lean](Aspa/Proofs.lean) uses no `sorry` and only Lean's standard axioms (`propext`, `Classical.choice`, `Quot.sound`), which the recipe checks. The theorems hold for every path and table, in both directions unless stated:

- `invalid_final`, `valid_final`: ASPAs for ASes that had none change neither an Invalid nor a Valid verdict. A change to an existing ASPA can.
- `unknown_can_become_valid`, `unknown_can_become_invalid`: under the assumptions below, filling missing entries for ASes on the path can make an Unknown verdict Valid or Invalid. The Invalid construction gives each missing customer only AS 0 as a provider.
- `verdict_exact`: a Valid or Invalid verdict holds exactly when it holds in every well-formed extension. This includes the unchanged table; the separate constructions above establish both outcomes for Unknown.
- `repeated_as`, `segmentation`: consecutive duplicates and sequence boundaries change neither verdict nor hop, provided the presence or absence of `AS_SET` stays the same.
- `walk_eq_ramps`: the pairwise walk that `verify_upstream_with_context_detailed` uses gives the verdict and the hop of the ramp procedure for every upstream path that passes steps 1 to 3.
- `hop_reported_iff`, `hop_is_ruled_out`: a hop is reported exactly when step 4 makes the path Invalid. It is a customer with an ASPA that does not list the next AS, and no such pair is nearer to the origin.
- `downstream_invalid_iff`: **after steps 1–3 pass**, a downstream path is Invalid exactly when the ASPAs rule out an upward pair and a different downward pair nearer the neighbor. Only the first ruled-out upward pair from the origin is reported.
- `downstream_invalid_upstream`: if a path is Invalid from a provider, it is Invalid from a customer with the same neighbor ASN and table. Both procedures check the neighbor AS; the implication does not cover the RS-client exemption.

Finality, extensions and walk equivalence are internal checks. `Extends` preserves every existing provider list. The two Unknown constructions and `verdict_exact` assume `Table.WellFormed`: nonempty lists, no self-provider and AS 0 only on its own. This does not check positive customer ASNs or sorted, unique providers as an encoded ASPA would require. The constructions also exclude AS 0 on the path, which rustbgpd rejects before validation (RFC 7607).

## Replay

[Vectors.lean](Vectors.lean) writes 30,000 cases with the answers of the spec. Paths have up to seven hops, not counting repeats, over two to six ASes. Each customer has at most one record. The [Rust test](../../crates/rpki/tests/aspa_model.rs) converts the neighbor's role to the local BGP Role for `validation_context`. It compares `verify_detailed`'s verdict and hop and checks `AspaTable::authorized` for adjacent ASes in both directions. The generated direction groups differences; the test does not assert it separately.

For each direction, the recipe requires at least 300 cases each of Valid, Unknown and Invalid by the ramps, and at least 300 occurrences of each authorization result in each traversal direction. It also requires each structural failure: empty path, `AS_SET` and wrong neighbor AS.

The recipe then changes the spec and requires a difference from Rust, in both directions where the change concerns both. Three changes are earlier rustbgpd behavior:

- no check of the neighbor AS on a session without a BGP Role, a defect fixed in v0.63.0. The check was then decided in the session code and is now in `validation_context`;
- the upstream procedure for every session, until downstream verification came in v0.35.0;
- Valid for an empty path, which was never in a release.

The others are single changes to a step: the exemption for an RS-client, the neighbor AS check on downstream paths, `AS_SET`, duplicate removal, the treatment of "No Attestation" in the maximum and minimum ramps, the length and the index of the down-ramp, the comparison with N, and the choice and order of the reported hop.

The proofs are about the model. The replay is what connects it to Rust, and it samples. The walk in the spec is a transcription of the Rust loop. Not covered:

- the RTR side: ASPA records on the wire, sessions, expiry and the merge of tables from several caches, including AS 0 removal; see [the conformance page](../../docs/reference/aspa-conformance.md);
- local policy: what rustbgpd does with a verdict, its rank in the best-path order, and the revalidation of routes after a table changes;
- how the path and the context are made: `AS4_PATH` reconstruction, AS confederations, the limit to IPv4 and IPv6 unicast on eBGP, the absent neighbor ASN of a peer known only as `AS_TRANS`, and the checks that treat a route as withdrawn before validation (section 5.1);
- the choice of a procedure per prefix on a Complex session (section 6.4).
