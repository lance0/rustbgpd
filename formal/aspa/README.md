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

Two things are not in the draft. They are only in our own documentation, the [conformance table](../../docs/reference/aspa-conformance.md#validation-procedures-draft-ietf-sidrops-aspa-verification-34). `invalidHop` is the pair of ASes that rustbgpd reports for an Invalid path. A session without a configured BGP Role uses the upstream procedure and checks the neighbor AS.

## Proofs

[Proofs.lean](Aspa/Proofs.lean) uses no `sorry` and only Lean's standard axioms (`propext`, `Classical.choice`, `Quot.sound`), which the recipe checks. The theorems hold for every path and table, in both directions unless stated:

- `invalid_final`, `valid_final`: ASPAs for ASes that had none change neither an Invalid nor a Valid verdict. A change to an existing ASPA can.
- `unknown_can_become_valid`, `unknown_can_become_invalid`: for every Unknown verdict, some ASPAs for ASes on the path that have none make it Valid, and others make it Invalid. There is no exception. For example, AS 0 ASPAs for all of them make it Invalid.
- `verdict_exact`: so a verdict is Valid, or Invalid, exactly when every allowed set of further ASPAs gives that verdict.
- `repeated_as`, `segmentation`: an AS that repeats itself changes neither the verdict nor the hop, and nor does the division of the path into sequences.
- `walk_eq_ramps`: the pairwise walk that `verify_upstream_with_context_detailed` uses gives the verdict and the hop of the ramp procedure for every upstream path that passes steps 1 to 3.
- `hop_reported_iff`, `hop_is_ruled_out`: a hop is reported exactly when step 4 makes the path Invalid. It is a customer with an ASPA that does not list the next AS, and no such pair is nearer to the origin.
- `downstream_invalid_iff`: a downstream path is Invalid exactly when the ASPAs rule out one pair in the up direction and a separate pair, nearer to the neighbor, in the down direction. The reported hop is the first of the former. It is one of two causes, and the other one is not reported.
- `downstream_invalid_upstream`: a path that is Invalid downstream is Invalid upstream. This agrees with section 6.4, which lets an operator use the downstream procedure on a Complex session "to avoid false positives".

The two theorems about Unknown and `verdict_exact` assume provider sets that the ASPA profile allows: not empty, without the customer itself, and AS 0 only on its own. The two about Unknown also assume that AS 0 is not on the path. rustbgpd rejects a received path with AS 0 before validation (RFC 7607).

## Replay

[Vectors.lean](Vectors.lean) writes 30,000 cases with the answers of the spec. Paths have up to seven hops, not counting repeats, over two to six ASes, so ASes recur. The tables follow the path, with other providers, AS 0 and missing ASPAs mixed in. The [Rust test](../../crates/rpki/tests/aspa_model.rs) builds the path, the table and the context from the local BGP Role through the public API, and compares the verdict, the reported hop, and `AspaTable::authorized` for each pair of neighboring ASes in both directions.

The recipe prints how many cases reach each verdict and how many pairs have each outcome, per direction. It fails if one of these classes has less than 1% of the cases, or if no case has an empty path, an `AS_SET` or the wrong neighbor AS.

The recipe then changes the spec and requires a difference from Rust, in both directions where the change concerns both. Three changes are earlier rustbgpd behavior:

- no check of the neighbor AS on a session without a BGP Role, a defect fixed in v0.63.0. The check was then decided in the session code and is now in `validation_context`;
- the upstream procedure for every session, until downstream verification came in v0.35.0;
- Valid for an empty path, which was never in a release.

The others are single changes to a step: the exemption for an RS-client, the neighbor AS check on downstream paths, `AS_SET`, duplicate removal, the treatment of "No Attestation" in the maximum and minimum ramps, the length and the index of the down-ramp, the comparison with N, and the choice and order of the reported hop.

The proofs are about the model. The replay is what connects it to Rust, and it samples. The walk in the spec is a transcription of the Rust loop. Not covered:

- the RTR side: ASPA records on the wire, sessions, expiry and the merge of tables from several caches. `AspaTable::new` keeps AS 0 in a merged set that also holds other ASes, where section 5.3 removes it; see [the conformance page](../../docs/reference/aspa-conformance.md);
- local policy: what rustbgpd does with a verdict, its rank in the best-path order, and the revalidation of routes after a table changes;
- how the path and the context are made: `AS4_PATH` reconstruction, AS confederations, the limit to IPv4 and IPv6 unicast on eBGP, and the checks that treat a route as withdrawn before validation (section 5.1);
- the choice of a procedure per prefix on a Complex session (section 6.4).
