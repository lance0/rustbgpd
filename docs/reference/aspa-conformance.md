# ASPA conformance and route-server positioning

> **Document class: REFERENCE.** This maintained page defines a contract, specification, or reusable procedure; follow any stated version scope.

Per-procedure conformance of rustbgpd's ASPA implementation against
[draft-ietf-sidrops-aspa-verification-34](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-aspa-verification-34),
with the RTR transport rows against draft-ietf-sidrops-8210bis. Every
row cites the code, test, or interop receipt that backs its status, and
a "Partial" row says exactly what is and is not implemented.

rustbgpd is listed in the Implementation Status section of
[draft-ietf-sidrops-aspa-verification-34](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-aspa-verification-34#section-9)
(removed when the draft becomes an RFC).

The one-line summary: rustbgpd implements the draft-34 validation
procedures with role-aware direction selection and detailed
diagnostics, keeps AS 0 in a merged provider set where §5.3 now
removes it (no received-route verdict differs), and is deliberately
**Partial on §5.7 mitigation/retention and §5.8 import-rejected route
re-evaluation** — validation outcomes are surfaced for explicit
operator policy and revalidated across admitted routes on every U-SPAS
change; the daemon does not ship default rejection enforcement or
lossless Adj-RIB-In retention.

## Implemented revisions

- **draft-ietf-sidrops-aspa-verification-34** (17 December 2026) — the
  implemented revision is the current revision. The -33→-34 delta aligns
  §5.1's closing summary sentence with §5.1 item 2 and §5.5 step 2 by stating
  that a mismatched neighbor ASN evaluates as Invalid when the route "was not
  received from an RS" (matching rustbgpd's local `route_server_client` role
  exemption), expands Appendix C Properties 1–3 from customer or lateral-peer
  interfaces to routes received from a Customer, Peer, RS, or RS-client,
  updates the ASPA profile reference to `-34`, and makes editorial rewordings
  in §5.3, §6.1, §6.2, §7.3, and Appendix A with no procedure changes. Earlier,
  the -31→-33 delta renamed
  "Verification" to "Validation" throughout (and retitled §6 "Operational
  Considerations"), clarified AS Confederation registration in §4 using the
  RFC 5065 AS Confederation Identifier, scoped §5.5 step 2 to routes not
  "received on an eBGP session where the receiving router acts as an
  RS-client" (matching rustbgpd's local `route_server_client` role exemption),
  added §5.8 Route Re-evaluation requiring re-evaluation, policy
  re-application, and decision-process execution on any U-SPAS change for a
  CAS (covered by row 8 below), added a §6.4 caveat that downstream fallback
  on an unsegregated Complex session may miss leaks by a Customer or Peer,
  and updated the ASPA profile reference to `-32`. Earlier, one procedure
  changed from -28 to -31, the construction of the Union SPAS in §5.3, which
  row 2 marks Partial; §5.4–§5.6 differ only in notation, and no
  received-route verdict changes. The -28→-29 delta retitles §5.1 "Interaction with
  Other AS_PATH Checks", removes AS 0 from a Union SPAS that also holds
  other ASes (§5.3, where -28 said that an unexpected AS 0 has no
  influence on verification), makes the §5.7 policy RECOMMENDED "unless overridden by local
  operational requirements", replaces "NOT RECOMMENDED" for iBGP with
  "not applicable" (§6.2), makes the per-session choice of algorithm
  for segregated Complex relations a MUST (§6.4) and removes the §6.6 Logging
  section. The -29→-30 delta restates §5.1 as two quoted checks (RFC
  9774 and RFC 4271 §6.3) that, if implemented, MUST precede ASPA
  verification, adds that transparent IXP route servers need not be
  listed as Provider ASes (§4), scopes the §6.2 and §6.3 requirements
  to "when ASPA-based AS_PATH verification is deployed", and moves
  "Relation to Other Technologies" to an appendix, where OTC is no
  longer RECOMMENDED. The -30→-31 delta is editorial. Earlier, the
  -27→-28 delta inserted §5.1 and renumbered the former §5.1–§5.6 to
  §5.2–§5.7, the -26→-27 delta was editorial, and the meaningful
  -25→-26 clarifications (consecutive-duplicate compression,
  semantic-invalid first-AS handling) are implemented and covered below.
- **draft-ietf-sidrops-8210bis-31** (2 December 2026) — the RTR client's
  ASPA transport is drift-checked against revision 31. PDU type assignments
  remain unchanged (End of Data 7, Cache Reset 8, ASPA 11), and the prior
  session-version and malformed-ASPA tightenings remain implemented. Revision
  27's noncanonical Prefix host-bit rejection remains required; that
  negotiated-v2 boundary is implemented below. Revision 31 is editorial for
  ASPA transport: revision 29 §5.12 already required Provider ASNs to be
  unique, and the strictly increasing provider check enforces that
  requirement.

**Refresh trigger:** re-verify this page when either draft is
published as an RFC, and review the revision delta whenever either
draft publishes a new revision. A delta that changes a normative
requirement cited below reopens the affected row; each row's evidence
column names the receipt to re-check against the new text.

## Validation procedures (draft-ietf-sidrops-aspa-verification-34)

| # | Section | Requirement | Status | What exists | Evidence |
|---|---------|-------------|--------|-------------|----------|
| 1 | §5.1 | Checks that precede ASPA validation when implemented: RFC 9774 treat-as-withdraw for AS_SET / AS_CONFED_SET in AS_PATH or AS4_PATH; the RFC 4271 §6.3 match of the most recently added AS with the neighbor ASN, with the transparent IX route-server exception (RFC 7947) | Implemented | AS_SET / AS_CONFED_SET in AS_PATH or AS4_PATH draws RFC 7606 treat-as-withdraw in the revised inbound decoder on every session and family. The neighbor-AS check is enforced on eligible eBGP IPv4/IPv6-unicast UPDATEs even with no BGP Role configured, before policy or cache state can influence the disposition. The exemption applies only when this speaker has the local `route_server_client` Role; `route_server_client = true` identifies a remote member and remains checked. An RFC 6793 OLD peer is checked against the reconstructed effective AS_PATH, not exempted. Only a peer whose OPEN carries AS_TRANS (23456) without the 4-octet AS capability is checked against the received two-octet AS_PATH, and validation treats its neighbor ASN as unknown. | RFC 9774 segment inspection in `crates/wire/src/attribute.rs` and [RFC 9774 notes](rfc-notes.md#rfc-9774--as_set--as_confed_set-deprecation) · `aspa_first_as_mismatch` in `crates/transport/src/session/inbound.rs` · `crates/transport/src/session/tests/rpki_aspa.rs` · [ADR-0049](../adr/0049-aspa-verification.md) 2026-08-19 and 2026-12-12 amendments |
| 2 | §5.2–§5.3 | Provider authorization function `authorized(customer, provider)` over the Union SPAS, from which AS 0 is removed when it holds other ASes | **Partial** | `AspaTable::authorized` returns Provider+ / Not Provider+ / No Attestation from binary search on sorted provider sets; multiple records for one customer merge as a union across caches, with 8210bis replacement semantics within one cache. Not implemented: the removal of AS 0 from a merged set that also holds other ASes, which `AspaTable::new` keeps (one cache cannot send such a set, two caches can: `[0]` from one and `[65000]` from the other). No received-route verdict differs, because RFC 7607 handling rejects AS 0 in a received AS_PATH before validation; `AspaTable::providers` and `rbgp rpki aspa` show the AS 0. | `crates/rpki/src/aspa.rs` |
| 3 | §5.5/§5.6 preamble | Path preparation: AS4_PATH reconstruction, consecutive-duplicate compression, AS_SET makes the path unverifiable (Invalid), empty AS_PATH Invalid, single-hop Valid | Implemented | `compress_as_path` flattens segments and removes consecutive duplicates, returns Invalid on any AS_SET; validation runs on the post-reconstruction effective path. | `crates/rpki/src/aspa_verify.rs` · reconstruction in `crates/transport/src/session/inbound.rs` |
| 4 | §5.4 | Up-ramp / down-ramp bounds computation | Implemented | Downstream validation computes `max_up_ramp` / `min_up_ramp` / `max_down_ramp` / `min_down_ramp` directly per §5.4. Upstream uses the equivalent pairwise walk; the equivalence to the §5.4 bounds form is exhaustively verified by a 69,210-case synthetic corpus with a bounds-checker reference implementation kept in-tree as a regression oracle. | `spike_bounds_equivalence_on_synthetic_corpus` in `crates/rpki/src/aspa_verify.rs` |
| 5 | §5.5 | Upstream validation (routes from customers, lateral peers, RS, RS-clients); step 2 exempts the neighbor-AS match only on an eBGP session where the receiving router acts as an RS-client | Implemented | Full procedure. Step 2 exempts the neighbor-AS check only when this receiving speaker has the local `route_server_client` Role; eBGP sessions with any other role, with no configured role, or with `route_server_client = true` (remote member) remain checked. Outcomes pinned by unit tests including role/roleless cases and an offline subset of the NIST-BRIO ASPA demo corpus (b7.1.2), and end-to-end against FRR with an RTR v2 cache. | `validation_context` and `verify_upstream_with_context_detailed` in `crates/rpki/src/aspa_verify.rs` · `aspa_first_as_mismatch` in `crates/transport/src/session/inbound.rs` · `aspa_validation_context_exempts_only_local_route_server_client_role`, `aspa_first_as_mismatch_enforced_without_configured_role`, `aspa_first_as_mismatch_exempts_local_route_server_client_role` in `crates/transport/src/session/tests/rpki_aspa.rs` · M27 row in [interop.md](../interop.md) |
| 6 | §5.6 | Downstream validation (routes from providers) | Implemented | Selected when the local BGP Role is `customer`; §5.4 bounds evaluation with the downstream Invalid/Unknown/Valid inequalities. Proven end-to-end: downstream-Valid and downstream-Invalid verdicts asserted over gRPC in a containerlab topology. | `verify_downstream_detailed` in `crates/rpki/src/aspa_verify.rs` · M59 row in [interop.md](../interop.md) |
| 7 | §5.7 | Mitigation, RECOMMENDED unless overridden by local operational requirements: Invalid SHOULD be ineligible for selection and MUST be kept in Adj-RIB-In for re-evaluation; Unknown SHOULD get the same preference as Valid | **Partial** | Validation outcomes are computed, stored, revalidated on every cache update, and fully surfaced to policy and diagnostics — but selection keeps the shipped `Valid > Unknown > Invalid` ranking, Invalid stays eligible unless operator policy denies it, and there is no lossless Adj-RIB-In retention. Detailed below. | [ADR-0123](../adr/0123-aspa-v27-mitigation-and-retention.md) · `aspa_preference` in `crates/rib/src/best_path.rs` |
| 8 | §5.8 | Route Re-evaluation: when the U-SPAS entry for a CAS is added, removed, or modified, MUST re-evaluate the AS_PATH of all affected routes (Valid, Invalid, or Unknown containing that CAS), apply the mitigation policy, and run the BGP decision process if needed | **Partial** | RTR v2 is the sole ASPA source (no local-file or static ASPA source; `[rpki]` config edits require restart). Full and incremental RTR updates, cache expiry (`Expired`), and fatal corrupt-data flush (`Disconnected { flush: true }`) publish `AspaTableUpdate`; transient disconnects (`flush: false`) retain data until replacement or expiry per RFC 8210. `RibManager::start_aspa_walk` re-evaluates every affected admitted IPv4 and IPv6 unicast route across all Add-Path `path_id`s, re-runs `recompute_best`, and re-evaluates export policy via `distribute_changes`. For ASPA-dependent import policies (including previously rejected routes), default mode requests inbound Route Refresh (`soft_reset_import_validation_dependents`), while opt-in `[rpki] local_revalidation` replays affected retained pre-policy IPv4, IPv6, and Add-Path routes locally up to 65,536 rejects per session (overflow or mid-session enable falls back to Route Refresh). Not implemented: lossless unbounded pre-policy retention; peers without Route Refresh do not re-send under default mode. | `VrpManager::stage` and `aspa_disconnect_retains_until_flush_or_expiry_and_emits_changed_customers` in `crates/rpki/src/vrp_manager.rs` · `start_aspa_walk` in `crates/rib/src/manager/vrp_validation.rs` · `aspa_delta_matches_full_rescan_on_deterministic_sequences` and `aspa_cache_update_revalidates_ipv6_add_path_and_reruns_selection` in `crates/rib/src/manager/tests/rpki.rs` · `soft_reset_import_validation_dependents` / `revalidate_import_validation_dependents` in `src/peer_manager/policy.rs` · `aspa_change_admits_and_withdraws_locally` and `aspa_change_revalidates_ipv6_and_add_path_locally` in `crates/transport/src/session/tests/local_revalidation.rs` · M84 row in [interop.md](../interop.md) |
| 9 | §6.2 | Apply only to {IPv4, unicast} and {IPv6, unicast}; MUST NOT other families by default; edge-ingress; not applicable on iBGP | Implemented | The family gate returns Unknown for any non-unicast family; iBGP-learned unicast routes are assigned Unknown before import policy and keep that state across cache revalidation. | `ValidationSnapshot::validate_aspa` in `crates/rpki/src/lib.rs` · `validate_route_aspa` in `crates/rib/src/manager/helpers.rs` · `crates/rib/src/manager/tests/rpki.rs` |
| 10 | §6.3 | RFC 9234 BGP Roles RECOMMENDED when ASPA validation is deployed; they help select upstream vs downstream procedures | Implemented | Roles with the OPEN cross-check are implemented; the configured local Role selects the validation direction (`customer` → downstream, all others and roleless → upstream), and the role-selected context is stored per route so revalidation replays the same direction. | `direction_for_role` in `crates/rpki/src/aspa_verify.rs` · [ADR-0071](../adr/0071-bgp-roles-otc.md) · M59 row in [interop.md](../interop.md) |
| 11 | §6.4 | Complex peering: when separate sessions can segregate the relationship, the algorithm MUST be chosen for each session. On a single unsegregated session, operators may choose per prefix or, if that is infeasible, MAY use downstream validation (noting that a neighbor's leak on a Customer or Peer prefix may go undetected) | **Partial** | Per-session selection is implemented — direction follows each peer's configured Role, so segregated complex relations (separate sessions per relationship) work as the draft describes. Per-prefix algorithm selection on a single unsegregated session is not implemented. | Per-peer `role` in [configuration.md](configuration.md) |
| 12 | — (§6.6 until -28) | Causes of Invalid AS_PATH logged: a SHOULD until -28, whose section -29 removed | Implemented | The verifier retains the first proven Not Provider+ hop; first-AS failures log structured warnings; an ASPA cache refresh emits one bounded top-eight Invalid summary; per-route ASPA state and the invalid hop are retained in the rejected-routes store, queryable via `ListRejectedRoutes` / `rbgp rib received <peer> --rejected`. | `verify_detailed` in `crates/rpki/src/aspa_verify.rs` · `crates/transport/src/session/rejected_routes.rs` · rejection table in [operations.md](operations.md) |
| 13 | Appendix B.2 (§8.4 until -29) | OTC complements ASPA: RECOMMENDED until -29, informative since -30 | Implemented | RFC 9234 Only-to-Customer attribute handling ships alongside Roles. | [ADR-0071](../adr/0071-bgp-roles-otc.md) |
| 14 | §4, §6.5 | ASPA registration (including RFC 5065 AS Confederation Identifier as CAS) and AS-migration guidance | Not applicable | Operator/CA-side process recommendations with no router implementation requirement. | — |

### Received path and import policy

ASPA verification judges the effective path received from the neighbor, after
AS4 reconstruction and before import policy. Import prepends do not change that
validation input or exempt the route from the neighbor-AS prerequisite. Initial
RIB insertion and full or incremental cache revalidation use the same received
path and session relationship context. The session reports the cache snapshots
it validated each batch against. The RIB keeps the session's verdict only for a
snapshot it currently holds, and it re-validates the batch against its own
table when a cache update has changed the snapshot since.

Only accepted unicast routes whose import policy changes AS_PATH retain a shared
copy of the original path. Selection and export use the modified attributes;
attribute interning and outbound equality do not include validation provenance.
RPKI origin validation follows the same received-path rule: an empty or absent
received path on an iBGP session validates against the speaker's own local ASN
(RFC 6811 §2) — not an origin ASN added by an import prepend — while an empty
path received over eBGP or a path ending in an `AS_SET` validates with origin
`NONE` (`Invalid` if covered by any VRP, else `NotFound`). Unmodified and
locally injected routes use their stored path (and locally injected routes
validate against the RIB's local ASN when empty or absent).

The session/RIB regressions in `crates/transport/src/session/tests/rpki_aspa.rs`
cover import `prepend as self`, mixed IPv4/IPv6 NLRI, initial validation, and full
and incremental cache updates. These clarify the ingress contract described in
[ADR-0049](../adr/0049-aspa-verification.md); they do not change the verification
algorithm or the explicit mitigation policy below.

### What "Partial" means for §5.7

Implemented:

- Validation runs at edge ingress; every eligible route carries its
  ASPA state, and every ASPA dataset change revalidates admitted
  routes (`start_aspa_walk` in
  `crates/rib/src/manager/vrp_validation.rs`).
- Policy can act on the state in both import and export:
  `match_aspa_validation` in TOML policy and `route.aspa` in `.rpol`
  ([rpol-language.md](rpol-language.md)). One explicit deny statement
  makes Invalid ineligible.
- Cache updates re-evaluate established peers whose import policy
  depends on ASPA (`bgp_validation_import_refreshes_total` metric),
  so previously denied routes are re-evaluated against the fresh
  snapshot. By default this requests inbound Route Refresh
  (`soft_reset_import_validation_dependents` in
  `src/peer_manager/policy.rs`); with `[rpki] local_revalidation`
  it replays retained input locally for routes whose `AS_PATH`
  contains a changed customer ASN
  ([configuration](configuration.md#local-re-evaluation-rfc-9324)).
- Best path deprioritizes Invalid: step 0.7 ranks
  `Valid > Unknown > Invalid` between RPKI and LOCAL_PREF
  (`crates/rib/src/best_path.rs`).

Not implemented:

- **Default ineligibility of Invalid.** Invalid routes remain
  selectable when no better candidate exists, unless operator policy
  denies them.
- **Valid/Unknown preference parity.** rustbgpd ranks Valid above
  Unknown; §5.7 says Unknown SHOULD be treated at the same preference
  level as Valid.
- **Lossless Adj-RIB-In retention.** §5.7 requires a route made
  ineligible to be kept for future re-evaluation (RFC 9324 records
  the same retention reasoning for drop policies). rustbgpd's
  rejected-routes store is a bounded, lossy diagnostic LRU — it
  answers "why was this rejected", it cannot reproduce the route.
  The opt-in `[rpki] local_revalidation` store keeps the received
  input of validation-decided rejects and re-evaluates them locally,
  but it is bounded per session (overflow falls back to Route
  Refresh) and does not change selection: Invalid stays selectable
  unless policy denies it. By default, re-evaluation of
  policy-rejected routes relies on inbound Route Refresh from the
  peer.

This is a deliberate posture, not a gap awaiting a quick fix. As with
RFC 8212 handling ([ADR-0112](../adr/0112-rfc-8212-ebgp-requires-policy.md),
[ADR-0119](../adr/0119-rfc-8212-secure-default-config-epoch.md)), the
daemon surfaces validation facts and leaves eligibility changes to
explicit operator policy — the appropriate default for a route server,
where rejection decisions belong to the operator and their members.
[ADR-0123](../adr/0123-aspa-v27-mitigation-and-retention.md) accepts the
§5.7 target and gates activation on a lossless pre-policy Adj-RIB-In
view: Invalid ineligibility and Valid/Unknown parity will activate
together behind that gate or not at all, because an intermediate
ranking would create a behavior epoch without satisfying the draft's
complete mitigation.

## ASPA transport over RTR v2 (draft-ietf-sidrops-8210bis-31)

| # | Requirement | Status | What exists | Evidence |
|---|-------------|--------|-------------|----------|
| 1 | ASPA PDU (type 11) decode with §5.12 shape enforcement | Implemented | Announce requires at least one provider, strictly increasing order (the no-duplicate Provider ASN MUST is already present in revision 29 §5.12), and no AS 0 among multiple providers; withdraw requires no provider list and PDU length exactly 12. These provider-list shape violations draw Error Report code 9. A PDU Length below 12 or not equal to 12 plus a whole number of provider ASNs fails decoding as corrupt data and draws Error Report code 0 instead. | §5.12 tests in `crates/rpki/src/rtr_client.rs` |
| 2 | §5.12 replacement semantics | Implemented | Within one cache an announcement replaces the customer's provider set (never merges) and a withdrawal removes the customer ASN; proven live, including a valid→invalid REPLACE that a merge would have left valid. | `crates/rpki/src/aspa.rs` · M84 row in [interop.md](../interop.md) |
| 3 | §7 version negotiation with v1 fallback | Implemented | A fresh connection probes v2 unless it resumes data held from a v1 session. An Unsupported Protocol Version error (code 4) during negotiation, or a failure before the cache accepts v2 when no v2 epoch is held, lands v1 for that attempt; with a held v2 epoch only the explicit code-4 rejection permits this downgrade. A v1 session entered by fallback reconnects to probe v2 again at its first refresh at least one hour later, so a transient failure does not keep a v2-capable cache at v1; a refused probe returns to v1 at once. If the probe times out or otherwise fails and v1 data remains valid, the client resumes v1 and waits another hour before probing again. It uses a Serial Query unless the cache epoch was lost. At v1 no ASPA PDUs arrive, but held v2 ASPAs remain in that cache's table and can keep determining validation results until the v1 End of Data replaces its data or it expires; other caches can continue supplying ASPA. Proven against StayRTR (v1-only) alongside Routinator (v2) and a deterministic v2 ASPA source. | M84 row in [interop.md](../interop.md) |
| 4 | Per-cache session/serial epoch with retention across resync | Implemented | Cache state is one per-cache `(version, session ID, serial)` epoch advanced only at validated End of Data; identity mismatches force a Reset Query resync while validated data (including ASPA) is retained until replaced or expired. | M84 row in [interop.md](../interop.md) · [RTR notes in rfc-notes.md](rfc-notes.md#rfc-6811--rpki-origin-validation--rfc-8210--rtr) |
| 5 | §5.9/§5.10 canonical Prefix PDU network addresses | Implemented | Under negotiated v2, IPv4 and IPv6 Prefix PDUs with nonzero host bits are fatal corrupt data: the client sends Error Report code 0 with the offending frame, closes, flushes that cache's previously learned data, and publishes none of the incomplete transaction. RTR v1 still accepts nonzero host bits; invalid prefix-length and max-length PDUs on either version share the fatal code-0 flush disposition. | Codec boundary tables and end-to-end client test in `crates/rpki/src/rtr_codec.rs` and `crates/rpki/src/rtr_client.rs` |

The full RTR conformance notes — timer bounds, error-code
dispositions, and the two documented deviations (Error Codes 6 and 7
are not detected) — live in
[rfc-notes.md](rfc-notes.md#rfc-6811--rpki-origin-validation--rfc-8210--rtr).

## Route-server rollout positioning

For an exchange or route-server operator, ASPA in rustbgpd today
means:

- **No new infrastructure.** ASPA records arrive over the RTR caches
  already configured for RPKI origin validation, when a cache speaks
  RTR v2. There is no separate ASPA configuration.
- **Verification with the draft's applicability bounds.** Role-aware
  upstream/downstream verification on eBGP IPv4/IPv6-unicast ingress,
  with the first-AS precondition, local RS-client-role exemption,
  and iBGP exclusion described above.
- **Operator-controlled enforcement.** Deploy in observation first:
  ASPA states are visible per route over gRPC and the CLI, in
  telemetry (`bgp_aspa_records`,
  `bgp_validation_import_refreshes_total`), and in the
  looking-glass filtered view via reject-reason detail. Tag with
  communities or shift preference through policy next, and move to
  `match_aspa_validation = "invalid"` deny once ASPA object coverage
  among your members is understood. Verdicts track cache updates
  automatically in every mode.
- **An honest §5.7 boundary.** Default rejection enforcement and the
  retention contract behind it are explicitly not shipped; the go /
  no-go gates for activating them are recorded in
  [ADR-0123](../adr/0123-aspa-v27-mitigation-and-retention.md).

Related material: the [IXP evaluation matrix](../explanation/ixp-evaluation.md), the
[daemon comparison](../explanation/comparison.md), and the
[route-server cookbook](../cookbook/route-server.md).

## Operator diagnostics

`rbgp rpki aspa CUSTOMER_ASN` displays the effective merged provider set.
`rbgp rpki verify-path --role peer --neighbor-asn 64496 "64496 64497"` runs the
same detailed verifier with explicit receiving-role and neighbor context.
These bounded read operations do not change route eligibility, retained routes,
or the mitigation/retention boundaries above. See the
[API contract](api.md#aspa-provider-and-path-diagnostics) for unavailable versus
empty data, limits, AS_SET handling, and the optional proven invalid hop.
