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

rustbgpd selects the draft-34 validation procedure by local BGP role.
**§5.7 mitigation and §5.8 re-evaluation are partial.** Invalid routes
remain eligible unless policy denies them.
Rechecking rejected routes depends on retained input or peer replay.
Rechecking admitted routes in the RIB depends on the
[route source context limit](known-issues.md#limitations-by-design-not-bugs).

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
  changed from -28 to -31, the construction of the Union SPAS in §5.3
  (row 2); §5.4–§5.6 differ only in notation, and no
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
- **[draft-ietf-sidrops-8210bis-32](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-8210bis-32)**
  (23 December 2026). Section 5.12 now forbids the customer in its own
  provider list. A cache that cannot fit the complete set in one PDU must
  withdraw any previous announcement rather than send a partial set.
  Section 11 specifies the union across equal-preference caches, including
  removal of AS 0 when another provider exists. These ASPA rules supplement
  the revision 31 baseline below. The
  [revision 32 table](#changes-in-8210bis-32) covers the other changes,
  including those not implemented.
- **draft-ietf-sidrops-8210bis-31** (2 December 2026). PDU type assignments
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
| 2 | §5.2–§5.3 | Provider authorization over the Union SPAS | Implemented | Within a cache, an announcement replaces the provider set. Across caches, rustbgpd takes the union and drops AS 0 if any nonzero provider exists. For example, `[0]` and `[65000]` yield `[65000]` in both validation and `rbgp rpki aspa`. A lone `[0]` still means no providers. | `crates/rpki/src/aspa.rs` |
| 3 | §5, §5.2, §5.5–5.6 | Path preparation: AS4_PATH reconstruction, consecutive-duplicate compression, AS_SET or empty AS_PATH Invalid, single-hop Valid after the first-AS check | Implemented | `compress_as_path` flattens segments and removes consecutive duplicates, returns Invalid on any AS_SET; validation runs on the post-reconstruction effective path. | `crates/rpki/src/aspa_verify.rs` · reconstruction in `crates/transport/src/session/inbound.rs` |
| 4 | §5.4 | Up-ramp / down-ramp bounds computation | Implemented | Downstream validation computes `max_up_ramp` / `min_up_ramp` / `max_down_ramp` / `min_down_ramp` directly per §5.4. Upstream uses the equivalent pairwise walk; the equivalence to the §5.4 bounds form is exhaustively verified by a 69,210-case synthetic corpus with a bounds-checker reference implementation kept in-tree as a regression oracle, and proved for every path in the Lean model. | `spike_bounds_equivalence_on_synthetic_corpus` in `crates/rpki/src/aspa_verify.rs` · [Lean model](../../formal/aspa/README.md), a local check of §5.2–§5.6, not a CI gate |
| 5 | §5.5 | Upstream validation (routes from customers, lateral peers, RS, RS-clients); step 2 exempts the neighbor-AS match only on an eBGP session where the receiving router acts as an RS-client | Implemented | Full procedure. Step 2 exempts the neighbor-AS check only when this receiving speaker has the local `route_server_client` Role; eBGP sessions with any other role, with no configured role, or with `route_server_client = true` (remote member) remain checked. Outcomes pinned by unit tests including role/roleless cases and an offline subset of the NIST-BRIO ASPA demo corpus (b7.1.2), and end-to-end against FRR with an RTR v2 cache. | `validation_context` and `verify_upstream_with_context_detailed` in `crates/rpki/src/aspa_verify.rs` · `aspa_first_as_mismatch` in `crates/transport/src/session/inbound.rs` · `aspa_validation_context_exempts_only_local_route_server_client_role`, `aspa_first_as_mismatch_enforced_without_configured_role`, `aspa_first_as_mismatch_exempts_local_route_server_client_role` in `crates/transport/src/session/tests/rpki_aspa.rs` · M27 row in [interop.md](../interop.md) |
| 6 | §5.6 | Downstream validation (routes from providers) | Implemented | Selected when the local BGP Role is `customer`; §5.4 bounds evaluation with the downstream Invalid/Unknown/Valid inequalities. Proven end-to-end: downstream-Valid and downstream-Invalid verdicts asserted over gRPC in a containerlab topology. | `verify_downstream_detailed` in `crates/rpki/src/aspa_verify.rs` · M59 row in [interop.md](../interop.md) |
| 7 | §5.7 | Mitigation, RECOMMENDED unless overridden by local operational requirements: Invalid SHOULD be ineligible for selection and MUST be kept in Adj-RIB-In for re-evaluation; Unknown SHOULD get the same preference as Valid | **Partial** | Valid and Unknown always have equal preference. Invalid remains eligible unless policy denies it, and by default ranks no lower; the opt-in `[rpki] rank_by_validation` ranks it below both. Lossless Adj-RIB-In retention is not implemented. | [ADR-0148](../adr/0148-aspa-preference-parity.md), [ADR-0149](../adr/0149-opt-in-validation-ranking.md) · `selection_rank` in `crates/rib/src/best_path.rs` |
| 8 | §5.8 | Route Re-evaluation: when the U-SPAS entry for a CAS is added, removed, or modified, MUST re-evaluate the AS_PATH of all affected routes (Valid, Invalid, or Unknown containing that CAS), apply the mitigation policy, and run the BGP decision process if needed | **Partial** | RTR v2 is the sole ASPA source (`[rpki]` edits require restart). Full and incremental updates, expiry and fatal corrupt-data flush can change the merged table. Transient disconnects retain data until replacement or expiry. The RIB rechecks affected admitted IPv4 and IPv6 unicast paths, including Add-Path, with a [stored source context](#received-path-and-import-policy), then reruns selection and export as needed. Paths without a context keep their verdict. For ASPA-dependent import policies, default mode requests inbound Route Refresh. Opt-in `[rpki] local_revalidation` replays affected retained pre-policy routes locally up to 65,536 rejects per session (overflow or mid-session enable falls back to Route Refresh). Peers without Route Refresh cannot supply that replay on request. | `VrpManager::stage` and `aspa_disconnect_retains_until_flush_or_expiry_and_emits_changed_customers` in `crates/rpki/src/vrp_manager.rs` · `start_validation_walk` in `crates/rib/src/manager/vrp_validation.rs` · `aspa_delta_matches_full_rescan_on_deterministic_sequences` and `aspa_cache_update_revalidates_ipv6_add_path_and_reruns_selection` in `crates/rib/src/manager/tests/rpki.rs` · `soft_reset_import_validation_dependents` / `revalidate_import_validation_dependents` in `src/peer_manager/policy.rs` · `aspa_change_admits_and_withdraws_locally` and `aspa_change_revalidates_ipv6_and_add_path_locally` in `crates/transport/src/session/tests/local_revalidation.rs` · M84 row in [interop.md](../interop.md) |
| 9 | §6.2 | Apply only to {IPv4, unicast} and {IPv6, unicast}; MUST NOT other families by default; edge-ingress; not applicable on iBGP | Implemented | The family gate returns Unknown for any non-unicast family; iBGP-learned unicast routes are assigned Unknown before import policy and keep that state across cache revalidation. | `ValidationSnapshot::validate_aspa` in `crates/rpki/src/lib.rs` · `validate_route_aspa` in `crates/rib/src/manager/helpers.rs` · `crates/rib/src/manager/tests/rpki.rs` |
| 10 | §6.3 | RFC 9234 BGP Roles RECOMMENDED when ASPA validation is deployed; they help select upstream vs downstream procedures | Implemented | The configured local Role selects the validation direction (`customer` → downstream, all others and roleless → upstream). The OPEN cross-check applies. Revalidation uses the original direction when the RIB has the route's source context. | `direction_for_role` in `crates/rpki/src/aspa_verify.rs` · [ADR-0071](../adr/0071-bgp-roles-otc.md) · M59 row in [interop.md](../interop.md) |
| 11 | §6.4 | Complex peering: when separate sessions can segregate the relationship, the algorithm MUST be chosen for each session. On a single unsegregated session, operators may choose per prefix or, if that is infeasible, MAY use downstream validation (noting that a neighbor's leak on a Customer or Peer prefix may go undetected) | **Partial** | Per-session selection is implemented — direction follows each peer's configured Role, so segregated complex relations (separate sessions per relationship) work as the draft describes. Per-prefix algorithm selection on a single unsegregated session is not implemented. | Per-peer `role` in [configuration.md](configuration.md) |
| 12 | — (§6.6 until -28) | Causes of Invalid AS_PATH logged: a SHOULD until -28, whose section -29 removed | Implemented | The verifier retains the first proven Not Provider+ hop; first-AS failures log structured warnings; an ASPA cache refresh emits one bounded top-eight Invalid summary; per-route ASPA state and the invalid hop are retained in the rejected-routes store, queryable via `ListRejectedRoutes` / `rbgp rib received <peer> --rejected`. | `verify_detailed` in `crates/rpki/src/aspa_verify.rs` · `crates/transport/src/session/rejected_routes.rs` · rejection table in [operations.md](operations.md) |
| 13 | Appendix B.2 (§8.4 until -29) | OTC complements ASPA: RECOMMENDED until -29, informative since -30 | Implemented | RFC 9234 Only-to-Customer attribute handling ships alongside Roles. | [ADR-0071](../adr/0071-bgp-roles-otc.md) |
| 14 | §4, §6.5 | ASPA registration (including RFC 5065 AS Confederation Identifier as CAS) and AS-migration guidance | Not applicable | Operator/CA-side process recommendations with no router implementation requirement. | — |

### Cache state and verdicts

`unknown` is a path verdict, not a cache health check. For an eBGP unicast
route that passes the checks before ASPA:

| Cache state | What import policy and the RIB see |
|---|---|
| No cache configured, or no transfer accepted yet | `unknown`, even for a direct path |
| Only RTR v1, or v2 with no ASPAs, after End of Data | An empty table. A single AS after removing prepends is `valid`. Upstream paths with more ASes are `unknown`. Downstream, two ASes are also `valid`: the two ramps meet without an attestation. Longer paths are `unknown`. |
| Ordinary disconnect or reconnect | The last complete contribution stays in use until replacement or expiry. A partial transfer never replaces it. |
| Replacement, expiry or flush | Recheck against the remaining union. A v1 replacement removes that cache's ASPAs. If no records remain, the table is empty, not uninitialized. |

Only RTR v2 carries ASPA records. Check `rbgp --json rpki caches` for
`connected` and the last `accepted` transfer's `protocol_version`,
`aspa_count`, `age_seconds` and `effective_expire_seconds`. The ASPA count
is the number of customer ASNs, not the number of valid routes.

Section 6.2 excludes sessions inside a confederation. rustbgpd does not
implement confederation membership. In `AS_PATH`, an `AS_CONFED_SEQUENCE`
is malformed; in `AS4_PATH`, it is removed before reconstruction.
`AS_CONFED_SET` in either attribute triggers
[treat-as-withdraw](rfc-notes.md#rfc-9774--as_set--as_confed_set-deprecation).

### Received path and import policy

ASPA verification judges the effective path received from the neighbor, after
AS4 reconstruction and before import policy. Import prepends do not change that
validation input or exempt the route from the neighbor-AS prerequisite. Initial
RIB insertion and full or incremental cache revalidation use the same received
path and session relationship context. The session reports the cache snapshots
it validated each batch against. If the RIB has a different snapshot, it
rechecks the batch against its own table using the stored source context.

The RIB can store 65,535 source contexts per process, including the default.
If a new combination of neighbor ASN, local role and interface does not fit,
the RIB keeps the session's ASPA verdict even when the snapshot changes.
This limit is separate from the per-session reject limit. See
[Known issues](known-issues.md#limitations-by-design-not-bugs) for the
warning and recovery, `AspaContextTable::intern` in `crates/rib/src/route.rs`
and `validate_route_aspa_detailed` in `crates/rib/src/manager/helpers.rs`.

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

- Validation runs at edge ingress. Cache changes trigger a RIB check of
  affected admitted paths with stored source contexts, including GR and
  LLGR paths (`start_validation_walk` in `crates/rib/src/manager/vrp_validation.rs`).
  This can change their stored state and, with `[rpki] rank_by_validation`,
  their rank while the peer is down, but does not replay import policy for a
  disconnected peer.
- Policy can act on the state in both import and export:
  `match_aspa_validation` in TOML policy and `route.aspa` in `.rpol`
  ([rpol-language.md](rpol-language.md)). One explicit deny statement
  makes Invalid ineligible.
- For established peers whose import policy depends on ASPA, cache
  updates trigger import replay (`bgp_validation_import_refreshes_total`).
  By default the daemon requests inbound Route Refresh
  (`soft_reset_import_validation_dependents` in
  `src/peer_manager/policy.rs`); with `[rpki] local_revalidation`
  it replays retained input locally for routes whose `AS_PATH`
  contains a changed customer ASN
  ([configuration](configuration.md#local-re-evaluation-rfc-9324)).
- With `[rpki] rank_by_validation`, best path and ECMP use
  `Valid = Unknown > Invalid` between RPKI and LOCAL_PREF; only Invalid ranks
  lower. For example, an Unknown iBGP path with LOCAL_PREF 200 beats an
  otherwise comparable Valid eBGP path with LOCAL_PREF 100. Policy can still
  match each verdict separately.

Not implemented:

- **Default ineligibility of Invalid.** Invalid routes remain
  selectable when no better candidate exists, unless operator policy
  denies them.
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

[ADR-0148](../adr/0148-aspa-preference-parity.md) separates equal
preference from default exclusion. The lossless retention requirements
in [ADR-0123](../adr/0123-aspa-v27-mitigation-and-retention.md) still
apply before the daemon can exclude Invalid routes by default. The
penalty that `[rpki] rank_by_validation` enables is local: an Invalid
path selected elsewhere and learned over iBGP arrives as Unknown.

<a id="aspa-transport-over-rtr-v2-draft-ietf-sidrops-8210bis-31"></a>
<a id="aspa-transport-over-rtr-v2-draft-ietf-sidrops-8210bis-32"></a>
## ASPA transport over RTR v2 (draft-ietf-sidrops-8210bis-32)

| # | Requirement | Status | What exists | Evidence |
|---|-------------|--------|-------------|----------|
| 1 | ASPA PDU (type 11) decode with §5.12 shape enforcement, including revision 32 | Implemented | Announcements need at least one provider in strictly increasing order. The customer cannot be a provider. AS 0 must stand alone. Withdrawals carry no providers and have length 12. Provider-list violations draw Error Report code 9. A length below 12 or not equal to 12 plus a whole number of four-octet ASNs draws code 0 instead. | §5.12 tests in `crates/rpki/src/rtr_client.rs` |
| 2 | §5.12 replacement semantics | Implemented | Within one cache an announcement replaces the customer's provider set (never merges) and a withdrawal removes the customer ASN; proven live, including a valid→invalid REPLACE that a merge would have left valid. | `crates/rpki/src/aspa.rs` · M84 row in [interop.md](../interop.md) |
| 3 | §7 version negotiation with v1 fallback | Implemented | A fresh connection probes v2 unless it resumes data held from a v1 session. An Unsupported Protocol Version error (code 4) during negotiation, or a closed connection or no answer by the transaction deadline before the cache accepts v2 when no v2 data is held, lands v1 for that attempt; while v2 data is held only the explicit code-4 rejection permits this downgrade, also after a Cache Reset or a changed session. A v1 session entered by fallback reconnects to probe v2 again at its first refresh at least one hour later, so a transient failure does not keep a v2-capable cache at v1; a refused or unanswered probe returns to v1 at once. If the probe fails in another way and v1 data remains valid, the client resumes v1 and waits another hour before probing again. It uses a Serial Query unless the cache epoch was lost. At v1 no ASPA PDUs arrive, but held v2 ASPAs remain in that cache's table and can keep determining validation results until the v1 End of Data replaces its data or it expires; other caches can continue supplying ASPA. Proven against StayRTR (v1-only) alongside Routinator (v2) and a deterministic v2 ASPA source. | M84 row in [interop.md](../interop.md) |
| 4 | Per-cache session/serial epoch with retention across resync | Implemented | Cache state is one per-cache `(version, session ID, serial)` epoch advanced only at validated End of Data. A Cache Reset or an identity mismatch forces a Reset Query, and so does an incremental update that the client refused, because the cache would answer the same Serial Query with the same update. The held data stays in use until the full table arrives or it expires. A conflicting unsolicited or duplicate response also flushes that cache's data, including ASPA. | `refused_incremental_update_is_followed_by_a_full_copy` in `crates/rpki/src/rtr_client/tests/rfc_fixes.rs` · M84 row in [interop.md](../interop.md) · [RTR notes in rfc-notes.md](rfc-notes.md#rfc-6811--rpki-origin-validation--rfc-8210--rtr) |
| 5 | §5.9/§5.10 canonical Prefix PDU network addresses | Implemented | Under negotiated v2, IPv4 and IPv6 Prefix PDUs with nonzero host bits are fatal corrupt data: the client sends Error Report code 0 with the offending frame, closes, flushes that cache's previously learned data, and publishes none of the incomplete transaction. RTR v1 still accepts nonzero host bits; invalid prefix-length and max-length PDUs on either version share the fatal code-0 flush disposition. | Codec boundary tables and end-to-end client test in `crates/rpki/src/rtr_codec.rs` and `crates/rpki/src/rtr_client.rs` |

The full RTR conformance notes — timer bounds, error-code
dispositions, and the documented deviations (Error Codes 6 and 7 are not
detected; after a fatal error that the router itself detects, it keeps the
last accepted data until replacement or expiry unless a Prefix PDU is invalid
or an unsolicited or duplicate response has a conflicting session ID) — live in
[rfc-notes.md](rfc-notes.md#rfc-6811--rpki-origin-validation--rfc-8210--rtr).

### Changes in 8210bis-32

Review of the differences between revisions 31 and 32 (23 December 2026),
apart from the ASPA rules in row 1 above. Section numbers are those of
revision 32. RTR v1 sessions keep to RFC 8210: of these changes, revision 32
extends only the recommended PDU order to earlier versions.

| Rule | Text | rustbgpd | Verdict |
|------|------|----------|---------|
| Withdrawal in the answer to a Reset Query | §5.5: the router MUST send code 0 | On v2 it sends code 0, uses nothing from that answer and asks for a full table again after the retry interval. On v1 it skips the PDU. | Done |
| Transport Failure (code 10) received | §13: no longer fatal | Keeps the data until expiry or replacement and retries. If the error answers a Serial Query, the next query is a Reset Query. A v1 session does the same; RFC 8210 does not define the code. | Done |
| Oversized PDU, unused flag bits | §5.1: MUST send code 0 above 65,535 octets; MUST ignore the bits | As required | Done |
| Serial Notify with another session ID on an established session | §5.1: MUST send code 0 and flush, also in RFC 8210 | While idle, sends a Reset Query on the same connection and keeps the data until the new full table arrives, on v1 and v2; during a fetch, Serial Notify is ignored | [Deliberate difference](#deliberate-differences) |
| End of Data with another session ID | §5.7: MUST send code 0 | As required. The answer is discarded and the next query is a Reset Query. | Done |
| End of Data with another version | §5.7: MUST send code 0. §7: MUST send code 8 for a version mismatch | Drops the session and sends code 8, as for any other PDU | Sections disagree; follows §7 |
| Withdrawn ASPA with a provider list | §5.12: MUST have length 12; names code 9 for announcements only | Sends code 9 in an incremental update; in a full table §5.5 applies first | Draft is unclear |
| Malformed Error Report | §5.8: the session MUST be dropped without a reply and the router MUST flush (both SHOULD before) | Drops the session without a reply. The data stays until replacement or expiry. | Deliberate deviation until the draft is an RFC |
| Fatal error that the router detects | §5.1, §13: MUST flush; §1.2 now lists this as a change from RFC 8210 | Flushes for a corrupt Prefix PDU or a conflicting unsolicited or duplicate response. Otherwise keeps the last complete table; see the [RFC notes](rfc-notes.md#rfc-6811--rpki-origin-validation--rfc-8210--rtr). | Deliberate deviation until the draft is an RFC |
| Fatal Error Report received | §13: MUST flush | Flushes, also for unknown codes. Code 0 keeps the data and forces a Reset Query, because StayRTR sends it after a restart. | Done, except code 0 |
| Expire Interval not above Refresh and Retry | §6: MUST send code 0 | Accepts the table and lowers Refresh and Retry below Expire | Deliberate deviation until the draft is an RFC |
| Timer of zero, or outside its range | §6 gives ranges, but no action except the rule above. Three zeros also break that rule. | Zero means "not provided". Values above the range are lowered to its maximum; a shorter Expire is used as is. | Draft is unclear |
| Version negotiation | §7: after code 4, try a supported lower version; after negotiation, MUST send code 8 for another version unless the PDU is an Error Report | Can fall back to v1. After negotiation, any other version draws code 8. Error Reports get no reply. | Done |
| Cache Reset or No Data Available | §8.3, §8.4: MUST try more-preferred or other caches (SHOULD before) | Every configured cache has its own session at all times, with equal preference | Not applicable |
| Retry after No Data Available | §8.4: SHOULD NOT ask more than once a minute, unless the cache is known to cope | Uses the effective retry interval: 600 s by default, less only if the operator or the cache sets it | Done |
| Cache Restart | §9.1: MUST retry at the Retry Interval; MUST flush at expiry | As required | Done |
| Cache Shutdown | §9.2: SHOULD retry at the default Retry Interval | Flushes immediately, but retries at the interval that the cache last supplied, or the configured one | [Deliberate difference](#deliberate-differences) |
| Transport stall | §10: SHOULD send code 10 and disconnect after three Retry Intervals | Ends a response that takes over five minutes and sends code 10 on v2 | Done, with a fixed limit |
| Preference among caches | §11: load from the most preferred cache first | No preference setting; the union of all caches is used | Not applicable |
| PDU order | §12.2: MUST for v2 caches; the router MAY check it and send code 11 | Not checked. Records apply together at End of Data, so order has no effect. | Not applicable |
| Failed response | §12.3: SHOULD revert what was applied | Nothing is applied before End of Data | Done |

rustbgpd keeps the three deviations until the draft is an RFC, because one
bad PDU must not remove validation from a running router. Following them, and
adding a preference among caches, would take:

- **Flush on a malformed Error Report or another error that the router
  detects.** A v2-only outcome in `RtrError::disposition`, with a new rule in
  the RTR model. The flush removes validation for every route that only this
  cache covers, so Invalid routes can turn into NotFound.
- **Interval check.** A check before a v2 End of Data is accepted, and a
  decision on zero. A cache configured with such timers works today and would
  deliver no data at all after the change, so it needs an upgrade note.
- **Preference, if wanted.** A setting for each cache, and sessions or merging by
  preference in `VrpManager`.

### Deliberate differences

Two more differences do not depend on the state of the draft:

- **A Serial Notify with a new session ID while idle does not flush.** The text
  treats every mismatch as corrupt data. A cache normally picks its session ID
  when it starts, and routers then connect again. A cache that rebuilds its
  state while it runs can also announce the new ID on an open connection. The
  old data is then outdated, not corrupt, and a Reset Query replaces it at once.
  After a flush the client would close the connection and wait for the retry
  interval, 600 seconds by default, before it asks for the table. Until that
  table arrives, routes that only this cache covers would be NotFound, and
  Invalid routes that policy denies could be accepted. The expire interval
  still limits how long the old data is used. A conflicting ID in an
  unrequested Cache Response or End of Data does flush.
- **After a Cache Shutdown, the retry interval does not change.** The data is
  flushed either way. An interval below the default finds a returning cache
  sooner; a longer one is what the cache asked for. The default is also 600
  seconds, which most caches supply, so the rule would rarely change anything.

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
- **Operator-controlled enforcement.** [Observe before rejecting](../cookbook/route-server.md#mark-then-reject-aspa-invalid-paths).
  The CLI and gRPC show per-route verdicts. `bgp_aspa_records` counts merged
  customers and `bgp_validation_import_refreshes_total` counts re-evaluation
  work, not verdicts. Check for the
  `route source context table is full` warning and verify that peers can
  replay routes when local retention is unavailable.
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
