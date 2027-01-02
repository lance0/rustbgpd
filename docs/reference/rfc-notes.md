# RFC Implementation Notes

> **Document class: REFERENCE.** This maintained page defines a contract, specification, or reusable procedure; follow any stated version scope.

Notes keyed to RFC sections. Documents interpretations, deviations, and
implementation choices made during development.

---

## Supported standards at a glance

Consolidated map of the RFCs, SAFIs, and features rustbgpd implements. The
per-RFC sections below carry the conformance detail, interpretations, and
deviations; [docs/interop.md](../interop.md) has the interop matrix,
[docs/receipts.md](../receipts.md) the receipts index, and
[docs/reference/limitations.md](limitations.md) the boundaries and non-goals.

| Area | Standards | Scope |
|------|-----------|-------|
| Core BGP | RFC 4271, RFC 6793 (4-byte ASN), RFC 7606 (revised error handling) | FSM + UPDATE validation with treat-as-withdraw / attribute-discard, dual-stack IPv4/IPv6 unicast (SAFI 1) |
| MP-BGP + extensions | RFC 4760, RFC 7911 (Add-Path), RFC 8654 (Extended Messages), RFC 8950 (Extended Next Hop) | Multiprotocol negotiation and modern capability set |
| Route refresh / filtering | RFC 2918, RFC 7313 (Enhanced RR), RFC 5291/5292 (ORF) | Receive-side Address-Prefix ORF |
| Communities | RFC 1997 (well-known), RFC 4360 (Extended), RFC 8092 (Large) | Match plus policy set/remove; `NO_ADVERTISE`, `NO_EXPORT`, and `NO_EXPORT_SUBCONFED` egress enforcement for unicast, VPNv4/VPNv6, labeled-unicast, RTC, BGP-LS, EVPN, and FlowSpec |
| eBGP default policy | RFC 8212 | `ebgp_requires_policy`, on by default under `config_epoch = 2` and opt-in for epoch-less and `config_epoch = 1` configs: an eBGP direction with no explicit operator policy runs a reserved internal deny |
| Route reflection | RFC 4456, RFC 9107 (ORR, ADR-0095) | Per-client best paths via BGP-LS-sourced SPF |
| Route server (IXP) | RFC 7947 (ADR-0039/0101), RFC 8195 | Transparent redistribution, §2.3.2 per-client best-path, member-set control communities (per-target announce/prepend steering, scrubbed on egress) |
| Graceful restart | RFC 4724 (GR helper), RFC 9494 (LLGR) | Stale retention across all RR families; ordinary GR keeps normal best-path rank, LLGR-stale and received `LLGR_STALE` are least preferred; role-derived forwarding-state bits |
| VPN / MPLS families (RR / controller-feed only, ADR-0077) | RFC 4364/4659 VPNv4/v6 (SAFI 128), RFC 4684 RT-Constrain (SAFI 132), RFC 8277 labeled-unicast (SAFI 4), RFC 9552 BGP-LS (SAFI 71/72) | RD, label value, next hop and RT preserved (reserved label bits ignored on input and sent as zero; a received IPv6 link-local next hop only toward its own link; for BGP-LS only the global IPv6 next hop is kept, displayed and sent); routes with more than one label are not reflected (no RFC 8277 Multiple Labels Capability); no VRF import, no MPLS FIB, no local BGP-LS production |
| EVPN (Types 1–5 reflection scoped RR-only v1; Type 6 and Linux/VXLAN VTEP alpha) | RFC 7432, RFC 9135/9136 (symmetric IRB), RFC 9012/8365 (VXLAN encap), RFC 9251 (SMET relay) | Route types 1–6; Type 6 SMET relay only; RR + VTEP + multi-homing building blocks; RFC 9721 §5.1/§6.2 local-move cascade (partial) |
| Origin / path security | RFC 6811 + RFC 8210 (RPKI/RTR), RFC 9324 (opt-in), ASPA, RFC 9234 (Roles + OTC, ADR-0071) | Origin validation, AS-path verification, leak prevention; `[rpki] local_revalidation` replays retained unicast input locally, with Route Refresh as a fallback |
| Transport security | RFC 5925 (TCP-AO), TCP MD5, RFC 5082 (GTSM) | TCP-AO: static-neighbor and direct dynamic-prefix keyrings on Linux; add-only successor installation, observation-gated successor selection/deprecation, then deprecated unselected-MKT deletion on separate SIGHUP generations; RPKI cache (RTR) sockets take the same MD5 or TCP-AO material |
| FlowSpec / blackhole | RFC 8955/8956 (SAFI 133/134), RFC 9117 (global FlowSpec), RFC 7999 (BLACKHOLE) | Global FlowSpec feasibility is opt-in; VPN FlowSpec is controller origination only; opt-in BLACKHOLE Linux FIB discard |
| Liveness | RFC 5880/5881/5882/5883 (BFD), RFC 9384 (BFD Down Cease subcode), RFC 9687 (Send Hold Timer) | Single-hop and multihop async BFD for static neighbors, single-hop for interface-only and dynamic-range sessions; typed Cease/10 teardown on a genuine BFD Down |
| Maintenance | RFC 8326 (Graceful Shutdown), RFC 9003 (Extended Admin Shutdown Communication) | Receiver gating + initiator toggle |
| Monitoring | RFC 7854/8671/9069 (BMP trio), RFC 9972 (selected BMP statistics), RFC 6396/8050 (MRT TABLE_DUMP_V2 and Add-Path), RFC 7951 (gNMI/OpenConfig JSON) | Pre-policy / post-policy / Loc-RIB BMP views |

---

## Operational differences

### Import and export policy

- **Community removal (RFC 1997, RFC 9494 §§4.2–4.3).** rustbgpd checks
  the communities left after import. If you strip `NO_ADVERTISE`, `NO_EXPORT`
  or `NO_EXPORT_SUBCONFED`, even a peer configured to honor the restriction
  can receive the route. Removing `NO_LLGR` can let the route survive into
  long-lived restart. Without `LLGR_STALE`, a stale path can compete and
  travel as fresh, without `NO_EXPORT` and zero `LOCAL_PREF` on the way to
  an internal peer that lacks LLGR. Preserve these tags on import. On route
  servers, also keep type 8 out of `discard_path_attributes`, including
  inherited lists.
- **Direct eBGP next hops (RFC 4271 §6.3).** rustbgpd does not require a
  unicast next hop to be the sender or on a shared subnet. To exclude
  unreachable off-link hops, allow the peer and approved on-link addresses
  in import policy and reject the rest. Match the primary address with
  `route.next-hop in NAME` in [rpol](rpol-language.md), allowing host
  lengths in the prefix set. For route-server clients, `next_hop_ownership =
  "strict_peer"` also rejects legitimate third-party hops.
- **Internal announcements (RFC 4271 §§5.1.2, 9.1.1; RFC 4456 §5).**
  An iBGP export policy can prepend to a learned `AS_PATH` or replace the
  selected `LOCAL_PREF`, including on reflection. Other routers may choose
  a different path or reject it as a loop. Limit prepends to eBGP export
  and set preference on import from external peers, before path selection.
- **Origin validation (RFC 6811 §3, RFC 9324 §4, RFC 8893 §§1, 4).**
  RFC 6811 §3 requires both matching and setting validation state.
  Policy can match the state but cannot assign it. Put exceptions
  in the decision rules and run origin checks before unrelated rules that
  can end evaluation. Export matches the stored verdict, even if later edits
  change the origin AS. To filter on the advertised origin, preserve the
  origin or validate the final prefix and origin at the receiving edge.
  There is no per-peer list of routes withheld by origin validation. Check
  each candidate with `rbgp rib --prefix <prefix> advertised <peer> --explain`;
  `received --rejected` shows import decisions instead.
- **Origin validation of labeled routes (RFC 6811 §2).** Labeled IPv4 and
  IPv6 unicast routes (SAFI 4) are not checked against RPKI data. Import and
  export policy always sees `not found` for them, so a rule that rejects
  `invalid` never matches. Filter these routes by prefix and origin AS.
- **Other families (RFC 8481 §4).** Do not assume every family carries
  a stored origin verdict. VPN and EVPN routes do not. For FlowSpec,
  import policy can check the destination prefix, but the rule does not
  retain that result. Export policy sees `not found`. RTC membership
  and BGP-LS topology objects are not unicast origin claims.
- **Expired RPKI data (RFC 8210 §6).** Routes keep their previous validation
  state until the RIB has applied an expiry. If the RIB is still busy with
  an earlier table change, a later expiry waits for it, so expired data can
  stay in use for longer than the expire interval.

### Advertisements

- **Message size (RFC 4271 §9.2, RFC 8654 §4).** If one route exceeds a
  peer's message limit, rustbgpd withholds it without retrying with fewer
  attributes. Check `bgp_exact_export_rejections_total{reason="message_too_long"}`.
  Negotiate Extended Messages on each hop or trim unnecessary attributes
  at the source.
- **Repeated UPDATEs (RFC 4271 §9.2).** A `LOCAL_PREF` change alone can
  trigger another announcement even though rustbgpd omits that attribute
  on eBGP. Compare the advertised paths before counting route changes.
- **FlowSpec (RFC 8955 §4.2, RFC 8956 §3).** The [injection API](api.md#flowspec-injection-contract)
  rejects incompatible headers such as a port with an ICMP type. A peer
  can still send that combination. The rule can use downstream filter
  space even though no packet can match it.
- **BGP-LS (RFC 9552 §§8.1.2, 8.2.3, 8.2.5).** There is no per-neighbor
  rate limit on announcements or withdrawals, including the recommended
  200 per second. Table limits do not prevent bursts. Pace changes at the
  source. Generic UPDATE counters mix families, and discarded objects do
  not count messages. For sent, received and erroneous BGP-LS UPDATE totals,
  record traffic per session and sum across peers.
- **EVPN MAC mobility (RFC 7432 §15).** For competing Type 2 paths with
  the same key and equal stale and sticky priority, the higher sequence
  wins even across wrap. Withdraw the old location before relying on a
  new sequence of zero. See [remote Type 2 selection](../how-to/evpn-vtep-troubleshooting.md#remote-type-2-visible-but-fdb-is-not-programmed)
  and [local MAC+IP origination](../how-to/evpn-vtep-setup.md#macip-origination-arpnd-suppression).

### Session troubleshooting

- **OPEN capabilities (RFC 5492 §§3–4).** rustbgpd accepts an empty type 2
  parameter as offering no capabilities. Omit that parameter if you have
  none to send. After an Unsupported Optional Parameter error (2/4),
  rustbgpd retries with the same capabilities. It can also retry after
  refusing a peer that lacks a required family (2/7). Disable the neighbor
  while you align capability support and required families on both ends.
- **Retry count (RFC 4271 §8.2.2).** A manual stop or an Unsupported
  Version NOTIFICATION can increment the session retry counter. A new
  start clears it. Use session logs to distinguish stops from connection
  failures and to check reconnect delays.
- **UPDATE errors (RFC 4271 §§6, 6.3).** rustbgpd parses IPv4 withdrawals
  before path attributes, so a bad withdrawal can mask a fatal attribute
  error. On reset, NOTIFICATION Data can include extra bytes for Invalid
  Network Field (3/10) or Malformed AS_PATH (3/11), or just the address
  for Invalid NEXT_HOP (3/8). Treat-as-withdraw sends no NOTIFICATION.
  Inspect the original UPDATE for all errors and the full attribute header.
- **KEEPALIVE spacing (RFC 4271 §4.4).** If the peer reads slowly and a
  write blocks, an overdue KEEPALIVE goes out as soon as the write ends.
  Missed ones are not sent in addition. The interval counts from the moment
  a KEEPALIVE is due to be written, not from the end of its write, so two can
  follow each other closely if a KEEPALIVE itself is blocked.
- **Restart timers (RFC 4724 §4.2).** The restart timer starts when the RIB
  handles the loss of the session, and the stale-route timer when it handles
  the new session. On a busy RIB, both start slightly late, and a neighbor's
  retained routes can stay slightly longer than the timers say.

---

## RFC 1997 — well-known community export coverage

- IPv4/IPv6 unicast, VPNv4/VPNv6, labeled-unicast, RTC, BGP-LS SAFI 71/72,
  EVPN, and FlowSpec routes carrying `NO_ADVERTISE` in their stored route
  attributes are ineligible before export policy toward every target except the
  route-server clients in the next item. The post-policy route is checked again
  before Adj-RIB-Out commit. A permit policy cannot remove the community to
  bypass the restriction; rustbgpd also conservatively suppresses a modified
  route when export policy adds it.
- Between route-server clients, `NO_ADVERTISE` follows `interpret_rfc1997`,
  like `NO_EXPORT` below. RFC 1997 forbids advertising such a route to any
  peer; RFC 7947 §2.2.4 asks a route server not to process, change or remove
  its clients' communities except by local policy. With the setting off, the
  default for a client, it receives what another client sent with
  `NO_ADVERTISE`, community included. The route is still withheld when import
  or export policy or `honor_blackhole` adds `NO_ADVERTISE`, even if the client
  had sent it too, and when it came from any other source: a neighbor that is
  not a route-server client, or local injection.
- `NO_EXPORT` (0xFFFFFF01) and `NO_EXPORT_SUBCONFED` (0xFFFFFF03) are enforced
  at eBGP egress for IPv4/IPv6 unicast, VPNv4/VPNv6, labeled-unicast, RTC,
  BGP-LS, EVPN, and FlowSpec: a route retaining either community after import is
  suppressed at staging toward every eBGP peer whose
  `interpret_rfc1997` knob is on (the default for plain eBGP and iBGP peers;
  route-server clients default to transparent pass-through, matching common
  IXP route-server practice — set `interpret_rfc1997 = true` on an RS client
  to opt in). iBGP targets — including RR reflection and ORR — are never
  suppressed: RFC 1997 permits intra-AS advertisement. rustbgpd has no
  confederation support, so the `NO_EXPORT_SUBCONFED` egress set collapses to
  the `NO_EXPORT` one and both are enforced identically.
- Unlike `NO_ADVERTISE`, the `NO_EXPORT` check is source-route-only. A policy
  that ADDS `NO_EXPORT` produces a route that is still delivered — attaching
  the community toward a peer that should honor it is the standard
  route-server/export-policy idiom, and rustbgpd's own RFC 9494 §4.6 LLGR form
  attaches `NO_EXPORT` (with `LOCAL_PREF` 0) post-staging in transport. A
  policy that removes `NO_EXPORT` on export cannot bypass the restriction: the
  source-route check runs before export policy. The explain ladder reports the
  suppression on its own stable `no_export` gate rung (beside `no_advertise`).
- The `NO_EXPORT` gate deliberately outranks RFC 9494 LLGR export eligibility:
  a route stored with `NO_EXPORT` (the upstream §4.6 stale form
  is `LLGR_STALE` + `NO_EXPORT`) is suppressed toward eBGP peers in honor mode
  even where the peer advertised the LLGR capability. RFC 1997
  is a MUST; LLGR eligibility only makes a stale route *deliverable*, it does
  not override the community's egress restriction.
- The same predicate covers single-best plus Add-Path for unicast, VPN, and
  labeled routes; grouped/private and RFC 7947 per-client-best shapes apply to
  unicast, grouped/private applies to VPN, and RFC 9107 ORR applies to unicast
  and labeled-unicast. FlowSpec, RTC, both BGP-LS SAFIs, and EVPN use their
  single-best export paths. Existing advertisements are withdrawn and logical
  Adj-RIB-Out state is cleared.
- Add-Path and per-client-best remove scoped candidates before ranking, so
  surviving siblings compact normally. They also skip policy-modified
  candidates whose result carries `NO_ADVERTISE`. ORR single-best first
  selects its per-vantage best and suppresses that winner without falling back
  to a different route, whether the community arrived on the source or from
  policy. Ranked ORR is the asymmetric case: an Add-Path peer bound to a
  vantage ranks with the ORR comparator over candidates already filtered for
  `NO_ADVERTISE`, so the runner-up fills the vacated rank — the no-fallback
  shape applies only to ORR single-best.
- For RTC (SAFI 132), `NO_ADVERTISE` suppression has a wider blast radius than
  for other families. An RT-membership NLRI suppressed by community policy is
  withdrawn like any other route, and a receiver that filters VPN or EVPN
  advertisements by RT-Constrain membership then prunes every route
  carrying that Route Target; rustbgpd's own RFC 4684 outbound gate reacts the
  same way toward a peer whose membership no longer covers an RT. The
  mechanics are correct and fail-closed — the amplification is inherent to
  SAFI 132, where one NLRI stands for the whole class of VPN routes carrying
  that RT.

---

## RFC 7947 §§2.1–2.2 — route-server import and transparency

- The Adj-RIB-In holds routes that passed import policy. RFC 7947 §2.1
  describes a pre-policy view of all client routes. Optional rejection
  retention is bounded and does not turn the accepted table into that view.
- The decoder drops unknown and unparsed assigned optional non-transitive
  attributes (including AIGP) even on client sessions. Other clients do
  not receive them, contrary to the
  recommendation in §2.2. This is separate from preserving non-transitive
  Extended Communities inside the recognized type 16 attribute.

## RFC 7947 §2.3.2 / RFC 8195 — route-server control communities

- A member steers per-target redistribution with communities keyed on the
  TARGET peer's ASN: `0:PEER` / `RS:0:PEER` (do not announce to `PEER`),
  `0:RS` / `RS:0:0` (announce to none) overridable per target by `RS:PEER` /
  `RS:1:PEER`, and `RS:101|102|103:PEER` (prepend the announcing member's
  leftmost ASN 1–3× toward `PEER`; `RS:10x:0` = every target). Standard and
  RFC 8195 large forms compose; extended-community control forms are
  deliberately not implemented. The related
  [draft-ietf-grow-ixp-ext-comms-03](https://datatracker.ietf.org/doc/html/draft-ietf-grow-ixp-ext-comms-03)
  expired on 2026-06-12 without RFC publication; it is background for this
  implementation choice, not an RFC requirement. Full matrix and evaluation
  ladder: the [route-server cookbook](../cookbook/route-server.md).
- Enforcement is gated per session by `rs_control_communities` (default
  `route_server_client`), evaluated pre-policy on the source route like the
  RFC 1997 gates (its own `rs_control` explain rung), and covers the unicast
  export shapes: single-best, Add-Path, and per-client-best (suppressed
  candidates are removed before ranking). Single-best ORR applies the gate
  to the vantage winner. Suppressing it does not promote the runner-up.
  Non-unicast families are out of scope — RFC 7947 is an IPv4/IPv6 unicast
  IXP profile.
- Acted-on control communities are scrubbed from the wire-bound attribute set
  toward enabled sessions (standard admin `0`/`RS` outside the `0xFFFF____`
  well-known space; large `RS:{0,1,101,102,103}:*`). Disabled sessions do
  not scrub control communities. Normal decoding still drops unknown optional
  non-transitive attributes and collapses duplicate Large Communities.
  Enabled sessions can still share an update-group. The server checks each
  tagged route against the target ASN (ADR-0101 Decision 3). Adding or
  removing a tag can also make it copy and encode untagged announcements
  in the same incremental batch for each enabled member. See the
  [route-server cookbook](../cookbook/route-server.md#member-set-control-communities).
- The [Lean control community model](../../formal/rs-control/README.md) states
  the matrix and the ladder and proves, for example, that "announce to no one
  except X" reaches exactly X. A set of its cases runs through the RIB in the
  ordinary tests.

---

## RFC 8212 — Default eBGP route handling

- RFC 8212 makes an eBGP route without an explicit import policy ineligible
  for the decision process and keeps a route without an explicit export
  policy out of that peer's Adj-RIB-Out. rustbgpd implements the boundary
  behind the `[global] ebgp_requires_policy` knob (restart-required; on by
  default under `config_epoch = 2`, opt-in for epoch-less and epoch-1
  configs):
  when on, an eBGP session that resolves no explicit operator policy in a
  direction runs a reserved internal deny-all chain
  (`rfc8212_missing_import_policy` / `rfc8212_missing_export_policy` — both
  reserved names that operator policy cannot shadow) in that direction. The
  two directions are independent, and the session stays Established, so the
  gap is repairable without transport churn.
- **Default:** epoch-scoped (ADR-0119). Under `config_epoch = 2` an omitted
  `ebgp_requires_policy` resolves to the RFC-mandated secure default —
  effective `true`, source `epoch_2_default` — so epoch-2 configs comply with
  the RFC's default-deny requirement without writing the knob. Epoch-less and
  epoch-1 omission remain permit-all permanently: the historical default is
  permit-all when a session resolves no policy chain, and flipping it under
  existing configs would make an upgrade silently drop routes in a way
  indistinguishable from a policy change — the warn-first posture RFC 8212
  Appendix A.1 describes for implementations with an installed base. Explicit
  `true`/`false` keeps its stated value in every epoch. `rustbgpd --check`
  warns on every eBGP neighbor missing explicit policy whether enforcement is
  on or off, every shipped starter config with eBGP neighbors sets the knob,
  and all starters pass `rustbgpd --check --strict` (fenced by
  `tests/starter_configs_check_strict.rs`).
- **Migration surface (ADR-0119).** The knob's posture is carried by a root
  `config_epoch = 1 | 2` key alongside a lossless record of whether
  `ebgp_requires_policy` was written at all. Epoch 1 pins the legacy
  permit-all default; epoch 2 activates the RFC-aligned default for the
  omitted boolean. Omitting `ebgp_requires_policy` with epoch 1, whether
  explicit or implicit, resolves to `LegacyOmission` and raises the
  `rfc8212_secure_default_ready` advisory: `rustbgpd --check` warns and exits
  0, `--check --strict` exits 1. `rustbgpd --migrate-config
  pin-legacy|prepare-secure --offline` performs the in-place move to an
  explicit posture.
- Full knob semantics, what counts as explicit policy, and the observability
  surfaces (neighbor detail, Prometheus, doctor, export explain) are in
  [docs/reference/configuration.md](configuration.md) under
  "`ebgp_requires_policy` — RFC 8212 explicit policy on eBGP".

---

## Inbound filtered-replacement semantics

- A received next hop equal to the session's local address or a configured
  local next hop withdraws the affected paths. This check does not enumerate
  interfaces, apply to local injection, or reject a session whose endpoints
  have the same address. In a mixed UPDATE, this local-address check applies
  separately to the classic and multiprotocol next hops.
- An IPv4 or IPv6 multicast prefix in unicast NLRI withdraws only that
  destination and path ID. Valid prefixes in the same UPDATE still apply.

- Import-policy denial of a replacement retires the exact previously accepted
  FlowSpec `(AFI, rule)`, EVPN route key, VPN `(RD + prefix, path_id)`,
  labeled-unicast `(prefix, path_id)`, RTC `(NLRI, path_id)`, or BGP-LS
  `(family, NLRI, path_id)` identity. First-seen denials remain filter-only,
  explicit overlapping withdrawals are deduplicated, and other AFI or Add-Path
  siblings remain intact.
- `AS_PATH`-loop and route-reflector-loop rejection likewise retires an exact
  previously accepted VPN, labeled-unicast, RTC, or BGP-LS replacement.
  First-seen and repeated rejected announcements remain silent, distinct valid
  `MP_UNREACH_NLRI` withdrawals still propagate, and exact Add-Path siblings
  remain intact.

---

## RFC 9552 and RFC 9107 — ORR topology scope

- A Local or Remote Node Descriptor must contain strictly increasing sub-TLV
  types. RFC 9552 [§5.2.1.4](https://www.rfc-editor.org/rfc/rfc9552#section-5.2.1.4)
  says, “At most, there MUST be one instance of each sub-TLV type present in
  any Node Descriptor.” This includes unknown types. An out-of-order,
  duplicate or truncated sub-TLV discards that NLRI only, not the session
  or the other NLRIs (§8.2.2). Attribute 29 has separate ordering rules.
- If only the Partial bit is wrong on a correctly framed BGP-LS Attribute
  (29), rustbgpd discards the attribute, not the reachability. It sends
  Attribute 29 only with BGP-LS routes.
- If several nodes claim the same interface or neighbor address, ORR picks
  the lowest canonical node key, independent of arrival order. For a one-byte
  IS-IS metric, ORR ignores the two high bits (§5.3.2.4).
- **Oversized reflection:** rustbgpd withholds a BGP-LS route that exceeds
  the destination session's message limit and counts an exact-export
  rejection. It does not retry without Attribute 29. This differs from
  [RFC 8654 §4](https://www.rfc-editor.org/rfc/rfc8654#section-4) and
  [RFC 9552 §5.3](https://www.rfc-editor.org/rfc/rfc9552#section-5.3),
  which calls for discarding Attribute 29 first when reducing an UPDATE.
  To carry the full topology data above 4096 bytes, negotiate Extended
  Messages on every hop.

- ORR builds only the default BGP-LS topology. Link and Prefix NLRIs use a
  single descriptor MT-ID; Node membership comes only from Multi-Topology TLV
  263 inside BGP-LS Attribute 29. IS-IS interprets the lower 12 bits, while
  OSPF requires the reserved high bits clear and a value in `0..=127`.
- Absent MT-ID is default. A Node list containing zero is default even when it
  also advertises non-zero memberships. Valid non-zero-only objects are
  excluded; duplicate, wrongly placed, structurally invalid, or
  protocol-uninterpretable topology data is excluded fail-closed before graph
  insertion.
- Flex-Algorithm definition/prefix inputs and Flex Prefix-SID/SR-Algorithm
  values do not select another SPF. They are reported as ignored aggregate
  input while the valid base default object and classic IGP/Prefix Metric stay
  active.
- An IPv6 prefix carrying an SRv6 Locator TLV (1162) contributes reachability only
  with a valid Prefix Metric TLV (1155), as required by
  [RFC 9514 §5.1](https://www.rfc-editor.org/rfc/rfc9514.html#section-5.1) and
  [verified erratum 7737](https://www.rfc-editor.org/errata/eid7737). Locator-only
  advertisements remain available for raw BGP-LS reflection. That TLV is
  inapplicable to IPv4 prefixes and does not change their ORR reachability.
  Ordinary prefixes retain metric zero when the Prefix Metric is absent or
  unreadable.

---

## RFC 9234 — Roles and Only-to-Customer

- OPEN negotiation reads every received capability code 9. The wire decoder
  keeps an unassigned value (5-255) or a length other than 1 as an unknown
  code-9 capability with its raw bytes. Negotiation treats that capability as
  a received Role that matches no Table 2 pair, so a session with a configured
  local Role is rejected with Role Mismatch (2/11), with or without
  `strict_role`. Section 4.2's multiple-capability rule compares raw bytes and
  applies with or without a local Role: `[Customer, 7]` or `[7, 8]` is
  rejected with 2/11. Without a local Role, a single unassigned or wrong-length
  Role capability is accepted and no remote role is recorded.
- The wrong-length case has no RFC 9234 MUST, so its handling is a local
  decision. FRR (`bgp_capability_role`) and BIRD (`bgp_read_capabilities`)
  reject a Role length other than 1 as a malformed OPEN (2/0) even without a
  local Role. rustbgpd keeps one rule for both invalid forms: such a capability
  carries no Table 2 value, so it fails the Role check (2/11) only when a local
  Role is configured, and is otherwise ignored like any capability the speaker
  does not act on (RFC 5492 section 3). Both implementations also compare the
  raw value against Table 2, so an unassigned value is a Role Mismatch there
  too when a local Role is configured. BIRD additionally rejects value 255,
  which it uses internally for "no Role", even without one.
- `bgp_role_mismatch_total` reports the first assigned Role value in the
  rejected OPEN as `remote_role`, so `[Customer, 7]` counts as
  `remote_role="customer"`. When the OPEN carries Role capabilities but no
  assigned value, only unassigned or wrong-length ones, the label is
  `remote_role="unrecognized"` and the warning log carries the first raw value
  as `remote_role_raw`, for example `[7]`. `remote_role="none"` means the OPEN
  carried no Role capability, as with an absent Role under `strict_role`.
- With local `role = "route_server_client"`, rustbgpd also implements
  [draft-ietf-idr-otc-rs-verification-02 §3](https://datatracker.ietf.org/doc/html/draft-ietf-idr-otc-rs-verification-02#section-3)
  (work in progress). A present OTC must match the route server's ASN
  from the session, even if the server advertises no Role and the path
  starts with a member's ASN. A mismatch withdraws any previous route
  for that prefix and path ID without resetting the session. RFC 9234
  §5 still supplies the server's ASN when OTC is absent.
- The configured local Role is session-stamped into the RIB before `PeerUp`,
  so the first Adj-RIB-Out build and every subsequent export use the same
  RFC 9234 relationship semantics. Update-group identity includes that role;
  peers with different OTC egress behavior cannot share advertised state.
- E2 suppression for IPv4/IPv6 unicast happens after export-policy
  modifications but before grouped or private Adj-RIB-Out commit. This covers
  single-best, ORR, Add-Path, and per-client-best selection. For IPv4/IPv6 unicast per-client best, the walk skips a
  blocked candidate and selects the best eligible alternate. If the last
  eligible path disappears, the server withdraws its prior advertisement.
  A first-time rejection creates no advertised route.
- Transport retains the E2 check as a defense-in-depth encoder guard and owns
  the established `bgp_otc_routes_blocked_total` counter and log
  diagnostics. The RIB passes rejected route context explicitly, so metrics,
  logs, and export-explain reflect the same pre-commit decision.
  Backpressured grouped peers retain at most one pending diagnostic per route;
  resync rebuilds that residue from current denials so withdrawn sources do
  not leak stale diagnostics into an unrelated later update.
- RFC 9234 section 5 applies only to IPv4/IPv6 unicast SAFI 1 here. FlowSpec,
  EVPN, VPN, labeled-unicast, RTC, and BGP-LS are not subject to the OTC gate.

---

## Milestone 0 — RFC 4271 Sections

### §4.2 — OPEN Message

- **Hold Time negotiation:** Use the minimum of local and remote proposed
  hold times. If the negotiated value is non-zero and less than 3 seconds,
  send NOTIFICATION (2, 6) — Unacceptable Hold Time. Zero means no
  keepalives (supported but discouraged in config docs).
  With `min_hold_time`, zero and peer proposals below the configured floor are
  rejected with the same NOTIFICATION before negotiation.
- **BGP Identifier:** RFC 6286 defines this as any non-zero unsigned 32-bit
  integer rendered in dotted-quad form; multicast, loopback, and other
  non-unicast-shaped values are valid. Zero and an iBGP peer using the local
  identifier get Bad BGP Identifier. Equal identifiers are allowed for eBGP;
  during a connection collision, the connection initiated by the speaker with
  the larger AS number is preserved, including for four-octet ASNs (§2.3).
- **Version:** Only BGP-4 (version 4). Any other version gets
  NOTIFICATION (2, 1) — Unsupported Version Number, with data field
  containing the supported version (4).
- **My AS:** 4-byte ASN support via RFC 6793 capability. If the peer
  does not advertise 4-byte ASN capability, we use 2-byte AS in OPEN
  and set AS_TRANS (23456) if our ASN > 65535.

### §4.3 — UPDATE Message

- Wire-level decode implemented in M0. Full processing (NLRI, path
  attributes, validation, RIB population) implemented in M1.
- NLRI uses prefix-length encoding: 1 byte prefix length + ceil(len/8)
  bytes of address. Host bits are masked off on decode.
- Path attribute TLV: flags(1) + type(1) + length(1 or 2) + value.
  Extended Length flag (0x10) controls 2-byte length field.
- 2-byte vs 4-byte AS_PATH encoding controlled by `four_octet_as`
  capability negotiated in OPEN.
- Structural decode (can I read these bytes?) separated from semantic
  validation (is the attribute set RFC-compliant?). See ADR-0012.
- Outbound IPv4/IPv6 unicast and IPv4/IPv6 FlowSpec announcements and
  withdrawals are chunked by the peer's negotiated 4096/65535-byte message
  limit. Each UPDATE of a same-attribute group carries the longest run of
  entries whose encoded bytes fit, so every UPDATE of the group except its
  last is full to within one entry. Unicast entry sizes are computed; FlowSpec
  and the other typed families are sized from the bytes per entry of a built
  message, so a group whose entry sizes vary can leave an UPDATE short. Every
  UPDATE is still size-checked exactly before it is queued. Groups are formed
  per outbound slice, and UPDATE boundaries are not part of the export
  contract. Structured FlowSpec construction is fallible; an individually
  unencodable NLRI fails the session rather than partially committing a batch.
- EVPN MP_REACH/MP_UNREACH is likewise chunked to the negotiated ceiling. A
  single announcement or withdrawal that still cannot fit invokes the
  Cease/8 outbound-saturation teardown, preventing a live session from
  retaining logical Adj-RIB-Out state that never reached the wire.
- Before any announcement enters Adj-RIB-Out, the RIB probes its exact
  one-route wire form through an immutable snapshot of that session's live
  encoder and negotiated 4096/65535-byte ceiling. This post-policy check covers
  unicast, FlowSpec, EVPN, BGP-LS, VPN, labeled-unicast, and RT-Constrain. A
  failure is rejected before commit; if the identity was previously
  advertised, the same transition emits its withdrawal. Grouped peers keep a
  sparse per-member rejection overlay, so peers with different negotiated
  ceilings retain exact individual advertised views while sharing the staged
  group table. Recompute/resync retries rejected routes, and a source
  withdrawal retires the rejection without a redundant wire withdrawal.
  Transport's Cease/8 path remains the final defense if a route-bearing
  envelope lacks the matching snapshot or a live encoder still finds an
  impossible single-route UPDATE.
- FlowSpec identity is `(AFI, RD, rule)` throughout Adj-RIB-In, Loc-RIB,
  Adj-RIB-Out, recompute, distribution, refresh, and withdrawal. The RD is
  absent for global rules (SAFI 133) and present for IPv4 and IPv6 VPN rules
  (SAFI 134), so the same components in global scope and in each RD are
  distinct rules. AFI is never inferred from an optional destination-prefix
  component: legal destination-less IPv4 and IPv6 rules remain distinct.

### §4.4 — KEEPALIVE Message

- Sent at negotiated hold_time / 3 interval. A blocked write
  [delays a KEEPALIVE and shifts the later ones](#session-troubleshooting).
- If hold_time is 0, no KEEPALIVEs are sent or expected.

### §4.5 — NOTIFICATION Message

- Error codes are the typed `NotificationCode` enum: codes 1-8 have named
  variants (code 7 is `RouteRefreshMessage` for RFC 7313 errors, from wire
  0.22.0), and `Unknown(u8)` preserves any other byte, including 9. Subcodes
  are named `u8` constants per code, such as
  `cease_subcode::OUT_OF_RESOURCES` and
  `route_refresh_subcode::INVALID_MESSAGE_LENGTH`.
- On send: log structured event, then close the TCP connection.
- On receive: log structured event, transition FSM to Idle.

### §6.8 — BGP Identifier Collision

- If an OPEN is received from a peer with the same BGP Identifier as
  an existing session, the collision resolution procedure applies:
  compare local and remote BGP Identifiers as unsigned 32-bit integers.
  The connection initiated by the higher ID is kept. If the identifiers
  are equal for an eBGP collision, RFC 6286 §2.3 keeps the connection
  initiated by the speaker with the larger AS number, including a
  four-octet AS number.
- The comparison applies only between a connection that we opened and one
  that the neighbor opened, while the configured session is in OpenConfirm
  or OpenSent. Its state is read when the collision is resolved.
  A valid OPEN on either connection can trigger resolution while an inbound
  candidate is pending; an identity already known at accept can also be used.
- The OpenSent case is optional in the RFC: "A BGP speaker MAY also examine
  connections in an OpenSent state if it knows the BGP Identifier of the
  peer by means outside of the protocol." rustbgpd deliberately counts the
  identifier in the inbound connection's OPEN as that knowledge, as
  [`bgp_collision_detect` in FRR 10.7.1](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_packet.c#L1555-L1630)
  does.
- In OpenSent the comparison ends once our OPEN has gone unanswered for 5
  seconds. The neighbor can have vanished without closing TCP before it
  answered, so its next connection with a valid OPEN then replaces ours, for
  either order of the identifiers. Ours gets Cease 6/7. An answer takes one
  round trip, or about 3 seconds more when TCP has to send a segment three
  times. If our identifier is the higher one, a neighbor that returns within
  the 5 seconds gets Cease 6/7 and succeeds with its first attempt after them.
  A live neighbor that is slower than 5 seconds and connects to us meanwhile
  can keep our connection by the identifiers while we keep its own. Both then
  close, also just after Established, and a later attempt brings the session up.
- Two connections that the neighbor opened are not a collision. RFC 4271
  §6.8 defines one by the addresses: "the source IP address used by one of
  these connections is the same as the destination IP address used by the
  other", and the reverse. Its rule keeps "the connection initiated by the BGP
  speaker with the higher-valued BGP Identifier", and here the neighbor
  initiated both. §8.2.2 has a second connection "tracked per Connection
  Collision processing (Section 6.8) until an OPEN message is received" but
  does not say which of these two stays. rustbgpd keeps the newer one, for
  either order of the identifiers:
  - While the session is in OpenSent or OpenConfirm on a connection that the
    neighbor opened, a newer inbound connection replaces it once its own OPEN
    is valid. The older connection gets Cease 6/7. A neighbor that vanished
    during the OPEN exchange without closing TCP can therefore return at once
    instead of after the hold timer, which is 4 minutes before its OPEN
    arrives. An invalid OPEN ends only the newer connection.
  - An OPEN on the older connection decides nothing. If that connection
    reaches Established first, the rule for an Established session below
    applies and the newer one is closed.
  - An inbound candidate that has not received its OPEN gives way as soon as
    the neighbor connects again. It has not proven anything yet, and the
    configured session is not affected. An Established session has such a
    candidate only for a
    [graceful restart](#42--procedures-for-the-receiving-speaker).

  Neither rule covers a neighbor that vanished after its OPEN on a connection
  that we opened, before its KEEPALIVE. In OpenConfirm the RFC requires the
  comparison, so with the higher identifier on our side its next connection
  gets Cease 6/7 while the old connection remains in OpenConfirm. The
  negotiated hold timer ends that wait. With a negotiated hold time of zero,
  only TCP does: by [keepalive probes](#hold-time-floor) on Linux, or by its
  retransmission limit if our KEEPALIVE was never acknowledged.

  FRR 10.7.1 ends the older inbound connection already at accept, or by the
  identifiers once that connection has become the configured peer's. BIRD
  2.19.3 and GoBGP 4.11.0 refuse the newer one until the older one ends.
- The inbound candidate withholds its KEEPALIVE and cannot reach Established
  before the manager's verdict. This hold applies only to the candidate;
  the configured primary sends its KEEPALIVE after a valid OPEN normally.
  It does not guarantee that simultaneous active opens keep one connection
  without a retry.
- The speakers can observe different states on the same connection. If
  rustbgpd still sees OpenConfirm when the remote identifier wins, it closes
  its primary. The remote speaker may already have received that primary's
  KEEPALIVE and reached Established, causing it to retain that connection
  and close the other one. Both connections can therefore close, followed by
  a reconnect attempt. This follows from the state-dependent rules in
  [RFC 4271 §6.8](https://www.rfc-editor.org/rfc/rfc4271.html#section-6.8)
  and the OPEN/KEEPALIVE transitions in
  [§8.2.2](https://www.rfc-editor.org/rfc/rfc4271.html#section-8.2.2).
  Setting `passive = true` here or on the other speaker avoids
  simultaneous active opens; FRR provides
  [`neighbor PEER passive`](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_vty.c#L6285-L6295).
- A configured session in Idle, Connect or Active has no connection to
  collide with (RFC 4271 §6.8), so the inbound connection replaces it
  without a Cease; its outbound connect attempt and reconnect timer stop.
  Two exceptions keep the configured session and close the inbound
  connection with Cease 6/7 instead, when they already hold as the OPEN is
  resolved: the neighbor is administratively disabled, or BFD is holding
  BGP down for it. While the neighbor waits out an escalated NOTIFICATION
  reconnect backoff, the inbound connection is closed without a
  NOTIFICATION.
- A configured session that is already Established keeps its connection;
  the inbound one is closed with Cease 6/7. The one exception is a Graceful
  Restart peer that reconnects while that session is Established; see
  [RFC 4724 §4.2](#42--procedures-for-the-receiving-speaker).
  A session that was Idle when the inbound connection arrived but establishes
  before it is replaced is kept too, and the inbound connection is closed
  without a NOTIFICATION. The same happens if that session does not confirm
  within 500 ms that it can be replaced, since it may have established.
- The [TLA+ takeover model](../../formal/session-takeover/README.md) checks
  how the manager replaces one session with another while both can still act.
- If the configured session's state cannot be read within the peer-query
  deadline when the inbound connection's OPEN arrives, it is treated as
  possibly Established: it keeps its connection and the inbound one is
  closed with Cease 6/7. A timeout at TCP accept is handled differently;
  see the last item.
- Every Cease 6/7 above is sent when collision resolution runs using a
  known peer identity. Disabling the neighbor, or a BFD down that holds BGP,
  also tears down a pending inbound candidate at that moment, independently
  of any OPEN. That teardown is an ordinary stop: a candidate that has
  reached Established sends Cease 6/2 (Administrative Shutdown), and one in
  any earlier state, OpenSent and OpenConfirm included, closes its TCP
  connection without a NOTIFICATION.
- The Cease 6/7 outcomes above apply to an inbound candidate session, which
  exists only after the TCP connection is accepted. At accept, before any
  candidate exists, the raw TCP connection is closed without a NOTIFICATION,
  and before any BGP message is exchanged, when any of these holds:
  - no neighbor or dynamic range matches the source, or an admission
    limit rejects it (rustbgpd does not send RFC 4486 Cease 6/5 here);
  - the neighbor is disabled or BFD-held;
  - the configured session is Established without negotiated Graceful
    Restart, or is in NOTIFICATION backoff;
  - the query for its state times out.

### §8 — Finite State Machine

- All six states implemented: Idle, Connect, Active, OpenSent,
  OpenConfirm, Established.
- Unexpected messages in OpenSent, OpenConfirm and Established produce
  FSM Error subcodes 1, 2 and 3, respectively, with the unexpected BGP
  message type in the one-octet data field ([RFC 6608 §4](https://www.rfc-editor.org/rfc/rfc6608.html#section-4)).
  An UPDATE decode or validation error before Established also produces
  the matching FSM Error. Header and OPEN decode errors keep their own
  error codes; internal events without a BGP message use subcode 0.
- The FSM takes timer events as inputs. The transport writer sends periodic
  KEEPALIVEs independently of the session task so it can keep sending while
  the session waits for the RIB. Sending an UPDATE does not postpone the
  next periodic KEEPALIVE as described in RFC 4271 §8.2.2.
- DelayOpen timer: not implemented in v1 (RFC 4271 §8 optional).
- TCP failure (`TcpConnection_Fails`, Event 18) in Connect or Active:
  [RFC 4271 §8.2.2](https://www.rfc-editor.org/rfc/rfc4271#section-8.2.2)
  specifies Idle when DelayOpen is inactive. rustbgpd instead enters or
  stays in Active and restarts ConnectRetry with bounded, jittered backoff.
  A peer that starts its listener a little later can connect promptly
  without waiting through an Idle restart. The [TLA+ session model](../../formal/fsm/README.md)
  follows this state transition, not the timing of individual retries.
- Exponential backoff on connect retry: `base * 2^counter`, capped at
  300s, reset on ManualStart. Unlike RFC 4271 §8.2.2, a ConnectRetryTimer
  expiry in Connect (a dial that got no answer) increments the
  ConnectRetryCounter, so a peer that silently drops SYNs backs off like one
  that refuses them. A dial whose connect attempt times out first (the
  connect timeout or the kernel's SYN retries) raises no
  TcpConnection_Fails; the session waits in Connect for the timer, so the
  curve stays monotonic up to the cap. A refused dial, an RST or an
  unreachable route is TcpConnection_Fails and first gets two 1s retries.
- Jitter (RFC 4271 §10): the ConnectRetryTimer and the transport's Idle
  reconnect wait are multiplied by a factor drawn uniformly from 0.75 to 1.0
  each time they are set, the RFC's suggested default. The range is fixed.
  The KEEPALIVE interval has no jitter. The effective minimum intervals for
  route advertisements and local origination are both zero: rustbgpd does
  not delay a second change to the same prefix for either timer.
- DampPeerOscillations (RFC 4271 §8.1.1) is not implemented as the
  optional attribute with its IdleHoldTimer. The transport layer applies a
  fixed policy instead. NOTIFICATION errors count even during the OPEN
  exchange. Peer TCP losses count only in OpenConfirm or Established.
  Both double the Idle reconnect wait from `connect_retry_time` up to
  300 s. The cap never shortens the configured base interval before jitter.
  Only errors count toward holding inbound connections, starting with the
  second error. The streak clears after five minutes Established, an
  operator enable in Idle or an operator reset. Local closes without a
  NOTIFICATION (an operator drain, fast external failover) keep the
  configured interval. Dial misses in Connect or Active back off inside the
  FSM as above and do not advance the streak. There is no configuration
  knob for either curve.
- Received Cease (RFC 4486 §4): Administrative Shutdown (2), Peer
  De-configured (3) and Connection Rejected (5) lengthen the outbound wait
  like a TCP loss, but cap this retry at 60 s. The cap never shortens the
  base interval before jitter. Retries remain unlimited rather than stopping
  after a fixed number of attempts, so the session can recover when the peer
  is configured again. Subcodes 2 and 3 also clear the inbound error count.
  Administrative Reset (4) and Other Configuration Change (6) clear both
  counts. Collision Resolution (7) and BFD Down (10) keep both counts but
  use the base wait. Prefix limit (1), Out of Resources (8) and unknown
  causes count as errors. Hard Reset (9) uses the enclosed cause for backoff
  only; a missing or short envelope counts as an error.
- Start events (RFC 4271 §8.2.2): `ManualStart` acts only in Idle. In
  Connect, Active, OpenSent, OpenConfirm and Established it is ignored, so
  enabling an enabled peer sends no NOTIFICATION and leaves the session and
  its backoff streak unchanged.
- Passive sessions (RFC 4271 §8.1.1 `PassiveTcpEstablishment`): with
  `passive = true`, `ManualStart` goes from Idle to Active without a dial and
  without a ConnectRetryTimer, also when a connection is lost before Established.
  After a session error the Idle wait applies first, as on any other session.
- Initial hold timer before OPEN negotiation: 240s (RFC 4271 "large
  value"), replaced by negotiated value once OPEN exchange completes.
- `handle_event` never returns `Result` — every (State, Event) pair
  produces a well-defined output. Invalid events in any state produce a
  NOTIFICATION (FSM Error) and transition to Idle.
- `SessionDown` is normally emitted when leaving Established state. A BFD
  Down event in OpenSent or OpenConfirm also emits it after the typed Cease
  notification so the shared transport teardown path clears cached
  notification state; other failed handshakes are not surfaced as
  session-down events.
- `StateChanged` action emitted on every state transition for telemetry.

### §8.2 — Timers (transport implementation)

- The session task stores its ConnectRetry and Hold timers as
  `Option<Pin<Box<Sleep>>>`. `None` means stopped. The writer schedules
  periodic KEEPALIVEs separately.
- A freestanding `poll_timer` future is used in `tokio::select!` to
  avoid `&mut self` borrow conflicts with other select branches.
- When a timer fires, the transport clears the slot (`= None`) before
  feeding the event to the FSM. The FSM may restart the timer via a
  `StartTimer` action in the same event cycle.

### §8.2 — TCP Connection Management (transport implementation)

- Transport uses `Option<TcpStream>` for connection state. `None` when
  disconnected; the TCP read branch of `select!` is disabled via a
  guard (`if stream.is_some()`).
- `InitiateTcpConnection` action triggers `TcpStream::connect` with a
  configurable timeout. The result is returned as a follow-up FSM event
  (`TcpConnectionConfirmed` or `TcpConnectionFails`).
- Send failures (OPEN, KEEPALIVE) are treated as TCP failures: the
  stream is dropped and `TcpConnectionFails` is queued.
- `CloseTcpConnection` drops the stream and clears the read buffer.

### §10 — Error Handling

- Every error condition maps to a specific NOTIFICATION code/subcode.
- No generic error paths. Each failure has a unique structured event.

### Appendix E — TCP options

- BGP sockets set DSCP CS6, precedence `110`: `IP_TOS` on IPv4 and
  `IPV6_TCLASS` on IPv6, both `0xC0`. The connecting socket sets it before
  connect, the listening socket before listen, and each accepted socket again.
  The SYN and SYN-ACK carry it too. With `net.ipv4.tcp_reflect_tos = 1` Linux
  answers a SYN with the peer's class; packets after the accept carry CS6.
- The two ECN bits stay with the kernel. ECN negotiation still works.
- If the kernel refuses the option, rustbgpd logs it at DEBUG and the session
  goes on. There is no setting.

---

## RFC 6793 — 4-Byte ASN Support

### Capability Advertisement

- Capability code 65, length 4, containing our 4-byte ASN.
- If peer advertises this capability, 4-byte AS_PATH segments are used.
- If peer does not advertise it, 2-byte AS encoding is used with
  AS_TRANS (23456) substitution where necessary.

### AS_TRANS Handling

- On a session without capability 65, inbound `AS_PATH` / `AS4_PATH` and
  `AGGREGATOR` / `AS4_AGGREGATOR` pairs are normalized to one four-octet
  logical path and one typed aggregator before loop detection, policy, and
  RIB consumers run. The compatibility attributes do not enter long-lived
  route state.
- When encoding for a 2-byte-only peer, every non-mappable ASN becomes
  `AS_TRANS` in `AS_PATH` and a compensating `AS4_PATH` carries the complete
  final logical path. A non-mappable aggregator is projected as six-octet
  `AGGREGATOR` with `AS_TRANS` plus an eight-octet `AS4_AGGREGATOR`; mappable
  paths and aggregators gain no redundant compatibility attribute.
- A four-octet-capable peer receives ordinary four-octet `AS_PATH` and
  eight-octet `AGGREGATOR` only. Received types 17/18 are discarded after
  the raw RFC 9774 inspection and cannot be propagated onward.
- Live sending and exact-export sizing share this target-specific encoder, so
  generated AS4 bytes count against the negotiated message ceiling before
  Adj-RIB-Out advances. See [ADR-0114](../adr/0114-as4-path-migration.md).

## RFC 7607 — AS 0 Rejection

- Strict decoding rejects AS 0 in `AS_PATH`, `AS4_PATH`, `AGGREGATOR`, and
  `AS4_AGGREGATOR`. Revised decoding maps ordinary `AS_PATH` to
  treat-as-withdraw and discards the other three attributes.
- AS 0 never participates in RFC 6793 reconstruction or canonical route
  state. Canonical encoding rejects it before deriving type 17/18
  compatibility attributes.
- Policy cannot introduce AS 0: a TOML `set_as_path_prepend` with ASN 0 fails
  config validation, a literal `.rpol` `prepend as 0` is a compile error, a
  parameter that resolves to AS 0 in a prepend is rejected when the daemon
  attaches the chain, and a computed prepend operand that evaluates to 0
  denies the route. See [policy actions](rpol-language.md#actions).

## AS_PATH Element Ceiling (`max_as_path_length`)

- `[global] max_as_path_length` (default 750, `0` disables) bounds the
  number of AS numbers accepted in a received `AS_PATH`, including prepends.
  Disabling the ceiling does not lift the separate RFC 9774 prohibition
  on `AS_SET` and `AS_CONFED_SET`. A longer path carrying
  reachable NLRI is treat-as-withdraw through the RFC 7606 validation path
  (subcode 11): its routes are withdrawn, the session stays Established, and
  `bgp_update_malformed_total{disposition="treat_as_withdraw"}` increments.
  Without reachable NLRI, RFC 7606 section 5.2 requires a session reset. The
  log line carries the ceiling, never the path.
- The ceiling is an operational guard (draft-ietf-grow-bgpopsecupd), not an
  RFC requirement; OpenBGPD applies the same 750-element limit. The wire
  crate exposes `validate_as_path_ceiling`; `0` leaves it off.

## RFC 9774 — AS_SET / AS_CONFED_SET Deprecation

- The revised inbound attribute decoder inspects raw AS_PATH and AS4_PATH
  segment framing for AS_SET and AS_CONFED_SET before duplicate
  discard, and assigns RFC 7606 treat-as-withdraw on every session and family.
  When the UPDATE carries no reachable NLRI, the existing RFC 7606 §5.2
  composition escalates that disposition to a session reset.
- Surviving `AS4_PATH` values are then parsed for RFC 6793 reconstruction.
  An `AS_CONFED_SEQUENCE` is removed from type 17 and processing continues;
  this narrow rule does not add confederation segments to the route model.

---

## Interpretation Decisions

These are deliberate choices where the RFC is ambiguous or permits
multiple behaviors. Each is documented here for auditability.

### Partial Bit Policy

The Partial bit (flag 0x20) is meaningful only on an optional transitive
attribute, and rustbgpd handles three cases distinctly. None is configurable
in v1.

- **Attributes rustbgpd does not parse — Partial is OR'd on
  re-advertisement.** This covers an unrecognized optional transitive
  attribute and, since v0.67.0, an IANA-assigned optional transitive type
  whose payload semantics are deliberately unsupported: Tunnel Encapsulation
  (23), PE Distinguisher Labels (27), Community Container (34), D-PATH (36),
  SFP (37), BFD Discriminator (38), NHC (39), BGP Prefix-SID (40), BIER (41),
  and ATTR_SET (128). Registry recognition fences those types' class and
  outer framing; it is not a claim to understand the value, so the
  conservative signal still
  applies. All other flags and the value bytes are preserved unchanged,
  including an explicitly received Extended Length encoding — re-emitting a
  one-octet length under a retained Extended Length flag would corrupt the
  attribute boundary.
- **Recognized optional transitive attributes — a received Partial is
  preserved, never invented.** AGGREGATOR (7), Communities (8), Extended
  Communities (16), PMSI Tunnel (22), IPv6 Address Specific Extended
  Communities (25), Large Communities (32), and Only-to-Customer (35) decode
  into typed values that carry the received Partial bit as state
  (`PathAttribute::CommunitiesPartial` and its siblings,
  `Aggregator::partial`), so it survives policy and the RIB and is re-emitted
  on egress under both compact and Extended Length framing. rustbgpd
  validated these values, so it never adds Partial to one that arrived
  without it — including one that export policy modified, since the mutating
  accessors keep the typed variant. Locally originated values are canonical
  and carry Partial clear.
- **Everything else — Partial is never set.** A received well-known attribute
  (Optional=0) with Partial set is accepted and re-encoded with Partial clear;
  RFC 7606 §3(c) names only the O/T flag class for the revised error rule, while
  RFC 4271 §4.3 binds senders. The pinning test is
  `well_known_attributes_accept_partial_and_clear_on_reencode`. Optional
  non-transitive attributes MUST carry Partial clear (RFC 4271 §4.3); rustbgpd
  enforces that on receipt for every recognized optional non-transitive
  attribute: MED, ORIGINATOR_ID, CLUSTER_LIST, MP_REACH_NLRI, MP_UNREACH_NLRI,
  the BGP-LS Attribute, and the four assigned optional non-transitive types
  (Traffic Engineering 24, AIGP 26, BGPsec_PATH 33, Edge Metadata 42).
  Unrecognized optional non-transitive attributes are ignored on receipt and
  omitted by the defensive encoder (RFC 4271 §5), so they have no egress form
  to mark.

**Rationale:** Partial states that a speaker on the path did not fully
process the attribute. Setting it on anything rustbgpd only reflected
byte-for-byte is the correct conservative signal to downstream peers, and
matches FRR, BIRD, and most production implementations. Setting it on a value
rustbgpd did parse and validate would be a false claim, which is why the
recognized types carry the received bit through rather than OR one in.

### RFC 10093: NHC opaque transit

RFC 10093 defines path attribute 39, Next Hop-Dependent Characteristics.
rustbgpd checks its framing and otherwise treats it as opaque data:

- **Malformed lengths** are attribute-discard (§2.4). Unknown characteristic
  codes are not an error.
- **Next hop unchanged**, as on a route reflector or transparent route server:
  the attribute is passed on unchanged with the Partial bit set (§2.2).
- **Next hop changed**, for example by `set_next_hop = "self"`: the attribute is
  still passed on unchanged. A speaker that supports NHC must not do that (§2.2)
  and must compare the encoded next hop on receipt (§2.3). Those rules apply
  only to speakers that support and enable the specification (§1.2). A
  supporting receiver behind rustbgpd discards such an attribute through that
  comparison.

rustbgpd does not create, compare or interpret characteristics, and has no
BGPID handling. The [registry boundary](path-attribute-registry.md#nhc-boundary)
lists the framing rules and the retention test.

### Cease Subcode 8 (Out of Resources)

rustbgpd sends NOTIFICATION Cease with subcode 8 (Out of Resources, RFC 4486
§3) when one session's outbound path cannot continue: the bounded outbound
writer queue cannot admit pending output before its resource deadline, or a
committed outbound update cannot be sent exactly
(a missing, incompatible, or foreign export snapshot, or structurally
unsendable output). It also sends it when the session's inbound RIB
admission stays blocked past its local budget, about three hold times since
its last processed peer message
([ADR-0078](../adr/0078-inbound-rib-backpressure.md)): a deliberate local
overload close, not a hold-timer expiry. The session is torn down; the
maximum-prefix limit uses Cease subcode 1 instead. There is no fallback to
another subcode, with one exception: a Cease/8 raised while an administrative
reset, a disable or a neighbor deletion drains queued output to a peer that
negotiated the RFC 8538 N bit is sent as Cease / Hard Reset carrying 6/8 (RFC
8538 §3.1), so the teardown leaves neither side's routes retained.

### Message Size Limits (RFC 4271 + RFC 8654)

RFC 4271 §4.1 defines a 4096-byte maximum unless Extended Messages
(RFC 8654) are negotiated. rustbgpd enforces negotiated limits:

- **Inbound:** rustbgpd advertises capability code 6, so RFC 8654 §4
  requires it to accept messages up to 65535 octets even when the peer did
  not advertise the capability. A longer message is rejected with
  NOTIFICATION (1, 2) — Bad Message Length, with the raw length value in
  the data field.
- **Outbound:** A message may exceed 4096 octets only when the peer
  advertised capability code 6 (RFC 8654 §4). Otherwise encode fails and
  the message is not sent.
- **Negotiation behavior:** Sessions start at 4096-byte framing. Our
  advertised capability raises the inbound receive limit to 65535 when our
  OPEN is sent, before Established; the outbound limit follows the peer's
  capability. On session-down both reset to 4096.

### Hold Time Floor

If the negotiated hold time is non-zero and less than 3 seconds,
rustbgpd sends NOTIFICATION (2, 6) — Unacceptable Hold Time. This
prevents pathologically short hold times that would cause false flaps.
RFC 4271 requires that floor: "The Hold Time MUST be either zero or at least
three seconds" (§4.2), and "An implementation MUST reject Hold Time values of
one or two seconds" (§6.2). We enforce it.
An optional per-neighbor or peer-group `min_hold_time` raises that acceptance
floor and also rejects a zero proposal with NOTIFICATION (2, 6).

When the two OPENs negotiate zero, rustbgpd sends no periodic BGP KEEPALIVEs.
On Linux, the socket sends TCP keepalive probes after 60 idle seconds, at
10-second intervals. Six unanswered probes detect a lost idle path in about
120 seconds. Stalled writes remain subject to `send_hold_time` (480 seconds
by default at hold time zero).
The probes are visible on the wire. They test the TCP path, not the remote
BGP process: a host that still acknowledges probes can keep the session up.
Non-zero negotiations leave the socket's liveness settings unchanged.

---

## RFC 7606 — Revised BGP UPDATE Error Handling

Implemented on the inbound UPDATE path: a malformed path attribute no longer
tears the session down by default. `wire::validate::ErrorDisposition`
classifies every attribute error as attribute-discard, treat-as-withdraw, or
session-reset; the transport applies the strongest disposition found in the
message (§3 (h)).

- **Treat-as-withdraw** (§2): the UPDATE's routes — body NLRI and every
  MP family — are withdrawn from the Adj-RIB-In (previously accepted
  routes for the same NLRI are removed), announcements are dropped,
  explicit withdrawals still apply, and the session stays Established.
  Covers ORIGIN, AS_PATH (§7.2 — no longer a session reset), NEXT_HOP,
  MULTI_EXIT_DISC, communities of all sizes, attribute-flag conflicts
  (§3 (c)), missing mandatory attributes (§3 (d)), and attribute-section
  framing overruns (§4), except visible MP_REACH_NLRI / MP_UNREACH_NLRI
  framing failures whose embedded NLRI cannot be parsed (§5.3).
- **Attribute-discard** (§2): ATOMIC_AGGREGATE with a non-zero length and
  AGGREGATOR with a length other than 6/8 (§7.6, §7.7) are dropped and the
  UPDATE proceeds. Malformed LOCAL_PREF / ORIGINATOR_ID / CLUSTER_LIST from
  an *external* neighbor are discarded (§7.5, §7.9, §7.10); from an internal
  neighbor they are treat-as-withdraw. Duplicate attributes keep the first
  occurrence and discard the rest (§3 (g)).
  §7.9 and §7.10 are not limited to malformed attributes: a well-formed
  ORIGINATOR_ID or CLUSTER_LIST from an external neighbor is also discarded,
  for every address family, before the route is stored and selected, and the
  RFC 4456 reflection-loop check does not act on it. These removals are counted
  in `bgp_path_attribute_discarded_total{type_code="9"|"10"}`; pre-policy BMP
  still mirrors the UPDATE as received. The discard does not cover a wrong
  Optional/Transitive flag class on these attributes: that is a §3 (c)
  treat-as-withdraw from any neighbor, and the UPDATE's routes are withdrawn
  before the discard applies.
- **Session-reset** is retained only where the NLRI cannot be trusted:
  UPDATE section-length inconsistencies (§3 (b), unchanged), a structurally
  unparseable or duplicated MP_REACH_NLRI / MP_UNREACH_NLRI (§§7.11–7.12, §3 (g), (j)),
  syntactically incorrect NLRI or Withdrawn Routes fields (§5.3), and the
  §5.2 escalation (a treat-as-withdraw-class error in an UPDATE that encodes
  no reachable NLRI). A visible MP attribute with incomplete header/value
  framing uses
  UPDATE Optional Attribute Error (3/9) with exactly the received attribute
  bytes, as recommended by RFC 4760 §7; ordinary attribute-section overruns
  remain treat-as-withdraw. A complete MP attribute shorter than its minimum
  value uses Attribute Length Error (3/5); other intact structural MP decode
  failures (including AFI/SAFI decoding, next-hop length/framing, and
  embedded-NLRI syntax) use 3/9 with the exact complete attribute bytes.
  A byte-complete next hop that parses but fails semantic address validation
  (for example, an unspecified IPv6 address) is treat-as-withdraw with Invalid
  NEXT_HOP (3/8), not session-reset. Duplicate MP attributes remain 3/1 with
  empty data, and flag conflicts remain 3/4 with exact attribute data.

Assigned attributes whose payload is not parsed:

Fourteen IANA-assigned path attribute types are recognized by registry entry
only. The class fence and the framing walk below are the whole of that
recognition — no typed model, no semantic, and no support claim for any of
them. Type 25, originally part of this group in v0.67.0, now has a typed,
lossless twenty-octet model; its received Partial bit is preserved rather
than invented. Before v0.67.0 an unparsed assigned type was either silently
ignored or retained opaquely regardless of how its flags and framing were
encoded.

- **Class fencing.** Each of the fourteen carries its registered
  Optional/Transitive class through decode. A class conflict is
  treat-as-withdraw (§3 (c)) instead of being silently accepted, with one
  exception: an AIGP attribute carrying Transitive is attribute-discard,
  because RFC 7311 §3.2 is more specific than §3 (c). Correctly classed
  values keep their ordinary treatment — the four optional non-transitive
  types (Traffic Engineering 24, AIGP 26, BGPsec_PATH 33, Edge Metadata 42)
  are ignored on receipt and never retained, stored, or emitted, including on
  egress; the ten optional transitive types (23, 27, 34, 36-41, 128)
  are retained opaquely and re-advertised with the Partial bit.
- **Structural framing.** Nine of the opaque transitive types additionally get a
  bounded, syntax-only walk of their outer framing before opaque propagation:
  Tunnel Encapsulation (23) must carry at least one Tunnel TLV, and each
  Tunnel TLV and its sub-TLV stream must frame exactly;
  Community Container (34) walks container headers, its Type 1
  subtypes — which may not repeat — the atom TLV stream, and atom prefix
  lengths; each D-PATH (36) segment has a one-octet count followed by
  that many seven-octet domains (at least one); SFP (37)
  requires a Hop TLV and walks its sub-TLVs; BFD Discriminator (38) requires
  a Source IP TLV of length 4 or 16; NHC (39) walks the next hop and requires
  at least one characteristic; BGP Prefix-SID (40) length-checks the
  Label-Index and Originator SRGB TLVs and validates RFC 9252 Service
  nesting; BIER (41) must carry at least one TLV and walks its sub-TLV
  nesting; and ATTR_SET (128) requires its 4-octet Origin AS followed by an
  exactly framed embedded attribute stream that contains no MP_REACH_NLRI or
  MP_UNREACH_NLRI. Values that pass stay opaque bytes. Type 25 separately
  enforces a non-empty multiple of twenty octets before typed decode.
- **Framing dispositions split by type.** A framing failure in BFD
  Discriminator (38), NHC (39), generic BGP Prefix-SID (40), or BIER (41) is
  attribute-discard: the malformed value cannot affect route selection, so
  the UPDATE's routes survive without it. Recognized SRv6 L3/L2 Service TLV
  malformation instead follows RFC 9252 §7 treat-as-withdraw. A framing failure
  in Tunnel Encapsulation (23), IPv6 Address Specific Extended Community (25),
  Community Container (34), D-PATH (36), SFP (37), or ATTR_SET (128) is
  treat-as-withdraw. A *class* conflict on any of these transitive types is
  treat-as-withdraw regardless — §3 (h) takes the stronger of the two
  actions. Zero-length BIER is the case that changed disposition in v0.67.0:
  it was previously retained as though it held a valid TLV sequence, and is
  now attribute-discard.
- **Duplicate Community Container (34)** is treat-as-withdraw rather than the
  §3 (g) keep-first discard, because the container model has no defined merge
  for a second instance. Both the strict and the revised decoder enforce it.
- **Unrecognized optional non-transitive attributes** (no registry entry) are
  ignored on receipt by both decoders and omitted by the defensive encoder
  per RFC 4271 §5, instead of being retained and re-advertised. Unknown
  optional *transitive* attributes are still preserved and propagated with
  Partial.
- The strict (RFC 4271) decoder reports each of these as a typed UPDATE
  attribute error — Attribute Flags Error for a class conflict, Attribute
  Length Error for a framing failure — rather than reaching an unreachable
  branch. Its residual arm for a correctly classed optional non-transitive
  assigned type returns Optional Attribute Error; that arm is defensive,
  since the decode loop drops those attributes before value decoding.

Interpretation decisions:

- An unrecognized attribute claiming to be well-known (Optional=0, unknown
  type) is handled treat-as-withdraw. RFC 7606 §3 (c) only literally covers
  flag conflicts on *recognized* attributes, but resetting the session for a
  tunneled unknown attribute is exactly the amplification §1 warns about;
  FRR makes the same call.
- Optional/Transitive flag conflicts (§3 (c)) are treat-as-withdraw,
  including ATOMIC_AGGREGATE and AGGREGATOR — their §7.6/§7.7
  attribute-discard covers length malformations only. On MP_REACH_NLRI /
  MP_UNREACH_NLRI a flag conflict stays session-reset (§5.3 lists
  inconsistent flags among what makes the MP attribute itself incorrect).
- Zero-length Communities / Extended Communities are malformed (§7.8 /
  §7.14 require a non-zero multiple of 4 / 8) — treat-as-withdraw.
- A zero-length CLUSTER_LIST is malformed (Attribute Length Error) —
  attribute-discard from an external neighbor and treat-as-withdraw from an
  internal one (§7.10).
- An UPDATE whose only attributes were discarded as malformed is not
  mistaken for an End-of-RIB marker (RFC 4724 §2 detection requires a clean
  decode).
- Recovered attribute malformations produce one summary `warn` per UPDATE,
  logged once the final action is known: peer, record count, coalesced
  duplicate count, `disposition` (the action applied, after validation, ASPA,
  and the §5.2 escalation), `decoder_disposition`, and the attribute type and
  error of the strongest decoder cause. It is emitted for the 1st, 2nd, 4th,
  8th, … such UPDATE per TCP connection; each cause is logged at DEBUG. A
  validation finding that only restates a decoder-removed attribute is not
  logged separately. A
  type repeated many times in one UPDATE yields one record per cause. The
  §6 debugging facility is a DEBUG-level dump emitted on
  every malformed event: the entire UPDATE message as hex (untruncated —
  message size is protocol-bounded at 4096 bytes, or 65535 with Extended
  Messages) plus an explicit enumeration of the NLRI involved (prefixes and
  Add-Path path IDs, per family, announcements and withdrawals). DEBUG-only
  so a hostile peer cannot spam operators at info/warn; nothing is rendered
  when DEBUG is disabled. `bgp_update_malformed_total{peer,disposition}` counts
  each malformed UPDATE once under the strongest applied disposition:
  `attribute_discard`, `treat_as_withdraw`, or `session_reset`.
  `bgp_update_malformed_causes_total{peer,type_code,reason,disposition}`
  counts the individual reported causes, several of which can occur in one
  UPDATE; see [ingress rejection metrics](operations.md#ingress-rejection--route-leak-detection).
- AS4_PATH / AS4_AGGREGATOR are parsed as short-lived compatibility inputs and
  normalized into the typed path / aggregator model. Malformed type 17/18
  values are attribute-discard; conflicting Optional/Transitive flags remain
  the stronger treat-as-withdraw action. Raw types 17/18 never survive in the
  canonical route.

## Milestone 1 — RFC 4271 Sections

> Updated 2026-10-08: Milestone 1 first reset the session for every UPDATE
> validation error. The inbound path now applies RFC 7606 dispositions, so
> the entries below give the NOTIFICATION subcode each check classifies and
> point to the [RFC 7606 section](#rfc-7606--revised-bgp-update-error-handling)
> for what happens to the session.

### §5.1.1 — ORIGIN Attribute

- Decoded from 1-byte value: 0=IGP, 1=EGP, 2=INCOMPLETE.
- Well-known mandatory. Flags must be Optional=0, Transitive=1.

### §5.1.2 — AS_PATH Attribute

- Segments decoded as type(1) + count(1) + ASNs(2 or 4 bytes each).
- Segment types: AS_SEQUENCE (2), AS_SET (1).
- Empty segments (count=0) are malformed AS_PATH (subcode 11); the inbound
  decoder applies RFC 7606 treat-as-withdraw and the session stays
  Established, unless the UPDATE encodes no reachable NLRI, in which case
  RFC 7606 §5.2 escalates to a session reset.
- 4-byte ASN encoding used when `four_octet_as` capability is negotiated.

### §5.1.3 — NEXT_HOP Attribute

- 4 bytes decoded as IPv4 address.
- Validated when the UPDATE announces classic IPv4 NLRI: 0.0.0.0,
  127.0.0.0/8, 224.0.0.0/4, 255.255.255.255 are Invalid NEXT_HOP Attribute
  (3, 8) and are treat-as-withdraw under RFC 7606; the session stays
  Established.
- Without classic IPv4 NLRI the address is ignored (RFC 4760 §3): an UPDATE
  that announces only MP routes installs them, and one that only withdraws,
  in Withdrawn Routes or MP_UNREACH_NLRI, withdraws its routes and keeps the
  session. Nothing is logged and no malformed-UPDATE counter increases, as
  the address applies to no route. A length other than 4 is still malformed
  (RFC 7606 §7.3), with the §5.2 session reset if the UPDATE encodes no
  reachable NLRI.
- RFC 4271 §5 requires NEXT_HOP for classic IPv4 announcements on both
  eBGP and iBGP, whatever address family carries the session. An omission
  triggers treat-as-withdraw under RFC 7606 §3 (d), also when the UPDATE
  replaces an earlier route. rustbgpd never substitutes the peer's address.
  An MP-only announcement carries its next hop in MP_REACH_NLRI instead.
- Not implemented: "A route originated by a BGP speaker SHALL NOT be advertised
  to a peer using an address of that peer as NEXT_HOP." rustbgpd does not check
  this for injected unicast routes, nor for injected EVPN routes. See
  [known issues](known-issues.md#open-issues) for the effect and what to do.

### §5.1.4 — MULTI_EXIT_DISC (MED) Attribute

- 4 bytes decoded as u32.
- Optional non-transitive. Used in best-path step 4, always compared
  between any two routes whatever their neighboring AS. There is no option
  to change this.

### §5.1.5 — LOCAL_PREF Attribute

- 4 bytes decoded as u32.
- Well-known discretionary. RFC 4271 §5 requires senders to include it
  in iBGP announcements. rustbgpd accepts an iBGP announcement without it
  and uses 100 by default. Higher values win in best-path step 1.

### §6.3 — UPDATE Message Error Handling

- Validation classifies each check with a NOTIFICATION subcode; the inbound
  disposition follows the [RFC 7606 section](#rfc-7606--revised-bgp-update-error-handling):
  - (3,1) Malformed Attribute List — duplicate type codes (the first
    occurrence is kept; a duplicate MP_REACH_NLRI / MP_UNREACH_NLRI resets
    the session)
  - (3,2) Unrecognized Well-known Attribute — Optional=0 + unknown type
  - (3,3) Missing Well-known Attribute — ORIGIN and AS_PATH for any
    announcement, plus NEXT_HOP for classic IPv4 body NLRI
  - (3,4) Attribute Flags Error — well-known with wrong Optional/Transitive
  - (3,8) Invalid NEXT_HOP Attribute — reserved/multicast/loopback address,
    in NEXT_HOP for classic IPv4 body NLRI or in MP_REACH_NLRI
  - (3,11) Malformed AS_PATH — empty segment, refused before an AS4_PATH is
    merged in
- Validation is separate from decode (ADR-0012). Withdrawal-only UPDATEs
  (zero attributes) pass decode fine and skip validation.

### §9.1 — Adj-RIB-In

- The per-peer `AdjRibIn` stores routes that passed import policy, keyed
  by prefix and path ID. This also applies to route-server clients.
- Announcements replace and withdrawals remove the matching prefix and
  path ID. Without Add-Path the ID is zero. A peer can also send ID zero
  with Add-Path, so check the negotiated receive direction for the family.
- On disconnect, graceful restart can retain stale routes. Otherwise the
  RIB removes the peer's routes.
- Single `RibManager` tokio task owns all Adj-RIB-In state (ADR-0013).

### §9.1.2.1 — Route Resolvability Condition

- Not implemented as the RFC writes it. The RFC excludes a route from
  selection when its next hop cannot be resolved. By default rustbgpd does
  not look up next hops in the host's routing table, so such a route can
  stay best and be reflected until it is withdrawn or removed. The end of
  its session removes it, unless graceful restart retains it: retained
  routes keep their normal preference until the restart time ends. FRR and
  OpenBGPD exclude unresolvable unicast routes, and BIRD ranks them last.
  FRR does not check VPN routes that it only reflects. On Linux, the opt-in
  [next-hop tracking](configuration.md#next-hop-tracking) (alpha) ranks
  unicast and VPN routes with a lost next hop last, but does not exclude
  them. SRv6 service routes have a check of their own here.
  [Optimal route reflection](#rfc-9552-and-rfc-9107--orr-topology-scope) uses the
  BGP-LS topology only to compare interior cost, after `LOCAL_PREF`. See the
  [reflector guide](../cookbook/route-reflector.md#failure-modes) for
  the effect on clients.

### §9.1.2.2 — Decision Process tie-breaking

- Step (f), "prefer the route received from the speaker with the lowest
  BGP Identifier", is implemented for the unicast, VPN, labeled-unicast,
  FlowSpec, BGP-LS, and RT-Constrain decision chains. The identifier a
  route is compared by is its ORIGINATOR_ID when present, otherwise the
  BGP Identifier from the advertising peer's OPEN (RFC 4456 §9). The step
  runs after eBGP-over-iBGP (and the RFC 9107 ORR interior-cost step when
  one applies) and before the shorter-CLUSTER_LIST comparison, which in
  turn precedes step (g), lowest peer address.
  This order supersedes the tie-break sequence in
  [ADR-0029](../adr/0029-route-reflector.md). Only one of the two routes
  needs an ORIGINATOR_ID for the substitution to matter.
- Locally originated routes have no advertising speaker and no BGP
  Identifier. The step ranks every one of them ahead of every
  session-learned route, and two of them tie, so every route has a
  position and the ordering stays transitive. The daemon's own BGP
  Identifier is not substituted. FRR, BIRD, and GoBGP all prefer local
  routes over learned ones before this step. rustbgpd does that only for a
  prefix in [`[[networks]]`](configuration.md#networks), where the configured
  route and injected ones win over received routes before `LOCAL_PREF`. An
  injected route for any other prefix has precedence only here. RT-Constrain is the
  exception: the reflector prefers its own default membership (`/0`) even
  over a peer's `/0` with higher `LOCAL_PREF`. Export policy still applies.
- Explain output reports the step as `lower_originator_id` when both
  routes carried ORIGINATOR_ID and as `lower_bgp_identifier` otherwise.
  BMP Path Marking is not emitted at present (see the Path Marking notes
  below), so BMP collectors receive no reason code for this step.
- RFC 5004 (retain the existing external best path across identifier
  changes) is not implemented.
- The [Lean best-path model](../../formal/bestpath/README.md) states the
  unicast, VPN and labeled-unicast order, proves that selection among
  candidates with distinct endpoints or path identifiers does not depend on
  arrival order, and replays its cases through the RIB. CI runs the model
  weekly, not on pull requests.

---


## Link-Local Next Hop capability — draft-ietf-idr-linklocal-capability-06

This is experimental support for the [June 2026 Internet-Draft](https://datatracker.ietf.org/doc/html/draft-ietf-idr-linklocal-capability-06),
not an RFC or part of the unicast v1 compatibility contract. Capability 77
has an empty value. Nonzero values remain unknown capabilities and cannot
negotiate the extension; duplicate valid copies are idempotent.

- The daemon advertises it only when `link_local_next_hop = true` is set on
  an explicitly interface-bound IPv6 link-local neighbor (or its peer group);
  the default is off. This matches FRR 10.4 and later, where
  `neighbor X capability link-local` is also a per-neighbor opt-in that is off
  by default. Both peers must advertise it. Each new OPEN computes the
  negotiated state anew.
- With capability 77 negotiated, IPv4 and IPv6 unicast can use a 16-byte
  link-local-only next hop.
  IPv4 additionally requires Extended Next Hop negotiation. Without capability
  77 the existing scoped IPv4 32-byte legacy encoding remains; IPv6 retains
  its global-next-hop requirement. Global-only and global-plus-link-local
  next hops remain supported. VPN and labeled families are unchanged.
- On negotiated sessions, a 32-byte link-local-plus-link-local pair selects
  the second address, before import policy, and carries the receiving
  interface scope into the RIB. The 32-byte unspecified-plus-link-local pair
  is accepted on every interface-bound session, with or without the
  capability (see RFC 2545 §3 under RFC 4760 below). Invalid next hops use
  the existing RFC 7606 error handling.
- What the capability still adds: receiving a 16-byte link-local-only next
  hop, and sending one for IPv6 unicast and IPv4 unicast over Extended Next
  Hop. Without it, IPv6 unicast toward an interface-bound peer needs a global
  `local_ipv6_nexthop`.
- An unchanged link-local primary next hop can be reflected only to a peer
  with the same interface scope. Otherwise export preparation rejects it,
  unless policy or normal eBGP behavior selects a known local next hop.
  An optional link-local companion of an unchanged global next hop is
  forwarded only between interface-bound peers on the same interface, on
  every session (see RFC 2545 §3 under RFC 4760 below). Exact export
  diagnostics expose the rejection under
  `bgp_exact_export_rejections_total{reason="missing_ipv6_next_hop"}`;
  withdrawals retain normal MP_UNREACH encoding and do not depend on a next
  hop. This scope check applies to every session, including peers that did
  not negotiate capability 77.

[Interface-only neighbors](configuration.md#interface-only-neighbors) discover
their IPv6 link-local peer through Router Advertisements or inbound BGP
connections on Linux. Operators using graceful restart should still keep
link-local addresses stable across restarts: discovering a replacement address
does not make retained routes' stale next hops reachable.

---

## RFC 4684 — RT-Constrain membership matching

Filter incoming membership routes as well as outgoing VPN routes (§8).
A peer that advertises a default membership requests every Route Target.
Membership is not authorization to receive the matching routes.

- A membership NLRI is a 4-octet origin AS followed by up to 64 bits of
  Route Target prefix. Matching compares only the Route Target bits after
  the origin AS (§4, §6): the origin AS identifies the source of the
  membership, not the Route Target's global administrator.
- Valid lengths are 0 and 32–96. The zero-length default membership covers
  every Route Target; a /32 membership carries the origin AS but no Route
  Target bits, so it also covers every Route Target. A longer partial prefix
  compares every covered Route Target bit. Lengths 1–31 cannot cover the
  origin-AS field and are rejected as malformed on decode.
- Trailing padding bits in the final octet past the prefix length are
  ignored on decode and masked out of the stored membership (RFC 2858 §4).
  Encoding still rejects a membership with those bits set.
- For a peer that negotiated RT-Constrain, the default `/0` admits any
  VPN or EVPN route through the membership filter, even a route with no
  Route Target. Every other membership, including `/32`, needs a matching
  Route Target or EVPN ES-Import RT (type 0x06, subtype 0x02, RFC 7432
  §7.6). Route Origin and other extended communities do not count.
- All accepted memberships from that peer count, including paths that
  lost best-path selection. Check `rbgp rib rtc received PEER` and follow
  page tokens. `rbgp rib rtc --neighbor PEER` shows only winners from that
  peer. Other export checks still apply, including the single-label limit
  on VPN routes.
- §6 says "The exchange of VPN NLRI should follow the receipt of the
  End-of-RIB markers" and that a speaker delaying VPN advertisement for that
  marker "MUST limit that delay to an upper bound. By default, a 60 second
  value should be used." A session that starts with an empty membership (a
  new session, or a re-establish whose RT-Constrain routes were not
  retained) sends VPN routes as the peer's interest arrives, but holds the
  VPNv4, VPNv6 and EVPN End-of-RIB until the peer's RT-Constrain End-of-RIB
  (or, after a collision failover, the RT-Constrain End-of-Route-Refresh
  that closes an active refresh). The hold ends after 60 seconds without
  one; the cap is fixed. Once the cap is due, only the inbound updates
  already queued at that moment, and the route batches they started, are
  processed ahead of the release, so continuing traffic cannot extend it.
  While rustbgpd's own RT-Constrain route selection is still deferred after
  a restart, membership is rebuilt only when that deferral releases, so a
  marker that arrives during the deferral ends the hold at that release,
  after the VPN and EVPN routes the rebuilt membership admits. A peer
  acting as graceful-restart helper for the session therefore does not take
  our End-of-RIB as the end of the initial update and sweep the VPN routes
  it kept from us (RFC 4724 §4.2) before its interest has been re-applied.
  RT-Constrain's own End-of-RIB and every other family's are not held. When
  the membership is re-derived from retained RT-Constrain routes, it is
  already known and nothing is held.
- A peer whose OPEN sets the graceful-restart Restart State bit is not held.
  RFC 4724 §4.1 has a restarting speaker defer route selection until it has
  the End-of-RIB from all its peers, and in practice it advertises nothing,
  its own RT-Constrain routes and End-of-RIB included, before then. Holding
  our VPN End-of-RIB would only stall it until the cap and then trigger the
  same sweep. GoBGP likewise skips its own RT-Constrain deferral toward a
  restarting peer.
- A peer that sends no RT-Constrain End-of-RIB receives the held markers at
  the cap. GoBGP, for example, sends End-of-RIB only on sessions with
  graceful restart enabled.
- §3.2(i) applies when advertising a non-default RT membership whose origin
  AS equals our local AS to an iBGP route-reflector client: `ORIGINATOR_ID`
  is set or replaced with our router ID (preserving `CLUSTER_LIST`), and the
  `MP_REACH_NLRI` next hop is set on the wire to our local session address
  (4-octet IPv4 on IPv4 sessions, 16-octet IPv6 on IPv6 sessions per §4).
  RIB distribution still suppresses sending a peer's own winning path back to
  that peer, so the `ORIGINATOR_ID` rewrite takes effect when another peer's
  winning path carries the client's router ID. The advertised RTC listing
  reports the stored next hop before this wire-time rewrite, and the wire
  rewrite overrides an export policy's `set next-hop <ip>`. Non-client iBGP
  peers, foreign-AS memberships, and non-RTC families keep ordinary
  reflection; §3.2(ii) remains deferred.
- On an IPv6 link-local or a loopback session, our session address is not
  used as an RT-Constrain next hop, even when the link-local next-hop
  capability is negotiated: receivers reject a loopback next hop and allow a
  bare link-local one only for unicast. The §3.2(i) client rewrite and our
  self-originated `/0` default membership use the 4-octet router ID instead,
  or on an IPv6 session a valid configured `local_ipv6_nexthop`. Apart from that, the `/0` default keeps ordinary attributes. An
  export policy that sets an explicit link-local next hop on other
  memberships or on the `/0` is sent as configured, and receivers reject it.

---


## RFC 4760 — Multiprotocol Extensions for BGP-4

### §3 — MP_REACH_NLRI (Type 14)

Wire layout:

```
AFI (2 bytes) | SAFI (1) | NH-Len (1) | Next Hop (variable) | Reserved (1) | NLRI (variable)
```

- Flags: Optional + Non-Transitive (`0x80`). The Extended Length bit may be
  added for framing; Partial is invalid.
- For IPv6 unicast, next-hop length is 16 bytes (global IPv6 address) or
  32 bytes (global + link-local). When 32 bytes, rustbgpd takes the first 16
  as the primary
  next-hop and preserves the trailing 16 in `link_local_next_hop`
  (round-tripped through wire / RIB / MRT since v0.11.0); ADR-0069 resolves a
  link-local next-hop as a scoped next-hop for unnumbered IPv4-over-IPv6 and
  Linux FIB `dev`. On a session that negotiated Link-Local Next Hop
  capability 77, a 16-byte link-local-only next hop and a 32-byte
  link-local-plus-link-local pair are also accepted; see
  [Link-Local Next Hop capability](#link-local-next-hop-capability--draft-ietf-idr-linklocal-capability-06).
- RFC 2545 §3 expects a global address in the first 16 bytes. A session over
  link-local addresses may have none: BIRD's default (`link local next hop
  format native`) sends a 32-byte `[::, fe80::x]` next hop, and FRR accepts
  that form. On an interface-bound IPv6 link-local session rustbgpd accepts
  an unspecified first half followed by a link-local second half for IPv6
  unicast and for IPv4 unicast over Extended Next Hop, whether or not
  capability 77 was negotiated, and imports the route with the link-local
  next hop on the session's interface; `::` is never stored or exported. A
  bare 16-byte `::`, `::` followed by a non-link-local address, the same form
  on a global session, and other SAFIs using the 32-byte form stay invalid
  (treat-as-withdraw); a next-hop length other than 16 or 32 still fails
  decoding.
- RFC 2545 §3 includes the link-local only when the speaker shares a subnet
  with both the next hop and the receiving peer. When the next hop is
  forwarded unchanged (iBGP, route-server client, and IPv4 unicast over
  Extended Next Hop), rustbgpd forwards a received link-local companion only
  if both the source session and the receiving session are interface-bound
  to the same interface. Every other receiver gets the 16-octet global form.
  This matches FRR's default (it strips the received link-local unless
  `nexthop-local unchanged` is set). BIRD keeps the 32-octet form toward
  iBGP and route-server clients. A local next hop (eBGP, next-hop self)
  never carries a companion on a global session. Labeled-unicast (RFC 8277,
  which defers to RFC 4798 and so to RFC 2545) and VPN (RFC 4659 §3.2.1.1,
  RFC 8950 §4) follow the same rule: a reflected 32-octet labeled or 48-octet
  VPN next hop keeps its link-local half only toward a peer bound to the
  source's interface, and every other receiver gets the 16- or 24-octet
  global form when a global address is present.
- RFC 4659 §3.2.1.1 also permits a VPNv6 speaker with no global address to
  send a 48-octet `[RD + ::, RD + link-local]` next hop with both RDs zero.
  rustbgpd accepts this only over an interface-bound link-local session and
  reflects both addresses unchanged only to a link-local peer on that same
  interface. Other peers get no route (`exact_export_rejected` in export
  explain). There is no global address to send alone, and rewriting the
  next hop would move the label to a different speaker. A 24-octet `RD + ::`
  or a non-link-local second address remains treat-as-withdraw.
- NLRI: same prefix-length encoding as IPv4, but up to 128 bits (16 bytes
  of address data).
- When `MP_REACH_NLRI` is present in an UPDATE, the body NEXT_HOP attribute
  (type 3) is not required — the next-hop is carried inside the MP attribute.
  `validate_update_attributes()` requires NEXT_HOP for every UPDATE that
  carries body NLRI (`has_body_nlri`), on eBGP and iBGP alike. Without body
  NLRI it ignores the address of a NEXT_HOP that is present, as §3 recommends
  ("the BGP speaker that receives the message SHOULD ignore this attribute").

### §4 — MP_UNREACH_NLRI (Type 15)

Wire layout:

```
AFI (2 bytes) | SAFI (1) | Withdrawn Routes (variable)
```

- Flags: Optional + Non-Transitive (`0x80`). As with MP_REACH_NLRI, the
  Extended Length bit may be added for framing and Partial is invalid.
- Withdrawn routes use the same prefix-length encoding as announced NLRI.
- An empty NLRI field after AFI/SAFI is End-of-RIB only when that family
  was negotiated on the session and is not IPv4 unicast (RFC 4724 §2).
  IPv4 unicast always uses the minimum-length empty UPDATE marker, including
  sessions that negotiated Extended Next Hop, and is accepted only when IPv4
  unicast was negotiated on the session.

The current typed MP decoder supports IPv4/IPv6 unicast, IPv4/IPv6 FlowSpec,
IPv4/IPv6 VPN FlowSpec, L2VPN EVPN, BGP-LS/BGP-LS VPN, VPNv4/VPNv6,
IPv4/IPv6 labeled-unicast, and IPv4 RT-Constrain. This is an implementation boundary, not a claim to support
every [IANA AFI/SAFI assignment](https://www.iana.org/assignments/address-family-numbers/address-family-numbers.xhtml).

### AFI/SAFI Negotiation

- MP-BGP capabilities are advertised in OPEN via `Capability::MultiProtocol`.
- `intersect_families()` computes the intersection of locally configured
  families (from `PeerConfig.families`) and the peer's advertised
  `MultiProtocol` capabilities. Only negotiated families are processed,
  including classic IPv4 body NLRI, withdrawals, and End-of-RIB markers.
- Result stored in `NegotiatedSession.negotiated_families`.
- IPv4 unicast is implicit only when the peer advertises no Multiprotocol
  capability and the local configuration includes IPv4 unicast. A well-formed
  Multiprotocol capability counts even if its AFI or SAFI is unsupported. If
  no advertised family overlaps, the OPEN is refused with Unsupported Capability.

### IPv6 NLRI Encoding

- Same wire format as IPv4: 1 byte prefix length + ceil(len/8) bytes of
  address. Maximum prefix length is 128 (vs 32 for IPv4).
- Host bits are masked off on decode (same as `Ipv4Prefix::new()`).
- `Ipv6Prefix` type mirrors `Ipv4Prefix`: public fields `addr: Ipv6Addr`
  and `len: u8`.

### Outbound UPDATE Splitting

- IPv4 unicast normally uses body NLRI. See [Extended Next Hop](#rfc-8950--extended-next-hop)
  for the multiprotocol form and scoped link-local sessions.
- IPv6 routes use `MP_REACH_NLRI` / `MP_UNREACH_NLRI` in the path
  attributes with empty body NLRI.
- A single UPDATE carries only one address family.
- `MpReachNlri` and `MpUnreachNlri` are not stored on `Route.attributes` —
  they are per-UPDATE framing, rebuilt on each outbound send.

### eBGP NEXT_HOP for IPv6

- For IPv6 unicast, ordinary eBGP uses `local_ipv6_nexthop` when set,
  otherwise the socket's local IPv6 address. Without a usable address it
  withholds the entire IPv6 unicast family from export and increments
  `bgp_export_family_suppressed_total` once at establishment. Set
  `local_ipv6_nexthop` on reload to restore export over IPv4 transport.
- iBGP and transparent route-server export keep the route's next hop by
  default. Next-hop self uses the same local address selection as eBGP
  and withholds the route if no local address is usable. A scoped
  link-local session can use its local address when both sides negotiate
  Link-Local Next Hop.
- For a family available for export, an explicit IPv6 export-policy next
  hop takes precedence. An unspecified next hop cannot go on the wire. The
  [link-local scope rules](#link-local-next-hop-capability--draft-ietf-idr-linklocal-capability-06)
  still apply.

---

## Interpretation Decisions

### Attribute Ordering

RFC 4271 §5 recommends ascending type codes on send and requires receivers
to accept attributes in any order. rustbgpd accepts out-of-order attributes
without a warning. It does not sort the entire outgoing list: for example,
a reflector can append ORIGINATOR_ID (9) and CLUSTER_LIST (10) after Large
Communities (32). RFC 4271 Appendix F.3 describes sorting as an optional
optimization.

RFC 7606 §5.1 requires MP_REACH_NLRI or MP_UNREACH_NLRI to come first on
send. rustbgpd sends each form of reachability or withdrawal in a separate
UPDATE. On receive, it also accepts older peers that combine these fields
with IPv4 announcements and withdrawals or put the MP attributes last.

---

## RFC 8277 — Label stacks on labeled-unicast and VPN routes

rustbgpd does not support the Multiple Labels Capability (code 8, §2.1).
It does not advertise the capability and treats a peer's copy as unknown,
without checking that the value length is a multiple of four. No session
negotiates it for any AFI/SAFI. Without the capability, only single-label NLRI may be
exchanged (§2.2), and a route whose NLRI binds more than one label MUST NOT
be propagated (§3.2.1).

- Receive: labeled-unicast (SAFI 4) and VPN (SAFI 128) NLRI are read up to
  the entry with the bottom-of-stack bit set, as RFC 3107 specified, so an
  RFC 3107 sender's multi-label NLRI decodes to its real prefix and the
  whole stack is stored and shown. §2.2 says a receiver without the
  capability ignores the S bit. rustbgpd does not, so a single label sent
  with S clear, which §2.2 forbids on transmission, is not read as the
  one-label form.
  This interpretation is retained deliberately. The bytes
  `30 00 06 40 cb 00 71` can encode either label 100 with S clear and
  `203.0.113.0/24`, or two labels (100 and 831495) and `0.0.0.0/0`.
  Both consume the declared length; a prefix-length heuristic cannot
  distinguish them. Reading exactly one label would silently change the
  legacy stack's route key and evade the multi-label export refusal.
  A stack whose boundary cannot be located remains a session-reset error
  under [RFC 7606 §3(j)](https://www.rfc-editor.org/rfc/rfc7606.html#section-3).
  Byte fixtures pin both interpretations, real stacks, and MP announce/withdraw
  errors with and without Add-Path for IPv4/IPv6 SAFI 4/128.
- Withdrawals: §2.4 requires ignoring the entire three-octet Compatibility
  field. rustbgpd recognizes `0x800000` and `0x000000` (ignoring the three
  reserved bits), but otherwise reads through the bottom-of-stack bit to
  accept peers that echo the announced stack. With another value and S
  clear, this can consume prefix or RD bytes or reject the withdrawal.
- Pinned source comparison, rather than a live malformed-peer receipt:
  [FRR 10.7.1 labeled-unicast](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_label.c#L425-L475)
  walks to BOS, while its
  [VPN parser](https://github.com/FRRouting/frr/blob/frr-10.7.1/bgpd/bgp_mplsvpn.c#L174-L196)
  consumes one three-octet label regardless of S.
  [GoBGP 4.10.0](https://github.com/osrg/gobgp/blob/v4.10.0/pkg/packet/bgp/bgp.go#L1925-L1958)
  walks to BOS except when a Prefix-SID attribute selects its single-label
  interpretation; that exception applies to both LU and VPN.
  [BIRD 3.3.3](https://github.com/CZ-NIC/bird/blob/v3.3.3/proto/bgp/packets.c#L1676-L1705)
  and [BIRD 2.19.3](https://github.com/CZ-NIC/bird/blob/v2.19.3/proto/bgp/packets.c#L1641-L1660)
  walk to BOS for both families. None of these pins negotiates the Multiple
  Labels Capability. The differing parsers do not establish one interoperable
  interpretation for an S-clear single label.
- Export: a route with more than one label is withheld from every peer
  and counted in
  `bgp_exact_export_rejections_total{reason="multiple_labels_not_negotiated"}`.
  When a route already advertised with one label is replaced by a
  multi-label route for the same key, the advertised copy is withdrawn
  (§3.2.1). The stack is never truncated to one label: a route propagated
  with its next hop unchanged keeps its label field unchanged (§3.2.1).
  Earlier releases reflected multi-label stacks unchanged.

---

## RFC 4724 — Graceful Restart Mechanism for BGP

rustbgpd implements the **receiving speaker** role and a planned-restart
**restarting speaker** role. As a receiver, when a peer that previously
advertised the Graceful Restart capability goes down, rustbgpd preserves that
peer's routes as stale rather than immediately withdrawing them. The bounded
restarting-speaker behavior is described in §4.1 and ADR-0040.

### §3 — Graceful Restart Capability

- Capability code 64. Wire format: 2-byte flags/time + N × 4-byte
  per-family entries.
- `restart_state` (R-bit): indicates the sender has restarted and may
  have preserved forwarding state. 12-bit `restart_time` field.
- Per-family: AFI (2) + SAFI (1) + flags (1). Bit 0x80 =
  `forwarding_preserved`.
- The daemon sets the GR Forwarding State bit and LLGR F bit independently of
  Restart State, using one committed local-role snapshot per OPEN. Both bits
  are normally set for families with no configured kernel installer, following the
  control-plane-only guidance in [RFC 9494 §5](https://www.rfc-editor.org/rfc/rfc9494.html#section-5).
  They remain clear for each unicast family selected by `fib_tables`, for both
  unicast families when `honor_blackhole` and `install_blackhole_discard` are
  enabled, for EVPN when an L2 instance or IP-VRF is configured, and for VPNv4
  and VPNv6 when an SRv6 VRF is configured. This does
  not claim kernel-state preservation or restore.
- Both bits stay clear as long as a neighbor may hold the old routes (Restart
  Time plus Long-Lived Stale Time, the longest of all neighbors) for families
  the daemon drained at shutdown, even if the operator removed the table, EVPN instance
  or SRv6 VRF while it was down. An SRv6 edge covers both VPN families.
  The same rule applies when startup recovers routes to withdraw from a
  removed table or family (including writes with an unknown outcome), or
  finds SRv6 cleanup records. The loss survives another crash even after
  cleanup emptied the ownership file. It does not set Restart State.
  Removing the last FIB table of a family, EVPN instance or SRv6 VRF at run
  time is such a loss too, and lasts 40 minutes longer.
  On expiry, current roles and any unresolved effects decide the bits.
- Committed role changes and rollback affect the next OPEN, including an
  already-running session's reconnect. Staged candidates do not change these
  bits or restart unchanged peers. Restart-required blackhole settings stay
  pinned to the running process. The standalone FSM retains its conservative
  default of advertising both bits clear.
- If runtime FIB ownership becomes uncertain, the next OPEN also keeps F=0
  for the union of committed and potentially installed unicast families.
  This uses the settlement watchdog's terminal fence, including lost
  acknowledgements and failed compensation; it does not publish a candidate
  as committed. A late acknowledgement after that fence cannot erase the
  conservative union. Failed or interrupted EVPN convergence similarly keeps
  the EVPN bit clear until acknowledged convergence proves its role; validation
  and no-op requests cannot clear that uncertainty. Other families keep their
  own role-derived bits.
- If a peer sends multiple GR capabilities (malformed OPEN), only the
  last is used, as RFC 4724 §3 specifies. A warning is logged.
- Capability decode is bounded to the enclosing optional-parameter slice
  — a malformed capability length cannot consume beyond the parameter.

### §4.1 — Procedures for the Restarting Speaker

Restarting-speaker mode is implemented (ADR-0040). After a coordinated
shutdown, a marker file is written to `runtime_state_dir`. On startup, if the
marker is present and not expired, static peers from config are offered R=1 in
OPEN. The per-family forwarding bits follow the role rules above, independently
of R. Dynamic gRPC-added peers always get R=0. Before sessions start,
the RIB captures the resolved static GR peer/family roster. Only eligible
peers that have re-established a session since restart hold per-family
selection for End-of-RIB. The roster is dormant before its first session
for a family re-establishes and applies no selection-deferral hold. New
sessions can join an active family wait, but a configured neighbor that
stays down or never returns does not hold it. Once its current waiters are
satisfied, excluded or down, the family releases permanently; later peers
do not re-arm it. A re-established
eligible session missing EoR still holds selection until completion or the
marker-bounded selection timer expires. For each negotiated family that
rustbgpd advertised in its GR capability, it waits for peers that sent a
GR capability with Restart State clear. This includes helper-only peers
(§3) and peers that list only other families. Their lists govern stale
retention on their own restart (§4.2). Withholding export for a negotiated
family does not remove the wait for its incoming table. Superseded-session
EoRs are rejected.
The [startup selection amendment](../adr/0141-injection-owner-lease.md#amendment-wait-for-re-established-gr-peers-2026-10-27)
records the waiter and completion behavior.
API-injected RTBH unicast (`/32`, `/128` or standard BLACKHOLE `65535:666`)
and FlowSpec rules are exceptions to the selection hold; other injected
unicast, received candidates and completion markers retain their existing
gates. See
[Injected FlowSpec During Selection Deferral](#injected-flowspec-during-selection-deferral)
and [Injected Unicast During Selection Deferral](#injected-unicast-during-selection-deferral).

Selection does not wait for a neighbor that has not returned, but End-of-RIB
does. RFC 4724 §4.1 lets the restarting speaker complete its initial update
for a family once its peers have sent End-of-RIB; with a source still away,
that update is not complete, and §4.2 has the helper remove what it is
missing. After a planned restart, End-of-RIB for a family toward helpers
[waits](configuration.md#planned-restart-wait-for-returning-neighbors) until
every configured Graceful Restart neighbor of the family has sent its own: 30
seconds from process start for one without a session, the marker deadline for
one with a session. Routes and withdrawals do not wait. End-of-RIB
toward a receiver with Restart State does not wait for missing sources,
because that receiver's own selection waits for it (§4.1). This wait also
skips sessions where either speaker omitted GR, and RT-Constrain End-of-RIB,
which can gate a peer's VPN routes (RFC 4684 §6). Other holds on End-of-RIB
still apply. A ROUTE-REFRESH from a helper is answered after the held
End-of-RIB (RFC 7313 §4).

RFC 4724 has the restarting speaker send End-of-RIB once its initial update is
complete. With the opt-in
[`gr_eor_grace_time`](configuration.md#planned-restart-end-of-rib-grace-window),
rustbgpd counts routes that injection controllers replay after the restart as
part of that update and holds End-of-RIB toward a helper until one deadline
fixed at process start. Routes keep flowing during the hold. The deadline is
not a replay-complete signal, so on its own the window closes the observed
gap only when replay completes before release. Controllers listed in
`gr_eor_replay_owners` signal `MarkReplayComplete` for the current
incarnation after replaying; End-of-RIB is then released once every listed
controller has signaled, so the window closes the gap when every listed
controller signals before the deadline.

When `warm_cache_checkpoint_on_shutdown = true`, a successful bounded
checkpoint publication binds its generation into the restart marker
(ADR-0104). Linux marker v3 also binds the expiry to a complete boot and time
namespace `CLOCK_BOOTTIME` domain; wall-only v1/v2 remain compatibility
fallbacks when that domain is unavailable. Checkpoint failure retains a
generationless marker. This does not extend RFC 4724 semantics: startup never
restores or advertises cached routes. Configured kernel installers still
advertise forwarding-state bits clear.

RFC 4724 §4.2 has a helper keep the routes when the TCP connection ends, and §4
leaves a session ended by a NOTIFICATION to the ordinary RFC 4271 procedures,
which remove them. An ordinary stop sends a Cease, so only RFC 8538 neighbors
keep the routes. After
[`rbgp prepare-restart`](operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors),
the next SIGTERM or SIGINT sends static neighbors with plain Graceful Restart
the queued updates and then a FIN, with no NOTIFICATION. RFC 4271 §8.2.2 has a
ManualStop send a Cease; this deliberately doesn't, for the one stop the
operator prepared. The daemon keeps reading until the neighbor closes its side
or 450 ms have passed, because unread input would turn the FIN into a reset.
A neighbor still gets the Cease if the daemon forwards for one of the session's
families, because that forwarding state ends with the daemon. The families are
the ones whose Forwarding State bit is clear ([§3](#3--graceful-restart-capability)),
read again at the stop. So a family kept this way has its bit set in the OPEN
after the restart, unless the configuration changes in between, and the helper
keeps the routes until End-of-RIB instead of removing them at once (§4.2).
For EVPN this means that a route reflector, which has no EVPN instance or
IP-VRF, closes without a NOTIFICATION: EVPN export preserves the next hop, and
no policy can set it to the reflector. The daemon
holds no forwarding state for FlowSpec, so FlowSpec neighbors keep the rules.

### §4.2 — Procedures for the Receiving Speaker

**GR trigger:** On `SessionDown`, GR is entered when the peer previously
advertised GR capability (`peer_gr_capable`) AND local config has
`graceful_restart = true`. The R-bit is NOT checked — it indicates
restart state in the NEW OPEN after reconnection, not in the dying session.
A peer whose Restart Time is zero, or whose GR capability lists no usable
family, enters retention only when it advertised a non-zero Long-Lived Stale
Time and `llgr_stale_time` is non-zero locally (RFC 9494 §4.2, below).

**Reconnect while Established:** RFC 4724 §4.2 covers a restarting peer whose
old TCP session this side has not seen end: it "MUST treat the subsequent open
connection from the peer as an indication of the termination of the old TCP
session", and "the previous TCP session MUST be closed, and the new one
retained" with no NOTIFICATION. §5 places this on a TCP connection that
arrives in Established when the session negotiated the capability with at
least one family. When the Established session negotiated GR for a family and
local `graceful_restart` is on, an inbound connection becomes a collision
candidate instead of being dropped, and its OPEN is read on the candidate's
own task. The same applies when the peer lists families only for long-lived
restart (RFC 9494 §4.1), one of them with a nonzero Long-Lived Stale Time, and
local `llgr_stale_time` is nonzero too; its routes then start in the long-lived
phase. If that
OPEN carries the GR capability, the old connection is closed without a
NOTIFICATION through the same transport-failure path as a lost
connection, so the RIB marks the routes stale under the old session's restart
time, and the candidate becomes the session. The Restart State bit is not
required: neither §4.2 nor §5 tests it. An OPEN without the capability is an
ordinary collision with an Established session and is closed with Cease 6/7.
This is narrower than the RFC and than FRR
([`bgp_accept`](https://github.com/FRRouting/frr/blob/master/bgpd/bgp_network.c)),
BIRD (`bgp_incoming_connection`) and OpenBGPD (`session_accept`), which close
the old session on the TCP connection alone; waiting for a valid OPEN keeps a
stray connection from ending a healthy session. A candidate accepted before
the session reached Established keeps the RFC 4271 §6.8 rule even if its OPEN
arrives later, as in FRR's `bgp_collision_detect`. Only one such connection is
read at a time. If its OPEN has not arrived when the neighbor connects again,
it gets Cease 6/7 and the newer one takes its place, so a neighbor that loses
two connections in a row does not have to wait for the old session's hold
timer. If its OPEN has arrived, or its session does not answer within 100 ms,
it stays and the newer connection is closed without a NOTIFICATION. If the
connection that replaced the old session then fails, the routes stay stale
until the restart timer or a later session's End-of-RIB, as for any graceful
restart. While the old session's input waits for RIB admission, or while it is
inside owned output work past the command
deadline, the close is refused and the new connection is closed with Cease
6/7; the peer retries. A `[[dynamic_neighbors]]` member gets the same takeover
while its accepting range still admits it (matching prefix, peer group, remote
AS and TCP-AO protection, outside a staged config transaction), a new accept
would resolve to the settings and policies the member already runs, and the
source is within its `[inbound_admission]` rate. After a peer-group edit that applies on
the next session, the reconnect is closed at accept instead; the old session
ends on its own, and the next connection takes the new settings. The range and
the settings are checked again when the reconnect's OPEN arrives. Closing the
old session carries its reported retention
into the member's retained-dynamic record without adding a second slot or
double-counting its counters, so a reconnect that fails before establishing
keeps stale routes under the original restart timer, while an end that retains
nothing creates no retained record. If the old connection fails before the
reconnect's OPEN arrives, the reconnect becomes the session at once under the
same checks, as for a static neighbor.

**Family handling:** when the session ends, ALL families from the peer's GR
capability are retained as stale (not just those with
`forwarding_preserved=true`). That flag is about the restart before the
session, so it says nothing about the one that begins now; the peer's next
OPEN decides (see PeerUp during GR below). Routes for negotiated families NOT
in the peer's GR capability are withdrawn immediately, unless eligible for
immediate LLGR (see
[LLGR families outside the GR capability](#rfc-9494-42--llgr-families-outside-the-gr-capability)).

**Stale route ranking:** `Route.is_stale` records GR retention. Ordinary
GR-stale routes keep their normal best-path rank, including ECMP grouping,
Add-Path and per-client ordering, and EVPN Type 2 sticky selection. RFC 9494
§4.2 has the helper leave route preference unchanged while the GR procedures
are in effect. Only routes this speaker holds LLGR-stale or that carry
`LLGR_STALE` rank least preferred; see
[RFC 9494 §4.3/§4.4](#rfc-9494-4344--llgr_stale-routes-are-least-preferred)
below. The stale flag stays set, and `bgp_gr_stale_routes` still counts the
retained routes.

**Two-phase timer:**
1. Initial timer = `restart_time` (peer's advertised value). This is the
   window for the peer to re-establish the TCP session.
2. On `PeerUp` during GR, timer resets to `gr_stale_routes_time` (local
   config, default 360s). This is the window for the peer to send
   End-of-RIB markers.

On a second GR-eligible TCP loss before End-of-RIB, the ending session
decides whether previously GR-stale routes survive. RFC 4724 §4.2 deletes
them. rustbgpd retains them if that session negotiated the N bit, or, for
each family, if it gave the family a positive Long-Lived Stale Time on both
sides (see [Consecutive restarts with LLGR](#rfc-9494-42--consecutive-restarts-with-llgr)).
The existing End-of-RIB deadline then caps both the restart and End-of-RIB
waits. Routes refreshed between resets become stale in either case. An
ordinary NOTIFICATION
enters GR only with N. A Hard Reset purges the routes. A planned stop sends a plain Cease / Administrative Shutdown, not a Hard
Reset, so a neighbor with N keeps the routes and one without N removes them.
[RFC 8538 §4.1](https://www.rfc-editor.org/rfc/rfc8538.html#section-4.1)

If a replacement registers before the RIB receives the retired session's end,
it knows only the retired session ID, not whether N applies to its end. During
active retention, this fallback deletes previously GR-stale routes, except in
families with a positive Long-Lived Stale Time, and marks fresh routes stale
until End-of-RIB or expiry.

**PeerUp during GR:** Routes are NOT cleared of stale flags. Outbound state
is re-registered. Stale flags are cleared only by
per-family End-of-RIB, not by session re-establishment. The exception is a
retained family for which the new OPEN does not confirm the forwarding state.
RFC 4724 §4.2 requires its stale routes to be removed immediately "if the
Forwarding State bit for a specific address family is not set in the newly
received Graceful Restart Capability, or if a specific address family is not
included in the newly received Graceful Restart Capability, or if the Graceful
Restart Capability is not received in the re-established session at all".
rustbgpd removes them at `PeerUp`, before it applies any update of the new
session. A table of more than 1,024 routes usually leaves in pages, like that of a
neighbor that went away, and the new session gets its first table after the
last page. See All GR Families Retained below.

**End-of-RIB:** Clears stale flag for the indicated address family and
removes any routes still stale for it. Best paths are recomputed when those
removals change selection; clearing the flag on a surviving route does not
move its rank. If all families have received EoR, GR completes and state is
cleaned up.

**Timer expiry:** At GR expiry, eligible routes enter LLGR. The other
stale routes are withdrawn. The final LLGR sweep does not count as a
second GR expiry.
The GR, LLGR, enhanced route refresh window and selection-deferral timers
fire after only the updates already queued when the deadline was first seen
due (and the route batches they started); updates that arrive later cannot
postpone them. Every deadline that has passed when a timer is first seen
due fires once that backlog drains. A later deadline of the same timer that
passes during the drain waits for that backlog and then for the updates
queued when it is first seen due itself, so it fires within two backlogs.

### End-of-RIB Detection

- Classic IPv4: a 23-octet UPDATE with no withdrawals, path attributes or
  NLRI on the wire. An attribute ignored during decoding still counts.
- Multiprotocol: an empty `MP_UNREACH_NLRI` for the family, with no other
  decoded attributes or classic routes. Local replay never signals completion.

### End-of-RIB Sending

After sending the initial table to a new peer, EoR markers are sent for
each negotiated family via `OutboundRouteUpdate.end_of_rib`. Toward a peer
that negotiated RT-Constrain with an empty membership and is not itself
restarting, the VPN and EVPN markers wait for the peer's RT-Constrain
End-of-RIB for up to 60 seconds; see
[RFC 4684](#rfc-4684--rt-constrain-membership-matching). After a planned
restart, a helper gets a family's marker once the configured Graceful Restart
neighbors have returned and sent theirs, and one with `gr_eor_grace_time` not
before that window ends (see §4.1 above).

### Metrics

- `bgp_gr_active_peers` — gauge, set on GR entry, cleared on completion
  or timer expiry
- `bgp_gr_stale_routes` — gauge per peer, updated on GR entry, per-family
  EoR, and completion/expiry. It counts every route held for retention,
  GR-stale or LLGR-stale.
- `bgp_gr_timer_expired_total` — counter, incremented at GR expiry even
  when some routes enter LLGR
- `bgp_gr_eor_grace_released_total{peer,reason}` — counter, incremented with
  `reason="deadline"` when a planned-restart End-of-RIB grace window reaches
  its deadline, or `reason="replay_complete"` when every controller in
  `gr_eor_replay_owners` signals replay complete first

---

## Interpretation Decisions (RFC 4724)

### Injected FlowSpec During Selection Deferral

RFC 4724 §4.1 has the restarting speaker defer route selection for a family
until every peer has sent End-of-RIB or the Selection_Deferral_Timer expires.
The deferral keeps a partial Adj-RIB-In from driving selection. rustbgpd
applies it to received routes. While it holds a FlowSpec family,
local FlowSpec rules injected through the API are the only selection
candidates, so they are selected and advertised at once; this departs from
§4.1 for local FlowSpec rules. A rule with no received alternative selects the
same way at release. For a key that also has a received rule, the local rule
is advertised until the release, when the ordinary FlowSpec best-path order
decides. End-of-RIB for the family still waits for the release.

A hold can start after clients already have received rules. Such a rule stays
as it was advertised while its source still has it, including when the source
sends it again or its session drops and Graceful Restart keeps its rules.
Changed attributes, and a rule for the same key from another source, wait for
the release. A rule that its source withdraws, or that fails enabled RFC 9117
validation, is withdrawn at once. The ordinary export check also runs inside
the hold: a client that may no longer have the rule gets a withdrawal at once,
for example after an export policy change, a new NO_ADVERTISE community, or
the start of long-lived stale retention toward an external peer without that
capability (RFC 9494). See the
[ADR-0141 amendment](../adr/0141-injection-owner-lease.md#amendment-injected-flowspec-skips-selection-deferral-2026-10-26).

### Injected Unicast During Selection Deferral

Only API-injected RTBH unicast routes are exempt from the selection hold:
IPv4 `/32`, IPv6 `/128`, or any prefix carrying the standard BLACKHOLE
community `65535:666` (RFC 7999). This covers leased and unleased routes and
all injection path IDs. Untagged defaults, aggregates and other non-host
injections wait like received candidates. A host route qualifies without a
BLACKHOLE community; this classification is no promise of remote discard.
The exemption remains a deliberate departure from RFC 4724 §4.1, which
gives no explicit local-origin exception. UPDATE-before-End-of-RIB ordering
does not itself authorize one.

While selection is deferred, only eligible local RTBH candidates participate
in ordinary best path, Add-Path, ORR and per-client best selection, including initial
tables, dirty resyncs and explanations. No new received path can win, but
[a path selected before the hold](known-issues.md#open-issues) can stay best
even after withdrawal. Received candidates remain retained but do not compete.
Existing export and admission checks still apply. Delete or
expiry withdraws local intent without selecting a received fallback. When
selection becomes available, normal competition resumes, including staged
collision failback while completion markers remain held. End-of-RIB remains
behind release selection and the existing convergence and refresh gates.
`MarkReplayComplete` releases only the separate replay grace window. See the
[ADR-0141 unicast amendment](../adr/0141-injection-owner-lease.md#amendment-limit-unicast-deferral-bypass-to-rtbh-2026-10-27)
for the temporary-winner and helper stale-path tradeoffs.

### Stale Ranking Placement

RFC 4724 defines no rank for routes kept during the normal restart window,
and RFC 9494 §4.2 has the helper leave route preference unchanged while the
GR procedures are in effect. rustbgpd keeps every ordinary GR-stale route at
its normal best-path rank. It applies the RFC 9494 least-preferred tier at
step 0, before `LOCAL_PREF`, to a route this speaker
holds LLGR-stale or that carries `LLGR_STALE`. A GR-stale and a fresh route
compare by the remaining steps; the GR flag does not break a tie, so two
otherwise equal routes use the same peer, path-ID and handle tie-breakers as
two fresh routes. All family rankers, Add-Path and per-client ordering,
equal-cost grouping, and EVPN Type 2 sticky selection use this rank.

Other implementations differ. FRR ranks an ordinary stale path last only at the
final neighbor-address step. BIRD and GoBGP demote only LLGR-stale routes.
OpenBGPD does not demote stale routes.

### RFC 9494 §4.3/§4.4 — `LLGR_STALE` Routes Are Least Preferred

RFC 9494 §4.3: "A BGP speaker that has advertised the Long-Lived Graceful
Restart Capability to a neighbor MUST perform the following upon receiving a
route from that neighbor with the LLGR_STALE community or upon attaching the
LLGR_STALE community itself per Section 4.2: Treat the route as the least
preferred in route selection". §4.4: "A least preferred route MUST be treated
as less preferred than any other route that is not also least preferred. When
performing route selection between two routes when both are least preferred,
normal tiebreaking applies."

Every family's ranker (unicast and each route-reflection family) places a
route in the least-preferred tier when this speaker holds it LLGR-stale or
when it carries the `LLGR_STALE` community, at step 0 (see Stale Ranking
Placement above). Ordinary GR-stale routes are not least preferred; they
compare by the normal steps. Two least-preferred routes, including one
tagged on receipt and one tagged locally, compare by the remaining steps.
Best-path explain reports `llgr_stale_community` when the losing route is
least preferred only because of a received community, and `stale_preference`
for local LLGR-stale state. A GR-stale route that also carries `LLGR_STALE`
is least preferred because of the community and reports
`llgr_stale_community` unless this speaker also holds it LLGR-stale.

The rule applies whether or not this speaker advertised LLGR to the neighbor
the route came from. §4.3 mandates the behavior when LLGR was advertised and
states no requirement otherwise, so applying it unconditionally satisfies the
MUST. A route tagged `LLGR_STALE` then ranks the same on every LLGR-capable
router in the AS, whatever each router's per-session LLGR configuration,
which is the consistency §5.2 identifies as the defense against forwarding
loops. FRR also ranks on the community without a session check
(`bgp_path_info_cmp` in `bgpd/bgp_route.c`). Unlike that implementation, two
least-preferred routes here fall back to normal tie-breaking, as §4.4
requires.

The check reads the route's community list, like the other
attribute-derived steps (`LOCAL_PREF`, `AS_PATH`, MED); no per-route field is
added, and the list is read only when the route is not already LLGR-stale.
Unicast Loc-RIB selection ranks each candidate once per recompute, so it
reads each list once rather than on every comparison. The other families'
rankers and single pairwise comparisons, such as best-path explain, read it
on each comparison.

### All GR Families Retained

RFC 4724 §4.2: "the receiving speaker MUST retain the routes received from
the restarting speaker for all the address families that were previously
received in the Graceful Restart Capability." The `forwarding_preserved`
flag in the OPEN of the session that ended does NOT gate this. It told whether
the peer kept its forwarding state over the restart before that session.

On re-establishment the flag of the new OPEN counts. A clear Forwarding State
bit (GR) removes the family's GR-stale routes and a clear F bit (LLGR) its
LLGR-stale routes, exactly as if the capability did not list the family
(RFC 4724 §4.2, RFC 9494 §4.2). Each bit counts for its own phase only, so
LLGR-stale routes stay if the F bit is set and the Forwarding State bit is
clear. The family stays eligible for the next restart: if the session drops
again, its routes are retained as stale.

After a plain connection loss many peers clear the Forwarding State bit, and
their routes are withdrawn between the reconnect and their new announcements.
From their sources: BIRD 2.0.12 and GoBGP 4.0.0 set both bits only while they
recover from a restart of their own. FRR 10.3.1 sets the Forwarding State bit
if it was started for a graceful restart or has
`bgp graceful-restart preserve-fw-state`. v0.90.4 and earlier did not check
either bit and kept the stale routes until End-of-RIB or the timer.

### RFC 9494 §4.2 — LLGR Families Outside the GR Capability

RFC 9494 §4.2: "If the Graceful Restart Capability that was received does not
list all AFIs/SAFIs supported by the session, then the GR Restart Time shall
be deemed zero for those AFIs/SAFIs that are not listed." §4.1 names
"omitting all AFIs/SAFIs from the GR Capability" as the way to skip the GR
phase, and only an absent GR capability makes LLGR "disregarded" (§4.1, §4.5).

At session down, a family in the peer's LLGR capability but not in its GR
capability is retained and enters the LLGR phase immediately: its routes
become LLGR-stale, receive the `LLGR_STALE` community, and are swept at that
family's Long-Lived Stale Time. Families in both capabilities run the GR phase
first, unless the peer's Restart Time is zero: then every family skips it.
With an empty GR family list, only families with a positive Long-Lived
Stale Time qualify for retention. RFC 8538 Notification GR applies to
that retention too. A family with both a zero Restart Time and a zero
Long-Lived Stale Time gets no retention ("none of
these procedures would apply"). FRR's default helper-mode OPEN (a GR
capability with no families and an LLGR capability with a zero stale time)
therefore gets no route retention from rustbgpd. Notification GR is negotiated
independently through the two advertised N bits (RFC 8538 §4), so that helper
still receives Hard Reset for protective max-prefix and BFD teardown. The
Hard Reset encapsulates the original Cease reason and its data, preventing
the helper from retaining rustbgpd's routes after protective teardown.
An LLGR capability without any GR capability is ignored.

Export depends on the neighbor's capabilities, not its retention timers.
A peer that sent both GR and LLGR can receive `LLGR_STALE` routes in any
negotiated family (§4.3), even with no LLGR tuples (§3.1), without the
`NO_EXPORT` and zero `LOCAL_PREF` applied to non-LLGR iBGP peers (§4.6).
On reconnect, listing the family with the F bit and a zero time leaves its
original LLGR timer running until synchronization or expiry (§4.2).

On re-establishment, a family already in the LLGR phase whose tuple the new
LLGR capability omits or lists with a clear F bit, or whose new OPEN has no
LLGR capability (or no GR capability, which makes LLGR disregarded), has its
stale routes removed at `PeerUp` (RFC 9494 §4.2). A route the peer refreshed
after that phase began is GR-stale after the next session end if that session
gave the family a positive Restart Time. Until that time runs out, the new GR
capability decides (RFC 4724 §4.2): the route stays if that capability lists
the family with the Forwarding State bit. With a zero Restart Time and a
positive Long-Lived Stale Time the route enters the LLGR phase at once, so the
new LLGR capability decides. See All GR Families Retained above.

If End-of-RIB is still missing when the re-armed GR timer expires, promotion to
LLGR follows the new OPEN's LLGR capability and Long-Lived Stale Times, not the
previous session's. A family whose Long-Lived Stale Time is zero is purged at
the end of its GR phase instead of being promoted.

When a session that gave a family zero for both times ends, the family's
LLGR-stale routes from an earlier restart are removed too, even if their
original timer still runs. RFC 9494 §4.2 says of that case that "none of these
procedures would apply (...), only those of the base BGP specification", which
includes its rule for keeping stale routes across consecutive restarts.

### RFC 9494 §4.2 — Consecutive Restarts With LLGR

After a reconnect, RFC 9494 §4.2 applies the RFC 4724 procedures to the stale
routes "irrespective of whether the stale routes are retained during the
Restart Time period or the Long-Lived Stale Time period", with one exception:
"in the case of consecutive restarts, the previously marked stale routes MUST
NOT be deleted before the timer for the Long-Lived Stale Time expires."

If a session ends before End-of-RIB, rustbgpd therefore keeps the GR-stale and
the LLGR-stale routes of each family that has a positive Long-Lived Stale Time
in that session. Further drops extend no limit. The first End-of-RIB deadline
stays in place and starts the Long-Lived Stale Time, which then runs once.
A neighbor that never completes End-of-RIB cannot keep a route that it no
longer sends beyond that time.

- The End-of-RIB deadline belongs to the neighbor. While one family keeps
  GR-stale routes, it also limits the wait of the neighbor's other families,
  as it does with N.
- A GR-stale route that carries `NO_LLGR` is kept over the second drop too, and
  removed when the family enters the LLGR phase.
- Without LLGR, or with a zero Long-Lived Stale Time, RFC 4724 §4.2 applies
  alone and the second drop deletes the routes, unless the ending session
  negotiated Notification GR (RFC 8538).

### RFC 9494 §5 — Per-AFI/SAFI Configuration

RFC 9494 §5: "Implementations MUST NOT enable these procedures by default.
They MUST require affirmative configuration per AFI/SAFI in order to enable
them." LLGR is disabled by default (`llgr_stale_time = 0`), but enabling it is
per neighbor: a non-zero `llgr_stale_time` advertises LLGR for every family
the neighbor negotiates GR for. This is a deviation from the per-AFI/SAFI
requirement.

### gr_stale_routes_time Cap

`gr_stale_routes_time` is capped at 3600 seconds (1 hour). This is an
implementation safety limit, not an RFC constraint. A misconfigured value
should not keep stale routes for days.

### Kernel Forwarding-State Preservation

Restarting-speaker support does not preserve or adopt kernel forwarding state.
Configured kernel installers continue to advertise F=0; a verified
restore/adoption design would be needed to change that claim. The R-bit marker
behavior from ADR-0040 and ADR-0104's publication-only checkpoint remain
separate from control-plane-only families advertising F=1.

---

## RFC 2918 — Route Refresh Capability

- Capability code 2, unconditionally advertised.
- Inbound: on receiving ROUTE-REFRESH, re-advertise the requested family
  from Adj-RIB-Out. Authorization comes from OUR advertisement, not the
  peer's (RFC 2918 §4): a peer that does not advertise capability 2 may still
  request a refresh.
- Operator inbound refresh: `SoftResetIn` sends ROUTE-REFRESH to the peer.
- Operator outbound refresh: `RefreshOutbound` re-emits rustbgpd's current
  exportable outbound inventory to one peer. It sends no request. With
  Enhanced Route Refresh the routes go out between BoRR and EoRR, see
  [below](#rfc-7313--enhanced-route-refresh).
- See ADR-0027.

---

## RFC 5291 / RFC 5292 — Outbound Route Filtering, Address-Prefix ORF

- Capability code 3, Address-Prefix ORF-Type 64.
- Entry header Action bits follow RFC 5291 §4 (`0x00` = `ADD`, `0x40` =
  `REMOVE`, `0x80` = `REMOVE-ALL`); the unassigned `0xC0` pattern (`Action = 3`)
  decodes as malformed and resets the installed list for that type per RFC 5291
  §6 while preserving `When-to-refresh` (`DEFER` or `IMMEDIATE`). Released FRR
  versions up to 10.7.1 use `0xC0` for `REMOVE-ALL` and never send single-entry
  `REMOVE` (`0x80`), so their `DEFER` + `0xC0` followed by `IMMEDIATE` + `ADD`
  edits and `IMMEDIATE` + `0xC0` removals keep working unchanged.
- rustbgpd implements the receive side: per-neighbor / peer-group
  `prefix_orf_receive = true` advertises willingness to receive Address-Prefix
  ORF entries and applies the peer-pushed filter before export policy. An ORF
  speaker need not advertise Route Refresh (RFC 5291 §6); its immediate refresh
  is accepted because rustbgpd advertises capability 2.
- ORF filters use prefix-list semantics: sequence order, first match wins,
  implicit deny on a non-empty list, permit-all when empty.
- The initial advertisement for an ORF-negotiated family is gated until the
  peer's first plain ROUTE-REFRESH or `IMMEDIATE` ORF for that family. Valid
  `DEFER` updates install the filter at once without lifting the gate and hold
  back only the full resend (a malformed group still resets the installed list
  and forces a resync even with `DEFER`): route changes in the meantime use the
  new filter (for single-best receivers when the best path changes; for
  Add-Path, per-client-best, and resolved-ORR receivers on any candidate update
  of the prefix), and rustbgpd re-evaluates the remaining prefixes when an
  `IMMEDIATE` ORF message or a plain `ROUTE-REFRESH` arrives (RFC 5291 section
  6). Once the family's
  initial End-of-RIB has been sent and no selection hold applies, a registered
  peer's `IMMEDIATE` ORF update answers only the requested family through the
  shared refresh path (without re-sending other families), emitting `BoRR` and
  `EoRR` for Enhanced Route Refresh peers and keeping the routes-only response
  without a trailing End-of-RIB for peers without Enhanced Route Refresh.
  Before the initial End-of-RIB or under a selection hold, the existing
  forced-resync path handles the update without `BoRR` or `EoRR`.
- A non-GR peer normally gets an empty End-of-RIB for a gated family at
  once. Even for a withheld family, a marker held by GR or selection
  deferral, or by replay grace when a family unlocks mid-session, waits
  for the gated table instead, for at most 60 seconds from when it was
  first held. After that it goes out once the hold ends, unless the peer's
  refresh is already queued. A marker held by replay grace at the initial
  table goes out when the grace window ends.
- A configured neighbor whose previous session advertised Graceful Restart
  may still hold our routes stale and deletes them at our End-of-RIB (RFC
  4724 §4.2). Its gated families' initial End-of-RIB follows the gated table
  too, for at most 60 seconds (the RFC 4684 §6 filter-wait default); a peer
  that has not refreshed by then gets the End-of-RIB without the table, and
  a refresh that our own selection deferral already queued keeps the marker
  behind its table. A GR restarter's previous session always advertised
  Graceful Restart, so the same cap bounds its held marker; its own
  Selection_Deferral_Timer bounds that wait anyway (§4.1). The RIB does not
  see whether that session ended with a NOTIFICATION, so such an end also
  delays the marker.
- Unknown `When-to-refresh` values are invalid control input: rustbgpd resets
  the negotiated Address-Prefix ORF list for that family/type and forces a safe
  resync instead of treating the value as defer-like state.
- RFC 5292 §2 specifies `Length < Minlen <= Maxlen` for specified bounds.
  rustbgpd accepts a nonzero minimum at or below the prefix length and
  matches from the prefix length. A maximum below the prefix length
  (for example `10.0.0.0/8 le 4`) can never match; it is installed as sent and
  reported with a `warn` log line naming the peer, family, and window, because
  rejecting it would flush the list and fail open to permit-all.
- Address-Prefix ORF entries are decoded only for IPv4/IPv6 unicast. L2VPN and
  unknown future SAFIs are preserved as raw ORF groups until their family-specific
  prefix encodings and export semantics are implemented.
- See ADR-0075.

---

## RFC 7313 — Enhanced Route Refresh

- Capability code 70, unconditionally advertised.
- A peer that advertises only capability 70 (without capability 2) may still
  send BoRR/EoRR; RECEIVING those markers does not depend on the legacy Route
  Refresh capability, and a locally initiated operator refresh brackets its
  tables for that peer too. Waiting for BoRR/EoRR after our own ROUTE-REFRESH
  request still requires capability 2 as well, because that request is sent
  only to peers that advertised it.
- BoRR/EoRR markers demarcate the refresh window.
- Inbound BoRR marks existing routes as refresh-stale; EoRR sweeps
  unreplaced routes. 5-minute timeout on the refresh window.
- The same boundary (EoRR, or the timeout once the RIB admits it) removes
  retained IPv4/IPv6-unicast rejections the peer did not re-announce inside
  the window from the rejected-route store, so `rbgp rib received PEER
  --rejected` and BMP types 22 and 7/18/19 drop them with the accepted stale
  routes. Until then they stay listed and counted, like the stale accepted
  routes still in the Adj-RIB-In.
- In response to peer requests, peers that advertised Enhanced Route Refresh
  (capability 70) get BoRR → routes → EoRR for both plain refreshes and
  `IMMEDIATE` ORF refreshes once the family's initial End-of-RIB has been
  sent; other peers get routes → EoR on plain refreshes and routes without a
  trailing EoR on `IMMEDIATE` ORF refreshes.
- RFC 7313 §4 requires the same markers for a refresh "initiated locally".
  `RefreshOutbound` (`rbgp neighbor ADDRESS refresh-out`) sends them to a
  peer that advertised Enhanced Route Refresh (capability 70), whether or not
  it also advertised basic Route Refresh (capability 2). It gets the
  answer it would get if it had requested each negotiated family, including
  an empty family and one that we withhold. A family whose ORF gate is still
  closed is left out: only the peer opens it. Other peers get the routes
  without markers and without another EoR.
- We do not count our own resends to a connected peer as such a refresh, and
  they carry no markers: a policy change, a graceful shutdown toggle, recovery
  after a full writer and recovery after a prefix limit. Each withdraws what
  the peer should no longer have according to our own record of what we sent.
- A GR restarter's initial flood remains unmarked until its first EoR,
  including ORF-deferred and backpressured initial dumps. Later refreshes
  use the normal BoRR/EoRR brackets. If an ordinary refresh arrives while
  a backpressured peer still awaits its initial EoR for that family, the
  RIB retains the request and answers it after any pending rows and the EoR
  have reached the outbound queue. This also applies when only the EoR
  was delayed by a full writer.
- For peers advertising Enhanced Route Refresh, subtype 1/2 bodies whose
  length is not four bytes close the session with ROUTE-REFRESH Message
  Error / Invalid Message Length (7/1). Data contains the complete received
  PDU, including the BGP header, when it fits the peer's receive limit.
  This permits offending PDUs up to 4075 bytes, or 65514 bytes when the
  peer advertised Extended Messages. Larger PDUs produce empty Data and
  a log of the received length: RFC 7313 section 5's full-PDU requirement
  cannot be met within RFC 8654 section 4's message-size limit in this
  exceptional case. Data is never truncated and the peer's receive limit
  is never exceeded; our own Extended Messages advertisement does not
  increase that limit. Unknown identifiable subtypes are ignored before
  ORF decoding. A body too short to contain a subtype retains the generic
  framing error; subtype 0 and peers without ERR retain their prior rules.
- Joint behavior with GR/LLGR retention: routes flagged
  GR-stale or LLGR-stale are NOT snapshotted at BoRR, so EoRR (or the
  window timeout) never purges them. A restarting peer's refresh replay
  is not authoritative while it is still converging — RFC 4724 §4.1
  retains stale paths until End-of-RIB or the restart timer, RFC 9494
  §4.2 until the LLGR timer; those remain the only removal points. A
  re-advertisement inside the window still clears both staleness kinds
  via implicit replace. The reverse ordering (GR entry during an open
  window) is a session-down, which drops all refresh windows for the
  peer. Combination matrix in `handle_begin_route_refresh`.
- See ADR-0038.

---

## RFC 4360 — Extended Communities

- Attribute type 16 supports two-octet AS, IPv4-address-specific and
  four-octet AS encodings for RT (subtype 0x02) and RO (subtype 0x03).
- RFC 4360 §2 compares all eight octets for equality. The wire codec
  preserves distinct encodings. Policy matching and removal compare
  Route Targets and Route Origins by kind and administrator values, so
  the same RT or RO can match across encodings.
- See ADR-0025, ADR-0026.

---

## RFC 8092 — Large Communities

- Type code 32. Each value occupies 12 bytes: Global Administrator (4) +
  Local Data Part 1 (4) + Local Data Part 2 (4). On receive and send,
  rustbgpd keeps the first occurrence of each value and drops duplicates.
- An empty attribute or a length that is not a multiple of 12 triggers
  treat-as-withdraw (RFC 8092 §6), subject to the RFC 7606 §5.2 rule
  for missing reachable NLRI.
- Policy: `LC:G:L1:L2` format in `match_community`, `set_community_add`,
  `set_community_remove`.
- See ADR-0031.

---

## RFC 8654 — Extended Message Support

- Capability code 6, unconditionally advertised.
- Advertising it commits us to receive messages up to 65535 octets even if
  the peer did not advertise it (RFC 8654 §3–§4). Sending above 4096 still
  requires the peer's capability. Both limits reset to 4096 on session-down.
- `ReadBuffer.set_max_message_len()` raises the inbound limit when our OPEN
  is sent; outbound sizing follows the peer's capability.
- See ADR-0032.

---

## RFC 9072 — Extended OPEN Optional Parameters Length

- Outbound OPEN messages retain the RFC 4271 format while the complete
  Optional Parameters field is at most 255 octets. Larger fields use Optional
  Parameter type 255 as the extended-length marker, a 16-bit aggregate length,
  and 16-bit lengths for each enclosed Optional Parameter.
- Extended-format OPEN messages are accepted even when their aggregate length
  is 255 or less, including zero. The non-extended length octet is ignored
  after the type-255 marker is recognized, as required by RFC 9072 §2.
- The Capabilities Optional Parameter remains type 2, and individual capability
  TLVs retain their 8-bit value lengths. Unknown capabilities are preserved;
  an unknown Optional Parameter type is rejected with OPEN Message Error /
  Unsupported Optional Parameter (2/4) and empty Notification Data.
- RFC 8654 does not extend OPEN: both classic and RFC 9072 encodings remain
  subject to the 4096-byte message maximum.

---

## RFC 7911 — Add-Path

### Malformed capability values

An Add-Path capability value that is empty or not a whole number of 4-octet
tuples is a malformed OPEN: the session is refused with OPEN Message Error /
Unspecific (2/0), as RFC 4271 §6.2 prescribes for a recognized but malformed
optional parameter. Ignoring it would leave the peer believing Add-Path was
advertised, so it would send path IDs that are read as prefixes. The same rule
covers Multiprotocol (length other than 4), Four-Octet AS (length other than
4, which would leave the peer's four-octet `AS_PATH` parsed as two-octet),
Graceful Restart (not 2 + 4n), Long-Lived Graceful Restart (not a multiple of
7), Extended Next Hop (not a multiple of 6) and Paths-Limit (not a multiple of
5). A well-sized tuple for an unsupported family is not malformed. It adds
no negotiated family; for Multiprotocol its presence still disables implicit
IPv4 unicast.

RFC 7911 §4 recommends ignoring the whole Add-Path capability for an
undefined Send/Receive value. rustbgpd ignores just that tuple. It keeps
the other families in the same capability so it can decode their path IDs.

By design the refusal is blanket. It also covers a malformed Graceful Restart
instance followed by a well-formed one, although RFC 4724 §3 uses only the
last instance, and a malformed Long-Lived Graceful Restart value sent without
Graceful Restart, although RFC 9494 §4.5 ignores LLGR without GR. Both need a
sender that is already non-compliant, and refusing the session is simpler to
reason about than negotiating around a value that is known to be wrong.

### Repeated capabilities

RFC 5492 §4 lets a speaker send the same capability code more than once and
leaves the meaning to the document that defines the capability. A repeated
capability never refuses the session in rustbgpd, except for differing BGP
Roles:

| Capability | Instances used |
|---|---|
| Multiprotocol, Extended Next Hop, Outbound Route Filtering | All of them together |
| Add-Path | All of them; the first tuple of a family counts |
| Paths-Limit | All of them; the first nonzero limit of a family counts |
| Graceful Restart | The last one (RFC 4724 §3) |
| Long-Lived Graceful Restart | The last one |
| Four-Octet AS | The first one |
| BGP Role | All must be equal, otherwise Role Mismatch (RFC 9234 §4.2) |
| Route Refresh, Enhanced Route Refresh, Extended Message | Present once is enough |

RFC 9494 does not say which Long-Lived Graceful Restart instance counts.
rustbgpd takes the last one whole, by the rule of the Graceful Restart
capability that it extends. BIRD 2.19.3 does the same. In FRR 10.7.1 a later
instance replaces an earlier one per family, so a family that only an earlier
instance lists counts there and not in rustbgpd.

### Experimental Paths-Limit

Capability code 76 implements the tuple format from the active IDR WG draft
`draft-ietf-idr-addpath-paths-limit-01`; rustbgpd implements the capability
and tuple format, not the new Cease subcode. Each AFI/SAFI receiver preference
is applied only to the matching negotiated Add-Path send direction. This is an
experimental interoperability feature, not an adopted IETF standard.
rustbgpd caps what it sends at the peer's advertised limit. Each sendable
family's own limit applies from the session's first table, and the family's
initial End-of-RIB follows that table, subject to the existing ORF and
RT-Constrain cap exceptions. Limits that differ between families
cause no second table or marker, and a withheld family's limit does not
affect the others. rustbgpd also applies its own nonzero advertised limit
locally to retained path identities per
prefix (per RD + prefix for VPN) for every negotiated Add-Path receive family:
IPv4/IPv6 unicast, VPNv4/VPNv6 and IPv4/IPv6 labeled unicast. With
`receive_max` unset or 0, nothing is advertised and a default local cap of
1024 paths per prefix applies. Excess IDs are withheld without closing the
session, regardless of `max_prefix_action`. With a nonzero `receive_max`,
`"warning"` admits excess IDs only below `max(receive_max, 1024)` and
withholds them at that ceiling. `"block"` and `"shutdown"` act at the
configured cap. Rejected identities count only when the
family's received-prefix bound already enables their tracking. This local
cap is defensive; the draft places the sender-side obligation on the peer.
If this local cap shuts down a session, Cease/1 carries no optional RFC 4486
data: that field specifies a prefix upper bound, not paths per prefix. The
configured path cap remains visible in the local warning, counter, and peer
latch reason.
Neighbor output orders rows by numeric AFI/SAFI and carries an optional
normalized limit whose presence distinguishes active unlimited from inactive.
Optional `effective_send_limit` carries inactive (absent), unlimited (zero),
or finite.

### Base Add-Path

- Capability code 69. Per-family Send/Receive/Both modes.
- Adj-RIB-In/Out keyed by `(Prefix, u32)` for multi-path storage.
- Multi-path send: rank selects the paths to send. VPN and labeled-unicast
  number paths by rank (best=1, ...). **Unicast outbound IDs are neither
  ranks nor permanent source identifiers.** A local path or received path
  (source peer plus inbound ID) keeps its ID across rank changes and the
  withdrawal of a sibling. A replacement can reuse a departing path's ID
  before a lower vacant ID. For example, if 1 is vacant and 2 leaves in
  the same pass that adds a path, the new path can take 2.
- To keep discard coverage during replacement, a new blackholing path
  gets first claim on a departing blackholing path's ID. A path switching
  between ordinary and blackholing can therefore change IDs. Unicast
  announcements for blackholing paths (deferral-exempt or carrying
  BLACKHOLE) precede ordinary announcements in the same batch.
- `send_max` caps paths per prefix per peer.
- Both IPv4 body NLRI and IPv6 MP_REACH/MP_UNREACH supported.
- A received path identifier carries no preference (§2). Unicast, VPN and
  labeled-unicast compare the lower ID after the peer address and interface.
  If both the endpoint and ID tie across two instances of a neighbor,
  the immutable peer handle breaks the tie.
- See ADR-0033.

---

## RFC 8950 — Extended Next Hop

- Capability code 5. IPv4-unicast IPv6-next-hop receive support is advertised
  automatically when both `ipv4_unicast` and `ipv6_unicast` are configured.
  VPNv4 IPv6-next-hop receive support (tuple 1/128/2) is advertised whenever
  `l3vpn_ipv4_unicast` is configured, independently of those unicast families.
- Negotiation: exact 6-byte tuple matching (NLRI AFI, NLRI SAFI, NH AFI).
- When negotiated, an IPv4-unicast route whose exported next hop is IPv6 is
  sent in `MP_REACH_NLRI` (16 or 32 octets, §3). A route whose exported next
  hop is IPv4, and every IPv4-unicast withdrawal, stays in the classic UPDATE
  body (`NEXT_HOP` plus NLRI, and Withdrawn Routes). §3 keeps that encoding as
  the existing mode of operation, and it is what OpenBGPD sends. OpenBGPD 9.2
  resets the session with UPDATE Message Error / Optional Attribute Error
  (3/9) on an IPv4-unicast `MP_REACH_NLRI` with a 4-octet next hop and on
  any IPv4-unicast `MP_UNREACH_NLRI`, even with Extended Next Hop negotiated
  (`rde_get_mp_nexthop`, `rde_update_dispatch`). Earlier rustbgpd releases
  sent both forms. FRR 10.3.1 source sends every IPv4 withdrawal in
  `MP_UNREACH_NLRI` once Extended Next Hop is negotiated, which the same
  OpenBGPD check rejects. On a scoped link-local session with Extended
  Next Hop, all IPv4 unicast routes and withdrawals use MP encoding because
  receivers there ignore IPv4 body NLRI. Without that negotiation, rustbgpd
  withholds IPv4 unicast export (`ipv4_requires_extended_next_hop`).
- When rustbgpd advertises its own address for IPv4 unicast (§5), it uses
  the local IPv4 socket address on IPv4 transport when that address is a
  valid BGP next hop; otherwise it uses `local_ipv6_nexthop`. On IPv6
  transport, `local_ipv6_nexthop` supplies that next hop. An explicit
  export-policy address still takes precedence.
- IPv4-unicast reflection with an unchanged IPv6 next hop requires the
  recipient's Extended Next Hop receive capability (§5). Without it, export
  is suppressed rather than sending classic IPv4 NLRI without NEXT_HOP.
  Ordinary eBGP, next-hop-self, and explicit IPv4 export-policy rewrites
  remain eligible when they supply a classic IPv4 NEXT_HOP.
- VPNv4 reflection preserves the 24- or 48-octet next-hop encoding (§3/§5),
  except that the 48-octet form's link-local half is forwarded only toward a
  peer on the source's link (see RFC 2545 §3 under RFC 4760), and requires
  the recipient's VPNv4 IPv6-next-hop receive capability. A
  rejected replacement withdraws any previously advertised route; ordinary
  IPv4-next-hop VPNv4 routes and VPN withdrawals remain eligible without it.
  The peer's receive capability is not an inbound admission requirement.
- Labeled IPv4 (AFI 1 / SAFI 4) follows the IPv4-unicast rules with tuple
  1/4/2, which rustbgpd does not advertise, so the tuple is never negotiated.
  A labeled-IPv4 route received with an IPv6 next hop is withheld at export
  and counted in
  `bgp_exact_export_rejections_total{reason="ipv4_requires_extended_next_hop"}`.
  Export `set next-hop` never applies to labeled-unicast routes, and a binding
  that could reach them is rejected at config load.
  Inbound, a 16- or 32-octet labeled-IPv4 next hop resets the session as
  described below for IPv4 unicast; 1/1/2 does not stand in for 1/4/2.
  Earlier releases sent and accepted these routes without the capability.
- Inbound, IPv4 unicast may use `MP_REACH_NLRI` / `MP_UNREACH_NLRI` on any
  session that negotiated the family. Extended Next Hop governs only the
  next-hop encoding, not whether the AFI/SAFI is allowed (§4). A 4-octet IPv4
  next hop is accepted without the capability, and IPv4 `MP_UNREACH_NLRI`
  withdrawals are always applied. Earlier releases ignored both forms when
  Extended Next Hop was not negotiated, so a withdrawal sent that way left the
  route in place.
- A 16- or 32-octet (IPv6) next hop on IPv4-unicast NLRI without negotiated
  Extended Next Hop is a malformed `MP_REACH_NLRI`. RFC 7606 §7.11 judges the
  next-hop length against the one expected for the AFI/SAFI as modified by
  the extensions in use, and gives RFC 5549 (now RFC 8950) as the example:
  only when it is in use may IPv4 unicast carry a 16-octet next hop. A
  mismatch requires session reset or AFI/SAFI disable. rustbgpd does not
  implement AFI/SAFI disable, so the session resets with UPDATE Message
  Error / Optional Attribute Error (3/9) carrying the `MP_REACH_NLRI`
  attribute as received, the same NOTIFICATION as other malformed
  `MP_REACH_NLRI` next hops. The reset is counted in
  `bgp_update_malformed_total{disposition="session_reset"}`. That the
  decoder could still locate the NLRI does not change the disposition.
  Earlier releases dropped such an UPDATE with only a log line.
- Receiving behavior of other implementations for that case, from their
  source: ExaBGP 5.0.13 and OpenBGPD 9.2 also reset the session, BIRD 3.3.2
  discards the routes, and FRR 10.7.1 and GoBGP v4.9.0 accept them. GoBGP
  and ExaBGP send IPv4 routes with an IPv6 next hop without checking the
  capability, so a peer misconfigured that way against a rustbgpd neighbor
  that does not advertise Extended Next Hop has its session reset.
- See ADR-0037 for the IPv4-unicast behavior.

---

## RFC 6811 — RPKI Origin Validation + RFC 8210 — RTR

- VRPs are grouped by address family and prefix length. A lookup checks
  covering networks, not just the longest match. Per
  RFC 6811 §2, an AS0 VRP covers matching prefixes (and stays visible in
  `covering_vrps` diagnostics) but never authorizes any route, including one
  whose origin ASN is `0` (covered AS 0 routes validate `Invalid`, matching
  `covering_vrps`).
- `Arc<VrpTable>` snapshot pattern for lock-free reads.
- RTR supports RFC 8210 v1 and 8210bis v2, including ASPA. A cache
  that supports only RFC 6810 v0 cannot supply data. Serial/Reset
  queries, Serial Notify, expire enforcement. Router Key PDUs (type 9,
  §5.10) are decoded with their framing checked and then ignored, because
  BGPsec path validation is not implemented; caches such as StayRTR send them
  by default whenever their data holds BGPsec router keys.
- RTR cache sockets use TCP keepalives and take the same transport
  authentication as BGP neighbors:
  TCP MD5 (RFC 2385, `md5_password`) or a TCP-AO keyring (RFC 5925, `tcp_ao`)
  per `[[rpki.cache_servers]]`, mutually exclusive, requiring a numeric
  endpoint, installed before connect and preflighted against the kernel at
  startup so a refused key is a startup error rather than a reconnect loop.
  RTR over TLS or SSH is not implemented.
  Prefer TCP-AO over TCP MD5 where both ends support it (8210bis-32 §10).
  Use plain TCP only on a trusted network or inside a protected tunnel.
- All configured caches run concurrently at equal preference. The router
  combines their data rather than waiting for a preferred cache (§11).
- RFC 8210 and 8210bis §5.1 require a session ID mismatch on an established
  session to end it with code 0 and flush that cache's data. A new ID in
  the response to a Reset Query is allowed. A conflicting unsolicited or
  duplicate response causes a flush. For a mismatch in a solicited reply,
  rustbgpd sends code 0 and closes the connection but retains the last
  complete table until replacement or expiry. It also retains that table
  when the cache sends code 0. Both cases require a Reset Query on reconnect.
  A changed Serial Notify ID while idle triggers a Reset Query on the same
  connection, without a flush. During a fetch, Serial Notify is ignored.
  See [the reasons](aspa-conformance.md#deliberate-differences).
- After version negotiation, a PDU with any other version ends the session
  with code 8 and keeps the held data (§7). An Error Report gets no reply.
- Cache state is one per-cache epoch `(version, session ID, serial)`,
  advanced only at a validated End of Data. Identity mismatches (session
  ID, RFC 1982 serial regression) force a Reset Query resync — never a
  splice. On a fresh transaction, Prefix or ASPA payload PDUs arriving before
  a Cache Response are a protocol violation that tears down the session while
  retaining previously held data (stale payload PDUs buffered behind an
  in-transaction Cache Reset or serial-regression restart are dropped on PDU
  boundaries until the replacement Cache Response arrives). Validated data is
  retained through reconnect/Cache Reset until replaced or expired.
  If the data expires while the connection waits for admission, the first
  query requests a full table. After No Data, retries continue with Reset
  Queries until a new table arrives. After an incremental update that the
  client refused for its content (a malformed or unexpected PDU, or a record
  limit), the next query is a Reset Query as well: the cache would answer the
  same Serial Query with the same update. RFC 8210 and 8210bis §8.1 allow it
  when a router "fears that it has otherwise lost its way". A refused full
  table is asked for again after the retry interval.
  Transactions are bounded by deadline and record/byte budgets. The expire
  interval (§6) is enforced at all times, including during an in-flight query
  and a hung connect.
- The [TLA+ RTR model](../../formal/rtr/README.md) checks version fallback,
  resets, expiry and the merge of several caches.
- ASPA over RTR v2 uses 8210bis replacement semantics: announce replaces
  the customer's provider set; withdraw removes the customer ASN.
- Strict acceptance limits (8210bis-32): per-PDU length is capped at
  65,535 octets (§5 — an over-limit length field is corrupt framing,
  Error Report code 0); outgoing Error Reports embed at least `min(8,
  buffered)` octets of the offending frame so the 8210bis §5.8 four-octet
  minimum holds even when a corrupt length field is below 4; Error Code 10
  (Transport Failure, on transaction timeout) is emitted only on RTR v2 sessions
  per 8210bis §13; negotiated-v2 IPv4 and IPv6 Prefix PDUs must carry
  canonical network addresses (nonzero host bits draw code 0 with the
  offending frame, close the session, flush that cache's held data, and publish
  none of the incomplete transaction; v1 still accepts nonzero host bits, while
  a wrong PDU Length (the fixed 20- or 32-octet Prefix sizes), or an invalid
  prefix-length or max-length, draws code 0 and the same fatal flush on either
  version).
- End of Data timers: zeros mean "not provided". Values above the §6
  maxima are lowered with a warning. An Expire below the 600 s minimum
  is honored as-is. If Refresh or Retry is not below Expire, rustbgpd
  accepts the table and shortens the timers instead of sending code 0
  as §6 requires. See [the revision 32 decisions](aspa-conformance.md#changes-in-8210bis-32).
- An ASPA PDU needs 12 octets plus four per provider. Bad framing draws
  code 0. An announcement needs at least one provider in strictly increasing
  order, with AS 0 only by itself and the customer absent from the list.
  A provider-list violation draws code 9 (§5.12), as does a withdrawal with
  providers in an incremental update. In a v2 response to a Reset Query,
  any withdrawal draws code 0 first (§5.5).
- Deviation: Duplicate Announcement Received (Error Code 7) and
  Withdrawal of Unknown Record (Error Code 6) are not detected. The RTR
  client does not hold the per-cache active record set during a
  transaction — the VRP manager applies updates by normalizing
  announce/withdraw merges — so detecting either would require a
  parallel active-record index in the client. Duplicate announcements
  and withdrawals of unknown records are normalized silently instead of
  failing the session. 8210bis-32 §13 says a receiver SHOULD report these
  errors but may instead ignore the PDU.
- Deviation: when the router itself detects a fatal error in a cache's PDUs,
  it drops the session but keeps that cache's last accepted data until a full
  table replaces it or the §6 expire interval passes. This covers the Error
  Codes 5 (Unsupported PDU Type), 8 (Unexpected Protocol Version) and 9 (ASPA
  Provider List Error) that it sends, and a corrupt PDU other than a Prefix
  PDU. 8210bis-32 §13 says a fatal error MUST drop the session and the router
  MUST flush all data learned from that cache. The offending transaction is
  never applied, so the kept data is the last set the cache delivered intact.
  Flushing on one malformed PDU would instead remove origin validation for
  every route that cache alone covers, and for all routes when it is the only
  cache, until the cache sends a clean table. Fatal evidence about the data
  itself still flushes: an invalid Prefix PDU (code 0), a conflicting
  session ID in an unsolicited Cache Response or End of Data or in a duplicate
  Cache Response, and a fatal Error
  Report the cache sends, Cache Shutdown (code 13) included. After a Cache
  Shutdown, rustbgpd retries at the interval the cache last supplied, not at
  the default as 8210bis §9.2 recommends. Transport
  Failure (code 10) is not fatal since 8210bis-32. A received code
  0 is handled as a Cache Reset, because StayRTR reports a restarted session
  that way.
- RFC 8481 §5: "Absent specific operator configuration, policy MUST NOT be
  applied." Validation state alone changes no selection, import or export
  decision. `[rpki] rank_by_validation = true` opts in to best-path steps 0.5
  and 0.7, between the least-preferred stale tier and LOCAL_PREF, and ranks
  Invalid origins last, then Invalid paths last
  ([ADR-0149](../adr/0149-opt-in-validation-ranking.md)). With one VRP table,
  NotFound applies to all paths of a prefix or none. ASPA Valid and Unknown
  tie. RFC 6811 §5 discusses the risk of basing selection on local state.
  If you depend on the old order, set the key on all routers in the AS and
  use the same caches.
- `match_rpki_validation` in policy.
- draft-ietf-sidrops-avoid-rpki-state-in-bgp-12 (BCP, RFC Editor queue):
  the daemon does not automatically encode RPKI- or ASPA-derived validation
  state in any Path Attribute. Validation state lives in the RIB, policy predicates
  (`match_rpki_validation`, `match_aspa_validation`, `route.rpki` /
  `route.aspa`), and the API/CLI. Explicit operator policy can attach the
  RFC 8097 `OV_*` extended-community aliases; type `0x43` is non-transitive,
  so ordinary eBGP export strips it
  under the non-transitive rule in "Extended Communities — non-transitive
  eBGP export" below unless `send_non_transitive_extended_communities =
  true`, while route-server-client export preserves it (RFC 7947 §2.2.4
  transparency). The hand-written route-server example's `hygiene.rpol`
  adds no `OV_*` community, and neither does `rs-config-render` in either
  mode: IXP Manager mode embeds that file, and arouteserver mode filters
  on origin validation without tagging the state. ARouteServer's
  BIRD and OpenBGPD output tags RFC 8097 state internally, but both daemons
  strip non-transitive extended communities on eBGP export, so its clients
  never receive it either. An operator policy that tags routes reaching
  another AS contradicts the draft's §6: "Operators MUST NOT signal
  RPKI-derived validation states using BGP Path Attributes carried over
  EBGP sessions across administrative boundaries." rpol can still add
  `OV_*`.
- **Ingress:** an external (eBGP) session removes every RFC 8097 Origin
  Validation State Extended Community (type `0x43`, subtype `0x00`) from
  received routes before import policy and before the route enters the RIB or
  an iBGP export, as required by RFC 8097 §2. Other extended communities in
  the same attribute remain; the Partial-flavored attribute gets the same
  treatment, and an attribute emptied by the filter is omitted.
  `accept_origin_validation_state = true` on the neighbor or peer-group keeps
  the community when the external peer is an adjacent AS under common
  administration. iBGP peers keep it regardless of the knob. From iBGP and
  accepted eBGP peers rustbgpd keeps one such community, with the greatest
  state from 0 to 2. It discards a state above 2 and logs a warning at the
  1st, 2nd, 4th, 8th and so on such UPDATE of a connection. This happens
  before import policy and for every address family. Route-server clients'
  communities pass unmodified to their members (RFC 7947 §2.2.4). Keeping the
  community does not set the local validation state.
- See ADR-0034.

---

## RFC 9324 — Route Refresh avoidance for RPKI-based policy

- Section 5 requires a speaker performing ROV to keep the full Adj-RIB-In or,
  per Section 4, at least the routes dropped by ROV, so new RPKI data is
  evaluated without asking neighbors for Route Refresh.
- **Default: deviation.** `[rpki] local_revalidation` defaults to `false`. A
  changed VRP or ASPA snapshot normally triggers inbound Route Refresh
  for every negotiated receive family on Established sessions whose import
  policy matches that state. Without replay, a rejected route must wait for a
  new announcement. A session with complete
  [`retain_pre_policy`](configuration.md#keep-pre-policy-routes-retain_pre_policy)
  input can replay unicast locally even with `local_revalidation` off.
- **Opt-in: conforming for IPv4/IPv6 unicast within the retention limits below.** With
  `local_revalidation = true` (one global control, as Section 4 requires),
  sessions with a validation-dependent import policy keep their pre-policy
  unicast input: accepted routes and the rejects some other validation outcome
  would admit. A VRP change re-runs import policy over the retained routes
  under the changed VRP prefixes, an ASPA change over routes whose `AS_PATH`
  contains a changed customer ASN, through the ordinary inbound path. No
  Route Refresh is sent. The retained input is the received attributes, so
  validation-based policy sees them before any policy rewrite (Section 4).
- Limits of the opt-in mode: each session retains at most 65,536 validation
  rejects; beyond that it falls back to Route Refresh until the session resets
  (`bgp_validation_import_refreshes_total{outcome="fallback_refresh"}` plus a
  warning). When retention starts mid-session, it falls back the same way
  until an enhanced Route Refresh (RFC 7313) has replayed every negotiated
  unicast family. A pending import-policy refresh also forces a fallback.
  Global FlowSpec still needs Route Refresh on a VRP change. VPN FlowSpec
  is origination-only and never requested. IRR and other dataset swaps
  are outside RFC 9324 and use Route Refresh unless `retain_pre_policy`
  supplies the unicast input.
- ASPA: the normative MUSTs in Sections 4 and 5 name ROV. ASPA appears in
  Section 3 and in Section 4's ordering requirement as a future RPKI-based
  policy; the ASPA verification draft (Section 5.7 of -34) points to
  RFC 9324 for keeping ASPA-invalid routes. The opt-in store covers ASPA on
  that basis. Separate from import replay, the RIB rechecks affected
  admitted paths, including GR and LLGR paths, unless it could not store
  their [source context](aspa-conformance.md#received-path-and-import-policy).

---

## RFC 8955/8956 — FlowSpec

- SAFI 133 supports global IPv4 and IPv6 FlowSpec. SAFI 134 supports
  explicit IPv4/IPv6 controller origination with `(AFI, RD, components)`
  identity and RT attributes. Received VPN rules are fully decoded, then
  discarded before the RIB; no VRF import, receive validation, reflection or
  dataplane behavior is implied. See the
  [VPN API contract](api.md#vpn-flowspec-controller-api), which extends
  [ADR-0146's IPv4 design](../adr/0146-vpn-flowspec.md) to IPv6.
- IPv6 prefix components carry `length - offset` pattern bits, including
  non-byte-aligned offsets. Only `length = offset = 0` or
  `offset < length <= 128` is valid; padding bits are ignored on decode and
  zeroed on encode. DSCP (type 11) and fragment (type 12, IPv4 and IPv6)
  operands occupy one octet; multi-octet operands are malformed and reset the
  session per RFC 7606 §7.11. Unused DSCP top bits (above 63) and reserved
  fragment bits (upper four bits on IPv4 per RFC 8955 §4.2.2.12; bit 0 and
  upper four bits on IPv6 per RFC 8956 §3.6) are masked to zero on receive and
  encode, while API injection refuses them with `INVALID_ARGUMENT`.
  Flow Label uses the existing minimal numeric width to preserve the ability
  to re-encode a legal 4095-octet received rule; RFC 8956 recommends four
  octets but does not require them.
- Both families support component types 1–12 (destination/source prefix,
  protocol, ports, ICMP, TCP flags, packet length, DSCP and fragment).
  Only IPv6 supports type 13 (Flow Label). See the
  [component and length limits](known-issues.md#limitations-by-design-not-bugs).
- Actions via extended communities: traffic-rate, traffic-action,
  traffic-marking, redirect.
- Typed byte- and packet-rate actions appear as zero in typed views for
  received negative rates (RFC 8955 §7.1 and §7.2). As a local choice, NaN
  and negative zero also appear as positive zero there; positive rates,
  including positive infinity, are preserved. API injection refuses a rate
  below zero or NaN, typed or in a raw `0x8006` or `0x800c` community, with
  `INVALID_ARGUMENT` before mutation. Policy additions of negative or NaN
  byte or packet rates are also rejected. Received raw extended communities are
  still stored and reflected unchanged.
- On FlowSpec export, rustbgpd writes next-hop length 0 in `MP_REACH_NLRI`.
  On receipt, it checks that the field fits in the attribute but ignores
  its contents (RFC 8955 §4, erratum 7654). This discards the address
  carried there by the older "redirect to next hop" draft.
- An IPv6 destination component with a non-zero offset (RFC 8956 §3.1)
  carries no destination prefix for policy, RPKI, or validation purposes:
  the pattern is the address shifted right by the offset, so it names no
  routable prefix, and RFC 8956 §5 counts only an offset-0 destination
  toward validation item (a). The rule remains decoded and retained after
  admission. A received rule with this offset is ineligible for selection when
  cross-RIB validation is enabled.
- Startup-only `[flowspec] validation = "rfc9117"` enables feasibility checks
  against the selected unicast cover and all admitted, retained more-specific
  unicast candidates. The default is `"off"`. Relevant unicast changes trigger
  resumable revalidation, including losing Add-Path changes; infeasible rules
  remain available in the received-peer diagnostic view. Local injection stays
  trusted origination. This adds no FlowSpec forwarding dataplane.
- [RFC 10085 §2.1](https://www.rfc-editor.org/rfc/rfc10085#section-2.1)
  calls for validation by default on received redirect-to-IP rules.
  The global setting above defaults to off. Even in `rfc9117` mode,
  rustbgpd does not compare the redirect target's best-match origin AS
  with the rule's origin AS. It can relay an action that fails that check.
  There is no per-eBGP-session switch for the additional check. The
  [typed action and raw communities](api.md#list-flowspec-routes)
  describe encoding and observation, not target authorization.
- See [ADR-0035](../adr/0035-flowspec.md) and
  [ADR-0135](../adr/0135-flowspec-feasibility.md), which supersedes only its
  deferred feasibility-validation decision.

---

## RFC 7854 — BMP

- BMP exporter (router-initiated). Six of the seven RFC 7854 message types
  are encoded; Route Mirroring (type 6) is not emitted.
- Per-collector TCP client with reconnect/backoff. Initiation messages
  always carry both `sysDescr` (type 1) and `sysName` (type 2) Information
  TLVs (§4.3); an explicit `[bmp] sys_name = ""` falls back to `"rustbgpd"`
  the same way an empty `sys_descr` falls back to `"rustbgpd <version>"`.
- On reconnect, the collector receives Peer Up messages for established
  sessions, then live Adj-RIB-In updates. Unlike RFC 7854 §§3.3 and 5,
  rustbgpd does not replay the existing Adj-RIB-In or send an End-of-RIB
  to mark a completed snapshot for the pre-policy view. The post-policy
  `rib_in_post` view sends a table with per-family End-of-RIB markers. Live
  changes can arrive during the table, so it is not a snapshot. The
  [Loc-RIB view](#rfc-9069--bmp-local-rib-monitoring) also sends a table.
- Periodic Stats Report every 60s. Type 7 counts the BMP pre-policy
  Adj-RIB-In view (§2), not the routes accepted into rustbgpd's `AdjRibIn`.
  It is sent only when the pre-policy count is exact;
  see the RFC 9972 entry below. It is omitted, not approximated by the
  post-policy count, for any other session. Per §4.8, when zero statistics
  are available for a peer on a tick (for example, the RIB stats query
  misses its deadline for an EVPN-only peer or an Add-Path-receive peer
  without rejected-route retention), the report is omitted and counted under
  `bmp_source_drops_total{reason="no_stats_available"}`.
- Coordinated Termination on daemon shutdown.
- RFC 9736 (Peer Up message namespace) is satisfied by construction: Peer
  Up stays message type 3, the ordinary Peer Up carries no Information
  TLVs, and the RFC 9069 Loc-RIB Peer Up carries only the VRF/Table Name
  TLV (type 3), which keeps that value in the new Peer Up registry; no
  Initiation-only TLV type is emitted in a Peer Up (`encode_peer_up` /
  `encode_loc_rib_peer_up` in `crates/bmp/src/codec.rs`).
- Raw UPDATE PDU capture via `Bytes` refcount clone (zero overhead when
  unconfigured).
- Per-collector view selection: `monitor = ["rib_in_pre", "rib_in_post",
  "rib_out_post", "loc_rib"]` (default `["rib_in_pre"]`). The full
  monitoring trio (7854 + 8671 + 9069) ships on one exporter; M81
  receipt.
- See ADR-0041 and ADR-0097.

---

## RFC 8671 — BMP Adj-RIB-Out Monitoring

- The post-policy Adj-RIB-Out view copies the exact UPDATE after transport
  stamping (ORIGINATOR_ID/CLUSTER_LIST, GShut, LLGR §4.6) when the writer
  accepts it. Unlike the transmitted view in §5.1, this can include queued
  UPDATEs and ordinary End-of-RIB markers that never reach the socket. An
  explicit outbound replay waits for its terminal markers to be written.
- O-flag 0x10 on Route Monitoring; L=post-policy under O=1; peer
  identity stays the remote peer's; PeerUp/Down/Stats remain O=0.
- Stats types 15 and 17 (post-policy Adj-RIB-Out counts) from one
  batched AdjRibOut query per stats tick; unavailable counts are
  omitted, never a false zero.
- Live-only (no rib-out table dump): AdjRibOut stores routes
  pre-transport-stamping, so a synthesized dump would not be
  byte-faithful. Pre-policy rib-out deliberately skipped.
- Saturation semantics: an UPDATE that the BGP writer cannot enqueue is
  not mirrored. A full BMP queue can delay the first Peer Up while BGP
  continues. Collectors cannot tell from that Peer Up that they missed
  earlier updates. If the session ends first they see neither Peer Up
  nor Peer Down. Once Peer Up is queued, losing a route mirror to a full
  queue triggers a synthetic Peer Down (reason 2, FSM code 0) and Peer Up
  before monitoring resumes. Those Peer Down bytes also describe a local
  close without a NOTIFICATION. Discard the old view, but check BGP session
  history before counting a flap: the BGP session can stay Established
  throughout the repair. `bmp_source_drops_total` counts source losses;
  `bmp_stream_diverged` stays at 1 while Peer Up or a reset is pending.
- See ADR-0097 (Decisions 1, 3 incl. the saturation amendment).

---

## RFC 9069 — BMP Local RIB Monitoring

- Loc-RIB Route Monitoring synthesized at the RIB recompute commit
  seams (`crates/rib/src/bmp_sync.rs`); announcement PDUs rebuild
  MP_REACH the same way the MRT exporter does.
- Each live best-route change can produce a separate message. There is
  no compression interval or throttling as recommended by §5.4.2.
- Emulated instance peer (§§4.1–4.2, 5.1–5.2): peer type 3, peer flags forced to
  zero (its own registry — never V, even for v6), fabricated sent-OPEN
  advertising MP for the streamed families, four-octet AS numbers, Extended
  Message and IPv6 next hops for IPv4 unicast and VPNv4. It does not advertise
  Multiple Labels. VRF/Table Name `"global"`, Peer Down reason 6, stats types 8/10.
- V1 family scope: IPv4/IPv6 unicast + VPNv4/VPNv6; the fabricated OPEN
  only promises families that actually stream.
- Collector-connect table sync: chunked non-blocking dump (256-message
  chunks drained by a per-collector forwarder task with a send
  timeout) → one End-of-RIB per family → live. Dump/live overlap is the
  standard BMP initial-sync race, accepted.
- See ADR-0097 (Decisions 1, 2).

---

## RFC 9972 — Advanced BMP Statistics Types

- The periodic peer Stats Report emits the selected
  [RFC 9972 statistics types](https://www.rfc-editor.org/rfc/rfc9972.html#section-8):
  pre-policy Adj-RIB-In types 18/19, post-policy Adj-RIB-In family gauges
  21/23 and the global type 20 where exact, inbound policy-rejection type 22,
  and RPKI Invalid/Valid/NotFound types
  35/36/37.
- The family-qualified rows (types 21/23) cover negotiated IPv4/IPv6
  unicast and are omitted under effective unicast Add-Path receive. Global
  type 20 is emitted only when every negotiated family is IPv4/IPv6 unicast and
  effective unicast Add-Path receive is inactive; otherwise it is omitted
  rather than undercounting routes from other families. Type 22 requires
  authoritative reject retention; types 35/36/37 require an authoritative
  VRP table. Unavailable observations are omitted rather than reported as zero.
- Pre-policy type 19 is accepted routes plus retained rejections other than
  RFC 7606 treat-as-withdraw. It requires authoritative reject retention, no
  max-prefix `Block` withholding since the session reset, and no unicast
  Add-Path receive. An RFC 7313 refresh sweeps unreplayed rejections with the
  accepted routes, so the count stays exact across it. Global type 18, and RFC 7854 type 7 with the same value
  as §5 recommends, also require that no family other than IPv4/IPv6 unicast
  is negotiated, because denied routes of other families are not retained.
- See the [BMP configuration contract](configuration.md#bmp) for
  the emission conditions and the [M81 interop entry](../interop.md) for the
  collector checks. Other RFC 9972 statistics types are outside this emitted set.

---

## draft-ietf-grow-bmp-tlv-21 — BMPv4 TLV framing (pre-IANA)

- Per-collector `version = 3 | 4`, default 3; v3 output byte-identical
  to prior releases (golden-bytes pinned).
- v4: common-header version 4 on every message; Route Monitoring wraps
  the UPDATE in the mandatory BGP Message TLV (type 4, index 0, §5.2);
  Stats Reports wrap in the Stats TLV (code 1, §5.4); the
  TLV-provisioned message types change only their version byte.
- Indexed-TLV (§4.3: 2-byte index after length, excluded from the
  length value, G-bit) and Group TLV (type 1) encoding infrastructure.
- All draft code points live in `crates/bmp/src/tlv.rs` with a renumber
  note — an IANA renumber at RFC publication is a single-file change.
  The draft's Appendix A contradicts its normative §5.2.1 on the Group
  TLV type; we follow the normative text.
- See ADR-0097 (Decision 4).

---

## draft-ietf-grow-bmp-path-marking-tlv-05 — Path Marking (pre-IANA)

- Temporarily unavailable: path-marking-05 self-assigns RM TLV type 5,
  while tlv-21 assigns type 5 to Sequence Number. No ambiguous type-5
  Path Marking is emitted; emission remains pending a non-colliding assignment.
- Status bits limited to what an RR can attest: Best + Stale (from the
  GR/LLGR machinery). FIB/damping/filter bits are never fabricated.
- Reason Code (§3.2) on live unicast announces: re-derived
  best-vs-runner-up through the `best_path_cmp_with_reason` explain
  ladder over the same candidate pool the recompute used; sole
  candidate → no reason; decisive steps without a registered draft code
  are omitted rather than mislabeled. VPN and dump entries carry bits
  only.
- The internal status payload remains available so emission can resume
  without changing the RIB seam once the drafts converge.
- See ADR-0097 (Decision 5).

---

<a id="rfc-8203--admin-shutdown-communication"></a>
## RFC 9003 — Extended Admin Shutdown Communication (obsoletes RFC 8203)

- [RFC 9003 §2](https://www.rfc-editor.org/rfc/rfc9003.html#section-2)
  permits an optional UTF-8 reason with Cease subcode 2 (Administrative
  Shutdown) or 4 (Administrative Reset). The gRPC `DisableNeighbor` and
  `ResetNeighbor` reasons reach the NOTIFICATION data field through transport.
- The sender deliberately retains a 128-octet interoperability cap, truncating
  at a UTF-8 character boundary. This follows the recommendation for peers
  whose extended support is unknown in
  [§3](https://www.rfc-editor.org/rfc/rfc9003.html#section-3); the receiver
  accepts the full 255-octet RFC 9003 limit. The send cap is not the RFC's
  maximum receive length.
- A disable (`DisableNeighbor` or `admin_down`) sends Administrative Shutdown
  (6/2) with any shutdown communication. Removing a neighbor sends Peer
  De-configured (6/3) without text, as [RFC 4486 §4](https://www.rfc-editor.org/rfc/rfc4486.html#section-4)
  recommends. With the RFC 8538 N bit, rustbgpd wraps either reason in
  [Hard Reset](https://www.rfc-editor.org/rfc/rfc8538.html#section-5) (6/9)
  so neither side retains stale routes.
- An ordinary static neighbor rebuild sends Other Configuration Change
  (6/6). Daemon shutdown and a dynamic member's reconnect for a peer-group
  change still send Administrative Shutdown (6/2). The latter carries the
  text `peer-group configuration change`. These stops omit the Hard Reset
  so both sides may retain routes across the reconnect.
- Receive-side extraction handles both direct administrative subcodes and
  one [RFC 8538 Hard Reset envelope](https://www.rfc-editor.org/rfc/rfc8538.html#section-3.1)
  encapsulating either subcode. Other inner errors, nested envelopes, and
  malformed shutdown strings are not interpreted as a shutdown reason.

---

## RFC 5880–5883 — BFD for BGP sessions

- The daemon uses asynchronous mode. Without authentication, it requires
  the 24-byte Control format. On recovery the diagnostic returns to
  `None`; a previous failure does not remain the current diagnostic.
- Single-hop bootstrap matches the configured source address, plus the
  interface for scoped link-local peers. It does not support RFC 5881 §6
  point-to-point bootstrap from an arbitrary source on the link.
- Multihop bootstrap selects one session per remote address. It does not
  distinguish sessions to that address by local destination. A nonzero
  Your Discriminator identifies an established session.
- A change of state or learned discriminator prompts an extra Control
  packet unless the peer has requested silence or a local Poll sequence
  is pending or active. A received Poll always gets one immediate Final
  with Poll clear (RFC 5880 §§6.5, 6.8.7).
- A change in advertised Desired Min TX starts a Poll sequence, including
  the return to the one-second floor on leaving Up. Only scheduled packets
  carry Poll. A Final received before the first such packet cannot end
  the sequence. Local administrative removal sends `AdminDown` and retires
  the session rather than negotiating another interval.
- After a Final, rustbgpd waits for an accepted packet with F clear or a
  detection timeout. A periodic packet can arrive between two Finals for
  the same sequence, so rustbgpd also waits two seconds from the last
  successful Poll transmission before starting another sequence (RFC 5880
  §6.8.3, options 2 and 3). This allows one second each way, including peer
  processing. BFD has no sequence ID to distinguish later replies. Neither
  check delays periodic packets or retransmissions of an active Poll.
- Demand mode is not implemented. rustbgpd sends D clear and ignores a peer's D
  bit, so it answers Polls but a peer's Demand mode alone does not stop periodic
  Control packets while Up as RFC 5880 §6.8.6 requires. Echo RX is advertised
  as zero and no Echo packets are sent.
- The `strict` BFD attachment is local pre-connect gating, not
  `draft-ietf-idr-bgp-bfd-strict-mode-19`. That draft negotiates BGP Capability
  74 in OPEN (§6) and requires that BFD hold-down not prevent BGP from
  establishing a connection (§10). rustbgpd advertises no Capability 74, has no
  strict-mode negotiation, and withholds or closes BGP locally when BFD does not
  permit it.
- Multihop BFD does not adapt its transmit rate to local send failures.
  Leaving Up raises Desired Min TX to at least one second, so a session
  failure slows fast profiles but does not slow profiles already at or
  above one second. Do not rely on this for congestion control (RFC 5880
  §7). Provision capacity for the configured packet rates in both directions
  to avoid congestion and false failure detection (RFC 5883 §2).
- When the peer lowers Required Min RX, the new transmit interval counts
  from the last successful send, including a Final. If the next packet is
  already due, rustbgpd sends it promptly (RFC 5880 §6.8.3).
- Single-hop and multihop BFD request DSCP CS6 (network control) over
  IPv4 and IPv6. If the system refuses the marking, BFD logs at debug
  level and continues with the system default.
- Single-hop sessions in the same address family share one UDP source
  port in the required range of 49152–65535, which stays fixed for the
  life of each session. RFC 5881 §4 recommends, but does not require,
  a unique port per session.

---

## RFC 9384 — BFD Down Cease subcode

- A BFD-driven teardown sends NOTIFICATION Cease (6) with subcode 10 — BFD
  Down — in place of the Administrative Shutdown (subcode 2) rustbgpd
  previously reused for this cause. The data field is empty: RFC 9384
  defines no reason string for the subcode, so the RFC 9003 shutdown
  communication is neither attached on send nor extracted on receipt.
- **Level-triggered coupling.** `PeerManager` reads the latest coalesced state
  for a neighbor, not every transition. If Down→Init→Up completes before the
  manager dequeues the Down, the live event stream still records the Down and
  Init transitions and `bfd_session_flaps_total` still increments, but BGP is
  not reset and retained routes are not purged. A same-revision level re-report
  (ack) or a transition to Init alone cannot erase an unhandled loss; Up or
  remote `AdminDown` resolves it.
- **When the daemon sends it.** An Up→Down failure tears down BGP unless the
  loss is superseded by Up before the manager dequeues it (see **Level-triggered
  coupling** above). A repeated Down report for an unchanged session is not a
  new failure, and neither is an Up packet that arrives after the peer's
  AdminDown.
  In strict mode, a timeout from Init also tears down BGP, even if BFD
  never reached Up. Switching a live strict neighbor to another configured
  BFD profile can send the same Cease: the replacement BFD session starts
  Down and must permit BGP again. If remote AdminDown ends and BFD enters
  Init, a BGP handshake closes with this Cease but an already established
  BGP session stays up.
- The [TLA+ BFD model](../../formal/bfd/README.md) checks what two ends of
  a session report under loss, timer changes, restarts and shutdowns.
- **Handshake states, not just Established.** BFD Down in OpenSent or
  OpenConfirm also sends the typed Cease, and uniquely among failed
  handshakes it emits `SessionDown` so the shared transport teardown path
  clears cached notification state (§8 above). In Connect and Active there
  is no peer to notify, so the session goes silently to Idle. The
  NOTIFICATION is cached before `SessionDown` is dispatched, so BMP Peer
  Down and the operator event history both carry the BFD reason.
- **RFC 8538 interaction.** When the peer negotiated the Notification GR
  N-bit, transport rewrites the outgoing NOTIFICATION as Cease/9 (Hard
  Reset, RFC 8538 §§3.1 and 5) whose data field encapsulates the Cease code and the
  BFD Down subcode. The reason survives the envelope, and the Hard Reset
  correctly bypasses the receiver's Notification GR handling: a link BFD has
  declared dead must not leave the peer holding our routes as stale. The
  encapsulated tuple is not an administrative one, so no shutdown
  communication is read out of it either.
- **A BFD failure ends route retention.** A BFD failure that tears down BGP
  makes an Established session withdraw the peer's routes without GR or LLGR
  retention. For a static neighbor, rustbgpd also
  removes routes that Graceful Restart or LLGR already keeps from its previous
  session. RFC 5882 §4.3.2 says that "it would be best to avoid aborting any
  Graceful Restart taking place, if possible" when BFD shares fate with the
  control plane on either system, that is, when either side clears the C bit.
  rustbgpd always clears it and does not use the received one, yet ends
  retention on purpose: the failed path may be the one those routes point to.
  RFC 4724 §4.2 permits that: a speaker that determines, for example through
  BFD, that its peer's forwarding state is not viable "MAY delete all the
  stale routes from the peer that it is retaining".
  The cost is that a neighbor whose BFD stops with its BGP process loses its
  routes during the restart. A remote AdminDown does not count as a failure.
- **Operator impact:** automation that classified BFD-driven teardowns by
  Cease subcode 2 must re-classify. From v0.67.0 the observed subcode is 10,
  or 9 wrapping it when Notification GR was negotiated.

---

## RFC 9687 — Send Hold Timer

- With `send_hold_time` enabled, the session's per-peer writer task must
  complete each `write_all + flush` within that interval. Partial progress does
  not restart the deadline. Setting it to zero leaves a separate
  [queue admission deadline](operations.md#slow-peers-detection-and-isolation).
- **Detection shape (documented deviation from §4.3's letter):** the
  RFC models a free-running timer restarted on every sent message; we
  run a per-write deadline that only ticks while a write is pending.
  A write that stops progressing can therefore time out even with
  a negotiated HoldTime of zero. The send hold timer does not detect an
  idle, unreachable peer; [TCP keepalive](#hold-time-floor) handles that
  case when HoldTime is zero.
- **Expiry actions (§4.3, Event 29 §4.2):** teardown reuses the
  TCP-failure path — session down, TCP close, `ConnectRetryCounter`
  increment, transition to Idle — **without** sending a NOTIFICATION.
  §4.3 makes the NOTIFICATION optional ("if … doing so will not delay"
  the teardown); the socket is by definition not draining, and a
  canceled `write_all` may have left a partial PDU on the wire, so
  injecting one could corrupt framing. FRR/OpenBGPd attempt a
  best-effort code-8 NOTIFICATION here; we deliberately do not.
- **Local reporting (§4.3 required log, §5/§9 error code):** `warn` log
  with peer + duration, `bgp_send_hold_expirations_total{peer}`
  counter, an operator event-history record carrying error code 8 /
  subcode 0 ("Send Hold Timer Expired"), and a BMP Peer Down reason 2
  (local close, no NOTIFICATION) with FSM event code 29
  (`SendHoldTimer_Expires`). `NotificationCode::SendHoldTimerExpired`
  (8) decodes/logs if a peer ever sends it to us.
  If the writer reports expiry after the session has already ended, the
  counter still advances. That late report does not change the recorded
  cause or end a new session.
- **Default (§6):** enabled by default at
  `max(480, 2 × configured hold_time)` seconds. §6 recommends
  max(8 min, 2 × *negotiated* hold time); the negotiated value is
  unknowable at config time but never exceeds the configured one, so
  the derived default is always ≥ the RFC's recommendation and always
  satisfies the §4.4 `SendHoldTime > HoldTime` MUST. Precedent: FRR
  uses 2 × hold time (not configurable); OpenBGPd uses
  max(negotiated hold time, 90 s) (not configurable). Per-neighbor +
  peer-group `send_hold_time` knob (§6 MAY); 0 disables; non-zero
  values ≤ the effective hold time are rejected at config load (§4.4).
  Also settable over gRPC (`AddNeighbor` / `PeerGroupDefinition`, same
  validation) and via
  `rbgp neighbor <addr> add --remote-asn <asn> --send-hold-time <seconds>`.

---

## RFC 7432 — EVPN (Phase 1: Route Reflector + Phase 2: Bidirectional VTEP + Phase 3: Multi-homing + Phase 4: IRB foundation)

- AFI 25 (L2VPN) / SAFI 70 (EVPN). Enum variants added to `Afi` and
  `Safi`; capability negotiation works automatically.
- The wire codec handles the four route types in RFC 7432 §7, Type 5
  from RFC 9136 and [Type 6 from RFC 9251](#type-6-smet-reflection):
  - **Type 1 EAD** (per-ES when `ethernet_tag == MAX_ET (0xFFFFFFFF)`,
    per-EVI otherwise). Distinct `EvpnRouteKey` variants prevent
    semantic collapse. An all-zero ESI is accepted: a single-homed VPWS
    per-EVI Ethernet A-D route carries ESI 0 (RFC 8214 §4), and RFC 7432
    §8.2.1 does not prohibit it on a per-ES route.
  - **Type 2 MAC/IP Advertisement.** IP Addr Length is in **bits**
    (0 / 32 / 128). Label2 is optional — either 0 or 3 trailing bytes
    after the primary label. A MAC Address Length of 0 is RFC 7606
    treat-as-withdraw (RFC 9135 §9.1.1), not a session reset. The MAC
    Address Length is part of the route key (RFC 7432 §7.2), so such a
    route is dropped rather than keyed as the 48-bit route for the same
    MAC: it never removes that route and is never reflected.
  - **Type 3 IMET.** IP length is in bits (32 / 128).
  - **Type 4 ES.** IP length in bits. An announcement with an all-zero
    ESI is treat-as-withdraw (RFC 7432 §8.1.1: an ES route names a
    multihomed segment, whose ESI is non-zero); a withdrawal still decodes.
  - **Type 5 IP Prefix (RFC 9136).** Fixed total length disambiguates
    IPv4 (34 bytes) from IPv6 (58 bytes) — prefix-length byte alone
    cannot distinguish since 32 is valid for both. An announcement with
    both a non-zero ESI and a non-zero GW IP is treat-as-withdraw
    (RFC 9136 §3.2). So is an announcement whose ESI, GW IP, Router's MAC
    and label are all zero (also RFC 9136 §3.2). The Router's MAC is the
    EVPN Router's MAC Extended Community (RFC 9135 §8.1); absent or
    all-zero counts as zero. The label is the raw 3-octet field, so any
    non-zero MPLS label or VNI keeps the route. An announcement whose
    Router's MAC is multicast or broadcast is treat-as-withdraw whatever
    its ESI, GW IP and label (RFC 9136 Table 1 note: "The route MUST be
    treat as withdraw in case of an invalid MAC address"). Only the first
    Router's MAC counts (RFC 9135 §8.1). Type 2 routes are not checked:
    the note covers Type 5 only, and RFC 9135 sets no such rule.
- Route Distinguisher (RFC 4364) displays as `<asn16>:<u32>` (Type 0),
  `<ipv4>:<u16>` (Type 1), `<asn32>:<u16>` (Type 2). Unknown RD types
  fall back to hex.
- `EvpnRoute` carries full wire payload (for reflection); `EvpnRouteKey`
  is the hashable identity used as RIB key.
- **Best-path §15.1:** The stale tier runs first. A route this speaker holds
  LLGR-stale or that carries `LLGR_STALE` is least preferred; ordinary
  GR-stale routes keep normal rank. Type 2 routes then run a MAC Mobility
  head (sticky preserved against displacement by non-sticky; higher sequence
  wins) before the standard BGP preference chain. Absence of the MAC Mobility
  community → `(sticky=false, seq=0)` per §7.7.
- **Route reflection:** RFC 4456 split horizon uses the **source peer**,
  not the route's next hop. On an AS_PATH, originator or cluster loop,
  rustbgpd treats the incoming announcements as withdrawals **from**
  that peer. It selects again and sends affected peers the replacement
  or a withdrawal. It does not send the withdrawal back to the sender
  as a loop response.
- **Best-path tie-break:** the EVPN best-path chain runs the least-preferred
  stale tier (see Stale Ranking Placement above), then the Type 2 MAC
  Mobility head, then the same ordering as the unicast decision process:
  LOCAL_PREF → AS_PATH length → ORIGIN → MED → eBGP over iBGP → lowest
  effective BGP Identifier → shortest CLUSTER_LIST → lowest peer address,
  then the stable peer handle for two live handles of one endpoint, so a
  reflector with multiple equal-AS paths converges deterministically. The
  identifier step compares
  ORIGINATOR_ID when present and otherwise the advertising peer's BGP
  Identifier (RFC 4456 §9), the same substitution the unicast, VPN,
  labeled-unicast, FlowSpec, BGP-LS, and RT-Constrain chains apply (see
  the RFC 4271 §9.1.2.2 notes under Milestone 1). Every family uses this
  order, and every family ranks a locally originated route ahead of
  every received route at the identifier step: a locally originated VTEP
  route carries an injection placeholder, not a BGP Identifier.
- **Initial dump on session up:** a new iBGP EVPN peer receives selected
  Loc-RIB routes that pass reflection and export checks, not every path in
  Adj-RIB-In. End-of-RIB follows the dump for that family.
- **Enhanced Route Refresh** (RFC 7313): at BoRR the receiver records live
  EVPN keys, excluding GR- and LLGR-stale paths. It sweeps recorded keys
  not re-advertised by EoRR.
- **Max-prefix accounting:** EVPN keys count toward the aggregate
  `max_prefixes` alongside unicast prefixes. With the default `shutdown`
  action, exceeding that limit triggers Cease/1. Set `max_prefixes_l2vpn_evpn`
  for a separate EVPN limit.
- **Policy context:** EVPN routes expose attributes, communities, RTs,
  and route type to import and export policy. Type 5 supplies its actual
  IP prefix in `RouteContext`; Types 1–4 use `prefix: None`, so prefix
  predicates do not match them, including a `0.0.0.0/0` prefix-list clause.
  Use RT, community, or EVPN route-type predicates for those routes.
- **Route-target retention:** the reflector does not require a received
  route's RTs to match a local VNI or VRF. A reflector with no local EVPN
  instances retains eligible routes and reflects selected paths, subject
  to policy and normal export checks. RT matching for local dataplane
  import is a separate operation; no `retain route-target all` knob is needed.
- **Next-hop preservation:** EVPN export preserves the VTEP next hop,
  including over eBGP. Configuration validation rejects an export policy
  that can set the next hop to `self` or an explicit address on an EVPN
  route. The received label or VNI is valid at the original next hop.
- **GR / LLGR stale handling** (RFC 4724 + RFC 9494, Gate 2): EVPN
  routes participate in the stale-route pipeline alongside unicast
  and FlowSpec. On `PeerGracefulRestart`, `mark_stale_evpn((L2Vpn,
  Evpn))` flags routes; on GR timer expiry with LLGR-negotiated,
  `promote_to_llgr_stale_evpn` injects `COMMUNITY_LLGR_STALE` via
  `Arc::make_mut` and records the route key in
  `evpn_llgr_stale_local_tags` so `clear_stale_evpn` /
  `clear_llgr_stale_evpn` on EoR later strip only the
  locally-injected communities (peer-originated ones are preserved).
  Routes carrying `COMMUNITY_NO_LLGR` are dropped on GR expiry rather
  than promoted, per RFC 9494 §4.2. Enhanced Route Refresh (RFC 7313)
  tracks unreplaced EVPN keys in `refresh_stale_evpn` and withdraws
  them on BoRR/EoRR completion.
- **Type 2 MAC/IP Advertisement interop**: validated end-to-end
  against FRR 10.7.1 via the M30 containerlab suite
  (`tests/interop/m30-evpn-type2-frr.clab.yml`). Real kernel VXLAN +
  bridge per VTEP; MAC injection on one VTEP via `bridge fdb add`
  propagates through the rustbgpd RR to the second VTEP and appears
  in its EVPN MAC table. Assertions cover RFC 4456 `ORIGINATOR_ID`
  + `CLUSTER_LIST`, next-hop preservation (VTEP loopback, not RR),
  VXLAN encap community surfaced through gRPC, and withdrawal
  propagation on FDB delete.
- **MAC Mobility + sticky-MAC preservation interop** (RFC 7432 §15.1,
  §7.7): validated via the M31 4-node harness
  (`tests/interop/m31-evpn-mac-mobility-frr.clab.yml`). MAC moved
  between two originating VTEPs through the RR increments the
  Mobility sequence on the reflected Type 2 and flips the observing
  VTEP's best path. Sticky MAC on the first VTEP is not displaced by
  a non-sticky advertisement from the second VTEP.
- **Scale validation** (Gate 5, M33, 2026-04-24): the RR sustains
  50,000 Type 2 MAC/IP routes reflected from two originating peers
  to a third observer, followed by 60 s of 1,000 rps withdraw +
  re-advertise churn, with no route loss and no session flap. The
  load generator is the in-tree `bench/evpn-load` crate, built
  directly on `rustbgpd-wire` — no third-party daemon sits in the
  measurement path. See `tests/interop/m33-evpn-scale.clab.yml`
  and `docs/benchmarks.md` § "EVPN RR Scale (M33)".
- **Controller-driven injection** (Gate 6, 2026-04-24): Type 2
  MAC/IP and Type 3 IMET routes can be injected via gRPC
  (`InjectionService::AddEvpnRoute`) and withdrawn via
  `DeleteEvpnRoute`. The service accepts display-form RDs
  (`65000:100`, `10.0.0.1:100`, `4200000000:100`), parses MAC
  addresses and host IPs, and assembles an `EvpnRibRoute` with
  `RouteOrigin::Local` that flows through the same reflection
  pipeline as iBGP-learned routes. `rbgp evpn add-mac-ip /
  add-imet / delete-mac-ip / delete-imet` CLI subcommands cover
  the operator-facing surface. Type 5 IP-Prefix injection was
  deferred at this gate pending use-case signal; it shipped later
  (v0.25.0, M45). Native Type 1/4 multi-homing
  origination ships through `[[ethernet_segments]]`; controller
  injection for those route types is not exposed.
- **Multi-homing Type 1 EAD + Type 4 ES reflection interop** (RFC 7432 §8):
  validated via the M32 4-node harness
  (`tests/interop/m32-evpn-multihome-frr.clab.yml`). Two FRR VTEPs
  share an Ethernet Segment on a bond ES interface (same `es-id` +
  `es-sys-mac` → identical 10-byte ESI); both originate Type 4 ES
  + Type 1 EAD-per-EVI routes that the rustbgpd RR reflects to a
  third observing VTEP. Gated assertions cover that both ESI-sharing
  peers' Type 1 EAD + Type 4 ES routes reach the observer with
  correct `ORIGINATOR_ID` + `CLUSTER_LIST` and that gRPC
  `ListBestEvpnRoutes` surfaces both Route Type 1 and Route Type 4
  entries. DF election itself runs on the VTEPs; the RR is
  path-transparent.
- See ADR-0050.

### Phase 2: Bidirectional VTEP (Gates 7a, 7b, 7b+1)

- **Gate 7a (v0.13.0, ADR-0052):** declarative local-VTEP domain in
  `crates/evpn` — `EvpnInstanceTable` + `[[evpn_instances]]` TOML
  schema + read-only `EvpnService.ListEvpnInstances`. Empty by
  default; RR-only deployments unchanged.
- **Gate 7b (v0.14.0, ADR-0054):** Linux kernel reconciliation in
  the new `crates/evpn-linux` crate. The `ReconcileActor<D: Dataplane>`
  consumes a `tokio::sync::watch<Arc<DataplaneIntent>>` from a
  daemon-side projection of the RIB's best-path Type 2 routes, and
  programs/withdraws remote-MAC FDB entries via rtnetlink (single
  combined-flag `RTM_NEWNEIGH` with `NTF_SELF | NTF_MASTER |
  NTF_EXT_LEARNED` and `NUD_NOARP | NUD_PERMANENT`). Foreign-entry
  preservation is structural — the delete pass iterates `OwnedSet`
  (rustbgpd-programmed keys), never the kernel snapshot, so
  kernel-learned local MACs and operator-static FDB entries cannot
  be deleted by the algorithm.
- **Gate 7b+1 (v0.15.0, ADR-0055):** local-MAC origination
  closes the upward flow. New `crates/evpn/src/origination.rs` ships
  the pure deterministic `LocalMacOriginator` state machine encoding
  RFC 7432 §15.1 sequence rules: first-Learned-no-contender ⇒ seq=0
  with no extcomm; first-Learned-vs-contender at R ⇒ R+1 with
  extcomm; remote announces M ≥ N ⇒ bump to `max(M, N) + 1`;
  aged-then-relearn preserves the seq ratchet so a stale peer never
  wins contention. Local-port move on a previously-advertised MAC
  bumps the seq AND wakes up the extcomm even without a contender,
  so peers see the bumped seq on the wire (otherwise a later stale
  remote at seq=0 would tie our hidden seq=1). The
  `crates/evpn-linux/src/linux/notify.rs` classifier subscribes to
  `RTNLGRP_NEIGH` (enum group id `3`, **not** the legacy bitmask
  `RTMGRP_NEIGH = 4` — `Socket::add_membership` takes the enum
  value), drops `NTF_EXT_LEARNED` echoes (we programmed those) and
  VXLAN-port ifindexes (those are remote-MAC echoes), and resolves
  bridge-port → VNI via a new `LinkCache::bridge_port_to_vni` map.
  The daemon-side `src/evpn_originator/` actor mirrors the
  dataplane supervisor on the upward flow and emits
  `RibUpdate::InjectEvpn` / `WithdrawEvpn`. Self-NH routes are
  filtered before reaching the state machine via the existing
  `project_evpn_routes`, so the originator never sees its own
  re-Inject as a contender.
- **Type 3 IMET origination per L2VNI (Gate 7b+1):** `src/evpn_imet.rs`
  emits one Type 3 per `EvpnInstance` at startup, withdrawn at
  coordinated-shutdown. Lifecycle is decoupled from kernel
  Ready/NotReady — IMET expresses BGP-level VNI membership, not
  data-plane programmability. Carries the **PMSI Tunnel attribute**
  (RFC 6514 §5, path attribute type 22) for ingress replication.
- **PMSI Tunnel codec (RFC 6514 §5):** unassigned types are rejected.
  Assigned types without a dedicated variant and experimental types
  survive as `PmsiTunnelType::Other`. Type 0 requires an empty identifier
  and type 6 requires an IPv4 or IPv6 address. RSVP-TE, mLDP and PIM
  identifiers pass through as opaque bytes, even if incomplete.
  Wire layout: flags(1) | type(1) | label(3) | tunnel id(variable).
  The `for_evpn_ingress_replication(vni, ip)` constructor encodes
  the label field as the **raw 24-bit VNI per RFC 8365 §5.1.3** —
  RFC 8365 redefines the field semantics for EVPN-VXLAN so the full
  24 bits are the VNI, **not** the MPLS-style high-20-bits shift.
  Matches FRR/Cumulus on the wire and stays consistent with
  `EvpnMacIp.label1`. Tunnel identifier carries the originator IP.
- **Coordinated shutdown ordering (Gate 7b+1):** the daemon drains
  the EVPN originator (emits Type 2 Withdraws) and withdraws the
  IMET keys **before** sending `PeerManagerCommand::Shutdown` so
  Type 2 / Type 3 Withdraws ride still-open BGP sessions. The
  dataplane reconciler drains afterward (FDB teardown doesn't need
  active BGP).
- **Bidirectional VTEP interop (M37):** first validated end-to-end
  against Linux 6.17 + FRR 10.3.1 via
  `tests/interop/m37-evpn-local-origination.clab.yml`; the topology now
  pins FRR 10.7.1, and the hosted gate below runs it against that
  version. rustbgpd as
  VTEP originator, FRR as consumer. 4/4 PASS: Type 3 IMET originated
  at startup, Type 2 originated within ~3 s of `bridge fdb add`,
  Type 2 withdrawn within ~3 s of `bridge fdb del`, Type 3 IMET
  drained on shutdown. Gated in hosted `kernel-dataplane` CI
  alongside the Gate 7b downward path (M36).
- **Closed after v0.16.0 (v0.17.0 follow-ups):** `advertise_svi_mac`
  consumption (origination of the bridge's own MAC on
  instance-Ready via `InstanceDataplaneStatus.bridge_mac`),
  `sticky_macs` config schema (ADR-0056 — listed MACs originated
  with the RFC 7432 §15.2 sticky bit), sub-second mobility
  convergence (Gate 7c — EVPN-keyed `EvpnRouteEvent` broadcast in
  `crates/rib`; the 5 s poll stays as `Lagged` / cold-start
  backstop), and MAC-with-IP Type 2 origination via ARP/ND
  suppression (Gate 7b+2 — `AF_INET` / `AF_INET6` classifier in
  `crates/evpn-linux`, `LocalMacIpOriginator` in `crates/evpn`,
  daemon correlation under the FRR-style replace model per
  RFC 9135 §7.2.3 in `src/evpn_originator/`. Operator
  prerequisite: bridge `neigh_suppress on`).
- **Partially shipped (tracked in ADR-0055 §9 +
  `docs/how-to/evpn-alpha-soak.md`):** RFC 7432 §15.1 duplicate-MAC M/N
  detection defaults to M=180 s / N=5 and can opt into local-origin
  `suppress_local` recovery. Remote-route processing and dataplane
  loop-protection remain deferred.

### Phase 3: Multi-homing foundation (Gate 8, ADR-0057)

- **Gate 8 (v0.17.0, ADR-0057):** observable DF election +
  Type 1/4 origination. New `crates/evpn/src/segment.rs` carries
  the `EthernetSegment` domain type (ESI, member VNIs, DF
  preference, algorithm, originator IP). New
  `crates/evpn/src/df_election.rs` ships the pure
  `(state, event) → roles` state machine — RFC 7432 §8.5 service
  carving (sort candidates by originator IP ascending; `vni mod n`
  picks the slot) plus RFC 8584 §2.2 algorithm negotiation (a
  non-default algorithm runs only when every Type 4 route in the
  segment advertises it; if even a single Type 4 advertisement is
  received without the locally configured DF Alg, the RFC 7432 default
  `DefaultModulo` MUST be used — the algorithm id is not a tiebreak).
  RFC 8584 §2.2 says "DF Alg and capability" there. rustbgpd compares only the
  algorithm: of the received capability bits it reads Don't Preempt and
  ignores the others, so a peer with the same algorithm and other
  capabilities does not cause the fallback. New
  `crates/evpn/src/origination_es.rs` ships three deterministic
  Type 1/4 originators: `LocalEsOriginator` (Type 4 ES),
  `LocalEadPerEsOriginator` (Type 1 EAD-per-ES with MAX_ET
  marker), `LocalEadPerEviOriginator` (Type 1 EAD-per-EVI,
  role-aware via `on_vni_role_changed`). Daemon orchestrator at
  `src/evpn_segment.rs` subscribes to the EVPN best-path
  broadcast (Gate 7c), re-runs election on every Type 4 event,
  and updates the Prometheus surface
  (`evpn_df_role{esi,vni,role}` gauge,
  `evpn_df_role_changes_total{esi,vni}` counter). When one originator
  advertises a segment under several RDs, the route with the lowest RD
  supplies its DF candidate, so election does not depend on RIB iteration
  order.
- **Initial DF wait (RFC 7432 §8.5, RFC 8584 §2.1):** daemon startup,
  a newly added segment, and undrain/link recovery hold every local member
  `NonDf` for three seconds. Before awaiting route publication, the actor
  publishes the desired BUM suppression and bound single-active AC blocking.
  Linux reconciliation applies this asynchronously to configured, resolvable
  ports when the corresponding enforcement is enabled; publication is not a
  kernel acknowledgement.
  During daemon boot the wait also requires an established L2VPN/EVPN session,
  End-of-RIB from every established EVPN session, and released EVPN GR
  selection deferral, bounded by 30 seconds from actor start. Ordinary
  segments advertise Type 4 and EAD-per-ES during the wait; only RFC 9785
  Don't-Preempt recovery delays those advertisements. Remote Type 4 events
  cannot bypass the wait. Explicit administrative DF changes retain their
  immediate override. The existing `df_recovery_pending` and
  `df_recovery_remaining_ms` fields expose the wait for every algorithm.
  This does not hold kernel ports down before the daemon starts, guarantee
  remote candidates arrive before the boot ceiling, or synchronize timers
  across PEs as RFC 9722 would.
- **Gate 8 scope was observation only; Gate 8b is now alpha and default-on
  with explicit opt-out flags.**
  The follow-up Gate 8b slices add ESI Label / ES-Import RT
  origination, DF-role-aware Type 2 ESI attachment, the
  BUM-suppression kernel primitive behind `apply_bum_enforcement`,
  aliasing projection, and a receive-side EAD-per-ES mass-withdraw
  filter. The 24 h MAC-churn soak passed 2026-05-16
  ([`docs/soaks/soak-gate8b-mac-churn-24h.md`](../soaks/soak-gate8b-mac-churn-24h.md)),
  which unblocks the production-default flip, and the flip landed:
  `apply_bum_enforcement` / `apply_aliasing_ecmp` default to `true`
  since v0.23.0, with explicit `= false` as the documented opt-out.
- **M38 smoke** (`tests/interop/m38-evpn-df-election.clab.yml`):
  2-PE rustbgpd segment, asserts (1) PE1 elected DF, (2) PE2
  elected NonDF, (3) PE2 promotes to DF after PE1 shutdown,
  (4) `evpn_df_role_changes_total` advances on the promotion.

### Phase 4: Symmetric Interface-less IRB end-to-end (Gate 9, ADR-0058)

- **Gate 9 shipped end-to-end in v0.18.0:** `[[evpn_ip_vrfs]]` TOML
  schema (parsed in `src/config/schema.rs` as `EvpnIpVrfConfig`),
  `[[evpn_instances]].ip_vrf` binding, `IpVrf` / `IpVrfTable`
  domain types under `crates/evpn/src/ip_vrf/`, `IpVrfStatus`
  readiness probe (seven ADR-0058 §3 predicates),
  `LinuxDataplane::probe_ip_vrfs` + IP-VRF / L3 VXLAN device
  dumps. Slice 6 PR A (#77) added per-IP-VRF kernel-route
  observation + Type 5 origination via `RibUpdate::InjectEvpn`.
  Slice 6 PR B (#78) added remote Type 5 import + L3 FIB
  programming through the transactional `L3OwnedState` model
  (per-prefix install state + shared kernel-neighbor / L3VXLAN-FDB
  refcount, value-aware drift detection, four-phase apply
  ordering: route-remove → resolution-add → route-add →
  resolution-remove, Router MAC conflict detection,
  foreign-state preservation). PR #79 adds
  `RTNLGRP_IPV4_ROUTE` / `RTNLGRP_IPV6_ROUTE` multicast for
  sub-second tenant `ip addr del` withdraw. `DataplaneReport.ip_vrf_status`
  + `DataplaneReport.ip_vrf_installed_routes` propagate the
  verdict to subscribers; `rbgp evpn vrfs [NAME]` +
  `EvpnService.ListIpVrfs` / `EvpnService.GetIpVrf` gRPC
  surfaces let operators read it without scraping logs.
  **M39 hosted kernel-dataplane CI** validates the
  bidirectional Type 5 path against FRR 10.7.1.
- **Shipped since Gate 9:** auto-derived Route Targets (RFC 8365
  §5.1.2.1 for L2VNI / AS:VNI for L3VNI, v0.25.0, M39b cross-vendor
  smoke) and Type 5 gRPC injection (v0.25.0, M45). Hosted
  kernel-dataplane CI gates M36–M43 incl. M39b.
- **Shipped after Gate 9:** receive-side overlay-index recursion for imported
  Type 5 routes, native GW-IP + ESI overlay-index Type 5 origination
  (ADR-0087). A Type 5 route with an ESI overlay index (RFC 9136 §4.3) is
  reflected but not installed: §4.3 needs the VNI of the Ethernet A-D per EVI
  route, which the receive path does not use. Remaining EVPN work is outside
  the core overlay-index shape: Linux softswitch local-bias
  limits, multihomed VLAN-aware bundle members, locally assigned VNIs, Type 5
  routes with a non-zero Ethernet Tag, and service-provider route families.

---

## RFC 9012 / RFC 8365 — BGP Encapsulation Ext Community + VXLAN-EVPN

- The BGP Encapsulation extended community (Type 0x03, Subtype 0x0C)
  carries 4 reserved bytes followed by a 2-byte Tunnel Type. RFC 9012
  §4.1 (Figure 14) keeps the RFC 5512 layout unchanged — Reserved
  (2 octets), Reserved (2 octets), Tunnel Type (2 octets) — so the
  emitted form is the current standard. See
  [RFC 9012 §4.1](https://www.rfc-editor.org/rfc/rfc9012.html#section-4.1).
  The contrary layout description in the dated
  [ADR-0050](../adr/0050-evpn-route-reflector.md#6-typed-extended-community-accessors)
  is a historical documentation error; the reserved-plus-tunnel-type wire
  encoding did not change.
- Tunnel Type values (IANA BGP Tunnel Encapsulation Attribute Tunnel
  Types): 8 = VXLAN, 9 = NVGRE, 11 = MPLS in GRE.
  `as_bgp_encapsulation()` returns the u16 tunnel type.
- rustbgpd does not yet **negotiate** a preferred encap. VXLAN is
  assumed; non-VXLAN values are passed through untouched.
- **Tunnel Encapsulation (23):** exact Tunnel TLV and sub-TLV framing is
  validated before opaque transit. rustbgpd does not interpret tunnel endpoints
  or select tunnels from that attribute; carriage is not RFC 9012 semantic
  support. The [registry boundary](path-attribute-registry.md#encapsulation-boundary)
  distinguishes it from the Encapsulation Extended Community.
- **Administrative-domain boundary:** rustbgpd originates VXLAN Encapsulation
  ECs and interprets received tunnel types for local EVPN eligibility, while
  retaining the community across eBGP. [RFC 9012 §11](https://www.rfc-editor.org/rfc/rfc9012.html#section-11)
  requires default ingress and egress filtering by speakers that understand
  it. Current behavior is an explicit compatibility exception for the
  [alpha EVPN profile](stability.md) in operator-controlled administrative
  domains: default eBGP filtering and a dedicated same-domain permission
  control are absent. This is a conformance limitation, not an implementation
  of that RFC requirement.
- **Compatibility:** [RFC 8365 §5.1.3](https://www.rfc-editor.org/rfc/rfc8365.html#section-5.1.3)
  requires encapsulation signaling for EVPN overlays but provides no exemption
  from RFC 9012 §11. Removing received communities would also change local
  eligibility: advertising only non-VXLAN types excludes a route from the local
  VXLAN profile, whereas absence uses the statically configured VXLAN fallback.
  A future default-filter change needs explicit same-domain authorization and
  migration guidance; this documented decision preserves current wire behavior
  and route-server transparency.
- **Automatic RT derivation:** L2VNI auto-RT follows RFC 8365 §5.1.2.1;
  L3VNI auto-RT uses AS:VNI. Both reject ASNs above 65535 with a typed
  error. A four-octet-AS RT has only a two-octet local administrator and
  cannot encode an arbitrary three-octet VNI; configure explicit RTs instead.

---

## RFC 9135 / RFC 9136 — Symmetric Interface-less IRB (Gate 9 end-to-end, v0.18.0)

- Type 2 MAC/IP routes with a second MPLS label (Label2) and the
  Router MAC ext community (Type 0x06, Subtype 0x03) are decoded
  and reflected unchanged. The Router MAC ext community accessor
  returns the 6-byte MAC. Slice 6 PR B interprets both: `label2`
  carries the L3VNI on Type 5 origination, and the Router MAC
  drives the kernel L3 neighbor + L3VXLAN FDB rows on remote
  Type 5 import.
- **Gate 9 (ADR-0058)** adopts the RFC 9136 §4.4.1 symmetric
  Interface-less IP-VRF-to-IP-VRF model as the only IRB mode
  rustbgpd supports. Asymmetric IRB (RFC 9135 §4.1) and the
  Interface-ful IP-VRF-to-IP-VRF model (RFC 9136 §4.4.2) are
  explicit non-goals.
- The `[[evpn_ip_vrfs]]` config block declares per-tenant IP-VRF /
  L3VNI state (RD, RTs, VTEP source IP, Router MAC, observed
  Linux VRF + L3 VXLAN device names, VRF table id).
  `[[evpn_instances]]` gains an optional `ip_vrf = "..."` field
  binding an L2VNI to one IP-VRF tenant.
- A pure-logic IP-VRF readiness probe (`rustbgpd-evpn` crate)
  maps a portable kernel snapshot against the configured `IpVrf`
  and returns an `IpVrfStatus` verdict; every failing predicate
  is enumerated.
- **Shipped in v0.18.0:** per-IP-VRF kernel-route observation,
  Type 5 origination via `RibUpdate::InjectEvpn` gated on
  readiness, remote Type 5 import + L3 FIB programming through
  the transactional `L3OwnedState` model with four-phase apply
  ordering, Router MAC conflict detection, sub-second withdraw
  via `RTNLGRP_IPV4_ROUTE` / `RTNLGRP_IPV6_ROUTE` multicast,
  `rbgp evpn vrfs` CLI + `ListIpVrfs`/`GetIpVrf` gRPC,
  M39 hosted smoke against FRR 10.7.1.
- **Shipped after Gate 9:** receive-side overlay-index recursion,
  auto-derived Route Targets per RFC 8365 §5.1.2.1, native GW-IP +
  ESI overlay-index Type 5 origination (ADR-0087). Type 5 routes with an ESI
  overlay index are reflected but not installed. Remaining
  EVPN work is outside the core overlay-index shape: runtime mixed-edit
  tails, Linux softswitch local-bias limits, multihomed VLAN-aware bundle
  members, locally assigned VNIs, Type 5 routes with a non-zero Ethernet Tag,
  and service-provider route families.

---

## Later EVPN standards against the VXLAN/Linux lane

These adjacent EVPN standards affect the reflector, interconnect, or
VXLAN/Linux VTEP roles. Each row separates attribute preservation from
implemented service procedures.

| RFC | Status | Relevance |
|-----|--------|-----------|
| [RFC 9014](https://www.rfc-editor.org/rfc/rfc9014.html) | Not implemented | EVPN overlay interconnect gateway procedures, including overlay-to-MPLS interworking and Interconnect Ethernet Segments, are not implemented. Reflecting supported EVPN routes does not provide a DCI gateway. |
| [RFC 9252](https://www.rfc-editor.org/rfc/rfc9252.html) | Partial: service-aware reflection | Recognized malformed L3/L2 Service framing follows §7 treat-as-withdraw; see the [framing contract](path-attribute-registry.md#srv6-service-framing-within-prefix-sid). Structurally valid routes with no semantically valid applicable SID remain retained but are excluded from selection, Add-Path, ORR, and ECMP; see the [service eligibility contract](path-attribute-registry.md#srv6-service-eligibility). Unchanged-next-hop reflection preserves eligible raw attributes; [transport regressions](../../crates/transport/src/session/tests/outbound_attrs.rs) cover raw receive/export. PE import, service origination, Service TLV updates when the next hop changes, and SRv6 forwarding are not implemented; VPN and EVPN views may show an optional display-only [`reconstructed_sid`](api.md#prefix-sid-inspection-on-vpn-and-evpn-routes) from a single route's transposition, unused by selection. This is not full RFC 9252 service support. |
| [RFC 9251](https://www.rfc-editor.org/rfc/rfc9251.html#section-9) | Partial: Type 6 SMET relay, alpha | Typed Type 6 receive/reflect/withdraw and inspection are implemented. The [M113 controlled raw-peer proof](../artifacts/interop/m113-smet-20261001T180815Z/README.md) checks reflected bytes and recovery with an independent TShark decoder; vendor interoperability is unproven. Types 7/8 remain unsupported typed NLRIs, counted and discarded under RFC 7606 §5.4. No SMET origination, IGMP/MLD proxy, or multicast forwarding; see the [SMET boundary](#type-6-smet-reflection). |
| RFC 9746 (Mar 2025; updates RFC 7432, RFC 8365) | Not implemented | Split Horizon Type (SHT) bits in the ESI Label extended community. §2.2: an egress NVE MUST NOT use an SHT other than 00 with VXLAN (tunnel type 8), so local bias is the only multi-homing split-horizon mechanism for VXLAN. This is the normative backing for the Linux softswitch local-bias limitation in [docs/reference/limitations.md](limitations.md); the ESI Label decoder reads only the single-active flag. |
| RFC 9785 (Jun 2025; updates RFC 8584) | Partial | Highest-/Lowest-Preference DF election is implemented (`df_algorithm`), under the same unanimous-or-default negotiation restated in §4.1. Don't-Preempt recovery (§4.3) derives operational preference/DP from remote Type 4 routes after a three-second wait; the §4.3(5) boot timer additionally holds any recovery started within 30 seconds of daemon start until an L2VPN/EVPN session is established, every established one has sent End-of-RIB, and graceful-restart selection deferral no longer holds L2VPN/EVPN, bounded by those 30 seconds. DP wins equal-preference ties. Mixed DP does not trigger algorithm fallback. Explicit administrative preference changes override inheritance. No per-Ethernet-Tag algorithm override (§4.2) or guarantee when reference routes arrive after the recovery wait (for example, from a session established after the others have synced, or a peer that sends no End-of-RIB within the 30-second bound). The configured default preference is the RFC's 32767. The [M123 receipt](../artifacts/interop/m123-evpn-dont-preempt-20261013/README.md) qualifies Highest-Preference Don't-Preempt against SR Linux 25.10.1 on one two-PE all-active Ethernet Segment behind a Linux LACP CE: a booting or restarted rustbgpd inherits SR Linux's preference with DP=0 and SR Linux stays DF (with DP off on both, rustbgpd preempts); SR Linux recovering from a CE-link failure inherits rustbgpd's preference; the survivor of a reference-PE withdrawal restores its administrative values. Each side decodes the other's DF Election extended community. That receipt does not cover Lowest-Preference, more than two PEs, an SR Linux node restart, or forwarding. |
| RFC 9722 (May 2025; updates RFC 8584) | Not implemented | Fast DF recovery: a Service Carving Time extended community on the Type 4 route synchronizes the DF election timer across the segment's PEs so they carve at the same instant. rustbgpd runs each election on its own timer. |
| RFC 9721 (Apr 2025; extends the RFC 7432 and RFC 9135 IRB procedures) | Partial | Extended IRB mobility. Implemented: a local bridge-port move of a dynamic MAC advertised as MAC+IP re-advertises every (MAC, IP) Type 2 for that MAC with the MAC Mobility sequence incremented (§5.1 parent/child, §6.2 inheritance; `LocalMacIpOriginator::on_local_mac_moved` in `crates/evpn/src/origination_macip.rs`). Static MAC and MAC/IP routes retain sequence history but always advertise zero with the sticky bit (RFC 7432 §15.2), including after peer synchronization. The MAC-only and per-(MAC, IP) mobility ratchets otherwise remain independent; the local-move cascade is a bump-all operation. §6.4/§6.5 peer-sync, partial: a Type 2 received from a PE on the VNI's own non-zero Ethernet Segment is a peer-sync route, excluded from mobility contention and both duplicate detectors. For an already locally learned MAC, the daemon adopts a higher peer sequence exactly, without adding one, and synchronizes locally learned MAC/IP children to the highest peer or retained local sequence. This applies in either arrival order, requires a matching configured import RT, VNI, tag zero, and a nonlocal next hop, and preserves local sticky state and lifecycle suppression (`is_same_segment_peer` and the originators' `adopt_peer_sequence` methods in `crates/evpn/src/`, coordinated in `src/evpn_originator/rib_polling.rs`). A healthy bound ES installs an owned local-port FDB row for an imported peer Type 2 with matching EAD-per-ES/EVI reachability, when it wins the existing MAC Mobility ordering and the MAC is not quarantined. Existing local learns and foreign rows observed before apply retain priority. This forwarding state does not originate a MAC or MAC/IP learned only from the ES peer (Peer-Sync-Local), and does not install peer-only IP adjacencies; see the [ADR-0085 amendment](../adr/0085-evpn-es-interface-binding.md#amendment-2026-10-11-peer-synchronized-local-fdb-forwarding). Not applicable: §7/§8.3 RT-5 mobility — Type 5 routes carry no MAC Mobility extended community (RFC 9136 defines none for the route type; `crates/evpn/src/ip_vrf/origination.rs` builds ORIGIN, AS_PATH, and extended communities only, and the receive-side mobility comparison in `crates/rib/src/loc_rib.rs` is gated to route type 2). Mobility reaches Type 5 only through GW-IP overlay-index resolution, which already selects the highest-sequence Type 2 and fails closed when distinct MACs tie at the top sequence. §6.1 third rule: a newly activated local IPv4 or IPv6 MAC/IP binding adopts at least one above the effective maximum sequence of different imported remote MACs holding that IP, saturating at `u32::MAX`. This floor also preserves higher local and exact ES-peer sequences and synchronizes the MAC and its local IP children. Both local arrival orders are supported; duplicate observations, remote-only changes, and suppression recovery do not create another ownership event. Scope recreation refreshes the remote view before replay; initial or failed snapshots defer local activations in a bounded queue, which backpressures further observations when full. This is bounded local activation, not full simultaneous-move convergence. Absent: §6.3/§6.7 stale-entry procedures, full §8.2 duplicate-address procedures, and §6.8 probing. Optional §8.2 detect-only IP accounting is implemented: conflicting local/local or local/remote MAC ownership uses a per-(VNI, IP) M/N window, excludes sticky and duplicate-MAC-quarantined contenders, and reports counters/warnings without suppression or sequence changes. |
| RFC 9786 (Jun 2025) | Not implemented | Port-active multi-homing redundancy mode (per-port active/standby). Demand-shaped alongside the other redundancy modes outside all-active and single-active. |
| [RFC 10039](https://www.rfc-editor.org/rfc/rfc10039.html) (Sep 2026) | Partial: D-PATH framing only | The D-PATH attribute (36) is retained as an opaque optional-transitive attribute on every family. §4 framing is validated: malformed segments or a total length under 8 octets are treat-as-withdraw; see the [D-PATH boundary](path-attribute-registry.md#d-path-boundary). No gateway interconnect procedures are implemented: there is no D-PATH origination or prepending, domain-loop detection, D-PATH route selection, attribute propagation modes, or EVPN/IPVPN re-origination. |

The DP interpretation in historical [ADR-0057](../adr/0057-evpn-gate-8-observable-df-election.md)
is superseded: [RFC 9785 §4.1](https://www.rfc-editor.org/rfc/rfc9785.html#section-4.1)
requires DP as an equal-preference tie-break. Section 4.3 preserves a remote
reference by changing the recovering PE's advertised preference and DP, so
restart recovery uses received routes rather than persistent incumbent memory.

RFC 9572 inter-region segmentation is not implemented. The reflector
discards EVPN route types 9–11 rather than forwarding them as opaque
routes. See [EVPN limitations](limitations.md).

### Type 6 SMET reflection

Type 6 Selective Multicast Ethernet Tag (SMET) routes use the normal EVPN RR
path: typed receive, policy and selection, reflection, and withdrawal. Unlike
Types 1–5, Type 6 relay is alpha and outside the scoped
[`route-reflector-evpn` role](v1-stable-contract.md#evpn-route-reflector-boundary).
Route identity includes RD, Ethernet Tag, source, group, and originator IP.
Flags are mutable payload outside that identity. The structural codec retains
the full flags byte, including reserved high bits. Source and group can be
wildcards; a wildcard group requires a wildcard source. Concrete source/group
addresses share a family, while the originator address family is independent.
See [RFC 9251 §9.1](https://www.rfc-editor.org/rfc/rfc9251.html#section-9.1)
and its [default wildcard route](https://www.rfc-editor.org/rfc/rfc9251.html#section-9.1.3).
[RFC 9625 §3.3](https://www.rfc-editor.org/rfc/rfc9625.html#section-3.3)
also permits zero flags for SBD-SMET wildcard state when IGMP/MLD reports are
not required.

The announcement validator implements the following low-nibble acceptance
matrix. High flag bits do not affect acceptance and remain preserved. A
familyless `(*,*)` route accepts either family's wildcard profile; its
originator address does not select a profile.

| Source/group shape | Accepted low flag nibble (hex) |
|---|---|
| IPv4 `(*,G)` | `0`, `2`, `3`, `8`, `A`, `B`, `C`, `D`, `E`, `F` |
| IPv4 `(S,G)` | `4`, `5`, `C`, `D` |
| IPv6 `(*,G)` | `0`, `1`, `8`, `9`, `A`, `B` |
| IPv6 `(S,G)` | `2`, `A` |
| Familyless `(*,*)` | `0`, `1`, `2`, `3`, `8`, `9`, `A`, `B`, `C`, `D`, `E`, `F` |

Structural decoding and announcement admission are separate. For a canonical
Type 6 NLRI with an invalid announcement flag profile, revised MP_REACH
handling records treat-as-withdraw and retains every extracted route key,
including valid siblings. MP_UNREACH uses the flags-free identity and accepts
those flags so a withdrawal can remove retained state. Missing or extra flag
octets and malformed address framing remain session-reset errors; they do not
provide a safely extracted canonical route. Warm-state loading uses the same
announcement validator before admission.

Type 6 is represented in route and event views, exact explain, generic MRT
records, warm state, and BMP output. Filters accept route type 6; see the
[API contract](api.md#list-evpn-routes) and
[operator examples](operations.md#inspect-the-evpn-rib). No multicast service
is implied: SMET origination, IGMP/MLD proxy behavior, and multicast forwarding
are not implemented. Types 7–11 remain unsupported, counted, and discarded.
The [M113 controlled raw-peer receipt](../artifacts/interop/m113-smet-20261001T180815Z/README.md) records
41 protocol phases, 15 TCP connections, and 46 reflected SMET NLRIs, checked
against an independent TShark decoder. It covers IPv4 wildcard-source, IPv6
source-specific, and familyless wildcard routes; flags-only replacement,
withdrawal fallback, UPDATE-wide treat-as-withdraw and same-session recovery;
and six structural-error resets with same-peer reconnect recovery. This is
neither vendor interoperability nor scale evidence. Historical Types 1–5
receipts remain scoped to their original route types.

---

## Extended Communities — non-transitive eBGP export

- **draft-ietf-idr-rfc4360-bis-09 §6 (RFC Editor queue):** received
  non-transitive Extended Communities remain available to local policy and
  iBGP, but ordinary eBGP export removes them after export policy and before
  UPDATE encoding. `send_non_transitive_extended_communities = true` is the
  explicit per-neighbor / peer-group opt-in for crossing that AS boundary.
- **RFC 7947 §2.2.4:** `route_server_client` export is exempt and preserves
  transitive and non-transitive Communities. iBGP also preserves them because
  it crosses no AS boundary.
- Classic and MP export apply the rule to both Extended Communities (type 16)
  and IPv6 Extended Communities (type 25). Mixed attributes retain their
  normal or Partial form with only the
  transitive values; an attribute with no remaining values is omitted.
- This is send-side behavior only. Inbound decoding, retained attributes, and
  export-policy semantics are unchanged.

---

## RFC 10005 — Link Bandwidth receiver subset

- **§2 / §3.2:** `ExtendedCommunity::as_link_bandwidth()` accepts the exact
  transitive (`0x00`) and non-transitive (`0x40`) two-octet-AS-specific types
  with subtype `0x04`. It returns the raw AS and IEEE-754 bytes/second value;
  `ExtendedCommunity::link_bandwidth()` continues to construct non-transitive
  type `0x40`.
- **§4:** `Route::link_bandwidth()` chooses the lowest finite nonnegative value,
  independent of transitivity or AS. Positive and negative zero are valid;
  negative values are ignored. NaN and infinities are also ignored as a local
  finite-value policy. With no usable value, existing equal-cost fallback wins.
- **§3.3.2:** receive-side inspection does not mutate, reorder, or deduplicate
  the raw Extended Communities vector, so unchanged-next-hop reflection remains
  byte-preserving.

The typed accessor remains a receiver subset. Re-advertisement follows the
non-transitive eBGP export rule above.

---

## EVPN Extended Communities — typed accessors (RFC 7432 §7.5-§7.8)

Subtypes with typed accessors on `ExtendedCommunity` (others pass
through as opaque u64):

| Type/Subtype | Name | Payload |
|---|---|---|
| 0x03 / 0x0C | BGP Encapsulation | u16 tunnel type |
| 0x03 / 0x0D | Default Gateway | flag-only (value = 0) |
| 0x06 / 0x00 | MAC Mobility | (sticky: bool, sequence: u32) |
| 0x06 / 0x01 | ESI Label | (single_active: bool, label: u32) |
| 0x06 / 0x02 | ES-Import RT | 6-byte MAC target |
| 0x06 / 0x03 | Router MAC | 6-byte MAC |
| 0x06 / 0x06 | DF Election | Algorithm ID, capabilities and optional preference (RFC 8584, RFC 9785) |

- RFC 8214 Layer 2 Attributes (Type 0x06 / Subtype 0x04) deferred —
  encoding is complex and not needed for Phase 1 RR flow.
