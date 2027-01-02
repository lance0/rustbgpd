# Current Limitations

> **Document class: REFERENCE.**

Check support boundaries before choosing a deployment role.

rustbgpd is a public alpha. It is suitable for lab, data-center fabric pilots,
IX route-server pilots, and programmable control-plane deployments where the
operator is comfortable with an evolving config and gRPC API.

The exception is the deliberately narrow, machine-inventoried
[v1 route-server / route-reflector / controller contract](v1-stable-contract.md).
That promise applies only to the listed IPv4/IPv6 unicast RS/RR, scoped RR-only,
and FlowSpec controller surfaces; it does not promote the rest of the project
out of alpha.

## Routing role

- Linux FIB integration is opt-in and alpha. A [prepared restart](configuration.md#prepared-restart)
  can keep unicast routes in Linux, but does not guarantee forwarding.
  Use import policy to authorize RFC 7999
  BLACKHOLE requests from eBGP peers. The source neighbor and peer-group
  allow-lists and per-table route limits apply to `[[fib_tables]]` unicast
  installation, not to the separate BLACKHOLE discard installer. ECMP,
  per-class ECMP caps, `multipath_relax`, and Link Bandwidth weighted multipath
  are opt-in. Full router parity still needs broader redistribution policy and
  non-BGP route-manager scope.
- VPNv4 / VPNv6 support is route-reflector / controller-feed only. VRF import,
  MPLS label forwarding, and CE-facing attachment are out of scope.
  Use a single label for VPN and labeled-unicast reflection. The daemon
  stores [multi-label routes](rfc-notes.md#rfc-8277--label-stacks-on-labeled-unicast-and-vpn-routes)
  but withholds them from every peer, even without RT-Constrain.
- BGP-LS support is receive, reflection, API export, and ORR topology input.
  rustbgpd does not synthesize local BGP-LS objects. ORR computes only the
  RFC 9552 default topology: non-default MT-ID and malformed topology inputs
  are excluded fail-closed, while Flex-Algorithm data is ignored and no
  selectable non-default/Flex SPF is implemented. The BGP-LS trust boundary
  is per-scope, not per-peer: ORR unions BGP-LS Adj-RIB-In across all peers
  into one default topology, so any negotiated BGP-LS speaker can inject
  well-formed default-topology nodes or links that shift another ORR client's
  best-path selection. This is inherent to the RFC 9107 union model — the
  MT/Flex isolation above scopes topology inputs, not speakers.
- FlowSpec (SAFI 133, IPv4 and IPv6) is control plane only: rules are
  received, injected, and distributed, but rustbgpd installs no FlowSpec
  filters in a dataplane. The [scoped controller contract](v1-stable-contract.md#flowspec-controller-boundary)
  covers local origination, reconciliation, and committed advertised views,
  and the [guarded mutations](v1-stable-contract.md#guarded-flowspec-mutations)
  of [ADR-0144](../adr/0144-guarded-flowspec-mutations.md) fence a controller's
  late-committing adds and deletes with mutation windows and rule revisions.
  Both pin the API shape only, with no forwarding guarantee. RFC 9117
  feasibility validation of received rules remains alpha and is opt-in
  (`[flowspec] validation = "rfc9117"`; the default is `"off"`); see
  [ADR-0135](../adr/0135-flowspec-feasibility.md). Even when enabled, the
  check covers the rule's destination, not the origin AS of a `redirect_ip`
  target. A feasible rule can carry a redirect to a prefix originated by a
  different AS. See [FlowSpec validation](rfc-notes.md#rfc-89558956--flowspec).
  IPv4/IPv6 VPN FlowSpec
  (SAFI 134) supports opt-in controller origination with explicit RD/RT
  scope, outside v1; see the [VPN API contract](api.md#vpn-flowspec-controller-api).
  Received VPN rules are decoded and discarded, with no default-unicast
  feasibility lookup or RT-Constrain filtering. rustbgpd creates no local
  VRF, and local acceptance does not prove router installation or traffic
  enforcement. Nonzero IPv6 prefix offsets use RFC 8956 pattern framing and
  do not interoperate with peers that use the older full-prefix framing,
  including GoBGP 4.11.0 through 4.13.0 and earlier rustbgpd releases. Depending on the
  length and offset, a nonzero-offset rule from such a peer either fails to
  decode and resets the whole session with NOTIFICATION 3/9 every time it is
  sent, or decodes cleanly with a different, bit-shifted match (for example
  length 32, offset 1). An established session does not prove compatibility.
  Keep IPv6 FlowSpec rules with a nonzero prefix offset (global or VPN)
  withdrawn on both sides until every peer uses RFC 8956 framing; offset-zero
  IPv6 and IPv4 rules are unaffected.
  The [qualification receipt](../artifacts/interop/vpn-flowspec-qualification-20261106/README.md)
  separates that comparator failure from the passing core checks.
- With FlowSpec validation enabled, BIRD 2.20.1 and 3.4.1 accept an empty
  iBGP `AS_PATH` without a covering route, but rustbgpd still needs the
  unicast cover, so advertise it before the rule.
- rustbgpd does not participate in confederations and treats a received
  `AS_PATH` containing a confederation segment as a withdrawal when the
  UPDATE carries reachable routes.
- GoBGP 4.12.0 can relay an `AS_SET`, but rustbgpd has no switch to accept
  one; replace the aggregate with routes that use ordinary AS sequences.
- At 751 AS numbers in a unicast announcement, OpenBGPD 9.3 closes the
  session and rustbgpd withdraws the route; raise `[global].max_as_path_length`
  if you need longer paths from FRR, BIRD or GoBGP.
- A duplicate MED can reset an OpenBGPD 9.3 session, while rustbgpd keeps
  the first value and continues the session.
- rustbgpd has no equivalent of FRR's nonzero `advertisement-interval`;
  pace changes at the source if a receiver depends on that delay.
- Conditional advertisement ([ADR-0137](../adr/0137-conditional-advertisement.md))
  is alpha and outside the v1 inventory. It covers IPv4 and IPv6 unicast only,
  `[[dynamic_neighbors]]` ranges do not accept attachments, and an attached
  neighbor leaves update-group sharing. See
  [Conditional advertisements](configuration.md#conditional-advertisements).
- RPKI and ASPA validation do not exclude Invalid routes by default,
  even though the ASPA draft recommends exclusion. The optional
  [`rank_by_validation`](configuration.md#validation-states) changes
  preference only. An Invalid path can still win and reach clients.
  Reject Invalid routes in import policy to keep them out. See
  [ASPA conformance](aspa-conformance.md).
- Unlike FRR 10.7.1 and GoBGP 4.12.0, rustbgpd gives no preference to the
  older external path (RFC 5004), so a new path with a lower effective
  router ID can win an otherwise equal tie.
- Unlike BIRD and FRR, rustbgpd does not compare IGP costs by default;
  use [optimal route reflection](../cookbook/route-reflector.md#optional-per-client-optimal-paths-orr-rfc-9107)
  for client-specific cost comparisons, not to detect failed exits.
- Linux [next-hop tracking](configuration.md#next-hop-tracking) measures
  the reflector's routes, not the client's. The 200 ms loss hold is not a
  failover deadline. A missing notification, a slow table read, or the
  one-second spacing between selection walks can delay the alternate.
  A route that returns must stay up for about five seconds. When the
  reflector's own uplink fails and its IGP needs longer than the hold,
  routes leave healthy exits for that time.
- Transparent route-server export preserves the accepted unicast next hop
  unless policy rewrites it. [Link-local scope](rfc-notes.md#link-local-next-hop-capability--draft-ietf-idr-linklocal-capability-06)
  can prevent export to another interface.
  Operators can opt into fail-closed pre-policy ownership validation with
  `next_hop_ownership = "strict_peer"`, which accepts unicast announcements
  only when the next hop is the advertising session's own address; on a
  non-link-local session it drops a link-local companion of a global next hop,
  while an IPv6 link-local session rejects such a pair as
  `unverified_link_local_companion`. Same-AS alternate next hops and
  explicit authorization remain deferred; see [ADR-0107](../adr/0107-route-server-next-hop-ownership.md).
  SLAT-driven translation for mixed RFC 8950 client fleets is not implemented;
  [ADR-0128](../adr/0128-route-server-next-hop-translation.md) keeps it
  demand-gated. Implementation requires either working-group adoption or named
  IXP demand, plus a real SLAT producer and retained fixtures. A uniform IPv6
  fleet needs no translation: `rs-config-render` renders an arouteserver
  `rfc8950` IPv6 session as a dual-family session with `strict_peer`, and
  refuses the shape as soon as an IPv4-session member is present.

## EVPN

EVPN Types 1–5 route reflection is a
[scoped RR-only v1 role](v1-stable-contract.md#evpn-route-reflector-boundary);
the rest of EVPN remains alpha. Its local VTEP and dataplane support are
Linux/VXLAN-only.
The reflector implements scoped
[SRv6 service framing](path-attribute-registry.md#srv6-service-framing-within-prefix-sid)
and [eligibility](path-attribute-registry.md#srv6-service-eligibility) checks,
with unchanged-next-hop reflection of eligible raw attributes. SRv6 PE import,
service origination and forwarding remain unimplemented. Ordinary global
unicast next-hop changes do not update the Service SID or remove unknown
nested extensions as described in RFC 9252 §2. Keep the next hop unchanged
when relaying these routes.
There is no export match specific to SRv6 Service TLVs. Use separate
families or route targets to keep these routes away from peers that
would interpret a transposed SID as an MPLS label (RFC 9252 §3.2.1).
Inspection views show an optional
[`reconstructed_sid`](api.md#prefix-sid-inspection-on-vpn-and-evpn-routes)
when a single route supplies an unambiguous Function transposition;
cross-route Argument composition is not reconstructed, and the value does not
affect selection.
See [SRv6 route troubleshooting](operations.md#srv6-service-route-is-visible-but-cannot-be-selected)
for the retained-but-ineligible route case.

Shipped and interop-tested:

- Route-reflector mode for EVPN route types 1-5.
- Bidirectional single-homed L2VNI VTEP: remote-MAC FDB programming, local
  MAC-only / MAC+IP / SVI Type 2 origination, Type 3 IMET, and push-notified
  sub-second convergence.
- Symmetric Interface-less IRB / Type 5 with transactional L3 FIB programming.
- IPv6 VXLAN underlay: IPv6 VTEP addresses, IPv6 BGP transport, 16-octet EVPN
  next hops, and remote-VTEP FDB rows with an IPv6 `dst`.
- Active-active multi-homing building blocks: DF election, Type 1/4, BUM
  suppression, and Layer 2 aliasing ECMP via FDB nexthop groups.
  Preference-based DF election can opt into RFC 9785 Don't-Preempt
  (`df_dont_preempt`); the [M123 receipt](../artifacts/interop/m123-evpn-dont-preempt-20261013/README.md)
  qualifies Highest-Preference Don't-Preempt restart, recovery and
  reference-withdrawal behavior against SR Linux 25.10.1 on one two-PE
  all-active segment, without forwarding. `esi = "auto-lacp"` derives a
  Type 1 ESI from a Linux bond's LACP partner. A daemon started with no `[[ethernet_segments]]`
  takes its first segment, explicit-ESI or `auto-lacp`, live through SIGHUP or
  `ApplyEvpnRuntime`. Type 2 (STP) ESI derivation is not implemented. See
  [Ethernet Segments](configuration.md#auto-derived-esi-lacp-type-1).
- Duplicate-MAC detection with quarantine, bounded key-only status listing,
  and manual clear. The listing intentionally exposes no detector clocks or
  recovery durations and caps each atomic snapshot response at 4096 rows.
- Controller injection for EVPN route types 2, 3, and 5.
- VNI-per-broadcast-domain VLAN-aware bridge support, including SVD /
  collect-metadata VXLAN detection and programming.
- Opt-in managed bridge, fixed-VNI VXLAN, SVD / collect-metadata VXLAN, VLAN
  upper, VRF, and fixed-VNI L3VXLAN lifecycle under `[managed_netdevs]`.
- Non-zero Ethernet Tag VLAN-aware-bundle receive/reflect in RR mode.
- Single-homed VLAN-aware bundle members on the VTEP: per-member Ethernet Tag
  Type 2 and Type 3 origination and per-tag import onto the member's bridge
  VLAN, with global VNIs only.

Type 6 SMET typed receive, reflection, withdrawal, and inspection are also
implemented in the alpha RR lane. The [M113 controlled raw-peer proof](../artifacts/interop/m113-smet-20261001T180815Z/README.md)
checks reflection, withdrawal, and error recovery with an independent TShark
decoder. This does not establish vendor interoperability or scale; the earlier
receipts above cover other route types. See the
[SMET boundary](rfc-notes.md#type-6-smet-reflection).

Known EVPN gaps:

- Restart to change an IP-VRF's L3VNI, device or table, or to add, remove
  or remap a VLAN-to-VNI binding on a startup-managed SVD.
  Supported decomposable EVPN runtime edits commit live in ordered primitive steps;
  unsupported dependency cycles fail closed before commit, and residual
  mid-sequence convergence failures fail-stop on the last committed generation.
- VLAN-aware bundle VTEP members have a bounded
  [SR Linux 25.10.1 import and forwarding receipt](../artifacts/interop/m119-evpn-bundle-vtep-20261010T124729Z/README.md).
  Single-homed members can bind an `ip_vrf` only in `interface_less` mode,
  using ESI `0`, Ethernet Tag `0` Type 5 routes with a separate L3VNI. The
  [M120 local receipt](../artifacts/interop/m120-evpn-bundle-irb-20261011T045852Z/README.md)
  qualifies this shape against SR Linux 25.10.1. Tag-scoped
  multi-homing, locally assigned VNIs, non-zero Ethernet Tag Type 5, and
  GW-IP overlay-index recursion through bundle members remain unsupported.
  A Type 5 route with an ESI overlay index is reflected but never installed.
  The binding does not provision Linux SVI/VRF attachments or add Type 2
  symmetric host routing. EVPN VTEP and IRB behavior remains alpha.
- VXLAN local-bias split-horizon for all-active shared segments remains an
  ASIC/offload-dependent limitation of the Linux softswitch path. RFC 9746
  §2.2 makes local bias the only split-horizon mechanism for VXLAN (the ESI
  Label Split Horizon Type MUST be 00 for tunnel type 8), so there is no
  ESI-label alternative to implement for this lane.
- All-active CE forwarding requires an Ethernet Segment `interface` binding.
  On all-active segments, eligible peer Type 2 routes install owned local-port
  FDB rows, including on a non-DF PE that never learned the CE MAC. This does not originate
  peer-only MAC/MAC-IP routes or program peer-only IP adjacencies. Unbound
  segments retain control-plane behavior without this forwarding guarantee.
  Single-active segments retain ordinary local MAC relearning and do not install
  these peer-synchronized rows.
  Later CE source traffic on the same port does not promote an owned peer-sync
  row to local origination; Linux retains the external-learning marker.
  Concurrent foreign FDB writers can also race the pre-apply ownership check;
  see the [ADR-0085 amendment](../adr/0085-evpn-es-interface-binding.md#amendment-2026-10-11-peer-synchronized-local-fdb-forwarding).
- A shared all-active ES with stock FRR 10.7.1 on Linux is qualified only
  with `highest-preference` and FRR as the DF. FRR becomes non-DF on every
  VNI on algorithm disagreement, and it does not filter BUM when it is
  non-DF: its netlink provider never applies the non-DF bridge-port update.
  With rustbgpd as DF beside it, the CE receives each BUM frame twice, once
  through each PE. The [mixed-peer receipt](../artifacts/interop/evpn-all-active-frr-20261012T131652Z/README.md)
  covers one rustbgpd PE, one FRR PE and one FRR remote VTEP in a single
  all-active ES; it is not scale evidence. See
  [FRR all-active ES peers](configuration.md#frr-all-active-es-peers).
- Symmetric Interface-less IRB does not implement `RTA_VIA`, so a Type 5
  prefix and its next hop must be the same address family. Under an IPv6
  VTEP only IPv6 tenant prefixes are carried: an IPv4 prefix is refused at
  origination and dropped at import rather than installed against a
  cross-family gateway. The same constraint applies with the families
  reversed. An IPv6 VXLAN underlay is otherwise supported for the L2 path
  and for same-family symmetric IRB. The receipts covering it are
  single-homed, so a multi-homed IPv6 underlay is untested rather than
  known unsupported.
- EVPN route types 7–11 are not decoded or reflected. Unsupported typed
  NLRIs are discarded on receive under RFC 7606 §5.4, including on a
  reflector; they never enter the RIB. The
  [per-type discard counter and connection-scoped warnings](operations.md)
  identify the affected peer and type.
- SMET origination, IGMP/MLD proxy procedures, and multicast forwarding are
  not implemented. PBB-EVPN, multicast EVPN service, MPLS/SRv6 encapsulation,
  VPWS, and E-Tree are demand-shaped rather than part of the current
  VXLAN/Linux lane.

See [`docs/project/evpn-enablement.md`](../project/evpn-enablement.md) and the EVPN ADRs for the
full gate ladder.

## Transport and session features

- TCP-AO supports ordered static-neighbor and direct dynamic-prefix keyrings on
  Linux. SIGHUP can append a non-preferred successor, later select it and
  observation-gate predecessor deprecation, and later delete deprecated MKTs
  that are neither Current nor RNext. Key edits/reordering, selected or
  non-deprecated-key deletion, and protected-owner CRUD require a daemon restart.
  TCP-AO key strings supply literal UTF-8 bytes, not hexadecimal input.
  Linux manages connection traffic keys. rustbgpd does not restore those
  keys across reboots or require Graceful Restart for TCP-AO peers.
- BGP and BFD sockets request DSCP CS6 (network control). There is no
  setting for another class. BMP and RTR keep the system default.
- TCP MD5 and GTSM are supported. Choose TCP-AO when both endpoints support
  it (RFC 5925 §8). The peers do not negotiate between TCP-AO and MD5.
- BFD supports IPv4, IPv6 global, and interface-scoped IPv6 link-local
  single-hop asynchronous sessions, and IPv4 / IPv6 global multihop (RFC 5883)
  asynchronous sessions, for static neighbors. Interface-only neighbors
  support single-hop BFD on the discovered link-local address. Sessions accepted through a
  `[[dynamic_neighbors]]` range run IPv4 and IPv6 global single-hop
  non-strict sessions configured on the range; strict and multihop range
  BFD are not supported. Multihop sessions apply no
  receive TTL bound and cannot target an IPv6 link-local neighbor. Echo is not
  implemented: Echo RX is advertised as zero and no Echo packets are sent.
  Demand mode is not implemented: rustbgpd never sets the D bit and ignores a
  peer's D bit, so a peer's Demand mode alone does not stop periodic Control
  packets while Up as RFC 5880 §6.8.6 requires. Authentication is not
  supported. BGP sessions to non-adjacent peers require no separate enablement
  and can be distance-bounded with `ttl_security_hops`.
- Provision multihop BFD for the configured packet rates in both directions
  (RFC 5883 §2). Local send failures do not slow transmission. Leaving `Up`
  raises the transmit interval floor to one second only for faster profiles;
  this is not general congestion control (RFC 5880 §7).
- BGP unnumbered supports static IPv6 link-local neighbors, including IPv4
  unicast over RFC 8950, and Linux interface-only neighbors discovered through
  Router Advertisements or inbound BGP connections. See
  [interface-only neighbors](configuration.md#interface-only-neighbors)
  for discovery prerequisites and shared-address restrictions. The 32-byte
  `[::, link-local]` next hop that BIRD sends by default on these sessions
  is accepted without capability 77; see
  [RFC 4760 notes](rfc-notes.md#rfc-4760--multiprotocol-extensions-for-bgp-4).
- Link-Local Next Hop capability 77 (`draft-ietf-idr-linklocal-capability-06`)
  is experimental and off by default. It is enabled per neighbor or peer group
  with `link_local_next_hop`; there is no global default. Only explicitly
  interface-bound IPv6 link-local neighbors may enable it, and
  `[[dynamic_neighbors]]` ranges cannot. With or without the capability, a
  link-local next hop is exported only on the interface where it was learned;
  a route that would carry it elsewhere is withheld and counted in
  `bgp_exact_export_rejections_total{reason="missing_ipv6_next_hop"}` unless
  next-hop self or `local_ipv6_nexthop` rewrites it.

## Configuration control

- The peer-manager private command lane and config-bridge replacement lane are
  lossless capacity-one FIFO channels. A planning, apply, rollback, or reload
  operation already using one of these lanes serializes later control work;
  callers wait instead of commands being dropped or an unbounded queue growing.
  Under a slow configuration operation this can increase concurrent management
  request latency even though routing-session work continues on its own actor
  paths. Live operator reads such as neighbor snapshots and RIB queries use a
  separate bounded read lane and are admitted at defined points during policy
  and reload generations ([ADR-0132](../adr/0132-operator-read-path.md)), but
  they keep their deadlines and can still time out behind an individual
  synchronous work unit. See
  [configuration reload](operations.md#configuration-reload-sighup) for the
  admission points. `GetPolicyStats` (`rbgp policy stats`) instead reads
  counter rosters published by the peer manager and RIB manager
  ([ADR-0136](../adr/0136-owner-published-counter-reads.md)) and does not
  queue on either actor; it can still wait for a pending session publication
  or a busy counter or dataset error lock under its one absolute two-second
  deadline, and returns `DEADLINE_EXCEEDED` with no partial rows when that
  deadline expires. A fleet import read can opt into `allow_partial`, which
  skips closed import-session publications and lists them in
  `incomplete_peers` instead of failing; see
  [`GetPolicyStats`](api.md#policyservice).

## Operational proof

Published benchmarks and receipts cover the main protocol, interop, scale, and
memory surfaces. Multi-day soak automation beyond the archived harnesses remains
future work.

See:

- [`docs/operational-proof.md`](../operational-proof.md)
- [`docs/receipts.md`](../receipts.md)
- [`docs/benchmarks.md`](../benchmarks.md)
