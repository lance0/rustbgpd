# Stability and compatibility

> **Document class: REFERENCE.** This maintained page defines a contract, specification, or reusable procedure; follow any stated version scope.

rustbgpd remains **public alpha overall**. Features can be shipped, tested, or
assigned an authorization tier without becoming compatibility promises.

This page is navigation, not another inventory. When wording here and a linked
contract differ, use the linked contract.

## Narrow stable daemon surface

The only stable daemon boundary is the exact inventory in
[`v1-stable-surface.json`](v1-stable-surface.json). It applies to inventoried
surfaces for roles classified `stable` or `scoped_rr_only`, within each role's
stated constraints. This includes the scoped `flowspec-controller` boundary
described below. Absence from that inventory means absence from the v1 promise.

Read the inventory with the
[v1 route-server / route-reflector / controller contract](v1-stable-contract.md), which
defines compatible evolution, migration support, and the evidence required for
a breaking change. Do not infer stability for a containing config object,
protobuf service, CLI subtree, JSON object, or feature from one inventoried
member.

In particular:

- EVPN route reflection of Types 1–5 is the scoped RR-only
  `route-reflector-evpn` role: the `l2vpn_evpn` family, the type-filtered
  best and received/advertised peer views, the peer-view CLI JSON page, and
  named metrics,
  within the [EVPN reflector boundary](v1-stable-contract.md#evpn-route-reflector-boundary).
  The base `rbgp evpn` command, EVPN explain
  and events, Type 6 SMET relay, VTEP, IRB (including
  [interface-less IRB on bundle members](../how-to/evpn-vtep-setup.md#vlan-aware-bundle-members)),
  multi-homing, and every Linux dataplane behavior remain alpha.
- The unicast `ListReceivedRoutes`, `ListBestRoutes` and
  `ListAdvertisedRoutes` pages keep their version fence by default: a table
  change between pages returns `ABORTED`, which snapshot consumers rely on. A
  walk of one peer's received routes is fenced on that peer's routes and on
  release edges of the families it shows, not on other peers' changes. The
  `live_paging` request field opts into a live walk despite table changes
  (see [Pagination](api.md#pagination)). Human `rbgp rib` listings and the
  `rbgp top` route explorer set it; `--json` and `--json-lines` keep the fence.
  In either mode, `ListAdvertisedRoutes` can return `FAILED_PRECONDITION`
  while the daemon catches up on outbound changes.
- The scoped L3VPN, labeled-unicast, RT-Constrain and BGP-LS roles inventory
  the bounded `ListVpnRibRoutes`, `ListLabeledRibRoutes`, `ListRtcRibRoutes`
  and `ListBgpLsRibRoutes` queries, with explicit best/received/advertised
  views. ORR topology uses the bounded `ListOrrTopologyNodes` and
  `ListOrrTopologyLinks`. EVPN best uses `ListBestEvpnRoutes` with a Type 1–5
  filter. The older whole-table `ListVpnRoutes`, `ListLabeledRoutes`,
  `ListRtcRoutes`, `ListBgpLsRoutes`, `ListTopologyNodes`, `ListTopologyLinks`
  and `ListEvpnRoutes` have been removed; see the
  [upgrade note](../how-to/deployment.md#bounded-family-reads). The plain CLI listings
  walk the bounded pages: their JSON arrays and rows are unchanged, in the
  pages' key order. These pages walk the live table, not a snapshot: a table
  change between pages does not cause `ABORTED`. Advertised VPN and EVPN
  pages can still return `FAILED_PRECONDITION` during outbound admission
  or recovery (see [the RibService notes](api.md#ribservice)).
- [SRv6 VPN import and export](../how-to/srv6-vpn-edge.md), live changes to
  SRv6 settings, local SID programming, `VrfService.ListVrfs` and `rbgp vrf`
  are alpha, outside the L3VPN reflector contract.
- [BGP neighbors in a VRF](configuration.md#bgp-neighbors-in-a-vrf) are alpha,
  including live addition and removal, the separate listener and unicast RIB,
  `vrf` fields, metric value syntax and `--vrf` on `rbgp neighbor` and `rbgp rib`.
  See [which reads include VRFs](api.md#neighbors-in-a-vrf).
- Linux forwarding remains alpha, including managed devices, FIB policy,
  the `main` table and recursive next-hop resolution with `resolve_via_table`.
  [Next-hop tracking](configuration.md#next-hop-tracking) on a Linux reflector
  is separate and also alpha, including kernel event handling,
  `RibService.ListNextHops` and `rbgp nexthop`.
- [Configured networks](configuration.md#networks) are outside v1. The
  additive `Route.configured`, `Route.next_hop_unreachable` and
  `VpnRouteEntry.next_hop_unreachable` fields on inventoried reads do not
  make the settings behind them stable. The same distinction applies to
  [mixed transactions](reload-matrix.md#neighbors-groups-and-policy-in-one-transaction):
  the unary plan and apply methods are stable, not every setting they accept.
- `rbgp config import`, including the FRR translations, and the BMP
  collector controls, `BmpService.ListCollectors` and `rbgp bmp` are alpha.
- Experimental features remain outside the contract.
- Global IPv4/IPv6 FlowSpec controller origination, local-intent reconciliation,
  and selected / committed advertised views use the
  [scoped controller boundary](v1-stable-contract.md#flowspec-controller-boundary),
  including the typed traffic-rate-bytes, traffic-rate-packets, traffic-action,
  traffic-marking and redirect actions. That pins the API shape only, with no forwarding or enforcement
  guarantee. `Config.flowspec`, receive-side validation and its shared diagnostic fields,
  remote received-candidate mode, FlowSpec CLI surfaces, GR/LLGR guarantees,
  and dataplane enforcement remain outside that promise.
- IPv4/IPv6 VPN FlowSpec origination (SAFI 134), including its RD/RT API
  fields, config and policy vocabulary, metrics and CLI, remains alpha.
  The [VPN controller API](api.md#vpn-flowspec-controller-api) preserves
  scope through injection, reconciliation, leases and export evidence.
  Received VPN rules are decoded and discarded; no receive/reflection or
  router enforcement claim follows from this origination surface.
- Unicast injection inventories `AddPath`, `DeletePath` and the
  `ListPathExportDispositions` read-back. A committed disposition proves
  outbound admission to a peer's Adj-RIB-Out, not remote receipt, and new
  bounded reason codes are additive
  ([export read-back](api.md#export-read-back)).
- Injection leases (ADR-0141) are inventoried as a whole lifecycle: the five
  lease-specific RPCs (including the per-owner key listing), `owner` and
  `override_owner` on `DeletePath` and `DeleteFlowSpec`, and the ownership
  and generation read-back. Remote withdrawal timing
  and dataplane enforcement after expiry stay outside the promise
  ([lease lifecycle](v1-stable-contract.md#injection-lease-lifecycle)).
- Guarded FlowSpec mutations (ADR-0144) are inventoried: the four guarded
  RPCs, the `admission_revision` read-back and the guarded owner name in
  lease listings. Like the controller boundary, this pins the API shape only;
  forwarding and timing after controller loss stay outside the promise
  ([guarded mutations](v1-stable-contract.md#guarded-flowspec-mutations)).
- `rustbgpd --check-mrt`, its text and its `rustbgpd-check-mrt/1` JSON are
  outside the inventory and may change between releases
  ([offline import check](../how-to/offline-import-check.md)).
- File formats under `runtime_state_dir` remain outside the inventory, as
  does the format of `<config>.commit-confirm-locator.json` beside the config.
  From 1.0.0, a newer 1.x release still reads or migrates the
  [listed state files](v1-stable-contract.md#on-disk-runtime-state) of an older
  1.x release. Going back is not promised.
- Unlisted RPCs and CLI commands remain alpha. For an inventoried CLI command,
  only the dimensions named by the inventory are stable; flags and output are
  not stable by implication.
- The RFC 8212 posture pair, root `config_epoch` and
  `[global] ebgp_requires_policy`, is inventoried. Its default is contextual:
  an omitted boolean resolves through the epoch (`false` without an epoch or
  at epoch 1, `true` at epoch 2), and an explicit value always keeps its stated
  meaning. The pair's promotion does not promote the rest of `[global]` or the
  document root.

For operational boundaries and non-goals, see
[Limitations](limitations.md).

## EVPN Linux kernel requirements

For operator-provisioned fixed-VNI L2, the upstream feature floor is **Linux
4.12** for single-destination FDB programming and ingress replication;
ARP/ND suppression needs **4.15**, IP-VRF / L3VXLAN Router-MAC FDB writes need
**5.0** for the single-entry `RTM_GETNEIGH` lookup, and FDB nexthop groups need
**5.8**. SVD / collect-metadata L2 needs **5.18** for `vnifilter`. Kernels
before **4.20** lack single-entry bridge FDB reads: a
[takeover refusal](../how-to/evpn-vtep-setup.md#linux-kernel-feature-floors) there lasts until the VNI is
removed, its VXLAN devices are gone or the daemon restarts, and a check of
learned hosts can fail as a whole.
These are feature floors, not a tested release matrix or a v1 support promise;
VTEP, IRB, managed netdevs and all Linux dataplane behavior remain alpha.

Read the [kernel setup requirements](../how-to/evpn-vtep-setup.md#linux-kernel-feature-floors)
for upstream sources, iproute2 requirements and backport caveats. The daemon
checks reported topology, not the kernel version: an SVD target missing
`vnifilter` is `NotReady` once selected, while fixed-VNI topology readiness
does not guarantee that later kernel writes support every required feature.

## Readiness and operating evidence

Operational readiness and soak acceptance are separate from compatibility.
The [`/readyz` contract](operations.md#http-probes) describes the current core
probe; the [route-server soak policy](../soaks/soak-acceptance-gates.md#readiness-acceptance-and-kubernetes-probes)
defines consecutive-failure and evidence requirements. Passing that scenario
does not promise zero transient readiness failures or widen the stable inventory.

The [capability evidence table](capabilities.md) links a few scoped
capabilities to the dated interop evidence behind them. It is navigation only:
a row never widens the stable inventory, and its compatibility column is read
from the inventory rather than declared.

## Authorization is a different classification

The [gRPC method inventory](grpc-method-inventory.md) assigns every method an
authorization tier. A tier answers who may call a method and which listener may
serve it; it does **not** classify compatibility. Check
[`v1-stable-surface.json`](v1-stable-surface.json) separately before treating
an RPC signature or behavior as stable.

## Embedding and crate versions

Published Rust crates follow their own SemVer boundary, independently of the
daemon's narrow v1 contract. Each crate's README carries its version and
compatibility line, and its changelog records per-release changes;
[`embedding.md`](embedding.md#7-published-crate-release-boundary) covers
coordinated dependency upgrades. A daemon
release or an inventoried daemon surface does not make an internal workspace
crate a supported library API.

## Bird's Eye adapter compatibility

`birdwatcher-adapter` has a separate, bounded compatibility contract. The claim
is verified IXP Manager 7.4 Bird's Eye API compatibility with documented
BIRD-internal divergences, for the pinned consumer surface and allow-list in
the [executable contract](../../tests/compat/ixp-manager-birdseye/contract.json).
It is not a claim of unqualified Bird's Eye compatibility and does not enlarge
the native daemon v1 inventory. The adapter's `api.version` reports rustbgpd
product identity, not a Bird's Eye version promise.

See the [interop contract description](../interop.md#ixp-looking-glass-contract-oracle)
for the tested boundary, upstream pins, and unsupported behavior.

## Upgrade navigation

- Daemon operators: read the [CHANGELOG](../../CHANGELOG.md), the
  [v1 compatibility rules](v1-stable-contract.md#compatibility-rules), and the
  [deployment upgrade procedure](../how-to/deployment.md#upgrade).
- Rust embedders: follow the
  [published-crate release boundary](embedding.md#7-published-crate-release-boundary).
- Adapter operators: follow the pinned
  [Bird's Eye contract oracle](../interop.md#ixp-looking-glass-contract-oracle).
