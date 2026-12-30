# EVPN VTEP alpha-soak checklist

> **Document class: HISTORICAL.** This page preserves a dated decision or observation; its age and scope are part of the evidence.

For current EVPN guidance, see the [EVPN fabric route reflector recipe](../cookbook/evpn-fabric-rr.md), [EVPN VTEP setup](evpn-vtep-setup.md), and the EVPN alpha boundary in the [stability guide](../reference/stability.md).

Post-merge confidence list for the bidirectional EVPN VTEP loop
(Gates 7a + 7b + 7b+1 in v0.15.0; Gates 7b+2 / 7c / 8 / 8b prep /
8b enforcement intent + kernel primitive layered in across v0.16.0
and v0.17.0; Gate 9 symmetric Interface-less IRB end-to-end in
v0.18.0 — PRs #77 / #78 / #79; ADR-0059 aliasing dataplane ECMP
via FDB nexthop groups fully landed in v0.19.0 — PRs
#84 / #86 / #87 / #88 / #89). The branch landed the control-plane,
kernel, L3, and aliasing-ECMP paths; this file tracked what was
still needed to retire residual alpha-VTEP risk before claiming
v1.0-grade production readiness.

Items were checkboxed so individual slices could move independently;
none of them blocked a release on their own. The checkbox states are
as last recorded here; current EVPN status is in the pages linked above.

## CI / observability

- [x] **M36 / M37 / M37+IP / M38 on hosted privileged CI.**
  The earlier VTEP and DF-election smokes now run in the
  `.github/workflows/kernel-dataplane.yml` workflow (GitHub-hosted)
  alongside M39 / M40 / M42 and the Docker netns selectors. This
  closes the reviewer-run coverage gap tracked in
  <https://github.com/lance0/rustbgpd/issues/130>.
- [x] **EVPN local-origination Prometheus counters.** The originator
  now records successful RIB-accepted Type 2 actions in
  `evpn_local_originations_total{action="inject"}` and
  `evpn_local_originations_total{action="withdraw"}`, and failed RIB
  handoff / rejection / reply-drop paths in
  `evpn_local_origination_errors_total{action="inject"}` and
  `evpn_local_origination_errors_total{action="withdraw"}`. During
  M37 or churn soak, inject and withdraw should track the synthetic
  `bridge fdb add` / `bridge fdb del` cadence, while the error
  counter should stay flat.
- [x] **`evpn_local_observations_dropped_total` Prometheus counter.**
  The `RTNLGRP_NEIGH` notify loop now records
  `evpn_local_observations_dropped_total{reason="channel_full"}` and
  `evpn_local_observations_dropped_total{reason="channel_closed"}`
  when a classified kernel local-MAC observation cannot be forwarded
  to the originator. This distinguishes kernel-event loss before the
  originator sees an observation from RIB-side origination failures.
- [x] **`ListEvpnInstances` exposes `originated_local_macs_count`
  per instance.** Gives operators a fast "is the loop alive?" view
  via `rbgp evpn instances` without scraping logs. Human output
  renders `originated-local-macs=N`; JSON and gRPC expose
  `originated_local_macs_count`.
- [x] **24 h MAC-churn soak** of M37 — **PASS, 2026-05-19**. Run
  ID `m37-local-origination-20260518T015056Z`; postmortem at
  `docs/soaks/soak-m37-local-origination-churn-24h.md`. 1 437 samples /
  17 174 churn cycles / 430 400 inject == 430 400 withdraw / 10-of-10
  gates green. PE RSS plateau 19.13 → 23.53 MB, after-warmup
  cumulative slope 0.184 MB/h, clean drain to
  `local_fdb_count=0` and `frr_type2_count=0` at terminal. The
  originator's `BTreeMap<MacAddress, LocalMacOriginationState>`
  retention model behaved as designed (no unbounded growth, all
  entries released on drain). Closes
  <https://github.com/lance0/rustbgpd/issues/134>. Combined with the
  Gate 8b MAC-churn soak (2026-05-16), this clears the gating
  evidence for flipping `apply_bum_enforcement` and
  `apply_aliasing_ecmp` defaults to `true` (ROADMAP P1).
- [x] **~10 h EVPN attribute-intern leak-confirmation soaks on
  v0.45.0 HEAD (`c273118e`)** — **PASS, 2026-07-01**. Two parallel
  runs confirming the
  [#590](https://github.com/lance0/rustbgpd/pull/590) /
  [#592](https://github.com/lance0/rustbgpd/pull/592) intern-GC fix
  stays bounded on the two axes the M67 link-drain soak (2026-06-28)
  did not cover:
  - **M33 50k-route scale** — run `20260701T014045Z`, postmortem
    `docs/soaks/soak-m33-evpn-scale-10h-leak.md`. 600 samples, Loc-RIB held
    50 000, RSS 82.87 → 82.88 MB (slope 0.033 MB/h), 0 flaps / 0
    drops; `analyze-soak.py` verdict `clean`.
  - **Gate 8b MAC-mobility churn + DF flips** — run
    `gate8b-mac-churn-20260701T014434Z`, postmortem
    `docs/soaks/soak-gate8b-mac-churn-10h-leak.md`. 591 samples, ~59 DF
    flips all re-established, `pe1` RSS slope 0.125 MB/h (peak
    34.9 MB), 26 560 deletes + 26 048 MAC moves, drift-repair 0;
    `analyze-gate8b-soak.py` verdict `pass`.
  Both stopped at ~10 h on a conclusive-flat signal (a pre-fix
  ~279 MB/h leak would be +2.8 GB by 10 h; measured +0.01 / +1 MB).
  Leak-confirmation receipts, not default-flip gates.

## Convergence + correctness slices

- [x] **5 s RIB-poll floor for remote-best-path mobility.** Closed
  by Gate 7c — `crates/rib/src/event.rs` exposes an
  EVPN-keyed `EvpnRouteEvent` broadcast and the originator
  consumes it synchronously. The 5 s `QueryEvpnRoutes` poll stays
  as a backstop for `Lagged` subscribers and cold-start cache
  population.
- [x] **MAC-with-IP (Type 2 with host IP) origination.** Closed by
  Gate 7b+2 — three slices on top of v0.16.0. Slice 1 extended the
  existing `RTNLGRP_NEIGH` classifier to recognize `AF_INET` /
  `AF_INET6` neighbours on bridge ifindexes. Slice 2 added
  `LocalMacIpOriginator`, a parallel state machine to
  `LocalMacOriginator` keyed on `(MAC, IP)` with independent
  RFC 7432 §15.1 mobility sequencing. Slice 3 wired the daemon
  correlation under the FRR-style **replace model**: at any time
  at most one of `{MAC-only, MAC+IP}` is advertising for a given
  MAC. Operator prerequisite: the bridge must have
  `neigh_suppress on` per-VXLAN-port so the kernel routes ARP/ND
  bindings into the bridge's neighbour table. M37+IP
  containerlab smoke (operator-run, privileged) covers the
  end-to-end FRR replace flow.
- [x] **`advertise_svi_mac` consumption.** Closed — the Linux
  dataplane captures the bridge link-layer address during link
  inventory, surfaces it on `InstanceDataplaneStatus.bridge_mac`,
  and the daemon's `src/evpn_svi.rs` task subscribes to the
  `DataplaneReport` broadcast to originate / withdraw the Type 2
  on `Ready` ↔ `NotReady` transitions and bridge MAC drift. Pairs
  with `sticky_macs` (ADR-0056) — listing the bridge MAC there
  marks the originated SVI Type 2 sticky.
- [x] **RFC 7432 §15.1 duplicate-MAC M/N detector + local-origin
  suppression action** (M=180 s, N=5 moves by default). The
  per-instance `duplicate_mac_detection` config defaults to
  `action = "detect"` and can opt into `action = "suppress_local"`,
  which withdraws and suppresses locally-originated Type 2 MAC-only and
  MAC+IP routes for the offending `(VNI, MAC)` until
  `recovery_seconds` elapses. Observability:
  `evpn_duplicate_mac_moves_total{vni,mac}`,
  `evpn_duplicate_mac_first_move_timestamp_seconds{vni,mac}`,
  `evpn_duplicate_mac_threshold_exceeded_total{vni,mac,action}`, and
  `evpn_duplicate_mac_quarantine_active{vni,mac}`.
- [x] **Duplicate-MAC receive-side remote-FDB intent filtering.**
  Active `suppress_local` quarantines are published from the originator
  to the EVPN dataplane supervisor. The supervisor filters matching
  Type 2 `(VNI, MAC)` entries out of `DataplaneIntent.remote_macs`, so
  Linux FDB / NHG reconciliation stops programming forwarding state for
  a quarantined remote MAC while Loc-RIB, RR reflection, and
  `ListBestEvpnRoutes` remain visible.
- [x] **Duplicate-MAC remote route-processing suppression.** During an
  active `suppress_local` quarantine, EVPN Type 2 MAC-only and MAC+IP
  best-path changes still refresh the originator's remote contender
  caches, but no longer drive `on_remote_changed` /
  `on_remote_ip_changed` route-processing callbacks. This preserves
  Loc-RIB, RR reflection, and `ListBestEvpnRoutes` visibility while keeping
  local Type 2 originations suppressed until timed recovery.
- [x] **Duplicate-MAC loop-protection completion (#139).** Remote-route
  processing suppression, receive-side intent filtering, and the manual
  clear API (`ClearDuplicateMacQuarantine` / `rbgp evpn
  clear-duplicate-mac`) all shipped. Explicit kernel drop / filter
  primitives remain an optional future enhancement, not a blocker.
- [x] **Sticky MAC anti-spoof config schema.** Closed by ADR-0056
  — `[[evpn_instances]].sticky_macs` lists MACs to mark with the
  RFC 7432 §15.2 sticky bit on origination. **Not** a static FDB:
  the daemon does not synthesize routes for these MACs, only marks
  Type 2s emitted as a result of normal kernel learning (or
  SVI-MAC origination when `advertise_svi_mac = true`). Quarantine
  action remains deferred — sticky-bit origination ships without
  any automatic detect-and-defend behavior on top of it.

## Larger follow-on gates (beyond the v0.15.0 bidirectional-loop
landing, tracked here for visibility)

- [x] **Gate 8 — multi-homing foundation + observable DF election.**
  Type 4 ES + Type 1 EAD-per-ES + Type 1 EAD-per-EVI origination,
  RFC 7432 §8.5 service carving, RFC 8584 §3 algorithm negotiation,
  Prometheus `evpn_df_role` surface + `evpn_df_role_changes_total`
  counter, M38 smoke topology. **Forwarding enforcement was deferred
  from Gate 8 and is now covered by the Gate 8b alpha items below.**
- [x] **Gate 8b prep — ES-Import RT + ESI Label origination.**
  Auto-derived ES-Import RT extcomm (RFC 7432 §7.6) on Type 4 ES
  routes, ESI Label extcomm (RFC 7432 §7.5) on Type 1 EAD-per-ES
  with `single_active = false` (Gate 8 default). M38 driver asserts
  both extcomms appear on the wire. No wire codec change.
- [x] **Gate 8b enforcement intent foundation.** DF-election role
  state now feeds the EVPN Linux dataplane supervisor as a portable
  `(ESI, VNI)` BUM-enforcement table. The reconciler resolves bridge,
  VXLAN ifindex, and CE-facing port identity and reports the desired
  `allow` / `suppress` action in `DataplaneReport`, but still does
  not mutate kernel filters.
- [x] **Gate 8b multi-homing enforcement — end-to-end wired,
  default-on since v0.23.0 with explicit opt-out, validated on a real
  kernel.** Closes the loop
  from DF election to kernel split-horizon. The per-port
  `bridge link set ... flood off mcast_flood off bcast_flood off`
  triplet on the CE-facing bridge port is the chosen primitive
  (proven by the privileged netns spike at
  `crates/evpn-linux/tests/scripts/netns-bum-filter-spike.sh`; the
  `EVPN_LINUX_NETNS=1`-gated cargo binaries driven by
  `scripts/test-evpn-linux-netns.sh` re-verify the same triplet); five
  load-bearing invariants hold: DF allows, Non-DF blocks broadcast / multicast /
  unknown-unicast, known-unicast forwarding survives Non-DF,
  toggle is symmetric, `extern_learn` FDB add/del succeeds
  regardless of mode. The pure-logic plan
  (`crates/evpn-linux/src/bum_filter.rs`) maps
  `BumEnforcementStatus` → `Vec<BumPortFlagPlan>` with
  most-restrictive-wins on collisions and auto-restore for
  disappeared ports; `LinuxDataplane::apply` consumes
  `DataplaneOp::SetBumPortFlags` and issues `RTM_NEWLINK` with
  the `IFLA_BRPORT_*_FLOOD` triplet; the reconcile actor emits
  the diff each pass, with per-port `last_bum_plan` updates
  gated on apply success so failed ports keep retrying. Top-level
  `apply_bum_enforcement: bool` TOML field on `Config` defaults
  `true` since v0.23.0; explicit `false` retains the prior
  observe-only posture, with the resolved plan still flowing through
  `DataplaneReport.bum_enforcement` for visibility. Changing the field
  remains restart-required. **Validated against a real kernel via
  the Docker harness at `crates/evpn-linux/tests/docker/`** —
  spike + Rust netlink round-trip both green, confirming the
  `RTM_NEWLINK + IFLA_LINKINFO + IFLA_INFO_PORT_DATA +
  IFLA_BRPORT_*_FLOOD` encoding actually lands the desired flag
  triplet on the kernel-side bridge port. **The harness is wired
  into PR-CI** (`evpn_bum_filter_kernel` job in
  `.github/workflows/ci.yml`), so a netlink-attribute encoding
  regression can't slip past review. Gate 8b's 2026-05-16 MAC-churn
  soak and M37's 2026-05-19 local-origination soak both passed before
  the default flipped.
- [x] **Per-ESI label allocator landed** (`crates/evpn/src/label_allocator.rs`).
  `EsiLabelAllocator` with stable `(ESI -> label)` assignments,
  free-list reuse, and synth-first strategy so operators on the
  Gate 8b prep upgrade path see no label change unless they hit a
  real collision. Replaces the deterministic
  `synthesize_esi_label` previously vulnerable to bytes-[4..7]
  collisions across operator-chosen ESIs.
- [x] **DF-role-aware (ESI-aware) MAC origination landed**
  (`src/evpn_originator/` — the ESI-aware origination code is in
  `src/evpn_originator/rib_write.rs`). Type 2 NLRIs for MACs learned on a
  VNI in a configured `[[ethernet_segments]]` block now carry the
  segment's ESI; peers can resolve aliasing alternatives via
  RFC 7432 §14. SVI MACs stay ESI=0 (L3 next-hop, not CE-side).
- [x] **Aliasing resolver landed** (`crates/evpn/src/aliasing.rs`).
  Pure-logic `AliasIndex` over EAD-per-EVI advertisements; lookup
  by `(ESI, EthernetTag)` returns deduped `Vec<IpAddr>` of VTEPs
  that can reach the segment. Shovel-ready for the projection
  layer's `RemoteMacEntry::alias_vtep_ips` wiring slice and the
  dataplane's ECMP-to-multiple-VTEPs forwarding slice.
- [x] **Aliasing receive-side projection + dataplane wiring
  landed.** The daemon's projection layer resolves
  `RemoteMacEntry::alias_vtep_ips` for non-zero-ESI Type 2 routes
  by combining them with EAD-per-EVI advertisements via the
  `AliasIndex`. The supervisor at `src/evpn_dataplane.rs` plumbs
  both Type 2 and EAD-per-EVI through from the RIB.
  [ADR-0059](../adr/0059-evpn-aliasing-fdb-nexthop-groups.md) is
  fully shipped in v0.19.0 across four implementation slices
  (PRs #84 / #86 / #87 / #88) plus the M40 hosted
  smoke (PR #89): slice 1 added `RemoteMacEntry::alias_group_key`
  + same-AF projection invariant; slice 2 added the
  `nexthop_raw` raw-netlink primitive (rtnetlink 0.24 still has
  no nexthop API); slice 3a added the state types, apply
  primitive, and CVE-2025-39851 inline guard; slice 3b is the
  operational-behavior-change slice that wires the FDB nexthop
  group programming into the reconcile actor's apply path
  (Pass 1b diff, `NexthopOps` impls on LinuxDataplane +
  InMemoryDataplane, startup NHID adoption with snapshot-aware
  retention, partial-install rollback, three-key-space retry
  schedule). Multi-homed Type 2 routes now program an FDB
  nexthop group via `NDA_NH_ID` on the receive path. M40 in
  PR #89 validated end-to-end against FRR EVPN-MH 10.3.1 —
  16/16 PASS first-shot with the expected `NHG_TAG | n` /
  `VTEP_NH_TAG | n` tag scheme and a clean drain-to-single-dst
  transition. Slice 3.5 follow-ups shipped in v0.20.0 — PRs
  #91 (operator `apply_aliasing_ecmp` off-switch), #92 (periodic
  `RTM_GETNEXTHOP` drift recovery), and #93 (homogeneous IPv6
  alias members).
- [x] **Privileged EVPN Linux netns wrapper.**
  `scripts/test-evpn-linux-netns.sh` runs the local real-kernel
  validation bundle in one command: Gate 8b BUM port flags, Gate 7b
  single-dst VTEP FDB programming, Gate 9 L3 route / neighbor / FDB
  programming, ADR-0059 FDB-NHG, and ADR-0059 raw `nexthop_raw`. The
  script preflights Linux, `cargo`, iproute2 / `ping`, and
  network-namespace privileges before setting `EVPN_LINUX_NETNS=1`
  and running the gated cargo test binaries sequentially.
- [x] **Mass-withdraw receive-side filter landed (RFC 7432 §8.4).**
  The stateless projection in `src/evpn_dataplane.rs` derives
  EAD-per-ES reachability from each RIB snapshot. Missing EAD-per-ES
  flushes all-active routes and single-active routes with no eligible
  survivor; a single-active route with eligible survivors remains
  projected and is retargeted to the selected survivor. RIB route-event
  wakeups prompt recomputation, with the periodic reconcile as backstop.
- [x] **Gate 8b — multi-homing enforcement validated under MAC
  churn.** The MAC-churn 24 h soak passed (slice 1 below). Slice 2
  (optional import-side ES-Import RT filtering) is a separable
  follow-up, not a production-default blocker. The aliasing-dataplane
  slice landed via ADR-0059, see above.
  1. **MAC-churn variant of the 24 h BUM-state soak.** Single-pass
     primitive validation already landed via the Docker harness; the
     baseline 24 h BUM-state soak completed 2026-05-11
     (full postmortem: [`docs/soaks/soak-gate8b-24h-bum-state.md`](../soaks/soak-gate8b-24h-bum-state.md)).
     PE1 RSS plateaued at 13.9453 MB after a one-time 3h 32m settle
     and stayed there for the remaining 20.5h (steady-state slope
     0.000 MB/h); all 142 flip events kept the BUM-port flag
     triplet on the expected side of every DF transition. The
     **MAC-churn variant** (FDB programming concurrent with flag
     flips) is what gates the combined enforcement + origination
     paths under realistic timing.
     - [x] Harness built: `tests/soak/run-gate8b-mac-churn-soak.sh`.
       Sibling to the BUM-state runner with a bounded rotating
       MAC pool (default 512, target 256) driving sustained
       `bridge fdb add / del / move` ops on each PE's CE bridge
       port; pre-churn `wait_established` gate refuses to start
       the validation if BGP never converges; `verify_topology_link`
       asserts the clab veth before AND after every flip;
       process-restart flip path (`pkill -TERM rustbgpd`) preserves
       the clab `eth1`/`10.0.0.x` so post-flip BGP can actually
       re-establish.
     - [x] 1 h dry-run soak — **PASSED** 2026-05-15
       ([`docs/soaks/soak-gate8b-mac-churn-1h.md`](../soaks/soak-gate8b-mac-churn-1h.md)).
     - [x] 24 h soak — **PASSED** 2026-05-16
       ([`docs/soaks/soak-gate8b-mac-churn-24h.md`](../soaks/soak-gate8b-mac-churn-24h.md)).
       0 FATAL / WARN / topology-loss across 24 h 0 m 14 s, 69
       complete DF-flip cycles, ~478 K FDB ops, PE1 RSS settled
       to a 17.23–18.93 MB plateau (peak 18.93 MB ≪ 100 MB gate;
       slope envelope 0.08 MB/h ≪ 1 MB/h gate), 0 ADR-0059 drift
       events. **This unblocks the production-default flip of
       `apply_bum_enforcement` and `apply_aliasing_ecmp` to
       `true`.**
  2. **Local DF-election ES-Import RT filtering.** The daemon now
     honors the ES-Import RT it already originates on Type 4 ES
     routes when building the local DF-election candidate set:
     remote Type 4 routes with a missing or mismatched ES-Import RT
     are ignored for local DF election, while `QueryEvpnRoutes`,
     `ListBestEvpnRoutes`, and RR reflection still expose the complete
     EVPN Loc-RIB for observability.
- [x] **Gate 9 — symmetric Interface-less IRB end-to-end (v0.18.0).**
  Per-VRF IP routes via Type 5, MAC-VRF + IP-VRF separation,
  Router MAC extended community lifecycle, the symmetric IRB
  packet path through the kernel. Full readiness + origination +
  import + L3 FIB programming chain shipped in v0.18.0:
  - `[[evpn_ip_vrfs]]` TOML schema + validation, optional
    `ip_vrf` field on `[[evpn_instances]]` (config foundation).
  - Pure-logic `ip_vrf::readiness` probe against ADR-0058 §3's
    seven predicates, with per-failure `NotReady { reasons }`
    surface.
  - Pure-logic `ip_vrf::origination` + `ip_vrf::projection`
    helpers for Type 5 NLRI + RT-keyed import / Router MAC
    enforcement / self-origination filtering.
  - Linux `ip_vrf::dump_ip_vrf_observations` (VRF + L3 VXLAN
    netlink dumps) and `Dataplane::probe_ip_vrfs` trait + Linux
    implementation.
  - `IpVrfTable` plumbed through `DataplaneIntent`; the reconcile
    actor calls `probe_ip_vrfs` each pass and logs `Ready` ↔
    `NotReady` transitions via tracing.
  - `DataplaneReport.ip_vrf_status` rows + `rbgp evpn vrfs
    [NAME]` CLI + `EvpnService.ListIpVrfs` / `EvpnService.GetIpVrf`
    gRPC RPCs so operators read the verdict without scraping logs.
  - **Slice 6 PR A (#77)**: per-IP-VRF kernel-route observation +
    local Type 5 origination. The reconcile actor's per-pass
    `Dataplane::dump_ip_vrf_routes` walks each IP-VRF's `table_id`
    via `RTM_GETROUTE`, runs a conservative classifier
    (connected/static/manual kept; other routing daemons' routes,
    non-forwardable types, link-local / multicast prefixes, and
    routes whose output device is the IP-VRF's own L3 VXLAN are
    filtered), and emits observations on
    `DataplaneReport.ip_vrf_routes`. The daemon mirrors observations
    onto a `tokio::sync::watch` channel that the new L3 originator
    task subscribes to alongside the slice-5 readiness watch.
    The originator's level-triggered diff loop injects Type 5
    routes when the IP-VRF is `Ready` and withdraws them on
    readiness loss; transient kernel-dump failure preserves the
    last-good observation snapshot so a netlink hiccup doesn't
    cascade into a mass withdraw. `IpVrfState.originated_routes_count`
    + three new Prometheus series (observed gauge, filtered
    counter, suppressed counter) expose the surface to operators.

  - **Slice 6 PR B (#78)**: remote Type 5 import + L3 FIB
    programming. The daemon subscribes to the EVPN best-path
    broadcast, runs `project_ip_prefix_routes()` on each
    refreshed RIB view to derive per-IP-VRF target state, and
    drives the kernel through a transactional L3 ownership model
    (`L3OwnedState` in `crates/evpn-linux/src/l3_diff.rs`): per
    `(IpVrfId, prefix)` route install state plus shared
    `kernel_neighbors: BTreeMap<(idx, ip), MacAddress>` and
    `kernel_fdb: BTreeMap<(idx, MacAddress), IpAddr>` so the diff
    catches both refcount changes and value drift (next-hop or
    Router MAC changing under the same prefix triggers
    `.replace()` ops on the kernel-side rows). Four-phase apply
    ordering — route removes → resolution adds (FDB → neighbor)
    → route adds → resolution removes — keeps the kernel in a
    forwarding-safe state across transitions. When a Router MAC
    goes to another VTEP, neighbors that should no longer name
    it are removed before its FDB row is written. Router MAC
    conflicts (two prefixes mapping `(L3VXLAN idx, router_mac)`
    to different next-hops) drop all conflicting prefixes with
    `L3Drop::RouterMacConflict` rather than silently
    misforwarding. Foreign state preservation is enforced by
    diffing only against `L3OwnedState`, never the kernel dump.
    Shutdown drain (`reconcile::drain`) computes
    `compute_l3_diff` against empty intent so the L3 ownership
    state unwinds before exit. Unit tests in `l3_diff.rs` cover
    cold start, refcount, shape change, value drift, Router MAC
    conflict, partial-success cleanup, failed-remove retry,
    NotReady drain, idempotent record, and route-event wakeup
    behavior. Privileged netns integration tests at
    `crates/evpn-linux/tests/netns_l3_install.rs` (gated on
    `EVPN_LINUX_NETNS=1`) re-exec the process inside an `ip
    netns` and assert kernel `ip route show table`, `ip neigh
    show dev`, and `bridge fdb show dev` produce the expected
    rows, with one test pre-loading a `proto static` foreign
    route and verifying it survives our install/withdraw cycle,
    and one test asserting route multicast events wake reconcile
    within the expected window.
    `IpVrfState.installed_routes_count` + install-error counters
    expose the surface to operators.
  - **M39 hosted kernel-dataplane smoke** at
    `tests/interop/m39-evpn-type5-symmetric-irb.clab.yml`
    validates the bidirectional Type 5 path against FRR 10.3.1:
    BGP Established, Type 5 origination both directions, PE1
    kernel route + L3 neighbor + L3VXLAN FDB rows landed,
    `installed_routes_count == 1`, bidirectional `ip vrf exec
    vrf1 ping`, and withdraw on `ip addr del`. Runs automatically
    in the hosted `kernel-dataplane` workflow (the `vrf` module is
    loaded via `linux-modules-extra`; on transient apt-mirror
    kernel skew the vrf-dependent jobs skip with a notice).

  Follow-on optimization once the reconcile-loop integration is
  in place: share one rtnetlink link dump across
  `links::dump_links` (L2) and `ip_vrf::dump_ip_vrf_observations`
  (L3). Today each reconcile pass issues two `RTM_GETLINK`
  round-trips that traverse the same kernel link list. Saves
  one syscall + one allocation per pass; matters under churn.
  Not a correctness blocker.
- [x] **`[[evpn_instances]]` mutation surface (alpha-complete — #210).** The
  ADR-0063 command-driven EVPN coordinator + whole-model
  `EvpnService.ApplyEvpnRuntime` commit these shapes live — single
  L2VNI add/delete/redefine, single IP-VRF add/standalone-delete/redefine,
  single Ethernet Segment add/delete/redefine, atomic tenant teardown of an
  ES-member L2VNI + Ethernet Segment and/or linked IP-VRF in one pass, and
  `ip_vrf` relink (ordered drain/replay across IMET, MAC-only / MAC+IP / SVI
  Type 2, Type 5 / IP-VRF, segment actor, and Linux owned dataplane state, with
  rollback). SIGHUP file-driven reloads reuse the same coordinator for those
  shapes. Only two shapes remain non-live, by design: L3VNI/device/table
  IP-VRF identity changes (restart-required — kernel VRF lifecycle) and
  unsupported dependency cycles (fail closed with a "split the
  request" error).

## Field-readiness gates

- [ ] **bgperf2-style scale**: 100 k local MACs originated by a
  single rustbgpd VTEP, RIB / AdjRibOut / wire encode hot path
  profiled. Reuses the Gate 7b 50 k EVPN scale infrastructure.
- [ ] **Cross-vendor interop sweep**: M37 against Junos and Arista
  in addition to FRR. Junos vMX + cEOS are listed as "stretch"
  targets in `docs/interop.md`; landing one of them would close the
  "RFC 7432 §15 mobility actually interoperates" question
  empirically.
- [x] **Operational runbook** for the bidirectional VTEP path:
  diagnostic flowchart for "MAC learned in kernel but Type 2 not on
  wire" / "remote Type 2 received but FDB not programmed" / "IMET
  drained early on shutdown". The MR debug logs are in place
  (cache-miss in the classifier, originator emit, IMET inject); the
  runbook at `docs/how-to/evpn-vtep-troubleshooting.md` ties them to
  operator-actionable triage steps.

## Reference

- ADR-0054 — Linux dataplane boundary (Gate 7b)
- ADR-0055 — Local-MAC origination boundary (Gate 7b+1)
- ADR-0058 — Gate 9 symmetric Interface-less IRB design
- ADR-0059 — EVPN aliasing dataplane via FDB nexthop groups
- `docs/project/evpn-enablement.md` — gate ladder + still-ahead lists
- `docs/soaks/soak-gate8b-24h-bum-state.md` — Gate 8b BUM-state 24h soak
- `docs/soaks/soak-gate9-slice6-24h-symmetric-irb.md` — Gate 9 slice 6 24h soak
- `docs/how-to/evpn-vtep-troubleshooting.md` — bidirectional VTEP runbook
- `docs/interop.md` — M36, M37 test coverage
- `docs/reference/known-issues.md` — by-design alpha limitations
