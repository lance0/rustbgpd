# Kernel Dataplane Runner

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

The `Kernel Dataplane` workflow (`.github/workflows/kernel-dataplane.yml`) runs
the privileged Linux dataplane interop suite on **GitHub-hosted `ubuntu-latest`**
runners. A spike on 2026-05-25 confirmed the hosted Azure-kernel VM provides
everything these tests need; the suite previously targeted a self-hosted runner,
which has been **retired**.

## Why hosted works

The hosted `ubuntu-latest` runner is a full VM with **passwordless `sudo`**, so
job steps run privileged kernel operations directly (`ip netns`, `modprobe`,
`docker run --cap-add=…`, `containerlab deploy`). The one gap is that the slim
Azure kernel ships without the `vrf` module — it is supplied on demand by
`linux-modules-extra-$(uname -r)` (see `setup-dataplane-host` below). Everything
else the suite needs is present: bridge + VXLAN, FDB nexthop groups
(`NDA_NH_ID`, kernel ≥ 5.8), real netns route tables, `CONFIG_TCP_AO`, and
UDP/3784 and UDP/4784 for BFD.

> The privileged-in-*container* restriction (the single-CPU "ubuntu-slim" /
> `container:`-job runners) does **not** apply here: these jobs run their steps
> directly on the VM, and the netns harness adds caps to its *own* child
> container via `docker run --cap-add=NET_ADMIN --cap-add=SYS_ADMIN`.

## Workflow preparation and per-job setup

Each hosted job has its own VM and Docker daemon. Documentation-only pushes and
pull requests are excluded by the workflow's path filters. Triggered pull
requests then classify their complete diff and can skip lab-independent
changes. A draft pull request runs no labs; marking it ready for review reruns
the workflow on the same head. Triggered main pushes and manual dispatches run
the heavy suite. A primer job warms the shared `rustbgpd:dev` build cache from
the checked-out source. Each topology job still builds and loads its own image through
[`setup-dataplane-host`](../../.github/actions/setup-dataplane-host/action.yml),
which calls the pinned
[`install-containerlab`](../../.github/actions/install-containerlab/action.yml)
and [`install-grpcurl-artifact`](../../.github/actions/install-grpcurl-artifact/action.yml)
actions, ensures `jq` is present, and loads the kernel modules. The `vrf` load
is best-effort and exposes a `vrf-available` output: if the matching
`linux-modules-extra-$(uname -r)` is not yet in the apt mirror, VRF-dependent
receipts **skip with a notice** (as do the netns job's L3 selectors).

For M43, a separate preparation job verifies the manifest-pinned BIRD source
archive. If all downloads are unavailable, this preparation stage skips M43;
if downloads arrive but none passes verification after retries and fallback,
the workflow fails. M43 restores or fetches and verifies that same archive
through
[`stage-bird3-artifact`](../../.github/actions/stage-bird3-artifact/action.yml)
before building its image. GoBGP labs likewise use the pinned
[`stage-gobgp-artifact`](../../.github/actions/stage-gobgp-artifact/action.yml)
action. Archive and image caches share inputs between isolated jobs; Docker
daemon state stays local to each VM.

Because every job rebuilds from a clean VM, stale `clab-*` topology
accumulation cannot happen across jobs (this obsoletes issue #188 — there is no
persistent host to sweep).

## Retry + telemetry

`.github/actions/run-interop-test` deploys → runs → destroys each topology with
bounded retry, and records per-job **retry telemetry** to the job summary
(topology, attempts used, result, whether a retry absorbed a transient failure —
issue #187) so reviewers can distinguish real stability from flake masking.

## What runs

- M36: EVPN VTEP receive-side FDB programming against FRR.
- M37 / M37+IP: EVPN local MAC / MAC+IP origination against FRR.
- M38: EVPN DF election + Type 1/4 origination (rustbgpd ×2).
- M39: EVPN Type 5 symmetric Interface-less IRB against FRR (uses `vrf`).
- M39b: EVPN auto-derived Route Targets, cross-vendor against FRR (uses `vrf`).
- M68: EVPN GW-IP overlay-index Type 5 consumed by FRR
  `enable-resolve-overlay-index` (uses `vrf`).
- M47: EVPN runtime tenant teardown against FRR.
- M48: EVPN runtime tenant teardown over the kernel L3 datapath (uses `vrf`).
- M40: EVPN aliasing dataplane ECMP via FDB nexthop groups against FRR EVPN-MH.
- M42: ADR-0061 configured-table unicast FIB runtime against FRR.
- M58: ADR-0061 runtime `[[fib_tables]]` CRUD against FRR and the real kernel
  (`SetFibTable` / `DeleteFibTable` / `ListFibTables`, persistence, and
  key-move withdraw/install).
- M50: ADR-0066 unicast multipath/ECMP FIB install against two FRR peers.
- M52: ADR-0066 multipath-relax against two FRR peers in different ASes.
- M53: ADR-0069 BGP unnumbered / IPv6 link-local peering with scoped FIB ECMP
  against two FRR peers over unnumbered links.
- M53b: ADR-0142 interface-only neighbor discovery and carrier recovery with
  two FRR peers and kernel-generated link-local addresses, plus a third FRR
  peer that sends no RAs and is learned from its inbound connection.
- M53c: two neighbors that share one EUI-64 link-local address on parallel
  links to the same FRR router, with scoped route refresh, carrier loss and
  neighbor deletion on one link.
- M53d: two interface-only neighbors that learn one EUI-64 link-local
  address on parallel links to the same FRR router.
- M51: ADR-0067 single-hop BFD + RFC 5882 coupling against FRR `bfdd`.
- M51b: single-hop BFD for dynamic-range sessions against FRR `bfdd`.
- M108: RFC 5883 multihop BFD + RFC 5882 coupling against FRR `bfdd` over
  routed /32 loopbacks.
- M43: TCP-AO dynamic `/24` queued-child reconciliation plus full live
  add/select/deprecate/delete rotation against BIRD 3.3.3 (conditional on the
  runner advertising `CONFIG_TCP_AO=y`). The deletion phase proves the exact
  sole-survivor inventory, unchanged session, the route present at every sample
  from a 100 ms polling oracle, and authenticated post-delete traffic. A
  separate clean-topology mode SIGKILLs rustbgpd after add-only, while
  selection/deprecation is `awaiting_peer`, and after delete. Every restart
  must use the copied process-durable config, get a new PID, recover fresh
  generation `1/1` / `idle`, re-establish only with TCP-AO, restore the exact
  phase inventory and Current/RNext, and receive the BIRD route again. The
  selection restart first requires authenticated `degraded` Current `2` /
  RNext `13` while BIRD still sends the deprecated key, then `healthy` `3/13`
  only after BIRD switches.
- M60: ADR-0079 EVPN adoption sweep kill-and-restart against FRR.
- M61: ADR-0079 EVPN L3 adoption sweep kill-and-restart against FRR (uses
  `vrf`).
- M62: ADR-0079 blackhole adoption sweep kill-and-restart against FRR.
- M65: ADR-0083 single-active failover blackout measurement against GoBGP.
- M66: ADR-0084 ES drain service handover (rustbgpd ×3).
- M67: ADR-0085 link-driven ES drain failover (rustbgpd ×3).
- M69: EVPN preference-DF election against FRR.
- M70: ADR-0089 VLAN-aware bridge FDB attribution against FRR.
- M71: RFC 9136 §4.3 ESI overlay-index Type 5 single-active receive against
  GoBGP (uses `vrf`).
- M72: RFC 9136 §4.3 ESI overlay-index Type 5 all-active receive against
  GoBGP (uses `vrf`).
- M109: EVPN L2 (Type 2 / Type 3, kernel FDB) over an IPv6-only VXLAN underlay
  against FRR.
- M110: EVPN Type 5 symmetric Interface-less IRB over an IPv6-only VXLAN
  underlay against FRR (uses `vrf`).
- M117: EVPN L2 ARP ping across VXLAN through daemon-programmed ingress
  replication flood rows against FRR 10.7.1.
- M121: EVPN all-active forwarding against FRR 10.7.1: preference-DF cells, the
  default-modulo hazard, and the ADR-0140 core-isolation hold, checked against
  the CE's kernel LACP state. The job first tries FRR's dynamic VXLAN FDB entry
  with a nexthop group on the runner kernel; a kernel that rejects it (fixed
  upstream by Linux `7308ef8b4a67`) skips the lab with a warning.
- M123: RFC 9785 Don't-Preempt recovery against Nokia SR Linux 25.10.1.
- Docker netns selectors, in job order — `fdb_nhg`, `fib_runtime`, `blackhole_discard`,
  `bfd_runtime`, `dataplane_vlan_fdb`, `dataplane_port_churn`, `peer_sync_local_fdb`,
  `dataplane_remote_mac`, `vlan_local_mac_attribution`, `macip_vlan_attribution`,
  `port_permanent_mac_filter`, `local_hosts_startup`, `foreign_bridge_local_hosts`,
  `bridge_vlan_reload`, `local_hosts_overflow`, `local_hosts_ips_startup`,
  `svd_fdb_vni`, `flood_list`, `svd_flood_list`,
  `managed_bridge`, `managed_vxlan`, `managed_svd_vxlan`, `managed_vlan_upper`,
  `managed_ready`, `link_carrier`, `bond_lacp`, `auto_lacp_daemon`, `core_isolation`,
  `core_isolation_daemon`, `fast_external_failover`, `ac_gate`, `nexthop_raw`,
  `foreign_state_l2`, `foreign_state_l2_dst`, `foreign_state_nhid`, `ra_discovery`, and
  `interface_only_neighbors`. Ten further
  L3 selectors run only when the job's `vrf-available` probe loads the `vrf`
  kernel module, and skip otherwise: `l3_multipath`,
  `managed_ip_vrf_ready`, `l3_all_active_writer`, `foreign_state_l3`,
  `l3_route_event`, `l3_single_path_cycle`, `l3_foreign_route_cycle`,
  `l3_router_mac_fdb_drift`, `route_dump_skip_decision`, and
  `first_install_exclusive`.
  Between `blackhole_discard` and `bfd_runtime`, the job also runs a supplementary
  `bfd_runtime_ipv4` step with `AF_INET6` denied by a seccomp profile, proving
  the IPv4 BFD path does not depend on that family. It is deliberately outside
  the canonical selector receipt and the counts below.

The job always publishes a stable `netns-selector-receipt` JSON artifact and a
concise job summary. A selector is recorded only after its harness invocation
succeeds. The finalizer requires all 47 selectors when VRF is available; when
VRF is unavailable it requires the 37 unconditional selectors and records the
ten L3 omissions with reason `vrf_unavailable`. Missing, duplicate, or
unexpected required selectors fail the job.

The automatic selector inventory now includes the four exact direct-netns
proofs that were unique to the retired dispatch-only workflow: remote-MAC
programming, VLAN-scoped local-MAC attribution, the single-path L3 lifecycle,
and foreign-route preservation. They reuse the same Docker capability envelope,
VRF omission policy, receipt artifact, and required aggregate as the rest of
the kernel lane.

## Security model

Jobs run on GitHub's ephemeral hosted VMs, so untrusted PR code never touches a
persistent machine of ours — the custom `kernel-dataplane` Environment approval
gate and `self-hosted` runner group are no longer needed. Fork / first-time
contributor PRs are gated by GitHub's default workflow-approval policy. The
workflow uses `pull_request` (not `pull_request_target`), so PR code runs with
normal pull-request token permissions; no repository secrets are required.
