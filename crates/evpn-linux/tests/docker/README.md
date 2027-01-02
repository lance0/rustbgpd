# Docker harness — privileged netns tests

Local Docker-driven runner for the privileged tests in
`crates/evpn-linux/tests/` and `src/fib_runtime.rs`. Lets contributors
exercise the `EVPN_LINUX_NETNS=1` gated tests without needing
iproute2 / iputils-ping / a specific Rust toolchain pre-installed on
the host, and without leaking netnses into the host namespace on a
panicked test.

Same shape as the xfr `docker/` repro harness — single-purpose
Dockerfile + shell helper + this README.

## Build

```
bash crates/evpn-linux/tests/docker/run-netns-tests.sh
```

The helper builds `rustbgpd-netns-tests:latest` on first run and
caches it. Subsequent runs reuse the image unless the Dockerfile is
newer than the cached image.

Manual build (if you prefer to drive Docker yourself):

```
docker build \
  -f crates/evpn-linux/tests/docker/Dockerfile \
  -t rustbgpd-netns-tests \
  .
```

## Run

```
bash crates/evpn-linux/tests/docker/run-netns-tests.sh           # default Gate 8b BUM tests
bash crates/evpn-linux/tests/docker/run-netns-tests.sh spike     # shell spike only
bash crates/evpn-linux/tests/docker/run-netns-tests.sh roundtrip # netlink round-trip only
bash crates/evpn-linux/tests/docker/run-netns-tests.sh fdb_nhg   # FDB nexthop groups
bash crates/evpn-linux/tests/docker/run-netns-tests.sh fdb_nhg_roundtrip # FDB-NHG round-trip only
bash crates/evpn-linux/tests/docker/run-netns-tests.sh fdb_nhg_cve # FDB-NHG nolearning guard only
bash crates/evpn-linux/tests/docker/run-netns-tests.sh fib_runtime # ADR-0061 FIB runtime
bash crates/evpn-linux/tests/docker/run-netns-tests.sh link_carrier # ADR-0085 carrier monitor
bash crates/evpn-linux/tests/docker/run-netns-tests.sh ac_gate # AC-gate port-state round-trip
bash crates/evpn-linux/tests/docker/run-netns-tests.sh nexthop_raw # all five raw nexthop tests
bash crates/evpn-linux/tests/docker/run-netns-tests.sh foreign_state_l2 # L2 foreign takeover and PVID-only siblings
bash crates/evpn-linux/tests/docker/run-netns-tests.sh foreign_state_l2_dst # owned FDB destination drift repair
bash crates/evpn-linux/tests/docker/run-netns-tests.sh foreign_state_nhid # reserved-NHID non-clobber
bash crates/evpn-linux/tests/docker/run-netns-tests.sh foreign_state_l3 # L3 foreign takeover (VRF)
bash crates/evpn-linux/tests/docker/run-netns-tests.sh l3_route_event # route-event wake (VRF)
bash crates/evpn-linux/tests/docker/run-netns-tests.sh dataplane_vlan_fdb # ADR-0089 VLAN FDB proof
bash crates/evpn-linux/tests/docker/run-netns-tests.sh dataplane_port_churn # live ports kept while others are replaced
bash crates/evpn-linux/tests/docker/run-netns-tests.sh dataplane_remote_mac # remote MAC + foreign preservation
bash crates/evpn-linux/tests/docker/run-netns-tests.sh peer_sync_local_fdb # local ES peer MAC forwarding
bash crates/evpn-linux/tests/docker/run-netns-tests.sh vlan_local_mac_attribution # VLAN local MAC attribution
bash crates/evpn-linux/tests/docker/run-netns-tests.sh svd_fdb_vni # LAN-64 SVD explicit FDB VNI proof
bash crates/evpn-linux/tests/docker/run-netns-tests.sh l3_multipath # LAN-70 L3VNI multipath/FDB-NHG proof
bash crates/evpn-linux/tests/docker/run-netns-tests.sh l3_all_active_writer # LAN-76 all-active Type 5 L3 writer proof
bash crates/evpn-linux/tests/docker/run-netns-tests.sh first_install_exclusive # first Type 5 install never replaces a hidden route
bash crates/evpn-linux/tests/docker/run-netns-tests.sh l3_single_path_cycle # route/neighbor/FDB lifecycle (VRF)
bash crates/evpn-linux/tests/docker/run-netns-tests.sh l3_foreign_route_cycle # foreign route preservation (VRF)
bash crates/evpn-linux/tests/docker/run-netns-tests.sh l3_router_mac_fdb_drift # L3 Router-MAC FDB drift repair (VRF)
bash crates/evpn-linux/tests/docker/run-netns-tests.sh route_dump_skip_decision # lookup of a route missing from a full read (VRF)
```

`--cap-add=NET_ADMIN` is required for `bridge link set ... flood off`
(the Gate 8b primitive). `--cap-add=SYS_ADMIN` is required for
`ip netns add` (which calls `unshare(CLONE_NEWNET)`, gated by
`CAP_SYS_ADMIN` per `unshare(2)`). The harness does **not** use
`--privileged` — both caps together are tighter than full privilege
and pass on hardened CI runners that ban privileged containers.

The repo is bind-mounted at `/work`; cargo's registry and the
workspace `target/` directory ride named volumes
(`rustbgpd-netns-tests-cargo` and `rustbgpd-netns-tests-target`) so
warm reruns take seconds instead of minutes. Override
`CARGO_CACHE_VOL` / `TARGET_CACHE_VOL` env vars to share or isolate
caches across runs.

## What it actually exercises

| Filter       | Test                                                    | What it covers                                                     |
| ------------ | ------------------------------------------------------- | ------------------------------------------------------------------ |
| `spike`      | `bum_filter_spike_validates_kernel_primitive`           | Shell-driven topology + `ping -b` + `bridge link set` flag toggle |
| `roundtrip`  | `linux_dataplane_set_bum_port_flags_round_trip`         | `LinuxDataplane::apply` → `RTM_SETLINK` → `bridge -d link show`   |
| `fdb_nhg`    | `netns_fdb_nhg`                                         | ADR-0059 FDB nexthop group install / update / teardown            |
| `fdb_nhg_roundtrip` | `round_trip_install_and_remove_fdb_nhg`          | FDB-NHG member + group + FDB-row install, dump, and teardown      |
| `fdb_nhg_cve` | `cve_guard_blocks_install_when_learning_enabled`        | CVE-2025-39851 nolearning readiness guard for FDB-NHG installs   |
| `fib_runtime` | `fib_runtime::tests::netns_*`, `main_protection::netns_*`, `recursive::netns_*` | ADR-0061 route ownership, multipath, next-hop recovery, recursive next hops, and the main table |
| `link_carrier` | `link_carrier_monitor_tracks_veth_carrier_transitions` | RTNLGRP_LINK carrier transitions |
| `ac_gate` | `linux_dataplane_set_ac_port_state_round_trip` | AC-gate port state and flood-flag preservation |
| `nexthop_raw` | `netns_nexthop_raw` | all five raw nexthop socket tests |
| `foreign_state_l2` / `foreign_state_l2_dst` / `foreign_state_nhid` | `netns_foreign_state` L2/NHID tests | foreign takeover, PVID-only sibling preservation and stale-plan checks, refused MAC writes, owned destination drift repair, and reserved-NHID non-clobber |
| `foreign_state_l3` / `l3_route_event` | exact VRF-dependent tests | L3 foreign takeover, return of lost and refused routes and neighbors, and route-event wake latency |
| `dataplane_vlan_fdb` | `linux_dataplane_programs_vlan_scoped_remote_mac_add_remove` | ADR-0089 VLAN-scoped single-dst FDB add/remove and scoped delete |
| `dataplane_port_churn` | `linux_dataplane_keeps_live_ports_while_others_are_replaced` | Readiness and the port list keep every live port while about 300 others are deleted and recreated |
| `peer_sync_local_fdb` | `linux_dataplane_peer_sync_local_fdb_forwards_with_flood_off` | Peer-sync local ES forwarding with flood off, VLAN isolation and foreign-row preservation |
| `dataplane_remote_mac` | `linux_dataplane_programs_remote_mac_with_extern_learn` | Remote MAC install/remove shape plus foreign-entry preservation |
| `vlan_local_mac_attribution` | `linux_dataplane_attributes_vlan_local_mac_observations` | Same-MAC observations attributed independently across two VLANs |
| `svd_fdb_vni` | `svd_topology_is_ready_and_programs_vni_scoped_fdb_rows` | LAN-64 collect-metadata VXLAN Ready + explicit `src_vni` FDB programming / scoped-delete proof |
| `flood_list` | `linux_reconcile_programs_imet_flood_rows_and_spares_foreign_entry` | Reconcile actor programs one zero-MAC ingress-replication row per remote VTEP, removes exactly a withdrawn one, and never touches a foreign static zero-MAC entry |
| `flood_list_recreated_bridge` | `recreated_bridge_` | Both bridge recreation orders: a failed NotReady drain or a withdrawal while the bridge is missing does not suppress removing the flood row once the bridge returns |
| `svd_flood_list` | `linux_reconcile_programs_svd_flood_rows_per_vni` | The same flood rows on an SVD port, scoped per VNI with `src_vni` |
| `l3_multipath` | `l3vxlan_all_active_multipath_kernel_shape` | LAN-70 L3VNI route multipath acceptance, same-MAC FDB collapse, and FDB-NHG lifecycle |
| `l3_all_active_writer` | `linux_reconcile_actor_installs_and_withdraws_all_active_l3_writer` | LAN-76 production actor all-active Type 5 writer install + withdraw proof. The selector is a prefix, `linux_reconcile_actor_`, so it also runs the other actor tests of this file, for example the withdrawal of a local route behind a filtered route |
| `first_install_exclusive` | `linux_exclusive_create_keeps_hidden_routes` | First Type 5 install uses exclusive create; hidden foreign routes on IPv4/IPv6 single and multipath stay; the keyed lookup classifies them foreign |
| `l3_single_path_cycle` | `linux_dataplane_installs_and_withdraws_l3_triple` | Single-path route, neighbor, and FDB install/withdraw lifecycle |
| `l3_foreign_route_cycle` | `linux_dataplane_foreign_route_survives_l3_cycle` | Foreign route preserved through an independent L3 lifecycle |
| `l3_router_mac_fdb_drift` | `linux_reconcile_actor_restores_deleted_l3_router_mac_fdb_rows` | Keyed lookup confirmation and drift repair of deleted or kind-mismatched single-destination and group-backed L3 Router-MAC FDB rows |
| `route_dump_skip_decision` | `route_dump_skip_decision` | Every kernel answer about a local route that a full route read left out, IPv4 and IPv6, and an IPv4 read that skips a live route |
| `all` (default) | Gate 8b BUM tests                                    | both Gate 8b BUM tests                                             |

The shell spike asserts the five load-bearing invariants (DF allows,
Non-DF blocks all three BUM classes, known-unicast survives, restore
is symmetric, FDB programming unaffected). The Rust round-trip
asserts that the netlink-attribute encoding actually lands the
expected `flood off / mcast_flood off / bcast_flood off` triplet on
the kernel-side bridge port.

The ADR-0061 FIB runtime tests in the `rustbgpd` crate create Linux
network namespaces, install routes only into
the configured non-reserved table, assert table / metric / gateway /
`proto bgp` shape, preserve existing foreign routes, withdraw only
daemon-owned rows, drain owned rows on shutdown, and treat a route that
was externally deleted before withdraw as idempotent. The tests also cover
multipath and weighted ECMP, unresolved retry on a covering route event,
address aliases, and link-local recovery.

## Kernel requirements

- Linux >= 4.12 on the **host** for the Gate 8b BUM selectors (the
  container shares the host kernel; `IFLA_BRPORT_BCAST_FLOOD` was
  added in 4.12).
- Linux >= 5.8 on the **host** for the ADR-0059 FDB-NHG selectors
  (`RTM_NEWNEXTHOP` / `NHA_FDB` support).
- Netns-capable Linux for the ADR-0061 `fib_runtime` selector; it
  uses ordinary route-table operations rather than FDB nexthop
  groups.
- A kernel and iproute2 with VXLAN `external` / `vnifilter`, bridge
  VLAN tunnel mapping, and FDB `src_vni` support for the LAN-64
  `svd_fdb_vni` selector.
- A kernel and iproute2 with VRF, L3 VXLAN, route multipath, and FDB
  nexthop group support for the LAN-70 `l3_multipath` selector. The
  `l3_single_path_cycle` and `l3_foreign_route_cycle` selectors need the same
  VRF and L3 VXLAN substrate but do not add capabilities beyond the harness's
  existing `NET_ADMIN` + `SYS_ADMIN` envelope.
- `CONFIG_NET_NS=y` and `CONFIG_BRIDGE=y` in the host kernel
  (universal on modern Linux).

## Why a separate harness vs the existing `EVPN_LINUX_NETNS=1` path

Running `sudo -E env EVPN_LINUX_NETNS=1 cargo test ...` directly on
the host still works and is the right path for active development.
This harness is the right path when:

- The local host kernel is too old, but you have access to a Docker
  daemon backed by a modern kernel (for example Docker Desktop's VM
  or a remote Linux daemon).
- You're reviewing a PR and want to run the tests without installing
  iproute2 / iputils-ping / sudo'ing.
- You want strong cleanup guarantees — a panicking test inside the
  container can't leak netnses into the host namespace, since the
  container's own network namespace tears down on `--rm`.

Both paths exercise the same test code; the harness is just a
container around it.

## CI integration

The default Gate 8b BUM selector is wired into PR-CI via the
`evpn_bum_filter_kernel` job in `.github/workflows/ci.yml`. Every PR
runs the shell spike and Rust round-trip against the GitHub-hosted
runner's kernel (Ubuntu 24.04, kernel 6.x — well past the 4.12 floor
for `IFLA_BRPORT_BCAST_FLOOD`).

The kernel-dataplane workflow names its CI-gated privileged selector
inventory explicitly; its L3/VRF selectors run only when the existing
host VRF-availability probe succeeds.

The CI step pre-builds the harness image with `docker/build-push-action`
+ GHA layer caching, then invokes `run-netns-tests.sh` with
`SKIP_BUILD=1` so the helper reuses the pre-built image rather than
re-running its mtime-based rebuild check (which always fires on a
fresh checkout). Warm CI runs complete in roughly 1-2 min; cold
runs (image cache miss) in ~2-3 min.

`SKIP_BUILD=1` is also the right env var when chaining the harness
into other automation — set it whenever you've already produced
the image via some other path and don't want the helper to
second-guess.
