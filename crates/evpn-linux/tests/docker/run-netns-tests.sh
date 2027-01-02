#!/usr/bin/env bash
# Run the privileged netns integration tests inside a Docker
# container so the host kernel doesn't need iproute2 / iputils-ping /
# a Rust toolchain pre-installed and the test artifacts can't leak
# netnses into the host.
#
# Two test bundles live here:
#   - Gate 8b BUM port-flag tests (`netns_bum_filter`).
#   - ADR-0059 slice 3b FDB nexthop group tests
#     (`netns_fdb_nhg`) — requires kernel >= 5.8 for NDA_NH_ID.
#   - ADR-0061 Slice 4 general unicast FIB runtime validation
#     (`src/fib_runtime.rs`) — proves configured non-reserved
#     Linux tables receive and drain daemon-owned routes, including
#     ADR-0066 unicast multipath/ECMP install + failover.
#   - ADR-0067 BFD actor validation (`src/bfd_runtime.rs`)
#     — proves the real UDP socket path: TTL/Hop-Limit-255 discard
#     (RFC 5881), decode/demux, the session reaching Up, and
#     detection-timer expiry when the peer goes silent.
#
# Requires:
#   - Docker daemon running on a Linux host with kernel >= 5.8 for
#     the fdb_nhg selectors (>= 4.12 if running only the Gate 8b
#     bundle). The container shares the host's `net` capabilities
#     via `--cap-add=NET_ADMIN --cap-add=SYS_ADMIN --security-opt
#     apparmor=unconfined`.
#   - Repo checkout at the script's grand-grand-grand-parent (the
#     workspace root containing Cargo.toml).
#
# Usage:
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh
#       (default: Gate 8b "all" — both spike + roundtrip)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh spike
#       (Gate 8b spike only)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh roundtrip
#       (Gate 8b netlink round-trip only)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh fdb_nhg
#       (ADR-0059 slice 3b: both fdb_nhg tests)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh fdb_nhg_roundtrip
#       (slice 3b round-trip install/remove only)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh fdb_nhg_cve
#       (slice 3b CVE-2025-39851 guard negative path only)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh fib_runtime
#       (ADR-0061 Slice 4 general unicast FIB runtime validation)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh blackhole_discard
#       (RFC 7999 BLACKHOLE discard withdrawn beside foreign rows at
#        other metrics, which stay untouched)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh bfd_runtime
#       (ADR-0067 BFD actor netns validation)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh bfd_runtime_ipv4
#       (ADR-0067 IPv4-only BFD actor netns validation)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh bgp_unnumbered
#       (ADR-0069 BGP unnumbered Linux/socket primitive spike)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh link_carrier
#       (ADR-0085 RTNLGRP_LINK carrier monitor veth transitions)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh ra_discovery
#       (ADR-0142 Router Advertisement discovery across two netns: learn,
#        carrier loss, interface recreation)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh interface_only_neighbors
#       (ADR-0142 interface-only neighbors: two daemons discover each other
#        by RA, reach Established, survive carrier loss and an address change)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh bond_lacp
#       (802.3ad bond LACP partner read for auto-lacp type 1 ESIs)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh auto_lacp_daemon
#       (daemon binary: auto-lacp segment NotReady -> Ready -> new partner)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh core_isolation
#       (ADR-0140 core-isolation hold controller against real bonds/veths)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh core_isolation_daemon
#       (daemon binary: startup hold, crash + release helper, clean shutdown)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh fast_external_failover
#       (two daemons: carrier loss / admin down / interface delete / address
#        removal tear down directly connected eBGP before the hold timer)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh ac_gate
#       (single-active AC-gate IFLA_BRPORT_STATE round-trip +
#        flood-flag non-clobber proof)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh nexthop_raw
#       (all five raw RTM_NEWNEXTHOP/RTM_DELNEXTHOP proofs)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh foreign_state_l2
#       (L2 foreign takeover, PVID-only siblings, stale-plan checks, lost
#        nexthops, and refused MAC writes)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh foreign_state_l2_dst
#       (owned remote-MAC destination drift repair + unmarked rewrite relinquish)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh foreign_state_nhid
#       (reserved-NHID foreign-object non-clobber proof)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh foreign_state_l3
#       (L3 foreign-takeover, connected-prefix preservation, and refused
#        route writes; requires VRF)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh l3_route_event
#       (route-event wake proof; requires VRF)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh dataplane_vlan_fdb
#       (ADR-0089 VLAN-scoped single-dst FDB add/remove proof)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh dataplane_port_churn
#       (no live port read as gone while other ports are replaced)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh dataplane_remote_mac
#       (remote MAC add/remove plus foreign-entry preservation proof)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh vlan_local_mac_attribution
#       (VLAN-scoped local MAC observation attribution proof)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh local_hosts_startup
#       (hosts learned before startup found on VLAN-aware and unaware bridges)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh foreign_bridge_local_hosts
#       (only the configured one of two bridges with the same VNI has hosts)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh bridge_vlan_reload
#       (hosts follow a changed bridge VLAN and only the old VLAN is withdrawn)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh local_hosts_overflow
#       (hosts whose removal events were lost in a burst are recovered)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh local_hosts_ips_startup
#       (host IPs learned before startup, removed, moved, or revalidating on
#        VLAN-unaware and VLAN-aware bridges)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh svd_fdb_vni
#       (SVD collect-metadata explicit FDB VNI proof, plus the foreign-row
#       held nexthop group proof; the whole netns_svd binary)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh flood_list
#       (IMET ingress-replication zero-MAC flood rows: add, withdraw one,
#        foreign entry preserved, shutdown drain)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh svd_flood_list
#       (the same flood rows on an SVD port, scoped per VNI by src_vni)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh l3_multipath
#       (LAN-70 L3VNI multipath + FDB-NHG kernel-shape proof)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh l3_all_active_writer
#       (LAN-76 production actor all-active Type 5 L3 writer proof)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh managed_bridge
#       (ADR-0091 managed bridge create/adopt/reap proof)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh managed_vxlan
#       (ADR-0091 managed fixed-VNI VXLAN create/adopt/reap proof)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh managed_svd_vxlan
#       (ADR-0091 managed SVD VXLAN create/adopt/reap proof)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh managed_vlan_upper
#       (ADR-0091 managed VLAN upper create/adopt/reap proof)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh managed_ready
#       (ADR-0091 managed bridge + fixed-VNI VXLAN readiness proof)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh managed_ip_vrf_ready
#       (ADR-0091 managed VRF + L3VXLAN readiness proof)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh l3_single_path_cycle
#       (single-path L3 route + neighbor + FDB install/withdraw proof)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh l3_foreign_route_cycle
#       (foreign-route preservation through an L3 install/withdraw cycle)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh route_dump_skip_decision
#       (kernel lookup of a route that a full route read left out)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh srv6
#       (SRv6 service SID, encapsulation and forwarding in two VRFs)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh vrf_routes
#       (one VRF table on the existing listener: snapshot, events, link down)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh replaced_vrf
#       (daemon releases receipted routes after VRF replacement)
#   bash crates/evpn-linux/tests/docker/run-netns-tests.sh locator_change
#       (daemon changes a locator, undoes it and survives a new VRF interface)
#
# Exits 0 on green; surfaces the inner cargo exit code otherwise.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"
IMAGE_TAG="${IMAGE_TAG:-rustbgpd-netns-tests:latest}"
DOCKERFILE="$SCRIPT_DIR/Dockerfile"

# Test selector. `bum_*` runs the Gate 8b harness; `fdb_nhg` runs
# the ADR-0059 slice 3b FDB nexthop group integration test;
# `fib_runtime` / `bfd_runtime` / `bfd_runtime_ipv4` run same-module
# `-p rustbgpd` daemon runtime tests (ADR-0061 FIB / ADR-0067 BFD).
# `bgp_unnumbered` runs the
# ADR-0069 evpn-linux integration proof; `link_carrier` runs the
# ADR-0085 RTNLGRP_LINK carrier monitor proof; `dataplane_vlan_fdb`
# runs the ADR-0089 VLAN-scoped FDB proof; `svd_fdb_vni` runs the
# whole `netns_svd` binary (collect-metadata VXLAN explicit-FDB-VNI proof and
# the held nexthop group proof); `l3_multipath`
# runs the LAN-70 L3VNI route-multipath + FDB-NHG proof; `l3_all_active_writer`
# runs the LAN-76 production actor all-active L3 writer proof;
# `managed_bridge` / `managed_vxlan` / `managed_svd_vxlan` / `managed_vlan_upper` /
# `managed_ip_vrf_ready` run the ADR-0091 managed netdev
# lifecycle/readiness proofs. `dataplane_remote_mac` and
# `vlan_local_mac_attribution` run exact netns_dataplane proofs;
# `l3_single_path_cycle` and `l3_foreign_route_cycle` run exact VRF-dependent
# netns_l3_install proofs.
TEST_BIN="netns_bum_filter"
EXACT_FILTER=1
SELECTOR="${1:-all}"
# Module-path filters, separated by spaces, for `-p rustbgpd` daemon netns
# tests (fib/bfd); empty means the default `netns_*` evpn-linux integration
# binary. scripts/test_check_netns_selector_receipt.py fails if a daemon test
# that needs this container matches none of them.
RUSTBGPD_TEST_FILTER=""
# Integration-test binary under `-p rustbgpd` that drives the real daemon
# and `rbgp` binaries.
RUSTBGPD_TEST_BIN=""
case "${1:-all}" in
    spike)      FILTER="bum_filter_spike_validates_kernel_primitive" ;;
    roundtrip)  FILTER="linux_dataplane_set_bum_port_flags_round_trip" ;;
    all|"")     FILTER="" ;;
    fdb_nhg)    TEST_BIN="netns_fdb_nhg"; FILTER="" ;;
    fdb_nhg_roundtrip)  TEST_BIN="netns_fdb_nhg"; FILTER="round_trip_install_and_remove_fdb_nhg" ;;
    fdb_nhg_cve)        TEST_BIN="netns_fdb_nhg"; FILTER="cve_guard_blocks_install_when_learning_enabled" ;;
    fib_runtime)        FILTER=""; RUSTBGPD_TEST_FILTER="fib_runtime::tests::netns_ fib_runtime::tests::main_protection::netns_ fib_runtime::tests::recursive::netns_" ;;
    blackhole_discard)  FILTER=""; RUSTBGPD_TEST_FILTER="blackhole::tests::netns_blackhole_discard_" ;;
    bfd_runtime)        FILTER=""; RUSTBGPD_TEST_FILTER="bfd_runtime::tests::netns::" ;;
    bfd_runtime_ipv4)   FILTER="bfd_runtime::tests::netns::session_reaches_up_and_detects_down"; RUSTBGPD_TEST_FILTER="$FILTER" ;;
    bgp_unnumbered)     TEST_BIN="netns_bgp_unnumbered"; FILTER="" ;;
    link_carrier)       TEST_BIN="netns_link_carrier"; FILTER="" ;;
    ra_discovery)       FILTER=""; RUSTBGPD_TEST_FILTER="ra_discovery::tests::netns::" ;;
    bond_lacp)          TEST_BIN="netns_bond_lacp"; FILTER="" ;;
    auto_lacp_daemon)   FILTER=""; RUSTBGPD_TEST_BIN="evpn_auto_lacp_binary" ;;
    core_isolation)     FILTER=""; RUSTBGPD_TEST_FILTER="evpn_core_isolation::tests::netns::" ;;
    core_isolation_daemon) FILTER=""; RUSTBGPD_TEST_BIN="evpn_core_isolation_binary" ;;
    fast_external_failover) FILTER=""; RUSTBGPD_TEST_BIN="fast_external_failover_binary" ;;
    interface_only_neighbors) FILTER=""; RUSTBGPD_TEST_BIN="interface_only_neighbors_binary" ;;
    ac_gate)            TEST_BIN="netns_ac_gate"; FILTER="" ;;
    nexthop_raw)        TEST_BIN="netns_nexthop_raw"; FILTER="" ;;
    foreign_state_l2)   TEST_BIN="netns_foreign_state"; FILTER="l2_"; EXACT_FILTER=0 ;;
    foreign_state_l2_dst) TEST_BIN="netns_foreign_state"; FILTER="l2_owned_destination_drift_is_repaired_and_unmarked_rewrite_relinquished" ;;
    foreign_state_nhid) TEST_BIN="netns_foreign_state"; FILTER="nhid_reserved_range_foreign_object_not_clobbered_adopted_or_reaped" ;;
    foreign_state_l3)   TEST_BIN="netns_foreign_state"; FILTER="l3_"; EXACT_FILTER=0 ;;
    l3_route_event)     TEST_BIN="netns_l3_install"; FILTER="linux_dataplane_route_event_wakes_within_2s" ;;
    peer_sync_local_fdb) TEST_BIN="netns_dataplane"; FILTER="linux_dataplane_peer_sync_local_fdb_forwards_with_flood_off" ;;
    dataplane_vlan_fdb) TEST_BIN="netns_dataplane"; FILTER="linux_dataplane_programs_vlan_scoped_remote_mac_add_remove" ;;
    dataplane_port_churn) TEST_BIN="netns_dataplane"; FILTER="linux_dataplane_keeps_live_ports_while_others_are_replaced" ;;
    dataplane_remote_mac) TEST_BIN="netns_dataplane"; FILTER="linux_dataplane_programs_remote_mac_with_extern_learn" ;;
    vlan_local_mac_attribution) TEST_BIN="netns_dataplane"; FILTER="linux_dataplane_attributes_vlan_local_mac_observations" ;;
    macip_vlan_attribution) TEST_BIN="netns_dataplane"; FILTER="linux_dataplane_attributes_vlan_mac_ip_observations" ;;
    port_permanent_mac_filter) TEST_BIN="netns_dataplane"; FILTER="linux_dataplane_ignores_port_permanent_macs_in_vlan_unaware_and_aware_bridges" ;;
    local_hosts_startup) TEST_BIN="netns_dataplane"; FILTER="linux_dataplane_finds_hosts_learned_before_startup" ;;
    foreign_bridge_local_hosts) TEST_BIN="netns_dataplane"; FILTER="linux_dataplane_ignores_foreign_bridge_hosts_with_the_same_vni" ;;
    bridge_vlan_reload) TEST_BIN="netns_dataplane"; FILTER="linux_dataplane_follows_a_bridge_vlan_reload" ;;
    local_hosts_overflow) TEST_BIN="netns_dataplane"; FILTER="linux_dataplane_recovers_hosts_after_burst_overflow" ;;
    local_hosts_ips_startup) TEST_BIN="netns_dataplane"; FILTER="linux_dataplane_finds_prelearned_host_ips_before_startup" ;;
    svd_fdb_vni)        TEST_BIN="netns_svd"; FILTER="" ;;
    flood_list)         TEST_BIN="netns_flood"; FILTER="linux_reconcile_programs_imet_flood_rows_and_spares_foreign_entry" ;;
    flood_list_recreated_bridge) TEST_BIN="netns_flood"; FILTER="recreated_bridge_" EXACT_FILTER=0 ;;
    svd_flood_list)     TEST_BIN="netns_flood"; FILTER="linux_reconcile_programs_svd_flood_rows_per_vni" ;;
    l3_multipath)       TEST_BIN="netns_l3_install"; FILTER="l3vxlan_all_active_multipath_kernel_shape" ;;
    l3_all_active_writer) TEST_BIN="netns_l3_install"; FILTER="linux_reconcile_actor_"; EXACT_FILTER=0 ;;
    first_install_exclusive) TEST_BIN="netns_l3_install"; FILTER="linux_exclusive_create_keeps_hidden_routes" ;;
    managed_bridge)     TEST_BIN="netns_managed_netdev"; FILTER="managed_bridge_create_adopt_and_reap_round_trip" ;;
    managed_vxlan)      TEST_BIN="netns_managed_netdev"; FILTER="managed_vxlan_create_adopt_and_reap_round_trip" ;;
    managed_svd_vxlan)  TEST_BIN="netns_managed_netdev"; FILTER="managed_svd_vxlan_"; EXACT_FILTER=0 ;;
    managed_vlan_upper) TEST_BIN="netns_managed_netdev"; FILTER="managed_vlan_upper_create_adopt_and_reap_round_trip" ;;
    managed_ready)      TEST_BIN="netns_managed_netdev"; FILTER="managed_bridge_and_vxlan_make_instance_ready_round_trip" ;;
    managed_ip_vrf_ready) TEST_BIN="netns_managed_netdev"; FILTER="managed_vrf_and_l3vxlan_make_ip_vrf_ready_round_trip" ;;
    l3_single_path_cycle) TEST_BIN="netns_l3_install"; FILTER="linux_dataplane_installs_and_withdraws_l3_triple" ;;
    l3_foreign_route_cycle) TEST_BIN="netns_l3_install"; FILTER="linux_dataplane_foreign_route_survives_l3_cycle" ;;
    l3_router_mac_fdb_drift) TEST_BIN="netns_l3_install"; FILTER="linux_reconcile_actor_restores_deleted_l3_router_mac_fdb_rows" ;;
    route_dump_skip_decision) TEST_BIN="netns_l3_install"; FILTER="route_dump_skip_decision" ;;
    srv6)               TEST_BIN="netns_srv6"; FILTER="srv6_vpn"; EXACT_FILTER=0 ;;
    vrf_routes)         TEST_BIN="netns_vrf_routes"; FILTER="" ;;
    replaced_vrf)       FILTER="srv6_edge::tests::netns_replaced_vrf_releases_receipted_routes" ;;
    locator_change)     FILTER="srv6_edge::imports::tests::netns_locator_change_keeps_imports_and_announcements" ;;
    *)
        echo "ERROR: unknown filter '$1' — pick one of: srv6, vrf_routes, replaced_vrf, locator_change, spike, roundtrip, all, fdb_nhg, fdb_nhg_roundtrip, fdb_nhg_cve, fib_runtime, blackhole_discard, bfd_runtime, bfd_runtime_ipv4, bgp_unnumbered, link_carrier, ra_discovery, interface_only_neighbors, bond_lacp, auto_lacp_daemon, core_isolation, core_isolation_daemon, fast_external_failover, ac_gate, nexthop_raw, foreign_state_l2, foreign_state_l2_dst, foreign_state_nhid, foreign_state_l3, l3_route_event, dataplane_vlan_fdb, dataplane_port_churn, peer_sync_local_fdb, dataplane_remote_mac, vlan_local_mac_attribution, macip_vlan_attribution, port_permanent_mac_filter, local_hosts_startup, foreign_bridge_local_hosts, bridge_vlan_reload, local_hosts_overflow, local_hosts_ips_startup, svd_fdb_vni, flood_list, svd_flood_list, l3_multipath, l3_all_active_writer, first_install_exclusive, managed_bridge, managed_vxlan, managed_svd_vxlan, managed_vlan_upper, managed_ready, managed_ip_vrf_ready, l3_single_path_cycle, l3_foreign_route_cycle, l3_router_mac_fdb_drift, route_dump_skip_decision" >&2
        exit 2
        ;;
esac

SECCOMP_ARGS=()
# Optional CPU pinning for the test container (for example DOCKER_CPUSET=0-31
# on a shared host).
if [ -n "${DOCKER_CPUSET:-}" ]; then
    SECCOMP_ARGS+=("--cpuset-cpus=$DOCKER_CPUSET")
fi
if [ -n "${SECCOMP_PROFILE:-}" ]; then
    if [[ "$SECCOMP_PROFILE" = /* ]]; then
        SECCOMP_PROFILE_CANDIDATE="$SECCOMP_PROFILE"
    else
        SECCOMP_PROFILE_CANDIDATE="$REPO_ROOT/$SECCOMP_PROFILE"
    fi
    if ! SECCOMP_PROFILE_RESOLVED="$(realpath -- "$SECCOMP_PROFILE_CANDIDATE" 2>/dev/null)" ||
        [ ! -f "$SECCOMP_PROFILE_RESOLVED" ] ||
        [ ! -r "$SECCOMP_PROFILE_RESOLVED" ]; then
        echo "ERROR: SECCOMP_PROFILE must resolve to a readable regular file: $SECCOMP_PROFILE" >&2
        exit 2
    fi
    SECCOMP_ARGS+=("--security-opt=seccomp=$SECCOMP_PROFILE_RESOLVED")
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker not found in PATH" >&2
    exit 2
fi

# Build only when the Dockerfile is newer than the cached image, or
# the image is missing. Saves rebuild time on hot iterations. Set
# `SKIP_BUILD=1` to assert the image already exists and bail out
# rather than rebuild — used by CI where a sibling step pre-builds
# via GHA layer cache and the local Dockerfile mtime would otherwise
# trip the rebuild check.
if [ "${SKIP_BUILD:-0}" = "1" ]; then
    if ! docker image inspect "$IMAGE_TAG" >/dev/null 2>&1; then
        echo "ERROR: SKIP_BUILD=1 but image $IMAGE_TAG not found" >&2
        exit 2
    fi
    echo "[harness] SKIP_BUILD=1 — using pre-built $IMAGE_TAG"
else
    needs_build=1
    if docker image inspect "$IMAGE_TAG" >/dev/null 2>&1; then
        image_built=$(docker image inspect "$IMAGE_TAG" --format '{{.Created}}')
        image_built_ts=$(date -d "$image_built" +%s 2>/dev/null || echo 0)
        dockerfile_ts=$(stat -c %Y "$DOCKERFILE" 2>/dev/null || stat -f %m "$DOCKERFILE")
        if [ "$image_built_ts" -ge "$dockerfile_ts" ]; then
            needs_build=0
        fi
    fi

    if [ "$needs_build" -eq 1 ]; then
        echo "[harness] building $IMAGE_TAG"
        docker build -f "$DOCKERFILE" -t "$IMAGE_TAG" "$REPO_ROOT"
    else
        echo "[harness] reusing cached $IMAGE_TAG"
    fi
fi

# Per-runner volume names so concurrent invocations on the same
# host don't fight for the same target/ cache. The user can override
# via env to share caches intentionally (e.g. for CI).
CARGO_CACHE_VOL="${CARGO_CACHE_VOL:-rustbgpd-netns-tests-cargo}"
TARGET_CACHE_VOL="${TARGET_CACHE_VOL:-rustbgpd-netns-tests-target}"

# Capability + privilege rationale:
#   - --cap-add=NET_ADMIN: required for `bridge link set ... flood off`
#   - --cap-add=SYS_ADMIN: required for `ip netns add` (CLONE_NEWNET).
#   - We deliberately do NOT use `--privileged` — keeping the cap set
#     tight so the harness runs on hardened CI runners that ban
#     privileged containers.

DOCKER_ARGS=(
    --rm
    --cap-add=NET_ADMIN
    --cap-add=SYS_ADMIN
    # Without `--security-opt apparmor=unconfined`, `ip netns add`'s
    # `mount --make-shared /run/netns` call returns EACCES on hosts
    # where Docker uses the default Ubuntu AppArmor profile (which
    # is everywhere outside very stripped images). NET_ADMIN +
    # SYS_ADMIN don't help — AppArmor's mount mediation runs
    # independently of POSIX caps.
    --security-opt apparmor=unconfined
    "${SECCOMP_ARGS[@]}"
    -e EVPN_LINUX_NETNS=1
    # Honour a caller's build-parallelism cap (unset passes nothing).
    -e CARGO_BUILD_JOBS
    -e RUST_BACKTRACE=1
    -e CARGO_TERM_COLOR=always
    -v "${REPO_ROOT}:/work"
    -v "${CARGO_CACHE_VOL}:/usr/local/cargo/registry"
    -v "${TARGET_CACHE_VOL}:/work/target"
    -w /work
)

# `--test-threads=1`: the privileged tests both create their own
# netnses and re-exec into them; running them in parallel inside
# the same container risks them clobbering each other on the
# `/proc/$$/ns` namespace inheritance the inner re-exec depends on.
# The persistent `$TARGET_CACHE_VOL` is reused by every selector, so cargo
# builds each test binary once and later selectors only re-check
# fingerprints. A changed proto still regenerates the gRPC types:
# `crates/api/build.rs` declares `rerun-if-changed=../../proto`, so cargo
# re-runs it when any file under `proto/` changes. That replaced the
# `cargo clean -p rustbgpd-api` this script used to run before every
# invocation, which rebuilt the API crate and everything above it each time.
if [ -n "$RUSTBGPD_TEST_BIN" ]; then
    # `rbgp` is built up front because it lives in another package.
    TEST_ARGS=(
        sh -c "cargo build -p rustbgpctl --bin rbgp && CARGO_BIN_EXE_rbgp=/work/target/debug/rbgp cargo test -p rustbgpd --test '${RUSTBGPD_TEST_BIN}' -- --test-threads=1 --nocapture"
    )
elif [ "$SELECTOR" = replaced_vrf ] || [ "$SELECTOR" = locator_change ]; then
    TEST_ARGS=(cargo test --locked -p rustbgpd --bin rustbgpd -- --test-threads=1 --nocapture --exact "$FILTER")
elif [ -n "$RUSTBGPD_TEST_FILTER" ]; then
    # A test runs if it matches one of the filters.
    TEST_ARGS=(
        sh -c "cargo test -p rustbgpd -- --test-threads=1 --nocapture ${RUSTBGPD_TEST_FILTER}"
    )
else
    TEST_ARGS=(
        cargo test -p rustbgpd-evpn-linux --test "$TEST_BIN"
        --
        --test-threads=1 --nocapture
    )
    if [ -n "$FILTER" ]; then
        if [ "$EXACT_FILTER" = "1" ]; then
            TEST_ARGS+=("--exact" "$FILTER")
        else
            TEST_ARGS+=("$FILTER")
        fi
    fi
fi

# Cargo exits 0 when a test filter matches nothing, so a renamed or
# removed test would leave every selector green while running zero
# tests. List what the assembled command would actually run — same
# image, env, and filters — and require the expected match count
# before the real invocation.
if [ -n "$RUSTBGPD_TEST_BIN" ]; then
    LIST_ARGS=(cargo test -p rustbgpd --test "$RUSTBGPD_TEST_BIN" -- --list)
elif [ -n "$RUSTBGPD_TEST_FILTER" ]; then
    LIST_ARGS=(sh -c "${TEST_ARGS[2]} --list")
else
    LIST_ARGS=("${TEST_ARGS[@]}" --list)
fi
echo "[harness] listing: ${LIST_ARGS[*]}"
LIST_OUT="$(docker run "${DOCKER_ARGS[@]}" "$IMAGE_TAG" "${LIST_ARGS[@]}")"
MATCHED="$(grep -c ': test$' <<<"$LIST_OUT" || true)"
if [ "$EXACT_FILTER" = "1" ] && [ -n "$FILTER" ]; then
    if [ "$MATCHED" -ne 1 ]; then
        echo "ERROR: selector '$SELECTOR' (--exact '$FILTER') matched $MATCHED tests in $TEST_BIN, expected exactly 1 — renamed or removed?" >&2
        exit 1
    fi
elif [ "$MATCHED" -lt 1 ]; then
    echo "ERROR: selector '$SELECTOR' matched 0 tests — renamed, removed, or filter narrowed?" >&2
    exit 1
fi
echo "[harness] selector '$SELECTOR' matches $MATCHED test(s)"

echo "[harness] running: ${TEST_ARGS[*]}"
docker run "${DOCKER_ARGS[@]}" "$IMAGE_TAG" "${TEST_ARGS[@]}"

# CI uses this append-only log to prove which inventory selectors actually
# completed. Never record an invocation that did not return successfully.
if [ -n "${NETNS_SELECTOR_RECEIPT:-}" ]; then
    printf '%s\n' "$SELECTOR" >> "$NETNS_SELECTOR_RECEIPT"
fi
exit 0
