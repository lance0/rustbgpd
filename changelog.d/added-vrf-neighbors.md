### Added

- **Linux VRFs (alpha).** `rbgp vrf` and
  [`VrfService.ListVrfs`](../docs/reference/api.md#vrfservice) (`sensitive_read`)
  show readiness, counts, SIDs and import problems.
  - [BGP neighbors](../docs/reference/configuration.md#bgp-neighbors-in-a-vrf):
    set `vrf` on `[[neighbors]]` for a separate IPv4/IPv6 unicast RIB, and
    on `[[fib_tables]]` to install routes. Addresses can repeat. Use `--vrf`
    with `rbgp neighbor` and `rbgp rib`. Reload adds or removes the VRF with
    its neighbors and table. In transactions add the VRF first, remove it last.
    Device and table changes require restart. Keep `tcp_l3mdev_accept` at 0.
    Only static peers with addresses qualify. VRF tables do not support
    install policy or recursive lookup and accept a default route.
  - [SRv6 edge](../docs/how-to/srv6-vpn-edge.md) instead of BGP neighbors:
    export connected and static routes as VPNv4/VPNv6, import by Route Target
    into tunnels. uSID domains can end at Linux DT SIDs. Imports wait if a
    VRF route hides a SID. Imported defaults require [both source rules](../docs/how-to/srv6-vpn-edge.md#keep-customers-and-tunnels-in-the-right-table).
  - [Change SRv6](../docs/how-to/srv6-vpn-edge.md#change-a-running-vrf)
    devices, targets, SIDs, locators and source by reload or confirmed apply.
    Plans, apply and logs flag traffic loss. Disjoint old SIDs stay at least
    10 seconds after local RIB acceptance. Undo during that time is immediate.
    Removal records GR/LLGR forwarding loss. Keep `srv6-v1-*` and
    `srv6-encap-v1-*` in `runtime_state_dir` after a crash.
