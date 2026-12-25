### Fixed

- An EVPN Type 5 route with a Gateway Address no longer breaks the ordinary
  Type 5 routes from the same VTEP. Before, the MAC of the gateway host could
  replace the Router MAC of the VTEP in the kernel, and the ordinary prefixes
  lost their traffic. The gateway now has its own next hop and neighbor entry.
- Traffic to a prefix with a Gateway Address now carries the VNI of the
  gateway's Type 2 route, as RFC 9136 requires. Before, it carried the L3VNI,
  and the remote VTEP dropped it.
- If a prefix with a Gateway Address or an ESI and an ordinary prefix need the
  same kernel entry with different values, the ordinary prefix now stays. The
  other one is refused and counted in `evpn_ip_vrf_remote_prefix_drops` with
  the reason `router_mac_conflict`.
