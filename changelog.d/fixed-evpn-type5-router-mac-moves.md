### Fixed

- When a Router MAC goes from one EVPN VTEP to another, Type 5 routes of the old
  VTEP no longer send packets to the new one. This could happen after a daemon
  restart, or when the kernel did not remove an old route. The next hops of the
  old VTEP now leave the MAC first. Their routes drop packets until they have a
  new MAC or are gone, and a failed write for the old VTEP does not hold back the
  new one, unless an old route still uses the MAC. `rbgp evpn vrfs` and
  `evpn_ip_vrf_remote_prefix_drops` count the dropping routes as
  `router_mac_not_updated`, and the warning about old Router MACs names them.
