### Fixed

- When EVPN Type 5 routes change only their Router MAC, the kernel routes now
  stay. rustbgpd removed them all and added the same routes again, so traffic
  to these prefixes was lost for a moment that grew with their number. The FDB
  row of the new MAC is now written before the neighbor row. If one of the two
  writes fails, the old MAC stays in use until a retry works. A log line names
  both MACs, and `rbgp evpn vrfs` and `evpn_ip_vrf_remote_prefix_drops` count
  the routes with the new reason `router_mac_not_updated`.
- `rbgp evpn vrfs` and the `remote_prefix_drop_counts` field of the API now also
  show EVPN Type 5 routes that are dropped at kernel install, such as
  `router_mac_conflict`. Before, only the metric did.
- The log line `routes wait for a missing or failed L3 nexthop` is now a warning
  once for each next hop and Router MAC. Repeats are logged at `debug`.
