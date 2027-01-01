### Added

- Linux route reflectors can opt into [next-hop tracking](../docs/reference/configuration.md#next-hop-tracking)
  for received unicast and VPN routes. A known-down next hop loses to a
  reachable alternative, including a retained path. If all are down, the
  ordinary winner stays. A loss counts after about one second, a return
  after about five, so a flapping exit moves its routes once. The option is
  alpha, off by default, and requires a restart. `rbgp rib --prefix PREFIX
  --explain` reports `next_hop_unreachable`. Each change logs the affected
  addresses, with a warning when every watched next hop is unreachable. The
  `bgp_next_hop_tracking_degraded` gauge rises to 1 when the kernel read
  fails or the reader stops; `bgp_next_hop_tracking_watched` and
  `bgp_next_hop_tracking_unreachable` count the next hops. JSON-lines
  streams with the optional `next_hop_unreachable` field use `rbgp-rib/1.3`.
  Other streams keep the `1.2` header.
