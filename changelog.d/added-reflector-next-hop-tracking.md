### Added

- **Linux alpha:** enable [next-hop
  tracking](../docs/reference/configuration.md#next-hop-tracking) on
  reflectors at restart (default off). For received unicast and VPN routes,
  reachable paths, even retained ones, beat known-down paths. If all are down
  the ordinary winner stays. A kernel route change starts a check at once, and
  a second check about 200 ms later confirms a loss; recovery takes about five
  seconds, to damp flaps. Changes log addresses; all down triggers a warning. `rbgp rib
  --prefix PREFIX --explain` shows `next_hop_unreachable`. `rbgp rib
  --json-lines` has this field too, and its header now always reads
  `rbgp-rib/1.3`.
  `bgp_next_hop_tracking_watched` and `bgp_next_hop_tracking_unreachable`
  count hops. A failed kernel read or stopped reader sets
  `bgp_next_hop_tracking_degraded` to 1. Without a complete read for 10
  seconds ordinary ranking returns. `BgpNextHopTrackingDegraded` fires if the
  gauge stays 1 for a minute.
