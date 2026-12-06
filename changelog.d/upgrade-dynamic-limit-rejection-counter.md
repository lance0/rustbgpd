### Upgrade notes

- Replace `bgp_dynamic_neighbor_limit_rejections_total` in PromQL,
  recording rules and alerts with
  `bgp_inbound_connections_dropped_total{reason="dynamic_limit"}`. The
  values match; for example,
  `increase(bgp_dynamic_neighbor_limit_rejections_total[10m]) > 0` becomes
  `increase(bgp_inbound_connections_dropped_total{reason="dynamic_limit"}[10m]) > 0`.
  The shipped `BgpDynamicNeighborLimitRejected` alert now carries a
  `reason="dynamic_limit"` label. The labeled series has been exported since
  v0.62.0, so a newer `rbgp doctor` still reads it from older daemons.
