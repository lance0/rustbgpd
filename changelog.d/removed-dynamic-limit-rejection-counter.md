### Removed

- The `bgp_dynamic_neighbor_limit_rejections_total` counter is gone. It
  duplicated `bgp_inbound_connections_dropped_total{reason="dynamic_limit"}`,
  which counts the same dynamic-neighbor slot-limit drops. The shipped
  [alert rules](../examples/prometheus/rustbgpd-alerts.yml),
  [Grafana dashboard](../docs/grafana/rustbgpd-overview.json) and the
  `rbgp doctor` `dynamic_neighbors.retained` check read the labeled series.
