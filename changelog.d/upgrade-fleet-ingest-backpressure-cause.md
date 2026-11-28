### Upgrade notes

- `bgp_inbound_rib_backpressure_total` now also counts
  `cause="fleet_budget"`: bulk route input held for the daemon-wide ingest
  bound, which is ordinary pacing during bursts such as a reload's Route
  Refresh answers. Select `cause="channel_full"` to keep the counter's old
  meaning (a full RIB channel) in alerts and dashboards. During such bursts an
  operator outbound replay request also returns `ReplayUnavailable` more
  often, because it is refused while a session holds input; retry it.
