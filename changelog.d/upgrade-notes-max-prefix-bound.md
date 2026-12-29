### Upgrade notes

- If you alert on max-prefix shutdowns, `BgpMaxPrefixLimitExceeded` now
  names the `family` and `stage` (`accepted` or `received`). The new labels
  start new series. For up to ten minutes after an upgrade, an earlier
  breach can still fire a separate alert without those labels.
  To keep one alert per neighbor on each scrape target,
  sum the increases:
  ```promql
  sum by (instance, peer) (increase(bgp_max_prefix_exceeded_total[10m])) > 0
  ```
  For a cumulative count, use
  `sum by (instance, peer) (bgp_max_prefix_exceeded_total)`.
  To track one limit, select `family="aggregate",stage="accepted"` or,
  for example, `family="ipv4_unicast",stage="received"`.
