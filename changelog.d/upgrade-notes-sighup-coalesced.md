### Upgrade notes

- Replace `bgp_sighup_reload_outcomes_total{outcome="coalesced"}` with
  `bgp_sighup_signals_coalesced_total`. It counts SIGHUP notifications the
  daemon receives during a reload. Several signals can arrive as one
  notification. For the rate, use:
  ```promql
  rate(bgp_sighup_signals_coalesced_total[5m])
  ```
  Sum `bgp_sighup_reload_outcomes_total` to count finished reloads.
  The three SIGHUP failure alerts need no changes.
