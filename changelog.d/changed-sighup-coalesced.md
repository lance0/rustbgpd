### Changed

- `bgp_sighup_signals_coalesced_total` counts notifications during reload, not
  individual signals. `bgp_sighup_reload_outcomes_total` keeps only the four
  task outcomes, not `coalesced`.
