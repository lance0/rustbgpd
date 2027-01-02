### Changed

- `bgp_sighup_signals_coalesced_total` replaces
  `bgp_sighup_reload_outcomes_total{outcome="coalesced"}`. It counts
  notifications during reload, not individual signals.
