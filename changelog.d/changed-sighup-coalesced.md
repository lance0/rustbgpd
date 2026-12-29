### Changed

- `bgp_sighup_signals_coalesced_total` counts SIGHUP notifications the daemon
  receives during a reload. Several signals can arrive as one notification.
  `bgp_sighup_reload_outcomes_total` has only the four reload
  task outcomes and no `outcome="coalesced"` series.
