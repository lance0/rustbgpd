### Fixed

- During a restart hold, a client over its sent-route record budget no longer
  keeps routes denied by a new export policy: mixed updates can wait through
  the remaining selection window (default 120 seconds) and the paged sweep,
  visible in `bgp_update_group_recovery_fallback_total` and
  `bgp_outbound_commit_refusals_total{reason="selection_gate"}`.
