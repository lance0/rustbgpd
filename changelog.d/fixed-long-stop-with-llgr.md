### Fixed

- A stop longer than `gr_restart_time` was a cold start even while neighbors
  still kept our routes under long-lived graceful restart. End-of-RIB went out
  at once, so they deleted every route whose source had not returned yet. The
  restart marker now stays valid for `gr_restart_time` plus `llgr_stale_time`,
  the longest such sum of one Graceful Restart neighbor, so a stop within it
  counts as a planned restart.
  **Operator-visible:** the waits after the start stay limited to
  `gr_restart_time`; a neighbor with `llgr_stale_time` set counts with at least
  30 seconds. See
  [Planned-restart window](../docs/reference/configuration.md#planned-restart-window).
  During an upgrade from v0.90.0, a stop that lasts longer than
  `gr_restart_time` still starts cold, because v0.90.0 does not record the
  longer time.
