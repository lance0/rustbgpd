### Fixed

- Config diffs name a neighbor that resets when a sequential reload applies
  its group before its override. A generation reload no longer labels a
  pinned timer as a reset alongside a description edit. Plans and diffs
  count dynamic ranges separately in `summary.dynamic_ranges_with_resets`,
  not as single sessions in `summary.sessions_will_reset`.
  A script that reads `sessions_will_reset` should now read both counts.
