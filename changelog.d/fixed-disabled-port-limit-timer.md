### Fixed

- A disabled interface-only neighbor is no longer enabled by
  `max_prefix_restart_seconds`. Before, if its ending session reported a prefix
  limit after the disable, for example when the link went down, the restart
  countdown started and enabled the neighbor at its next binding.
