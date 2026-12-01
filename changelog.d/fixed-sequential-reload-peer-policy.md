### Fixed

- Sequential configuration reloads now preserve each eBGP neighbor's accepted
  import and export policies when retrying an earlier change to
  `honor_graceful_shutdown` or `honor_blackhole`. Previously a reload could
  report success while a changed or newly added neighbor used the wrong policy.
