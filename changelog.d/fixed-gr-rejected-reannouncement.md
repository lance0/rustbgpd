### Fixed

- After a graceful restart, rejecting a re-announcement now withdraws the
  matching stale route before End-of-RIB. Previously, a route rejected by
  import policy or protocol checks could remain selected until End-of-RIB or
  stale-route expiry. Retained routes still do not count against the new
  session's max-prefix limits.
