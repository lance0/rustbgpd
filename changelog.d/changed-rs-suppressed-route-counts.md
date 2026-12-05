### Changed

- When a route-server client joins a single-best update group during a policy
  reload, the RIB uses shared counts for common route-server control communities
  instead of walking all suppressed routes again for that client. Split horizon
  and target-specific export decisions are unchanged.
