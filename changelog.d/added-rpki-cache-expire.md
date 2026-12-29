### Added

- `rbgp rpki caches` and `ListCaches` show the lifetime of each cache's retained
  data as `Expire(s)` and `effective_expire_seconds`. This is the interval
  from End of Data, not the time left. The two-day maximum and, if set,
  `max_expire_interval` cap it. The configured `expire_interval` does not.
  Age and expiry start at the same instant, even if an observer delays
  acceptance of the update.
