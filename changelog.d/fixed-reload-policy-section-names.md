### Fixed

- A SIGHUP that changes only `[policy.reject_retention]` now logs and records
  `[policy.reject_retention]` instead of `[policy.explain]` in the applied
  target, the WARN text and the failure target. A change to
  `[policy.explain]` or `[policy.reject_retention]` is listed in the reload's
  pending restart-required fields (restart-required per peer: sessions
  established after the reload adopt the new values).
