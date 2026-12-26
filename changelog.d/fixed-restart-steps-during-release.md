### Fixed

- After a planned restart, a route source whose routes leave no longer stops the
  RIB while routes are released, or while the other unicast family still waits.
  This covers a source that drops without Graceful Restart or drops again, a
  restart timer or long-lived stale time that ends, the End-of-RIB of a source
  that is back, and a restart with BMP Loc-RIB monitoring. Each of these took one
  step that grew with the source's routes and, in most cases, with the update
  groups: up to about 20 s for 400,000 routes and 10 groups. They now run in the
  same pages as at any other time. A restart that only marks routes stale also
  needs fewer pages if prefixes have more than 16 paths on average, so a release
  waits less for it. Some cases still take one step; see
  [known issues](../docs/reference/known-issues.md#open-issues).
  **Operator-visible:** these no longer add to
  `bgp_rib_paced_fallback_total{job="source_departure"}`. A timer that still
  removes routes in one step because of a selection hold now counts
  `cause="selection_release"` instead of `ineligible_shape`.
