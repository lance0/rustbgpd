### Fixed

- A route source that keeps its routes through Graceful Restart no longer stops
  the RIB when it drops while route selection waits or resumes after a planned
  restart. All of its routes were checked against every group's export policy in
  one step, which took seconds for large tables. They are now marked stale in
  pages, as at any other time, and the release continues after the last page.
  Some cases still take one step; see
  [known issues](../docs/reference/known-issues.md#open-issues).
  **Operator-visible:** such an entry no longer adds to
  `bgp_rib_paced_fallback_total{job="source_departure",cause="selection_release"}`,
  and routes of an absent source are shown as stale during the hold too, not
  only after the release.
