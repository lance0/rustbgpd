### Fixed

- After a planned restart, a route source with routes of a family that still
  waits no longer stops the RIB when its routes leave or it restarts with BMP
  Loc-RIB monitoring. The usual case is a source with IPv4 and IPv6 routes on one
  session while one of the two families waits for another neighbor. The RIB took
  its whole table in one step: up to about 12 s for 300,000 IPv4 and 100,000 IPv6
  routes with 10 update groups. It now works through it in pages. One step
  remains for the last neighbor that a family waits for; see
  [known issues](../docs/reference/known-issues.md#open-issues).
  **Operator-visible:** these no longer add to
  `bgp_rib_paced_fallback_total{job="source_departure",cause="selection_release"}`.
