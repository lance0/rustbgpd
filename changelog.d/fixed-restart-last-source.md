### Fixed

- After a planned restart, the last route source that a family waits for no
  longer stops the RIB when it drops or restarts with BMP Loc-RIB monitoring. Two
  route reflectors with one upstream are like this. The RIB took the source's
  whole table in one step: up to about 9 s for 300,000 IPv4 and 100,000 IPv6
  routes with 10 update groups. It now works through the table in pages and then
  releases the family. The source's own End-of-RIB, if it is back and ends the
  wait, uses the same pages. A few cases still take one step; see
  [known issues](../docs/reference/known-issues.md#open-issues).
  **Operator-visible:** these no longer add to
  `bgp_rib_paced_fallback_total{job="source_departure",cause="selection_release"}`.
