### Changed

- When a neighbor with more than 1,024 unicast routes enters graceful restart,
  or its routes become long-lived stale at session end or when the restart
  timer ends, the RIB re-selects and sends the affected routes in pages of at
  most 1,024 instead of one long turn. Updates for other prefixes run between
  the pages. Updates that share a prefix with the neighbor, and commands and
  session changes, wait for the last page. The end result is the same.
  **Operator-visible:** `bgp_rib_paced_fallback_total{job="source_departure"}`
  now also counts a large restart that still takes one turn when it keeps
  every route.
  [Details](../docs/reference/rib-lifecycle.md#session-ends).
