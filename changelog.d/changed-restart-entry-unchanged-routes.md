### Changed

- When a neighbor enters graceful restart, the RIB no longer re-selects and
  re-stages unicast routes whose result cannot change: prefixes with no other
  path and, when no neighbor uses per-client best, Add-Path send or ORR,
  prefixes another neighbor already wins. This shortens the pause at restart
  entry on large tables. Neighbors are sent the same routes as before.
  **Operator-visible:** these prefixes no longer send a best-changed route
  event at restart entry. The event named the same peer on both sides. A
  family that goes straight to long-lived staleness now sends at most one
  event per prefix instead of two. With BMP Loc-RIB monitoring on, every
  retained route is still re-selected.
  [Details](../docs/reference/rib-lifecycle.md#session-ends).
