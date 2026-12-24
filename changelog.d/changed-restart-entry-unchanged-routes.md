### Changed

- During a neighbor's graceful restart, the RIB no longer re-selects and
  re-stages any route it keeps, in any address family. Before, this held only
  at restart entry and only for some unicast routes. It now also holds when the
  neighbor sends an unchanged route again, and for the routes that came back
  when it sends End-of-RIB. This shortens the pauses during a restart on large
  tables. Neighbors are sent the same routes as before.
  **Operator-visible:** a unicast prefix no longer sends a best-changed route
  event when only the stale flag of its best route changed. EVPN route events
  are unchanged. With BMP Loc-RIB monitoring on, or while restart route
  selection is held, retained and returning routes are still re-selected.
  [Details](../docs/reference/rib-lifecycle.md#session-ends).
