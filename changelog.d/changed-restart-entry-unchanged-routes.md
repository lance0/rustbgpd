### Changed

- When a neighbor enters graceful restart, the RIB no longer re-selects and
  re-stages the routes it keeps, in any address family. The same holds when the
  neighbor sends an unchanged route again, and for the routes that came back
  when it sends End-of-RIB. This shortens the pauses during a restart on large
  tables. Neighbors are sent the same routes as before.
  **Operator-visible:** a unicast prefix no longer sends a best-changed route
  event when only the stale flag of its best route changed. The event named the
  same peer on both sides. A family that goes straight to long-lived staleness
  now sends at most one event per prefix instead of two. EVPN route events are
  unchanged. With BMP Loc-RIB monitoring on, or while restart route selection
  is held, retained and returning routes are still re-selected.
  [Details](../docs/reference/rib-lifecycle.md#session-ends).
