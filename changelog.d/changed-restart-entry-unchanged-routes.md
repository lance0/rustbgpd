### Changed

- During a neighbor's graceful restart, rustbgpd no longer selects and
  prepares again any route it keeps, in any address family. Before, this
  happened only at the start of a restart and only for some unicast routes. It
  now also applies when the neighbor sends an unchanged route again, and to
  routes that return when it sends End-of-RIB. This shortens the pauses during
  a restart on large tables. Neighbors receive the same routes as before.
  **Operator-visible:** a unicast prefix no longer sends a best-changed route
  event when only whether its best route is marked stale changed. EVPN route
  events are unchanged. With BMP Loc-RIB monitoring on, or while route
  selection is held during a restart, kept and returning routes are still
  selected again.
  [Details](../docs/reference/rib-lifecycle.md#session-ends).
