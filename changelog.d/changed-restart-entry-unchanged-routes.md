### Changed

- During a neighbor's graceful restart, rustbgpd no longer selects and prepares
  the routes it keeps a second time, in any address family. Before, it saved
  this work only at the start of a restart and only for some unicast routes. It
  now also saves it when the neighbor sends an unchanged route again, and for
  the routes that came back when the neighbor sends End-of-RIB. This shortens
  the pauses during a restart on large tables. Neighbors receive the same
  routes as before.
  **Operator-visible:** a unicast prefix no longer sends a best-changed route
  event when only the stale flag of its best route changed. EVPN route events
  are unchanged. With BMP Loc-RIB monitoring on, or while route selection is
  held after a restart of rustbgpd itself, kept and returning routes are still
  selected again.
  A returning unicast route is also selected again during an RPKI or ASPA
  validation walk.
  [Details](../docs/reference/rib-lifecycle.md#session-ends).
