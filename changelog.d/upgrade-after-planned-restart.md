### Upgrade notes

- **Planned restarts, including the one for this upgrade:** End-of-RIB toward
  Graceful Restart helpers now
  [waits up to 30 seconds](../docs/reference/configuration.md#planned-restart-wait-for-returning-neighbors)
  after daemon start for configured Graceful Restart neighbors that do not
  return. It used to go out within about a second. If a neighbor returns but
  sends no End-of-RIB, the wait lasts to the end of the restart-marker window.
  Meanwhile helpers keep routes that were withdrawn during the restart, and
  traffic for them can be lost. Before you restart, set `admin_down = true` or
  `graceful_restart = false` on neighbors that you know are away, or delete
  them.
