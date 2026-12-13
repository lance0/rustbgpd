### Added

- `rbgp neighbor <addr>` and the `NeighborState` API report whether both sides
  advertised RFC 8538 notification graceful restart, independent of the
  families the neighbor itself can preserve. Only such neighbors keep
  rustbgpd's routes through a planned daemon restart; plain graceful-restart
  neighbors remove them at once. Human output adds `Notification GR`, and JSON
  adds `notification_graceful_restart` on `negotiated_session`, both absent
  when the session is not Established.
