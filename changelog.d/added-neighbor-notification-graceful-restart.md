### Added

- `rbgp neighbor <addr>` and the `NeighborState` API report whether RFC 8538
  notification graceful restart was negotiated, next to the peer's Graceful
  Restart families, Restart Time, and retention. Only such neighbors keep
  rustbgpd's routes through a planned daemon restart; plain graceful-restart
  neighbors remove them at once. Human output adds `Notification GR`, and JSON
  adds `notification_graceful_restart` under
  `negotiated_session.graceful_restart`, both absent when the session is not
  Established or the peer has no usable Graceful Restart coverage.
