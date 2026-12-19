### Fixed

- Failed TCP-AO key-mutation resets with an already-closed read half and a
  draining writer now immediately drive `TcpConnectionFails` in `OpenSent` and
  `OpenConfirm` (clearing the `local_notification_teardown` backoff latch),
  suppress the spurious `"writer task ended unexpectedly"` warning on deliberate
  writer aborts, and abort any in-flight `connect_task` when a `PeerSession`
  drops so an aborted session does not leave an old-inventory dial detached.
