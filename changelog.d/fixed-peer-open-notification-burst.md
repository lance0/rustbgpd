### Fixed

- Peer manager now drains bursts of queued `OpenReceived` notifications in
  linear passes instead of rescanning the deferred queue once per queued OPEN
  and treats only peers with a pending inbound or retained dynamic collision as
  collisions. **Operator-visible:** mass reconnects no longer stall the peer
  manager with quadratic notification-queue scans.
