### Fixed

- Peer manager now treats `OpenReceived` notifications as collisions only when
  the peer has a pending inbound or retained dynamic candidate, so bursts of
  ordinary `OpenReceived` notifications drain in a single linear pass instead
  of rescanning the deferred queue once per queued OPEN. Colliding bursts keep
  their existing scheduling and cost.
