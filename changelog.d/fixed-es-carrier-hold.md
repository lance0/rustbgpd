### Fixed

- An Ethernet Segment stays drained for the full recovery delay when carrier loss and
  recovery arrive in one update. A monitor restart during a binding update no longer
  leaves a recovered segment drained indefinitely.
