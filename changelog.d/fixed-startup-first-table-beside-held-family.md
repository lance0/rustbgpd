### Fixed

- While IPv4 or IPv6 still waits for End-of-RIB after a restart, a client
  that negotiated both gets the other family's first table in pages instead
  of in one long step.
