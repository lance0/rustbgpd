### Fixed

- With `slow_peer_isolation` enabled, a caught-up eBGP unicast peer can
  leave and rejoin a large single-best group with no locally originated
  rows without blocking other peers and neighbor reads for the entire
  table walk.
