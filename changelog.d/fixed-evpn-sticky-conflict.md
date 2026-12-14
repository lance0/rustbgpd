### Fixed

- EVPN now warns when a locally learned MAC conflicts with a fresh remote
  sticky MAC in the same VNI (RFC 7432 §15.2). This does not change which
  routes are advertised.
