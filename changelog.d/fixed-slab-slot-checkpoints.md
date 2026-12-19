### Fixed

- Sparse route-slab walks for Adj-RIB-In and update-group unicast tables now
  checkpoint vacant slots as well as live routes. A peer or group that withdrew
  most of a large table no longer scans the remaining vacancy run between
  readiness checkpoints.
