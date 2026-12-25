### Fixed

- When a source of routes for the released unicast family disconnects
  after a planned restart, rustbgpd can now remove its routes in batches even
  if the other family still waits for End-of-RIB. See the
  [RIB lifecycle](../docs/reference/rib-lifecycle.md).
