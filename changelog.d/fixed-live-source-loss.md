### Fixed

- When a source of routes for the released unicast family disconnects
  after a planned restart, the RIB can remove its routes in pages even
  if the other family still waits for End-of-RIB. See the
  [RIB lifecycle](../docs/reference/rib-lifecycle.md).
