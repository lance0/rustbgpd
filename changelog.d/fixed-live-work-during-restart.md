### Fixed

- After a planned restart, rustbgpd can apply a group export policy in smaller
  batches while one unicast family still waits for End-of-RIB. The waiting
  family keeps its routes and End-of-RIB back until the wait ends. See
  [RIB lifecycle](../docs/reference/rib-lifecycle.md).
