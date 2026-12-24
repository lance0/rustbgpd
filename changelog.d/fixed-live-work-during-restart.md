### Fixed

- After a planned restart, the RIB can apply a group export policy in
  smaller steps while one unicast family still waits for End-of-RIB.
  The waiting family keeps its routes and marker back until release.
  See [RIB lifecycle](../docs/reference/rib-lifecycle.md).
