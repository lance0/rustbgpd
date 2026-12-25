### Fixed

- During a planned restart, a client that had missed an update gets the answer
  to a route refresh for a released family at once, although another family
  still waits for its neighbors. The routes that a raised or removed outbound
  prefix limit allows also go out at once. Before, if the export policy had
  changed during the wait, both waited until the last family was released. See
  [known issues](../docs/reference/known-issues.md).
