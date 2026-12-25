### Fixed

- A peer group's `log_level` now applies to the clients of its dynamic range, on
  running sessions after a reload as well as on new ones. It was accepted but
  only reached the group's configured neighbors. See
  [per-peer log filtering](../docs/reference/operations.md#per-peer-log-filtering).
