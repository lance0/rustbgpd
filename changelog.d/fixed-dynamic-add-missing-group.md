### Fixed

- `AddDynamicNeighbor` now returns `NOT_FOUND` for a missing peer group,
  like `AddNeighbor`. Clients that handled this as `INVALID_ARGUMENT` should
  check for `NOT_FOUND` before creating the group and retrying.
