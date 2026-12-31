### Fixed

- `GetNeighborState` now rejects `compare_interface` without `compare_address`
  for an unbound interface-only neighbor. It previously returned the neighbor
  readback instead of `INVALID_ARGUMENT`.
