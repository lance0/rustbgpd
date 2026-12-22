### Fixed

- When a neighbor's restart timer ended and its long-lived stale time was
  zero, the RIB could keep a record that a client had refused one of the
  deleted routes. The record now goes with the route.
