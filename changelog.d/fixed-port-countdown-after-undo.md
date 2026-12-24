### Fixed

- Rolling back a confirmed transaction could cancel the timed restart of an
  interface-only neighbor for good. This happened if the rollback restored
  `admin_down`, an operator enabled the neighbor over it before the rollback
  had finished, and a prefix limit then stopped the neighbor. The countdown
  now keeps running, as it does for other neighbors.
