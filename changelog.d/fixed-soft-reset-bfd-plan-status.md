### Fixed

- `SoftResetIn` returns `FAILED_PRECONDITION` when the peer cannot refresh
  (not Established, Route Refresh not negotiated, or a family the request
  names was not negotiated) and `DEADLINE_EXCEEDED` when a family was accepted
  but its reply was lost; other failures stay `INTERNAL`.
- A config transaction that adds or removes a BFD-enabled dynamic range (a
  prefix change is a removal plus an addition) now plans `REJECTED` with
  `[[dynamic_neighbors]] bfd (apply via SIGHUP reload)` instead of planning
  committable and failing during apply. SIGHUP's route is unchanged.
