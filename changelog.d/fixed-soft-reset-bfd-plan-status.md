### Fixed

- `SoftResetIn` returns `FAILED_PRECONDITION` when the peer cannot refresh
  (not Established, Route Refresh not negotiated, or a named family not
  negotiated) or the session exited or closed its writer before anything was
  sent, and
  `DEADLINE_EXCEEDED` when the request timed out or lost its reply (the
  refresh may or may not have been sent; repeating is safe). An unknown peer
  stays `NOT_FOUND`, a bad family name `INVALID_ARGUMENT`, and other failures
  `INTERNAL`.
- A config transaction that adds or removes a BFD-enabled dynamic range (a
  prefix change is a removal plus an addition) now plans `REJECTED` with
  `[[dynamic_neighbors]] bfd (apply via SIGHUP reload)` instead of planning
  committable and failing during apply. SIGHUP's route is unchanged.
