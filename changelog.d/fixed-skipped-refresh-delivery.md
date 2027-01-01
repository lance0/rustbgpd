### Fixed

- Skipping an address family no longer counts as sending a Route Refresh.
  If the first actual request is refused, a soft reset can now report a
  failed precondition. A policy rollback on a closing session no longer
  schedules a retry solely because it skipped a family.
