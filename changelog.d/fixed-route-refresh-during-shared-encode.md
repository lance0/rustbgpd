### Fixed

- A ROUTE-REFRESH request to a session that is encoding a shared update-group
  table is now sent and acknowledged between encode slices instead of after
  the whole table. A reload that changes import policy sends each affected
  member this request after the RIB commit and bounds the reply at 500 ms;
  on a large table the encode could outlast that bound, so the reload was
  rejected as `policy_route_refresh_rejected` and rolled back. A request
  queued behind another held command still waits for that command.
