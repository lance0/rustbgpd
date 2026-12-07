### Changed

- A default (fenced) `ListReceivedRoutes` walk of one peer, `0.0.0.0` for
  local routes included, is now aborted only by a change to that peer's
  routes, a reset of its session, or a startup selection-release start or
  finish of an address family the response shows. Before, any UPDATE from any
  peer aborted it, so a large read of local intent could fail on a route
  server under steady churn. Every page of such a walk now reports its first
  page's `page_version` and `total_count`. Unscoped `ListReceivedRoutes`,
  `ListBestRoutes` and `ListAdvertisedRoutes` keep the class-wide fence. See
  [Pagination](../docs/reference/api.md#pagination).
