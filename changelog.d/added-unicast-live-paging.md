### Added

- `ListReceivedRoutes`, `ListBestRoutes` and `ListAdvertisedRoutes` accept
  `live_paging`. With it, a continuation returns the rows after its cursor in
  the table as it is now, so a walk of a busy table finishes instead of
  returning `ABORTED` after any change: a row present for the whole walk
  appears once, a row removed mid-walk stops appearing, and a row added
  behind the cursor is missed. The default stays version-fenced for snapshot
  consumers. The page token records the mode, and continuing it in the other
  mode returns `INVALID_ARGUMENT`. See
  [Pagination](../docs/reference/api.md#pagination).
