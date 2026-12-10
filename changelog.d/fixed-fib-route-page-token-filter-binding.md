### Fixed

- `ListFibRoutes` page tokens now bind every request filter, not just a
  scoped peer selector: resuming a paged listing with a changed
  `table_name`, `state`, `reason`, prefix, peer address or peer
  interface filter returns `INVALID_ARGUMENT` instead of silently
  returning rows at the previous query's offset. Tokens also carry the
  process-local integrity tag the other paged RIB reads use, so a
  forged or pre-restart token is rejected. The FIB status snapshot has
  no generation to fence, so a snapshot change between pages is still
  not detected.
