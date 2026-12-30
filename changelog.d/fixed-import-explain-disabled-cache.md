### Fixed

- `ExplainImportPolicy` now returns `CACHE_DISABLED` instead of `NOT_SEEN`
  when a live session records no decisions and the request specifies a path ID,
  including zero. `rbgp policy explain --direction import` now exits nonzero
  in this case, just as it does when the path ID is omitted.
