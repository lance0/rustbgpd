### Fixed

- `WatchEvents` now warns filtered and unfiltered watchers when a shared FIB
  or BFD bridge misses events. `bgp_event_stream_lagged_total` counts each
  bridge loss once. The first dataplane watcher no longer misses a lasting
  status change between subscription and the first poll.
