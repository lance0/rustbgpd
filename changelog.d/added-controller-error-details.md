### Added

- Controllers can tell which limit they reached without parsing the message.
  When an injection limit or the limit on `WatchEvents` streams is reached,
  `RESOURCE_EXHAUSTED` carries a `google.rpc.ErrorInfo`. Its reason is
  `LEASE_OWNER_LIMIT`, `LEASE_KEY_LIMIT`, `OWNER_WINDOW_LIMIT`,
  `GLOBAL_WINDOW_LIMIT` or `WATCH_EVENTS_STREAM_LIMIT`, and `metadata["limit"]`
  holds the limit as a string. The
  [error table](../docs/reference/api.md#error-taxonomy) lists each limit and
  what to do.
