### Fixed

- A gNMI Subscribe stream in `ONCE` mode now holds its concurrency permit until
  the returned response stream ends instead of releasing it before the stream
  is handed off. Held `ONCE` response streams can no longer bypass the
  documented concurrent-stream limit.
