### Fixed

- A gNMI Subscribe stream in `ONCE` mode now holds its concurrency permit
  until the returned response stream ends instead of releasing it before the
  stream is handed off. A drained `ONCE` stream releases the permit even when
  its response handle is still alive, so a held response stream cannot bypass
  the documented concurrent-stream limit.
