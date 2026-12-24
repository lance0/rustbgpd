### Changed

- When a client needs a fresh pass through its routing table during a
  restart or after falling behind, rustbgpd now sends routes in prefix
  order. Neighboring routes with the same attributes can share an UPDATE.
