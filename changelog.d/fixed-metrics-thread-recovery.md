### Fixed

- If the operating system refused a new thread during a scrape, `/metrics` and
  `GetMetrics` could both time out until the daemon was restarted. Now only
  that request fails, with HTTP `500` or gRPC `INTERNAL`. Later requests work
  once threads are available again.
