### Fixed

- A scrape that could not start a worker thread could leave both `/metrics`
  and `GetMetrics` timing out until restart. The failed request now returns
  HTTP `500` or gRPC `INTERNAL`. New requests work once the OS allows threads
  again.
