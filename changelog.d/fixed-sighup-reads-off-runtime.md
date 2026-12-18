### Fixed

- SIGHUP configuration loads and gRPC credential reloads now run on the blocking
  thread pool (`spawn_blocking`) instead of inline on Tokio runtime worker
  threads shared with BGP sessions, without changing reload outcomes or
  settlement semantics.
