### Fixed

- Shutdown now removes installed RFC 7999 discard routes even while the
  blackhole task is waiting for the RIB to answer a route-event
  subscription, such as during a reload build. Previously the task could
  time out and be detached before its drain, leaving the routes installed
  until the next start reconciled them.
