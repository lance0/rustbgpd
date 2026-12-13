### Fixed

- Clients waiting for an End-of-RIB marker across back-to-back source
  disconnects could starve behind lower-addressed peers that re-entered the
  wait list. Waiters now rotate past the last peer served so every waiting
  client gets its turn in bounded time.
