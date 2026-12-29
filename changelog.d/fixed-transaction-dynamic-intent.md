### Fixed

- A config transaction that deletes a static neighbor and is then undone, by a
  failed apply, an abort or a missed confirmation, no longer forgets the
  refresh, export or graceful-shutdown request that waits for a dynamic
  neighbor last seen at the same address. Only the commit ends it.
