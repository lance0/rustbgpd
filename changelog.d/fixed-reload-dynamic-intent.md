### Fixed

- A failed reload that removed a static neighbor and put it back no longer
  forgets the refresh, export or graceful-shutdown request that waits for a
  dynamic neighbor last seen at the same address. Only a committed removal
  ends it.
