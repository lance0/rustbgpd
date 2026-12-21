### Fixed

- When a re-established peer omits a family from its Graceful Restart
  capability while still listing it for Long-Lived Graceful Restart, retained
  LLGR-stale routes and their original stale-time deadline are preserved. Only
  GR-stale paths for that family are removed at the new OPEN, so LLGR
  retention continues until End-of-RIB or the timer expires.
