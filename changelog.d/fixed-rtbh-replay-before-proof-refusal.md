### Fixed

- During Graceful Restart selection deferral, a peer that missed an update
  to an RTBH route it already had now gets the latest attributes when its
  writer drains, even if recovery proof is refused after the missed update.
