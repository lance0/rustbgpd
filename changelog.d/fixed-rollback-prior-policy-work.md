### Fixed

- A rejected policy reload no longer fences the daemon just because a peer
  finished an earlier import refresh or export policy update. If the peer's
  policy did not change and the earlier work is still pending, rollback leaves
  it pending rather than reinstalling the same policy.
