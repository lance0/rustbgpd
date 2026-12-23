### Fixed

- A neighbor with non-strict BFD could reconnect while BFD was still down
  if a configuration change or rollback replaced its BGP session. The
  replacement now waits for BFD recovery or remote `AdminDown` when the
  BFD settings stay the same.
