### Fixed

- A BFD failure now removes the routes kept by Graceful Restart or LLGR also
  when a strict-BFD neighbor's session was just rebuilt for a changed setting
  and still waits for BFD. Previously, the failed neighbor's stale routes
  stayed until the restart timer or the LLGR stale time ended.
