### Fixed

- A failed reload or `SetPeerGroup` can no longer leave an automatic restart
  behind for a neighbor it puts back to disabled. If the change had cleared
  `admin_down` and the neighbor then exceeded a prefix limit, the rollback
  disabled it, but `max_prefix_restart_seconds` later started it again.
