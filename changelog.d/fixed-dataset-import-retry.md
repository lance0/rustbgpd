### Fixed

- A dataset reload can now proceed after a peer reconnects following an
  import-policy change. The daemon retries the outstanding Route Refresh
  before publishing the new data. A peer that stays down no longer blocks
  the reload once the RIB confirms its session and retained routes are gone.
