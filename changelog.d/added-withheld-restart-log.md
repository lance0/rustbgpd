### Added

- The daemon logs why it withdraws a peer's routes at a session loss although
  Graceful Restart was negotiated. After a change of the import policy, routes
  are kept only once the peer has sent them again. The `info` line `graceful
  restart withheld` names the peer and what each family still waits for. Without
  Enhanced Route Refresh, that wait lasts up to
  [five minutes](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart).
