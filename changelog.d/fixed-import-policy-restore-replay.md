### Fixed

- When rollback changes the import policy on an Established session, a
  disconnect withdraws the peer's routes until they have been replayed under
  the restored policy. The same [basic and enhanced refresh rules](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart)
  apply as for a committed import change.
