### Fixed

- When rollback changes the import policy on an Established session, a
  disconnect withdraws the peer's routes until they have been replayed under
  the restored policy; if the session already disconnected while the
  provisional chain was active, the restore purges those retained routes
  directly. The same [basic and enhanced refresh rules](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart)
  apply as for a committed import change.
