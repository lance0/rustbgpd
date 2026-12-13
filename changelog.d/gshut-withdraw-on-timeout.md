### Fixed

- Fixed a race where a graceful-shutdown toggle (`rbgp gshut` / `SetGracefulShutdown`) that timed out waiting for a busy peer session could still take effect on that session later without refreshing already-advertised routes, leaving existing routes stale while newly announced routes used the new setting. A timed-out toggle is now either withdrawn before the session acts (leaving the live session on its previous setting) or settled completely with its outbound route refresh, and re-running the command is safe.
