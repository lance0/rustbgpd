### Fixed

- When `rbgp gshut` (`SetGracefulShutdown`) times out waiting for a busy neighbor session, the pending toggle is now withdrawn so the live session keeps its previous setting instead of applying the change later without refreshing already-advertised routes. Re-run the command to apply it to the live session; otherwise the neighbor picks up the stored setting the next time its session is established.
