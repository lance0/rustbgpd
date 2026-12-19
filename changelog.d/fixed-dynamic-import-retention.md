### Fixed

- A committed import policy change now withdraws routes kept under Graceful
  Restart or Long-Lived Graceful Restart for a disconnected dynamic neighbor.
  A reconnect keeps routes it announced under the new policy, even if it
  disconnects again before commit. See [Import replay and graceful
  restart](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart).
