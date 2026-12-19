### Fixed

- A configuration transaction rollback now withdraws retained routes of a
  dynamic neighbor whose session ended after it could have accepted the
  discarded import policy. Members that were already down before the change
  keep their routes and remaining timers. See [Import replay and graceful
  restart](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart).
