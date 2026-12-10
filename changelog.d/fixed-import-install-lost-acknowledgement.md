### Fixed

- When a session applied an import policy change after rustbgpd had stopped
  waiting for its acknowledgement, a later disconnect (including after
  reconnecting from a down-state install) could keep routes evaluated under
  an unacknowledged policy, and an acknowledgement written at the deadline
  could be dropped unread. rustbgpd now closes and drains the reply channel
  on timeout and withdraws on disconnect until a retry or restore settles
  the policy, matching a
  [committed change whose replay is outstanding](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart).
