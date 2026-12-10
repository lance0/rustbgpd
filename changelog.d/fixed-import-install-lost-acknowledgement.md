### Fixed

- When a session applied an import policy change after rustbgpd had stopped
  waiting for its acknowledgement, a later disconnect could keep that peer's
  routes under GR/LLGR retention, although they had not been replayed under
  the policy the session was running. The disconnect now withdraws them, as
  it does for a [committed change whose replay is outstanding](../docs/reference/reload-matrix.md#import-replay-and-graceful-restart).
