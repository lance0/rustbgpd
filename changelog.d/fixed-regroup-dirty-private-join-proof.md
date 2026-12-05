### Fixed

- A per-peer receiver whose re-established session had sent nothing yet,
  such as one behind a full writer while a conditional advertisement or a
  peer-context export policy kept it off its update group, now rejoins the
  group with an exact empty admission proof instead of falling back to
  conservative recovery. Inside a graceful-restart selection hold, that
  fallback refused the receiver's whole resync while it held back a
  withdrawal it could not prove, so a new RTBH route was not sent and a
  deleted RTBH route the peer retained as stale stayed installed until the
  hold released.
