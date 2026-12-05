### Fixed

- A per-peer receiver that rejoins its update group while it still owes
  outbound updates, such as a session held off its group by a conditional
  advertisement or a peer-context export policy whose writer was full, now
  carries its exact per-peer advertised set into the group as admission
  proof instead of falling back to conservative recovery. Inside a
  graceful-restart selection hold, that fallback refused the receiver's
  whole resync while it held back a withdrawal it could not prove, so new
  RTBH routes were not sent and a deleted RTBH route the peer retained as
  stale stayed installed until the hold released.
