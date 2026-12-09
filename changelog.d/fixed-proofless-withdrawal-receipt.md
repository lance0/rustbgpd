### Fixed

- During RFC 4724 selection deferral, a new host RTBH route could wait for
  the release before reaching a peer in update-group recovery fallback with
  a `peer_limit` or `daemon_limit` cause, after that peer reconnected and
  this daemon withdrew an earlier RTBH route from it. The withdrawal left
  the peer's admitted-route count one too high, so the daemon could no
  longer prove the new route absent. Withdrawing a route this daemon
  originated now updates the count exactly. Any other change the daemon
  cannot count exactly marks the count unknown, and a new RTBH route then
  waits for the release, as before.
