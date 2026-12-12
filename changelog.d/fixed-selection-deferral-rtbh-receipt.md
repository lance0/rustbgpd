### Fixed

- A new RTBH route injected during RFC 4724 selection deferral no longer waits
  for the release at a peer whose update-group recovery proof was refused when
  everything sent to the peer's current session was injected locally. The RIB
  proves such a route is not already on the wire from counts of what it has
  advertised, and it lost those counts in two places: when a session that came
  up outside an update group during the deferral later joined one, and when it
  announced a route to a peer already in recovery fallback. It now keeps the
  counts in both places while every route it sends can be counted. After a send
  it cannot count, it discards them and the route still waits; see
  [update-group recovery fallback](../docs/reference/operations.md#update-group-recovery-fallback).
