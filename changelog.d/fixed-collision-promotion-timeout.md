### Fixed

- During a connection collision, a candidate that times out before the peer
  manager finishes promotion now closes instead of establishing alongside the
  current session. A promoted candidate can still establish if its activation
  command is lost.
