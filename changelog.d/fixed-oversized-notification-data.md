### Fixed

- If the error data of a session reset is too large for the peer, the peer now
  gets the NOTIFICATION without that data. Before this, the session closed
  without a NOTIFICATION, but the daemon recorded one as sent. This affected
  peers that send messages over 4,096 bytes without advertising Extended
  Message support.
