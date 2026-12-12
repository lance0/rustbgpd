### Fixed

- An operator reset, BFD down, stop, purge reset, or replacement purge of a
  peer whose new session is still registering now removes the previous
  session's graceful-restart-retained routes. The RIB had not seen the new
  session's `PeerUp`, so the purge was discarded and the routes stayed until
  the restart timer ended. The hand-off now also names the predecessor
  session.
